// Nova language support for VS Code.
// The language features come from the Nova language server (`nova lsp`), which this extension
// starts and talks to over the Language Server Protocol. The extension also runs `nova run`,
// `nova build` and `nova test` in a terminal.
"use strict";

const vscode = require("vscode");
const cp = require("child_process");
const fs = require("fs");
const path = require("path");

let diagnostics;
let statusItem;
let output;
let warnedMissing = false;
const clients = new Map();        // compiler path -> LspClient

// ------------------------------------------------------------------ finding the compiler

function config() {
  return vscode.workspace.getConfiguration("nova");
}

function pythonCommand() {
  const p = config().get("pythonPath");
  if (p && p.trim()) return p.trim();
  return process.platform === "win32" ? "python" : "python3";
}

function isNovaLauncher(file) {
  try {
    return fs.statSync(file).isFile() &&
      fs.existsSync(path.join(path.dirname(file), "compiler", "driver.py"));
  } catch (e) {
    return false;
  }
}

/** Find the `nova` launcher: the setting, then the file's folder and its parents, then workspace folders. */
function findCompiler(docUri) {
  const setting = config().get("compilerPath");
  if (setting && setting.trim()) {
    let p = setting.trim();
    if (fs.existsSync(p) && fs.statSync(p).isDirectory()) p = path.join(p, "nova");
    return isNovaLauncher(p) ? p : null;
  }
  const starts = [];
  if (docUri && docUri.scheme === "file") starts.push(path.dirname(docUri.fsPath));
  for (const f of vscode.workspace.workspaceFolders || []) starts.push(f.uri.fsPath);
  for (const start of starts) {
    let dir = start;
    for (let i = 0; i < 12; i++) {
      for (const cand of [path.join(dir, "nova"), path.join(dir, "nova", "nova")]) {
        if (isNovaLauncher(cand)) return cand;
      }
      const parent = path.dirname(dir);
      if (parent === dir) break;
      dir = parent;
    }
  }
  return null;
}

function warnMissing() {
  if (warnedMissing) return;
  warnedMissing = true;
  vscode.window
    .showWarningMessage(
      "Nova: can't find the Nova compiler. Open the Nova folder in VS Code, or set \"nova.compilerPath\" to the `nova` file inside it.",
      "Open Settings"
    )
    .then((choice) => {
      if (choice === "Open Settings") {
        vscode.commands.executeCommand("workbench.action.openSettings", "nova.compilerPath");
      }
    });
}

// ------------------------------------------------------------------ the LSP client

class LspClient {
  constructor(compiler) {
    this.compiler = compiler;
    this.nextId = 0;
    this.pending = new Map();
    this.buffer = Buffer.alloc(0);
    this.open = new Set();          // uris the server knows about
    this.restarts = [];
    this.stopped = false;
    this.ready = this.start();
  }

  start() {
    const env = Object.assign({}, process.env, { PYTHONIOENCODING: "utf-8", PYTHONUTF8: "1" });
    try {
      this.proc = cp.spawn(pythonCommand(), [this.compiler, "lsp"], {
        cwd: path.dirname(this.compiler), env, windowsHide: true,
      });
    } catch (e) {
      output.appendLine(`Nova: could not start Python: ${e.message}`);
      return Promise.resolve(false);
    }
    this.open.clear();
    this.buffer = Buffer.alloc(0);
    this.proc.stdout.on("data", (d) => this.onData(d));
    this.proc.stderr.setEncoding("utf8");
    this.proc.stderr.on("data", (d) => output.append(d));
    this.proc.on("error", (e) => {
      output.appendLine(`Nova: could not run "${pythonCommand()}": ${e.message}. Set "nova.pythonPath" in the settings.`);
      setStatus(null, "Python not found");
    });
    this.proc.on("exit", (code) => this.onExit(code));
    this.proc.stdin.on("error", () => {});
    return this.request("initialize", {
      processId: process.pid,
      rootUri: null,
      capabilities: {},
      initializationOptions: { checkWhileTyping: config().get("checkWhileTyping") !== false },
    }).then(() => {
      this.notify("initialized", {});
      for (const doc of vscode.workspace.textDocuments) this.didOpen(doc);
      return true;
    }, (e) => {
      output.appendLine(`Nova: the language server didn't start: ${e.message}`);
      return false;
    });
  }

  onExit(code) {
    for (const [, p] of this.pending) p.reject(new Error("the Nova language server stopped"));
    this.pending.clear();
    if (this.stopped) return;
    const now = Date.now();
    this.restarts = this.restarts.filter((t) => now - t < 180000);
    if (this.restarts.length >= 3) {
      output.appendLine("Nova: the language server keeps stopping; see the messages above. Use \"Nova: Restart Language Server\" to try again.");
      setStatus(null, "language server stopped");
      return;
    }
    this.restarts.push(now);
    output.appendLine(`Nova: the language server stopped (code ${code}); restarting it.`);
    this.ready = this.start();
  }

  onData(chunk) {
    this.buffer = Buffer.concat([this.buffer, chunk]);
    for (;;) {
      const end = this.buffer.indexOf("\r\n\r\n");
      if (end < 0) return;
      const header = this.buffer.slice(0, end).toString("ascii");
      const m = /Content-Length:\s*(\d+)/i.exec(header);
      if (!m) { this.buffer = this.buffer.slice(end + 4); continue; }
      const len = parseInt(m[1], 10);
      if (this.buffer.length < end + 4 + len) return;
      const body = this.buffer.slice(end + 4, end + 4 + len).toString("utf8");
      this.buffer = this.buffer.slice(end + 4 + len);
      let msg;
      try { msg = JSON.parse(body); } catch (e) { continue; }
      this.onMessage(msg);
    }
  }

  onMessage(msg) {
    if (msg.id !== undefined && (msg.result !== undefined || msg.error !== undefined) && !msg.method) {
      const p = this.pending.get(msg.id);
      if (!p) return;
      this.pending.delete(msg.id);
      if (msg.error) p.reject(new Error(msg.error.message));
      else p.resolve(msg.result);
      return;
    }
    if (msg.method === "textDocument/publishDiagnostics") {
      const uri = vscode.Uri.parse(msg.params.uri);
      const list = msg.params.diagnostics.map((d) => {
        const diag = new vscode.Diagnostic(toRange(d.range), d.message, vscode.DiagnosticSeverity.Error);
        diag.source = "nova";
        return diag;
      });
      diagnostics.set(uri, list);
      updateStatus();
    }
  }

  send(msg) {
    if (!this.proc || !this.proc.stdin.writable) return;
    const body = Buffer.from(JSON.stringify(msg), "utf8");
    this.proc.stdin.write(`Content-Length: ${body.length}\r\n\r\n`);
    this.proc.stdin.write(body);
  }

  request(method, params, token) {
    const id = ++this.nextId;
    return new Promise((resolve, reject) => {
      this.pending.set(id, { resolve, reject });
      this.send({ jsonrpc: "2.0", id, method, params });
      if (token) token.onCancellationRequested(() => this.notify("$/cancelRequest", { id }));
    });
  }

  notify(method, params) {
    this.send({ jsonrpc: "2.0", method, params });
  }

  didOpen(doc) {
    if (doc.languageId !== "nova") return;
    const uri = doc.uri.toString();
    if (this.open.has(uri)) return;
    this.open.add(uri);
    this.notify("textDocument/didOpen", { textDocument: { uri, languageId: "nova", version: doc.version, text: doc.getText() } });
  }

  stop() {
    this.stopped = true;
    if (!this.proc) return;
    const proc = this.proc;
    this.request("shutdown", null).then(() => this.notify("exit", null), () => {});
    setTimeout(() => { try { proc.kill(); } catch (e) { /* gone */ } }, 2000);
  }
}

function clientFor(doc, quiet) {
  const compiler = findCompiler(doc && doc.uri);
  if (!compiler) {
    if (!quiet) warnMissing();
    return null;
  }
  let c = clients.get(compiler);
  if (!c) {
    c = new LspClient(compiler);
    clients.set(compiler, c);
  }
  return c;
}

// ------------------------------------------------------------------ conversions

function toRange(r) {
  return new vscode.Range(r.start.line, r.start.character, r.end.line, r.end.character);
}

function toPos(p) {
  return { line: p.line, character: p.character };
}

function docPos(doc, pos) {
  return { textDocument: { uri: doc.uri.toString() }, position: toPos(pos) };
}

async function ask(doc, method, params, token) {
  const c = clientFor(doc, true);
  if (!c) return null;
  await c.ready;
  c.didOpen(doc);
  try {
    return await c.request(method, params, token);
  } catch (e) {
    if (method === "textDocument/rename" || method === "textDocument/prepareRename") throw e;
    return null;
  }
}

function toSymbol(s) {
  const sym = new vscode.DocumentSymbol(s.name, "", Math.max(0, s.kind - 1), toRange(s.range), toRange(s.selectionRange));
  sym.children = (s.children || []).map(toSymbol);
  return sym;
}

// ------------------------------------------------------------------ language features

const providers = {
  hover: {
    async provideHover(doc, pos, token) {
      const h = await ask(doc, "textDocument/hover", docPos(doc, pos), token);
      if (!h) return null;
      const md = new vscode.MarkdownString(typeof h.contents === "string" ? h.contents : h.contents.value);
      return new vscode.Hover(md, h.range ? toRange(h.range) : undefined);
    },
  },
  definition: {
    async provideDefinition(doc, pos, token) {
      const r = await ask(doc, "textDocument/definition", docPos(doc, pos), token);
      if (!r) return null;
      return (Array.isArray(r) ? r : [r]).map((l) => new vscode.Location(vscode.Uri.parse(l.uri), toRange(l.range)));
    },
  },
  references: {
    async provideReferences(doc, pos, ctx, token) {
      const params = Object.assign(docPos(doc, pos), { context: { includeDeclaration: true } });
      const r = await ask(doc, "textDocument/references", params, token);
      return (r || []).map((l) => new vscode.Location(vscode.Uri.parse(l.uri), toRange(l.range)));
    },
  },
  highlight: {
    async provideDocumentHighlights(doc, pos, token) {
      const r = await ask(doc, "textDocument/documentHighlight", docPos(doc, pos), token);
      return (r || []).map((h) => new vscode.DocumentHighlight(toRange(h.range), vscode.DocumentHighlightKind.Text));
    },
  },
  symbols: {
    async provideDocumentSymbols(doc, token) {
      const r = await ask(doc, "textDocument/documentSymbol", { textDocument: { uri: doc.uri.toString() } }, token);
      return (r || []).map(toSymbol);
    },
  },
  completion: {
    async provideCompletionItems(doc, pos, token) {
      const r = await ask(doc, "textDocument/completion", docPos(doc, pos), token);
      if (!r) return [];
      const items = Array.isArray(r) ? r : r.items;
      return items.map((i) => {
        const it = new vscode.CompletionItem(i.label, Math.max(0, (i.kind || 1) - 1));
        if (i.detail) it.detail = i.detail;
        return it;
      });
    },
  },
  signature: {
    async provideSignatureHelp(doc, pos, token) {
      const r = await ask(doc, "textDocument/signatureHelp", docPos(doc, pos), token);
      if (!r || !r.signatures || !r.signatures.length) return null;
      const help = new vscode.SignatureHelp();
      help.signatures = r.signatures.map((s) => {
        const info = new vscode.SignatureInformation(s.label);
        info.parameters = (s.parameters || []).map((p) => new vscode.ParameterInformation(p.label));
        return info;
      });
      help.activeSignature = r.activeSignature || 0;
      help.activeParameter = r.activeParameter || 0;
      return help;
    },
  },
  formatting: {
    async provideDocumentFormattingEdits(doc, options, token) {
      const r = await ask(doc, "textDocument/formatting", { textDocument: { uri: doc.uri.toString() }, options }, token);
      return (r || []).map((e) => vscode.TextEdit.replace(toRange(e.range), e.newText));
    },
  },
  rename: {
    async prepareRename(doc, pos, token) {
      const r = await ask(doc, "textDocument/prepareRename", docPos(doc, pos), token);
      if (!r) throw new Error("Nova: there is no name here that can be renamed");
      return { range: toRange(r.range), placeholder: r.placeholder };
    },
    async provideRenameEdits(doc, pos, newName, token) {
      const r = await ask(doc, "textDocument/rename", Object.assign(docPos(doc, pos), { newName }), token);
      const edit = new vscode.WorkspaceEdit();
      for (const [uri, edits] of Object.entries((r && r.changes) || {})) {
        for (const e of edits) edit.replace(vscode.Uri.parse(uri), toRange(e.range), e.newText);
      }
      return edit;
    },
  },
};

// ------------------------------------------------------------------ status

function setStatus(count, text) {
  if (!statusItem) return;
  if (text) statusItem.text = `$(warning) Nova: ${text}`;
  else if (count === 0) statusItem.text = "$(check) Nova";
  else statusItem.text = `$(error) Nova: ${count} error${count === 1 ? "" : "s"}`;
  statusItem.show();
}

function updateStatus() {
  const ed = vscode.window.activeTextEditor;
  if (!ed || ed.document.languageId !== "nova") return;
  setStatus(diagnostics.get(ed.document.uri) ? diagnostics.get(ed.document.uri).length : 0);
}

// ------------------------------------------------------------------ commands

function quote(p) {
  return /[\s&()]/.test(p) ? `"${p}"` : p;
}

function terminalCommand(args) {
  const py = pythonCommand();
  const exe = /\s/.test(py) ? (process.platform === "win32" ? `& "${py}"` : `"${py}"`) : py;
  return [exe, ...args.map(quote)].join(" ");
}

function getTerminal() {
  let t = vscode.window.terminals.find((x) => x.name === "Nova");
  if (!t) t = vscode.window.createTerminal("Nova");
  return t;
}

async function activeNovaFile() {
  const ed = vscode.window.activeTextEditor;
  if (!ed || ed.document.languageId !== "nova") {
    vscode.window.showInformationMessage("Nova: open a .nv file first.");
    return null;
  }
  if (ed.document.isUntitled) {
    vscode.window.showInformationMessage("Nova: save the file first.");
    return null;
  }
  if (ed.document.isDirty) await ed.document.save();
  const compiler = findCompiler(ed.document.uri);
  if (!compiler) {
    warnedMissing = false;
    warnMissing();
    return null;
  }
  return { file: ed.document.fileName, compiler, doc: ed.document };
}

async function runInTerminal(sub, extra) {
  const f = await activeNovaFile();
  if (!f) return;
  const t = getTerminal();
  t.show(true);
  t.sendText(terminalCommand([f.compiler, sub, f.file, ...(extra || [])]));
}

async function showRust() {
  const f = await activeNovaFile();
  if (!f) return;
  cp.execFile(pythonCommand(), [f.compiler, "emit-rust", f.file],
    { env: Object.assign({}, process.env, { PYTHONIOENCODING: "utf-8", PYTHONUTF8: "1" }), maxBuffer: 64 * 1024 * 1024 },
    async (error, stdout, stderr) => {
      if (error && !stdout) {
        vscode.window.showErrorMessage("Nova: fix the errors first (see Problems).");
        output.appendLine(stderr);
        return;
      }
      const doc = await vscode.workspace.openTextDocument({ language: "rust", content: stdout });
      vscode.window.showTextDocument(doc, { preview: true, viewColumn: vscode.ViewColumn.Beside });
    });
}

async function runTests() {
  const ed = vscode.window.activeTextEditor;
  const compiler = findCompiler(ed ? ed.document.uri : undefined);
  if (!compiler) {
    warnedMissing = false;
    warnMissing();
    return;
  }
  const t = getTerminal();
  t.show(true);
  t.sendText(terminalCommand([path.join(path.dirname(compiler), "tests", "run_tests.py")]));
}

async function newProject() {
  const ed = vscode.window.activeTextEditor;
  const compiler = findCompiler(ed ? ed.document.uri : undefined);
  if (!compiler) {
    warnedMissing = false;
    warnMissing();
    return;
  }
  const name = await vscode.window.showInputBox({
    prompt: "Name of the new Nova project",
    placeHolder: "hello",
    validateInput: (v) => (/^[A-Za-z][A-Za-z0-9_-]*$/.test(v) ? null : "letters, digits, - and _, starting with a letter"),
  });
  if (!name) return;
  const kind = await vscode.window.showQuickPick(["Program", "Library"], { placeHolder: "What kind of project?" });
  if (!kind) return;
  const where = await vscode.window.showOpenDialog({ canSelectFolders: true, canSelectFiles: false, openLabel: "Create it here" });
  if (!where || !where.length) return;
  const args = [compiler, "new", name].concat(kind === "Library" ? ["--lib"] : []);
  cp.execFile(pythonCommand(), args, { cwd: where[0].fsPath }, (error, stdout, stderr) => {
    if (error) {
      vscode.window.showErrorMessage(`Nova: ${(stderr || error.message).trim()}`);
      return;
    }
    vscode.commands.executeCommand("vscode.openFolder", vscode.Uri.file(path.join(where[0].fsPath, name)), true);
  });
}

// ------------------------------------------------------------------ debugging
// F5 in a .nv file (or a launch.json entry with "type": "nova") builds the program with debug
// information (`nova build -g`), then starts it under CodeLLDB or Microsoft's C/C++ debugger.
// The debug information names the .nv files, so breakpoints, stepping and variables work on
// the Nova source. Values print through Nova's helpers (tools/debug in the Nova folder).

function findProjectRoot(file) {
  let dir = path.dirname(file);
  for (let i = 0; i < 12; i++) {
    if (fs.existsSync(path.join(dir, "nova.toml"))) return dir;
    const parent = path.dirname(dir);
    if (parent === dir) break;
    dir = parent;
  }
  return null;
}

function buildForDebug(compiler, program) {
  return new Promise((resolve) => {
    const isDir = fs.existsSync(program) && fs.statSync(program).isDirectory();
    const stem = isDir ? path.basename(program) : path.basename(program, ".nv");
    const tag = require("crypto").createHash("sha1").update(program).digest("hex").slice(0, 10);
    const outDir = path.join(require("os").tmpdir(), "nova-debug", tag);
    fs.mkdirSync(outDir, { recursive: true });
    const exe = path.join(outDir, stem + (process.platform === "win32" ? ".exe" : ""));
    const args = isDir ? [compiler, "build", "-g", "-o", exe] : [compiler, "build", program, "-g", "-o", exe];
    const cwd = isDir ? program : path.dirname(program);
    output.appendLine(`$ nova ${args.slice(1).join(" ")}`);
    vscode.window.withProgress(
      { location: vscode.ProgressLocation.Window, title: `Nova: building ${stem} for debugging` },
      () => new Promise((done) => {
        cp.execFile(pythonCommand(), args, { cwd, maxBuffer: 16 << 20 }, (error, stdout, stderr) => {
          if (stdout) output.append(stdout);
          if (stderr) output.append(stderr);
          done();
          if (error) {
            output.show(true);
            vscode.window.showErrorMessage("Nova: the program didn't build; see the Nova output panel.");
            resolve(null);
          } else {
            resolve(exe);
          }
        });
      })
    );
  });
}

function debugBackend() {
  const want = config().get("debugger") || "auto";
  const has = (id) => !!vscode.extensions.getExtension(id);
  if (want === "lldb" || (want === "auto" && has("vadimcn.vscode-lldb"))) return "lldb";
  if (want === "cppvsdbg" || (want === "auto" && process.platform === "win32" && has("ms-vscode.cpptools"))) return "cppvsdbg";
  if (want === "cppdbg" || (want === "auto" && has("ms-vscode.cpptools"))) return "cppdbg";
  return null;
}

const debugProvider = {
  provideDebugConfigurations() {
    return [{ type: "nova", request: "launch", name: "Debug Nova program", program: "${file}", args: [] }];
  },

  async resolveDebugConfiguration(folder, config) {
    if (!config.type && !config.request && !config.name) {
      const ed = vscode.window.activeTextEditor;
      if (!ed || ed.document.languageId !== "nova") return config;
      config = { type: "nova", request: "launch", name: "Debug Nova program", program: "${file}", args: [] };
    }
    return config;
  },

  async resolveDebugConfigurationWithSubstitutedVariables(folder, config) {
    let program = config.program;
    if (!program) {
      const ed = vscode.window.activeTextEditor;
      program = ed && ed.document.languageId === "nova" ? ed.document.fileName : null;
    }
    if (!program) {
      vscode.window.showErrorMessage('Nova: set "program" to the .nv file (or project folder) to debug.');
      return undefined;
    }
    for (const d of vscode.workspace.textDocuments) {
      if (d.languageId === "nova" && d.isDirty) await d.save();
    }
    const compiler = findCompiler(vscode.Uri.file(program));
    if (!compiler) { warnedMissing = false; warnMissing(); return undefined; }
    const backend = debugBackend();
    if (!backend) {
      const pick = await vscode.window.showErrorMessage(
        "Nova: debugging needs a native debugger extension. CodeLLDB works on Windows, macOS and Linux.",
        "Install CodeLLDB");
      if (pick) vscode.commands.executeCommand("workbench.extensions.installExtension", "vadimcn.vscode-lldb");
      return undefined;
    }
    const root = fs.statSync(program).isDirectory() ? program : findProjectRoot(program);
    const exe = await buildForDebug(compiler, program);
    if (!exe) return undefined;
    const helpers = path.join(path.dirname(compiler), "tools", "debug");
    const cwd = config.cwd || root || path.dirname(program);
    const common = { name: config.name || "Debug Nova program", request: "launch", program: exe,
                     args: config.args || [], cwd, env: config.env };
    if (backend === "lldb") {
      return Object.assign(common, {
        type: "lldb",
        initCommands: [`command script import "${path.join(helpers, "nova_lldb.py")}"`],
        sourceLanguages: ["rust"],
        env: config.env || {},
        stopOnEntry: !!config.stopOnEntry,
      });
    }
    if (backend === "cppvsdbg") {
      return Object.assign(common, { type: "cppvsdbg", environment: [], stopAtEntry: !!config.stopOnEntry,
                                     console: "integratedTerminal" });
    }
    const mi = process.platform === "darwin" ? "lldb" : "gdb";
    return Object.assign(common, {
      type: "cppdbg", MIMode: mi, stopAtEntry: !!config.stopOnEntry, environment: [],
      setupCommands: mi === "gdb"
        ? [{ text: `source ${path.join(helpers, "nova_gdb.py")}`, ignoreFailures: true }]
        : [{ text: `command script import "${path.join(helpers, "nova_lldb.py")}"`, ignoreFailures: true }],
    });
  },
};

async function debugFile() {
  const f = await activeNovaFile();
  if (!f) return;
  vscode.debug.startDebugging(vscode.workspace.getWorkspaceFolder(f.doc.uri),
    { type: "nova", request: "launch", name: "Debug Nova program", program: f.file, args: [] });
}

function restartServers() {
  for (const c of clients.values()) c.stop();
  clients.clear();
  diagnostics.clear();
  warnedMissing = false;
  for (const d of vscode.workspace.textDocuments) {
    const c = clientFor(d, true);
    if (c) c.ready.then(() => c.didOpen(d));
  }
}

// ------------------------------------------------------------------ activation

function activate(context) {
  diagnostics = vscode.languages.createDiagnosticCollection("nova");
  output = vscode.window.createOutputChannel("Nova");
  statusItem = vscode.window.createStatusBarItem(vscode.StatusBarAlignment.Left, 50);
  statusItem.command = "workbench.actions.view.problems";
  const sel = { language: "nova" };

  context.subscriptions.push(
    diagnostics, output, statusItem,
    vscode.languages.registerHoverProvider(sel, providers.hover),
    vscode.languages.registerDefinitionProvider(sel, providers.definition),
    vscode.languages.registerReferenceProvider(sel, providers.references),
    vscode.languages.registerDocumentHighlightProvider(sel, providers.highlight),
    vscode.languages.registerDocumentSymbolProvider(sel, providers.symbols),
    vscode.languages.registerCompletionItemProvider(sel, providers.completion, "."),
    vscode.languages.registerSignatureHelpProvider(sel, providers.signature, "(", ","),
    vscode.languages.registerDocumentFormattingEditProvider(sel, providers.formatting),
    vscode.languages.registerRenameProvider(sel, providers.rename),
    vscode.commands.registerCommand("nova.test", () => runInTerminal("test")),
    vscode.commands.registerCommand("nova.bench", () => runInTerminal("bench")),
    vscode.commands.registerCommand("nova.run", () => runInTerminal("run")),
    vscode.commands.registerCommand("nova.runRelease", () => runInTerminal("run", ["--release"])),
    vscode.commands.registerCommand("nova.build", () => runInTerminal("build", ["--release"])),
    vscode.commands.registerCommand("nova.check", () => {
      const ed = vscode.window.activeTextEditor;
      if (ed) { const c = clientFor(ed.document); if (c) c.notify("textDocument/didSave", { textDocument: { uri: ed.document.uri.toString() } }); }
    }),
    vscode.commands.registerCommand("nova.showRust", showRust),
    vscode.commands.registerCommand("nova.runTests", runTests),
    vscode.commands.registerCommand("nova.newProject", newProject),
    vscode.commands.registerCommand("nova.restartServer", restartServers),
    vscode.commands.registerCommand("nova.debug", debugFile),
    vscode.debug.registerDebugConfigurationProvider("nova", debugProvider),
    vscode.debug.registerDebugConfigurationProvider("nova", debugProvider, vscode.DebugConfigurationProviderTriggerKind.Dynamic),
    vscode.workspace.onDidOpenTextDocument((d) => {
      if (d.languageId !== "nova") return;
      const c = clientFor(d);
      if (c) c.ready.then(() => c.didOpen(d));
    }),
    vscode.workspace.onDidChangeTextDocument((e) => {
      const d = e.document;
      if (d.languageId !== "nova") return;
      const c = clientFor(d, true);
      if (!c || !c.open.has(d.uri.toString())) return;
      c.notify("textDocument/didChange", { textDocument: { uri: d.uri.toString(), version: d.version }, contentChanges: [{ text: d.getText() }] });
    }),
    vscode.workspace.onDidSaveTextDocument((d) => {
      if (d.languageId !== "nova") return;
      const c = clientFor(d, true);
      if (c) c.notify("textDocument/didSave", { textDocument: { uri: d.uri.toString() } });
    }),
    vscode.workspace.onDidCloseTextDocument((d) => {
      diagnostics.delete(d.uri);
      const c = clientFor(d, true);
      if (c && c.open.delete(d.uri.toString())) c.notify("textDocument/didClose", { textDocument: { uri: d.uri.toString() } });
    }),
    vscode.window.onDidChangeActiveTextEditor((ed) => {
      if (ed && ed.document.languageId === "nova") updateStatus();
      else statusItem.hide();
    }),
    vscode.workspace.onDidChangeConfiguration((e) => {
      if (e.affectsConfiguration("nova")) restartServers();
    })
  );
  for (const d of vscode.workspace.textDocuments) {
    if (d.languageId === "nova") {
      const c = clientFor(d);
      if (c) c.ready.then(() => c.didOpen(d));
    }
  }
}

function deactivate() {
  for (const c of clients.values()) c.stop();
}

module.exports = { activate, deactivate, _test: { findCompiler, terminalCommand, LspClient, providers, debugProvider, findProjectRoot } };
