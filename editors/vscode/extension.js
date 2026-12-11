// Nova language support for VS Code.
// Talks to the Nova compiler (`nova check --json --symbols --stdin`) for errors, hover types,
// go-to-definition and the outline, and runs `nova run` / `nova build` in a terminal.
"use strict";

const vscode = require("vscode");
const cp = require("child_process");
const fs = require("fs");
const path = require("path");

const KEYWORDS = [
  "fun", "val", "var", "class", "interface", "enum", "union", "data", "open", "abstract", "override",
  "sealed", "if", "else", "when", "while", "for", "do", "in", "return", "break", "continue", "true",
  "false", "null", "is", "as", "this", "super", "init", "import", "private", "protected", "internal",
  "public", "ref", "mut", "operator", "async", "companion", "until", "downTo", "step", "object",
  "value", "infix", "const", "constructor", "typealias", "consume", "unsafe", "extern", "defer", "deinit",
];
const BUILTINS = [
  "println", "print", "readLine", "panic", "assert", "maxOf", "minOf", "abs", "sqrt", "listOf",
  "mutableListOf", "emptyList", "repeat", "sleep", "cpuCount", "spawn", "taskScope", "parFor",
  "select", "Ok", "Err", "Shared", "Channel", "AtomicInt", "Map", "setOf", "mutableSetOf",
  "emptySet", "mapOf", "mutableMapOf", "emptyMap", "buildString", "with", "compareBy",
  "compareByDescending", "StringBuilder", "Pair", "Triple", "Rc", "Weak", "SharedRw", "AtomicBool",
  "addressOf", "nullPtr", "sizeOf", "alignOf",
];
const TYPES = ["Int", "Float", "Bool", "Char", "String", "Unit", "Any", "List", "Map", "Set", "Pair",
  "Triple", "Result", "Shared", "Channel", "Task", "Thread", "AtomicInt", "IntRange", "StringBuilder", "Rc", "Weak",
  "SharedRw", "AtomicBool", "Ptr", "CStr", "Int8", "Int16", "Int32", "Int64", "UInt8", "UInt16", "UInt32",
  "UInt64", "Float32"];

let diagnostics;
let statusItem;
let output;
const cache = new Map();          // uri -> { version, symbols, outline }
const timers = new Map();
const running = new Map();        // uri -> child process (only the latest check matters)
let warnedMissing = false;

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

// ------------------------------------------------------------------ checking

function scheduleCheck(doc, delay) {
  if (doc.languageId !== "nova") return;
  const key = doc.uri.toString();
  clearTimeout(timers.get(key));
  timers.set(key, setTimeout(() => checkDocument(doc), delay));
}

function checkDocument(doc) {
  const compiler = findCompiler(doc.uri);
  if (!compiler) {
    warnMissing();
    return;
  }
  const key = doc.uri.toString();
  const prev = running.get(key);
  if (prev) prev.kill();
  const version = doc.version;
  const name = path.basename(doc.fileName || "untitled.nv");
  const env = Object.assign({}, process.env, { PYTHONIOENCODING: "utf-8", PYTHONUTF8: "1" });
  let child;
  try {
    child = cp.spawn(pythonCommand(), [compiler, "check", name, "--json", "--symbols", "--stdin"], {
      cwd: path.dirname(compiler),
      env,
      windowsHide: true,
    });
  } catch (e) {
    output.appendLine(`Nova: could not start Python: ${e.message}`);
    return;
  }
  running.set(key, child);
  let out = "";
  let err = "";
  child.stdout.setEncoding("utf8");
  child.stderr.setEncoding("utf8");
  child.stdout.on("data", (d) => (out += d));
  child.stderr.on("data", (d) => (err += d));
  child.on("error", (e) => {
    output.appendLine(`Nova: could not run "${pythonCommand()}": ${e.message}. Set "nova.pythonPath" in the settings.`);
    setStatus(null, "Python not found");
  });
  child.on("close", () => {
    if (running.get(key) === child) running.delete(key);
    if (doc.version !== version) return; // the text changed meanwhile; a newer check is coming
    let result;
    try {
      result = JSON.parse(out);
    } catch (e) {
      if (err.trim()) output.appendLine(err);
      return;
    }
    cache.set(key, { version, symbols: result.symbols || [], outline: result.outline || [] });
    const list = (result.diagnostics || []).map((d) => toDiagnostic(doc, d));
    diagnostics.set(doc.uri, list);
    setStatus(list.length);
  });
  child.stdin.on("error", () => {});
  child.stdin.end(doc.getText(), "utf8");
}

function toDiagnostic(doc, d) {
  const line = Math.max(0, Math.min(d.line - 1, doc.lineCount - 1));
  const col = Math.max(0, d.col - 1);
  const start = new vscode.Position(line, col);
  const word = doc.getWordRangeAtPosition(start);
  const range = word && word.start.isEqual(start) ? word : new vscode.Range(start, start.translate(0, 1));
  let message = d.message;
  for (const n of d.notes || []) message += `\nnote: ${n}`;
  if (d.hint) message += `\nhint: ${d.hint}`;
  const diag = new vscode.Diagnostic(range, message, vscode.DiagnosticSeverity.Error);
  diag.source = "nova";
  return diag;
}

function setStatus(count, text) {
  if (!statusItem) return;
  if (text) {
    statusItem.text = `$(warning) Nova: ${text}`;
  } else if (count === 0) {
    statusItem.text = "$(check) Nova";
  } else {
    statusItem.text = `$(error) Nova: ${count} error${count === 1 ? "" : "s"}`;
  }
  statusItem.show();
}

// ------------------------------------------------------------------ language features

function symbolAt(doc, pos) {
  const c = cache.get(doc.uri.toString());
  if (!c) return null;
  let best = null;
  for (const s of c.symbols) {
    if (s.line - 1 !== pos.line) continue;
    const start = s.col - 1;
    if (pos.character >= start && pos.character < start + s.len) {
      if (!best || s.len < best.len) best = s;
    }
  }
  return best;
}

const hoverProvider = {
  provideHover(doc, pos) {
    const s = symbolAt(doc, pos);
    if (!s || !s.hover) return null;
    const md = new vscode.MarkdownString();
    md.appendCodeblock(s.hover, "nova");
    return new vscode.Hover(md);
  },
};

const definitionProvider = {
  provideDefinition(doc, pos) {
    const s = symbolAt(doc, pos);
    if (!s || !s.def) return null;
    return new vscode.Location(doc.uri, new vscode.Position(s.def.line - 1, Math.max(0, s.def.col - 1)));
  },
};

const KIND = {
  function: vscode.SymbolKind.Function,
  method: vscode.SymbolKind.Method,
  property: vscode.SymbolKind.Property,
  class: vscode.SymbolKind.Class,
  interface: vscode.SymbolKind.Interface,
  enum: vscode.SymbolKind.Enum,
  union: vscode.SymbolKind.Enum,
  constant: vscode.SymbolKind.Constant,
};

const symbolProvider = {
  provideDocumentSymbols(doc) {
    const c = cache.get(doc.uri.toString());
    if (!c) return [];
    const make = (o) => {
      const p = new vscode.Position(Math.max(0, o.line - 1), Math.max(0, o.col - 1));
      const r = new vscode.Range(p, p);
      const sym = new vscode.DocumentSymbol(o.name, o.kind, KIND[o.kind] || vscode.SymbolKind.Variable, r, r);
      sym.children = (o.children || []).map(make);
      return sym;
    };
    return c.outline.map(make);
  },
};

const completionProvider = {
  provideCompletionItems(doc) {
    const items = [];
    const seen = new Set();
    const add = (label, kind, detail) => {
      if (seen.has(label)) return;
      seen.add(label);
      const it = new vscode.CompletionItem(label, kind);
      if (detail) it.detail = detail;
      items.push(it);
    };
    for (const k of KEYWORDS) add(k, vscode.CompletionItemKind.Keyword);
    for (const b of BUILTINS) add(b, vscode.CompletionItemKind.Function, "built-in");
    for (const t of TYPES) add(t, vscode.CompletionItemKind.Class, "built-in type");
    const c = cache.get(doc.uri.toString());
    if (c) {
      const walk = (list) => {
        for (const o of list) {
          add(o.name, KIND[o.kind] === vscode.SymbolKind.Class ? vscode.CompletionItemKind.Class
            : o.kind === "property" ? vscode.CompletionItemKind.Property : vscode.CompletionItemKind.Function);
          walk(o.children || []);
        }
      };
      walk(c.outline);
      for (const s of c.symbols) {
        const m = /^(?:val|var) (\w+):/.exec(s.hover || "");
        if (m) add(m[1], vscode.CompletionItemKind.Variable, s.hover);
      }
    }
    return items;
  },
};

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

// ------------------------------------------------------------------ activation

function activate(context) {
  diagnostics = vscode.languages.createDiagnosticCollection("nova");
  output = vscode.window.createOutputChannel("Nova");
  statusItem = vscode.window.createStatusBarItem(vscode.StatusBarAlignment.Left, 50);
  statusItem.command = "workbench.actions.view.problems";
  const sel = { language: "nova" };

  context.subscriptions.push(
    diagnostics, output, statusItem,
    vscode.languages.registerHoverProvider(sel, hoverProvider),
    vscode.languages.registerDefinitionProvider(sel, definitionProvider),
    vscode.languages.registerDocumentSymbolProvider(sel, symbolProvider),
    vscode.languages.registerCompletionItemProvider(sel, completionProvider),
    vscode.commands.registerCommand("nova.run", () => runInTerminal("run")),
    vscode.commands.registerCommand("nova.runRelease", () => runInTerminal("run", ["--release"])),
    vscode.commands.registerCommand("nova.build", () => runInTerminal("build", ["--release"])),
    vscode.commands.registerCommand("nova.check", () => {
      const ed = vscode.window.activeTextEditor;
      if (ed) checkDocument(ed.document);
    }),
    vscode.commands.registerCommand("nova.showRust", showRust),
    vscode.commands.registerCommand("nova.runTests", runTests),
    vscode.workspace.onDidOpenTextDocument((d) => scheduleCheck(d, 0)),
    vscode.workspace.onDidSaveTextDocument((d) => scheduleCheck(d, 0)),
    vscode.workspace.onDidChangeTextDocument((e) => {
      if (config().get("checkWhileTyping")) scheduleCheck(e.document, 500);
    }),
    vscode.workspace.onDidCloseTextDocument((d) => {
      diagnostics.delete(d.uri);
      cache.delete(d.uri.toString());
    }),
    vscode.window.onDidChangeActiveTextEditor((ed) => {
      if (ed && ed.document.languageId === "nova") statusItem.show();
      else statusItem.hide();
    }),
    vscode.workspace.onDidChangeConfiguration((e) => {
      if (e.affectsConfiguration("nova")) {
        warnedMissing = false;
        vscode.workspace.textDocuments.forEach((d) => scheduleCheck(d, 0));
      }
    })
  );
  vscode.workspace.textDocuments.forEach((d) => scheduleCheck(d, 0));
}

function deactivate() {
  for (const c of running.values()) c.kill();
}

module.exports = { activate, deactivate, _test: { findCompiler, terminalCommand, toDiagnostic } };
