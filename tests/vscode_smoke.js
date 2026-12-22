// Smoke test for the VS Code extension: loads editors/vscode/extension.js with a stand-in for the
// `vscode` module, lets it start the real Nova language server, and calls its providers.
// Run by tests/run_tests.py when Node.js is installed:  node tests/vscode_smoke.js
"use strict";
const Module = require("module");
const path = require("path");
const fs = require("fs");

const ROOT = path.dirname(__dirname);
const SAMPLE = path.join(__dirname, "lsp");

class Position { constructor(line, character) { this.line = line; this.character = character; } }
class Range {
  constructor(a, b, c, d) {
    if (a instanceof Position) { this.start = a; this.end = b; } else { this.start = new Position(a, b); this.end = new Position(c, d); }
  }
}
class Uri {
  constructor(p) { this.fsPath = p; this.scheme = "file"; }
  toString() { return "file://" + (this.fsPath.startsWith("/") ? "" : "/") + this.fsPath.replace(/\\/g, "/"); }
  static file(p) { return new Uri(p); }
  static parse(s) { let p = decodeURIComponent(s.replace(/^file:\/\//, "")); if (/^\/[A-Za-z]:/.test(p)) p = p.slice(1); return new Uri(p); }
}
const registered = {};
const diags = new Map();
const mainPath = path.join(SAMPLE, "main.nv");
const text = fs.readFileSync(mainPath, "utf8");
const doc = {
  uri: Uri.file(mainPath), languageId: "nova", version: 1, fileName: mainPath, isUntitled: false, isDirty: false,
  getText() { return text; },
};
const noop = () => ({ dispose() {} });
const vscode = {
  Position, Range, Uri,
  Location: class { constructor(uri, range) { this.uri = uri; this.range = range; } },
  Hover: class { constructor(contents, range) { this.contents = contents; this.range = range; } },
  MarkdownString: class { constructor(v) { this.value = v; } },
  Diagnostic: class { constructor(range, message, severity) { this.range = range; this.message = message; this.severity = severity; } },
  DiagnosticSeverity: { Error: 0 },
  DocumentSymbol: class { constructor(name, detail, kind, range, sel) { Object.assign(this, { name, detail, kind, range, sel, children: [] }); } },
  CompletionItem: class { constructor(label, kind) { this.label = label; this.kind = kind; } },
  SignatureHelp: class {}, SignatureInformation: class { constructor(label) { this.label = label; } },
  ParameterInformation: class { constructor(label) { this.label = label; } },
  TextEdit: { replace: (range, newText) => ({ range, newText }) },
  WorkspaceEdit: class { constructor() { this.edits = []; } replace(uri, range, newText) { this.edits.push({ uri, range, newText }); } },
  DocumentHighlight: class { constructor(range, kind) { this.range = range; this.kind = kind; } },
  DocumentHighlightKind: { Text: 0 },
  StatusBarAlignment: { Left: 1 },
  ViewColumn: { Beside: 2 },
  languages: new Proxy({}, {
    get: (_, name) => name === "createDiagnosticCollection"
      ? () => ({ set: (u, l) => diags.set(u.toString(), l), get: (u) => diags.get(u.toString()), delete: (u) => diags.delete(u.toString()), clear: () => diags.clear(), dispose() {} })
      : (sel, provider) => { registered[name] = provider; return { dispose() {} }; },
  }),
  window: {
    createOutputChannel: () => ({ append: (s) => process.stderr.write(s), appendLine: (s) => process.stderr.write(s + "\n"), dispose() {} }),
    createStatusBarItem: () => ({ show() {}, hide() {}, dispose() {} }),
    activeTextEditor: { document: doc },
    showWarningMessage: (m) => { console.log("warning: " + m); return Promise.resolve(); },
    showInformationMessage: () => Promise.resolve(), showErrorMessage: () => Promise.resolve(),
    onDidChangeActiveTextEditor: noop, terminals: [],
  },
  workspace: {
    getConfiguration: () => ({ get: (k) => (k === "compilerPath" ? path.join(ROOT, "nova") : (k === "checkWhileTyping" ? true : "")) }),
    textDocuments: [doc], workspaceFolders: [],
    onDidOpenTextDocument: noop, onDidChangeTextDocument: noop, onDidSaveTextDocument: noop,
    onDidCloseTextDocument: noop, onDidChangeConfiguration: noop,
  },
  commands: { registerCommand: noop, executeCommand: () => Promise.resolve() },
  debug: { registerDebugConfigurationProvider: noop, startDebugging: () => Promise.resolve(true) },
  DebugConfigurationProviderTriggerKind: { Initial: 1, Dynamic: 2 },
  ProgressLocation: { Window: 10 },
  extensions: { getExtension: (id) => (id === "vadimcn.vscode-lldb" ? { id } : undefined) },
};
vscode.window.withProgress = (opts, task) => task();
const load = Module._load;
Module._load = function (req, ...rest) { return req === "vscode" ? vscode : load.call(this, req, ...rest); };
const ext = require(path.join(ROOT, "editors", "vscode", "extension.js"));

const token = { onCancellationRequested() {} };
let failed = 0;
function expect(what, cond) { console.log((cond ? "  ok    " : "  FAIL  ") + what); if (!cond) failed++; }
async function waitFor(fn, ms) { const t0 = Date.now(); while (Date.now() - t0 < ms) { const v = fn(); if (v) return v; await new Promise((r) => setTimeout(r, 50)); } return null; }

(async () => {
  ext.activate({ subscriptions: [] });
  const d = await waitFor(() => diags.get(doc.uri.toString()), 60000);
  expect("errors arrive from the language server", d && d.length === 1 && /undefinedName/.test(d[0].message));
  const h = await registered.registerHoverProvider.provideHover(doc, new Position(4, 9), token);
  expect("hover shows the type", h && /val total: Int/.test(h.contents.value));
  const def = await registered.registerDefinitionProvider.provideDefinition(doc, new Position(3, 13), token);
  expect("go to definition opens shapes.nv", def && def[0].uri.fsPath.endsWith("shapes.nv") && def[0].range.start.line === 2);
  const syms = await registered.registerDocumentSymbolProvider.provideDocumentSymbols(doc, token);
  expect("outline", syms && syms.map((s) => s.name).join() === "main");
  const comp = await registered.registerCompletionItemProvider.provideCompletionItems(doc, new Position(5, 4), token);
  expect("completion", comp && comp.some((c) => c.label === "println"));
  const refs = await registered.registerReferenceProvider.provideReferences(doc, new Position(3, 8), {}, token);
  expect("references", refs && refs.length === 2);
  const ren = await registered.registerRenameProvider.provideRenameEdits(doc, new Position(4, 9), "sum", token);
  expect("rename", ren && ren.edits.length === 2);
  const fmt = await registered.registerDocumentFormattingEditProvider.provideDocumentFormattingEdits(doc, {}, token);
  expect("formatting (already formatted: no edits)", Array.isArray(fmt) && fmt.length === 0);
  // F5: builds with debug information, then hands over to CodeLLDB with Nova's value printers
  const os = require("os");
  const dbgDir = fs.mkdtempSync(path.join(os.tmpdir(), "nova-dbg-"));
  const prog = path.join(dbgDir, "hello.nv");
  fs.writeFileSync(prog, 'fun main() {\n    val who = "debugger"\n    println("hi $who")\n}\n');
  const dp = ext._test.debugProvider;
  const first = await dp.resolveDebugConfiguration(undefined, {});
  expect("F5 with no launch.json debugs the open .nv file", first && first.type === "nova" && first.program === "${file}");
  const cfg = await dp.resolveDebugConfigurationWithSubstitutedVariables(undefined,
    { type: "nova", request: "launch", name: "t", program: prog, args: ["x"] });
  expect("debug build made and handed to CodeLLDB", cfg && cfg.type === "lldb" && fs.existsSync(cfg.program) &&
    cfg.args[0] === "x" && /nova_lldb\.py/.test(cfg.initCommands[0]));
  ext.deactivate();
  setTimeout(() => process.exit(failed ? 1 : 0), 500);
})().catch((e) => { console.log("  FAIL  " + e.stack); process.exit(1); });
