"""`nova lsp`: the Nova language server (Language Server Protocol over stdin/stdout).

Any editor with LSP support can use it: VS Code (the Nova extension), Neovim, Helix, Zed,
Sublime Text, Emacs, JetBrains IDEs (through an LSP plugin), Visual Studio (through an LSP
extension). It offers:

  errors as you type          hover (types and signatures)      go to definition (across files)
  completion (also after .)   signature help                     find references, highlight
  rename (local names, and names a file keeps to itself)        outline     formatting (nova fmt)

It is written with Python's standard library only, like the compiler. The compiler runs in this
process, so the standard library is parsed once rather than on every keystroke.
"""
import json
import os
import queue
import re
import sys
import threading
import time
import traceback
from urllib.parse import quote, unquote, urlparse

from . import targets as T
from .checker import Checker
from .diagnostics import NovaError, NovaErrors, register_source
from .modules import load as load_modules
from .symbols import collect, outline

KEYWORDS = [
    "fun", "val", "var", "class", "interface", "enum", "union", "data", "open", "abstract", "override",
    "sealed", "if", "else", "when", "while", "for", "do", "in", "return", "break", "continue", "true",
    "false", "null", "is", "as", "this", "super", "init", "import", "private", "protected", "internal",
    "public", "ref", "mut", "operator", "async", "await", "companion", "until", "downTo", "step", "object",
    "value", "infix", "const", "constructor", "typealias", "consume", "unsafe", "extern", "defer", "deinit",
    "lateinit", "inner", "out", "shared", "weak",
]
BUILTINS = {
    "println": "fun println(value: Any)", "print": "fun print(value: Any)", "readLine": "fun readLine(): String?",
    "panic": "fun panic(message: String): Nothing", "assert": "fun assert(condition: Bool, message: String)",
    "maxOf": "fun maxOf(a: T, b: T): T", "minOf": "fun minOf(a: T, b: T): T", "abs": "fun abs(x: Int): Int",
    "sqrt": "fun sqrt(x: Float): Float", "listOf": "fun listOf(vararg items: T): List<T>",
    "mutableListOf": "fun mutableListOf(vararg items: T): MutableList<T>", "emptyList": "fun emptyList(): List<T>",
    "repeat": "fun repeat(times: Int, action: (Int) -> Unit)", "sleep": "fun sleep(millis: Int)",
    "cpuCount": "fun cpuCount(): Int", "spawn": "fun spawn(body: () -> T): Thread<T>",
    "taskScope": "fun taskScope(body: (TaskScope) -> T): T", "parFor": "fun parFor(range: IntRange, body: (Int) -> Unit)",
    "select": "select { ... }", "Ok": "Ok(value)", "Err": "Err(error)", "setOf": "fun setOf(vararg items: T): Set<T>",
    "mutableSetOf": "fun mutableSetOf(vararg items: T): MutableSet<T>", "mapOf": "fun mapOf(vararg pairs: Pair<K, V>): Map<K, V>",
    "mutableMapOf": "fun mutableMapOf(vararg pairs: Pair<K, V>): MutableMap<K, V>", "emptyMap": "fun emptyMap(): Map<K, V>",
    "buildString": "fun buildString(body: StringBuilder.() -> Unit): String", "with": "fun with(value: T, body: T.() -> R): R",
    "compareBy": "fun compareBy(key: (T) -> R): Comparator<T>", "assertEq": "fun assertEq(actual: T, expected: T)",
    "assertTrue": "fun assertTrue(condition: Bool)", "assertFails": "fun assertFails(body: () -> Unit): String",
}
TYPES = ["Int", "Float", "Bool", "Char", "String", "Unit", "Any", "List", "MutableList", "Map", "MutableMap", "Set",
         "MutableSet", "Pair", "Triple", "Result", "Shared", "Channel", "Task", "Thread", "AtomicInt", "IntRange",
         "StringBuilder", "Rc", "Weak", "SharedRw", "AtomicBool", "Ptr", "CStr", "Int8", "Int16", "Int32", "Int64",
         "UInt8", "UInt16", "UInt32", "UInt64", "Float32", "Array"]
# methods and properties the compiler builds in (they aren't declared in stdlib/*.nv)
_COLLECTION = ["size", "isEmpty()", "isNotEmpty()", "contains(x)", "indexOf(x)", "first()", "last()", "firstOrNull()",
               "lastOrNull()", "getOrNull(i)", "map { }", "mapIndexed { }", "mapNotNull { }", "filter { }",
               "filterNot { }", "forEach { }", "forEachIndexed { }", "any { }", "all { }", "none { }", "count { }",
               "find { }", "sumOf { }", "sum()", "maxOrNull()", "minOrNull()", "maxByOrNull { }", "minByOrNull { }",
               "sorted()", "sortedBy { }", "sortedDescending()", "sortedWith(c)", "reversed()", "distinct()",
               "take(n)", "drop(n)", "takeWhile { }", "dropWhile { }", "chunked(n)", "windowed(n)", "zip(other)",
               "joinToString(sep)", "groupBy { }", "associateBy { }", "associateWith { }", "partition { }",
               "flatMap { }", "flatten()", "fold(init) { }", "reduce { }", "toList()", "toMutableList()", "toSet()",
               "toMutableSet()", "indices", "lastIndex", "asSequence()", "asFlow()", "slice(range)", "copy()"]
_MUTABLE = ["add(x)", "addAll(xs)", "insert(i, x)", "remove(x)", "removeAt(i)", "removeLast()", "removeIf { }",
            "removeAll { }", "retainAll { }", "clear()", "sort()", "sortBy { }", "sortWith(c)", "shuffle()", "swap(i, j)"]
BUILTIN_MEMBERS = {
    "String": ["length", "isEmpty()", "isNotEmpty()", "isBlank()", "substring(start, end)", "contains(s)",
               "startsWith(s)", "endsWith(s)", "indexOf(s)", "lastIndexOf(s)", "split(sep)", "lines()", "trim()",
               "trimStart()", "trimEnd()", "uppercase()", "lowercase()", "replace(old, new)", "repeat(n)",
               "padStart(n)", "padEnd(n)", "toInt()", "toIntOrNull()", "toFloat()", "toFloatOrNull()", "chars()",
               "reversed()", "first()", "last()", "take(n)", "drop(n)", "toBytes()", "format(args)", "matches(re)",
               "removePrefix(s)", "removeSuffix(s)", "equals(s, ignoreCase)", "compareTo(s)", "toString()"],
    "List": _COLLECTION,
    "MutableList": _COLLECTION + _MUTABLE,
    "Set": _COLLECTION + ["union(other)", "intersect(other)", "subtract(other)"],
    "MutableSet": _COLLECTION + ["add(x)", "remove(x)", "addAll(xs)", "clear()", "union(other)", "intersect(other)"],
    "Map": ["size", "isEmpty()", "keys", "values", "entries", "get(key)", "getOrDefault(key, value)", "containsKey(key)",
            "containsValue(v)", "forEach { k, v -> }", "map { }", "filter { }", "mapValues { }", "mapKeys { }",
            "toList()", "toMutableMap()", "copy()"],
    "MutableMap": ["put(key, value)", "remove(key)", "getOrPut(key) { }", "putAll(other)", "clear()"],
    "Int": ["toFloat()", "toString()", "toChar()", "coerceIn(lo, hi)", "coerceAtLeast(n)", "coerceAtMost(n)",
            "pow(n)", "abs()", "until(n)", "downTo(n)", "toInt8()", "toInt16()", "toInt32()", "toUInt8()"],
    "Float": ["toInt()", "roundToInt()", "toString()", "abs()", "sqrt()", "floor()", "ceil()", "round()", "pow(x)",
              "isNaN()", "isInfinite()", "coerceIn(lo, hi)"],
    "Char": ["code", "isDigit()", "isLetter()", "isWhitespace()", "isUpperCase()", "isLowerCase()",
             "uppercaseChar()", "lowercaseChar()", "digitToInt()", "toString()"],
    "Bool": ["not()", "toString()"],
    "StringBuilder": ["append(x)", "appendLine(x)", "length", "clear()", "toString()", "insert(i, s)"],
}
BUILTIN_MEMBERS["MutableMap"] = BUILTIN_MEMBERS["Map"] + BUILTIN_MEMBERS["MutableMap"]

# LSP constants
CK = {"method": 2, "function": 3, "field": 5, "variable": 6, "class": 7, "interface": 8, "module": 9, "property": 10,
      "enum": 13, "keyword": 14, "enum_member": 20, "constant": 21}
SK = {"function": 12, "method": 6, "property": 7, "class": 5, "interface": 11, "enum": 10, "union": 10, "constant": 14}


# ---------------------------------------------------------------- paths and positions

def uri_to_path(uri):
    u = urlparse(uri)
    p = unquote(u.path)
    if os.name == "nt" and re.match(r"^/[A-Za-z]:", p):
        p = p[1:]
    if u.netloc and u.netloc != "localhost":           # \\server\share
        p = "//" + u.netloc + p
    return os.path.normpath(p)


def path_to_uri(path):
    p = os.path.abspath(path).replace("\\", "/")
    if not p.startswith("/"):
        p = "/" + p
    return "file://" + quote(p, safe="/:")


def _utf16_len(s):
    return sum(2 if ord(c) > 0xFFFF else 1 for c in s)


def to_lsp_char(line_text, col1):
    """Nova column (1-based, in characters) -> LSP character (0-based, in UTF-16 units)."""
    return _utf16_len(line_text[:max(0, col1 - 1)])


def from_lsp_char(line_text, ch):
    """LSP character (UTF-16 units) -> index into the Python string."""
    units = 0
    for i, c in enumerate(line_text):
        if units >= ch:
            return i
        units += 2 if ord(c) > 0xFFFF else 1
    return len(line_text)


IDENT = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")


def word_at(line_text, idx):
    for m in IDENT.finditer(line_text):
        if m.start() <= idx <= m.end():
            return m.group(0), m.start(), m.end()
    return None, idx, idx


def base_type(text):
    """'ref MutableList<Point>?' -> 'MutableList'"""
    t = re.sub(r"^(mut\s+)?ref\s+", "", text.strip())
    m = re.match(r"[A-Za-z_][A-Za-z0-9_.]*", t)
    return m.group(0).split(".")[-1] if m else None


def split_params(sig):
    """'fun f(a: Int, b: List<Pair<A, B>>): R' -> ['a: Int', 'b: List<Pair<A, B>>']"""
    i = sig.find("(")
    if i < 0:
        return []
    depth, cur, out = 0, "", []
    for c in sig[i + 1:]:
        if c in "(<[{":
            depth += 1
        elif c in ")>]}":
            if depth == 0:
                break
            depth -= 1
        if c == "," and depth == 0:
            out.append(cur.strip())
            cur = ""
            continue
        cur += c
    if cur.strip():
        out.append(cur.strip())
    return out


# ---------------------------------------------------------------- documents and analysis

class Doc:
    def __init__(self, uri, text, version):
        self.uri = uri
        self.path = uri_to_path(uri) if uri.startswith("file:") else os.path.abspath(os.path.basename(uri) or "untitled.nv")
        self.text = text
        self.version = version
        self.result = None           # Analysis of the latest text
        self.good = None             # the latest Analysis that has symbols

    @property
    def lines(self):
        return self.text.split("\n")


class Analysis:
    def __init__(self):
        self.errors = []
        self.symbols = []            # this file's symbols
        self.all_symbols = []
        self.outline = []            # this file's declarations
        self.all_outline = []
        self.files = {}              # error/symbol file name -> absolute path
        self.checker = None


def run_mode_for(path):
    """How to check a file: a test file, a module (no main needed), or the program."""
    from .project import find_project
    if path.endswith("_test.nv"):
        return "test"
    try:
        proj = find_project(os.path.dirname(path))
    except NovaError:
        proj = None
    if proj is not None:
        if proj.main and os.path.normcase(os.path.abspath(os.path.join(proj.root, proj.main))) == os.path.normcase(path):
            return None
        return "module"
    from .driver import imported_elsewhere
    return "module" if imported_elsewhere(path) else None


def analyze(path, text):
    a = Analysis()
    name = os.path.basename(path)
    a.files[name] = path
    register_source(name, text)
    checker = None
    try:
        prog, mm = load_modules(path, text)
        if mm is not None:
            for f, m in mm.file_module.items():
                a.files[f] = m.path
        checker = Checker(prog)
        checker.editor = True
        checker.target = T.host()
        checker.run_mode = run_mode_for(path)
        checker.run()
    except NovaErrors as es:
        a.errors = list(es.errors)
    except NovaError as e:
        a.errors = [e]
    except RecursionError:
        a.errors = [NovaError("internal compiler error: the code is nested too deeply to check")]
    except Exception as ex:              # never take the editor down
        a.errors = [NovaError(f"internal compiler error: {ex}")]
    a.checker = checker
    if checker is not None:
        try:
            a.all_symbols = collect(checker)
            a.all_outline = outline(checker)
        except Exception:
            pass
    _add_declared_names(a, path, text)
    a.symbols = [s for s in a.all_symbols if s.get("file") == name]
    a.outline = [o for o in a.all_outline if o.get("file") == name]
    return a


DECL_KEYWORDS = {"val", "var", "fun", "class", "interface", "enum", "object", "union"}


def _add_declared_names(a, path, text):
    """The compiler records a declaration at its keyword (`val`, `fun`, `class`); editors need the
    name after it too, so hover, references and rename work on the declared name."""
    sources = {}

    def lines_of(file):
        if file not in sources:
            p = a.files.get(file)
            try:
                src = text if p and os.path.normcase(p) == os.path.normcase(path) else open(p, encoding="utf-8").read()
            except (OSError, TypeError):
                src = ""
            sources[file] = src.split("\n")
        return sources[file]

    extra = []
    for s in a.all_symbols:
        lines = lines_of(s.get("file"))
        if not (0 < s["line"] <= len(lines)):
            continue
        t = lines[s["line"] - 1]
        kw = t[s["col"] - 1:s["col"] - 1 + s["len"]]
        if kw not in DECL_KEYWORDS:
            continue
        hover = s.get("hover") or ""
        name = None
        if kw in ("val", "var"):
            m = re.match(r"^(?:val|var) (?:\w+\.)?(\w+):", hover)
            name = m.group(1) if m else None
        elif kw == "fun":
            m = re.search(r"fun (?:[\w<>, ]+\.)?(\w+)\(", hover)
            name = m.group(1) if m else None
        else:
            m = re.search(r"(?:class|interface|enum class|object|union) (\w+)", hover)
            name = m.group(1) if m else None
        if not name:
            continue
        m = re.compile(r"\b" + re.escape(name) + r"\b").search(t, s["col"] - 1 + len(kw))
        if m:
            extra.append(dict(s, col=m.start() + 1, len=len(name),
                              **({} if s.get("def") else {"def": {"line": s["line"], "col": s["col"], "file": s.get("file")}})))
    a.all_symbols += extra


# ---------------------------------------------------------------- the server

class Server:
    def __init__(self, inp, out):
        self.inp = inp
        self.out = out
        self.docs = {}
        self.due = {}                # uri -> time to check
        self.queue = queue.Queue()
        self.index = None
        self.running = True
        self.shutdown_requested = False
        self.delay = 0.35
        self.check_while_typing = True

    # ---- transport
    def send(self, msg):
        body = json.dumps(msg, ensure_ascii=False).encode("utf-8")
        self.out.write(b"Content-Length: %d\r\n\r\n" % len(body) + body)
        self.out.flush()

    def reply(self, mid, result=None, error=None):
        msg = {"jsonrpc": "2.0", "id": mid}
        if error is not None:
            msg["error"] = error
        else:
            msg["result"] = result
        self.send(msg)

    def notify(self, method, params):
        self.send({"jsonrpc": "2.0", "method": method, "params": params})

    def reader(self):
        try:
            while True:
                length = None
                while True:
                    line = self.inp.readline()
                    if not line:
                        self.queue.put(None)
                        return
                    line = line.decode("ascii", "replace").strip()
                    if not line:
                        break
                    k, _, v = line.partition(":")
                    if k.strip().lower() == "content-length":
                        length = int(v.strip())
                if length is None:
                    continue
                body = self.inp.read(length)
                try:
                    self.queue.put(json.loads(body.decode("utf-8")))
                except ValueError:
                    pass
        except Exception:
            self.queue.put(None)

    def serve(self):
        threading.Thread(target=self.reader, daemon=True).start()
        while self.running:
            timeout = None
            if self.due:
                timeout = max(0.0, min(self.due.values()) - time.monotonic())
            try:
                msg = self.queue.get(timeout=timeout)
            except queue.Empty:
                msg = "tick"
            if msg is None:
                break
            if msg != "tick":
                self.dispatch(msg)
            now = time.monotonic()
            for uri in [u for u, t in self.due.items() if t <= now]:
                if not self.queue.empty():
                    break                # more edits are coming: answer them first
                del self.due[uri]
                self.check(uri)
        return 0 if self.shutdown_requested else 1

    def dispatch(self, msg):
        method = msg.get("method")
        mid = msg.get("id")
        params = msg.get("params") or {}
        if method is None:
            return                       # a response to something we sent
        handler = getattr(self, "on_" + method.replace("/", "_").replace("$", "S"), None)
        if handler is None:
            if mid is not None:
                self.reply(mid, error={"code": -32601, "message": f"unsupported method {method}"})
            return
        try:
            result = handler(params)
            if mid is not None:
                self.reply(mid, result)
        except _UserError as ex:             # e.g. a rename that can't be done: tell the user why
            if mid is not None:
                self.reply(mid, error={"code": -32803, "message": str(ex)})
        except Exception as ex:
            sys.stderr.write(traceback.format_exc())
            if mid is not None:
                self.reply(mid, error={"code": -32603, "message": f"nova lsp: {ex}"})

    # ---- lifecycle
    def on_initialize(self, p):
        opts = p.get("initializationOptions") or {}
        self.check_while_typing = opts.get("checkWhileTyping", True) is not False
        return {
            "capabilities": {
                "textDocumentSync": {"openClose": True, "change": 1, "save": {"includeText": False}},
                "hoverProvider": True,
                "definitionProvider": True,
                "referencesProvider": True,
                "documentHighlightProvider": True,
                "documentSymbolProvider": True,
                "documentFormattingProvider": True,
                "renameProvider": {"prepareProvider": True},
                "completionProvider": {"triggerCharacters": ["."]},
                "signatureHelpProvider": {"triggerCharacters": ["(", ","]},
            },
            "serverInfo": {"name": "nova", "version": _version()},
        }

    def on_initialized(self, p):
        return None

    def on_shutdown(self, p):
        self.shutdown_requested = True
        return None

    def on_exit(self, p):
        self.running = False

    def on_Scancel_request(self, p):
        return None

    def on_workspace_didChangeConfiguration(self, p):
        return None

    def on_workspace_didChangeWatchedFiles(self, p):
        for uri in self.docs:                 # another file changed: re-check open files
            self.due[uri] = time.monotonic() + self.delay

    # ---- documents
    def on_textDocument_didOpen(self, p):
        td = p["textDocument"]
        self.docs[td["uri"]] = Doc(td["uri"], td.get("text", ""), td.get("version", 0))
        self.check(td["uri"])

    def on_textDocument_didChange(self, p):
        uri = p["textDocument"]["uri"]
        doc = self.docs.get(uri)
        if doc is None:
            return
        for ch in p.get("contentChanges", []):
            if "range" in ch:
                doc.text = _apply_edit(doc.text, ch["range"], ch["text"])
            else:
                doc.text = ch["text"]
        doc.version = p["textDocument"].get("version", doc.version)
        if self.check_while_typing:
            self.due[uri] = time.monotonic() + self.delay
        else:
            doc.stale = True

    def on_textDocument_didSave(self, p):
        uri = p["textDocument"]["uri"]
        if uri in self.docs:
            self.due.pop(uri, None)
            self.check(uri)
            for other in self.docs:           # files that import this one may change too
                if other != uri:
                    self.due[other] = time.monotonic() + self.delay

    def on_textDocument_didClose(self, p):
        uri = p["textDocument"]["uri"]
        self.docs.pop(uri, None)
        self.due.pop(uri, None)
        self.notify("textDocument/publishDiagnostics", {"uri": uri, "diagnostics": []})

    def check(self, uri):
        doc = self.docs.get(uri)
        if doc is None:
            return
        a = analyze(doc.path, doc.text)
        doc.result = a
        if a.symbols or a.outline or doc.good is None:
            doc.good = a
        name = os.path.basename(doc.path)
        lines = doc.lines
        diags = []
        for e in a.errors:
            if e.message == "the program has no `fun main()`" and run_mode_for(doc.path) != None:
                continue
            here = e.loc is None or e.loc.file == name or str(e.loc.file).startswith("<")
            line = (e.loc.line if e.loc and here else 1) - 1
            col = (e.loc.col if e.loc and here else 1) - 1
            line = max(0, min(line, len(lines) - 1))
            text = lines[line] if lines else ""
            w, s, end = word_at(text, col)
            if w is None or s != col:
                end = min(len(text), col + 1) if col < len(text) else col
            message = e.message if here else f"in {e.loc.file}:{e.loc.line}: {e.message}"
            for _, n in e.notes:
                message += f"\nnote: {n}"
            if e.hint:
                message += f"\nhint: {e.hint}"
            diags.append({"range": {"start": {"line": line, "character": to_lsp_char(text, col + 1)},
                                    "end": {"line": line, "character": to_lsp_char(text, end + 1)}},
                          "severity": 1, "source": "nova", "message": message})
        self.notify("textDocument/publishDiagnostics", {"uri": uri, "version": doc.version, "diagnostics": diags})

    def _doc_pos(self, p):
        doc = self.docs.get(p["textDocument"]["uri"])
        if doc is None:
            return None, None, None, None
        if p["textDocument"]["uri"] in self.due or getattr(doc, "stale", False):   # answer about the text as it is now
            self.due.pop(p["textDocument"]["uri"], None)
            doc.stale = False
            self.check(p["textDocument"]["uri"])
        pos = p.get("position", {"line": 0, "character": 0})
        lines = doc.lines
        ln = min(pos["line"], len(lines) - 1) if lines else 0
        text = lines[ln] if lines else ""
        return doc, ln, from_lsp_char(text, pos["character"]), text

    def _symbol_at(self, doc, ln, idx):
        a = doc.good
        if a is None:
            return None
        best = None
        for s in a.symbols:
            if s["line"] - 1 != ln:
                continue
            start = s["col"] - 1
            if start <= idx < start + s["len"] or (idx == start + s["len"] and s["len"] > 0):
                if best is None or s["len"] < best["len"]:
                    best = s
        return best

    def _range(self, doc, line1, col1, length):
        lines = doc.lines
        ln = max(0, min(line1 - 1, len(lines) - 1))
        text = lines[ln] if lines else ""
        return {"start": {"line": ln, "character": to_lsp_char(text, col1)},
                "end": {"line": ln, "character": to_lsp_char(text, col1 + length)}}

    # ---- features
    def std(self):
        if self.index is None:
            from .stdindex import build_index
            try:
                self.index = build_index()
            except Exception:
                self.index = {"types": {}, "functions": [], "extensions": []}
        return self.index

    def std_type_doc(self, name):
        t = self.std()["types"].get(name)
        if not t:
            return None
        head = f"object {name}" if t["kind"] == "object" else (f"class {t['ctor']}" if t["ctor"] else f"{t['kind']} {name}")
        lines = [("" if t["kind"] == "object" else "companion ") + m["sig"] for m in t["statics"]] + [m["sig"] for m in t["members"]]
        body = "\n".join(lines[:14]) + (f"\n… {len(lines) - 14} more" if len(lines) > 14 else "")
        md = f"```nova\n{head}\n```\nstandard library: **std.{t['module']}**"
        if body:
            md += f"\n```nova\n{body}\n```"
        return md

    def on_textDocument_hover(self, p):
        doc, ln, idx, text = self._doc_pos(p)
        if doc is None:
            return None
        s = self._symbol_at(doc, ln, idx)
        if s is not None and s.get("hover"):
            return {"contents": {"kind": "markdown", "value": f"```nova\n{s['hover']}\n```"},
                    "range": self._range(doc, s["line"], s["col"], s["len"])}
        w, a, b = word_at(text, idx)
        if w is None:
            return None
        md = self.std_type_doc(w)
        if md is None and w in BUILTINS:
            md = f"```nova\n{BUILTINS[w]}\n```\nbuilt in"
        if md is None:
            for f in self.std()["functions"]:
                if f["name"] == w:
                    md = f"```nova\n{f['sig']}\n```\nstandard library"
                    break
        if md is None:
            return None
        return {"contents": {"kind": "markdown", "value": md},
                "range": {"start": {"line": ln, "character": to_lsp_char(text, a + 1)},
                          "end": {"line": ln, "character": to_lsp_char(text, b + 1)}}}

    def _def_location(self, doc, s):
        d = s.get("def")
        if not d:
            return None
        a = doc.good
        path = a.files.get(d.get("file") or os.path.basename(doc.path)) if a else None
        if path is None:
            return None
        uri = doc.uri if os.path.normcase(path) == os.path.normcase(doc.path) else path_to_uri(path)
        target = self.docs.get(uri)
        try:
            lines = target.lines if target else open(path, encoding="utf-8").read().split("\n")
        except OSError:
            return None
        ln = max(0, d["line"] - 1)
        text = lines[ln] if ln < len(lines) else ""
        ch = to_lsp_char(text, d["col"])
        return {"uri": uri, "range": {"start": {"line": ln, "character": ch}, "end": {"line": ln, "character": ch}}}

    def on_textDocument_definition(self, p):
        doc, ln, idx, text = self._doc_pos(p)
        if doc is None:
            return None
        s = self._symbol_at(doc, ln, idx)
        return self._def_location(doc, s) if s else None

    def _occurrences(self, doc, ln, idx):
        """Every place in this file that names the same thing as the name at (ln, idx)."""
        s = self._symbol_at(doc, ln, idx)
        if s is None or not s.get("def"):
            return None, []
        lines = doc.lines
        name = lines[ln][s["col"] - 1:s["col"] - 1 + s["len"]]
        if not IDENT.fullmatch(name or ""):
            w, _, _ = word_at(lines[ln], idx)
            name = w
        key = (s["def"].get("file"), s["def"]["line"], s["def"]["col"])
        out = set()
        for o in doc.good.symbols:
            d = o.get("def")
            if d and (d.get("file"), d["line"], d["col"]) == key:
                t = lines[o["line"] - 1] if o["line"] - 1 < len(lines) else ""
                if t[o["col"] - 1:o["col"] - 1 + o["len"]] == name:
                    out.add((o["line"], o["col"]))
        if key[0] in (None, os.path.basename(doc.path)) and key[1] - 1 < len(lines):
            t = lines[key[1] - 1]
            m = re.compile(r"\b" + re.escape(name) + r"\b").search(t, key[2] - 1)
            if m:
                out.add((key[1], m.start() + 1))
        return (s, name), sorted(out)

    def on_textDocument_references(self, p):
        doc, ln, idx, text = self._doc_pos(p)
        if doc is None:
            return []
        info, occ = self._occurrences(doc, ln, idx)
        if not info:
            return []
        return [{"uri": doc.uri, "range": self._range(doc, l, c, len(info[1]))} for l, c in occ]

    def on_textDocument_documentHighlight(self, p):
        doc, ln, idx, text = self._doc_pos(p)
        if doc is None:
            return []
        info, occ = self._occurrences(doc, ln, idx)
        if not info:
            return []
        return [{"range": self._range(doc, l, c, len(info[1])), "kind": 1} for l, c in occ]

    def _rename_check(self, doc, ln, idx):
        info, occ = self._occurrences(doc, ln, idx)
        if not info or not occ:
            raise _UserError("there is no name here that can be renamed")
        s, name = info
        d = s["def"]
        if d.get("file") not in (None, os.path.basename(doc.path)):
            raise _UserError(f"'{name}' is defined in {d.get('file')}; rename it there")
        local = re.match(r"^(val|var) \w+:", s.get("hover") or "") and d["col"] > 1
        if not local and run_mode_for(doc.path) == "module":
            from .driver import imported_elsewhere
            if imported_elsewhere(doc.path):
                raise _UserError(f"other files may use '{name}': renaming across files isn't supported yet")
        return name, occ

    def on_textDocument_prepareRename(self, p):
        doc, ln, idx, text = self._doc_pos(p)
        if doc is None:
            return None
        try:
            name, occ = self._rename_check(doc, ln, idx)
        except _UserError:
            return None
        for l, c in occ:
            if l - 1 == ln and c - 1 <= idx <= c - 1 + len(name):
                return {"range": self._range(doc, l, c, len(name)), "placeholder": name}
        return None

    def on_textDocument_rename(self, p):
        doc, ln, idx, text = self._doc_pos(p)
        if doc is None:
            return None
        new = p.get("newName", "")
        if not IDENT.fullmatch(new):
            raise _UserError(f"'{new}' isn't a valid name")
        name, occ = self._rename_check(doc, ln, idx)
        edits = [{"range": self._range(doc, l, c, len(name)), "newText": new} for l, c in occ]
        return {"changes": {doc.uri: edits}}

    def on_textDocument_documentSymbol(self, p):
        doc = self.docs.get(p["textDocument"]["uri"])
        if doc is None or doc.good is None:
            return []

        def make(o):
            r = self._range(doc, max(1, o["line"]), max(1, o["col"]), len(o["name"]))
            return {"name": o["name"], "kind": SK.get(o["kind"], 13), "range": r, "selectionRange": r,
                    "children": [make(c) for c in o.get("children", [])]}
        return [make(o) for o in doc.good.outline]

    def on_textDocument_formatting(self, p):
        doc = self.docs.get(p["textDocument"]["uri"])
        if doc is None:
            return None
        from .formatter import format_source
        try:
            new = format_source(doc.text, os.path.basename(doc.path))
        except NovaError:
            return None                       # can't format code that doesn't tokenize
        if new == doc.text:
            return []
        lines = doc.lines
        end = {"line": len(lines) - 1, "character": _utf16_len(lines[-1]) if lines else 0}
        return [{"range": {"start": {"line": 0, "character": 0}, "end": end}, "newText": new}]

    # ---- completion
    def _var_type(self, doc, name):
        if doc.good is None:
            return None
        pat = re.compile(r"^(?:val|var|param)?\s*(?:[A-Za-z_]\w*\.)?" + re.escape(name) + r": (.+)$")
        for s in doc.good.all_symbols:
            m = pat.match(s.get("hover") or "")
            if m:
                return base_type(m.group(1))
        return None

    def _class_members(self, checker, info):
        out, seen = [], set()
        stack = [info]
        while stack:
            c = stack.pop(0)
            if c is None:
                continue
            for n, f in c.fields.items():
                if n not in seen:
                    seen.add(n)
                    out.append((n, "field", f"{'var' if getattr(f, 'mutable', False) else 'val'} {n}: {getattr(f, 'ty', '')}"))
            for n, f in c.methods.items():
                if n not in seen:
                    seen.add(n)
                    from .symbols import fun_sig
                    try:
                        sig = fun_sig(f)
                    except Exception:
                        sig = f"fun {n}(...)"
                    out.append((n, "method", sig))
            stack.append(c.base)
            stack.extend(c.interfaces)
        return out

    def _members(self, doc, recv):
        """Completion items for `recv.`"""
        idx = self.std()
        items = []

        def add(name, kind, detail=None):
            label = re.match(r"\w+", name).group(0) if re.match(r"\w+", name) else name
            it = {"label": label, "kind": CK.get(kind, 2)}
            if detail:
                it["detail"] = detail
            items.append(it)

        def add_builtin(tname):
            for m in BUILTIN_MEMBERS.get(tname, []):
                add(m, "property" if "(" not in m and "{" not in m else "method", f"{tname}.{m}")
            for e in idx["extensions"]:
                if e["receiver"] == tname:
                    add(e["name"], e["kind"], e["sig"])

        checker = doc.good.checker if doc.good else None
        if re.fullmatch(r"\d+", recv):
            add_builtin("Int")
            return items
        if recv in idx["types"]:
            for m in idx["types"][recv]["statics"]:
                add(m["name"], m["kind"], m["sig"])
            return items
        if checker is not None and recv in getattr(checker, "classes", {}):
            info = checker.classes[recv]
            for n, f in info.statics.items():
                add(n, "method", None)
            return items
        if checker is not None and recv in getattr(checker, "enums", {}):
            for c in checker.enums[recv].cases:
                add(c, "enum_member", f"{recv}.{c}")
            return items
        t = self._var_type(doc, recv) if recv != "this" else None
        if t is None:
            return None
        if checker is not None and t in getattr(checker, "classes", {}):
            for n, kind, sig in self._class_members(checker, checker.classes[t]):
                add(n, kind, sig)
            add_builtin(t)
            return items
        if t in idx["types"]:
            for m in idx["types"][t]["members"]:
                add(m["name"], m["kind"], m["sig"])
            return items
        add_builtin(t)
        return items or None

    def on_textDocument_completion(self, p):
        doc, ln, idx, text = self._doc_pos(p)
        if doc is None:
            return []
        prefix = text[:idx]
        m = re.search(r"([A-Za-z_]\w*|\d+)\s*(\?\.|\.)\s*\w*$", prefix)
        if m:
            items = self._members(doc, m.group(1))
            if items is not None:
                return {"isIncomplete": False, "items": items}
        if re.search(r"\.\s*\w*$", prefix):
            return {"isIncomplete": False, "items": []}
        items, seen = [], set()

        def add(label, kind, detail=None):
            if label in seen:
                return
            seen.add(label)
            it = {"label": label, "kind": CK.get(kind, 6)}
            if detail:
                it["detail"] = detail
            items.append(it)
        idx_ = self.std()
        a = doc.good
        if a is not None:
            for s in a.symbols:
                mm = re.match(r"^(?:val|var) (\w+): ", s.get("hover") or "")
                if mm:
                    add(mm.group(1), "variable", s["hover"])

            def walk(lst):
                for o in lst:
                    add(o["name"], {"class": "class", "interface": "interface", "enum": "enum", "union": "enum",
                                    "property": "property", "constant": "constant"}.get(o["kind"], "function"))
            walk(a.all_outline)
        for k in KEYWORDS:
            add(k, "keyword")
        for b, sig in BUILTINS.items():
            add(b, "function", sig)
        for t in TYPES:
            add(t, "class", "built-in type")
        for name, t in idx_["types"].items():
            add(name, "module" if t["kind"] == "object" else ("interface" if t["kind"] == "interface" else "class"),
                f"std.{t['module']}")
        for f in idx_["functions"]:
            add(f["name"], "function", f["sig"])
        return {"isIncomplete": False, "items": items}

    def on_textDocument_signatureHelp(self, p):
        doc, ln, idx, text = self._doc_pos(p)
        if doc is None:
            return None
        before = text[:idx]
        depth, commas, i = 0, 0, len(before) - 1
        while i >= 0:
            c = before[i]
            if c in ")]}":
                depth += 1
            elif c in "([{":
                if depth == 0:
                    if c != "(":
                        return None
                    break
                depth -= 1
            elif c == "," and depth == 0:
                commas += 1
            elif c == '"':
                return None if before.count('"') % 2 else None
            i -= 1
        if i < 0:
            return None
        m = re.search(r"(?:([A-Za-z_]\w*)\s*\.\s*)?([A-Za-z_]\w*)\s*$", before[:i])
        if not m:
            return None
        recv, name = m.group(1), m.group(2)
        sig = self._signature(doc, recv, name)
        if sig is None:
            return None
        params = split_params(sig)
        return {"signatures": [{"label": sig, "parameters": [{"label": q} for q in params]}],
                "activeSignature": 0, "activeParameter": min(commas, max(0, len(params) - 1))}

    def _signature(self, doc, recv, name):
        a = doc.good
        idx = self.std()
        if recv:
            for it in self._members(doc, recv) or []:
                if it["label"] == name and it.get("detail", "").lstrip().startswith(("fun", "async fun")):
                    return it["detail"]
            if recv in idx["types"]:
                for mem in idx["types"][recv]["statics"]:
                    if mem["name"] == name:
                        return mem["sig"]
            return None
        if a is not None:
            pat = re.compile(r"(?:^|\s)fun (?:[\w.<>]+\.)?" + re.escape(name) + r"\(")
            for s in a.all_symbols:
                if pat.search(s.get("hover") or ""):
                    return s["hover"].split("\n")[-1] if s["hover"].startswith("class") else s["hover"]
            if a.checker is not None and name in getattr(a.checker, "classes", {}):
                info = a.checker.classes[name]
                return f"{name}(" + ", ".join(f"{q.name}: {q.ty}" for q in info.ctor_params) + ")"
        for f in idx["functions"]:
            if f["name"] == name:
                return f["sig"]
        if name in idx["types"] and idx["types"][name]["ctor"]:
            return idx["types"][name]["ctor"]
        return BUILTINS.get(name) if name in BUILTINS and "(" in BUILTINS[name] else None


class _UserError(Exception):
    pass


def _apply_edit(text, rng, new):
    lines = text.split("\n")

    def offset(pos):
        ln = min(pos["line"], len(lines) - 1)
        o = sum(len(l) + 1 for l in lines[:ln])
        return o + from_lsp_char(lines[ln], pos["character"])
    a, b = offset(rng["start"]), offset(rng["end"])
    return text[:a] + new + text[b:]


def _version():
    from .driver import VERSION
    return VERSION


def main():
    sys.setrecursionlimit(max(sys.getrecursionlimit(), 10000))
    from . import packages
    packages.ALLOW_FETCH = False          # never download while someone types; `nova install` does
    code = Server(sys.stdin.buffer, sys.stdout.buffer).serve()
    sys.stdout.flush()
    sys.stderr.flush()
    os._exit(code)          # the reader thread may still be waiting on stdin
