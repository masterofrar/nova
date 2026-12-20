#!/usr/bin/env python3
"""Drive `nova lsp` like an editor and check its answers (run by tests/run_tests.py)."""
import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
NOVA = os.path.join(os.path.dirname(HERE), "nova")
SAMPLE = os.path.join(HERE, "lsp")


def uri(name):
    p = os.path.abspath(os.path.join(SAMPLE, name)).replace("\\", "/")
    return "file://" + ("" if p.startswith("/") else "/") + p


class Client:
    def __init__(self):
        self.p = subprocess.Popen([sys.executable, NOVA, "lsp"], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        self.next_id = 0
        self.notes = []

    def send(self, msg):
        body = json.dumps(msg).encode()
        self.p.stdin.write(b"Content-Length: %d\r\n\r\n" % len(body) + body)
        self.p.stdin.flush()

    def read(self):
        length = 0
        while True:
            line = self.p.stdout.readline()
            if not line:
                raise RuntimeError("the server stopped")
            line = line.strip()
            if not line:
                break
            if line.lower().startswith(b"content-length:"):
                length = int(line.split(b":")[1])
        return json.loads(self.p.stdout.read(length))

    def request(self, method, params):
        self.next_id += 1
        self.send({"jsonrpc": "2.0", "id": self.next_id, "method": method, "params": params})
        while True:
            m = self.read()
            if m.get("id") == self.next_id:
                return m
            self.notes.append(m)

    def notify(self, method, params):
        self.send({"jsonrpc": "2.0", "method": method, "params": params})

    def diagnostics(self, u, version=None):
        while True:
            for n in list(self.notes):
                if n.get("method") == "textDocument/publishDiagnostics" and n["params"]["uri"] == u:
                    self.notes.remove(n)
                    if version is None or n["params"].get("version") == version:
                        return n["params"]["diagnostics"]
            self.notes.append(self.read())


def main():
    c = Client()
    fails = []

    def expect(what, cond):
        print(("  ok    " if cond else "  FAIL  ") + what)
        if not cond:
            fails.append(what)

    init = c.request("initialize", {"processId": None, "rootUri": uri(""), "capabilities": {}})
    caps = init["result"]["capabilities"]
    expect("initialize: hover, definition, completion, formatting, rename",
           all(caps.get(k) for k in ("hoverProvider", "definitionProvider", "completionProvider",
                                      "documentFormattingProvider", "renameProvider")))
    c.notify("initialized", {})
    main_uri = uri("main.nv")
    text = open(os.path.join(SAMPLE, "main.nv"), encoding="utf-8").read()
    c.notify("textDocument/didOpen", {"textDocument": {"uri": main_uri, "languageId": "nova", "version": 1, "text": text}})
    d = c.diagnostics(main_uri)
    expect("diagnostics: one error, on undefinedName (line 7)",
           len(d) == 1 and "undefinedName" in d[0]["message"] and d[0]["range"]["start"]["line"] == 6)

    def at(line, char):
        return {"textDocument": {"uri": main_uri}, "position": {"line": line, "character": char}}

    h = c.request("textDocument/hover", at(4, 9))["result"]
    expect("hover on `total`: its type", h is not None and "val total: Int" in h["contents"]["value"])
    h = c.request("textDocument/hover", at(4, 19))["result"]
    expect("hover on `dist2`: the method's signature", h is not None and "fun Point.dist2(): Int" in h["contents"]["value"])
    r = c.request("textDocument/definition", at(3, 13))["result"]
    expect("go to definition of Point: shapes.nv line 3", r is not None and r["uri"].endswith("shapes.nv")
           and r["range"]["start"]["line"] == 2)
    r = c.request("textDocument/references", at(3, 8))["result"]
    expect("references of `p`: 2", r is not None and len(r) == 2)
    r = c.request("textDocument/rename", dict(at(4, 9), newName="sum"))["result"]
    edits = (r or {}).get("changes", {}).get(main_uri, [])
    expect("rename `total` -> `sum`: 2 edits", len(edits) == 2 and all(e["newText"] == "sum" for e in edits))
    r = c.request("textDocument/documentSymbol", {"textDocument": {"uri": main_uri}})["result"]
    expect("outline: main (only this file's declarations)", [s["name"] for s in r] == ["main"])

    # edit: complete members after `p.`, signature help inside Point(
    text2 = text.replace("    println(undefinedName)\n", "    p.\n    val q = Point(1, \n")
    c.notify("textDocument/didChange", {"textDocument": {"uri": main_uri, "version": 2},
                                        "contentChanges": [{"text": text2}]})
    r = c.request("textDocument/completion", at(6, 6))["result"]
    labels = {i["label"] for i in r["items"]}
    expect("completion after `p.`: x, y, dist2", {"x", "y", "dist2"} <= labels)
    r = c.request("textDocument/completion", at(5, 4))["result"]
    labels = {i["label"] for i in r["items"]}
    expect("completion: keywords, locals, std types", {"val", "total", "println", "Fs"} <= labels)
    r = c.request("textDocument/signatureHelp", at(7, 21))["result"]
    expect("signature help in Point(1, |): second parameter",
           r is not None and "x: Int" in r["signatures"][0]["label"] and r["activeParameter"] == 1)

    # formatting
    messy = "fun main(){\nval x=1+2\n  println( x )\n}\n"
    c.notify("textDocument/didChange", {"textDocument": {"uri": main_uri, "version": 3},
                                        "contentChanges": [{"text": messy}]})
    r = c.request("textDocument/formatting", {"textDocument": {"uri": main_uri}, "options": {"tabSize": 4}})["result"]
    expect("formatting: nova fmt's layout", r and r[0]["newText"] == "fun main() {\n    val x = 1 + 2\n    println(x)\n}\n")

    # a file that uses something wrong in another module: the error comes from the module
    c.notify("textDocument/didChange", {"textDocument": {"uri": main_uri, "version": 4},
                                        "contentChanges": [{"text": "import shapes.*\n\nfun main() { println(origin().z) }\n"}]})
    d = c.diagnostics(main_uri, version=4)
    expect("diagnostics after an edit: unknown member z", any("z" in x["message"] for x in d))

    c.request("shutdown", None)
    c.notify("exit", None)
    code = c.p.wait(timeout=20)
    expect("shutdown and exit cleanly", code == 0)
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
