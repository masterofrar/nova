#!/usr/bin/env python3
"""Write editors/vscode/stdlib.json: the standard library's types and members, for editor completion.

Run it after changing stdlib/*.nv (tools/package_vscode.py runs it for you)."""
import glob
import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from compiler import ast as A                     # noqa: E402
from compiler.parser import Parser                # noqa: E402
from compiler.lexer import tokenize               # noqa: E402


def ty(t):
    if t is None:
        return "Unit"
    if t.fn_params is not None:
        s = "(" + ", ".join(ty(p) for p in t.fn_params) + ") -> " + ty(t.fn_ret)
    else:
        s = t.name + ("<" + ", ".join(ty(a) for a in t.args) + ">" if t.args else "")
    if t.ref:
        s = ("mut ref " if t.ref == "mut" else "ref ") + s
    return s + ("?" if t.nullable else "")


def params(ps):
    out = []
    for p in ps:
        s = ("vararg " if p.vararg else "") + f"{p.name}: {ty(p.type)}"
        if p.default is not None:
            s += " = …"
        out.append(s)
    return ", ".join(out)


def fun_sig(f):
    tp = "<" + ", ".join(n for n, _ in f.type_params) + "> " if f.type_params else ""
    r = "" if f.ret is None else ": " + ty(f.ret)
    return f"fun {tp}{f.name}({params(f.params)}){r}"


def members(ms):
    inst, static = [], []
    for m in ms:
        if isinstance(m, A.FunDecl):
            inst.append({"name": m.name, "kind": "method", "sig": fun_sig(m)})
        elif isinstance(m, A.PropDecl):
            inst.append({"name": m.name, "kind": "property", "sig": f"{'var' if m.mutable else 'val'} {m.name}: {ty(m.type)}"})
        elif isinstance(m, A.Companion):
            static += members(m.members)[0]
    return inst, static


def main():
    types, funs, exts = {}, [], []
    for path in sorted(glob.glob(os.path.join(ROOT, "stdlib", "*.nv"))):
        src = open(path, encoding="utf-8").read()
        name = os.path.basename(path)
        prog = Parser(tokenize(src, name)).parse_program()
        for d in prog.decls:
            if isinstance(d, A.ClassDecl):
                inst, static = members(d.members)
                is_obj = "object" in d.modifiers
                if is_obj:
                    static, inst = static + inst, []
                # a constructor exists when the declaration has a parameter list: `class Cli(name: String)`, `class Once()`
                has_ctor = not is_obj and d.kind != "interface" and re.search(rf"class\s+{d.name}\s*\(", src)
                if d.params and all(p.visibility == "private" for p in d.params):
                    has_ctor = False        # made through a factory such as Sqlite.open(...)
                ctor = f"{d.name}({params(d.params)})" if has_ctor else None
                types[d.name] = {"kind": "object" if is_obj else d.kind, "module": name[:-3], "ctor": ctor,
                                 "members": inst, "statics": static}
            elif isinstance(d, A.FunDecl):
                if d.receiver is not None:
                    if re.search(rf"val\s+{re.escape(ty(d.receiver))}\.{d.name}\b", src):
                        sig = f"val {ty(d.receiver)}.{d.name}: {ty(d.ret)}"
                        kind = "property"
                    else:
                        sig, kind = fun_sig(d).replace("fun ", f"fun {ty(d.receiver)}.", 1), "method"
                    exts.append({"receiver": ty(d.receiver), "name": d.name, "kind": kind, "sig": sig})
                else:
                    funs.append({"name": d.name, "sig": fun_sig(d)})
    out = os.path.join(ROOT, "editors", "vscode", "stdlib.json")
    with open(out, "w", encoding="utf-8") as f:
        json.dump({"types": types, "functions": funs, "extensions": exts}, f, indent=1, ensure_ascii=False)
    print(f"wrote {out}: {len(types)} types, {len(funs)} functions, {len(exts)} extensions")


if __name__ == "__main__":
    main()
