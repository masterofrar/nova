"""Symbol information for editors: what each name means, its type, and where it is defined."""
from . import ast as A
from .types import *


def fun_sig(f):
    name = getattr(f, "display", f.name)
    ps = ", ".join(f"{p.name}: {p.ty}" for p in f.params)
    ret = f.ret if f.ret is not None else "?"
    prefix = ""
    if f.owner is not None:
        prefix = f"{f.owner.name}."
    elif getattr(f, "static_of", None) is not None:
        prefix = f"{f.static_of.name}."
    elif f.receiver is not None:
        prefix = f"{strip_ref(f.receiver)}."
    mods = " ".join(m for m in ("async", "operator", "override", "open", "abstract", "mut") if m in f.modifiers)
    return f"{mods + ' ' if mods else ''}fun {prefix}{name}({ps}): {ret}"


def class_sig(info):
    kind = "interface" if info.is_interface else (
        " ".join(m for m in ("data", "sealed", "abstract", "open") if m in info.modifiers) + " class").strip()
    tp = f"<{', '.join(tv.name for tv in info.tparams)}>" if info.tparams else ""
    supers = ([info.base.name] if info.base else []) + [i.name for i in info.interfaces]
    return f"{kind} {info.name}{tp}" + (f" : {', '.join(supers)}" if supers else "")


def loc_of(x):
    if x is None or str(getattr(x, "file", "")).startswith("<"):
        return None
    return {"line": x.line, "col": x.col, "file": x.file}


def collect(checker):
    out = []

    def add(loc, length, text, defloc):
        if loc is None:
            return
        out.append({"line": loc.line, "col": loc.col, "len": max(length, 1), "hover": text,
                    "def": loc_of(defloc), "file": loc.file})

    def visit(n):
        if isinstance(n, A.Name):
            k = getattr(n, "kind", None)
            if k == "var":
                v = n.var
                kw = "var" if v.mutable else "val"
                add(n.loc, len(n.name), f"{kw} {v.name}: {v.ty}", getattr(v, "decl_loc", None))
            elif k == "field":
                f = n.field
                add(n.loc, len(n.name), f"{'var' if f.mutable else 'val'} {f.owner.name}.{f.name}: {f.ty}", f.loc)
            elif k == "class_type":
                info = checker.classes.get(n.name)
                if info:
                    add(n.loc, len(n.name), class_sig(info), info.decl.loc)
            elif k == "enum_type":
                e = checker.enums.get(n.name)
                if e:
                    add(n.loc, len(n.name), f"enum class {e.name} {{ {', '.join(e.cases)} }}", e.decl.loc)
        elif isinstance(n, A.Member):
            k = getattr(n, "kind", None)
            if k == "field":
                f = n.field
                add(n.loc, len(n.name), f"{'var' if f.mutable else 'val'} {f.owner.name}.{f.name}: {n.ty}", f.loc)
            elif k == "enum_case":
                add(n.loc, len(n.name), f"{n.enum.name}.{n.name}", n.enum.decl.loc)
            elif k == "static_val":
                add(n.loc, len(n.name), f"val {n.name}: {n.ty}", getattr(n.static_var, "decl_loc", None))
            elif k in ("builtin_prop", "await"):
                add(n.loc, len(n.name), f"{n.name}: {n.ty}", None)
        elif isinstance(n, A.Call):
            k = getattr(n, "kind", None)
            c = n.callee
            name_loc = c.loc
            name = c.name if isinstance(c, (A.Name, A.Member)) else None
            if name is None:
                return
            if k in ("fun", "method", "ext", "super", "static_call") and getattr(n, "fun", None) is not None:
                f = n.fun
                add(name_loc, len(name), fun_sig(f), f.decl.loc if f.decl is not None else None)
            elif k == "ctor":
                info = n.cls
                ps = ", ".join(f"{p.name}: {p.ty}" for p in info.ctor_params)
                add(name_loc, len(name), f"{class_sig(info)}\nconstructor({ps})", info.decl.loc)
            elif k in ("builtin", "builtin_method"):
                add(name_loc, len(name), f"built-in {name}(...): {n.ty}", None)
        elif isinstance(n, A.VarDecl) and getattr(n, "var", None) is not None:
            v = n.var
            add(n.loc, 3, f"{'var' if v.mutable else 'val'} {v.name}: {v.ty}", n.loc)

    for d in checker.prog.decls:
        if d.loc.file.startswith("<"):
            continue
        checker.walk(d, visit)
        if isinstance(d, A.FunDecl) and getattr(d, "info", None) is not None:
            add(d.loc, 3, fun_sig(d.info), d.loc)
        elif isinstance(d, A.ClassDecl) and d.name in checker.classes:
            add(d.loc, len(d.kind), class_sig(checker.classes[d.name]), d.loc)
    return out


def outline(checker):
    """Top-level declarations and class members, for the editor's outline view."""
    items = []
    for d in checker.prog.decls:
        if d.loc.file.startswith("<"):
            continue
        if isinstance(d, A.FunDecl):
            items.append({"name": d.name, "kind": "function", "line": d.loc.line, "col": d.loc.col, "children": [],
                          "file": d.loc.file})
        elif isinstance(d, A.ClassDecl):
            kids = []
            for m in d.members:
                if isinstance(m, A.FunDecl):
                    kids.append({"name": m.name, "kind": "method", "line": m.loc.line, "col": m.loc.col})
                elif isinstance(m, A.PropDecl):
                    kids.append({"name": m.name, "kind": "property", "line": m.loc.line, "col": m.loc.col})
            for p in d.params:
                if p.prop:
                    kids.append({"name": p.name, "kind": "property", "line": p.loc.line, "col": p.loc.col})
            items.append({"name": d.name, "kind": "interface" if d.kind == "interface" else "class",
                          "line": d.loc.line, "col": d.loc.col, "children": kids, "file": d.loc.file})
        elif isinstance(d, A.EnumDecl):
            items.append({"name": d.name, "kind": "enum", "line": d.loc.line, "col": d.loc.col, "children": [],
                          "file": d.loc.file})
        elif isinstance(d, A.UnionDecl):
            items.append({"name": d.name, "kind": "union", "line": d.loc.line, "col": d.loc.col, "children": [],
                          "file": d.loc.file})
        elif isinstance(d, A.TopVal):
            items.append({"name": d.decl.name, "kind": "constant", "line": d.loc.line, "col": d.loc.col, "children": [],
                          "file": d.loc.file})
    return items
