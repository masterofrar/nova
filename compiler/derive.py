"""@Reflect and @derive(...): read the annotations and generate derived members as Nova code.

Ord, Default and the Json helpers become ordinary Nova methods appended to the class, so they are
checked like hand-written code. Eq, Hash and Debug are flags the checker and code generator read.
Reflection tables and the JSON codec are emitted as Rust by reflectgen.py."""
from . import ast as A
from .lexer import tokenize
from .parser import Parser

DERIVES = ("Eq", "Hash", "Ord", "Json", "Debug", "Default")

INT_NAMES = {"Int", "Int8", "Int16", "Int32", "Int64", "UInt8", "UInt16", "UInt32", "UInt64"}


def read_annotations(d, err):
    """(reflect, derives) for a class, enum or union declaration."""
    reflect, derives = False, set()
    for name, args in getattr(d, "annotations", None) or []:
        if name == "Reflect":
            reflect = True
        elif name == "derive":
            if not args:
                err("@derive needs at least one name, e.g. @derive(Eq, Json)", d.loc)
            for a in args:
                v = a.value
                if isinstance(v, A.Name) and v.name in DERIVES:
                    derives.add(v.name)
                else:
                    shown = v.name if isinstance(v, A.Name) else "this"
                    err(f"unknown derive '{shown}'", getattr(v, "loc", d.loc),
                        hint="choose from " + ", ".join(DERIVES))
    if "Json" in derives:
        reflect = True
    if derives & {"Hash", "Ord"}:
        derives.add("Eq")
    return reflect, derives


def ann_arg(anns, name):
    """The first argument of annotation `name` as text, '' if it has none, None if absent."""
    for n, args in anns or []:
        if n == name:
            if args and isinstance(args[0].value, A.StrLit):
                return args[0].value.value
            return ""
    return None


def stored_props(d):
    """(name, TypeRef, has_default, annotations) of the stored properties, constructor first."""
    out = []
    for p in d.params:
        if p.prop:
            out.append((p.name, p.type, p.default is not None, getattr(p, "annotations", [])))
    for m in d.members:
        if isinstance(m, A.PropDecl) and m.getter is None:
            out.append((m.name, m.type, True, getattr(m, "annotations", [])))
    return out


def type_text(t):
    if t is None:
        return "Unit"
    if getattr(t, "fn_params", None) is not None:
        s = "(" + ", ".join(type_text(p) for p in t.fn_params) + ") -> " + type_text(t.fn_ret)
    else:
        s = t.name + ("<" + ", ".join(type_text(a) for a in t.args) + ">" if t.args else "")
    return s + ("?" if t.nullable else "")


def default_expr(t, enums, classes):
    """Nova source for the default value of a type, or None."""
    if t is None:
        return None
    if t.nullable:
        return "null"
    n = t.name
    if n in INT_NAMES:
        return "0" if n == "Int" else f"0.to{n}()"
    if n in ("Float", "Float32"):
        return "0.0" if n == "Float" else "0.0.toFloat32()"
    if n == "Bool":
        return "false"
    if n == "String":
        return '""'
    if n == "Char":
        return "' '"
    if n in ("List", "MutableList"):
        return f"mutableListOf<{type_text(t.args[0])}>()" if t.args else None
    if n in ("Set", "MutableSet"):
        return f"mutableSetOf<{type_text(t.args[0])}>()" if t.args else None
    if n in ("Map", "MutableMap"):
        return f"mutableMapOf<{type_text(t.args[0])}, {type_text(t.args[1])}>()" if len(t.args) == 2 else None
    if n in enums and enums[n].cases:
        return f"{n}.{enums[n].cases[0]}"
    if n in classes and not t.args:
        return f"{n}.default()"
    return None


def parse_members(src, label):
    p = Parser(tokenize(src, label))
    prog = p.parse_program()
    return prog.decls[0].members


def expand(d, derives, decls, err):
    """Append the generated members of @derive(Ord / Default / Json) to class declaration d."""
    name = d.name
    if d.type_params and derives & {"Ord", "Default"}:
        err(f"@derive({', '.join(sorted(derives & {'Ord', 'Default'}))}) isn't supported on generic classes yet", d.loc)
        return
    label = f"<derive {name}>"
    members, statics = [], []
    props = stored_props(d)
    if "Ord" in derives:
        lines = [f"operator fun compareTo(other: {name}): Int {{"]
        for pn, _, _, _ in props:
            lines.append(f"    if (this.{pn} < other.{pn}) return -1")
            lines.append(f"    if (this.{pn} > other.{pn}) return 1")
        lines.append("    return 0")
        lines.append("}")
        members.append("\n".join(lines))
    if "Default" in derives:
        enums = {e.name: e for e in decls if isinstance(e, A.EnumDecl)}
        classes = {c.name for c in decls if isinstance(c, A.ClassDecl)}
        args = []
        for p in d.params:
            if p.default is not None:
                continue
            dv = default_expr(p.type, enums, classes)
            if dv is None:
                err(f"@derive(Default): '{p.name}' has type {type_text(p.type)}, which has no default value", p.loc,
                    hint=f"give it one in the constructor: {p.name}: {type_text(p.type)} = ...")
                dv = "TODO()"
            args.append(f"{p.name} = {dv}")
        statics.append(f"fun default(): {name} = {name}({', '.join(args)})")
    if "Json" in derives:
        members.append("fun toJson(): Json = Json.encode(this)")
    if "Json" in derives and not d.type_params:      # generic: Json.decode<Box<Int>>(json)
        statics.append(f"fun fromJson(json: Json): Result<{name}, String> = Json.decode<{name}>(json)")
        statics.append(f"fun fromJsonText(text: String): Result<{name}, String> = Json.decodeText<{name}>(text)")
    if not members and not statics:
        return
    body = "\n".join(members)
    if statics:
        body += "\ncompanion {\n" + "\n".join(statics) + "\n}"
    try:
        new = parse_members(f"class __Derived {{\n{body}\n}}\n", label)
    except Exception as ex:            # a bug in the generator, not in the user's code
        err(f"internal error generating @derive members for {name}: {ex}", d.loc)
        return
    for m in new:
        m.derived = True
        if isinstance(m, A.Companion):
            existing = next((c for c in d.members if isinstance(c, A.Companion)), None)
            if existing is not None:
                existing.members.extend(m.members)
                continue
        d.members.append(m)
