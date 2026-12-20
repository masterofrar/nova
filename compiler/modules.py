"""Programs made of several files.

A module is a .nv file. Its name is its path from the project root with dots:
`geo/shapes.nv` is the module `geo.shapes`. The project root is the folder holding
`nova.toml`, or else the folder of the file you run.

    import geo.shapes.Circle            one name
    import geo.shapes.Circle as Round   one name, renamed in this file
    import geo.shapes.*                 every public name
    import geo.shapes                   the module: write shapes.Circle, shapes.area(c)
    import geo.shapes as s              the module under another name: s.Circle

Top-level `private` declarations are visible only in their own file.

The loader parses every reachable file and merges the declarations into one program.
A name declared in more than one module (or one that would hide a standard-library
name) gets a unique internal name, `Name_m_geo_shapes`; each file then has a table
mapping the names it can see to internal names, which the checker consults.
"""
import os
import re

from . import ast as A
from .diagnostics import NovaError, NovaErrors, register_source
from .lexer import tokenize
from .parser import Parser, hoist_nested, prelude_decls

STD_ROOTS = ("std", "nova")
ALWAYS_LOCAL = {"main"}          # a module's `main` never becomes the program's entry point


class Module:
    def __init__(self, name, file, path, prog, root=False):
        self.name = name             # "geo.shapes" ("" for the file being run)
        self.file = file             # "geo/shapes.nv": the name used in error locations
        self.path = path             # absolute path
        self.prog = prog
        self.root = root
        self.decls = {}              # short name -> [decl, ...]
        self.private = set()         # short names declared `private`

    def label(self):
        return self.name or os.path.splitext(self.file)[0]


class Ambiguous:
    def __init__(self, short, options):
        self.short = short
        self.options = options       # [(module label, internal name)]


class ModuleMap:
    """What the checker needs: per-file name tables and module qualifiers."""

    def __init__(self):
        self.files = {}              # file -> {short name: internal name | Ambiguous}
        self.qualifiers = {}         # file -> {qualifier: Module}
        self.owner = {}              # internal name -> Module
        self.short = {}              # internal name -> short name
        self.modules = {}            # module name -> Module
        self.file_module = {}        # file -> Module

    def module_of(self, file):
        return self.file_module.get(file)


def find_root(path, imports):
    """The project root: the nearest folder with nova.toml, else the first ancestor from
    which every import resolves (so an editor can check a module file on its own)."""
    d = os.path.dirname(os.path.abspath(path))
    probe = d
    for _ in range(8):
        if os.path.isfile(os.path.join(probe, "nova.toml")):
            return probe
        parent = os.path.dirname(probe)
        if parent == probe:
            break
        probe = parent
    user = [i for i in imports if i.path[0] not in STD_ROOTS]
    if not user:
        return d
    probe = d
    for _ in range(6):
        if all(resolve_path(probe, i.path) for i in user):
            return probe
        parent = os.path.dirname(probe)
        if parent == probe:
            break
        probe = parent
    return d


def resolve_import(m, parts, root_dir, top):
    """Where `import parts...` in module m points: (path, module name, file label, rest, package)."""
    pkg = getattr(m, "pkg", None)
    in_dep = pkg is not None and pkg is not top
    base = pkg.root if in_dep else root_dir
    clean = [p for p in parts if p != "*"]
    if pkg is not None and parts[0] in pkg.deps:
        dep = pkg.deps[parts[0]]
        rest = clean[1:]
        if rest:
            r = resolve_path(dep.root, rest)
            if r is not None:
                mparts, rr = r
                return (os.path.join(dep.root, *mparts) + ".nv", f"{dep.label}.{'.'.join(mparts)}",
                        f"{dep.label}/{'/'.join(mparts)}.nv", rr, dep)
        lib = os.path.join(dep.root, "lib.nv")
        if os.path.isfile(lib):
            return lib, dep.label, f"{dep.label}/lib.nv", rest, dep
        return None
    r = resolve_path(base, parts)
    if r is None:
        return None
    mparts, rest = r
    if in_dep:
        return (os.path.join(base, *mparts) + ".nv", f"{pkg.label}.{'.'.join(mparts)}",
                f"{pkg.label}/{'/'.join(mparts)}.nv", rest, pkg)
    return os.path.join(base, *mparts) + ".nv", ".".join(mparts), "/".join(mparts) + ".nv", rest, pkg


def resolve_path(root, parts):
    """Longest prefix of `parts` that names a file: (module parts, rest) or None."""
    parts = [p for p in parts if p != "*"] if parts[-1] == "*" else parts
    for k in range(len(parts), 0, -1):
        f = os.path.join(root, *parts[:k]) + ".nv"
        if os.path.isfile(f):
            return parts[:k], parts[k:]
    return None


def top_decls(decls):
    """(short name, decl, private) for the names a module offers."""
    for d in decls:
        if isinstance(d, A.TopVal):
            yield d.decl.name, d, "private" in getattr(d, "modifiers", ())
        elif isinstance(d, A.FunDecl):         # functions and extension functions/properties
            yield d.name, d, "private" in d.modifiers
        elif isinstance(d, (A.ClassDecl, A.EnumDecl, A.UnionDecl, A.TypeAlias)):
            if "__" in d.name:
                continue            # nested types travel with their outer class
            yield d.name, d, "private" in getattr(d, "modifiers", ())


def parse_file(path, file, src=None):
    if src is None:
        with open(path, encoding="utf-8") as f:
            src = f.read()
    register_source(file, src)
    p = Parser(tokenize(src, file))
    prog = p.parse_program()
    prog.decls = hoist_nested(prog.decls) if not any("__" in getattr(d, "name", "") for d in prog.decls) else prog.decls
    return prog, src


def load(path, src=None, parse_root=None):
    """Parse `path` and everything it imports. Returns (Program, ModuleMap or None)."""
    from .parser import parse
    path = os.path.abspath(path)
    base = os.path.basename(path)
    if src is None:
        with open(path, encoding="utf-8") as f:
            src = f.read()
    register_source(base, src)
    head = Parser(tokenize(src, base)).parse_program()
    user_imports = [i for i in head.imports if i.path[0] not in STD_ROOTS]
    if not user_imports:
        prog = parse(src, base)     # one file: exactly the old behaviour
        return prog, None

    root_dir = find_root(path, head.imports)
    rel = os.path.relpath(path, root_dir).replace(os.sep, "/")
    root_name = os.path.splitext(rel)[0].replace("/", ".")
    errors = []
    top = None
    if os.path.isfile(os.path.join(root_dir, "nova.toml")):
        from . import packages
        try:
            top = packages.graph_for(root_dir)       # the project's packages (downloads them if needed)
        except NovaError as e:
            if e.loc is None:
                e.loc = user_imports[0].loc
            raise NovaErrors([e])
    root = Module("", base, path, head, root=True)
    root.pkg = top
    by_path = {path: root}
    mm = ModuleMap()
    mm.modules[root_name] = root
    order = [root]
    i = 0
    while i < len(order):
        m = order[i]
        i += 1
        for imp in m.prog.imports:
            if imp.path[0] in STD_ROOTS:
                imp.target = None
                continue
            r = resolve_import(m, imp.path, root_dir, top)
            if r is None:
                want = "/".join(p for p in imp.path if p != "*")
                pkg = getattr(m, "pkg", None)
                if pkg is not None and imp.path[0] in pkg.deps:
                    hint = f"the package '{imp.path[0]}' has no lib.nv or {want.split('/', 1)[-1]}.nv"
                else:
                    hint = (f"modules are files under {pkg.root if pkg is not None and pkg is not top else root_dir}: "
                            f"expected {want}.nv or a parent of it, like {'/'.join(imp.path[:-1]) or want}.nv; "
                            f"for a package, run `nova add <github.com/user/repo>`")
                errors.append(NovaError(f"can't find the module in `import {'.'.join(imp.path)}`", imp.loc, hint=hint))
                imp.target = None
                continue
            mpath, name, file, rest, mpkg = r
            mod = by_path.get(os.path.abspath(mpath))
            if mod is None:
                try:
                    prog, _ = parse_file(mpath, file)
                except NovaError as e:
                    errors.append(e)
                    imp.target = None
                    continue
                except NovaErrors as es:
                    errors.extend(es.errors)
                    imp.target = None
                    continue
                mod = Module(name, file, os.path.abspath(mpath), prog)
                mod.pkg = mpkg
                by_path[mod.path] = mod
                mm.modules[name] = mod
                order.append(mod)
            imp.target = mod
            imp.rest = rest + (["*"] if imp.path[-1] == "*" else [])
    if errors:
        raise NovaErrors(errors)

    # the root file's declarations, then every module's (with hoisted nested types)
    root.prog.decls = hoist_nested(root.prog.decls)
    for m in order:
        mm.file_module[m.file] = m
        for short, d, private in top_decls(m.prog.decls):
            m.decls.setdefault(short, []).append(d)
            if private:
                m.private.add(short)

    # which names need a unique internal name
    pre = prelude_decls()
    prelude_names = {getattr(d, "name", None) for d in pre} | {getattr(getattr(d, "decl", None), "name", None) for d in pre}
    from .checker import BUILTIN_FUNS
    taken = set(root.decls) | prelude_names | set(BUILTIN_FUNS)
    count = {}
    for m in order[1:]:
        for short in m.decls:
            count[short] = count.get(short, 0) + 1
    for m in order[1:]:
        tag = re.sub(r"\W", "_", m.name)
        for short, ds in m.decls.items():
            internal = short
            if short in taken or count[short] > 1 or short in ALWAYS_LOCAL:
                internal = f"{short}_m_{tag}"
                for d in ds:
                    rename(d, short, internal, m)
                rename_nested(m.prog.decls, short, internal, m)
            for d in ds:
                mm.owner[internal] = m
                mm.short[internal] = short
    for short in root.decls:
        mm.owner[short] = root
        mm.short[short] = short

    # each file's name table
    for m in order:
        table = {}
        for short, ds in m.decls.items():
            table[short] = internal_name(ds[0])
        explicit = {}
        quals = {}
        for imp in m.prog.imports:
            target = getattr(imp, "target", None)
            if target is None:
                continue
            rest = imp.rest
            if not rest:
                q = imp.alias or imp.path[-1]
                if q in quals and quals[q] is not target:
                    errors.append(NovaError(f"'{q}' already names the module {quals[q].label()}", imp.loc,
                                            hint=f"import one of them under another name: `import {'.'.join(imp.path)} as other`"))
                quals[q] = target
            elif rest == ["*"]:
                for short, ds in target.decls.items():
                    if short in target.private or short in m.decls or short in explicit or short in ALWAYS_LOCAL:
                        continue
                    new = internal_name(ds[0])
                    old = table.get(short)
                    if isinstance(old, Ambiguous):
                        old.options.append((target.label(), new))
                    elif old is not None and old != new:
                        table[short] = Ambiguous(short, [(mm.owner[old].label() if old in mm.owner else "?", old),
                                                         (target.label(), new)])
                    else:
                        table[short] = new
            elif len(rest) == 1:
                short = rest[0]
                if short not in target.decls:
                    near = [n for n in target.decls if n.lower() == short.lower()]
                    errors.append(NovaError(f"module {target.label()} has no '{short}'", imp.loc,
                                            hint=f"did you mean '{near[0]}'?" if near else
                                            f"it offers: {', '.join(sorted(n for n in target.decls if n not in target.private and n not in ALWAYS_LOCAL)[:12]) or 'nothing'}"))
                    continue
                if short in target.private or short in ALWAYS_LOCAL:
                    errors.append(NovaError(f"'{short}' is private to {target.file}", imp.loc,
                                            hint="remove `private` from it to use it in other files"))
                    continue
                name = imp.alias or short
                if name in m.decls:
                    errors.append(NovaError(f"importing '{name}' clashes with the '{name}' declared in this file", imp.loc,
                                            hint=f"import it under another name: `import {'.'.join(imp.path)} as Other`"))
                    continue
                table[name] = internal_name(target.decls[short][0])
                explicit[name] = True
            else:
                errors.append(NovaError(f"import one name at a time: `import {'.'.join(imp.path[:-len(rest) + 1])}`",
                                        imp.loc, hint=f"nested types are reached through their outer type: "
                                                      f"{'.'.join(rest)}"))
        mm.files[m.file] = table
        mm.qualifiers[m.file] = quals
    if errors:
        raise NovaErrors(errors)

    # one program: the prelude (minus names the root file redefines), then every file
    mine = set(root.decls) | {getattr(d, "name", None) for d in root.prog.decls}
    decls = [d for d in pre if getattr(d, "name", None) not in mine]
    for m in order:
        rewrite_qualified(m.prog.decls, mm.qualifiers[m.file], mm)
        decls += m.prog.decls
    prog = A.Program(root.prog.loc, decls, root.prog.imports)
    prog.modules = mm
    return prog, mm


def internal_name(d):
    return d.decl.name if isinstance(d, A.TopVal) else d.name


def rename(d, short, internal, m):
    target = d.decl if isinstance(d, A.TopVal) else d
    target.name = internal
    target.short = short
    target.display = f"{m.label()}.{short}"


def rename_nested(decls, short, internal, m):
    for d in decls:
        n = getattr(d, "name", None)
        if isinstance(n, str) and n.startswith(short + "__"):
            d.name = internal + n[len(short):]
            d.display = f"{m.label()}.{getattr(d, 'display', n)}"


# ---------------------------------------------------------------- `shapes.Circle` -> internal name

def children(node):
    for v in vars(node).values():
        if isinstance(v, (list, tuple)):
            for x in v:
                if isinstance(x, (list, tuple)):
                    for y in x:
                        if hasattr(y, "__dataclass_fields__"):
                            yield y
                elif hasattr(x, "__dataclass_fields__"):
                    yield x
        elif hasattr(v, "__dataclass_fields__"):
            yield v


def binders(node, out):
    """Every name a declaration's body binds locally (parameters, vals, loop variables...)."""
    if isinstance(node, (A.VarDecl, A.Param)):
        out.add(node.name)
    elif isinstance(node, A.For):
        out.add(node.var)
        if node.index_var:
            out.add(node.index_var)
    elif isinstance(node, A.Destructure):
        out.update(node.names)
    for c in children(node):
        binders(c, out)
    return out


def rewrite_qualified(decls, quals, mm):
    """`shapes.Circle(...)`, `shapes.area(c)`, `shapes.PI`: a module qualifier followed by one of its
    names becomes a plain name of the declaration (its internal name)."""
    if not quals:
        return
    for d in decls:
        local = binders(d, set())
        live = {q: m for q, m in quals.items() if q not in local}
        if live:
            _rewrite(d, live)


def _rewrite(node, quals):
    for k, v in list(vars(node).items()):
        if isinstance(v, list):
            for i, x in enumerate(v):
                if hasattr(x, "__dataclass_fields__"):
                    r = _qualified(x, quals)
                    if r is not None:
                        v[i] = r
                    else:
                        _rewrite(x, quals)
                elif isinstance(x, tuple):
                    for y in x:
                        if hasattr(y, "__dataclass_fields__"):
                            _rewrite(y, quals)
        elif hasattr(v, "__dataclass_fields__"):
            r = _qualified(v, quals)
            if r is not None:
                setattr(node, k, r)
            else:
                _rewrite(v, quals)


def _qualified(e, quals):
    if isinstance(e, A.Member) and not e.safe and isinstance(e.obj, A.Name) and e.obj.name in quals:
        mod = quals[e.obj.name]
        ds = mod.decls.get(e.name)
        if ds is None:
            raise NovaError(f"module {mod.label()} has no '{e.name}'", e.loc)
        if e.name in mod.private:
            raise NovaError(f"'{e.name}' is private to {mod.file}", e.loc)
        n = A.Name(e.loc, internal_name(ds[0]))
        n.qualified = True
        return n
    return None


def qualify_type(name, file, mm):
    """`shapes.Circle` in a type position -> the internal name, or None."""
    if mm is None or "." not in name:
        return None
    q, _, rest = name.partition(".")
    mod = mm.qualifiers.get(file, {}).get(q)
    if mod is None:
        return None
    head, _, tail = rest.partition(".")
    ds = mod.decls.get(head)
    if ds is None or head in mod.private:
        return None
    n = internal_name(ds[0])
    return n + ("." + tail if tail else "")
