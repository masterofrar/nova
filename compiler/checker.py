"""Nova type checker: resolves names, infers and checks types, annotates the AST.

Every expression gets `.ty`. Calls, names and members get extra fields that tell
the code generator what they refer to (see the `kind` attributes set below).
"""
from dataclasses import dataclass
from . import ast as A
from .types import *
from .diagnostics import NovaError, NovaErrors
from . import derive as D
from . import consteval as CE
from . import targets as TG
from . import modules as MOD
from . import androidgen


@dataclass(eq=False)
class VarInfo:
    name: str
    ty: Ty
    mutable: bool
    kind: str = "local"        # local | param | this
    smart: str = None          # smart-cast kind applied in this scope


class Scope:
    def __init__(self, parent=None):
        self.parent = parent
        self.vars = {}

    def lookup(self, name):
        s = self
        while s:
            if name in s.vars:
                return s.vars[name]
            s = s.parent
        return None

    def define(self, v):
        self.vars[v.name] = v
        return v


class FunCtx:
    def __init__(self, fun=None, ret=None, cls=None, this_ty=None, mut_this=False, is_lambda=False, ext_recv=None):
        self.fun = fun
        self.ret = ret
        self.cls = cls
        self.this_ty = this_ty
        self.mut_this = mut_this
        self.is_lambda = is_lambda
        self.labels = []
        self.loops = 0
        self.ext_recv = ext_recv
        self.inferred_ret = []
        self.unsafe = fun is not None and "unsafe" in getattr(fun, "modifiers", set())


OVERFLOW_OPS = {f"{k}{op}" for k in ("wrapping", "checked", "saturating") for op in ("Add", "Sub", "Mul")}

BUILTIN_FUNS = {"println", "print", "readLine", "catchPanic", "Array", "flow", "emit", "Ok", "Err", "maxOf", "minOf", "abs", "sqrt",
                "addressOf", "nullPtr", "sizeOf", "alignOf", "asm",
                "listOf", "mutableListOf", "emptyList", "panic", "assert", "TODO", "repeat",
                "floor", "ceil", "pow", "spawn", "async", "seq", "context", "taskScope", "parFor", "sleep", "delay", "cpuCount",
                "Shared", "Channel", "AtomicInt", "select", "setOf", "mutableSetOf", "hashSetOf", "emptySet",
                "mapOf", "mutableMapOf", "hashMapOf", "emptyMap", "Set", "with", "StringBuilder",
                "compareBy", "compareByDescending", "Rc", "Weak", "SharedRw", "AtomicBool"}


RESERVED_TYPES = {"Result", "List", "Slice", "MutableList", "Map", "MutableMap", "Set", "MutableSet", "Shared", "Channel", "Task", "Thread",
                  "Ptr", "CStr", "Int8", "Int16", "Int32", "Int64", "UInt8", "UInt16", "UInt32", "UInt64", "Float32",
                  "Rc", "Weak", "SharedRw", "AtomicBool",
                  "AtomicInt", "IntRange", "Int", "Float", "Bool", "Char", "String", "Unit", "Nothing", "Any",
                  # names the generated Rust relies on
                  "Show", "Str", "NMap", "Vec", "Option", "Some", "None", "Ok", "Err", "Rc", "Arc", "Self",
                  "Fn", "FnMut", "Clone", "Send", "Sync", "Default", "Iterator", "ListExt"}


class Checker:
    def __init__(self, program: A.Program):
        self.prog = program
        self.errors = []
        self.const_values = {}      # const val name -> value computed at compile time
        self.classes = {}
        self.enums = {}
        self.unions = {}
        self.funs = {}
        self.exts = {}       # (type key name, method name) -> FunInfo
        self.topvals = {}
        self.overloads = {}  # top-level name -> [FunInfo, ...]
        self.pending_bounds = []
        self.global_scope = Scope()
        self.ctx = None
        self.scope = None
        self.expr_lambdas = []
        self.aliases = {}
        self.used_features = set()
        self.calls = {}          # FunInfo of the standard library (None: the program) -> the functions it calls
        self.in_fun = None       # the function whose body is being checked
        self.local_fun_list = []
        self.local_outer = None
        self.fn_ok = set()       # ids of Name nodes where a closure may appear (callee / argument)
        self.local_funs = 0
        self.exports_to = None       # who calls the @export functions: "C", "Kotlin" (Android), or None: either could
        self.kotlin_lib = False      # building a library for Kotlin

    # ------------------------------------------------------------ errors
    def err(self, msg, loc, hint=None):
        if loc is not None and str(getattr(loc, "file", "")).startswith("<derive") and self.errors:
            return          # a follow-on of an error already reported for the @derive annotation
        self.errors.append(NovaError(msg, loc, hint))

    # ------------------------------------------------------------ declarations
    def run(self):
        if getattr(self, "target", None) is None:
            self.target = TG.host()
        self.modmap = getattr(self.prog, "modules", None)
        self.gname_reported = set()
        self.prog.decls = self.select_platform(self.prog.decls, top=True)
        self.run_macros()
        self.desugar_delegation(self.prog.decls)
        self.desugar_assoc(self.prog.decls)
        decls = self.prog.decls
        # pass 1: names
        for d in decls:
            if isinstance(d, A.ClassDecl):
                if d.name in RESERVED_TYPES:
                    self.err(f"'{d.name}' is a built-in type name; choose another name", d.loc)
                if d.name in self.classes or d.name in PRIMS:
                    self.err(f"'{d.name}' is already defined", d.loc)
                ci = ClassInfo(d.name, d, d.kind, set(d.modifiers))
                nat = self.native_info(d)
                if nat is not None:
                    ci.native = nat or d.name          # a standard-library type written in Rust
                for an, aa in getattr(d, "annotations", []):
                    if an == "feature" and aa and isinstance(aa[0].value, A.StrLit):
                        ci.feature = aa[0].value.value
                for (tn, bound) in d.type_params:
                    tv = TVar(tn)
                    ci.tparams.append(tv)
                    ci.tvars[tn] = tv
                ci.reflect, ci.derives = D.read_annotations(d, self.err)
                if ci.reflect and (d.kind == "interface" or "object" in d.modifiers):
                    self.err(f"@Reflect goes on classes, enums and unions, not on {'interfaces' if d.kind == 'interface' else 'objects'}", d.loc)
                    ci.reflect = False

                    ci.reflect = False
                if ci.derives and nat is None:
                    D.expand(d, ci.derives, decls, self.err)

                self.classes[d.name] = ci
            elif isinstance(d, A.EnumDecl):
                ei = EnumInfo(d.name, d.cases, d)
                ei.reflect, ei.derives = D.read_annotations(d, self.err)
                self.enums[d.name] = ei
            elif isinstance(d, A.UnionDecl):
                ui = UnionInfo(d.name, [], d)
                ui.reflect, ui.derives = D.read_annotations(d, self.err)
                if ui.derives:
                    self.err("@derive isn't supported on unions; a union compares like its members", d.loc)
                self.unions[d.name] = ui
            elif isinstance(d, A.TypeAlias):
                if d.name in self.aliases or d.name in PRIMS:
                    self.err(f"'{d.name}' is already defined", d.loc)
                self.aliases[d.name] = d.target
        # pass 2: hierarchy
        for info in self.classes.values():
            for (tn, bound) in info.decl.type_params:
                if bound is not None:
                    info.tvars[tn].bound = self.resolve_type(bound, info.tvars)
                elif getattr(info, "reflect", False):
                    # a generic @Reflect class reads and writes its T values as JSON and through
                    # reflection, so its type arguments must be JSON-able: Box<Int>, Box<Point>
                    info.tvars[tn].bound = JSONABLE
        for info in self.classes.values():
            d = info.decl
            if d.base:
                b = self.classes.get(self.type_name(d.base))
                if not b:
                    self.err(f"unknown base class '{d.base.name}'", d.base.loc)
                elif b.is_interface:
                    self.err(f"'{b.name}' is an interface; implement it without parentheses: `: {b.name}`", d.base.loc)
                elif not (b.is_open or b.is_abstract):
                    self.err(f"class '{b.name}' is final and cannot be inherited from",
                             d.base.loc, hint=f"mark it `open class {b.name}` to allow subclasses")
                else:
                    info.base = b
                    b.subclasses.append(info)
                    info.base_ty = self.resolve_type(A.TypeRef(d.base.loc, d.base.name, d.base.args), info.tvars)
            for itr in d.interfaces:
                i = self.classes.get(self.type_name(itr))
                if not i:
                    self.err(f"unknown interface '{itr.name}'", itr.loc)
                elif not i.is_interface:
                    if info.kind == "class" and info.base is None and (i.is_open or i.is_abstract):
                        self.err(f"'{i.name}' is a class; call its constructor: `: {i.name}()`", itr.loc)
                    else:
                        self.err(f"'{i.name}' is not an interface", itr.loc)
                else:
                    info.interfaces.append(i)
                    i.implementors.append(info)
                    if not hasattr(info, "iface_tys"):
                        info.iface_tys = []
                    info.iface_tys.append(self.resolve_type(A.TypeRef(itr.loc, itr.name, itr.args), info.tvars))
        # cycle check
        for info in self.classes.values():
            seen = set()
            c = info
            while c:
                if c.name in seen:
                    self.err(f"class '{info.name}' inherits from itself", info.decl.loc)
                    info.base = None
                    break
                seen.add(c.name)
                c = c.base
        # a subclass of a ref (or shared) class is one too
        for info in self.classes.values():
            if info.base is None:
                continue
            top = info.root()
            if is_ref_class(top):
                kind = "ref" if "ref" in top.modifiers else "shared"
                other = "shared" if kind == "ref" else "ref"
                if other in info.modifiers:
                    self.err(f"'{info.name}' can't be a {other} class: its base class '{top.name}' is a {kind} class", info.decl.loc)
                    info.modifiers.discard(other)
                info.modifiers.add(kind)
            elif is_ref_class(info):
                kind = "ref" if "ref" in info.modifiers else "shared"
                self.err(f"a {kind} class can only extend another {kind} class ('{info.base.name}' is a regular class)", info.decl.loc)
        for u in self.unions.values():
            u.members = [self.resolve_type(t) for t in u.decl.members]
        # pass 3: members and functions
        for info in self.classes.values():
            self.declare_members(info)
        for en in self.enums.values():
            self.declare_enum(en)
        for d in decls:
            if isinstance(d, A.FunDecl):
                f = self.declare_fun(d, None)
                if d.receiver:
                    key = self.type_key(f.receiver, True)
                    self.exts[(key, ("__prop_" if getattr(d, "ext_prop", False) else "") + d.name)] = f
                else:
                    self.add_overload(self.funs, self.overloads, f, d, "function")
        self.link_overloads()
        self.mark_recursive()
        for a, tv, info, loc, smap in self.pending_bounds:
            if not self.satisfies(a, self.subst(tv.bound, smap)):
                self.err(f"{a} isn't {tv.bound}, which '{info.name}' requires of {tv.name}", loc)
        self.pending_bounds = None
        for info in self.classes.values():
            if getattr(info, "derives", None) or getattr(info, "reflect", False):
                self.validate_derives(info)
        # pass 4: override checks
        for info in self.classes.values():
            self.check_overrides(info)
        self.check_borrowing_classes(decls)
        for info in self.classes.values():
            if getattr(info.decl, "variance", None):
                self.check_variance(info)
        # pass 5: top-level vals (in order)
        self.scope = self.global_scope
        for d in decls:
            if isinstance(d, A.TopVal):
                self.ctx = FunCtx()
                nerr = len(self.errors)
                self.check_var_decl(d.decl, top=True)
                if d.const and len(self.errors) == nerr:
                    self.fold_const_val(d.decl, d.decl.name)
        # pass 6: bodies
        for d in decls:
            if isinstance(d, A.FunDecl):
                f = getattr(d, "info", None)
                if f is not None:
                    self.check_fun_body(f)
            elif isinstance(d, A.ClassDecl):
                self.check_class_body(self.classes[d.name])
            elif isinstance(d, A.EnumDecl):
                self.check_enum_bodies(self.enums[d.name])
        self.finish_lambdas()
        self.check_thread_captures()
        self.note_features()
        if self.exports_to == "Kotlin":
            self.check_kotlin_exports()
        mode = getattr(self, "run_mode", None)
        if mode in ("test", "bench"):
            self.collect_tests(decls, mode)
        elif getattr(self, "lib_mode", False):
            if not any(getattr(f, "is_export", False) for f in self.funs.values()):
                self.err(f"a library needs at least one `@export fun` for {self.exports_to or 'C'} to call",
                         self.prog.loc)
        elif "main" not in self.funs and mode != "module":
            library = any(getattr(f, "is_export", False) for f in self.funs.values())
            if not (library and (mode == "check" or getattr(self, "editor", False))):       # looked at, not built
                self.err("the program has no `fun main()`", self.prog.loc,
                         hint="it has `@export` functions: build it as a library, with --lib" if library else None)
        elif "main" in self.funs and mode != "module":
            mf = self.funs["main"]
            if mf.ret not in (UNIT, INT) and not "async" in getattr(mf.decl, "modifiers", []):
                self.err(f"`main` returns Unit, or an Int that becomes the program's exit code (not {mf.ret})",
                         mf.decl.loc if mf.decl is not None else self.prog.loc)
        if self.errors:
            raise NovaErrors(self.errors)
        if getattr(self, "macro_stage", False):
            return self           # macros run in the compiler: ownership rules don't apply to them
        from .ownership import check_ownership
        self.errors = check_ownership(self)
        if self.errors:
            raise NovaErrors(self.errors)
        from .borrows import check_borrows
        self.errors = check_borrows(self)
        if self.errors:
            raise NovaErrors(self.errors)
        return self

    def check_kotlin_exports(self):
        """What can only be checked once every function's return type is known."""
        androidgen.check_names(self)
        for f in androidgen.exports(self):
            ret = self.fun_ret(f, f.decl.loc)
            if ret is not ERROR and not androidgen.ret_ok(ret):
                self.err(f"a {ret} can't be returned to Kotlin; {androidgen.USE}, or a Result<T, String> of them "
                         f"(for anything else, return JSON text)", f.decl.loc)

    def collect_tests(self, decls, mode):
        """`nova test` / `nova bench`: find the @Test (or @Bench) functions of the file."""
        want = "Test" if mode == "test" else "Bench"
        found = []
        for d in decls:
            if not isinstance(d, A.FunDecl):
                continue
            names = [n for n, _ in getattr(d, "annotations", [])]
            if "Test" not in names and "Bench" not in names:
                continue
            f = getattr(d, "info", None)
            if f is None:
                continue
            what = "@Test" if "Test" in names else "@Bench"
            if f.params or getattr(d, "type_params", None) or f.receiver is not None:
                self.err(f"a {what} function takes no parameters", d.loc)
                continue
            if f.ret not in (UNIT, None) or "async" in f.modifiers:
                self.err(f"a {what} function returns nothing (use assertions to check results)", d.loc)
                continue
            if want in names:
                found.append(f)
        if not found and not self.errors:
            self.err(f"this file has no @{want} functions", self.prog.loc,
                     hint=f"mark a function with @{want}, e.g. @{want} fun addsNumbers() {{ ... }}")
        self.tests = found

    def all_functions(self):
        """Every function with a body: top-level, extension, local, methods, statics, enum methods."""
        out, seen = [], set()

        def add(f):
            if isinstance(f, FunInfo) and f.decl is not None and f.decl.body is not None and id(f) not in seen:
                seen.add(id(f))
                out.append(f)
        for f in list(self.funs.values()) + list(self.exts.values()) + list(self.local_fun_list):
            add(f)
        for group in getattr(self, "overloads", {}).values():
            for f in group:
                add(f)
        for info in self.classes.values():
            for m in info.methods.values():
                add(m)
            for group in getattr(info, "overloads", {}).values():
                for m in group:
                    add(m)
            for sm in info.statics.values():
                add(sm)
            for group in getattr(info, "static_overloads", {}).values():
                for m in group:
                    add(m)
            for fld in info.fields.values():
                add(fld.getter)
                add(fld.setter)
            add(getattr(info, "deinit", None))
        for en in self.enums.values():
            for m in en.methods.values():
                add(m)
        return out

    def type_key(self, t, exact=False):
        """Extension-table key. With exact, a concrete instantiation (Sequence<Int>) gets its own key."""
        t = strip_ref(t)
        if isinstance(t, NullableTy):
            t = t.inner
        if isinstance(t, Prim):
            return t.name
        if exact and isinstance(t, ClassTy) and t.args and not any(self.has_tvar(a) for a in t.args):
            return t.info.name + "_" + "_".join(self.type_key(a, True) for a in t.args)
        if isinstance(t, (ClassTy, EnumTy, UnionTy)):
            return t.info.name
        if isinstance(t, ListTy):
            return "List"
        if isinstance(t, MapTy):
            return "Map"
        return str(t)

    def has_tvar(self, t):
        t = strip_ref(t)
        if isinstance(t, TVar):
            return True
        if isinstance(t, NullableTy):
            return self.has_tvar(t.inner)
        if isinstance(t, ListTy):
            return self.has_tvar(t.elem)
        if isinstance(t, MapTy):
            return self.has_tvar(t.k) or self.has_tvar(t.v)
        if isinstance(t, ClassTy):
            return any(self.has_tvar(a) for a in t.args)
        return False

    def find_ext(self, bt, name, loc=None):
        def look(n):
            return self.exts.get((self.type_key(bt, True), n)) or self.exts.get((self.type_key(bt), n))
        mm = getattr(self, "modmap", None)
        if mm is None or loc is None or loc.file not in mm.files:
            return look(name)
        pre = "__prop_" if name.startswith("__prop_") else ""
        base = name[len(pre):]
        t = self.table_name(base, loc)
        if t is not None and t != base:
            r = look(pre + t)
            if r is not None:
                return r
        r = look(name)
        if r is not None and t is None:
            owner = mm.owner.get(base)
            if owner is not None and owner.file != loc.file and getattr(r, "decl", None) is not None \
                    and not str(r.decl.loc.file).startswith("<"):
                key = (loc.file, loc.line, loc.col, base)
                if key not in self.gname_reported:
                    self.gname_reported.add(key)
                    self.err(f"the extension '{base}' is declared in {owner.file}, which this file doesn't import", loc,
                             hint=f"add `import {owner.label()}.{base}` (or `import {owner.label()}.*`) at the top")
        return r

    def cur_tvars(self):
        tv = {}
        ctx = self.ctx
        if ctx is not None:
            if ctx.cls is not None:
                tv.update(ctx.cls.tvars)
            if ctx.fun is not None:
                tv.update(getattr(ctx.fun, "tvars", {}) or {})
        return tv

    def rt(self, tr):
        """Resolve a type written inside a function body (type parameters in scope)."""
        return self.resolve_type(tr, self.cur_tvars())

    # ---------------------------------------------------------------- variance (out T / in T)

    def mentions(self, t, name):
        t = t if t is not None else None
        if t is None:
            return False
        if isinstance(t, TVar):
            return t.name == name
        if isinstance(t, (RefTy,)):
            return self.mentions(t.inner, name)
        if isinstance(t, NullableTy):
            return self.mentions(t.inner, name)
        if isinstance(t, ListTy):
            return self.mentions(t.elem, name)
        if isinstance(t, MapTy):
            return self.mentions(t.k, name) or self.mentions(t.v, name)
        if isinstance(t, FnTy):
            return any(self.mentions(p, name) for p in t.params) or self.mentions(t.ret, name)
        if isinstance(t, ClassTy):
            return any(self.mentions(a, name) for a in t.args)
        if isinstance(t, ResultTy):
            return self.mentions(t.ok, name) or self.mentions(t.err, name)
        return False

    def check_variance(self, info):
        """`class Box<out T>`: T is only handed out (val properties, return types), so a Box<Circle>
        can be used as a Box<Shape>. `in T`: T is only taken in (parameters)."""
        loc = info.decl.loc
        for name, var in info.decl.variance.items():
            for f in info.fields.values():
                if f.ty is None or not self.mentions(f.ty, name) or f.visibility == "private":
                    continue
                if var == "in":
                    self.err(f"'{name}' is declared `in`, so property '{f.name}' can't have it in its type", f.loc or loc,
                             hint=f"make it private, or drop `in` from {name}")
                elif f.mutable:
                    self.err(f"'{name}' is declared `out`, so '{f.name}' can't be a `var`", f.loc or loc,
                             hint=f"make it a `val`, or drop `out` from {name}")
                elif not (isinstance(f.ty, TVar) or (isinstance(f.ty, NullableTy) and isinstance(f.ty.inner, TVar))
                          or (isinstance(f.ty, ListTy) and isinstance(f.ty.elem, TVar))):
                    self.err(f"an `out` type parameter can be used in properties as {name}, {name}? or List<{name}> "
                             f"in this version (not {f.ty})", f.loc or loc)
            for m in info.methods.values():
                if m.decl is None or "private" in m.modifiers or getattr(m.decl, "accessor_of", None):
                    continue
                if var == "out" and any(self.mentions(p.ty, name) for p in m.params):
                    self.err(f"'{name}' is declared `out`, so it can't be a parameter type of '{m.name}'",
                             m.decl.loc, hint=f"a {info.name}<Circle> may be used as a {info.name}<Shape>; "
                                              f"a {name} parameter would then accept any Shape")
                if var == "in" and self.mentions(self.fun_ret(m, None), name):
                    self.err(f"'{name}' is declared `in`, so it can't be the return type of '{m.name}'", m.decl.loc)

    def variance_ok(self, src, dst):
        """src -> dst for the same generic class, using its `out`/`in` declarations.
        Final classes convert their data (`out` only); interfaces and open classes are wrapped in an
        adapter that converts what goes in and out of every method."""
        info = src.info
        var = getattr(info.decl, "variance", None) or {}
        if not var or len(src.args) != len(dst.args):
            return False
        poly = info.polymorphic or info.is_interface
        for tv, a, b in zip(info.tparams, src.args, dst.args):
            if a.key() == b.key():
                continue
            v = var.get(tv.name)
            if v == "out" and self.assignable(a, b):
                continue
            if v == "in" and poly and self.assignable(b, a):
                continue
            return False          # `in` on a final class: its data can't be converted backwards
        if poly and self.adapt_problem(info):
            self.variance_hint = self.adapt_problem(info)
            return False
        return True

    def adapter_traits(self, info):
        """Every trait an adapter for `info` must implement: (class or interface, its type
        parameters mapped to types over info's own type parameters)."""
        out, seen = [], set()

        def add(j, sub):
            if j.name in seen:
                return
            seen.add(j.name)
            out.append((j, sub))
            supers = ([j.base_ty] if j.base is not None and j.base.polymorphic else []) + list(getattr(j, "iface_tys", []))
            for st in supers:
                st2 = self.subst(st, sub)
                if isinstance(st2, ClassTy):
                    add(st2.info, {tv.name: a for tv, a in zip(st2.info.tparams, st2.args)})
        add(info, {tv.name: tv for tv in info.tparams})
        return out

    def adapter_methods(self, j):
        if j.is_interface:
            return list(j.methods.values())
        return [m for m in j.methods.values() if not m.is_override and m.name != "toString"]

    def adapt_problem(self, info):
        """Why an adapter can't be made for this interface/open class (or None)."""
        if hasattr(info, "_adapt_problem"):
            return info._adapt_problem
        var = getattr(info.decl, "variance", None) or {}
        variant = {n: v for n, v in var.items() if v in ("in", "out")}

        def ok(t, pos):
            """pos: 'ret' (handed out) or 'param' (taken in)."""
            if not any(self.mentions(t, n) for n in variant):
                return True
            if isinstance(t, TVar):
                return (variant[t.name] == "out") == (pos == "ret")
            if isinstance(t, NullableTy):
                return ok(t.inner, pos)
            if type(t) is ListTy:
                return ok(t.elem, pos)
            if isinstance(t, RefTy) and pos == "param" and not t.mut:
                return ok(t.inner, pos)
            return False

        problem = None
        for j, sub in self.adapter_traits(info):
            if getattr(j, "view", False):
                problem = f"{j.name} holds borrows"
                break
            for m in self.adapter_methods(j):
                if m.type_params and any(tv.name not in j.tvars for tv in m.type_params):
                    if any(self.mentions(self.subst(p.ty, sub), n) for p in m.params for n in variant):
                        problem = f"generic method '{m.name}' uses a converted type parameter"
                        break
                for p in m.params:
                    if not ok(self.subst(p.ty, sub), "param"):
                        problem = f"'{m.name}' takes a {self.subst(p.ty, sub)}"
                        break
                if problem:
                    break
                ret = self.subst(self.fun_ret(m, None), sub)
                if ret is not None and not ok(ret, "ret"):
                    problem = f"'{m.name}' returns a {ret}"
                    break
            if problem:
                break
            if not j.is_interface:
                for f in j.fields.values():
                    if not f.stored or f.ty is None:
                        continue
                    if f.mutable and f.visibility != "private":
                        problem = f"{j.name} has a public `var` property '{f.name}'"
                        break
                    ft = self.subst(f.ty, sub)
                    if any(self.mentions(ft, n) for n, v in variant.items() if v == "in") or not ok(ft, "ret"):
                        problem = f"{j.name}'s property '{f.name}' is a {ft}"
                        break
            if problem:
                break
        info._adapt_problem = problem
        return problem

    # ---------------------------------------------------------------- classes that hold borrows

    def holds_borrow(self, t):
        """Does a value of type t contain a borrow (ref, Slice, or a borrowing class)?"""
        if isinstance(t, RefTy):
            return True
        if isinstance(t, NullableTy):
            return self.holds_borrow(t.inner)
        if isinstance(t, ListTy) and not isinstance(t, SliceTy):
            return self.holds_borrow(t.elem)
        if isinstance(t, ClassTy):
            return bool(getattr(t.info, "view", False))
        return False

    def check_borrowing_classes(self, decls):
        """A class whose properties hold `ref`/Slice values is a *borrowing class*: its objects borrow
        from what they were built with (Rust: a struct with a lifetime)."""
        changed = True
        while changed:                       # a class holding a borrowing class borrows too
            changed = False
            for info in self.classes.values():
                if getattr(info, "view", False) or getattr(info, "native", None):
                    continue
                if any(f.stored and f.ty is not None and self.holds_borrow(f.ty) for f in info.fields.values()):
                    info.view = True
                    info.view_mut = any(f.stored and isinstance(f.ty, RefTy) and f.ty.mut for f in info.fields.values())
                    changed = True
        for info in self.classes.values():
            if not getattr(info, "view", False):
                continue
            loc = info.decl.loc if info.decl is not None else None
            why = None
            if info.polymorphic or info.is_open or info.is_abstract or info.base is not None:
                why = "be open or abstract, or extend another class"
            elif info.interfaces or info.is_interface:
                why = "implement an interface"
            elif getattr(info, "reflect", False) or "Json" in getattr(info, "derives", ()):
                why = "be @Reflect or @derive(Json)"
            elif "object" in info.modifiers or "object_value" in info.modifiers:
                why = "be an object"
            if why:
                self.err(f"'{info.name}' holds a borrowed value (ref or Slice), so it can't {why}", loc,
                         hint="store an owned copy instead, or keep the borrowing part in a separate class")
        for d in decls:
            if isinstance(d, A.TopVal) and getattr(d.decl, "var", None) is not None \
                    and self.holds_borrow(d.decl.var.ty):
                self.err("a top-level value can't hold a borrowed value", d.loc)

    def check_borrow_return(self, f, d):
        """A function returning a borrowed value must say what it borrows from: exactly one
        borrowed parameter (methods borrow from `this`)."""
        ret = f.ret
        if ret is None or not self.holds_borrow(ret) or f.owner is not None:
            return
        n = sum(1 for p in f.params if self.holds_borrow(p.ty)) + (1 if f.receiver is not None else 0)
        if n != 1:
            what = "has no borrowed parameter" if n == 0 else f"has {n} borrowed parameters"
            self.err(f"'{d.name}' returns a borrowed value ({ret}) but {what}; "
                     f"it must borrow from exactly one `ref` parameter", d.loc,
                     hint="return an owned copy instead (e.g. `.toList()` or `.copy()`)" if n == 0 else
                     "take only one borrowed parameter, or return an owned copy")

    # ---------------------------------------------------------------- user macros (@macro)

    def run_macros(self):
        """`@macro fun Name(t: TypeDecl): String` runs while compiling, for every `@derive(Name)`;
        the Nova code it returns becomes part of the program."""
        from . import consteval as CE
        from .parser import Parser, prelude_decls, hoist_nested
        from .lexer import tokenize
        from .diagnostics import register_source
        import copy as _copy
        decls = self.prog.decls
        self.macro_output = []
        if getattr(self, "macro_stage", False):
            return                    # checking the macros themselves
        macros = {d.name: d for d in decls if isinstance(d, A.FunDecl) and d.receiver is None
                  and any(a[0] == "macro" for a in getattr(d, "annotations", []) or [])}
        self.macro_output = []
        if not macros:
            return
        uses = []
        for d in decls:
            if not isinstance(d, (A.ClassDecl, A.EnumDecl)):
                continue
            for ann in getattr(d, "annotations", []) or []:
                if ann[0] != "derive":
                    continue
                keep = []
                for a in ann[1]:
                    if isinstance(a.value, A.Name) and a.value.name in macros:
                        uses.append((d, a.value.name))
                    else:
                        keep.append(a)
                ann[1][:] = keep
            d.annotations = [a for a in d.annotations if not (a[0] == "derive" and not a[1])]
        # check the macros on their own: they see the standard library and each other
        helpers = [_copy.deepcopy(d) for d in decls if isinstance(d, A.FunDecl) and d.receiver is None
                   and (d.name in macros or "const" in d.modifiers)]
        stage = Checker(A.Program(self.prog.loc, prelude_decls() + helpers, []))
        stage.target = self.target
        stage.run_mode = "module"
        stage.macro_stage = True
        try:
            stage.run()
        except NovaErrors as es:
            self.errors += es.errors
            return
        for name in {nm for _, nm in uses}:      # other @macro functions are helpers
            f = stage.funs.get(name)
            if f is None:
                continue
            td = stage.classes.get("TypeDecl")
            if len(f.params) != 1 or not (isinstance(f.params[0].ty, ClassTy) and f.params[0].ty.info is td) \
                    or f.ret is not STRING:
                self.err(f"a @macro takes a TypeDecl and returns the code to add: fun {name}(t: TypeDecl): String",
                         macros[name].loc)
                return
        interp = CE.MacroInterp(stage)
        added = []
        for d, name in uses:
            f = stage.funs[name]
            try:
                code = interp.call(f, [self.type_decl_value(d)], d.loc)
            except (CE.ConstFail, CE.NotConst) as ex:
                self.err(f"macro '{name}' failed for {d.name}: {ex.msg}", ex.loc or d.loc)
                continue
            if not isinstance(code, str):
                self.err(f"macro '{name}' must return a String of Nova code", d.loc)
                continue
            file = f"<macro {name} for {d.name}>"
            register_source(file, code)
            self.macro_output.append((file, code))
            try:
                prog = Parser(tokenize(code, file)).parse_program()
            except NovaError as ex:
                self.err(f"macro '{name}' made code that doesn't parse for {d.name}: {ex.message}", d.loc,
                         hint="see the code it made with `nova expand <file>`")
                continue
            added += prog.decls
        # `extend User { ... }` from a macro: the members go into User itself
        by_name = {}
        for d in decls:
            if isinstance(d, (A.ClassDecl, A.EnumDecl)):
                by_name.setdefault(getattr(d, "short", d.name), d)
                by_name[d.name] = d
        rest = []
        for x in added:
            if isinstance(x, A.ClassDecl) and getattr(x, "extend", False):
                target = by_name.get(x.name)
                if target is None:
                    self.err(f"`extend {x.name}`: no class named {x.name}", x.loc)
                    continue
                for m in x.members:
                    if isinstance(m, A.Companion):
                        comp = next((c for c in target.members if isinstance(c, A.Companion)), None)
                        if comp is None:
                            target.members.append(m)
                        else:
                            comp.members.extend(m.members)
                    else:
                        target.members.append(m)
            else:
                rest.append(x)
        # macros only run while compiling
        self.prog.decls = [d for d in decls if not (isinstance(d, A.FunDecl) and d.name in macros)] + rest

    def type_decl_value(self, d):
        """The compile-time TypeDecl describing a declaration."""
        from . import consteval as CE
        from .derive import type_text

        def ann_texts(anns):
            out = []
            for an, aa in anns or []:
                if an in ("derive", "native", "feature", "macro"):
                    continue
                vals = []
                for a in aa:
                    v = a.value
                    if isinstance(v, A.StrLit):
                        vals.append('"' + v.value + '"')
                    elif isinstance(v, (A.IntLit, A.FloatLit)):
                        vals.append(str(v.value))
                    elif isinstance(v, A.BoolLit):
                        vals.append("true" if v.value else "false")
                    elif isinstance(v, A.Name):
                        vals.append(v.name)
                out.append(an + (f"({', '.join(vals)})" if vals else ""))
            return out
        fields, methods, cases = [], [], []
        if isinstance(d, A.ClassDecl):
            kind = "interface" if d.kind == "interface" else ("object" if "object" in d.modifiers else
                                                              ("data class" if "data" in d.modifiers else "class"))
            for p in d.params:
                if getattr(p, "prop", None):
                    fields.append(CE.MObj("FieldDecl", {"name": p.name, "type": type_text(p.type),
                                                        "mutable": p.prop == "var", "hasDefault": p.default is not None,
                                                        "annotations": ann_texts(getattr(p, "annotations", []))}))
            for m in d.members:
                if isinstance(m, A.PropDecl):
                    fields.append(CE.MObj("FieldDecl", {"name": m.name, "type": type_text(m.type) if m.type else "?",
                                                        "mutable": m.mutable, "hasDefault": m.init is not None,
                                                        "annotations": ann_texts(getattr(m, "annotations", []))}))
                elif isinstance(m, A.FunDecl):
                    methods.append(m.name)
            tps = [n for n, _ in d.type_params]
        else:
            kind = "enum"
            cases = list(d.cases)
            methods = [m.name for m in d.members if isinstance(m, A.FunDecl)]
            tps = []
        return CE.MObj("TypeDecl", {"name": getattr(d, "display", d.name), "kind": kind, "fields": fields,
                                    "methods": methods, "cases": cases, "typeParams": tps,
                                    "annotations": ann_texts(getattr(d, "annotations", []))})

    # ---------------------------------------------------------------- delegation (`by`)

    def desugar_enum_bodies(self, d):
        """PLUS { override fun apply(...) = a + b }: the enum's method becomes a `when (this)`
        over the cases that override it, falling back to its own body."""
        overrides = {}            # method name -> [(case, FunDecl)]
        for case, members in d.case_bodies.items():
            for m in members:
                if not isinstance(m, A.FunDecl):
                    self.err(f"{case} {{ }} can only override functions in this version", m.loc)
                    continue
                if "override" not in m.modifiers:
                    self.err(f"'{m.name}' in {case} must be marked `override` (declare it in the enum)", m.loc)
                    continue
                overrides.setdefault(m.name, []).append((case, m))
        by_name = {m.name: m for m in d.members if isinstance(m, A.FunDecl)}
        for name, items in overrides.items():
            base = by_name.get(name)
            if base is None:
                self.err(f"'{name}' overrides nothing: declare `abstract fun {name}(...)` in enum {d.name}", items[0][1].loc)
                continue
            branches = []
            for case, m in items:
                if len(m.params) != len(base.params):
                    self.err(f"'{name}' in {case} must take the same parameters as in the enum", m.loc)
                    continue
                body = m.body
                # the case's own parameter names stand for the enum method's
                ren = {p.name: b.name for p, b in zip(m.params, base.params) if p.name != b.name}
                if ren:
                    def visit(n):
                        if isinstance(n, A.Name) and n.name in ren:
                            n.name = ren[n.name]
                    self.walk(body, visit)
                blk = body if isinstance(body, A.Block) else A.Block(m.loc, [A.ExprStmt(m.loc, body)])
                cond = A.Member(m.loc, A.Name(m.loc, d.name), case)
                branches.append(A.WhenBranch([cond], blk, m.loc))
            missing = [c for c in d.cases if c not in {cs for cs, _ in items}]
            if base.body is None:
                if missing:
                    self.err(f"enum {d.name}: {', '.join(missing)} must override the abstract '{name}'", d.loc)
                    continue
            else:
                blk = base.body if isinstance(base.body, A.Block) else A.Block(base.loc, [A.ExprStmt(base.loc, base.body)])
                branches.append(A.WhenBranch([], blk, base.loc))
            w = A.WhenExpr(base.loc, A.This(base.loc), branches)
            unit = base.ret is None or base.ret.name == "Unit"
            base.body = A.Block(base.loc, [A.ExprStmt(base.loc, w)]) if unit else w
            base.modifiers = set(base.modifiers) - {"abstract"}
        d.case_bodies = {}

    def inner_changes_outer(self, d, od):
        """Does inner class d assign to the outer class's properties or call its `mut fun`s?"""
        outer_fields = {p.name for p in od.params if p.prop} | \
            {m.name for m in od.members if isinstance(m, A.PropDecl)}
        outer_mut = {m.name for m in od.members if isinstance(m, A.FunDecl) and "mut" in m.modifiers}
        own = {p.name for p in d.params} | {m.name for m in d.members if isinstance(m, (A.PropDecl, A.FunDecl))}

        def root(t):
            while isinstance(t, (A.Member, A.Index)):
                if isinstance(t, A.Member) and isinstance(t.obj, A.This):
                    return None
                t = t.obj
            return t.name if isinstance(t, A.Name) else None
        for n in self.ast_nodes(d.members):
            if isinstance(n, A.Assign):
                r = root(n.target)
                if r in outer_fields and r not in own:
                    return True
            elif isinstance(n, A.Unary) and n.op in ("++", "--", "post++", "post--"):
                r = root(n.operand)
                if r in outer_fields and r not in own:
                    return True
            elif isinstance(n, A.Call) and isinstance(n.callee, A.Name) and n.callee.name in outer_mut \
                    and n.callee.name not in own:
                return True
            elif isinstance(n, A.Call) and isinstance(n.callee, A.Member) and n.callee.name in \
                    ("add", "remove", "clear", "put", "set", "addAll", "removeAt", "insert", "sort", "removeLast") \
                    and root(n.callee.obj) in outer_fields and root(n.callee.obj) not in own:
                return True
        return False

    def inner_outer_member(self, name, loc, field):
        """Inside an inner class: `name` that belongs to the outer object -> `this.__outer.name`."""
        cls = self.ctx.cls if self.ctx is not None else None
        while cls is not None:
            io = getattr(cls.decl, "inner_of", None) if cls.decl is not None else None
            if io is None:
                return None
            if (cls.find_field(name) if field else cls.find_method(name)) is not None:
                return None
            if self.scope.lookup(name) is not None:
                return None
            oi = self.classes.get(io)
            if oi is None:
                return None
            if (oi.find_field(name) if field else oi.find_method(name)) is not None:
                return A.Member(loc, A.Member(loc, A.This(loc), "__outer"), name)
            return None
        return None

    def check_delegated_local(self, s):
        """`val x by lazy { }` in a function: a hidden local holds the delegate; reading x calls
        getValue(), assigning it (for a `var`) calls setValue()."""
        self.delegated_n = getattr(self, "delegated_n", 0) + 1
        hidden = f"__{s.name}_by{self.delegated_n}"
        hd = A.VarDecl(s.loc, hidden, None, s.delegate, True)
        self.check_var_decl(hd)
        s.hidden_decl = hd
        get = A.Call(s.loc, A.Member(s.loc, A.Name(s.loc, hidden), "getValue"), [])
        t = self.check_expr(get)
        if s.type is not None:
            dt = self.rt(s.type)
            self.expect_assignable(get, dt)
            t = dt
        t = strip_ref(t)
        v = self.scope.define(VarInfo(s.name, t, s.mutable))
        v.delegate_var = hidden
        v.decl_loc = s.loc
        s.var = v
        s.decl_ty = t

    def delegated_read(self, e, v):
        call = A.Call(e.loc, A.Member(e.loc, A.Name(e.loc, v.delegate_var), "getValue"), [])
        e.kind = "delegated"
        e.call = call
        return strip_ref(self.check_expr(call))

    # ---------------------------------------------------------------- associated types

    @staticmethod
    def ast_nodes(root):
        """Every AST node under root (including TypeRefs inside type-parameter lists)."""
        stack = [root]
        while stack:
            n = stack.pop()
            if isinstance(n, (list, tuple)):
                stack.extend(n)
                continue
            if not hasattr(n, "__dataclass_fields__"):
                continue
            yield n
            for k in n.__dataclass_fields__:
                if k in ("loc",):
                    continue
                v = getattr(n, k, None)
                if isinstance(v, (list, tuple)) or hasattr(v, "__dataclass_fields__"):
                    stack.append(v)

    def desugar_assoc(self, decls):
        """Associated types become type parameters:
            interface Container { type Item }      ->  interface Container<Item>
            class Bag : Container { type Item = Int }  ->  class Bag : Container<Int>
            fun <C : Container> f(c: C): C.Item      ->  fun <C : Container<C__Item>, C__Item> f(c: C): C__Item
        and the hidden C__Item is worked out from C wherever C is known."""
        nodes = list(self.ast_nodes(decls))
        classes = [n for n in nodes if isinstance(n, A.ClassDecl)]
        if not any(isinstance(m, A.AssocType) for c in classes for m in c.members):
            return
        assoc, base_n = {}, {}            # interface -> [assoc names]; interface -> count of its own params
        for d in classes:
            if d.kind == "interface":
                names = [m for m in d.members if isinstance(m, A.AssocType) and m.target is None]
                base_n[d.name] = len(d.type_params)
                if names:
                    assoc[d.name] = [m.name for m in names]
                    d.assoc_names = assoc[d.name]
                    d.type_params = list(d.type_params) + [(m.name, m.bound) for m in names]
                    d.members = [m for m in d.members if m not in names]

        def bindings(d):
            return {m.name: m.target for m in d.members if isinstance(m, A.AssocType) and m.target is not None}

        def fill_super(d, tr, declare):
            """Complete `Container` in d's supertypes: by d's `type Item = X`, or (interfaces) pass it on."""
            names = assoc[tr.name]
            if any(getattr(a, "assoc_name", None) for a in tr.args) or len(tr.args) != base_n.get(tr.name, 0):
                return False
            b = bindings(d)
            for n in names:
                if n in b:
                    tr.args.append(b[n])
                elif declare:
                    if d.name not in assoc:
                        assoc[d.name] = []
                    if n not in assoc[d.name]:
                        assoc[d.name].append(n)
                        d.assoc_names = assoc[d.name]
                        d.type_params = list(d.type_params) + [(n, None)]
                    tr.args.append(A.TypeRef(tr.loc, n))
                else:
                    self.err(f"'{d.name}' implements {tr.name}, so it must say which type its {n} is: "
                             f"`type {n} = ...`", d.loc)
                    tr.args.append(A.TypeRef(tr.loc, "Int"))
            return True

        assoc_bound = {}
        for d in classes:
            if d.kind == "interface" and d.name in assoc:
                for n, b in d.type_params:
                    if n in assoc[d.name] and b is not None:
                        assoc_bound[(d.name, n)] = b
        # interfaces that extend one with associated types (to a fixpoint)
        changed = True
        while changed:
            changed = False
            for d in classes:
                if d.kind == "interface":
                    for tr in d.interfaces:
                        if tr.name in assoc and fill_super(d, tr, declare=True):
                            changed = True
        # named type arguments anywhere:  Container<Item = Int>
        for n in nodes:
            if isinstance(n, A.TypeRef) and any(getattr(a, "assoc_name", None) for a in n.args):
                names = assoc.get(n.name)
                pos = [a for a in n.args if not getattr(a, "assoc_name", None)]
                named = {a.assoc_name: a for a in n.args if getattr(a, "assoc_name", None)}
                if names is None:
                    self.err(f"'{n.name}' has no associated types", n.loc)
                    n.args = pos
                    continue
                for k in named:
                    if k not in names:
                        self.err(f"'{n.name}' has no associated type '{k}'", n.loc)
                missing = [k for k in names if k not in named]
                if missing:
                    self.err(f"say which type {n.name}'s {missing[0]} is: {n.name}<{missing[0]} = ...>", n.loc)
                n.args = pos + [named.get(k, A.TypeRef(n.loc, "Int")) for k in names]
        # classes implementing them
        class_bind = {}
        for d in classes:
            if d.kind != "interface":
                for tr in list(d.interfaces) + ([d.base] if d.base is not None else []):
                    if tr is not None and tr.name in assoc:
                        fill_super(d, tr, declare=False)
                b = bindings(d)
                if b:
                    class_bind[d.name] = b
                    owned = set(n for tr in d.interfaces if tr.name in assoc for n in assoc[tr.name])
                    for k in b:
                        if k not in owned:
                            self.err(f"'type {k} = ...' only goes in a class implementing an interface with `type {k}`", d.loc)
                    # `Item` inside the class means its binding
                    for n in self.ast_nodes(d.members):
                        if isinstance(n, A.TypeRef) and n.name in b and not n.args:
                            tgt = b[n.name]
                            n.name, n.args = tgt.name, list(tgt.args)
                            n.fn_params, n.fn_ret = tgt.fn_params, tgt.fn_ret
                            n.nullable = n.nullable or tgt.nullable
                d.members = [m for m in d.members if not isinstance(m, A.AssocType)]
            else:
                stray = [m for m in d.members if isinstance(m, A.AssocType)]
                if stray:
                    d.members = [m for m in d.members if not isinstance(m, A.AssocType)]
        # type parameters bounded by such an interface get hidden companions:  C -> C__Item
        holders = [n for n in nodes if isinstance(n, (A.FunDecl, A.ClassDecl)) and getattr(n, "type_params", None)]
        for h in holders:
            hidden = {}
            extra = []
            for (name, bound) in list(h.type_params):
                if bound is None or bound.name not in assoc or len(bound.args) != base_n.get(bound.name, 0):
                    continue
                for k, an in enumerate(assoc[bound.name]):
                    hn = f"{name}__{an}"
                    extra.append((hn, assoc_bound.get((bound.name, an))))
                    bound.args.append(A.TypeRef(bound.loc, hn))
                    hidden[hn] = (name, bound.name, base_n.get(bound.name, 0) + k)
            if hidden:
                h.type_params = list(h.type_params) + extra
                h.assoc_hidden = hidden
                tps = {v[0] for v in hidden.values()}
                for n in self.ast_nodes(h):
                    if isinstance(n, A.TypeRef) and "." in n.name:
                        owner, _, an = n.name.partition(".")
                        if owner in tps and f"{owner}__{an}" in hidden:
                            n.name = f"{owner}__{an}"
        # Bag.Item for a concrete class
        for n in nodes:
            if isinstance(n, A.TypeRef) and "." in n.name:
                owner, _, an = n.name.partition(".")
                if owner in class_bind and an in class_bind[owner]:
                    tgt = class_bind[owner][an]
                    n.name, n.args = tgt.name, list(tgt.args)

    def fill_assoc(self, decl, subst):
        """Work out hidden associated-type parameters (C__Item) from what C is."""
        for h, (owner, iname, k) in (getattr(decl, "assoc_hidden", None) or {}).items():
            if h in subst or owner not in subst:
                continue
            t = strip_ref(subst[owner])
            if isinstance(t, TVar) and isinstance(t.bound, ClassTy):
                t = t.bound
            iface = self.classes.get(iname)
            if isinstance(t, ClassTy) and iface is not None and (t.info is iface or t.info.is_subclass_of(iface)):
                v = self.view(t, iface)
                if k < len(v.args):
                    subst[h] = v.args[k]

    def desugar_delegation(self, decls):
        """`val x by D` -> a hidden field holding D and a getter/setter calling D.getValue()/setValue();
        `class C : I by impl` -> forwarding methods for I's members that C doesn't declare."""
        import copy as _copy
        by_name = {d.name: d for d in decls if isinstance(d, A.ClassDecl)}
        for d in decls:
            if isinstance(d, A.TopVal) and getattr(d.decl, "delegate", None) is not None:
                dl = d.decl.delegate
                if isinstance(dl, A.Call) and isinstance(dl.callee, A.Name) and dl.callee.name == "lazy" \
                        and len(dl.args) == 1 and isinstance(dl.args[0].value, A.Lambda):
                    # a top-level val is computed when first used already
                    d.decl.init = A.Call(dl.loc, A.Name(dl.loc, "run"), [A.Arg(dl.args[0].value)])
                else:
                    self.err("a top-level property can only be delegated to `lazy { }`", dl.loc,
                             hint="put the property in a class or object to use another delegate")
                d.decl.delegate = None
                continue
            if isinstance(d, A.EnumDecl) and getattr(d, "case_bodies", None):
                self.desugar_enum_bodies(d)
                continue
            if not isinstance(d, A.ClassDecl):
                continue
            if "inner" in d.modifiers:
                od = getattr(d, "outer_decl", None)
                if od is None:
                    self.err("`inner` goes on a class declared inside another class", d.loc)
                elif not getattr(d, "inner_done", False):
                    d.inner_done = True
                    # the inner object borrows its outer object (it sees it live, and can't outlive it);
                    # an inner class that changes the outer object borrows it with `mut ref`
                    d.inner_mut = self.inner_changes_outer(d, od)
                    outer_args = []
                    if od.type_params:
                        # a generic outer class: the inner class takes the outer's type parameters too,
                        # and a bare `Inner` inside either class means Inner<T, ...>
                        own = {tp[0] for tp in d.type_params}
                        clash = [tp[0] for tp in od.type_params if tp[0] in own]
                        if clash:
                            self.err(f"inner class {d.short} reuses the outer class's type parameter name "
                                     f"'{clash[0]}'; give it another name", d.loc)
                        d.type_params = [tuple(tp) for tp in od.type_params] + list(d.type_params)
                        outer_args = [A.TypeRef(d.loc, tp[0]) for tp in od.type_params]
                        names = {d.short, d.name, f"{od.name}.{d.short}"}
                        for n in list(self.ast_nodes(od.members)) + list(self.ast_nodes([d.params, d.members])):
                            if isinstance(n, A.TypeRef) and n.name in names and not n.args:
                                n.args = [A.TypeRef(n.loc, tp[0]) for tp in od.type_params]
                    p0 = A.Param("__outer", A.TypeRef(d.loc, od.name, outer_args, False, "mut" if d.inner_mut else "ref"),
                                 None, d.loc, prop="val", visibility="private")
                    d.params.insert(0, p0)
                    d.inner_of = od.name
            new = []
            for m in d.members:
                if isinstance(m, A.PropDecl) and "lateinit" in m.modifiers:
                    # lateinit var x: T  ->  a hidden `T?` and an accessor that stops if it's still unset
                    if not m.mutable or m.type is None or m.init is not None or m.getter is not None:
                        self.err("`lateinit` needs `var name: Type` with no initial value or accessors", m.loc)
                    elif m.type.nullable:
                        self.err("a `lateinit` property can't have a nullable type; use `var x: T? = null`", m.loc)
                    else:
                        loc = m.loc
                        hidden = f"__{m.name}_late"
                        ht = A.TypeRef(loc, m.type.name, m.type.args, True, None, m.type.fn_params, m.type.fn_ret)
                        hp = A.PropDecl(loc, hidden, ht, A.NullLit(loc), True, {"private"})
                        hp.annotations = []
                        new.append(hp)
                        msg = A.StrLit(loc, f"lateinit property '{m.name}' has not been initialized")
                        m.getter = A.Elvis(loc, A.Name(loc, hidden), A.Call(loc, A.Name(loc, "panic"), [A.Arg(msg)]))
                        m.setter = ("value", A.Block(loc, [A.Assign(loc, A.Name(loc, hidden), "=", A.Name(loc, "value"))]))
                        m.delegated = True
                        m.modifiers = set(m.modifiers) - {"lateinit"}
                if isinstance(m, A.PropDecl) and getattr(m, "delegate", None) is not None:
                    if m.getter is not None or m.setter is not None:
                        self.err(f"'{m.name}' is delegated with `by`, so it can't have its own get()/set()", m.loc)
                    hidden = f"__{m.name}_by"
                    hp = A.PropDecl(m.loc, hidden, None, m.delegate, True, {"private"})
                    hp.annotations = []
                    new.append(hp)
                    loc = m.loc
                    m.getter = A.Call(loc, A.Member(loc, A.Name(loc, hidden), "getValue"), [])
                    if m.mutable:
                        call = A.Call(loc, A.Member(loc, A.Name(loc, hidden), "setValue"), [A.Arg(A.Name(loc, "value"))])
                        m.setter = ("value", A.Block(loc, [A.ExprStmt(loc, call)]))
                    m.init = None
                    m.delegate = None
                    m.delegated = True
                new.append(m)
            d.members = new
            for itr in d.interfaces:
                impl = getattr(itr, "delegate", None)
                if impl is None:
                    continue
                if not isinstance(impl, A.Name):
                    self.err("`by` needs the name of a constructor property, e.g. `class C(val impl: I) : I by impl`",
                             impl.loc)
                    continue
                iname = self.type_name(itr)
                idecl = by_name.get(iname)
                if idecl is None or idecl.kind != "interface":
                    self.err(f"only interfaces can be delegated with `by`; '{iname}' isn't one", itr.loc)
                    continue
                declared = {getattr(m, "name", None) for m in d.members}
                todo, seen = [idecl], set()
                while todo:
                    it = todo.pop(0)
                    if it.name in seen:
                        continue
                    seen.add(it.name)
                    for m in it.members:
                        if isinstance(m, A.FunDecl) and m.name not in declared:
                            loc = itr.loc
                            args = [A.Arg(A.Name(loc, p.name), ref=(p.type.ref if p.type is not None else None))
                                    for p in m.params]
                            body = A.Call(loc, A.Member(loc, A.Name(loc, impl.name), m.name), args)
                            fd = A.FunDecl(loc, m.name, _copy.deepcopy(m.params), _copy.deepcopy(m.ret), body,
                                           _copy.deepcopy(m.type_params), None,
                                           {"override"} | ({"mut"} & set(m.modifiers)))
                            d.members.append(fd)
                            declared.add(m.name)
                        elif isinstance(m, A.PropDecl) and m.name not in declared and m.init is None and m.getter is None:
                            loc = itr.loc
                            pd = A.PropDecl(loc, m.name, _copy.deepcopy(m.type), None, False, {"override"})
                            pd.annotations = []
                            pd.getter = A.Member(loc, A.Name(loc, impl.name), m.name)
                            d.members.append(pd)
                            declared.add(m.name)
                    for sub in it.interfaces:
                        sd = by_name.get(self.type_name(sub))
                        if sd is not None:
                            todo.append(sd)

    # ---------------------------------------------------------------- names across modules

    def table_name(self, name, loc):
        """The internal name `name` stands for in loc's file (own or imported), or None."""
        mm = getattr(self, "modmap", None)
        if mm is None or loc is None:
            return None
        t = mm.files.get(loc.file, {}).get(name)
        if isinstance(t, MOD.Ambiguous):
            key = (loc.file, loc.line, loc.col, name)
            if key not in self.gname_reported:
                self.gname_reported.add(key)
                opts = ", ".join(f"{lab}.{name}" for lab, _ in t.options)
                self.err(f"'{name}' is imported from more than one module ({opts})", loc,
                         hint=f"import the one you mean by name, e.g. `import {t.options[0][0]}.{name}`")
            return t.options[0][1]
        return t

    def gname(self, name, loc):
        """Translate a name used in a file to the declaration it means; report names from other
        modules that weren't imported."""
        mm = getattr(self, "modmap", None)
        if mm is None or loc is None or loc.file not in mm.files:
            return name
        t = self.table_name(name, loc)
        if t is not None:
            return t
        owner = mm.owner.get(name)
        if owner is not None and owner.file != loc.file and mm.short.get(name) == name:
            key = (loc.file, loc.line, loc.col, name)
            if key not in self.gname_reported:
                self.gname_reported.add(key)
                if name in owner.private:
                    self.err(f"'{name}' is private to {owner.file}", loc)
                else:
                    self.err(f"'{name}' is declared in {owner.file}, which this file doesn't import", loc,
                             hint=f"add `import {owner.label()}.{name}` (or `import {owner.label()}.*`) at the top")
        return name

    def is_local_or_member(self, name):
        v = self.scope.lookup(name)
        if v is not None and getattr(v, "kind", None) != "global":
            return True
        cls = self.ctx.cls if self.ctx is not None else None
        if cls is not None and (cls.find_field(name) is not None or cls.find_method(name) is not None):
            return True
        rt = strip_ref(self.ctx.ext_recv) if self.ctx is not None and self.ctx.ext_recv is not None else None
        if isinstance(rt, ClassTy) and (rt.info.find_field(name) is not None or rt.info.find_method(name) is not None):
            return True
        return False

    def global_ref(self, n):
        """A Name that may refer to a top-level declaration of another module: rename it in place."""
        if getattr(self, "modmap", None) is None or not isinstance(n, A.Name) or getattr(n, "qualified", False):
            return
        if self.is_local_or_member(n.name):
            return
        n.name = self.gname(n.name, n.loc)

    def type_name(self, tr):
        """Module-aware name of a type reference (renames tr.name in place)."""
        if getattr(self, "modmap", None) is None or tr.loc is None or getattr(tr, "linked", False):
            return tr.name
        tr.linked = True
        q = MOD.qualify_type(tr.name, tr.loc.file, self.modmap)
        if q is not None:
            tr.name = q
        elif "." in tr.name:
            head, _, tail = tr.name.partition(".")
            tr.name = self.gname(head, tr.loc) + "." + tail
        else:
            tr.name = self.gname(tr.name, tr.loc)
        return tr.name

    def resolve_type(self, tr, tvars=None):
        if tr is None:
            return None
        tvars = tvars or {}
        if tr.name not in tvars and tr.name != "(fn)":
            self.type_name(tr)
        if tr.name not in tvars and tr.name not in self.classes and tr.name not in self.enums:
            nn = self.nested_name(tr.name)
            if nn is not None:
                tr.name = nn
        if tr.name in getattr(self, "aliases", {}) and tr.name not in tvars:
            target = self.aliases[tr.name]
            depth = getattr(self, "_alias_depth", 0)
            if depth > 20:
                self.err(f"type alias '{tr.name}' refers to itself", tr.loc)
                return ERROR
            self._alias_depth = depth + 1
            try:
                t = self.resolve_type(target, tvars)
            finally:
                self._alias_depth = depth
            if tr.nullable:
                t = nullable(t)
            return RefTy(t, tr.ref == "mut") if tr.ref and not isinstance(t, RefTy) else t
        if tr.name == "#const":
            return CONST_INT
        if tr.name.startswith("#"):
            return ConstVal(int(tr.name[1:]))
        if tr.name == "(fn)":
            t = FnTy([self.resolve_type(p, tvars) for p in tr.fn_params], self.resolve_type(tr.fn_ret, tvars))
        elif tr.name in tvars:
            t = tvars[tr.name]
        elif tr.name in PRIMS:
            t = PRIMS[tr.name]
        elif tr.name == "Array" and tr.name not in self.classes:
            if len(tr.args) != 2:
                self.err("Array needs an element type and a size, e.g. Array<Int, 16>", tr.loc)
                t = ListTy(ERROR)
            else:
                elem = self.resolve_type(tr.args[0], tvars)
                sz = tr.args[1].name
                n = None
                if sz.startswith("#"):
                    n = int(sz[1:])
                elif sz in tvars and is_const_tvar(tvars[sz]):
                    n = sz                    # Array<T, N> with a const type parameter N
                elif isinstance(self.const_values.get(sz), int):
                    n = self.const_values[sz]
                if n is None or (isinstance(n, int) and n < 0):
                    self.err(f"the size of an Array must be a whole number or a `const val`, not {sz}", tr.loc)
                    n = 0
                t = ArrayTy(elem, n)
            if tr.nullable:
                t = nullable(t)
            if tr.ref:
                t = RefTy(t, tr.ref == "mut")
            return t
        elif tr.name == "Slice":
            if len(tr.args) != 1:
                self.err("Slice needs one type argument, e.g. Slice<Int>", tr.loc)
                t = RefTy(SliceTy(ERROR))
            else:
                t = RefTy(SliceTy(self.resolve_type(tr.args[0], tvars)))
            if tr.nullable:
                t = nullable(t)
            return t
        elif tr.name in ("List", "MutableList", "ArrayList"):
            if len(tr.args) != 1:
                self.err("List needs one type argument, e.g. List<Int>", tr.loc)
                t = ListTy(ERROR)
            else:
                t = ListTy(self.resolve_type(tr.args[0], tvars))
        elif tr.name in ("Set", "MutableSet", "HashSet", "LinkedHashSet"):
            if len(tr.args) != 1:
                self.err("Set needs one type argument, e.g. Set<String>", tr.loc)
                t = SetTy(ERROR)
            else:
                t = SetTy(self.resolve_type(tr.args[0], tvars))
                self.check_key_type(t.elem, tr.loc, "set elements")
        elif tr.name in ("Map", "MutableMap", "HashMap"):
            if len(tr.args) != 2:
                self.err("Map needs two type arguments, e.g. Map<String, Int>", tr.loc)
                t = MapTy(ERROR, ERROR)
            else:
                t = MapTy(self.resolve_type(tr.args[0], tvars), self.resolve_type(tr.args[1], tvars))
        elif tr.name == "Result":
            if len(tr.args) != 2:
                self.err("Result needs two type arguments, e.g. Result<Int, String>", tr.loc)
                t = ResultTy(ERROR, ERROR)
            else:
                t = ResultTy(self.resolve_type(tr.args[0], tvars), self.resolve_type(tr.args[1], tvars))
        elif tr.name == "IntRange":
            t = RANGE
        elif tr.name == "AtomicInt":
            t = ATOMIC
        elif tr.name == "AtomicBool":
            t = ABOOL
        elif tr.name == "Reflect" and not tr.args:
            t = REFLECTABLE
        elif tr.name == "JsonCodable" and not tr.args:
            t = JSONABLE
        elif tr.name in ("Comparable", "Equatable") and tr.name not in self.classes:
            t = COMPARABLE if tr.name == "Comparable" else EQUATABLE
        elif tr.name == "Ptr":
            if len(tr.args) != 1:
                self.err("Ptr needs one type argument, e.g. Ptr<Int32>", tr.loc)
                t = PtrTy(ERROR)
            else:
                t = PtrTy(self.resolve_type(tr.args[0], tvars))
        elif tr.name in ("Shared", "Channel", "Task", "Thread", "Rc", "Weak", "SharedRw"):
            if len(tr.args) != 1:
                self.err(f"{tr.name} needs one type argument, e.g. {tr.name}<Int>", tr.loc)
                t = ConcTy(tr.name, ERROR)
            else:
                t = ConcTy(tr.name, self.resolve_type(tr.args[0], tvars))
        elif tr.name in self.classes:
            info = self.classes[tr.name]
            hidden = getattr(info.decl, "assoc_hidden", None) or {}
            if hidden and len(tr.args) == len(info.tparams) - len(hidden):
                # Wrapper<Bag>: its hidden associated-type parameters come from Bag
                given = {tv.name: self.resolve_type(a, tvars) for tv, a in zip(info.tparams, tr.args)}
                self.fill_assoc(info.decl, given)
                tr = A.TypeRef(tr.loc, tr.name, [A.TypeRef(tr.loc, "Int") for _tv in info.tparams], tr.nullable, tr.ref)
                tr.resolved_args = [given.get(tv.name, ERROR) for tv in info.tparams]
            if len(tr.args) != len(info.tparams):
                if info.tparams:
                    an = list(getattr(info.decl, "assoc_names", None) or [])
                    if an and len(tr.args) < len(info.tparams):
                        self.err(f"'{tr.name}' needs its type {an[0]} spelled out here, e.g. "
                                 f"{tr.name}<{', '.join(f'{n} = Int' for n in an)}>", tr.loc)
                    else:
                        self.err(f"'{tr.name}' needs {len(info.tparams)} type argument(s), e.g. "
                                 f"{tr.name}<{', '.join('Int' for _ in info.tparams)}>", tr.loc)
                else:
                    self.err(f"'{tr.name}' is not generic", tr.loc)
                t = ClassTy(info, [ERROR] * len(info.tparams))
            else:
                t = ClassTy(info, getattr(tr, "resolved_args", None) or [self.resolve_type(a, tvars) for a in tr.args])
                smap = {tv.name: a for tv, a in zip(info.tparams, t.args)}
                for tv, a in zip(info.tparams, t.args):
                    if tv.bound is CONST_INT:
                        if not (isinstance(a, ConstVal) or is_const_tvar(a) or a is ERROR):
                            self.err(f"{tv.name} of '{info.name}' is a number (const), not a type: e.g. {info.name}<3>", tr.loc)
                        continue
                    if isinstance(a, ConstVal) or is_const_tvar(a):
                        self.err(f"{tv.name} of '{info.name}' is a type, not a number", tr.loc)
                        continue
                    if tv.bound is not None:
                        # checked after all members are declared (a class may get compareTo later)
                        if self.pending_bounds is not None:
                            self.pending_bounds.append((a, tv, info, tr.loc, smap))
                        elif not self.satisfies(a, self.subst(tv.bound, smap)):
                            self.err(f"{a} isn't {tv.bound}, which '{info.name}' requires of {tv.name}", tr.loc)
        elif tr.name in self.enums:
            t = EnumTy(self.enums[tr.name])
        elif tr.name in self.unions:
            t = UnionTy(self.unions[tr.name])
        elif isinstance(self.const_values.get(tr.name), int) and not tr.args:
            t = ConstVal(self.const_values[tr.name])     # Matrix<SIZE, SIZE> with `const val SIZE = 3`
        else:
            self.err(f"unknown type '{tr.name}'", tr.loc)
            t = ERROR
        if tr.nullable:
            t = nullable(t)
        if tr.ref:
            t = RefTy(t, tr.ref == "mut")
        return t

    def declare_fun(self, d: A.FunDecl, owner):
        tvars = dict(owner.tvars) if owner is not None else {}
        tlist = []
        for (name, bound) in d.type_params:
            tv = TVar(name)
            tvars[name] = tv
            tlist.append(tv)
        for (name, bound) in d.type_params:
            if bound:
                tvars[name].bound = self.resolve_type(bound, tvars)
        params = []
        for p in d.params:
            pt = self.resolve_type(p.type, tvars)
            if p.vararg:
                pt = ListTy(pt)
            if "operator" in d.modifiers and not is_cheap(pt) and not isinstance(pt, RefTy) and pt is not ERROR:
                pt = RefTy(pt)   # operators borrow their operands: `a + b` never consumes b
            params.append(ParamInfo(p.name, pt, p.default, p.vararg))
        for p, pi in zip(d.params, params):
            if isinstance(pi.ty, FnTy):
                pi.ty.pos = self.fn_param_use(d.body, p.name) if d.body is not None else "dyn"
        ret = self.resolve_type(d.ret, tvars) if d.ret else None
        if ret is None and not isinstance(d.body, A.Expr):
            ret = UNIT
        mods = set(d.modifiers)
        if owner and owner.is_interface and d.body is None:
            mods.add("abstract")
        f = FunInfo(d.name, params, ret, d, owner, tlist, None, mods)
        f.display = d.name
        d.info = f
        if "async" in mods:
            if d.receiver is not None:
                self.err("an extension function can't be `async` in this version; make it a method or a "
                         "top-level function", d.loc)
            if owner is not None and "mut" in mods:
                self.err(f"an async method runs on a copy of the object, so it can't change it; remove `mut` "
                         f"(keep state that tasks change in a Shared or AtomicInt property)", d.loc)
            for p in params:
                if isinstance(p.ty, RefTy) and p.ty.mut:
                    self.err(f"an async function runs on another thread, so it can't change '{p.name}' through "
                             "`mut ref`; return the new value, or pass a Shared", d.loc)
                elif isinstance(p.ty, RefTy) and self.not_send(p.ty.inner):
                    self.err(f"an async function runs on another thread, so '{p.name}' can't be a {p.ty}: "
                             f"{self.not_send(p.ty.inner)}", d.loc, hint="use Shared instead of Rc across threads")
                elif isinstance(p.ty, RefTy):
                    pass        # the task gets its own copy of the value
                elif self.not_send(p.ty):
                    self.err(f"an async function runs on another thread, so '{p.name}' can't be a {p.ty}: "
                             f"{self.not_send(p.ty)}", d.loc, hint="use Shared instead of Rc across threads")
            if ret is not None and self.not_send(ret):
                self.err(f"an async function's result crosses threads, so it can't be a {ret}: {self.not_send(ret)}",
                         d.loc)
            if ret is None:
                self.err("an async function needs a declared return type", d.loc)
        if d.receiver:
            f.receiver = self.resolve_type(d.receiver, tvars)
        f.tvars = tvars
        anns = {a[0]: a[1] for a in getattr(d, "annotations", [])}
        if "extern" in mods:
            f.is_extern = True
            f.abi = next((m[4:] for m in mods if m.startswith("abi:")), "C")
            f.link = None
            if "link" in anns:
                la = anns["link"]
                if len(la) != 1 or not isinstance(la[0].value, A.StrLit):
                    self.err('write @link("library") with the library name, e.g. @link("m")', d.loc)
                else:
                    f.link = la[0].value.value
            if owner is not None or d.receiver is not None or d.type_params:
                self.err("extern functions must be top-level and not generic", d.loc)
            if d.body is not None:
                self.err(f"extern function '{d.name}' is written in C; it has no body here", d.loc)
            for p in params:
                if p.default is not None or p.vararg:
                    self.err("extern function parameters can't have defaults or be vararg", d.loc)
                if not self.ffi_type_ok(p.ty):
                    self.err(f"'{p.name}': a {p.ty} can't be passed to C; use Int, Int32, Float, Bool, CStr, "
                             f"Ptr<T> or a @repr(C) class", d.loc)
            if ret is CSTR:
                f.cstr_ret = True
                f.ret = NullableTy(STRING)
            elif ret is not None and not self.ffi_type_ok(ret, ret=True):
                self.err(f"a {ret} can't come back from C", d.loc)
        elif self.native_info(d) is not None or (owner is not None and getattr(owner, "native", None) and d.body is None) \
                or (getattr(self, "_native_owner", None) is not None and d.body is None):
            f.native = self.native_info(d) or d.name
            for p, pi in zip(d.params, params):
                if isinstance(pi.ty, FnTy):
                    pi.ty.pos = None        # the runtime keeps the function: pass a stored function
        elif d.body is None and owner is None and d.receiver is None:
            self.err(f"function '{d.name}' has no body (only extern \"C\" functions are declared without one)", d.loc)
        if "export" in anns:
            f.is_export = True
            f.rust_name = f"{d.name}__nv"
            if owner is not None or d.receiver is not None or d.type_params or "async" in mods or "unsafe" in mods:
                self.err("@export functions must be top-level, not generic, async or unsafe", d.loc)
            for p in params:
                kotlin_ok = self.exports_to != "C" and androidgen.param_ok(p.ty)
                if self.exports_to == "Kotlin":
                    if p.ty is not ERROR and not kotlin_ok:
                        self.err(f"'{p.name}': a {p.ty} can't be passed from Kotlin; {androidgen.USE} "
                                 f"(for anything else, pass JSON text)", d.loc)
                elif not (self.c_type_ok(p.ty) or kotlin_ok):
                    self.err(f"'{p.name}': a {p.ty} can't be passed from C; use Int, Int32, Float, Bool, String, "
                             f"Ptr<T> or a @repr(C) class", d.loc)
            kotlin_ok = self.exports_to != "C" and ret is not None and androidgen.ret_ok(ret)
            if ret is not None and self.exports_to != "Kotlin" and not (self.c_type_ok(ret, ret=True) or kotlin_ok):
                self.err(f"an exported function can't return a {ret} to C", d.loc)
        tf = [a for n, a in (getattr(d, "annotations", None) or []) if n == "targetFeature"]
        f.target_features = []
        if tf:
            feats = []
            for args in tf:
                for a in args:
                    if isinstance(a.value, A.StrLit):
                        feats += [x.strip() for x in a.value.value.split(",") if x.strip()]
                    else:
                        self.err('write the feature names as text: @targetFeature("avx2")', d.loc)
            bad = [x for x in feats if x not in TG.X86_FEATURES | TG.ARM_FEATURES]
            if bad:
                self.err(f"unknown CPU feature '{bad[0]}'", d.loc,
                         hint="x86-64: " + ", ".join(sorted(TG.X86_FEATURES)) + "; ARM64: " + ", ".join(sorted(TG.ARM_FEATURES)))
            fams = {"x86_64" if x in TG.X86_FEATURES and x not in TG.ARM_FEATURES else
                    "aarch64" if x in TG.ARM_FEATURES and x not in TG.X86_FEATURES else "both" for x in feats}
            fams.discard("both")
            if len(fams) > 1:
                self.err("one @targetFeature can't mix x86-64 and ARM64 features; write a function for each "
                         "(with @arch(X86_64) / @arch(Arm64), or check Cpu.has(...) before calling)", d.loc)
            if owner is not None or d.receiver is not None or "async" in f.modifiers:
                self.err("@targetFeature goes on top-level functions", d.loc)
            f.target_features = feats
            f.feature_family = next(iter(fams), self.target.arch)
        cps = getattr(d, "context_params", None)
        f.ctx_params = []
        if cps:
            if owner is not None or d.receiver is not None or "async" in f.modifiers:
                self.err("context parameters work on top-level functions in this version (not methods, extensions or async functions)", d.loc)
            for p in cps:
                pt = self.resolve_type(p.type, tvars) if p.type is not None else ERROR
                f.ctx_params.append(ParamInfo(p.name, RefTy(strip_ref(pt))))
        return f

    HOF_METHODS = {"map", "filter", "forEach", "forEachIndexed", "any", "all", "none", "count", "find", "first",
                   "last", "firstOrNull", "lastOrNull", "sumOf", "sortedBy", "sortedByDescending", "maxBy",
                   "minBy", "maxByOrNull", "minByOrNull", "groupBy", "associateBy", "joinToString", "flatMap",
                   "mapIndexed", "filterNot", "partition", "takeWhile", "dropWhile", "fold", "reduce",
                   "mapNotNull", "indexOfFirst", "parMap", "let", "also", "apply", "run", "takeIf"}

    def fn_param_use(self, body, name):
        """How a function-typed parameter is used: 'impl' (only called), 'dyn' (also passed
        along to other functions), or 'stored' (kept somewhere, so it must outlive the call)."""
        uses = set()

        def go(n, role, in_lam):
            if n is None:
                return
            if isinstance(n, list):
                for x in n:
                    go(x, "other", in_lam)
                return
            if isinstance(n, A.Name):
                if n.name == name:
                    uses.add("stored" if in_lam else role)
                return
            if isinstance(n, A.Lambda):
                go(n.body, "other", True)
                return
            if isinstance(n, A.Call):
                c = n.callee
                if isinstance(c, A.Name):
                    if c.name == name:
                        uses.add("stored" if in_lam else "call")
                    arole = "stored" if c.name in self.classes else "pass"
                else:
                    go(c, "other", in_lam)
                    arole = "builtin" if isinstance(c, A.Member) and c.name in self.HOF_METHODS else "stored"
                for a in n.args:
                    if isinstance(a.value, A.Name):
                        go(a.value, arole, in_lam)
                    else:
                        go(a.value, "other", in_lam)
                return
            if isinstance(n, (A.Node, A.Arg, A.WhenBranch, A.IsPattern)):
                for k, v in vars(n).items():
                    if k == "loc":
                        continue
                    if isinstance(v, (list, A.Node, A.Arg, A.WhenBranch, A.IsPattern)):
                        go(v, "other", in_lam)
        go(body, "other", False)
        if uses & {"other", "stored"}:
            return "stored"
        if "pass" in uses:
            return "dyn"
        return "impl"

    def declare_members(self, info: ClassInfo):
        d = info.decl
        for p in d.params:
            pt = self.resolve_type(p.type, info.tvars)
            info.ctor_params.append(ParamInfo(p.name, pt, p.default))
            if p.prop:
                f = FieldInfo(p.name, pt, p.prop == "var", info, None, True, p.visibility, p.loc)
                info.fields[p.name] = f
                pmods = p.modifiers & {"open", "override"}
                if pmods and p.prop == "var":
                    self.err("open and overriding properties must be `val` in this version", p.loc)
                if pmods:
                    self.make_getter(info, f, pmods, None, p.type, p.loc)
        for m in d.members:
            if isinstance(m, A.PropDecl) and getattr(info, "native", None):
                if m.init is not None or m.mutable:
                    self.err("properties of a native class are read-only values provided by the runtime", m.loc)
                if not hasattr(info, "native_props"):
                    info.native_props = {}
                info.native_props[m.name] = self.resolve_type(m.type, info.tvars) if m.type else ERROR
                if not hasattr(info, "native_prop_names"):
                    info.native_prop_names = {}
                info.native_prop_names[m.name] = self.native_info(m) or m.name
                continue
            if isinstance(m, A.FunDecl) and getattr(m, "is_deinit", False):
                if getattr(info, "deinit", None) is not None:
                    self.err("a class can have only one deinit", m.loc)
                if info.is_interface:
                    self.err("interfaces can't have a deinit", m.loc)
                if "value" in info.modifiers:
                    self.err("value classes are copied freely, so they can't have a deinit", m.loc)
                if "object" in info.modifiers:
                    self.err("objects live for the whole program, so they can't have a deinit", m.loc)
                info.deinit = self.declare_fun(m, info)
                info.has_deinit = True
                continue
            if isinstance(m, A.PropDecl):
                if m.name in info.fields:
                    self.err(f"property '{m.name}' is already defined", m.loc)
                pt = self.resolve_type(m.type, info.tvars) if m.type else None
                vmods = m.modifiers & {"open", "abstract", "override"}
                if info.is_interface and m.getter is None:
                    vmods = vmods | {"abstract"}
                abstract = "abstract" in vmods
                if info.is_interface and m.init is not None:
                    self.err("an interface property can't hold a value; give it a getter: `val x: Int get() = 1`", m.loc)
                if abstract and not info.is_abstract:
                    self.err(f"abstract property '{m.name}' in non-abstract class '{info.name}'", m.loc)
                if (abstract or m.getter is not None) and m.init is not None:
                    self.err(f"property '{m.name}' has a getter or is abstract, so it can't also have an initial value", m.loc)
                if m.init is None and pt is None and not (m.getter is not None and isinstance(m.getter, A.Expr)):
                    self.err(f"property '{m.name}' needs a type or an initial value", m.loc)
                stored = m.init is not None or (m.setter is not None and m.getter is None)
                if not stored and not abstract and m.getter is None:
                    self.err(f"property '{m.name}' must be initialized", m.loc)
                if m.setter is not None and m.init is None and not getattr(m, "delegated", False):
                    self.err(f"property '{m.name}' has a setter, so it needs an initial value for its backing field", m.loc)
                if vmods and m.mutable and m.setter is None:
                    # open/abstract/override var: a virtual setter, so subclasses can take over writes too
                    if m.type is None:
                        self.err(f"open, abstract and overriding `var` properties need a declared type", m.loc)
                    body = None if "abstract" in m.modifiers else \
                        A.Block(m.loc, [A.Assign(m.loc, A.Name(m.loc, "field"), "=", A.Name(m.loc, "__v"))])
                    m.setter = ("__v", body)
                    m.virtual_setter = set(vmods)
                vis = next((v for v in ("private", "protected", "internal") if v in m.modifiers), "public")
                f = FieldInfo(m.name, pt, m.mutable, info, m.init, False, vis, m.loc, stored=stored)
                info.fields[m.name] = f
                if "weak" in m.modifiers:
                    f.weak = True
                    if m.type is None:
                        self.err(f"weak property '{m.name}' needs a declared type, like `weak var {m.name}: Node? = null`", m.loc)
                if vmods or m.getter is not None:
                    self.make_getter(info, f, vmods, m.getter, m.type, m.loc)
                if m.setter is not None and m.type is None and m.init is not None:
                    lit = {A.IntLit: "Int", A.FloatLit: "Float", A.StrLit: "String", A.BoolLit: "Bool",
                           A.CharLit: "Char"}.get(type(m.init))
                    if lit:
                        m.type = A.TypeRef(m.loc, lit)
                        f.ty = self.resolve_type(m.type)
                if m.setter is not None:
                    pname, body = m.setter
                    fd = A.FunDecl(m.loc, "set_" + m.name, [A.Param(pname, m.type, None, m.loc)], None, body,
                                   modifiers={"mut"} | (set(vmods) if m.mutable else set()))
                    fd.accessor_of = m.name
                    if m.type is None:
                        self.err(f"property '{m.name}' with a setter needs a declared type", m.loc)
                    f.setter = self.declare_fun(fd, info)
                    info.methods[fd.name] = f.setter
            elif isinstance(m, A.Companion):
                if info.is_interface:
                    self.err("interfaces can't have a companion", m.loc)
                if info.tparams:
                    self.err("generic classes can't have a companion in this version", m.loc)
                for sm in m.members:
                    if isinstance(sm, A.FunDecl):
                        self._native_owner = info if getattr(info, "native", None) else None
                        try:
                            sf = self.declare_fun(sm, None)
                        finally:
                            self._native_owner = None
                        sf.static_of = info
                        if getattr(info, "native", None) and sm.body is None:
                            sf.native = self.native_info(sm) or sm.name
                        sf.modifiers.add("static")
                        if not hasattr(info, "static_overloads"):
                            info.static_overloads = {}
                        if isinstance(info.statics.get(sm.name), A.VarDecl):
                            self.err(f"'{sm.name}' is already defined in the companion", sm.loc)
                        else:
                            self.add_overload(info.statics, info.static_overloads, sf, sm, "function")
                    elif isinstance(sm, A.PropDecl):
                        if sm.init is None:
                            self.err(f"companion property '{sm.name}' needs a value", sm.loc)
                        info.statics[sm.name] = A.VarDecl(sm.loc, sm.name, sm.type, sm.init, sm.mutable)
                        info.statics[sm.name].const = "const" in getattr(sm, "modifiers", ())
                    else:
                        self.err("a companion can hold functions and `val` constants", sm.loc)
            elif isinstance(m, A.FunDecl):
                f = self.declare_fun(m, info)
                if m.type_params and info.polymorphic:
                    self.err(f"open classes and interfaces can't have generic methods ('{m.name}') in this version", m.loc)
                if m.name in info.methods:
                    self.add_overload(info.methods, info.overloads, f, m, "method")
                    continue
                if m.body is None and getattr(info, "native", None):
                    pass        # implemented in the runtime
                elif m.body is not None and getattr(info, "native", None):
                    self.err("methods of a native class are written in Rust; use an extension function", m.loc)
                if m.body is None and not ("abstract" in m.modifiers or info.is_interface or getattr(info, "native", None)):
                    self.err(f"method '{m.name}' has no body; mark it `abstract` or add a body", m.loc)
                if "abstract" in m.modifiers and not info.is_abstract:
                    self.err(f"abstract method '{m.name}' in non-abstract class '{info.name}'", m.loc,
                             hint=f"mark the class `abstract class {info.name}`")
                info.methods[m.name] = f
        if info.is_data and not d.params:
            self.err(f"data class '{info.name}' needs at least one property in its constructor", d.loc)
        if "value" in info.modifiers:
            if info.polymorphic or info.base is not None:
                self.err("a value class can't be open, abstract or inherit from a class", d.loc)
            if not d.params:
                self.err(f"value class '{info.name}' needs at least one property", d.loc)
            for f in info.fields.values():
                if f.mutable:
                    self.err(f"value class properties must be `val` ('{f.name}')", f.loc or d.loc)
                if f.ty is not None and not is_cheap(f.ty):
                    self.err(f"value class properties must be simple values (numbers, strings, enums, other value classes); "
                             f"'{f.name}' is a {f.ty}", f.loc or d.loc)
            info.value_copy = all(f.ty is not None and is_copy(f.ty) for f in info.fields.values())
        for f in info.fields.values():
            if getattr(f, "weak", False):
                if not is_ref_class(info):
                    self.err(f"weak properties belong in a ref or shared class ('{f.name}')", f.loc or d.loc)
                elif not (isinstance(f.ty, NullableTy) and is_ref_obj(f.ty.inner)) or \
                        ("shared" in info.modifiers) != ("shared" in f.ty.inner.info.modifiers):
                    self.err(f"a weak property holds a nullable object of a {'shared' if 'shared' in info.modifiers else 'ref'} "
                             f"class, like `weak var parent: Node? = null`; '{f.name}' is a {f.ty}", f.loc or d.loc)
        if is_ref_class(info):
            kind = "ref" if "ref" in info.modifiers else "shared"
            bad = info.modifiers & {"data", "value", "object", "inner"}
            if bad:
                self.err(f"a {kind} class can't also be {' / '.join(sorted(bad))}", d.loc)
            if info.ref_dyn:
                if info.tparams or any(c.tparams for c in info.chain()):
                    self.err(f"a {kind} class in a class hierarchy can't be generic in this version", d.loc)
                if getattr(info, "reflect", False) or getattr(info, "derives", None):
                    self.err(f"@Reflect and @derive aren't supported on {kind} classes with subclasses yet", d.loc)
                for m in info.methods.values():
                    if m.type_params and (m.is_open or m.is_abstract or m.is_override):
                        self.err(f"an open method of a {kind} class can't have type parameters in this version",
                                 m.decl.loc if m.decl else d.loc)
            for m in info.methods.values():
                if m.is_consume:
                    self.err(f"a {kind} object is shared, so its methods can't consume it", m.decl.loc if m.decl else d.loc)
                m.modifiers.discard("mut")      # methods can always change the object's properties
            if kind == "shared":
                for f in info.fields.values():
                    why = self.not_send(f.ty) if f.stored and f.ty is not None else None
                    if why:
                        self.err(f"a shared class is used from many threads, so property '{f.name}' can't be a {f.ty}: {why}",
                                 f.loc or d.loc, hint="use a shared class (or Shared<T>) for the objects it holds")
        if "object" in info.modifiers and (d.interfaces or d.base):
            self.err("objects can't extend classes or implement interfaces in this version", d.loc)
        if "object_value" in info.modifiers and d.params:
            self.err("an object has no constructor parameters", d.loc)
        if info.is_data and (info.is_open or info.is_abstract):
            self.err("a data class cannot be open or abstract", d.loc)

    def satisfies(self, t, bound):
        t = strip_ref(t)
        if bound is None or t is ERROR or bound is ERROR:
            return True
        if bound is CONST_INT:
            return isinstance(t, ConstVal) or is_const_tvar(t)
        if isinstance(t, TVar):
            b = t.bound
            if b is bound or b == bound:
                return True
            if bound is EQUATABLE and b is COMPARABLE:
                return True
            if bound is JSONABLE and b is REFLECTABLE:
                return True
            if isinstance(bound, ClassTy) and isinstance(b, ClassTy):
                return self.assignable(b, bound)
            return False
        if bound is JSONABLE:
            return self.json_codable(t)
        if bound is REFLECTABLE:
            return isinstance(t, (ClassTy, EnumTy)) and getattr(t.info, "reflect", False) and isinstance(t, (ClassTy, EnumTy))
        if bound is COMPARABLE:
            if t in (INT, FLOAT, STRING, CHAR) or isinstance(t, EnumTy):
                return True
            return isinstance(t, ClassTy) and self.has_compare(t.info)
        if bound is EQUATABLE:
            return self.type_eq_ok(t)
        return self.assignable(t, bound)

    def type_eq_ok(self, t):
        """Can values of t be compared with `==`?"""
        t = strip_ref(t)
        if isinstance(t, ClassTy) and getattr(t.info, "native", None):
            return True
        if isinstance(t, ClassTy):
            if self.has_compare(t.info) or is_ref_class(t.info):
                return True     # ref/shared objects compare by identity
            return (t.info.is_data or "value" in t.info.modifiers or "Eq" in getattr(t.info, "derives", ())) \
                and self.class_eq_ok(t.info) and all(self.type_eq_ok(a) for a in t.args)
        if isinstance(t, ListTy):
            return self.type_eq_ok(t.elem)
        if isinstance(t, NullableTy):
            return self.type_eq_ok(t.inner)
        if isinstance(t, MapTy):
            return self.type_eq_ok(t.v)
        if isinstance(t, TVar):
            return self.satisfies(t, EQUATABLE) if t.bound is not None else True
        if isinstance(t, UnionTy):
            return False
        return True

    def class_eq_ok(self, info):
        """Data/value class whose properties can all be compared (so `==` can be generated)."""
        if getattr(info, "eq_ok", None) is None:
            info.eq_ok = True            # assume while checking (recursive types)
            ok = True
            for f in info.fields.values():
                if f.stored and f.ty is not None and not isinstance(f.ty, TVar) and not self.type_eq_ok(f.ty):
                    ok = False
                    info.eq_bad = f
                    break
            info.eq_ok = ok
        return info.eq_ok

    def has_compare(self, info):
        m = info.find_method("compareTo")
        return m is not None and "operator" in m.modifiers

    def bound_name(self, b):
        return str(b)

    def inst(self, t, owner):
        """For instance type t (class C) and an ancestor `owner` of C: {owner's type param: type}."""
        t = strip_ref(t)
        if not isinstance(t, ClassTy) or owner is None:
            return {}

        def go(cls, m, seen):
            if cls is owner:
                return m
            if id(cls) in seen:
                return None
            seen.add(id(cls))
            supers = ([getattr(cls, "base_ty", None)] if cls.base is not None else []) + list(getattr(cls, "iface_tys", []))
            for bt in supers:
                if not isinstance(bt, ClassTy):
                    continue
                m2 = {tv.name: self.subst(a, m) for tv, a in zip(bt.info.tparams, bt.args)}
                r = go(bt.info, m2, seen)
                if r is not None:
                    return r
            return None
        return go(t.info, t.subst_map(), set()) or {}

    def view(self, t, owner):
        """The type `owner<...>` as seen from instance type t."""
        m = self.inst(t, owner)
        return ClassTy(owner, [m.get(tv.name, tv) for tv in owner.tparams])

    def mark_recursive(self):
        """A final class that contains itself (directly or through other values) is stored boxed."""
        def inline(t, out):
            t = strip_ref(t) if t is not None else None
            if isinstance(t, NullableTy):
                inline(t.inner, out)
            elif isinstance(t, ClassTy) and is_ref_class(t.info):
                return      # a handle: it doesn't hold the object inline
            elif isinstance(t, ClassTy) and not t.info.polymorphic:
                out.add(t.info.name)
                for a in t.args:
                    inline(a, out)
            elif isinstance(t, UnionTy):
                if t.info.name not in out:
                    out.add("union:" + t.info.name)
                    for m in t.info.members:
                        inline(m, out)
        edges = {}
        for info in self.classes.values():
            out = set()
            for f in info.fields.values():
                if f.stored:
                    inline(f.ty, out)
            edges[info.name] = {n for n in out if not n.startswith("union:")}
        for info in self.classes.values():
            if info.polymorphic:
                continue
            seen, stack = set(), list(edges[info.name])
            while stack:
                n = stack.pop()
                if n == info.name:
                    info.boxed = True
                    break
                if n in seen:
                    continue
                seen.add(n)
                stack.extend(edges.get(n, ()))

    def add_overload(self, table, sets, f, d, what):
        """Register f under its name; a second function with the same name becomes an overload."""
        name = d.name
        if name not in table:
            table[name] = f
            return
        first = table[name]
        group = sets.setdefault(name, [first])
        sig = [str(p.ty) for p in f.params]
        for g in group:
            if [str(p.ty) for p in g.params] == sig:
                self.err(f"{what} '{name}' is already defined with the same parameter types", d.loc)
                return
        if name == "main":
            self.err("`main` can't be overloaded", d.loc)
            return
        self.overload_n = getattr(self, "overload_n", 0) + 1
        f.name = f"{name}__o{self.overload_n}"
        group.append(f)
        table[f.name] = f

    def sig_of(self, f, info, owner=None):
        sub = self.inst(info.self_ty(), owner) if owner is not None else {}
        return [str(self.subst(p.ty, sub)) for p in f.params]

    def inherited_group(self, info, display):
        """Methods named `display` declared in info's ancestors and interfaces (nearest first)."""
        out = []
        for c in info.ancestors() + info.all_interfaces():
            for f in c.methods.values():
                if getattr(f, "display", f.name) == display:
                    out.append(f)
        return out

    def link_overloads(self):
        """A method whose name is overloaded in a base class: give an override the name of the version it
        overrides (matched by parameter types); a new version becomes one more overload."""
        order = sorted(self.classes.values(), key=lambda c: len(c.ancestors()))
        for info in order:
            for key, f in list(info.methods.items()):
                display = getattr(f, "display", f.name)
                parents = self.inherited_group(info, display)
                if not parents or (len(parents) == 1 and parents[0].name == display and key == display):
                    continue
                sig = self.sig_of(f, info)
                match = next((p for p in parents if self.sig_of(p, info, p.owner) == sig), None)
                del info.methods[key]
                if match is not None:
                    f.name = match.name
                elif f.name == display:
                    self.overload_n = getattr(self, "overload_n", 0) + 1
                    f.name = f"{display}__o{self.overload_n}"
                info.methods[f.name] = f
                if match is None and "override" not in f.modifiers:
                    info.overloads.setdefault(display, [x for x in info.methods.values()
                                                        if getattr(x, "display", x.name) == display and x is not f])
                    if f not in info.overloads[display]:
                        info.overloads[display].append(f)

    def overload_candidates(self, info, display):
        """All callable versions of a method: most-derived first, one per parameter signature."""
        seen, out = set(), []
        for c in info.chain() + info.all_interfaces():
            for f in c.methods.values():
                if getattr(f, "display", f.name) != display:
                    continue
                sig = tuple(self.sig_of(f, info, c))
                if sig not in seen:
                    seen.add(sig)
                    out.append(f)
        return out

    def pick_overload(self, group, args, loc, what):
        """Choose the overload whose parameter types fit the arguments best."""
        saved = self.errors
        self.errors = []
        arg_types = {}
        for a in args:
            if not isinstance(a.value, A.Lambda):
                arg_types[id(a)] = self.check_expr(a.value)
        self.errors = saved
        best, best_score, tie = None, -1, False
        for f in group:
            tmp = self.errors
            self.errors = []
            slots = self.match_args(args, f.params, loc, what)
            bad = bool(self.errors)
            self.errors = tmp
            if bad:
                continue
            score = 0
            ok = True
            for p, a in zip(f.params, slots):
                if a is None or isinstance(a, tuple):
                    continue
                pt = strip_ref(p.ty)
                if isinstance(a.value, A.Lambda):
                    if not isinstance(pt, FnTy) or (a.value.params and len(a.value.params) != len(pt.params)):
                        ok = False
                    continue
                at = strip_ref(arg_types.get(id(a)))
                if self.has_tvar(pt):
                    continue
                if at == pt:
                    score += 2
                elif self.assignable(at, pt):
                    score += 1
                elif at is INT and pt is FLOAT and isinstance(a.value, A.IntLit):
                    score += 0
                else:
                    ok = False
            if not ok:
                continue
            if score > best_score:
                best, best_score, tie = f, score, False
            elif score == best_score:
                tie = True
        shown = ", ".join(str(strip_ref(arg_types.get(id(a), ERROR))) if not isinstance(a.value, A.Lambda) else "lambda"
                          for a in args)
        if best is None:
            self.err(f"no version of {what} takes ({shown})", loc,
                     hint="available: " + "; ".join(f"({', '.join(str(p.ty) for p in g.params)})" for g in group))
            return group[0]
        if tie:
            self.err(f"the call to {what} with ({shown}) matches more than one version", loc)
        return best

    def declare_enum(self, en):
        d = en.decl
        if d.interfaces:
            self.err("enums can't implement interfaces in this version", d.loc)
        for p in d.params:
            if p.prop is None:
                self.err(f"enum parameter '{p.name}' must be a property: `val {p.name}: ...`", p.loc)
            elif p.prop == "var":
                self.err(f"enum properties must be `val`", p.loc)
            if p.name in ("name", "ordinal"):
                self.err(f"'{p.name}' is already a built-in property of every enum", p.loc)
            en.fields[p.name] = ParamInfo(p.name, self.resolve_type(p.type), p.default)
        for m in d.members:
            if isinstance(m, A.FunDecl):
                f = self.declare_fun(m, None)
                f.enum_of = en
                if "mut" in m.modifiers:
                    self.err("enum values can't change; enum methods can't be `mut`", m.loc)
                if m.name in en.methods or m.name in en.fields:
                    self.err(f"'{m.name}' is already defined in enum '{en.name}'", m.loc)
                en.methods[m.name] = f
            else:
                self.err("enums can hold methods after the `;` (properties go in the parentheses)", m.loc)

    def check_enum_bodies(self, en):
        d = en.decl
        params = list(en.fields.values())
        self.ctx = FunCtx()
        self.scope = Scope(self.global_scope)
        for c in d.cases:
            args = d.case_args.get(c, [])
            if params or args:
                self.check_args(args, params, d.loc, f"enum case {c}")
                d.__dict__.setdefault("case_resolved", {})[c] = self.resolve_args(args, params, {})
        for f in en.methods.values():
            self.check_fun_body(f)

    def make_getter(self, info, f, mods, getter_body, type_ref, loc):
        """Virtual or computed property -> synthesized method get_<name>."""
        if getter_body is None and "abstract" not in mods:
            getter_body = A.Name(loc, "field")      # return the stored value
        if "abstract" in mods:
            getter_body = None
        fd = A.FunDecl(loc, "get_" + f.name, [], type_ref, getter_body, modifiers=set(mods))
        fd.accessor_of = f.name
        g = self.declare_fun(fd, info)
        f.getter = g
        info.methods[fd.name] = g

    def check_overrides(self, info: ClassInfo):
        for name, f in info.fields.items():
            parent_f = None
            for c in info.ancestors() + info.all_interfaces():
                if c is not info and name in c.fields:
                    parent_f = c.fields[name]
                    break
            if parent_f is None:
                continue
            if parent_f.getter is None:
                self.err(f"'{name}' is already a property of '{parent_f.owner.name}'", f.loc or info.decl.loc)
            elif f.getter is None or "override" not in f.getter.modifiers:
                self.err(f"property '{name}' hides '{parent_f.owner.name}.{name}'; add `override`", f.loc or info.decl.loc)
        for name, m in info.methods.items():
            parent_m = None
            for c in info.ancestors():
                if name in c.methods:
                    parent_m = c.methods[name]
                    break
            if parent_m is None:
                for i in info.all_interfaces():
                    if name in i.methods:
                        parent_m = i.methods[name]
                        break
            if name == "toString" and parent_m is None:
                if "override" not in m.modifiers:
                    self.err("toString() must be declared with `override`", m.decl.loc)
                continue
            if name in ("equals", "hashCode") and parent_m is None:
                if "override" not in m.modifiers:
                    self.err(f"{name}() must be declared with `override`", m.decl.loc)
                if name == "equals" and (len(m.params) != 1 or self.fun_ret(m, None) is not BOOL):
                    self.err("equals takes one parameter and returns Bool: override fun equals(other: Any?): Bool",
                             m.decl.loc)
                if name == "hashCode" and (m.params or self.fun_ret(m, None) is not INT):
                    self.err("hashCode takes no parameters and returns Int: override fun hashCode(): Int", m.decl.loc)
                if name == "equals" and self.user_hash(info) is None:
                    self.err(f"{info.name} overrides equals() but not hashCode(); equal values must have equal hashes",
                             m.decl.loc, hint="add `override fun hashCode(): Int = ...` using the same properties")
                continue
            if m.is_override:
                if parent_m is None:
                    self.err(f"'{name}' overrides nothing: no base class or interface declares it", m.decl.loc)
                elif not parent_m.is_open and not (parent_m.owner and parent_m.owner.is_interface):
                    self.err(f"'{name}' in '{parent_m.owner.name}' is final and cannot be overridden",
                             m.decl.loc, hint=f"mark it `open fun {name}` in '{parent_m.owner.name}'")
                elif len(parent_m.params) != len(m.params) or any(
                        str(self.subst(a.ty, self.inst(info.self_ty(), parent_m.owner))) != str(b.ty)
                        for a, b in zip(parent_m.params, m.params)):
                    self.err(f"'{name}' must take the same parameters as the method it overrides", m.decl.loc)
            elif parent_m is not None:
                self.err(f"'{name}' hides '{parent_m.owner.name}.{name}'; add `override`", m.decl.loc)
        if not info.is_abstract and info.kind == "class":
            missing = []
            for c in info.ancestors() + info.all_interfaces():
                for name, m in c.methods.items():
                    if m.is_abstract:
                        impl = self.find_impl(info, name)
                        if impl is None or impl.is_abstract:
                            missing.append(f"{c.name}.{name}")
            if missing:
                self.err(f"class '{info.name}' must implement: {', '.join(sorted(set(missing)))}", info.decl.loc,
                         hint="implement them with `override fun`, or mark the class abstract")

    def find_impl(self, info, name):
        for c in info.chain():
            if name in c.methods and not c.methods[name].is_abstract:
                return c.methods[name]
        for i in info.all_interfaces():
            if name in i.methods and not i.methods[name].is_abstract:
                return i.methods[name]
        return None

    # ------------------------------------------------------------ bodies
    def check_statics(self, info):
        for name, sm in info.statics.items():
            if isinstance(sm, A.VarDecl) and not hasattr(sm, "decl_ty"):
                saved = self.ctx, self.scope
                self.ctx = FunCtx()
                self.ctx.static_cls = info
                self.scope = Scope(self.global_scope)
                nerr = len(self.errors)
                self.check_var_decl(sm)
                if getattr(sm, "const", False) and len(self.errors) == nerr:
                    self.fold_const_val(sm, f"{info.name}.{name}")
                sm.var.kind = "global"
                sm.var.rust_name = f"{info.name}__{name}"
                if sm.mutable and not is_cheap(sm.decl_ty):
                    self.err(f"a `var` in a companion or object must hold a simple value (number, string, ...); "
                             f"for objects use `val {name} = Shared(...)`", sm.loc)
                self.ctx, self.scope = saved
        for name, sm in info.statics.items():
            if isinstance(sm, FunInfo):
                self.check_fun_body(sm)

    def static_member(self, info, name, loc):
        sm = info.statics.get(name)
        if sm is None:
            return None
        if isinstance(sm, A.VarDecl) and not hasattr(sm, "decl_ty"):
            self.check_statics(info)
        return sm

    def check_class_body(self, info: ClassInfo):
        self.check_statics(info)
        for name, aargs in getattr(info.decl, "annotations", []):
            if name == "repr":
                if len(aargs) != 1 or not (isinstance(aargs[0].value, A.Name) and aargs[0].value.name == "C"):
                    self.err("write @repr(C)", info.decl.loc)
                if info.polymorphic or info.base is not None or info.is_interface or info.tparams:
                    self.err("a @repr(C) class must be a plain final class (no base class, not open, not generic)",
                             info.decl.loc)
                for f in info.fields.values():
                    if f.stored and f.ty is not None and not (self.ffi_type_ok(f.ty) and f.ty is not CSTR):
                        self.err(f"'{f.name}': a {f.ty} has no C layout; use Int, Int32, Float, Bool, Ptr<T> "
                                 f"or another @repr(C) class", f.loc or info.decl.loc)
        for m in info.methods.values():
            if m.is_consume and (info.polymorphic or info.is_interface or m.is_override or "open" in m.modifiers
                                 or m.is_abstract):
                self.err(f"'{m.name}': consume methods are only for final classes (not open, abstract or overriding)",
                         m.decl.loc if m.decl else info.decl.loc)
        d = info.decl
        this_ty = info.self_ty()
        # base constructor args, field initializers, init blocks: ctor params are in scope
        self.ctx = FunCtx(cls=info, this_ty=this_ty, mut_this=True)
        self.ctx.static_cls = info
        self.scope = Scope(self.global_scope)
        for p in info.ctor_params:
            self.scope.define(VarInfo(p.name, p.ty, False, "param"))
            if p.default is not None:
                self.check_expr(p.default, p.ty)
                self.expect_assignable(p.default, p.ty)
        if info.base:
            bsub = self.inst(info.self_ty(), info.base)
            self.check_args(d.base_args, info.base.ctor_params, d.loc, f"constructor of {info.base.name}", dict(bsub))
            d.base_resolved = self.resolve_args(d.base_args, info.base.ctor_params, bsub)
        elif d.base_args:
            pass
        for m in d.members:
            if isinstance(m, A.PropDecl) and m.name not in info.fields:
                continue            # native properties
            if isinstance(m, A.PropDecl):
                f = info.fields[m.name]
                if m.init is not None:
                    t = self.check_expr(m.init, f.ty)
                    if f.ty is None:
                        f.ty = self.widen(t, m.init)
                    else:
                        self.expect_assignable(m.init, f.ty)
            elif isinstance(m, A.InitBlock):
                self.check_block(m.body)
        for m in info.methods.values():
            self.check_fun_body(m)
        if getattr(info, "deinit", None) is not None:
            self.check_fun_body(info.deinit)
            if is_ref_class(info) and info.deinit.decl is not None:
                self.check_ref_deinit(info.deinit.decl.body)

    def check_ref_deinit(self, body):
        """A ref/shared object's deinit runs after its last handle is gone: it may read and change
        the object's properties, but can't call its methods or hand out `this`."""
        allowed = set()

        def mark(n):
            if isinstance(n, A.Member) and isinstance(n.obj, A.This) and getattr(n, "kind", None) == "field":
                allowed.add(id(n.obj))

        def check(n):
            if isinstance(n, A.Call) and getattr(n, "kind", None) in ("method", "ext") and \
                    (isinstance(getattr(n, "recv", None), A.This) or getattr(n, "recv", None) is None):
                if getattr(n, "recv", None) is not None:
                    allowed.add(id(n.recv))
                self.err("a deinit of a ref or shared class can use the object's properties but not its methods "
                         "(the object is already gone)", n.loc)
            elif isinstance(n, A.This) and id(n) not in allowed:
                self.err("`this` can't be passed on from a deinit: the object is being destroyed", n.loc)
        self.walk(body, mark)
        self.walk(body, check)

    def check_fun_body(self, f: FunInfo):
        if "async" in f.modifiers and f.owner is not None and not getattr(f, "_async_send_checked", False):
            f._async_send_checked = True
            why = self.not_send(f.owner.self_ty())
            if why:
                self.err(f"'{f.name}' is async, so a copy of the {f.owner.name} runs on another thread, but a "
                         f"{f.owner.name} can't cross threads: {why}", f.decl.loc,
                         hint="use Shared instead of Rc in its properties")
        if f.decl is not None and not getattr(f, "_borrow_ret_checked", False):
            f._borrow_ret_checked = True
            self.check_borrow_return(f, f.decl)
        d = f.decl
        if d.body is None and not getattr(d, "defaults_checked", False):
            # a native or abstract function: its default values still need types
            d.defaults_checked = True
            saved_ctx, saved_scope = self.ctx, self.scope
            self.ctx = FunCtx(f, f.ret, f.owner, None)
            self.scope = Scope(self.global_scope)
            for p in f.params:
                if p.default is not None and getattr(p.default, "ty", None) is None:
                    self.check_expr(p.default, strip_ref(p.ty))
            self.ctx, self.scope = saved_ctx, saved_scope
        if d.body is None or getattr(d, "checked", False):
            return
        d.checked = True
        try:
            self.check_fun_body_inner(f)
        finally:
            d.check_done = True
        if CE.is_const_fun(f):
            CE.validate(self, f)

    def check_fun_body_inner(self, f: FunInfo):
        d = f.decl
        saved_ctx, saved_scope, saved_fun = self.ctx, self.scope, self.in_fun
        self.in_fun = f
        cls = f.owner
        this_ty = cls.self_ty() if cls else None
        if getattr(f, "enum_of", None) is not None:
            this_ty = EnumTy(f.enum_of)
        if f.receiver is not None:
            this_ty = strip_ref(f.receiver)
        self.ctx = FunCtx(f, f.ret, cls, this_ty, mut_this=f.is_mut or is_ref_class(cls), ext_recv=f.receiver)
        self.ctx.static_cls = getattr(f, "static_of", None) or cls
        self.ctx.enum_info = getattr(f, "enum_of", None)
        if getattr(d, "accessor_of", None) and cls is not None:
            self.ctx.accessor_field = cls.fields.get(d.accessor_of)
        self.scope = Scope(self.global_scope)
        saved_frames = getattr(self, "ctx_frames", [])
        self.ctx_frames = []
        if getattr(f, "ctx_params", None):
            frame = []
            for cp in f.ctx_params:
                cv = self.scope.define(VarInfo(cp.name, cp.ty, False, "param"))
                cv.decl_loc = d.loc
                frame.append((cp.ty.inner, ("param", cp.name)))
            self.ctx_frames = [frame]
        try:
            self.check_fun_body_rest(f, d)
        finally:
            self.ctx_frames = saved_frames
            self.ctx, self.scope, self.in_fun = saved_ctx, saved_scope, saved_fun

    def check_fun_body_rest(self, f, d):
        for p, pd in zip(f.params, d.params):
            pv = self.scope.define(VarInfo(p.name, p.ty, False, "param"))
            pv.decl_loc = pd.loc
            pv.fun_param = True
            pd.var_info = pv
            if isinstance(p.ty, FnTy) and p.ty.pos in ("impl", "dyn"):
                pv.fn_closure = p.ty.pos
            if p.default is not None:
                self.check_expr(p.default, p.ty)
                self.expect_assignable(p.default, p.ty)
        if isinstance(d.body, A.Block):
            self.check_block(d.body)
            if f.ret not in (UNIT, NOTHING) and not self.block_returns(d.body):
                self.err(f"function '{f.name}' must return a {f.ret} on every path", d.loc)
        else:
            f.checking = True
            t = self.check_expr(d.body, f.ret)
            f.checking = False
            if f.ret is None:
                f.ret = self.widen(t, d.body)
            else:
                self.expect_assignable(d.body, f.ret)

    def widen(self, t, e):
        if t is NULL:
            self.err("can't infer a type from `null` alone; declare it, e.g. `val x: String? = null`", e.loc)
            return NullableTy(ERROR)
        return t

    def fun_ret(self, f: FunInfo, loc):
        if f.ret is None:
            if f.checking:
                self.err(f"recursive function '{f.name}' needs an explicit return type", loc)
                return ERROR
            self.check_fun_body(f)
        return f.ret or ERROR

    def block_returns(self, b):
        if not b.stmts:
            return False
        last = b.stmts[-1]
        return self.stmt_returns(last)

    def stmt_returns(self, s):
        if isinstance(s, A.Return):
            return True
        if isinstance(s, A.ExprStmt):
            e = s.expr
            if isinstance(e, A.Call) and isinstance(e.callee, A.Name) and e.callee.name in ("panic", "TODO"):
                return True
            if isinstance(e, A.IfExpr):
                return e.els is not None and self.block_returns(e.then) and (
                    self.block_returns(e.els) if isinstance(e.els, A.Block) else self.stmt_returns(A.ExprStmt(e.els.loc, e.els)))
            if isinstance(e, A.WhenExpr):
                return getattr(e, "exhaustive", False) and all(self.block_returns(br.body) for br in e.branches)
        if isinstance(s, A.While) and isinstance(s.cond, A.BoolLit) and s.cond.value and not self.has_break(s.body):
            return True
        return False

    def has_break(self, node):
        found = False

        def walk(n):
            nonlocal found
            if isinstance(n, A.Break):
                found = True
            elif isinstance(n, (A.While, A.For)):
                return  # inner loops own their breaks (labels aside)
            elif isinstance(n, A.Block):
                for s in n.stmts:
                    walk(s)
            elif isinstance(n, A.ExprStmt):
                walk(n.expr)
            elif isinstance(n, A.IfExpr):
                walk(n.then)
                if n.els:
                    walk(n.els)
            elif isinstance(n, A.WhenExpr):
                for b in n.branches:
                    walk(b.body)
        walk(node)
        return found

    def push_scope(self):
        self.scope = Scope(self.scope)

    def pop_scope(self):
        self.scope = self.scope.parent

    def check_block(self, b: A.Block, value_needed=False, expected=None):
        """Returns the block's value type (type of the last expression statement) or UNIT."""
        self.push_scope()
        t = UNIT
        for i, s in enumerate(b.stmts):
            fe = self.foreach_as_loop(s)
            if fe is not None:
                b.stmts[i] = s = fe
            last = i == len(b.stmts) - 1
            if last and value_needed and isinstance(s, A.ExprStmt) and not (
                    isinstance(s.expr, A.IfExpr) and s.expr.els is None and expected in (None, UNIT)):
                t = self.check_expr(s.expr, expected)
                s.is_value = True
            else:
                self.check_stmt(s)
                self.early_exit_smart(s)
                if last and isinstance(s, (A.Return, A.Break, A.Continue)):
                    t = NOTHING
                elif last and isinstance(s, A.ExprStmt) and s.expr.ty is NOTHING:
                    t = NOTHING
        self.pop_scope()
        return t

    def foreach_as_loop(self, s):
        """`xs.forEach { if (it < 0) return it }`: a plain `return` in the lambda leaves the enclosing
        function (as in Kotlin), so the call becomes a `for` loop; `return@forEach` goes to the next item."""
        if not isinstance(s, A.ExprStmt) or not isinstance(s.expr, A.Call):
            return None
        c = s.expr
        if not (isinstance(c.callee, A.Member) and c.callee.name in ("forEach", "forEachIndexed") and not c.callee.safe
                and len(c.args) == 1 and isinstance(c.args[0].value, A.Lambda)):
            return None
        lam = c.args[0].value
        rets = []

        def find(n, top=True):
            if n is None:
                return
            if isinstance(n, list):
                for x in n:
                    find(x, False)
                return
            if not isinstance(n, (A.Node, A.Arg, A.WhenBranch, A.IsPattern)):
                return
            if not top and isinstance(n, (A.Lambda, A.LocalFun, A.ObjectExpr)):
                return
            if isinstance(n, A.Return):
                rets.append(n)
            for k, v in vars(n).items():
                if k != "loc" and isinstance(v, (list, A.Node, A.Arg, A.WhenBranch, A.IsPattern)):
                    find(v, False)
        find(lam.body)
        if not any(getattr(r, "label", None) is None for r in rets) or self.ctx is None or self.ctx.is_lambda:
            return None
        params = [p.name for p in lam.params] or ["it"]
        self.foreach_n = getattr(self, "foreach_n", 0) + 1
        label = f"forEach{self.foreach_n}"
        for r in rets:
            if getattr(r, "label", None) in ("forEach", "forEachIndexed"):
                r.__class__ = A.Continue      # return@forEach: on to the next item
                r.label = label
        recv = c.callee.obj
        if c.callee.name == "forEachIndexed":
            if len(params) != 2:
                return None
            f = A.For(s.loc, params[1], A.Call(s.loc, A.Member(s.loc, recv, "withIndex"), []), lam.body, label, params[0])
            f.names = params
        elif len(params) == 2:
            f = A.For(s.loc, params[1], recv, lam.body, label, params[0])
            f.names = params
        elif len(params) == 1:
            f = A.For(s.loc, params[0], recv, lam.body, label)
            f.names = None
        else:
            return None
        return f

    def early_exit_smart(self, s):
        """`if (x == null) return ...` narrows x to non-null for the rest of the block."""
        if isinstance(s, A.ExprStmt) and isinstance(s.expr, A.IfExpr) and s.expr.els is None:
            e = s.expr
            if self.block_returns(e.then) or (e.then.stmts and isinstance(e.then.stmts[-1], (A.Break, A.Continue))):
                sc = self.negative_smart_cast_of(e.cond)
                if sc and sc[1] == "nonnull":
                    self.apply_smart(sc)
                    s.after_smart = sc

    # ------------------------------------------------------------ statements
    def check_stmt(self, s):
        if isinstance(s, A.VarDecl):
            self.check_var_decl(s)
        elif isinstance(s, A.ExprStmt):
            s.expr.is_stmt = True
            t = self.check_expr(s.expr, None, stmt=True)
            if isinstance(strip_ref(t), ResultTy) and not isinstance(s.expr, (A.IfExpr, A.WhenExpr)):
                self.err("this Result is ignored; handle the error or propagate it with `?`", s.expr.loc,
                         hint="write `val _ = ...` only if you really mean to drop it")
        elif isinstance(s, A.Assign):
            self.check_assign(s)
        elif isinstance(s, A.LocalFun):
            self.check_local_fun(s)
        elif isinstance(s, A.Defer):
            def jumps(n):
                if isinstance(n, (A.Return, A.Break, A.Continue)):
                    self.err("a defer block can't return, break or continue; it runs while the block is being left",
                             n.loc)
                if isinstance(n, A.Try):
                    self.err("a defer block can't use `?`; handle the Result inside it", n.loc)
            self.walk(s.body, jumps)
            self.push_scope()
            self.check_block(s.body)
            self.pop_scope()
        elif isinstance(s, A.Destructure):
            self.check_destructure(s)
        elif isinstance(s, A.Return):
            ctx = self.ctx
            label = getattr(s, "label", None)
            if label is not None:
                if not ctx.is_lambda or getattr(ctx, "lambda_label", None) != label:
                    self.err(f"`return@{label}` must be inside the lambda passed to '{label}'", s.loc,
                             hint="it leaves the innermost lambda, so the label is the function that lambda was given to")
                    if s.value is not None:
                        self.check_expr(s.value)
                    return
                ret = ctx.ret
                ctx.lambda_returns.append(s)
                if s.value is None:
                    if ret not in (None, UNIT):
                        self.err(f"this lambda must return a {ret}", s.loc)
                else:
                    t = self.check_expr(s.value, ret)
                    if ret is None:
                        ctx.inferred_ret.append(t)
                    elif ret is UNIT:
                        pass
                    else:
                        self.expect_assignable(s.value, ret)
                return
            if ctx.is_lambda:
                self.err("`return` is not allowed inside a lambda; the last expression is its result", s.loc,
                         hint="to leave the lambda early, write `return@name value` where name is the function it was passed to")
                return
            ret = ctx.ret
            s.fun_ret = ret
            if s.value is None:
                if ret not in (None, UNIT):
                    self.err(f"this function must return a {ret}", s.loc)
            else:
                t = self.check_expr(s.value, ret)
                if ret is None:
                    ctx.inferred_ret.append(t)
                elif ret is UNIT and t is not UNIT:
                    self.err("this function returns nothing (Unit); remove the value or declare a return type", s.value.loc)
                else:
                    self.expect_assignable(s.value, ret)
        elif isinstance(s, (A.Break, A.Continue)):
            if self.ctx.loops == 0:
                self.err(f"`{'break' if isinstance(s, A.Break) else 'continue'}` outside a loop", s.loc)
            if s.label and s.label not in self.ctx.labels:
                self.err(f"no enclosing loop is labelled '{s.label}'", s.loc)
        elif isinstance(s, A.While):
            t = self.check_expr(s.cond, BOOL)
            self.expect_type(s.cond, BOOL)
            sc = self.smart_cast_of(s.cond) if not s.do_while else None
            s.smart = sc
            self.ctx.loops += 1
            self.ctx.labels.append(s.label)
            self.push_scope()
            if sc:
                self.apply_smart(sc, reassign_ok=True)
            self.check_block(s.body)
            self.pop_scope()
            self.ctx.labels.pop()
            self.ctx.loops -= 1
        elif isinstance(s, A.For):
            self.check_for(s)
        elif isinstance(s, A.Yield):
            self.check_yield(s)
        else:
            self.err("unsupported statement", s.loc)

    def find_context(self, cp, f, loc):
        """The context value a call passes for context parameter cp, from the nearest context(...) block or
        the calling function's own context parameters."""
        want = cp.ty.inner
        for frame in reversed(getattr(self, "ctx_frames", [])):
            hits = [src for (t, src) in frame if t == want or (self.assignable(t, want) and not self.is_dyn_type(want))]
            if len(hits) == 1:
                return hits[0]
            if len(hits) > 1:
                self.err(f"'{f.name}' needs a {want} from the context, and there are {len(hits)} of them here", loc,
                         hint="keep one value of each type in a context(...) block")
                return hits[-1]
        self.err(f"'{f.name}' needs a {want} in context", loc,
                 hint=f"call it inside context(value) {{ ... }}, or add context({cp.name}: {want}) to the calling function")
        return ("missing", cp.name)

    def seq_ty(self, elem):
        info = self.classes.get("Sequence")
        return ClassTy(info, [elem]) if info else ERROR

    def is_seq(self, t):
        t = strip_ref(t)
        return isinstance(t, ClassTy) and getattr(t.info, "native", None) == "NSeq"

    def check_yield(self, s):
        stack = getattr(self, "seq_stack", [])
        if not stack:
            self.err(f"`{'yieldAll' if s.all else 'yield'}` can only be used inside seq {{ ... }}", s.loc)
            self.check_expr(s.value)
            return
        frame = stack[-1]
        want = frame["elem"]
        if s.all:
            t = strip_ref(self.check_expr(s.value))
            if self.is_seq(t):
                et, s.all_kind = t.args[0], "seq"
            elif isinstance(t, ListTy):
                et, s.all_kind = t.elem, "list"
            elif t is RANGE:
                et, s.all_kind = INT, "range"
            else:
                if t is not ERROR:
                    self.err(f"yieldAll needs a list, range or sequence, not {t}", s.value.loc)
                return
            if want is None:
                frame["elem"] = et
            elif not self.assignable(et, want):
                self.err(f"this seq yields {want} values, not {et}", s.value.loc)
            s.elem_ty = frame["elem"]
            return
        t = self.check_expr(s.value, want)
        if want is None:
            frame["elem"] = self.widen(strip_ref(t) if is_cheap(strip_ref(t)) else t, s.value)
            if isinstance(frame["elem"], RefTy):
                frame["elem"] = frame["elem"].inner
        else:
            self.expect_assignable(s.value, want)
        frame["yields"].append(s)

    def check_var_decl(self, s: A.VarDecl, top=False):
        if getattr(s, "delegate", None) is not None and not top:
            return self.check_delegated_local(s)
        dt = self.rt(s.type) if s.type else None
        if s.init is None:
            if dt is None:
                self.err(f"'{s.name}' needs a type or an initial value", s.loc)
                dt = ERROR
            t = dt
            s.uninit = True
        else:
            self.closure_ok(s.init)
            it = self.check_expr(s.init, dt)
            if dt is not None:
                self.expect_assignable(s.init, dt)
                t = dt
            else:
                if it is UNIT:
                    self.err("this expression has no value (Unit)", s.init.loc)
                t = self.widen(it, s.init)
                if isinstance(t, RefTy) and not t.mut and self.borrows_temporary(s.init):
                    # a borrow into a temporary (e.g. list.filter{..}.first()) would dangle: keep a copy
                    s.auto_copy = True
                    t = t.inner
                elif isinstance(t, NullableTy) and isinstance(t.inner, RefTy) and not t.inner.mut \
                        and isinstance(s.init, A.Call) and not self.is_dyn_type(t.inner.inner) \
                        and self.borrows_temporary(s.init):
                    s.auto_copy = "option"
                    t = NullableTy(t.inner.inner)
        s.decl_ty = t
        closure_init = False
        if isinstance(s.init, A.Lambda) and not top:
            if self.stored_lambda_problems(s.init, dry=True):
                # it changes outside variables: keep it a plain local closure (it can't be stored)
                s.init.as_closure = True
                closure_init = True
        elif isinstance(s.init, A.Name) and getattr(getattr(s.init, "var", None), "fn_closure", None):
            closure_init = True
        s.var = self.scope.define(VarInfo(s.name, t, s.mutable))
        s.var.decl_node = s
        if closure_init:
            s.var.fn_closure = "local"
            if s.mutable:
                self.err(f"'{s.name}' holds a function that changes outside variables, so it can't be a `var`", s.loc)
        s.var.decl_loc = s.loc
        if top:
            s.var.kind = "global"
            if s.mutable and not is_cheap(t):
                self.err("a top-level `var` must hold a simple value (number, string, ...); "
                         "for objects use `val x = Shared(...)`", s.loc)
            self.topvals[s.name] = s

    def is_dyn_type(self, t):
        """Interfaces and open classes are used through trait objects, which can't be copied blindly."""
        return isinstance(t, ClassTy) and (t.info.is_interface or getattr(t.info, "polymorphic", False))

    def borrows_temporary(self, e):
        while True:
            if isinstance(e, (A.Name, A.This)):
                return False
            if isinstance(e, A.Index):
                e = e.obj
            elif isinstance(e, A.Member):
                e = e.obj
            elif isinstance(e, A.NotNull):
                e = e.expr
            elif isinstance(e, A.Call) and getattr(e, "kind", None) == "builtin_method" and getattr(e, "recv", None) is not None:
                r = e.recv
                rt = strip_ref(getattr(r, "ty", None))
                if isinstance(e.callee, A.Member) and e.callee.name in ("lock", "read", "write") \
                        and isinstance(rt, ConcTy) and rt.kind in ("Shared", "SharedRw"):
                    return True   # a lock guard lives only until the end of the statement
                if not isinstance(r, (A.Name, A.This, A.Member, A.Index, A.NotNull)) and not isinstance(r.ty, RefTy):
                    return True   # the receiver is a freshly made value, e.g. list.filter { }
                e = r
            else:
                return True

    def check_assign(self, s: A.Assign):
        tgt = s.target
        if isinstance(tgt, A.Name) and self.ctx is not None and self.ctx.cls is not None \
                and self.ctx.cls.find_field(tgt.name) is None:
            om = self.inner_outer_member(tgt.name, tgt.loc, field=True)
            if om is not None:
                s.target = tgt = om       # inside an inner class: a property of the outer object
        if isinstance(tgt, A.Name):
            dv = self.scope.lookup(tgt.name)
            if dv is not None and getattr(dv, "delegate_var", None):
                if not dv.mutable:
                    self.err(f"'{tgt.name}' is a `val` and can't be changed", s.loc)
                value = s.value
                if s.op != "=":
                    cur = A.Name(tgt.loc, tgt.name)
                    value = A.Binary(s.loc, s.op[0], cur, s.value)
                call = A.Call(s.loc, A.Member(s.loc, A.Name(s.loc, dv.delegate_var), "setValue"), [A.Arg(value)])
                self.check_expr(call)
                s.delegated_set = call
                return
        if s.op == "=" and isinstance(tgt, (A.Name, A.Member)):
            self.mark_takes(tgt, s.value)
        if isinstance(tgt, A.Index):
            ot = strip_ref(self.check_expr(tgt.obj))
            if isinstance(ot, PtrTy):
                self.need_unsafe("writing through a pointer", tgt.loc)
                self.check_expr(tgt.index, INT)
                self.expect_type(tgt.index, INT)
                tgt.kind = "ptr"
                tgt.ty = ot.inner
                if s.op == "=":
                    self.check_expr(s.value, ot.inner)
                    self.expect_assignable(s.value, ot.inner)
                else:
                    self.check_expr(s.value, ot.inner)
                s.target_ty = ot.inner
                return
            if isinstance(ot, ListTy):
                self.check_expr(tgt.index, INT)
                self.expect_type(tgt.index, INT)
                tgt.ty = ot.elem
                tgt.kind = "list"
            elif isinstance(ot, MapTy):
                self.check_expr(tgt.index, ot.k)
                self.expect_assignable(tgt.index, ot.k)
                tgt.ty = ot.v
                tgt.kind = "map"
            elif isinstance(ot, ClassTy):
                m = self.operator_method(ot, "set", s.loc, "assigning with []")
                if m:
                    if not m.is_mut:
                        self.err("operator fun set changes the object; declare it `operator mut fun set`", s.loc)
                    if s.op != "=":
                        self.err("compound assignment through [] on a class isn't supported yet", s.loc)
                    self.operator_call(s, m, tgt.obj, [A.Arg(tgt.index), A.Arg(s.value)], s.loc)
                    s.op_set = True
                    self.check_mutable_root(tgt.obj, s.loc)
                    s.target_ty = ERROR
                    return
                tgt.ty = ERROR
            else:
                if ot is not ERROR:
                    self.err(f"can't assign by index into a {ot}", tgt.loc)
                tgt.ty = ERROR
            tt = tgt.ty
            self.check_mutable_root(tgt.obj, s.loc)
        else:
            tt = self.check_expr(tgt)
            if isinstance(tgt, A.Name):
                v = getattr(tgt, "var", None)
                f = getattr(tgt, "field", None)
                if v is not None:
                    if v.smart and v.orig.mutable:
                        # assigning a smart-cast variable ends the smart cast in this block
                        binding = v
                        tgt.var = v = v.orig
                        tt = v.ty
                        if not getattr(binding, "reassign_ok", False):
                            self.scope.vars[v.name] = v
                    if isinstance(v.ty, RefTy) and v.ty.mut and v.kind == "param":
                        pass        # writes through a `mut ref`
                    elif not v.mutable:
                        self.err(f"'{v.name}' is a `val` and can't be reassigned", s.loc,
                                 hint=f"declare it with `var {v.name}`")
                    elif v.smart:
                        self.err(f"'{v.name}' is smart-cast here and can't be reassigned inside this branch", s.loc)
                elif f is not None:
                    self.check_field_assign(f, s.loc)
                    self.check_mutable_root(tgt, s.loc)
                elif tt is not ERROR:
                    self.err("can't assign to this", s.loc)
            elif isinstance(tgt, A.Call) and getattr(tgt, "builtin", None) == "lock":
                tt = strip_ref(tt)
                tgt.assign_lock = True
            elif isinstance(tgt, A.Member) and getattr(tgt, "kind", None) == "static_val":
                if not tgt.static_var.mutable:
                    self.err(f"'{tgt.name}' is a `val` and can't be changed", s.loc,
                             hint=f"declare it with `var {tgt.name}`")
            elif isinstance(tgt, A.Member):
                f = getattr(tgt, "field", None)
                if f is None:
                    if tt is not ERROR:
                        self.err(f"can't assign to '{tgt.name}'", s.loc)
                else:
                    self.check_field_assign(f, s.loc)
                    self.check_mutable_root(tgt.obj, s.loc)
            else:
                self.err("can't assign to this expression", s.loc)
        if isinstance(tt, RefTy) and isinstance(tgt, A.Name) and getattr(tgt, "var", None) is not None \
                and tgt.var.kind != "param":
            base = tt          # a local borrow is re-pointed, not written through
        else:
            base = strip_ref(tt)
        tf = getattr(tgt, "field", None)
        if tf is not None and tf.setter is not None and not getattr(tgt, "raw", False):
            s.setter = tf.setter
        if s.op == "=":
            self.check_expr(s.value, base)
            self.expect_assignable(s.value, base)
        elif isinstance(base, ClassTy):
            m = self.operator_method(base, self.OPERATORS[s.op[0]], s.loc, f"'{s.op}'")
            if m:
                r = self.operator_call(s, m, s.target, [A.Arg(s.value)], s.loc)
                if not self.assignable(r, base):
                    self.err(f"'{m.name}' returns {r}, which can't be stored back into a {base}", s.loc)
            else:
                self.check_expr(s.value)
        else:
            vt = self.check_expr(s.value, base)
            op = s.op[0]
            if base is STRING and op == "+":
                pass
            elif base in (INT, FLOAT) or base in CNUMS:
                self.expect_assignable(s.value, base)
            elif base is not ERROR:
                self.err(f"'{s.op}' needs a number, not {base}", s.loc)
        s.target_ty = base

    def check_field_assign(self, f, loc):
        if f.getter is not None and f.setter is None and not getattr(self.ctx, "accessor_field", None) is f:
            if not f.stored or "override" in f.getter.modifiers or "open" in f.getter.modifiers:
                self.err(f"property '{f.name}' is read-only (it has a getter but no setter)", loc)
                return
        if not f.mutable:
            self.err(f"property '{f.name}' is a `val` and can't be changed", loc,
                     hint=f"declare it with `var {f.name}`")

    def check_mutable_root(self, e, loc):
        """Writing through `x.f` or `x[i]` needs x to be writable."""
        while isinstance(e, (A.Member, A.Index)):
            if isinstance(e, A.Member) and is_ref_obj(getattr(e.obj, "ty", None)):
                return          # a ref/shared object: its properties change through any handle
            e = e.obj
        if (isinstance(e, A.This) or (isinstance(e, A.Name) and getattr(e, "field", None) is not None)) \
                and self.ctx.cls is not None and is_ref_class(self.ctx.cls):
            return
        if isinstance(e, A.This) or (isinstance(e, A.Name) and getattr(e, "field", None) is not None):
            if getattr(self.ctx, "scope_block", False) and not self.ctx.mut_this:
                self.err("this value can't be changed here: call apply/run on a `var` (or a new value)", loc)
                return
            if not self.ctx.mut_this and self.ctx.cls is not None and not getattr(self.ctx, "in_ctor", False):
                if self.ctx.fun is not None:
                    self.err(f"method '{self.ctx.fun.name}' changes the object; declare it `mut fun {self.ctx.fun.name}`", loc)
        elif isinstance(e, A.Name):
            v = getattr(e, "var", None)
            if v is not None and isinstance(v.ty, RefTy) and not v.ty.mut:
                self.err(f"'{v.name}' is borrowed read-only; take it as `mut ref` to change it", loc)

    # ------------------------------------------------------------ patterns

    def pattern_fields(self, info, loc):
        """The properties a class pattern `Type(a, b)` matches, in constructor order."""
        out = []
        for p in info.decl.params if info.decl is not None else []:
            f = info.find_field(p.name)
            if getattr(p, "prop", None) and f is not None:
                out.append(f)
        return out

    def check_pattern(self, p, t, binds):
        """Type-check pattern p against a value of type t; returns True if it always matches."""
        t0 = strip_ref(t)
        p.subject_ty = t0
        k = p.kind
        if k == "wild":
            return True
        if k == "bind":
            enum = t0.inner if isinstance(t0, NullableTy) else t0
            if isinstance(enum, EnumTy) and p.name in enum.info.cases:
                p.kind = "value"           # `RED` where a Color is expected: the case, as in Rust
                p.expr = A.Member(p.loc, A.Name(p.loc, enum.info.name), p.name)
                return self.check_pattern(p, t, binds)
            if p.name in binds:
                self.err(f"'{p.name}' is bound twice in this pattern", p.loc)
            vi = VarInfo(p.name, t0, False)
            vi.decl_loc = p.loc
            binds[p.name] = vi
            p.var = vi
            return True
        if k == "value":
            ct = self.check_expr(p.expr, t0)
            if not (self.assignable(ct, t0) or self.assignable(t0, ct)):
                self.err(f"can't compare {t0} with {ct}", p.expr.loc)
            p.covers_value = (("enum", p.expr.name) if isinstance(p.expr, A.Member) and
                              getattr(p.expr, "kind", "") == "enum_case" else None)
            return False
        if k == "range":
            self.check_expr(p.expr)
            return False
        if k == "is":
            target = self.rt(p.type)
            p.target = target
            self.check_is_target(t0, target, p.loc)
            return False
        inner = t0
        p.nullable = isinstance(t0, NullableTy)
        if p.nullable:
            inner = t0.inner
        if k == "list":
            if not isinstance(inner, ListTy) or isinstance(inner, SetTy):
                if t0 is not ERROR:
                    self.err(f"a list pattern [...] needs a List, not {t0}", p.loc)
                return False
            p.inner_ty = inner
            for sub in p.subs:
                self.check_pattern(sub, inner.elem, binds)
            if p.rest not in (None, "_"):
                if p.rest in binds:
                    self.err(f"'{p.rest}' is bound twice in this pattern", p.loc)
                vi = VarInfo(p.rest, ListTy(inner.elem), False)
                vi.decl_loc = p.loc
                binds[p.rest] = vi
                p.rest_var = vi
            return False
        # class pattern
        target = None
        if not p.type.args and isinstance(inner, ClassTy) and inner.info.tparams:
            nm = self.type_name(p.type)
            nn = self.nested_name(nm) or nm
            if self.classes.get(nn) is inner.info:
                target = inner            # `is Pair(a, b)` on a Pair<String, Int>
        if target is None:
            target = self.rt(p.type)
        if not isinstance(target, ClassTy):
            if target is not ERROR:
                self.err(f"{target} can't be taken apart with a pattern; use a data class", p.loc)
            return False
        info = target.info
        p.need_test = not (isinstance(inner, ClassTy) and inner.info is info)
        if p.need_test:
            if inner is not ERROR:
                self.check_is_target(inner, target, p.loc)
            if info.tparams:
                self.err(f"matching the generic class {info.name} needs a value already known to be a {info.name}", p.loc,
                         hint=f"check it with `is {info.name}` first, or match a non-generic type")
        else:
            target = inner                 # keep the type arguments: Pair<Int, String>
        p.target = target
        p.inner_ty = inner
        fields = self.pattern_fields(info, p.loc)
        if len(p.subs) != len(fields):
            names = ", ".join(f.name for f in fields) or "none"
            self.err(f"{info.name} has {len(fields)} properties to match ({names}), not {len(p.subs)}", p.loc,
                     hint="write `_` for the ones you don't need")
        p.fields = fields
        irref = True
        for sub, f in zip(p.subs, fields):
            fty = self.subst(f.ty or self.field_type(f, p.loc), self.inst(target, f.owner)) if isinstance(target, ClassTy) else ERROR
            if not self.check_pattern(sub, fty, binds):
                irref = False
        p.covers = target if irref else None
        return irref and not p.need_test and not p.nullable

    def component_names(self, t, n, loc):
        """Accessors for destructuring a value of type t into n parts, or None."""
        t = strip_ref(t)
        if t is ERROR:
            return None
        if isinstance(t, ClassTy) and t.info.is_data:
            comps = [p.name for p in t.info.ctor_params]
            if n > len(comps):
                self.err(f"{t.info.name} has only {len(comps)} properties to destructure, not {n}", loc)
                return None
            return comps
        if isinstance(t, ListTy):
            return list(range(n))
        self.err(f"can't destructure a {t}; destructuring works on data classes, Pair, Triple and lists", loc)
        return None

    def hashable(self, t, seen=None):
        t = strip_ref(t)
        if t in (INT, STRING, CHAR, BOOL, ERROR) or isinstance(t, (EnumTy, TVar)):
            return True
        if isinstance(t, NullableTy):
            return self.hashable(t.inner)
        if isinstance(t, ListTy) and not isinstance(t, SetTy):
            return self.hashable(t.elem)
        if isinstance(t, ClassTy) and is_ref_class(t.info):
            return True
        if isinstance(t, ClassTy) and (t.info.is_data or "value" in t.info.modifiers or "Hash" in getattr(t.info, "derives", ())
                                       or self.user_equals(t.info) is not None):
            return self.class_hashable(t.info) and all(self.hashable(a) for a in t.args)
        return False

    def eq_class(self, info):
        """Classes whose values compare by content: data and value classes, @derive(Eq), and
        classes that override equals()."""
        return info.is_data or "value" in info.modifiers or "Eq" in getattr(info, "derives", ()) \
            or self.user_equals(info) is not None or is_ref_class(info)

    def user_equals(self, info):
        """The class's own `override fun equals(other)`, if it (or a base class) has one."""
        m = info.find_method("equals")
        return m if m is not None and m.decl is not None and len(m.params) == 1 else None

    def user_hash(self, info):
        m = info.find_method("hashCode")
        return m if m is not None and m.decl is not None and not m.params else None

    # ------------------------------------------------------------ platform-specific code
    def platform_names(self, args, kind, loc):
        valid = TG.OS_NAMES if kind == "platform" else TG.ARCH_NAMES
        out = []
        for a in args:
            v = a.value
            n = v.name if isinstance(v, A.Name) else None
            if kind == "arch" and n in TG.ARCH_ALIASES:
                n = TG.ARCH_ALIASES[n]
            if n not in valid:
                self.err(f"unknown {'platform' if kind == 'platform' else 'architecture'} "
                         f"'{v.name if isinstance(v, A.Name) else '?'}'", getattr(v, "loc", loc),
                         hint="use " + ", ".join(valid))
                continue
            out.append(n)
        return out

    def decl_matches_target(self, d):
        """@platform(Windows, MacOS) / @arch(Arm64): is this declaration part of the current target?"""
        ok = True
        for name, args in getattr(d, "annotations", None) or []:
            if name == "platform":
                names = self.platform_names(args, "platform", d.loc)
                ok = ok and (not names or self.target.nova_os in names)
            elif name == "arch":
                names = self.platform_names(args, "arch", d.loc)
                ok = ok and (not names or self.target.nova_arch in names)
        return ok

    def select_platform(self, decls, top=False):
        """Drop declarations for other platforms (they aren't compiled), then pair expect/actual funs."""
        kept = []
        for d in decls:
            if not self.decl_matches_target(d):
                continue
            if isinstance(d, A.ClassDecl):
                d.members = self.select_platform(d.members)
            elif isinstance(d, A.Companion):
                d.members = self.select_platform(d.members)
            kept.append(d)
        if not top:
            return kept
        expects = [d for d in kept if isinstance(d, A.FunDecl) and "expect" in d.modifiers]
        actuals = [d for d in kept if isinstance(d, A.FunDecl) and "actual" in d.modifiers]
        tname = f"{self.target.name}"
        for e in expects:
            if e.body is not None:
                self.err(f"`expect fun {e.name}` declares the function without a body; the body goes in an `actual fun`", e.loc)
            mine = [a for a in actuals if a.name == e.name]
            if not mine:
                self.err(f"`expect fun {e.name}` has no `actual fun {e.name}` for {tname}", e.loc,
                         hint=f"add `@platform({self.target.nova_os}) actual fun {e.name}(...)`, or one without @platform")
            elif len(mine) > 1:
                self.err(f"`expect fun {e.name}` has {len(mine)} actual functions for {tname}", mine[1].loc,
                         hint="mark each with @platform(...) or @arch(...) so only one applies")
            else:
                a = mine[0]
                sig = lambda f: ([(D.type_text(p.type)) for p in f.params], D.type_text(f.ret) if f.ret else "Unit")
                if sig(a) != sig(e):
                    self.err(f"`actual fun {a.name}` doesn't match its `expect fun`: expected "
                             f"({', '.join(sig(e)[0])}): {sig(e)[1]}, found ({', '.join(sig(a)[0])}): {sig(a)[1]}", a.loc)
        for a in actuals:
            if not any(e.name == a.name for e in expects):
                self.err(f"`actual fun {a.name}` has no `expect fun {a.name}`", a.loc,
                         hint=f"declare it once in shared code: expect fun {a.name}(...)")
        return [d for d in kept if not (isinstance(d, A.FunDecl) and "expect" in d.modifiers)]

    def platform_when(self, e, stmt):
        """when (os) { Windows -> ... } / when (arch) { Arm64 -> ... }: keep only the branch for the target.
        The other branches aren't checked or compiled, like #[cfg] in Rust."""
        kind = e.subject.name
        want = self.target.nova_os if kind == "os" else self.target.nova_arch
        chosen, fallback = None, None
        for br in e.branches:
            if not br.conds:
                fallback = fallback or br
                continue
            names = self.platform_names([A.Arg(c) for c in br.conds], "platform" if kind == "os" else "arch", e.loc)
            if want in names and chosen is None:
                chosen = br
        chosen = chosen or fallback
        e.subject = None
        e.platform = kind
        if chosen is None:
            if not stmt:
                self.err(f"when ({kind}) has no branch for {want} (building for {self.target.name})", e.loc,
                         hint="add a branch for it or an `else` branch")
            e.branches = [A.WhenBranch([], A.Block(e.loc, []), e.loc)]
        else:
            e.branches = [A.WhenBranch([], chosen.body, chosen.loc)]

    def fold_const_val(self, v, name):
        """`const val`: compute the value now; the program then uses the result."""
        if v.mutable:
            self.err("a const must be a `val`", v.loc)
            return
        if v.init is None or getattr(v, "decl_ty", None) is None:
            return
        if not CE.const_type(v.decl_ty):
            self.err(f"a const val must be an Int, Float, Bool, String, Char or a List of them (not {v.decl_ty})", v.loc)
            return
        try:
            val = CE.Interp(self).expr(v.init, [{}])
        except CE.NotConst as ex:
            self.err(f"const val '{name}' needs a value the compiler can compute: {ex.msg}", ex.loc or v.loc,
                     hint="use literals, other const vals, operators and calls to const funs")
            return
        except CE.ConstFail as ex:
            self.err(f"computing const val '{name}' failed: {ex.msg}", ex.loc or v.loc)
            return
        self.const_values[name] = val
        if "." not in name:
            self.const_values[name] = val
        v.init.const_value = val

    def fold_const_call(self, e, f):
        """A call to a const fun whose arguments are all constants runs now."""
        d = f.decl
        if not getattr(d, "check_done", False) or getattr(self.ctx, "fun", None) is f:
            return
        it = CE.Interp(self)
        try:
            args = [it.expr(a.value, [{}]) for a in e.args]
        except (CE.NotConst, CE.ConstFail):
            return              # not all constants: an ordinary call at run time
        if len(args) != len(f.params):
            return              # default arguments: leave it to run time
        try:
            e.const_value = it.call(f, args, e.loc)
        except CE.ConstFail as ex:
            self.err(f"const fun '{f.name}' failed at compile time: {ex.msg}", e.loc,
                     hint=f"(inside '{f.name}', line {ex.loc.line})" if ex.loc is not None and ex.loc is not e.loc else None)
        except CE.NotConst:
            pass

    def json_codable(self, t):
        """Can values of t be written to and read from JSON (Json.encode / Json.decode)?"""
        t = strip_ref(t)
        if t in (INT, FLOAT, BOOL, STRING, CHAR) or t in CNUMS or t is JSONVAL_SENTINEL:
            return True
        if isinstance(t, NullableTy):
            return self.json_codable(t.inner)
        if isinstance(t, (ListTy, SetTy)):
            return self.json_codable(t.elem)
        if isinstance(t, MapTy):
            return t.k is STRING and self.json_codable(t.v)
        if isinstance(t, EnumTy):
            return True
        if isinstance(t, ClassTy):
            if getattr(t.info, "native", None) in ("NJson", "NBigInt", "NDecimal", "NDateTime", "NDuration"):
                return True
            if not getattr(t.info, "reflect", False):
                return False
            return not t.info.tparams or all(self.json_codable(a) for a in t.args)
        if isinstance(t, TVar):
            return t.bound in (REFLECTABLE, JSONABLE)
        return False

    def validate_derives(self, info):
        """Check that each derived capability can be built from the class's properties."""
        derives = getattr(info, "derives", set())
        fields = [f for f in info.fields.values() if f.stored and f.ty is not None]
        where = "@derive(" + ", ".join(x for x in D.DERIVES if x in derives) + ")"
        if info.polymorphic and derives & {"Eq", "Hash", "Ord"}:
            self.err(f"{where} isn't supported on open or abstract classes", info.decl.loc,
                     hint="subclasses would compare differently; derive on final classes")
            return
        for f in fields:
            if "Eq" in derives and not self.type_eq_ok(f.ty):
                self.err(f"{where}: '{f.name}' has type {f.ty}, which can't be compared with ==", f.loc or info.decl.loc)
            elif "Hash" in derives and not self.hashable(f.ty):
                self.err(f"{where}: '{f.name}' has type {f.ty}, which can't be hashed", f.loc or info.decl.loc,
                         hint="Hash needs Int, String, Char, Bool, enums, and classes that derive Hash")
            elif "Ord" in derives and not self.satisfies(f.ty, COMPARABLE):
                self.err(f"{where}: '{f.name}' has type {f.ty}, which can't be ordered with < and >", f.loc or info.decl.loc,
                         hint="Ord needs Int, Float, String, Char, enums, and classes that derive Ord")
            elif "Json" in derives and not self.json_codable(f.ty) and D.ann_arg(self.field_annotations(info, f.name), "JsonIgnore") is None:
                self.err(f"{where}: '{f.name}' has type {f.ty}, which can't be written as JSON", f.loc or info.decl.loc,
                         hint="mark it @JsonIgnore, or use numbers, strings, lists, maps, enums and @derive(Json) classes")

    def field_annotations(self, info, name):
        d = info.decl
        for p in d.params:
            if p.name == name:
                return getattr(p, "annotations", [])
        for m in d.members:
            if isinstance(m, A.PropDecl) and m.name == name:
                return getattr(m, "annotations", [])
        return []

    def class_hashable(self, info):
        if getattr(info, "hash_ok", None) is None:
            info.hash_ok = True     # assume while checking (recursive types)
            if self.user_equals(info) is not None:
                info.hash_ok = self.user_hash(info) is not None and not info.polymorphic
                return info.hash_ok
            info.hash_ok = (info.is_data or "value" in info.modifiers or "Hash" in getattr(info, "derives", ())) \
                and not info.polymorphic and \
                all(f.ty is not None and self.hashable(f.ty) for f in info.fields.values() if f.stored)
        return info.hash_ok

    def check_key_type(self, t, loc, what):
        if not self.hashable(t):
            self.err(f"{what} must be Int, String, Char, Bool, an enum, or a data/value class made of those (not {t})", loc)

    def check_destructure(self, s):
        self.destructures = getattr(self, "destructures", 0) + 1
        tmp = f"__d{self.destructures}"
        tdecl = A.VarDecl(s.loc, tmp, None, s.init, False)
        self.check_var_decl(tdecl)
        parts = [tdecl]
        comps = self.component_names(tdecl.decl_ty, len(s.names), s.loc)
        seen = set()
        for i, name in enumerate(s.names):
            if name == "_" or comps is None:
                continue
            if name in seen:
                self.err(f"'{name}' appears twice", s.loc)
            seen.add(name)
            src = A.Name(s.loc, tmp)
            if isinstance(comps[i], int):
                init = A.Index(s.loc, src, A.IntLit(s.loc, comps[i]))
            else:
                init = A.Member(s.loc, src, comps[i])
            vd = A.VarDecl(s.loc, name, None, init, s.mutable)
            self.check_var_decl(vd)
            parts.append(vd)
        s.parts = parts

    def check_for(self, s: A.For):
        names = getattr(s, "names", None)
        if names and len(names) == 2 and isinstance(s.iterable, A.Call) and isinstance(s.iterable.callee, A.Member) \
                and s.iterable.callee.name == "withIndex" and not s.iterable.args:
            s.iterable = s.iterable.callee.obj
        elif names:
            # for ((a, b) in xs) == for (__e in xs) { val (a, b) = __e ... }
            itt = strip_ref(self.check_expr(s.iterable))
            if isinstance(itt, MapTy) and len(names) == 2:
                return self.check_map_for(s, itt, names)
            self.destructures = getattr(self, "destructures", 0) + 1
            ev = f"__e{self.destructures}"
            s.var, s.index_var = ev, None
            s.body.stmts.insert(0, A.Destructure(s.loc, names, A.Name(s.loc, ev), False))
            s.names = None
        it = strip_ref(self.check_expr(s.iterable))
        if it is RANGE:
            elem = INT
            s.iter_kind = "range"
        elif isinstance(it, ListTy):
            elem = it.elem if is_cheap(it.elem) else RefTy(it.elem)
            s.iter_kind = "list"
            if not is_cheap(it.elem) and not isinstance(it, SetTy) and s.index_var is None \
                    and isinstance(s.iterable, (A.Name, A.Member, A.Index, A.This)) \
                    and self.loop_writes(s.body, s.var) and self.writable_recv(s.iterable):
                # `for (p in people) p.age += 1` changes the elements in place
                elem = RefTy(it.elem, True)
                s.mut_iter = True
                self.check_mutable_arg(s.iterable)
        elif isinstance(it, MapTy):
            self.err("iterate a map with `for ((k, v) in m)`, `for (k in m.keys)` or `for (v in m.values)`",
                     s.iterable.loc)
            elem = ERROR
            s.iter_kind = "list"
        elif it is STRING:
            elem = CHAR
            s.iter_kind = "string"
        elif self.is_seq(it):
            elem = it.args[0]
            s.iter_kind = "sequence"
        elif isinstance(it, ConcTy) and it.kind == "Channel":
            elem = it.inner
            s.iter_kind = "channel"
        elif it is ERROR:
            elem = ERROR
            s.iter_kind = "list"
        else:
            self.err(f"can't loop over a {it}", s.iterable.loc)
            elem = ERROR
            s.iter_kind = "list"
        self.push_scope()
        if s.index_var:
            self.scope.define(VarInfo(s.index_var, INT, False))
        s.var_info = self.scope.define(VarInfo(s.var, elem, False))
        s.var_info.decl_loc = s.loc
        s.var_info.box_ref = isinstance(elem, RefTy)
        s.elem_ty = elem
        self.ctx.loops += 1
        self.ctx.labels.append(s.label)
        self.check_block(s.body)
        self.ctx.labels.pop()
        self.ctx.loops -= 1
        self.pop_scope()

    def check_map_for(self, s, mt, names):
        s.iter_kind = "map"
        self.push_scope()
        kt = mt.k
        vt = mt.v if is_cheap(mt.v) else RefTy(mt.v)
        s.key_info = self.scope.define(VarInfo(names[0], kt, False)) if names[0] != "_" else None
        s.val_info = self.scope.define(VarInfo(names[1], vt, False)) if names[1] != "_" else None
        if s.val_info is not None:
            s.val_info.box_ref = isinstance(vt, RefTy)
        s.var_info = None
        self.ctx.loops += 1
        self.ctx.labels.append(s.label)
        self.check_block(s.body)
        self.ctx.labels.pop()
        self.ctx.loops -= 1
        self.pop_scope()

    # ------------------------------------------------------------ type relations
    def assignable(self, src, dst):
        if src is ERROR or dst is ERROR or src is None or dst is None:
            return True
        if src == dst:
            return True
        if src is NOTHING:
            return True
        if dst is CSTR and strip_ref(src) is STRING:
            return True                 # a String is passed to C as a C string
        if dst is ANY and src not in (UNIT, NULL) and not isinstance(strip_ref(src), (NullableTy, FnTy)):
            return True
        if isinstance(dst, RefTy):
            if isinstance(src, RefTy):
                if isinstance(dst.inner, SliceTy) and isinstance(src.inner, ListTy) and not isinstance(src.inner, SetTy) \
                        and not dst.mut:
                    return self.assignable(src.inner.elem, dst.inner.elem) and self.assignable(dst.inner.elem, src.inner.elem)
                if dst.mut and isinstance(src.inner, (ListTy, ClassTy)) and src.inner.key() != dst.inner.key():
                    return False      # a `mut ref List<Circle>` is not a `mut ref List<Shape>` (a Square could go in)
                return (src.mut or not dst.mut) and self.assignable(src.inner, dst.inner)
            return False
        if isinstance(src, RefTy):
            # a borrowed cheap value can be copied out
            if is_cheap(src.inner):
                return self.assignable(src.inner, dst)
            return False
        if src is NULL:
            return isinstance(dst, NullableTy)
        if isinstance(dst, NullableTy):
            if isinstance(src, NullableTy):
                return self.assignable(src.inner, dst.inner)
            return self.assignable(src, dst.inner)
        if isinstance(src, ClassTy) and isinstance(dst, ClassTy):
            if src.info is dst.info:
                return [a.key() for a in src.args] == [a.key() for a in dst.args] or ERROR in src.args or ERROR in dst.args \
                    or self.variance_ok(src, dst)
            if not src.info.is_subclass_of(dst.info):
                return False
            if dst.info.tparams:
                v = self.view(src, dst.info)
                return [a.key() for a in v.args] == [a.key() for a in dst.args] or self.variance_ok(v, dst)
            return True
        if isinstance(dst, UnionTy):
            if any(self.assignable(src, m) and not isinstance(src, NullableTy) for m in dst.info.members):
                return True
        if isinstance(src, ListTy) and isinstance(dst, ListTy):
            if isinstance(dst, SliceTy) and not isinstance(src, SetTy):
                return src.elem == dst.elem      # a borrowed list or array can be viewed as a Slice
            if isinstance(src, ArrayTy) or isinstance(dst, ArrayTy):
                return isinstance(src, ArrayTy) and isinstance(dst, ArrayTy) and src.n == dst.n and src.elem == dst.elem
            if isinstance(src, SetTy) != isinstance(dst, SetTy) or isinstance(src, SliceTy) != isinstance(dst, SliceTy):
                return False
            if src.elem == dst.elem or src.elem is NOTHING:
                return True
            # List<Circle> -> List<Shape>: a converted copy (lists are values, so nothing can sneak in)
            return not isinstance(src, (SetTy, SliceTy)) and src.elem is not ERROR \
                and not isinstance(strip_ref(src.elem), RefTy) and self.assignable(src.elem, dst.elem)
        if isinstance(src, FnTy) and isinstance(dst, FnTy):
            return len(src.params) == len(dst.params) and self.assignable(src.ret, dst.ret)
        if isinstance(src, ResultTy) and isinstance(dst, ResultTy):
            return (src.ok is NOTHING or self.assignable(src.ok, dst.ok)) and (src.err is NOTHING or self.assignable(src.err, dst.err))
        return False

    def expect_assignable(self, e, dst):
        self.variance_hint = None
        if not self.assignable(e.ty, dst):
            src = e.ty
            hint = None
            if self.variance_hint:
                hint = (f"{strip_ref(dst)} can't stand in for {strip_ref(src)} here: {self.variance_hint} "
                        f"(an `out`/`in` conversion converts only T, T?, List<T> and ref T in methods, "
                        f"and needs `val` properties)")
            elif isinstance(src, RefTy) and not isinstance(dst, RefTy):
                hint = "this value is borrowed; make an owned copy with `.copy()`"
            elif src is INT and dst is FLOAT:
                hint = "convert it with `.toFloat()`"
            elif src is FLOAT and dst is INT:
                hint = "convert it with `.toInt()`"
            elif isinstance(src, NullableTy) and self.assignable(src.inner, dst):
                hint = "it may be null; use `?: default`, check `!= null` first, or `!!`"
            elif isinstance(dst, RefTy) and self.assignable(src, dst.inner):
                hint = f"lend it with `{'mut ref' if dst.mut else 'ref'} <value>`"
            self.err(f"expected {dst} but found {src}", e.loc, hint)
            return False
        return True

    def expect_type(self, e, t):
        if e.ty is ERROR or t is ERROR:
            return
        if strip_ref(e.ty) != t:
            self.err(f"expected {t} but found {e.ty}", e.loc)

    def join(self, a, b, loc):
        a2, b2 = a, b
        if a is NOTHING:
            return b
        if b is NOTHING:
            return a
        if a is ERROR or b is ERROR:
            return ERROR
        if isinstance(a, RefTy) and is_cheap(a.inner):
            a = a.inner
        if isinstance(b, RefTy) and is_cheap(b.inner):
            b = b.inner
        if a == b:
            return a
        if a is NULL:
            return nullable(b)
        if b is NULL:
            return nullable(a)
        if isinstance(a, NullableTy) or isinstance(b, NullableTy):
            ia = a.inner if isinstance(a, NullableTy) else a
            ib = b.inner if isinstance(b, NullableTy) else b
            j = self.join(ia, ib, loc)
            return nullable(j) if j is not ERROR else ERROR
        if isinstance(a, ResultTy) and isinstance(b, ResultTy) and NOTHING in (a.ok, a.err, b.ok, b.err):
            # `if (...) Ok(x) else Err(e)`: each side fills in what the other leaves open
            ok = a.ok if b.ok is NOTHING else b.ok if a.ok is NOTHING else None
            er = a.err if b.err is NOTHING else b.err if a.err is NOTHING else None
            if ok is not None and er is not None:
                return ResultTy(ok, er)
        if isinstance(a, ClassTy) and isinstance(b, ClassTy):
            c = common_ancestor(a.info, b.info)
            if c:
                va, vb = self.view(a, c), self.view(b, c)
                if va == vb:
                    return va
        if self.assignable(a, b):
            return b
        if self.assignable(b, a):
            return a
        self.err(f"branches have different types: {a2} and {b2}", loc)
        return ERROR

    # ------------------------------------------------------------ expressions
    def check_expr(self, e, expected=None, stmt=False):
        t = self._check_expr(e, expected, stmt)
        e.ty = t if t is not None else ERROR
        return e.ty

    def _check_expr(self, e, expected, stmt):
        m = getattr(self, "x_" + type(e).__name__)
        return m(e, expected, stmt)

    def x_IntLit(self, e, expected, stmt):
        et = strip_ref(expected)
        if isinstance(et, NullableTy):
            et = et.inner
        if et in CNUMS:
            e.c_ty = et
            if et in CINTS:
                lo, hi = {"i8": (-128, 127), "i16": (-32768, 32767), "i32": (-2**31, 2**31 - 1), "u8": (0, 255),
                          "u16": (0, 65535), "u32": (0, 2**32 - 1), "u64": (0, 2**64 - 1)}[CNUMS[et]]
                if isinstance(e.value, int) and not (lo <= e.value <= hi) and not (e.value == -lo and lo < 0):
                    self.err(f"{e.value} doesn't fit in {et} ({lo} to {hi})", e.loc)
            return et
        if strip_ref(expected) is FLOAT or (isinstance(expected, NullableTy) and expected.inner is FLOAT):
            e.as_float = True
            return FLOAT
        return INT

    def x_FloatLit(self, e, expected, stmt):
        if strip_ref(expected) is FLOAT32:
            e.c_ty = FLOAT32
            return FLOAT32
        return FLOAT

    def x_BoolLit(self, e, expected, stmt):
        return BOOL

    def x_CharLit(self, e, expected, stmt):
        return CHAR

    def x_StrLit(self, e, expected, stmt):
        return STRING

    def x_NullLit(self, e, expected, stmt):
        return NULL

    def x_Template(self, e, expected, stmt):
        for p in e.parts:
            if not isinstance(p, str):
                t = self.check_expr(p)
                if isinstance(strip_ref(t), FnTy):
                    self.err("a function can't be printed", p.loc)
                if t is UNIT:
                    self.err("this expression has no value (Unit)", p.loc)
        return STRING

    def x_This(self, e, expected, stmt):
        if self.ctx.this_ty is None:
            self.err("`this` is only available inside a class or extension function", e.loc)
            return ERROR
        f = getattr(self.ctx, "fun", None)
        if f is not None and getattr(f, "is_consume", False) and not self.ctx.is_lambda:
            e.owned_this = True
            return self.ctx.this_ty          # a consume fun owns its object
        return RefTy(self.ctx.this_ty, self.ctx.mut_this)

    def x_Super(self, e, expected, stmt):
        self.err("`super` must be followed by a method call, e.g. super.describe()", e.loc)
        return ERROR

    def pair_of(self, a, b):
        return ClassTy(self.classes["Pair"], [a, b])

    def owned_ret(self, ft, e, what):
        r = ft.ret
        if isinstance(r, RefTy):
            if is_cheap(r.inner):
                return r.inner
            e.ret_borrowed = True
            return r.inner
        return r

    def more_list_methods(self, e, bt, name, n, want, arg):
        el = bt.elem
        lp = el if is_cheap(el) else RefTy(el)
        if name == "flatMap":
            ft = self.lam_arg(e, 0, [lp], None)
            r = self.owned_ret(ft, e, name)
            if not isinstance(strip_ref(r), ListTy):
                if r is not ERROR:
                    self.err("flatMap { } must return a list", e.loc)
                return ERROR
            return ListTy(strip_ref(r).elem)
        if name == "mapNotNull":
            ft = self.lam_arg(e, 0, [lp], None)
            r = self.owned_ret(ft, e, name)
            if getattr(e, "ret_borrowed", False):
                self.err("mapNotNull { } must return new values; use .copy()", e.loc)
            return ListTy(r.inner if isinstance(r, NullableTy) else r)
        if name == "filterNotNull":
            want(0)
            if not isinstance(el, NullableTy):
                self.err("filterNotNull() is for lists of nullable values", e.loc)
                return ListTy(el)
            return ListTy(el.inner)
        if name == "fold":
            if want(2):
                a0 = e.args[0].value
                t0r = self.check_expr(a0)
                t0 = strip_ref(t0r)
                if isinstance(t0r, RefTy) and not is_cheap(t0):
                    self.err("fold's start value must be owned; use .copy()", a0.loc)
                self.lam_arg(e, 1, [t0, lp], t0)
                return t0
            return ERROR
        if name == "reduce":
            self.lam_arg(e, 0, [el, lp], el)
            return el
        if name == "partition":
            self.lam_arg(e, 0, [lp], BOOL)
            return self.pair_of(ListTy(el), ListTy(el))
        if name == "zip":
            if want(1):
                ot = strip_ref(self.check_expr(e.args[0].value))
                if not isinstance(ot, ListTy):
                    if ot is not ERROR:
                        self.err("zip needs another list", e.args[0].value.loc)
                    return ERROR
                return ListTy(self.pair_of(el, ot.elem))
            return ERROR
        if name in ("chunked", "windowed"):
            if want(1):
                arg(0, INT)
            return ListTy(ListTy(el))
        if name == "flatten":
            want(0)
            if not isinstance(el, ListTy):
                self.err("flatten() is for a list of lists", e.loc)
                return ERROR
            return ListTy(el.elem)
        if name == "indexOfFirst":
            self.lam_arg(e, 0, [lp], BOOL)
            return INT
        if name in ("takeWhile", "dropWhile", "distinctBy"):
            if name == "distinctBy":
                ft = self.lam_arg(e, 0, [lp], None)
                k = self.owned_ret(ft, e, name)
                self.check_key_type(k, e.loc, "distinctBy keys")
            else:
                self.lam_arg(e, 0, [lp], BOOL)
            return ListTy(el)
        if name == "average":
            want(0)
            if el not in (INT, FLOAT):
                self.err("average() needs a list of numbers", e.loc)
            return FLOAT
        if name in ("sort", "sortDescending"):
            want(0)
            if not self.satisfies(el, COMPARABLE):
                self.err(f"{name}() needs numbers or strings; use sortBy {{ }}", e.loc)
            self.check_mutable_arg(e.recv)
            return UNIT
        if name in ("sortBy", "sortByDescending"):
            ft = self.lam_arg(e, 0, [lp], None)
            k = strip_ref(ft.ret)
            if k not in (INT, FLOAT, STRING, CHAR, ERROR):
                self.err(f"{name} {{ }} must return a number or string", e.loc)
            self.check_mutable_arg(e.recv)
            return UNIT
        if name == "toMutableList":
            want(0)
            e.builtin = "toList"
            return ListTy(el)
        if name == "associateWith":
            ft = self.lam_arg(e, 0, [lp], None)
            v = self.owned_ret(ft, e, name)
            self.check_key_type(el, e.loc, "map keys")
            return MapTy(el, v)
        if name == "toMap":
            want(0)
            if not (isinstance(el, ClassTy) and el.info is self.classes.get("Pair")):
                self.err("toMap() needs a list of pairs (a to b)", e.loc)
                return ERROR
            self.check_key_type(el.args[0], e.loc, "map keys")
            return MapTy(el.args[0], el.args[1])
        if name == "subList":
            if want(2):
                arg(0, INT)
                arg(1, INT)
            return ListTy(el)
        return None

    def more_map_methods(self, e, bt, name, n, want, arg):
        k, v = bt.k, bt.v
        vp = v if is_cheap(v) else RefTy(v)
        if name == "getOrElse":
            if n != 2:
                self.err("write map.getOrElse(key) { default }", e.loc)
                return ERROR
            arg(0, k)
            self.lam_arg(e, 1, [], v)
            return v
        if name == "containsValue":
            if want(1):
                arg(0, v)
            return BOOL
        if name == "forEach" and n == 1 and isinstance(e.args[0].value, A.Lambda) and len(e.args[0].value.params) == 2:
            self.lam_arg(e, 0, [k, vp], UNIT)
            e.builtin = "map_forEach"
            return UNIT
        if name in ("filterKeys", "filterValues"):
            self.lam_arg(e, 0, [k] if name == "filterKeys" else [vp], BOOL)
            return MapTy(k, v)
        if name == "mapValues":
            ent = ClassTy(self.classes["MapEntry"], [k, v])
            ft = self.lam_arg(e, 0, [ent], None)
            r = self.owned_ret(ft, e, name)
            if getattr(e, "ret_borrowed", False):
                self.err("mapValues { } must return new values; use .copy()", e.loc)
            return MapTy(k, r)
        if name == "toList":
            want(0)
            e.builtin = "map_toList"
            return ListTy(self.pair_of(k, v))
        return None

    def check_sorted_with(self, e, bt, name):
        el = bt.elem
        lp = el if is_cheap(el) else RefTy(el)
        if len(e.args) != 1:
            self.err(f"{name} takes a comparator: compareBy {{ it.x }}, or {{ a, b -> ... }} returning an Int", e.loc)
            return ERROR
        v = e.args[0].value
        keys = []
        if isinstance(v, A.Call) and isinstance(v.callee, A.Name) and v.callee.name in ("compareBy", "compareByDescending"):
            desc = v.callee.name == "compareByDescending"
            for i, a in enumerate(v.args):
                ft = self.lam_arg(v, i, [lp], None)
                k = strip_ref(ft.ret)
                if k not in (INT, FLOAT, STRING, CHAR, BOOL, ERROR) and not isinstance(k, EnumTy):
                    self.err("compareBy keys must be numbers, strings, chars, bools or enums", a.value.loc)
                keys.append((a.value, desc))
            if not keys:
                self.err("compareBy needs at least one key { ... }", v.loc)
            e.cmp_keys = keys
        else:
            self.lam_arg(e, 0, [lp, lp], INT)
            e.cmp_lambda = True
        if name == "sortWith":
            self.check_mutable_arg(e.recv)
            return UNIT
        return ListTy(el)

    def writable_recv(self, r):
        """Can a scope function change this receiver? (a temporary, or a `var` / mutable borrow)"""
        root = r
        while isinstance(root, (A.Member, A.Index)):
            root = root.obj
        if isinstance(root, A.Name) and getattr(root, "kind", None) == "var":
            v = root.var
            return v.mutable or (isinstance(v.ty, RefTy) and v.ty.mut)
        if isinstance(root, A.This) or (isinstance(root, A.Name) and getattr(root, "kind", None) == "field"):
            return bool(self.ctx.mut_this)
        return not isinstance(r, (A.Name, A.Member, A.Index, A.This))

    def check_scope_fn(self, e, name, recv, bt, lam):
        """x.apply { ... } / x.run { ... } / with(x) { ... }: the block sees x as `this`."""
        if lam.params:
            self.err(f"`{name}` blocks take no parameters; the value is `this` inside", lam.loc)
        is_place = isinstance(recv, (A.Name, A.Member, A.Index, A.This))
        e.scope_mut = self.writable_recv(recv)
        e.scope_place = is_place
        saved_ctx = self.ctx
        ctx = FunCtx(ret=None, cls=None, this_ty=bt, mut_this=e.scope_mut, is_lambda=True, ext_recv=bt)
        ctx.fun = saved_ctx.fun if saved_ctx else None
        ctx.scope_block = True
        self.ctx = ctx
        value_needed = name in ("run", "with")
        body_t = self.check_block(lam.body, value_needed=value_needed)
        self.ctx = saved_ctx
        lam.scope_recv = True
        e.kind = "builtin_method"
        e.recv = recv
        e.builtin = "scope_" + ("apply" if name == "apply" else "run")
        e.scope_lam = lam
        e.scope_recv = recv
        if name == "apply":
            if is_place and not e.scope_mut:
                pass        # read-only look at the value
            return bt if not isinstance(bt, RefTy) else bt
        r = body_t
        if isinstance(r, RefTy):
            if is_cheap(r.inner):
                r = r.inner
            else:
                e.scope_copy = True
                r = r.inner
        e.scope_ret = r
        return r

    def not_send(self, t, seen=None):
        """Why a value of type t can't move to another thread, or None."""
        seen = seen if seen is not None else set()
        t = strip_ref(t)
        if isinstance(t, ConcTy):
            if t.kind in ("Rc", "Weak"):
                return f"it holds an {t.kind}" if t.kind == "Rc" else "it holds a Weak"
            return None if t.kind in ("Shared", "SharedRw", "Channel") else self.not_send(t.inner, seen)
        if isinstance(t, NullableTy):
            return self.not_send(t.inner, seen)
        if isinstance(t, ListTy):
            return self.not_send(t.elem, seen)
        if isinstance(t, MapTy):
            return self.not_send(t.k, seen) or self.not_send(t.v, seen)
        if isinstance(t, ClassTy):
            if "ref" in t.info.modifiers:
                return f"it is a ref class object ('{t.info.name}')"
            if id(t.info) in seen:
                return None
            seen.add(id(t.info))
            for a in t.args:
                r = self.not_send(a, seen)
                if r:
                    return r
            for f in t.info.fields.values():
                if f.stored and f.ty is not None:
                    r = self.not_send(f.ty, seen)
                    if r:
                        return f"its property '{f.name}' {r[3:] if r.startswith('it ') else r}"
            for k in t.info.descendants():
                if id(k) not in seen:
                    r = self.not_send(ClassTy(k), seen)
                    if r:
                        return r
        return None

    def send_hint(self, why):
        if why and "ref class" in why:
            return "a ref class object stays on one thread; declare it `shared class` to use it from many threads"
        return "Rc and Weak are for one thread; use Shared to share between threads"

    def check_send(self, t, loc, where):
        why = self.not_send(t)
        if why:
            self.err(f"a {t} can't go into {where} or to another thread: {why}", loc,
                     hint="a ref class object stays on one thread; declare it `shared class` to use it from many threads"
                     if "ref class" in why else
                     "Rc and Weak are for one thread; use Shared (or SharedRw) to share between threads")

    NUM_CONV = {"toInt8": INT8, "toByte": INT8, "toInt16": INT16, "toShort": INT16, "toInt32": INT32,
                "toUInt8": UINT8, "toUByte": UINT8, "toUInt16": UINT16, "toUInt32": UINT32, "toUInt": UINT32,
                "toUInt64": UINT64, "toULong": UINT64, "toSize": SIZE, "toFloat32": FLOAT32, "toInt64": INT, "toLong": INT,
                "toInt": INT, "toFloat": FLOAT, "toDouble": FLOAT, "toFloat64": FLOAT}

    FFI_OK = None

    def ffi_type_ok(self, t, ret=False):
        """Can this type cross into C?"""
        if t in (INT, FLOAT, BOOL) or t in CNUMS or isinstance(t, PtrTy):
            return True
        if ret and t is UNIT:
            return True
        if t is CSTR:
            return True
        if isinstance(t, ClassTy) and any(a[0] == "repr" for a in getattr(t.info.decl, "annotations", [])):
            return True
        return False

    def c_type_ok(self, t, ret=False):
        """Can an @export function called from C have this type?"""
        return self.ffi_type_ok(t, ret) or t is STRING

    def need_unsafe(self, what, loc, hint=None):
        if not getattr(self.ctx, "unsafe", False):
            self.err(f"{what} is unsafe; put it inside `unsafe {{ }}` or an `unsafe fun`", loc,
                     hint=hint or "unsafe code can break memory safety, so Nova makes you mark it")

    def x_UnsafeBlock(self, e, expected, stmt):
        saved = getattr(self.ctx, "unsafe", False)
        self.ctx.unsafe = True
        try:
            return self.check_block(e.block, value_needed=not stmt, expected=expected)
        finally:
            self.ctx.unsafe = saved

    def loop_writes(self, body, name):
        """Does a loop body change the loop variable's object (p.x = .., p.items.add(..), p.mutMethod())?"""
        if getattr(self, "_mut_names", None) is None:
            names = {"add", "addAll", "insert", "removeAt", "remove", "removeLast", "clear", "set", "sort",
                     "sortBy", "sortDescending", "sortByDescending", "sortWith", "removeIf", "retainAll", "put",
                     "append", "appendLine"}
            for info in self.classes.values():
                for m in info.methods.values():
                    if m.is_mut:
                        names.add(m.name)
            self._mut_names = names
        found = []

        def root(e):
            n = 0
            while isinstance(e, (A.Member, A.Index)):
                e = e.obj
                n += 1
            return e, n

        def visit(n):
            if isinstance(n, A.Assign):
                r, depth = root(n.target)
                if isinstance(r, A.Name) and r.name == name and depth > 0:
                    found.append(n)
            elif isinstance(n, A.Call) and isinstance(n.callee, A.Member) and n.callee.name in self._mut_names:
                r, depth = root(n.callee.obj)
                if isinstance(r, A.Name) and r.name == name:
                    found.append(n)
        self.walk(body, visit)
        return bool(found)

    def static_funs(self, info):
        out = []
        for name, sm in info.statics.items():
            if isinstance(sm, FunInfo):
                out.extend(getattr(info, "static_overloads", {}).get(name, [sm]))
        return out

    def nested_name(self, name):
        """Resolve Outer.Inner, or a bare Inner (inside Outer, or when unique) to its internal name."""
        if "." in name:
            q = name.replace(".", "__")
            return q if (q in self.classes or q in self.enums) else None
        if name in self.classes or name in self.enums:
            return None
        cands = [n for n in list(self.classes) + list(self.enums) if n.endswith("__" + name)]
        if not cands:
            return None
        cls = self.ctx.cls if self.ctx is not None else None
        while cls is not None:
            q = cls.name + "__" + name
            if q in cands:
                return q
            cls = cls.base
        return cands[0] if len(cands) == 1 else None

    def qualify(self, e):
        """Turn `Outer.Inner` (an expression) into a Name of the nested type, or None."""
        if isinstance(e, A.Member) and not e.safe:
            self.global_ref(e.obj)
            if isinstance(e.obj, A.Name) and (e.obj.name in self.classes or e.obj.name in self.enums
                                              or self.nested_name(e.obj.name)) and not self.scope.lookup(e.obj.name):
                base = self.nested_name(e.obj.name) or e.obj.name
            else:
                inner = self.qualify(e.obj)
                if inner is None:
                    return None
                base = inner.name
            q = base + "__" + e.name
            if q in self.classes or q in self.enums:
                return A.Name(e.loc, q)
        return None

    def object_value_expr(self, e):
        """`Shape.Empty` / `Empty` used as a value: an object that extends a class."""
        n = self.qualify(e) if isinstance(e, A.Member) else None
        if n is not None and n.name in self.classes and "object_value" in self.classes[n.name].modifiers:
            return A.Call(e.loc, n, [])
        return None

    def closure_ok(self, e):
        if isinstance(e, A.Name):
            self.fn_ok.add(id(e))

    def x_Name(self, e, expected, stmt):
        af = getattr(self.ctx, "accessor_field", None)
        if e.name == "field" and af is not None and not self.scope.lookup("field"):
            if not af.stored:
                self.err(f"property '{af.name}' has no backing field; it is computed by its getter", e.loc)
                return ERROR
            e.kind = "field"
            e.field = af
            e.raw = True
            e.this_ty = af.owner.self_ty()
            fty = af.ty or self.field_type(af, e.loc)
            if not is_cheap(fty) and self.ctx.fun is not None and self.ctx.fun.decl.body is e:
                e.auto_copy = True      # `get() = field` for an object: hand out a copy
                return fty
            if not is_cheap(fty):
                return RefTy(fty)
            return fty
        v = self.scope.lookup(e.name)
        if v is not None and v.kind == "global" and getattr(self, "modmap", None) is not None \
                and not getattr(e, "qualified", False):
            gn = self.gname(e.name, e.loc)
            if gn != e.name:
                e.name = gn
                v = self.scope.lookup(gn)
        if v is not None and getattr(v, "delegate_var", None):
            return self.delegated_read(e, v)
        if v:
            if v.kind == "localfun":
                self.err(f"'{e.name}' is a local function; call it, or use a lambda if you need it as a value", e.loc)
                return ERROR
            e.var = v
            e.kind = "var"
            if getattr(v, "fn_closure", None) and id(e) not in self.fn_ok:
                if v.fn_closure == "local":
                    self.err(f"'{e.name}' changes outside variables, so it can only be called here, "
                             f"not stored, returned or copied", e.loc,
                             hint="use an AtomicInt or a Shared for the state it changes, then it can be stored")
                else:
                    self.err(f"'{e.name}' is a function parameter that is only borrowed for this call; "
                             f"it can be called or passed to another function, but not stored", e.loc)
            return v.ty
        # implicit this field
        if self.ctx.cls is not None:
            f = self.ctx.cls.find_field(e.name)
            if f is not None:
                self.check_visible(f.owner, f.visibility, e.name, e.loc)
                e.field = f
                e.kind = "field"
                e.this_ty = self.ctx.cls.self_ty()
                fty = self.subst(f.ty or self.field_type(f, e.loc), self.inst(e.this_ty, f.owner))
                return self.field_read_type(e, f, fty, self.ctx.fun is not None)
        outer = self.inner_outer_member(e.name, e.loc, field=True)
        if outer is not None:
            e.kind = "this_prop"
            e.member = outer
            return self.check_expr(outer)
        en = getattr(self.ctx, "enum_info", None)
        if en is not None and (e.name in en.fields or e.name in ("name", "ordinal")):
            mem = A.Member(e.loc, A.This(e.loc), e.name)
            e.kind = "this_prop"
            e.member = mem
            return self.check_expr(mem)
        if self.ctx.ext_recv is not None:
            rt = strip_ref(self.ctx.ext_recv)
            if isinstance(rt, ClassTy):
                f = rt.info.find_field(e.name)
                if f is not None:
                    e.field = f
                    e.kind = "field"
                    e.this_ty = rt
                    fty = self.subst(f.ty or self.field_type(f, e.loc), self.inst(rt, f.owner))
                    if getattr(self.ctx, "scope_block", False):
                        return self.field_read_type(e, f, fty, True)
                    return fty
            if e.name in ("length", "size"):
                mem = A.Member(e.loc, A.This(e.loc), e.name)
                e.kind = "this_prop"
                e.member = mem
                return self.check_expr(mem)
        sc = getattr(self.ctx, "static_cls", None)
        if sc is not None:
            for c in sc.chain():
                sm = self.static_member(c, e.name, e.loc)
                if isinstance(sm, A.VarDecl):
                    e.kind = "var"
                    e.var = sm.var
                    return sm.var.ty
        if getattr(self, "modmap", None) is not None and not getattr(e, "qualified", False):
            gn = self.gname(e.name, e.loc)
            if gn != e.name:
                e.name = gn
                if self.scope.lookup(gn) is not None:
                    return self.x_Name(e, expected, stmt)
        if e.name in self.enums:
            e.kind = "enum_type"
            return EnumTy(self.enums[e.name])
        if e.name not in self.classes:
            nn = self.nested_name(e.name)
            if nn is not None and "object_value" in self.classes[nn].modifiers if nn in self.classes else False:
                e.name = nn
        if e.name in self.classes and "object_value" in self.classes[e.name].modifiers:
            e.kind = "object_value"
            e.obj_info = self.classes[e.name]
            return ClassTy(self.classes[e.name])
        if e.name in self.classes:
            e.kind = "class_type"
            return ClassTy(self.classes[e.name])
        if e.name in self.funs:
            self.err(f"'{e.name}' is a function; call it with () or refer to it with ::{e.name}", e.loc)
            return ERROR
        ctv = self.cur_tvars().get(e.name)
        if ctv is not None and is_const_tvar(ctv):
            e.kind = "const_param"         # `<const N: Int>`: N is also a value
            return INT
        lo = getattr(self, "local_outer", None)
        if lo and e.name in lo[1]:
            self.err(f"local function '{lo[0]}' can't use '{e.name}' from the enclosing function; pass it as a parameter",
                     e.loc)
            return ERROR
        self.err(f"unknown name '{e.name}'", e.loc)
        return ERROR

    def field_read_type(self, e, f, fty, borrowed):
        """Reading an object-valued field through a borrow borrows it (it can't be moved out)."""
        if not borrowed or is_cheap(fty) or isinstance(fty, RefTy) or f.getter is not None:
            return fty
        if is_ref_class(getattr(f, "owner", None)):
            return fty      # a ref/shared object's property is read as a copy
        if getattr(e, "take", False):
            base = fty.inner if isinstance(fty, NullableTy) else fty
            if isinstance(fty, NullableTy) or isinstance(base, (ListTy, MapTy)):
                e.take_ok = True
                return fty
            self.err(f"'{f.name}' can't be moved out of the object here; use .copy()", e.loc)
            return fty
        return RefTy(fty)

    def mark_takes(self, target, value):
        """`x.f = make(x.f)`: the old value of the field moves into the new one."""
        def same(a, b):
            if isinstance(a, A.Name) and isinstance(b, A.Name):
                return a.name == b.name
            if isinstance(a, A.Member) and isinstance(b, A.Member):
                return a.name == b.name and (isinstance(a.obj, A.This) and isinstance(b.obj, A.This) or same(a.obj, b.obj))
            if isinstance(a, A.Name) and isinstance(b, A.Member) and isinstance(b.obj, A.This):
                return a.name == b.name
            if isinstance(b, A.Name) and isinstance(a, A.Member) and isinstance(a.obj, A.This):
                return a.name == b.name
            return False

        def visit(n):
            if isinstance(n, (A.Name, A.Member)) and same(target, n):
                n.take = True
        self.walk(value, visit)

    def fun_visibility(self, m):
        return next((v for v in ("private", "protected", "internal") if v in m.modifiers), "public")

    def check_visible(self, owner, vis, name, loc):
        cur = (self.ctx.cls or getattr(self.ctx, "static_cls", None)) if self.ctx else None
        if vis == "private" and cur is not owner:
            self.err(f"'{name}' is private in '{owner.name}'", loc,
                     hint="only code inside that class can use it")
        elif vis == "protected" and (cur is None or not cur.is_subclass_of(owner)):
            self.err(f"'{name}' is protected in '{owner.name}'", loc,
                     hint="only that class and its subclasses can use it")

    def field_type(self, f, loc):
        if f.ty is None and f.getter is not None and not f.stored:
            f.ty = self.fun_ret(f.getter, loc)
            return f.ty
        if f.ty is None:
            # field declared later with an inferred type: check its initializer now
            saved = self.ctx, self.scope
            self.ctx = FunCtx(cls=f.owner, this_ty=f.owner.self_ty())
            self.scope = Scope(self.global_scope)
            for p in f.owner.ctor_params:
                self.scope.define(VarInfo(p.name, p.ty, False, "param"))
            f.ty = self.check_expr(f.init)
            self.ctx, self.scope = saved
        return f.ty

    def x_ListLit(self, e, expected, stmt):
        exp_elem = None
        et = strip_ref(expected)
        if isinstance(et, NullableTy):
            et = et.inner
        if isinstance(et, ArrayTy):
            scope_tv = self.cur_tvars()

            def foreign(t):
                return isinstance(t, TVar) and t.name not in scope_tv or \
                    (isinstance(t, (ListTy, NullableTy)) and foreign(getattr(t, "elem", getattr(t, "inner", None))))
            if foreign(et.elem) or (isinstance(et.n, str) and not is_const_tvar(scope_tv.get(et.n))):
                # a callee's Array<T, N>: the values decide T and N
                lt = self.x_ListLit(e, None, stmt)
                if isinstance(lt, ListTy):
                    e.elem_ty = lt.elem
                    return ArrayTy(lt.elem, len(e.items))
                return lt
            # val a: Array<Int, 3> = [1, 2, 3]
            for it in e.items:
                self.check_expr(it, et.elem)
                self.expect_assignable(it, et.elem)
            if isinstance(et.n, str):
                if is_const_tvar(self.cur_tvars().get(et.n)):
                    self.err(f"an Array<{et.elem}, {et.n}> can't be written as a list of values; "
                             f"make it with Array({et.n}) {{ i -> ... }}", e.loc)
                else:
                    # a callee's Array<T, N>: this literal decides N
                    e.elem_ty = et.elem
                    return ArrayTy(et.elem, len(e.items))
            elif len(e.items) != et.n:
                self.err(f"an Array<{et.elem}, {et.n}> needs exactly {et.n} values, not {len(e.items)}", e.loc,
                         hint=f"or make it with Array({et.n}) {{ i -> ... }}")
            e.elem_ty = et.elem
            return et
        if isinstance(et, ListTy):
            exp_elem = et.elem
        if not e.items:
            if exp_elem is None:
                self.err("can't infer the type of an empty list; declare it, e.g. `val xs: List<Int> = []`", e.loc)
                return ListTy(ERROR)
            return ListTy(exp_elem)
        t = None
        for it in e.items:
            hint = exp_elem
            if hint is None and t is not None and isinstance(it, A.ListLit) and not it.items:
                hint = strip_ref(t)     # [[1, 2], []]: the empty list takes its type from the others
            it_t = self.check_expr(it, hint)
            if isinstance(it_t, RefTy) and not is_cheap(it_t.inner):
                self.err("a borrowed value can't be stored in a list; use `.copy()`", it.loc)
            if exp_elem is not None:
                self.expect_assignable(it, exp_elem)
            else:
                t = it_t if t is None else self.join(t, it_t, it.loc)
        elem = exp_elem if exp_elem is not None else strip_ref(t)
        e.elem_ty = elem
        return ListTy(elem)

    def x_Unary(self, e, expected, stmt):
        t = strip_ref(self.check_expr(e.operand, expected))
        if isinstance(t, ClassTy) and e.op in ("-", "!"):
            name = "unaryMinus" if e.op == "-" else "not"
            m = self.operator_method(t, name, e.loc, f"unary '{e.op}'")
            if not m:
                return ERROR
            return self.operator_call(e, m, e.operand, [], e.loc)
        if e.op == "!":
            self.expect_type(e.operand, BOOL)
            return BOOL
        if e.op == "-":
            if t not in (INT, FLOAT, ERROR):
                self.err(f"can't negate a {t}", e.loc)
                return ERROR
            return t
        return t

    def x_Binary(self, e, expected, stmt):
        op = e.op
        if op in ("&&", "||"):
            self.check_expr(e.left, BOOL)
            self.expect_type(e.left, BOOL)
            # smart cast: `x != null && x.foo`, `x is T && x.foo`
            sc = self.smart_cast_of(e.left) if op == "&&" else self.negative_smart_cast_of(e.left)
            if sc and op == "||" and sc[1] != "nonnull":
                sc = None
            chain = None
            left_chain = None
            if op == "&&" and not sc and isinstance(e.left, A.Binary) and e.left.op == "&&":
                # a && b && c: c sees what a and b narrowed (generated as a Rust `if let` chain)
                left_chain = self.chain_of(e.left)
                scs = [x for _, x in left_chain]
                if any(scs) and not any(x and x[1] == "union" for x in scs):
                    chain = scs
            pb = self.pattern_binds(e.left) if op == "&&" else []
            if pb:
                sc, chain = None, None     # `p is Point(x, y) && x > 0`: the names, not smart casts
            if sc:
                self.push_scope()
                self.apply_smart(sc)
                e.smart = sc
            elif chain:
                self.push_scope()
                for x in chain:
                    if x:
                        self.apply_smart(x)
            if pb:
                self.push_scope()
                for vi in pb:
                    self.scope.define(vi)
            self.check_expr(e.right, BOOL)
            if pb:
                self.pop_scope()
            if sc or chain:
                self.pop_scope()
            if chain:
                e.chain = left_chain + self.chain_of(e.right)
            self.expect_type(e.right, BOOL)
            return BOOL
        if op == "in":
            rt = strip_ref(self.check_expr(e.right))
            if isinstance(rt, ClassTy) and e.left is not None:
                m = self.operator_method(rt, "contains", e.loc, "`in`")
                if not m:
                    self.check_expr(e.left)
                    return BOOL
                self.operator_call(e, m, e.right, [A.Arg(e.left)], e.loc)
                return BOOL
            lt = self.check_expr(e.left) if e.left is not None else None
            if rt is RANGE:
                if lt is not None:
                    self.expect_type(e.left, INT)
            elif isinstance(rt, ListTy):
                if lt is not None:
                    self.expect_assignable(e.left, rt.elem) if not isinstance(lt, RefTy) else None
            elif isinstance(rt, MapTy):
                pass
            elif rt is STRING:
                pass
            elif rt is not ERROR:
                self.err(f"`in` needs a range, list, map or string, not {rt}", e.right.loc)
            return BOOL
        lt = strip_ref(self.check_expr(e.left))
        if isinstance(lt, ClassTy) and op in self.OPERATORS:
            m = self.operator_method(lt, self.OPERATORS[op], e.loc, f"'{op}'")
            if not m:
                self.check_expr(e.right)
                return ERROR
            return self.operator_call(e, m, e.left, [A.Arg(e.right)], e.loc)
        if isinstance(lt, ClassTy) and op in ("<", ">", "<=", ">="):
            m = self.operator_method(lt, "compareTo", e.loc, f"'{op}'")
            if not m:
                self.check_expr(e.right)
                return BOOL
            r = self.operator_call(e, m, e.left, [A.Arg(e.right)], e.loc)
            if r is not INT and r is not ERROR:
                self.err("compareTo must return an Int (negative, zero or positive)", e.loc)
            e.op_compare = True
            return BOOL
        rt = strip_ref(self.check_expr(e.right, lt if (lt in (INT, FLOAT) or lt in CNUMS) else (lt if lt is not NULL else None)))
        if lt in (INT, FLOAT) and rt in CNUMS and isinstance(e.left, (A.IntLit, A.FloatLit)):
            lt = self.check_expr(e.left, rt)
        if lt is INT and rt is FLOAT and isinstance(e.left, A.IntLit):
            e.left.as_float = True
            e.left.ty = FLOAT
            lt = FLOAT
        if ERROR in (lt, rt):
            return BOOL if op in ("==", "!=", "<", ">", "<=", ">=") else ERROR
        if op in ("==", "!="):
            if lt is NULL or rt is NULL:
                other = rt if lt is NULL else lt
                if not isinstance(other, NullableTy) and other is not NULL:
                    self.err(f"a {other} is never null; this comparison is always {'false' if op == '==' else 'true'}", e.loc)
                e.null_cmp = True
                return BOOL
            if (lt is ANY) != (rt is ANY):
                other = rt if lt is ANY else lt
                if isinstance(other, ClassTy) and not self.eq_class(other.info):
                    self.err(f"`==` between Any and class '{other.info.name}' needs a data class", e.loc,
                             hint=f"or add @derive(Eq) to {other.info.name}")
                e.any_eq = True
                return BOOL
            if lt is ANY and rt is ANY:
                self.err("two Any values can't be compared with `==`; check their types with `is` first", e.loc)
                return BOOL
            if not (self.assignable(lt, rt) or self.assignable(rt, lt)):
                self.err(f"comparing {lt} with {rt} is always {'false' if op == '==' else 'true'}", e.loc)
            for t in (lt, rt):
                tt = t.inner if isinstance(t, NullableTy) else t
                if isinstance(tt, TVar):
                    if not self.satisfies(tt, EQUATABLE):
                        self.err(f"values of {tt} can't be compared with `==`; declare <{tt}: Equatable>", e.loc)
                    break
                if isinstance(tt, ClassTy) and getattr(tt.info, "native", None):
                    break
                if isinstance(tt, ClassTy) and self.user_equals(tt.info) is not None:
                    break
                if isinstance(tt, ClassTy) and not (self.eq_class(tt.info) or self.has_compare(tt.info)):
                    self.err(f"`==` on class '{tt.info.name}' needs a data class (or compare a property)", e.loc,
                             hint=f"or add @derive(Eq) to {tt.info.name}")
                    break
                if isinstance(tt, ClassTy) and not self.type_eq_ok(tt):
                    bad = getattr(tt.info, "eq_bad", None)
                    why = f": its property '{bad.name}' is a {bad.ty}, which can't be compared" if bad else ""
                    self.err(f"values of {tt} can't be compared with `==`{why}", e.loc,
                             hint="compare the properties you care about instead")
                    break
            return BOOL
        if op in ("<", ">", "<=", ">="):
            if isinstance(lt, TVar) and lt == rt:
                if not self.satisfies(lt, COMPARABLE):
                    self.err(f"values of {lt} can't be ordered with '{op}'; declare <{lt}: Comparable>", e.loc)
                return BOOL
            if lt != rt or not (lt in (INT, FLOAT, STRING, CHAR) or lt in CNUMS):
                self.err(f"can't compare {lt} and {rt} with '{op}'", e.loc,
                         hint="convert one side, e.g. x.toInt()" if (lt in CNUMS or rt in CNUMS) else None)
            return BOOL
        if op == "+" and (lt is STRING):
            if rt is UNIT:
                self.err("this expression has no value (Unit)", e.right.loc)
            e.string_concat = True
            return STRING
        if op in ("+", "-", "*", "/", "%"):
            if lt in (INT, FLOAT) and lt == rt:
                return lt
            if lt in CNUMS and lt == rt:
                return lt
            if lt in CNUMS or rt in CNUMS:
                self.err(f"can't mix {lt} and {rt} in '{op}'", e.loc, hint="convert one side, e.g. x.toInt() or n.toInt32()")
                return ERROR
            if lt in (INT, FLOAT) and rt in (INT, FLOAT):
                self.err(f"can't mix Int and Float in '{op}'", e.loc, hint="convert one side with .toFloat() or .toInt()")
                return ERROR
            self.err(f"'{op}' isn't defined for {lt} and {rt}", e.loc)
            return ERROR
        self.err(f"unknown operator {op}", e.loc)
        return ERROR

    OPERATORS = {"+": "plus", "-": "minus", "*": "times", "/": "div", "%": "rem"}

    def operator_method(self, t, name, loc, what, args=None):
        """Find `operator fun name` on class type t, or report an error. With args, an overloaded
        operator is chosen by the argument types."""
        t = strip_ref(t)
        if not isinstance(t, ClassTy):
            return None
        m = t.info.find_method(name)
        group = None
        for c in [t.info] + t.info.ancestors():
            group = getattr(c, "overloads", {}).get(name)
            if group:
                break
        if args is not None and group and len(group) > 1:
            m = self.pick_overload(group, args, loc, f"operator '{name}'") or m
        if m is None or "operator" not in m.modifiers:
            self.err(f"'{t}' doesn't support {what}; declare `operator fun {name}(...)` in the class", loc)
            return False
        return m

    def operator_call(self, node, m, recv, args, loc):
        """Type-check a call to operator method m and remember it on node for codegen."""
        for a, p in zip(args, m.params):
            if isinstance(p.ty, RefTy) and a.ref is None:
                a.ref = "mut" if p.ty.mut else "ref"
        rt = strip_ref(getattr(recv, "ty", None)) if recv is not None else None
        sub = self.inst(rt, m.owner) if isinstance(rt, ClassTy) and m.owner is not None and rt.args else {}
        self.check_args(args, m.params, loc, f"operator '{m.name}'", dict(sub))
        node.op_method = m
        node.op_recv = recv
        node.op_resolved = self.resolve_args(args, m.params, dict(sub))
        return self.subst(self.fun_ret(m, loc), sub) if sub else self.fun_ret(m, loc)

    def x_RangeExpr(self, e, expected, stmt):
        self.check_expr(e.start, INT)
        self.expect_type(e.start, INT)
        self.check_expr(e.end, INT)
        self.expect_type(e.end, INT)
        if e.step:
            self.check_expr(e.step, INT)
            self.expect_type(e.step, INT)
        return RANGE

    def x_NotNull(self, e, expected, stmt):
        t = self.check_expr(e.expr)
        bt = strip_ref(t)
        if isinstance(bt, NullableTy):
            e.kind = "option"
            inner = bt.inner
            return RefTy(inner) if isinstance(t, RefTy) and not is_cheap(inner) else inner
        if isinstance(bt, ResultTy):
            e.kind = "result"
            return bt.ok
        if bt is not ERROR:
            self.err(f"`!!` is only for nullable values or Results; this is a {bt}", e.loc)
        return bt

    def x_Elvis(self, e, expected, stmt):
        lt = self.check_expr(e.left)
        bt = strip_ref(lt)
        if not isinstance(bt, NullableTy):
            if bt is not ERROR:
                self.err(f"the left side of `?:` is a {bt}, which is never null", e.loc)
            self.check_expr(e.right, bt)
            return bt
        inner = bt.inner
        rt = self.check_expr(e.right, inner)
        if rt is NOTHING:
            return inner
        if isinstance(lt, RefTy) and not is_cheap(inner):
            self.err("`?:` on a borrowed object isn't supported yet; check `!= null` instead", e.loc)
        if not self.assignable(rt, inner):
            return self.join(inner, rt, e.loc)
        return inner

    def x_Try(self, e, expected, stmt):
        t = strip_ref(self.check_expr(e.expr))
        if not isinstance(t, ResultTy):
            if t is not ERROR:
                self.err(f"`?` propagates errors from a Result; this is a {t}", e.loc)
            return ERROR
        fr = self.ctx.ret
        if self.ctx.is_lambda:
            fr = getattr(self.ctx, "try_result", None) or fr
        if self.ctx.is_lambda and not isinstance(fr, ResultTy):
            self.err("`?` can only be used in a lambda whose type says it returns a Result", e.loc,
                     hint="pass it where a function returning Result<T, E> is expected, or handle the error here")
        elif not isinstance(fr, ResultTy):
            self.err("`?` can only be used in a function that returns a Result", e.loc,
                     hint="declare the return type as Result<T, E>")
        elif not self.assignable(t.err, fr.err):
            self.err(f"error type {t.err} doesn't match this function's error type {fr.err}", e.loc)
        return t.ok

    def pattern_binds(self, cond):
        """Names bound by `x is Type(a, b)` tests among the `&&` parts of a condition."""
        out = []
        for c in self.conjuncts(cond):
            if isinstance(c, A.IsExpr) and getattr(c, "pattern", None) is not None:
                out += getattr(c, "binds", [])
        return out

    def has_pattern(self, cond):
        return any(isinstance(c, A.IsExpr) and getattr(c, "pattern", None) is not None for c in self.conjuncts(cond))

    def x_IsExpr(self, e, expected, stmt):
        if getattr(e, "pattern", None) is not None:
            t = strip_ref(self.check_expr(e.expr))
            if e.negated:
                self.err("`!is` can't take a value apart; write `!(x is Type(...))` or use `is` with `else`", e.loc)
            binds = {}
            self.check_pattern(e.pattern, t, binds)
            e.binds = list(binds.values())
            e.target = getattr(e.pattern, "target", ERROR)
            return BOOL
        t = strip_ref(self.check_expr(e.expr))
        target = self.rt(e.type)
        self.check_is_target(t, target, e.loc)
        e.target = target
        return BOOL

    def check_is_target(self, t, target, loc):
        if t is ERROR or target is ERROR:
            return
        if t is ANY or (isinstance(t, NullableTy) and t.inner is ANY):
            if isinstance(target, ClassTy) and target.info.tparams:
                self.err(f"`is` checks against the generic type {target} aren't supported", loc)
            if isinstance(target, (FnTy, NullableTy)) or target is ANY:
                self.err(f"`is {target}` isn't supported on Any", loc)
            return
        if isinstance(t, ClassTy) and isinstance(target, ClassTy):
            ti, si = target.info, t.info
            if ti.polymorphic and ti.tparams:
                self.err(f"`is` checks against the generic type {target} aren't supported", loc)
            elif not (ti.is_subclass_of(si) or si.is_subclass_of(ti)):
                # an interface can be implemented by any class that isn't final
                possible = (ti.is_interface and (si.polymorphic or si.ref_dyn or si.is_subclass_of(ti))) or \
                           (si.is_interface and (ti.polymorphic or ti.ref_dyn or ti.is_subclass_of(si) or
                                                 any(c.is_subclass_of(si) for c in [ti] + ti.descendants())))
                if not possible:
                    self.err(f"a {t} can never be a {target}", loc)
            return
        if isinstance(t, UnionTy):
            if not any(m == target for m in t.info.members):
                self.err(f"{target} is not a member of union {t}", loc)
            return
        if isinstance(t, NullableTy):
            self.check_is_target(t.inner, target, loc)
            return
        self.err(f"`is` checks need a class hierarchy or a union; this is a {t}", loc)

    def x_AsExpr(self, e, expected, stmt):
        t = strip_ref(self.check_expr(e.expr))
        target = self.rt(e.type)
        e.target = target
        if t in (INT, FLOAT) and target in (INT, FLOAT):
            self.err("use .toInt() / .toFloat() to convert numbers", e.loc)
            return target
        if t is ANY:
            self.check_is_target(t, target, e.loc)
            e.kind = "anycast"
            return NullableTy(target) if e.safe else target
        if target is ANY:
            e.kind = "upcast"
            if not self.assignable(t, ANY):
                self.err(f"a {t} can't be used as Any", e.loc)
            return ANY
        if isinstance(t, ClassTy) and isinstance(target, ClassTy):
            if t.info.is_subclass_of(target.info):
                e.kind = "upcast"
                return target
            self.check_is_target(t, target, e.loc)
            if not e.safe:
                self.err("only `as?` downcasts are supported; it returns null when the cast fails", e.loc)
            e.kind = "downcast"
            return NullableTy(RefTy(target))
        self.err(f"can't cast {t} to {target}", e.loc)
        return ERROR

    def x_IfExpr(self, e, expected, stmt):
        self.check_expr(e.cond, BOOL)
        self.expect_type(e.cond, BOOL)
        e.is_expr = not stmt
        if not stmt and e.els is None:
            self.err("`if` used as a value needs an `else` branch", e.loc)
        pattern = self.has_pattern(e.cond)
        e.pattern_cond = pattern
        sc = None if pattern else self.smart_cast_of(e.cond)
        e.smart = sc
        self.push_scope()
        if pattern:
            for vi in self.pattern_binds(e.cond):
                self.scope.define(vi)
        elif sc:
            self.apply_smart(sc)
        elif isinstance(e.cond, A.Binary) and e.cond.op == "&&":
            # if (a != null && b is Int) { ... }: both are narrowed inside (Rust `if let` chains)
            pairs = self.chain_of(e.cond)
            scs = [x for _, x in pairs]
            if any(scs) and not any(x and x[1] == "union" for x in scs):
                e.smarts = pairs
                for x in scs:
                    if x:
                        self.apply_smart(x)
        t1 = self.check_block(e.then, value_needed=not stmt, expected=expected)
        self.pop_scope()
        t2 = UNIT
        if e.els is not None:
            nsc = None if pattern else self.negative_smart_cast_of(e.cond)
            e.neg_smart = nsc
            self.push_scope()
            if nsc:
                self.apply_smart(nsc)
            if isinstance(e.els, A.Block):
                t2 = self.check_block(e.els, value_needed=not stmt,
                                      expected=expected if expected is not None else (t1 if t1 in CNUMS else None))
            else:
                t2 = self.check_expr(e.els, expected, stmt)
            self.pop_scope()
        if stmt:
            return UNIT
        if expected is not None and (strip_ref(expected) is ANY or (isinstance(expected, NullableTy) and expected.inner is ANY)) \
                and self.assignable(t1, expected) and self.assignable(t2, expected):
            return expected
        return self.join(t1, t2, e.loc)

    def chain_of(self, cond):
        """[(part, narrowing or None)] for `a && b && c`, reusing the narrowings recorded while checking it."""
        if isinstance(cond, A.Binary) and cond.op == "&&":
            if getattr(cond, "chain", None):
                return list(cond.chain)
            if isinstance(cond.left, A.Binary) and cond.left.op == "&&":
                left = self.chain_of(cond.left)
            else:
                left = [(cond.left, getattr(cond, "smart", None) or self.smart_cast_of(cond.left))]
            return left + self.chain_of(cond.right)
        return [(cond, self.smart_cast_of(cond))]

    def conjuncts(self, cond):
        if isinstance(cond, A.Binary) and cond.op == "&&":
            return self.conjuncts(cond.left) + self.conjuncts(cond.right)
        return [cond]

    def smart_cast_of(self, cond):
        """(name, kind, new_type) if the condition narrows a local variable."""
        if isinstance(cond, A.IsExpr) and not cond.negated and isinstance(cond.expr, A.Name) \
                and getattr(cond.expr, "var", None) is not None:
            v = cond.expr.var
            vt = strip_ref(v.ty)
            target = getattr(cond, "target", ERROR)
            if isinstance(vt, NullableTy):
                vt = vt.inner
            if isinstance(vt, UnionTy):
                return (v, "union", target)
            if vt is ANY and target is not ERROR:
                return (v, "anycast", target)
            if isinstance(target, ClassTy):
                return (v, "downcast", target)
        if isinstance(cond, A.Binary) and cond.op == "!=" and getattr(cond, "null_cmp", False):
            side = cond.left if isinstance(cond.right, A.NullLit) else cond.right
            if isinstance(side, A.Name) and getattr(side, "var", None) is not None:
                v = side.var
                vt = strip_ref(v.ty)
                if isinstance(vt, NullableTy):
                    return (v, "nonnull", vt.inner)
        return None

    def negative_smart_cast_of(self, cond):
        """What holds when cond is false: `x == null` false means x is not null; `a || b` false means
        both a and b are false."""
        if isinstance(cond, A.Binary) and cond.op == "==" and getattr(cond, "null_cmp", False):
            return self.smart_cast_of(self._as_neq(cond))
        if isinstance(cond, A.Binary) and cond.op == "||":
            return self.negative_smart_cast_of(cond.left) or self.negative_smart_cast_of(cond.right)
        return None

    def _as_neq(self, cond):
        b = A.Binary(cond.loc, "!=", cond.left, cond.right)
        b.null_cmp = True
        return b

    def apply_smart(self, sc, reassign_ok=False):
        v, kind, target = sc
        if kind == "nonnull":
            nt = target if is_cheap(target) else RefTy(target, isinstance(v.ty, RefTy) and v.ty.mut)
        else:
            nt = RefTy(target) if not is_cheap(target) else target
        nv = self.scope.define(VarInfo(v.name, nt, False, v.kind if v.kind != "global" else "local", smart=kind))
        prev = getattr(self, "smart_binding", {}).get(id(sc))
        if prev is not None:
            nv.rust_name = prev.rust_name       # the same narrowing seen again (an if and its condition)
        else:
            self.smart_count = getattr(self, "smart_count", 0) + 1
            nv.rust_name = f"{v.name}__s{self.smart_count}"
        nv.box_ref = kind in ("nonnull", "union")
        nv.orig = getattr(v, "orig", None) or v
        nv.reassign_ok = reassign_ok
        if not hasattr(self, "smart_binding"):
            self.smart_binding = {}
        self.smart_binding[id(sc)] = nv
        return nv

    def x_WhenExpr(self, e, expected, stmt):
        if isinstance(e.subject, A.Name) and e.subject.name in ("os", "arch") and self.scope.lookup(e.subject.name) is None:
            self.platform_when(e, stmt)
        e.is_expr = not stmt
        st = None
        subj_var = None
        if e.subject is not None:
            st = self.check_expr(e.subject)
            if isinstance(e.subject, A.Name) and getattr(e.subject, "var", None) is not None:
                subj_var = e.subject.var
        bst = strip_ref(st) if st is not None else None
        e.subject_ty = bst
        result = NOTHING if not stmt else UNIT
        has_else = False
        covered = set()
        for br in e.branches:
            guard = getattr(br, "guard", None)
            if not br.conds and guard is None:
                has_else = True
            sc = None
            br_cov = set()
            binds = {}
            for c in br.conds:
                if isinstance(c, A.Pattern):
                    if bst is None:
                        self.err("a pattern needs a `when (subject)`", c.loc)
                        continue
                    self.check_pattern(c, bst, binds)
                    cov = getattr(c, "covers", None)
                    if cov is not None and c.kind == "class":
                        br_cov.add(cov.key())
                    elif c.kind == "class" and not c.need_test and all(
                            sub.kind in ("wild", "bind") for sub in c.subs):
                        br_cov.add(bst.key())
                    continue
                if isinstance(c, A.IsPattern):
                    target = self.rt(c.type)
                    c.target = target
                    if bst is None:
                        self.err("`is` branches need a `when (subject)`", c.loc)
                        continue
                    self.check_is_target(bst, target, c.loc)
                    if not c.negated:
                        br_cov.add(target.key())
                        if subj_var is not None and len(br.conds) == 1:
                            kind = "union" if isinstance(bst, UnionTy) else ("anycast" if bst is ANY else "downcast")
                            sc = (subj_var, kind, target)
                elif isinstance(c, A.Binary) and c.op == "in" and c.left is None:
                    if bst is None:
                        self.err("`in` branches need a `when (subject)`", c.loc)
                    self.check_expr(c.right)
                    c.ty = BOOL
                else:
                    if bst is None:
                        self.check_expr(c, BOOL)
                        self.expect_type(c, BOOL)
                    else:
                        ct = self.check_expr(c, bst)
                        if not (self.assignable(ct, bst) or self.assignable(bst, ct)):
                            self.err(f"can't compare {bst} with {ct}", c.loc)
                        if isinstance(c, A.Member) and getattr(c, "kind", "") == "enum_case":
                            br_cov.add(("enum", c.name))
                        if isinstance(c, A.BoolLit):
                            br_cov.add(("bool", c.value))
                        if isinstance(c, A.NullLit):
                            br_cov.add(("null",))
            if binds and len(br.conds) > 1:
                self.err("a branch with several conditions can't bind names; give each pattern its own branch",
                         br.loc or e.loc)
            if guard is None:
                covered |= br_cov          # a branch with an `if` guard doesn't cover its cases
            br.smart = sc
            self.push_scope()
            if sc:
                self.apply_smart(sc)
            for vi in binds.values():
                self.scope.define(vi)
            br.binds = list(binds.values())
            if guard is not None:
                self.check_expr(guard, BOOL)
                self.expect_type(guard, BOOL)
            hint = expected if expected is not None else (result if result in CNUMS else None)
            bt = self.check_block(br.body, value_needed=not stmt, expected=hint)
            self.pop_scope()
            if not stmt:
                if expected is not None and strip_ref(expected) in (ANY,) or \
                        (isinstance(expected, NullableTy) and expected.inner is ANY):
                    if result is None or self.assignable(result, expected):
                        result = expected if self.assignable(bt, expected) else self.join(result, bt, br.loc or e.loc)
                        continue
                result = self.join(result, bt, br.loc or e.loc)
        # exhaustiveness
        exhaustive = has_else
        if not has_else and bst is not None and (bst.key() in covered or (
                isinstance(bst, NullableTy) and ("null",) in covered and bst.inner.key() in covered)):
            exhaustive = True             # an always-matching pattern covers the whole type
        elif not has_else and bst is not None:
            if isinstance(bst, EnumTy):
                exhaustive = all(("enum", c) in covered for c in bst.info.cases)
                missing = [c for c in bst.info.cases if ("enum", c) not in covered]
            elif isinstance(bst, UnionTy):
                exhaustive = all(m.key() in covered for m in bst.info.members)
                missing = [str(m) for m in bst.info.members if m.key() not in covered]
            elif isinstance(bst, ClassTy) and bst.info.is_sealed:
                missing = []
                for c in bst.info.concrete_descendants():
                    if not any(ClassTy(a).key() in covered for a in c.chain()):
                        missing.append(c.name)
                exhaustive = not missing
            elif bst is BOOL:
                exhaustive = ("bool", True) in covered and ("bool", False) in covered
                missing = ["true/false"]
            else:
                missing = None
            if not exhaustive and (not stmt or missing):
                if missing:
                    self.err(f"`when` must cover every case; missing: {', '.join(missing)}", e.loc,
                             hint="add the missing branches or an `else ->` branch")
                elif not stmt:
                    self.err("`when` used as a value needs an `else` branch", e.loc)
        elif not has_else and not stmt:
            self.err("`when` used as a value needs an `else` branch", e.loc)
        e.exhaustive = exhaustive
        return UNIT if stmt else result

    def x_BlockExpr(self, e, expected, stmt):
        return self.check_block(e.block, value_needed=True, expected=expected)

    def x_JumpExpr(self, e, expected, stmt):
        self.check_stmt(e.stmt)
        return NOTHING

    def x_ObjectExpr(self, e, expected, stmt):
        info = self.classes.get(e.decl.name)
        if info is None:
            return ERROR
        e.info = info
        if getattr(info, "anon_done", False):
            e.caps = info.anon_caps
            return ClassTy(info)
        names = []

        def go(n):
            if isinstance(n, list):
                for x in n:
                    go(x)
                return
            if isinstance(n, A.Name):
                if n.name not in names:
                    names.append(n.name)
                return
            if isinstance(n, (A.Node, A.Arg, A.WhenBranch, A.IsPattern)):
                for k, v in vars(n).items():
                    if k != "loc" and isinstance(v, (list, A.Node, A.Arg, A.WhenBranch, A.IsPattern)):
                        go(v)
        go(e.decl.members)
        go(e.decl.base_args)
        caps = []
        for n in names:
            if info.find_field(n) is not None or info.find_method(n) is not None:
                continue
            v = self.scope.lookup(n)
            if v is None or v.kind in ("global", "localfun"):
                continue
            if getattr(v, "fn_closure", None):
                self.err(f"an object can't keep '{n}', a function that is only borrowed here", e.loc)
                continue
            t = v.ty
            if isinstance(t, RefTy):
                if is_cheap(t.inner):
                    t = t.inner
                else:
                    self.err(f"'{n}' is borrowed, so an object can't keep it; make a copy first: val {n}2 = {n}.copy()", e.loc)
                    continue
            caps.append((n, v, t))
        info.anon_done = True
        info.anon_caps = caps
        for n, v, t in caps:
            info.ctor_params.append(ParamInfo(n, t, None))
            info.fields[n] = FieldInfo(n, t, False, info, None, True, "private", e.loc)
        e.caps = caps
        return ClassTy(info)

    def x_TemplateValue(self, e, expected, stmt):
        """The Template a tag function receives: literal parts and boxed values."""
        for p in e.parts:
            if not isinstance(p, str):
                t = self.check_expr(p)
                if isinstance(strip_ref(t), FnTy) or t in (UNIT, NOTHING) or self.not_send(t):
                    self.err(f"a {t} can't be a value in a tagged template", p.loc)
        info = self.classes.get("Template")
        return ClassTy(info, []) if info else ERROR

    def x_ClassLit(self, e, expected, stmt):
        """Point::class / T::class: the TypeInfo of a @Reflect type."""
        tvars = self.cur_tvars()
        t = self.resolve_type(e.type, tvars)
        e.target = t
        ti = self.classes.get("TypeInfo")
        res = ClassTy(ti, []) if ti else ERROR
        if t is ERROR:
            return res
        if isinstance(t, TVar):
            if t.bound is not REFLECTABLE:
                self.err(f"{t.name}::class needs `{t.name} : Reflect` in the type parameters", e.loc,
                         hint=f"write <{t.name} : Reflect>; only @Reflect types carry type information")
            return res
        if not isinstance(t, (ClassTy, EnumTy, UnionTy)) or not getattr(t.info, "reflect", False):
            self.err(f"{t} isn't marked @Reflect, so it has no type information", e.loc,
                     hint=f"add @Reflect (or @derive(Json)) to the declaration of {t}")
        return res

    def x_FunRef(self, e, expected, stmt):
        v = self.scope.lookup(e.name)
        if v is None and getattr(self, "modmap", None) is not None:
            e.name = self.gname(e.name, e.loc)
        f = v.fun if (v is not None and v.kind == "localfun") else self.funs.get(e.name)
        if f is None:
            self.err(f"unknown function '{e.name}'", e.loc)
            return ERROR
        if e.name in self.overloads:
            self.err(f"'{e.name}' has several overloads; wrap the one you want in a lambda", e.loc)
            return ERROR
        if f.type_params:
            self.err(f"'{e.name}' is generic; wrap it in a lambda with concrete types", e.loc)
            return ERROR
        if any(isinstance(p.ty, (RefTy, FnTy)) or p.default is not None for p in f.params) or "async" in f.modifiers:
            self.err(f"'::{e.name}' can't be used as a value (it borrows, takes functions, has defaults or is async); "
                     f"wrap it in a lambda", e.loc)
            return ERROR
        e.fun = f
        self.note_use(e, f)
        return FnTy([p.ty for p in f.params], self.fun_ret(f, e.loc))

    def check_local_fun(self, s):
        d = s.decl
        if d.type_params or d.receiver is not None:
            self.err("local functions can't be generic or extensions; declare it at the top level", d.loc)
        f = self.declare_fun(d, None)
        self.local_funs += 1
        f.rust_name = f"{d.name}__l{self.local_funs}"
        if f.ret is None:
            self.err(f"local function '{d.name}' needs a declared return type, e.g. fun {d.name}(...): Int", d.loc)
            f.ret = ERROR
        lv = self.scope.define(VarInfo(d.name, UNIT, False, "localfun"))
        lv.fun = f
        self.local_fun_list.append(f)
        # the body sees globals and the local functions visible here, but not outer variables
        visible = {}
        sc = self.scope
        while sc is not None:
            for k, v in sc.vars.items():
                if v.kind == "localfun" and k not in visible:
                    visible[k] = v
            sc = sc.parent
        saved_ctx, saved_scope = self.ctx, self.scope
        outer = set()
        sc = self.scope
        while sc is not None and sc is not self.global_scope:
            outer |= {v for v in sc.vars.values() if v.kind not in ("localfun", "global")}
            sc = sc.parent
        # the body sees the enclosing function's variables: the ones it uses are shared with it
        fs = Scope(self.scope)
        self.scope = fs
        saved_global = self.global_scope
        self.global_scope = fs
        try:
            self.check_fun_body(f)
        finally:
            self.global_scope = saved_global
            self.ctx, self.scope = saved_ctx, saved_scope
        caps, calls = [], []

        def visit(n):
            if isinstance(n, A.Name) and getattr(n, "kind", None) == "var" and n.var in outer and n.var not in caps:
                caps.append(n.var)
            elif isinstance(n, A.Call) and getattr(n, "kind", None) == "fun" and n.fun in self.local_fun_list \
                    and n.fun is not f and n.fun not in calls:
                calls.append(n.fun)
        self.walk(d.body, visit)
        probs = []
        for v in caps:
            if isinstance(v.ty, FnTy) or getattr(v, "fn_closure", None):
                probs.append((f"local function '{d.name}' can't use the function value '{v.name}'; "
                              "pass it as a parameter", d.loc, None))
            else:
                self.share_var(v, d.loc, probs)
        for msg, loc, hint in probs:
            self.err(msg, loc, hint=hint)
        f.captures = [v for v in caps if getattr(v, "cell", False)]
        f.local_calls = calls

    def stored_lambda_problems(self, lam, dry=False):
        """Why this lambda can't be kept as a value (stored, returned, shared): [(message, loc, hint)]."""
        probs = []
        outer = getattr(lam, "outer", set())
        inside = set()

        def collect(n):
            if isinstance(n, A.VarDecl) and getattr(n, "var", None) is not None:
                inside.add(n.var)
            if isinstance(n, A.Param) and getattr(n, "var_info", None) is not None:
                inside.add(n.var_info)
        self.walk(lam, collect)
        for p in lam.params:
            if getattr(p, "var_info", None) is not None:
                inside.add(p.var_info)
        caps = []

        def root_var(t):
            while isinstance(t, (A.Member, A.Index)):
                t = t.obj
            return getattr(t, "var", None) if isinstance(t, A.Name) else None

        def root_is_this(t):
            while isinstance(t, (A.Member, A.Index)):
                t = t.obj
            return isinstance(t, A.This) or (isinstance(t, A.Name) and getattr(t, "kind", None) in ("field", "this_prop"))

        uses_this = []
        COPY = "a stored function works on its own copy of the object"

        def visit(n):
            if isinstance(n, A.Name) and getattr(n, "kind", None) == "var":
                v = n.var
                if v in inside or v.kind == "global" or v not in outer:
                    return
                if getattr(v, "fn_closure", None):
                    probs.append((f"'{v.name}' can only be called where it is, so a stored function can't use it", n.loc, None))
                elif isinstance(v.ty, RefTy) or self.holds_borrow(v.ty):
                    probs.append((f"'{v.name}' is borrowed, so a stored function can't keep it",
                                  n.loc, f"make an owned copy first: val {v.name}2 = {v.name}.copy()"))
                elif v not in caps:
                    caps.append(v)
            elif isinstance(n, A.This) or (isinstance(n, A.Name) and getattr(n, "kind", None) in ("field", "this_prop")):
                uses_this.append(n)
            elif isinstance(n, A.Call) and getattr(n, "kind", None) == "method" and \
                    (getattr(n, "recv", None) is None or isinstance(getattr(n, "recv", None), A.This)):
                m = getattr(n, "fun", None)
                if m is not None and (m.is_mut or getattr(m, "is_consume", False)):
                    probs.append((f"{COPY}, so it can't call '{m.name}', which changes the object", n.loc,
                                  "keep state that a callback changes in a Shared or AtomicInt property"))
                else:
                    uses_this.append(n)
            elif isinstance(n, A.Assign) and root_is_this(n.target):
                probs.append((f"{COPY}, so it can't change its properties", n.loc,
                              "keep state that a callback changes in a Shared or AtomicInt property"))
            elif isinstance(n, A.Call) and getattr(getattr(n, "recv", None), "nova_write", False) and root_is_this(n.recv):
                probs.append((f"{COPY}, so it can't change its properties", n.loc,
                              "keep state that a callback changes in a Shared or AtomicInt property"))
            elif isinstance(n, A.Assign):
                v = root_var(n.target)
                if v is not None and v not in inside and v in outer and v.kind != "global" and not dry:
                    self.share_var(v, n.loc, probs)
            elif isinstance(n, A.Call) and getattr(getattr(n, "recv", None), "nova_write", False):
                v = root_var(n.recv)
                if v is not None and v not in inside and v in outer and v.kind != "global" and not dry:
                    self.share_var(v, n.loc, probs)
        self.walk(lam.body, visit)
        if uses_this and not probs:
            cls = getattr(self.ctx, "cls", None)
            where = uses_this[0].loc
            if cls is None or getattr(self.ctx, "in_ctor", False) or (self.ctx.fun is not None and self.ctx.fun.name == "<init>"):
                probs.append(("a stored function can't use `this` while the object is being built; copy the "
                              "values it needs into local `val`s first", where, None))
            elif self.holds_borrow(cls.self_ty()):
                probs.append((f"a {cls.name} borrows other values, so a stored function can't keep a copy of it",
                              where, "copy the values it needs into local `val`s first"))
            else:
                why = self.not_send(cls.self_ty())
                if why:
                    probs.append((f"{COPY}, and functions can be called from any thread, but a {cls.name} "
                                  f"can't cross threads: {why}", where, "use Shared instead of Rc in its properties"))
        if dry:
            return probs
        lam.uses_this = bool(uses_this) and not probs
        # a captured variable that changes anywhere is shared, so both sides see the same value
        mutated = self.mutated_vars()
        for v in caps:
            if id(v) in mutated:
                self.share_var(v, lam.loc, probs)
        lam.captures = caps
        return probs

    def mutated_vars(self):
        """ids of the local variables that are assigned or changed (mutating method, `mut ref`)."""
        if getattr(self, "_mutated", None) is not None:
            return self._mutated
        out = set()

        def root(t):
            while isinstance(t, (A.Member, A.Index)):
                t = t.obj
            return getattr(t, "var", None) if isinstance(t, A.Name) and getattr(t, "kind", None) in ("var", None) else None

        def visit(n):
            if isinstance(n, A.Assign):
                v = root(n.target)
                if v is not None:
                    out.add(id(v))
            elif isinstance(n, A.Name) and getattr(n, "nova_write", False) and getattr(n, "kind", None) == "var":
                out.add(id(n.var))
            elif isinstance(n, A.Call) and getattr(getattr(n, "recv", None), "nova_write", False):
                v = root(n.recv)
                if v is not None:
                    out.add(id(v))
            elif isinstance(n, A.Arg) and getattr(n, "ref", None) == "mut":
                v = root(n.value)
                if v is not None:
                    out.add(id(v))
        for d in self.prog.decls:
            self.walk(d, visit)
        for f in self.local_fun_list:
            if f.decl is not None:
                self.walk(f.decl, visit)
        self._mutated = out
        return out

    def share_var(self, v, loc, probs):
        """Make local `v` a variable shared between its function and closures (Kotlin semantics)."""
        if getattr(v, "cell", False):
            return
        if isinstance(v.ty, RefTy):
            probs.append((f"'{v.name}' is borrowed, so a stored function can't keep it", loc,
                          f"make an owned copy first: val {v.name}2 = {v.name}.copy()"))
            return
        dn = getattr(v, "decl_node", None)
        if dn is None and not getattr(v, "fun_param", False):
            probs.append((f"'{v.name}' can't be shared with a function that keeps it", loc,
                          f"copy it into a local first: var {v.name}2 = {v.name}"))
            return
        if dn is not None and dn.init is None:
            probs.append((f"'{v.name}' is shared with a function, so it needs a starting value", dn.loc,
                          f"write `var {v.name} = ...` where it is declared"))
            return
        if getattr(v, "fn_closure", None):
            probs.append((f"'{v.name}' can only be called where it is, so a stored function can't use it", loc, None))
            return
        v.cell = True

    def check_thread_captures(self):
        """A thread (spawn, async, a generator) gets copies of the variables it uses; a variable
        shared with a closure can't be copied without losing changes, so it's refused."""
        for lam in getattr(self, "thread_lambdas", []):
            for v in getattr(lam, "captures", []):
                if getattr(v, "cell", False):
                    self.err(f"'{v.name}' is shared with a function, so another thread can't use it", lam.loc,
                             hint=f"copy it first (`val {v.name}Now = {v.name}`), or keep the shared value in an "
                                  f"AtomicInt or a Shared, which threads can use")

    def finish_lambdas(self):
        # a local function passes on the shared variables of the local functions it calls
        changed = True
        while changed:
            changed = False
            for f in self.local_fun_list:
                for g in getattr(f, "local_calls", []):
                    for v in getattr(g, "captures", []):
                        if v not in f.captures:
                            f.captures.append(v)
                            changed = True
        for lam in self.expr_lambdas:
            if getattr(lam, "as_closure", False) or getattr(lam, "thread_lambda", False):
                continue
            for msg, loc, hint in self.stored_lambda_problems(lam):
                self.err(msg, loc, hint=hint)
            lam.stored = True

    def x_Lambda(self, e, expected, stmt):
        self.expr_lambdas.append(e)
        e.outer = self.outer_vars()
        et = strip_ref(expected)
        if isinstance(et, NullableTy) and isinstance(et.inner, FnTy):
            et = et.inner
        if isinstance(et, FnTy):
            return self.check_lambda(e, et.params, et.ret)
        if any(p.type is None for p in e.params) or e.implicit_it:
            if e.implicit_it and not e.params:
                return self.check_lambda(e, [], None)
            self.err("can't infer the lambda's parameter types; write them, e.g. { x: Int -> x * 2 }", e.loc)
            return ERROR
        return self.check_lambda(e, [self.rt(p.type) for p in e.params], None)

    def check_lambda(self, lam: A.Lambda, param_tys, ret):
        if lam.implicit_it and not lam.params:
            if len(param_tys) == 1:
                lam.params = [A.Param("it", None, None, lam.loc)]
            elif len(param_tys) > 1:
                self.err(f"this lambda takes {len(param_tys)} parameters; name them: {{ a, b -> ... }}", lam.loc)
        if len(lam.params) != len(param_tys):
            self.err(f"this lambda should take {len(param_tys)} parameter(s)", lam.loc)
        saved_ctx = self.ctx
        ctx = FunCtx(ret=ret, cls=saved_ctx.cls if saved_ctx else None,
                     this_ty=saved_ctx.this_ty if saved_ctx else None,
                     mut_this=saved_ctx.mut_this if saved_ctx else False, is_lambda=True,
                     ext_recv=saved_ctx.ext_recv if saved_ctx else None)
        ctx.fun = saved_ctx.fun if saved_ctx else None
        ctx.unsafe = getattr(saved_ctx, "unsafe", False) if saved_ctx else False
        ctx.lambda_label = getattr(lam, "label", None)
        ctx.lambda_returns = []
        ctx.try_result = ret if isinstance(ret, ResultTy) else getattr(lam, "try_result", None)
        self.ctx = ctx
        self.push_scope()
        tys = []
        for p, pt in zip(lam.params, param_tys):
            if p.type is not None:
                pt = self.rt(p.type)
            tys.append(pt)
            lv = self.scope.define(VarInfo(p.name, pt, False, "param"))
            p.var_info = lv
            lv.decl_loc = p.loc
            lv.box_ref = isinstance(pt, RefTy)
        body_t = self.check_block(lam.body, value_needed=(ret is not UNIT), expected=ret)
        self.pop_scope()
        self.ctx = saved_ctx
        if ret is None:
            ret = strip_ref(body_t) if (isinstance(body_t, RefTy) and is_cheap(body_t.inner)) else body_t
            for t in ctx.inferred_ret:
                if ret is NOTHING:
                    ret = t
                elif t is not NOTHING and ret not in (UNIT, ERROR) and not self.assignable(t, ret):
                    ret = self.join(ret, t, lam.loc)
            for r in ctx.lambda_returns:
                if r.value is not None and ret not in (UNIT, NOTHING, ERROR):
                    self.expect_assignable(r.value, ret)
        elif ret is not UNIT and lam.body.stmts and isinstance(lam.body.stmts[-1], A.ExprStmt):
            last = lam.body.stmts[-1].expr
            self.expect_assignable(last, ret)
        tr = getattr(lam, "try_result", None)
        if isinstance(tr, ResultTy) and isinstance(ret, ResultTy):
            # Ok(x) / Err(e) leave one side open: take it from the Result the caller expects
            ok = ret.ok if ret.ok is not NOTHING or self.has_tvar(tr.ok) else tr.ok
            er = ret.err if ret.err is not NOTHING or self.has_tvar(tr.err) else tr.err
            ret = ResultTy(ok, er)
        lam.param_tys = tys
        lam.ret_ty = ret
        for r in ctx.lambda_returns:
            r.fun_ret = ret
        return FnTy(tys, ret)

    # ------------------------------------------------------------ members
    NUM_CONSTS = {("Int", "MAX_VALUE"): (INT, "i64::MAX"), ("Int", "MIN_VALUE"): (INT, "i64::MIN"),
                  ("Long", "MAX_VALUE"): (INT, "i64::MAX"), ("Long", "MIN_VALUE"): (INT, "i64::MIN"),
                  ("Float", "MAX_VALUE"): (FLOAT, "f64::MAX"), ("Float", "MIN_VALUE"): (FLOAT, "f64::MIN_POSITIVE"),
                  ("Double", "MAX_VALUE"): (FLOAT, "f64::MAX"), ("Double", "MIN_VALUE"): (FLOAT, "f64::MIN_POSITIVE"),
                  ("Float", "NaN"): (FLOAT, "f64::NAN"), ("Double", "NaN"): (FLOAT, "f64::NAN"),
                  ("Float", "POSITIVE_INFINITY"): (FLOAT, "f64::INFINITY"),
                  ("Float", "NEGATIVE_INFINITY"): (FLOAT, "f64::NEG_INFINITY"),
                  ("Double", "POSITIVE_INFINITY"): (FLOAT, "f64::INFINITY"),
                  ("Double", "NEGATIVE_INFINITY"): (FLOAT, "f64::NEG_INFINITY"),
                  ("Char", "MAX_VALUE"): (CHAR, "char::MAX"), ("Char", "MIN_VALUE"): (CHAR, "'\\0'")}

    def x_Member(self, e, expected, stmt):
        self.global_ref(e.obj)
        if isinstance(e.obj, A.Name) and (e.obj.name, e.name) in self.NUM_CONSTS and not self.scope.lookup(e.obj.name):
            t, code = self.NUM_CONSTS[(e.obj.name, e.name)]
            e.kind = "num_const"
            e.code = code
            return t
        ov = self.object_value_expr(e.obj)
        if ov is not None:
            e.obj = ov
        ov = self.object_value_expr(e)
        if ov is not None:
            e.as_object = ov
            t = self.check_expr(ov)
            e.kind = "object_value_member"
            return t
        q = self.qualify(e.obj)
        if q is not None:
            e.obj = q
        elif isinstance(e.obj, A.Name) and not self.scope.lookup(e.obj.name):
            nn = self.nested_name(e.obj.name)
            if nn is not None:
                e.obj = A.Name(e.obj.loc, nn)
        obj = e.obj
        if isinstance(obj, A.Name) and obj.name in self.enums and not self.scope.lookup(obj.name) and e.name == "entries":
            info = self.enums[obj.name]
            obj.ty = EnumTy(info)
            e.kind = "enum_entries"
            e.enum = info
            return ListTy(EnumTy(info))
        if isinstance(obj, A.Name) and obj.name in self.enums and not self.scope.lookup(obj.name):
            info = self.enums[obj.name]
            if e.name not in info.cases:
                self.err(f"'{obj.name}' has no case '{e.name}'", e.loc)
                return ERROR
            e.kind = "enum_case"
            e.enum = info
            obj.ty = EnumTy(info)
            return EnumTy(info)
        if isinstance(obj, A.Name) and obj.name in self.classes and not self.scope.lookup(obj.name):
            info = self.classes[obj.name]
            sm = self.static_member(info, e.name, e.loc)
            if isinstance(sm, A.VarDecl):
                obj.ty = ClassTy(info)
                e.kind = "static_val"
                e.static_var = sm.var
                return sm.var.ty
            if isinstance(sm, FunInfo):
                self.err(f"'{obj.name}.{e.name}' is a function; call it with ()", e.loc)
                return ERROR
            self.err(f"'{obj.name}' has no companion member '{e.name}'", e.loc,
                     hint="instance members need an object, e.g. val x = " + obj.name + "(...)")
            return ERROR
        ot = self.check_expr(obj)
        bt = strip_ref(ot)
        if e.safe:
            if not isinstance(bt, NullableTy):
                if bt is not ERROR:
                    self.err(f"`?.` is for nullable values; this is a {bt}", e.loc)
                return ERROR
            inner = strip_ref(bt.inner)
            r = self.member_type(e, inner, RefTy(inner) if not is_cheap(inner) else inner)
            e.safe_inner = inner
            if r is ERROR:
                return ERROR
            r = strip_ref(r) if is_cheap(strip_ref(r)) else r
            if isinstance(r, NullableTy):
                e.safe_flat = True
            return nullable(r)
        if isinstance(bt, NullableTy):
            self.err(f"'{e.name}' can't be used on a nullable {bt}; use `?.` or check for null first", e.loc)
            return ERROR
        return self.member_type(e, bt, ot)

    def member_type(self, e, bt, ot):
        name = e.name
        e.obj_ty = bt
        if isinstance(bt, ClassTy):
            f = bt.info.find_field(name)
            if f is not None:
                e.kind = "field"
                e.field = f
                self.check_visible(f.owner, f.visibility, name, e.loc)
                fty = self.subst(f.ty or self.field_type(f, e.loc), self.inst(bt, f.owner))
                return self.field_read_type(e, f, fty, isinstance(ot, RefTy))
            if bt.info.find_method(name):
                self.err(f"'{name}' is a method; call it with ()", e.loc)
                return ERROR
        props = {
            (STRING, "length"): INT,
            ("list", "size"): INT,
            ("map", "size"): INT,
        }
        if isinstance(bt, ClassTy) and name in getattr(bt.info, "native_props", {}):
            e.native_name = bt.info.native_prop_names.get(name, name)
            e.kind = "native_prop"
            return bt.info.native_props[name]
        if bt in (STRING, SBUILDER) and name == "length":
            e.kind = "builtin_prop"
            return INT
        if isinstance(bt, EnumTy):
            if name in bt.info.fields:
                e.kind = "enum_field"
                return bt.info.fields[name].ty
            if name in ("name", "ordinal"):
                e.kind = "builtin_prop"
                return STRING if name == "name" else INT
        if isinstance(bt, ConcTy) and bt.kind == "Task" and name == "await":
            e.kind = "await"
            return bt.inner
        if isinstance(bt, ListTy) and name in ("size", "lastIndex", "indices"):
            e.kind = "builtin_prop"
            return RANGE if name == "indices" else INT
        if isinstance(bt, MapTy) and name == "entries":
            e.kind = "builtin_prop"
            return ListTy(ClassTy(self.classes["MapEntry"], [bt.k, bt.v]))
        if isinstance(bt, MapTy) and name in ("size", "keys", "values"):
            e.kind = "builtin_prop"
            if name == "keys":
                return ListTy(bt.k)
            if name == "values":
                return ListTy(bt.v)
            return INT
        if bt is ERROR:
            return ERROR
        ext = self.find_ext(bt, "__prop_" + name, e.loc)
        if ext is not None:
            e.kind = "ext_prop"
            e.fun = ext
            if e.safe:
                self.err("use ?.let { it.%s } for an extension property on a nullable value" % name, e.loc)
            return self.fun_ret(ext, e.loc)
        self.err(f"{bt} has no property '{name}'", e.loc)
        return ERROR

    def x_Index(self, e, expected, stmt):
        ot = strip_ref(self.check_expr(e.obj))
        if isinstance(ot, ClassTy):
            iargs = [A.Arg(e.index)]
            m = self.operator_method(ot, "get", e.loc, "indexing with []", iargs)
            if not m:
                self.check_expr(e.index)
                return ERROR
            e.kind = "operator"
            return self.operator_call(e, m, e.obj, iargs, e.loc)
        if isinstance(ot, PtrTy):
            self.need_unsafe("reading through a pointer", e.loc)
            self.check_expr(e.index, INT)
            self.expect_type(e.index, INT)
            e.kind = "ptr"
            return ot.inner
        if isinstance(ot, SetTy):
            self.err("a Set has no positions; use `x in set`, or set.toList()[i]", e.loc)
            self.check_expr(e.index)
            return ERROR
        if isinstance(ot, ListTy):
            self.check_expr(e.index, INT)
            self.expect_type(e.index, INT)
            e.kind = "list"
            return ot.elem if is_cheap(ot.elem) else RefTy(ot.elem)
        if isinstance(ot, MapTy):
            self.check_expr(e.index, ot.k)
            self.expect_assignable(e.index, ot.k)
            e.kind = "map"
            if not is_cheap(ot.v):
                self.err("reading a map of objects by key isn't supported yet; use a map of simple values", e.loc)
            return nullable(ot.v)
        if ot is STRING:
            self.check_expr(e.index, INT)
            e.kind = "string"
            return CHAR
        if ot is not ERROR:
            self.err(f"a {ot} can't be indexed with []", e.loc)
        return ERROR

    # ------------------------------------------------------------ calls
    def x_Call(self, e, expected, stmt):
        c = e.callee
        # lambdas passed to `name(...)` can be left early with `return@name`
        cname = c.name if isinstance(c, (A.Name, A.Member)) else None
        if cname:
            for a in e.args:
                if isinstance(a.value, A.Lambda) and getattr(a.value, "label", None) is None:
                    a.value.label = cname
        if isinstance(c, A.Name):
            v = self.scope.lookup(c.name)
            if v is not None and v.kind == "localfun":
                e.kind = "fun"
                e.fun = v.fun
                return self.call_fun(e, v.fun, expected)
            if v is not None:
                ft = strip_ref(v.ty)
                c.var = v
                c.kind = "var"
                c.ty = v.ty
                if not isinstance(ft, FnTy):
                    self.err(f"'{c.name}' is a {ft}, not a function", e.loc)
                    return ERROR
                e.kind = "lambda"
                self.check_positional(e, ft.params)
                return ft.ret
            if c.name in BUILTIN_FUNS and c.name not in self.funs and self.table_name(c.name, c.loc) in (None, c.name):
                return self.builtin_call(e, c.name, expected)
            # implicit this method
            if self.ctx.cls is not None:
                m = self.ctx.cls.find_method(c.name)
                cands = self.overload_candidates(self.ctx.cls, c.name)
                if len(cands) > 1:
                    m = self.pick_overload(cands, e.args, e.loc, f"'{c.name}'")
                elif cands:
                    m = cands[0]
                if m is not None:
                    if m.owner is not None:
                        self.check_visible(m.owner, self.fun_visibility(m), c.name, c.loc)
                    e.kind = "method"
                    e.recv = A.This(c.loc)
                    self.check_expr(e.recv)
                    return self.call_method(e, m, self.ctx.cls.self_ty(), implicit=True)
            if getattr(self, "modmap", None) is not None and not getattr(c, "qualified", False):
                c.name = self.gname(c.name, c.loc)
            om = self.inner_outer_member(c.name, c.loc, field=False)
            if om is not None:
                e.callee = om
                return self.check_method_call(e, om, expected)
            en = getattr(self.ctx, "enum_info", None)
            global_name = (c.name in self.funs or c.name in self.classes or c.name in BUILTIN_FUNS
                           or c.name in getattr(self, "overloads", {}))
            if (self.ctx.ext_recv is not None and not global_name) or (en is not None and c.name in en.methods):
                recv = A.This(c.loc)
                self.check_expr(recv)
                mem = A.Member(c.loc, recv, c.name)
                e.callee = mem
                return self.check_method_call(e, mem, expected)
            sc = getattr(self.ctx, "static_cls", None)
            if sc is not None:
                for k in sc.chain():
                    sm = self.static_member(k, c.name, c.loc)
                    if isinstance(sm, FunInfo) and c.name in getattr(k, "static_overloads", {}):
                        sm = self.pick_overload(k.static_overloads[c.name], e.args, e.loc, f"'{c.name}'")
                    if isinstance(sm, FunInfo):
                        e.kind = "static_call"
                        e.fun = sm
                        return self.call_fun(e, sm, expected)
            if c.name in self.funs:
                f = self.funs[c.name]
                if c.name in self.overloads:
                    f = self.pick_overload(self.overloads[c.name], e.args, e.loc, f"'{c.name}'")
                e.kind = "fun"
                e.fun = f
                return self.call_fun(e, f, expected)
            if c.name in self.classes:
                info = self.classes[c.name]
                io = getattr(info.decl, "inner_of", None)
                if io is not None and not getattr(e, "outer_added", False):
                    # Inner(...) inside the outer class: the new object gets a copy of `this`
                    cls = self.ctx.cls if self.ctx is not None else None
                    if cls is None or not any(a.name == io for a in cls.chain()):
                        self.err(f"create an inner {info.decl.short if hasattr(info.decl, 'short') else c.name} "
                                 f"from an object of the outer class: outer.{getattr(info.decl, 'short', c.name)}(...)", e.loc)
                    else:
                        oa = A.Arg(A.This(c.loc))
                        oa.ref = "mut" if getattr(info.decl, "inner_mut", False) else "ref"
                        e.args.insert(0, oa)
                    e.outer_added = True
                if info.is_interface:
                    self.err(f"'{c.name}' is an interface and can't be created", e.loc)
                    return ERROR
                if info.is_abstract:
                    self.err(f"'{c.name}' is abstract and can't be created; create a subclass", e.loc)
                    return ERROR
                if "object" in info.modifiers:
                    self.err(f"'{c.name}' is an object: there is exactly one, so use {c.name}.member directly", e.loc)
                    return ERROR
                secs = [sf for sf in self.static_funs(info) if getattr(sf.decl, "secondary_ctor", False)]
                if secs:
                    primary = FunInfo(info.name, info.ctor_params, ClassTy(info), None, info, [], None, set())
                    pick = self.pick_overload([primary] + secs, e.args, e.loc, f"constructor of {info.name}")
                    if pick is not None and pick is not primary:
                        e.kind = "static_call"
                        e.fun = pick
                        return self.call_fun(e, pick, expected)
                e.kind = "ctor"
                e.cls = info
                subst = {}
                if info.tparams:
                    et = strip_ref(expected)
                    if isinstance(et, NullableTy):
                        et = et.inner
                    if e.type_args:
                        for tv, ta in zip(info.tparams, e.type_args):
                            subst[tv.name] = self.rt(ta)
                    elif isinstance(et, ClassTy) and et.info is info:
                        subst.update(et.subst_map())
                self.check_args(e.args, info.ctor_params, e.loc, f"constructor of {info.name}", subst)
                self.fill_assoc(info.decl, subst)
                e.resolved = self.resolve_args(e.args, info.ctor_params, subst)
                args = []
                for tv in info.tparams:
                    if tv.name not in subst:
                        self.err(f"can't infer {tv.name} for '{info.name}'; write {info.name}<Int>(...) "
                                 f"or declare the variable's type", e.loc)
                        args.append(ERROR)
                    else:
                        args.append(subst[tv.name])
                        if tv.bound is not None and not self.satisfies(subst[tv.name], self.subst(tv.bound, subst)):
                            self.err(f"{subst[tv.name]} isn't {tv.bound}, which '{info.name}' requires of {tv.name}", e.loc)
                return ClassTy(info, args)
            if c.name in ("List", "Map") and e.type_args:
                return self.builtin_call(e, c.name, expected)
            nn = self.nested_name(c.name)
            if nn is not None and nn in self.classes:
                c.name = nn
                return self.x_Call(e, expected, stmt)
            if c.name == "copy" and self.ctx.cls is not None and self.ctx.cls.is_data:
                e.callee = A.Member(c.loc, A.This(c.loc), "copy")
                return self.check_method_call(e, e.callee, expected)
            if c.name == "run" and len(e.args) == 1 and isinstance(e.args[0].value, A.Lambda) \
                    and not e.args[0].value.params:
                e.kind = "run_block"
                lam = e.args[0].value
                lam.inline_lambda = True
                t = self.check_block(lam.body, value_needed=not stmt, expected=expected)
                e.run_ty = t if not stmt else UNIT
                return e.run_ty
            if c.name == "buildString":
                if len(e.args) != 1 or not isinstance(e.args[0].value, A.Lambda):
                    self.err("write buildString { append(...) }", e.loc)
                    return ERROR
                sb = A.Call(c.loc, A.Name(c.loc, "StringBuilder"), [])
                self.check_expr(sb)
                e.kind = "build_string"
                self.check_scope_fn(e, "apply", sb, SBUILDER, e.args[0].value)
                e.kind = "build_string"
                return STRING
            if self.ctx.cls is not None:
                fld = self.ctx.cls.find_field(c.name)
                if fld is not None and isinstance(fld.ty, FnTy):
                    ft = strip_ref(self.check_expr(c))
                    if isinstance(ft, FnTy):
                        e.kind = "lambda"
                        self.check_positional(e, ft.params)
                        return ft.ret
            self.err(f"unknown function '{c.name}'", c.loc)
            for a in e.args:
                self.check_expr(a.value)
            return ERROR
        if isinstance(c, A.Member):
            return self.check_method_call(e, c, expected)
        ft = strip_ref(self.check_expr(c))
        if isinstance(ft, FnTy):
            e.kind = "lambda"
            self.check_positional(e, ft.params)
            return ft.ret
        if ft is not ERROR:
            self.err(f"a {ft} can't be called", e.loc)
        return ERROR

    def check_method_call(self, e, c: A.Member, expected):
        r = self.check_method_call_inner(e, c, expected)
        if getattr(e, "infix", False):
            f = getattr(e, "fun", None)
            if isinstance(f, FunInfo) and f.decl is not None and "infix" not in f.modifiers:
                self.err(f"'{c.name}' is used as an infix operator; declare it `infix fun {c.name}`", e.loc)
        return r

    def check_method_call_inner(self, e, c: A.Member, expected):
        self.global_ref(c.obj)
        if not getattr(e, "outer_added", False) and not c.safe and c.name[:1].isupper() \
                and not isinstance(c.obj, A.Super) \
                and any(n.endswith("__" + c.name) and getattr(i.decl, "inner_of", None) for n, i in self.classes.items()) \
                and not (isinstance(c.obj, A.Name) and (c.obj.name in self.classes or self.nested_name(c.obj.name))
                         and not self.scope.lookup(c.obj.name)):
            ot = strip_ref(c.obj.ty) if getattr(c.obj, "ty", None) is not None else None
            if ot is None and not isinstance(c.obj, A.This):
                ot = strip_ref(self.check_expr(c.obj))
            if isinstance(c.obj, A.This) and self.ctx.cls is not None:
                ot = self.ctx.cls.self_ty()
            if isinstance(ot, ClassTy):
                for k in ot.info.chain():
                    iname = f"{k.name}__{c.name}"
                    ii = self.classes.get(iname)
                    if ii is not None and getattr(ii.decl, "inner_of", None) == k.name:
                        # outer.Inner(args): the inner object borrows outer
                        oa = A.Arg(c.obj)
                        oa.ref = "mut" if getattr(ii.decl, "inner_mut", False) else "ref"
                        e.args.insert(0, oa)
                        e.outer_added = True
                        e.callee = A.Name(c.loc, iname)
                        return self.x_Call(e, expected, False)
        ov = self.object_value_expr(c.obj)
        if ov is not None:
            c.obj = ov
        q = self.qualify(c)
        if q is not None and q.name in self.classes:
            e.callee = q            # Outer.Inner(...) creates a nested class
            return self.x_Call(e, expected, False)
        q = self.qualify(c.obj)
        if q is not None:
            c.obj = q
        elif isinstance(c.obj, A.Name) and not self.scope.lookup(c.obj.name):
            nn = self.nested_name(c.obj.name)
            if nn is not None:
                c.obj = A.Name(c.obj.loc, nn)
        if isinstance(c.obj, A.Super) and getattr(c.obj, "qual", None):
            cls = self.ctx.cls
            q = self.classes.get(c.obj.qual)
            if cls is None or q is None or not cls.is_subclass_of(q):
                self.err(f"super<{c.obj.qual}> needs '{c.obj.qual}' to be a parent of this class", c.loc)
                return ERROR
            impl = q.find_method(c.name)
            if impl is None or impl.is_abstract:
                self.err(f"'{q.name}' has no implementation of '{c.name}' to call", c.loc)
                return ERROR
            e.kind = "super"
            e.fun = impl
            c.obj.ty = ClassTy(q)
            return self.call_method(e, impl, ClassTy(cls), implicit=True)
        if isinstance(c.obj, A.Super):
            cls = self.ctx.cls
            if cls is None or cls.base is None:
                self.err("`super` needs a base class", c.loc)
                return ERROR
            impl = None
            cands = [f for f in self.overload_candidates(cls.base, c.name) if not f.is_abstract]
            if len(cands) > 1:
                impl = self.pick_overload(cands, e.args, e.loc, f"'{c.name}'")
            elif cands:
                impl = cands[0]
            if impl is None or impl.is_abstract:
                self.err(f"'{cls.base.name}' has no implementation of '{c.name}' to call", c.loc)
                return ERROR
            e.kind = "super"
            e.fun = impl
            c.obj.ty = ClassTy(cls.base)
            return self.call_method(e, impl, ClassTy(cls), implicit=True)
        if isinstance(c.obj, A.Name) and c.obj.name in self.enums and not self.scope.lookup(c.obj.name):
            info = self.enums[c.obj.name]
            c.obj.ty = EnumTy(info)
            e.enum = info
            if c.name == "valueOf":
                if len(e.args) != 1:
                    self.err("valueOf takes one String", e.loc)
                for a in e.args:
                    self.check_expr(a.value, STRING)
                    self.expect_type(a.value, STRING)
                e.kind = "enum_valueof"
                return NullableTy(EnumTy(info))
            if c.name == "values" and not e.args:
                e.kind = "enum_values"
                return ListTy(EnumTy(info))
            self.err(f"enum cases are values, not functions: {c.obj.name}.{c.name}", c.loc)
            return ERROR
        if isinstance(c.obj, A.Name) and c.obj.name in self.classes and not self.scope.lookup(c.obj.name):
            info = self.classes[c.obj.name]
            sm = self.static_member(info, c.name, c.loc)
            if isinstance(sm, FunInfo) and c.name in getattr(info, "static_overloads", {}):
                sm = self.pick_overload(info.static_overloads[c.name], e.args, e.loc, f"'{c.name}'")
            if isinstance(sm, FunInfo):
                c.obj.ty = ClassTy(info)
                e.kind = "static_call"
                e.fun = sm
                if "private" in sm.modifiers:
                    self.check_visible(info, "private", c.name, c.loc)
                return self.call_fun(e, sm, expected)
            self.err(f"'{c.obj.name}' has no companion function '{c.name}'", c.loc,
                     hint=f"put shared functions in `companion {{ }}`, or call it on an object")
            for a in e.args:
                self.check_expr(a.value)
            return ERROR
        ot = self.check_expr(c.obj)
        bt = strip_ref(ot)
        e.recv = c.obj
        if c.safe:
            if not isinstance(bt, NullableTy):
                if bt is not ERROR:
                    self.err(f"`?.` is for nullable values; this is a {bt}", c.loc)
                return ERROR
            inner = strip_ref(bt.inner)
            e.safe_inner = inner
            r = self.method_on(e, c, inner, expected)
            if r is ERROR:
                return ERROR
            if r is UNIT:
                return UNIT
            r = strip_ref(r) if is_cheap(strip_ref(r)) else r
            if isinstance(r, NullableTy):
                e.safe_flat = True
            return nullable(r)
        if isinstance(bt, NullableTy):
            # a few methods work on nullable values directly
            if c.name in ("isNullOrEmpty", "orEmpty") or c.name == "toString":
                return self.method_on(e, c, bt, expected)
            self.err(f"'{c.name}' can't be called on a nullable {bt}; use `?.` or check for null first", c.loc)
            for a in e.args:
                self.check_expr(a.value)
            return ERROR
        return self.method_on(e, c, bt, expected)

    def method_on(self, e, c, bt, expected):
        name = c.name
        if isinstance(bt, FnTy) and name == "invoke":
            e.kind = "invoke"
            self.check_positional(e, bt.params)
            return bt.ret
        if name == "toString" and not e.args:
            e.kind = "builtin_method"
            e.builtin = "toString"
            return STRING
        if isinstance(bt, ClassTy):
            m = bt.info.find_method(name)
            cands = self.overload_candidates(bt.info, name)
            if len(cands) > 1:
                m = self.pick_overload(cands, e.args, e.loc, f"'{name}'")
            elif cands:
                m = cands[0]
            if m is not None:
                e.kind = "method"
                if m.decl and m.owner is not None:
                    self.check_visible(m.owner, self.fun_visibility(m), name, c.loc)
                return self.call_method(e, m, bt)
            if bt.info.find_field(name) is not None:
                f = bt.info.find_field(name)
                if isinstance(f.ty, FnTy):
                    ft = strip_ref(self.check_expr(c))
                    if isinstance(ft, NullableTy):
                        self.err(f"'{name}' may be null; call it with {name}?.invoke(...)", c.loc)
                        return ERROR
                    e.kind = "lambda"
                    self.check_positional(e, ft.params)
                    return ft.ret
                else:
                    self.err(f"'{name}' is a property, not a method; remove the ()", c.loc)
                return ERROR
            if name == "copy" and bt.info.is_data and e.args:
                return self.data_copy(e, bt)
            if name == "toString":
                e.kind = "builtin_method"
                e.builtin = "toString"
                return STRING
        if isinstance(bt, TVar) and isinstance(bt.bound, ClassTy):
            return self.method_on(e, c, bt.bound, expected)
        if isinstance(bt, EnumTy) and name in bt.info.methods:
            e.kind = "enum_method"
            return self.call_method(e, bt.info.methods[name], bt, implicit=True)
        ext = self.find_ext(bt, name, c.loc)
        if ext is not None:
            e.kind = "ext"
            e.fun = ext
            return self.call_method(e, ext, bt)
        r = self.builtin_method(e, bt, name, expected)
        if r is not None:
            return r
        if bt is not ERROR:
            self.err(f"{bt} has no method '{name}'", c.loc)
        for a in e.args:
            if getattr(a.value, "ty", None) is None:
                self.check_expr(a.value)
        return ERROR

    def data_copy(self, e, bt):
        e.kind = "data_copy"
        info = bt.info
        cs = bt.subst_map()
        params = {p.name: ParamInfo(p.name, self.subst(p.ty, cs), p.default) for p in info.ctor_params}
        for a in e.args:
            if a.name is None:
                self.err("copy() takes named arguments, e.g. user.copy(name = \"Lina\")", a.value.loc)
                self.check_expr(a.value)
                continue
            if a.name not in params:
                self.err(f"'{info.name}' has no property '{a.name}'", a.value.loc)
                self.check_expr(a.value)
                continue
            self.check_expr(a.value, params[a.name].ty)
            self.expect_assignable(a.value, params[a.name].ty)
        return bt

    def call_method(self, e, m: FunInfo, recv_ty, implicit=False):
        if "unsafe" in m.modifiers:
            self.need_unsafe(f"calling the unsafe method '{m.name}'", e.loc)
        if m.is_consume:
            recv = getattr(e, "recv", None)
            root = recv
            while isinstance(root, (A.Member, A.Index)):
                root = root.obj
            if implicit or isinstance(root, A.This) or (isinstance(root, A.Name) and getattr(root, "field", None)):
                if not (isinstance(recv, A.This) and getattr(recv, "owned_this", False)):
                    self.err(f"'{m.name}' consumes its object, so it can't be called on `this` or its fields here", e.loc,
                             hint="call it from outside the class, on a value you own")
            elif isinstance(recv, A.Index):
                self.err(f"'{m.name}' consumes its object; take it out of the list first (e.g. removeAt)", e.loc)
            elif isinstance(root, A.Name) and getattr(root, "var", None) is not None and isinstance(root.var.ty, RefTy):
                self.err(f"'{m.name}' consumes its object, but '{root.var.name}' is only borrowed", e.loc,
                         hint="pass the object itself (not a `ref`) to the function that calls this")
            if recv is not None:
                recv.consumed = True
        if m.is_mut and getattr(e, "recv", None) is not None:
            e.recv.nova_write = True
        if m.is_mut and not implicit:
            recv = e.recv
            root = recv
            while isinstance(root, (A.Member, A.Index)):
                if isinstance(root, A.Member) and is_ref_obj(getattr(root.obj, "ty", None)):
                    root = None     # changes a ref/shared object's property: allowed through any handle
                    break
                root = root.obj
            if isinstance(root, A.Name) and getattr(root, "var", None) is not None:
                v = root.var
                if isinstance(v.ty, RefTy) and not v.ty.mut:
                    self.err(f"'{m.name}' changes the object, but '{v.name}' is borrowed read-only", e.loc,
                             hint="take it as `mut ref`")
            elif isinstance(root, (A.This,)) or (isinstance(root, A.Name) and getattr(root, "field", None)):
                if not self.ctx.mut_this and self.ctx.fun is not None and self.ctx.cls is not None:
                    self.err(f"'{m.name}' changes the object; declare the calling method `mut fun`", e.loc)
        if m.is_mut and implicit and not self.ctx.mut_this and self.ctx.fun is not None:
            self.err(f"'{m.name}' changes the object; declare '{self.ctx.fun.name}' as `mut fun`", e.loc)
        e.fun = m
        self.note_use(e, m)
        subst = dict(self.inst(recv_ty, m.owner)) if isinstance(strip_ref(recv_ty), ClassTy) else {}
        if m.receiver is not None and m.type_params:
            self.unify(m.receiver, recv_ty, subst)
        self.check_targ_count(e, m)
        for ta, tv in zip(getattr(e, "type_args", None) or [], m.type_params or []):
            subst[tv.name] = self.rt(ta)        # obj.method<T>(...)
        saved_native = getattr(self, "_native_call", False)
        self._native_call = getattr(m, "native", None) is not None
        try:
            self.check_args(e.args, m.params, e.loc, f"'{m.name}'", subst)
        finally:
            self._native_call = saved_native
        e.resolved = self.resolve_args(e.args, m.params, subst)
        e.subst = subst
        r = self.subst(self.fun_ret(m, e.loc), subst)
        return ConcTy("Task", r) if "async" in m.modifiers else r

    def native_info(self, d):
        for name, args in getattr(d, "annotations", []):
            if name == "native":
                if args and isinstance(args[0].value, A.StrLit):
                    return args[0].value.value
                return ""
        return None

    def call_fun(self, e, f: FunInfo, expected):
        if CE.is_const_fun(f):
            if not getattr(f.decl, "check_done", False) and not getattr(f.decl, "checked", False):
                saved = self.ctx, self.scope
                self.check_fun_body(f)
                self.ctx, self.scope = saved
            t = self.call_fun_inner(e, f, expected)
            if not self.errors or True:
                self.fold_const_call(e, f)
            return t
        self.note_use(e, f)
        if getattr(f, "native", None) is not None:
            saved = getattr(self, "_native_call", False)
            self._native_call = True
            try:
                return self.call_fun_inner(e, f, expected)
            finally:
                self._native_call = saved
        return self.call_fun_inner(e, f, expected)

    def note_use(self, e, f):
        """The function that is checked now calls f, or passes it on."""
        by_std = e.loc is not None and str(e.loc.file).startswith("<std/")
        self.calls.setdefault(self.in_fun if by_std else None, set()).add(f)

    def note_features(self):
        """Optional features of the runtime (@feature on a native class) that the program needs: those of
        the functions it calls, itself or through the standard library."""
        seen, todo = set(), [None]
        while todo:
            for f in self.calls.get(todo.pop(), set()) - seen:
                seen.add(f)
                todo.append(f)
                feat = getattr(getattr(f, "static_of", None) or f.owner, "feature", None)
                if feat:
                    self.used_features.add(feat)

    def call_fun_inner(self, e, f: FunInfo, expected):
        if getattr(f, "target_features", None):
            feats = ", ".join(f.target_features)
            self.need_unsafe(f"calling '{f.name}', which uses the CPU features {feats},", e.loc,
                             hint=f'check the CPU first: if (Cpu.has("{f.target_features[0]}")) unsafe {{ {f.name}(...) }} else ...')
        if getattr(f, "is_extern", False):
            self.need_unsafe(f"calling the C function '{f.name}'", e.loc)
        elif "unsafe" in f.modifiers:
            self.need_unsafe(f"calling the unsafe function '{f.name}'", e.loc)
        subst = {}
        self.check_targ_count(e, f)
        for ta, tv in zip(e.type_args, f.type_params):
            subst[tv.name] = self.rt(ta)
        self.check_args(e.args, f.params, e.loc, f"'{f.name}'", subst)
        if expected is not None and any(tv.name not in subst for tv in f.type_params):
            # squares(): Array<Int, N> where an Array<Int, 3> is expected
            self.unify(self.fun_ret(f, e.loc), strip_ref(expected), subst)
        self.fill_assoc(f.decl, subst)
        e.resolved = self.resolve_args(e.args, f.params, subst)
        e.subst = subst
        for tv in f.type_params:
            if tv.name not in subst:
                self.err(f"can't infer type parameter {tv.name} of '{f.name}'; pass it: {f.name}<Int>(...)", e.loc)
                subst[tv.name] = ERROR
            elif tv.bound is not None:
                if not self.satisfies(subst[tv.name], self.subst(tv.bound, subst)):
                    if tv.bound is JSONABLE:
                        self.err(f"{subst[tv.name]} can't be written as JSON", e.loc,
                                 hint=f"add @derive(Json) to its class; numbers, strings, lists, maps, sets, enums and Json already work")
                    elif tv.bound is REFLECTABLE:
                        self.err(f"{subst[tv.name]} isn't marked @Reflect", e.loc,
                                 hint="add @Reflect (or @derive(Json)) to its declaration")
                    else:
                        self.err(f"{subst[tv.name]} isn't {self.subst(tv.bound, subst)}, which '{f.name}' requires of {tv.name}", e.loc)
        if getattr(f, "ctx_params", None):
            e.ctx_args = [self.find_context(cp, f, e.loc) for cp in f.ctx_params]
        r = self.subst(self.fun_ret(f, e.loc), subst)
        if "async" in f.modifiers and f.name != "main":
            return ConcTy("Task", r)
        return r

    def check_targ_count(self, e, f):
        given = len(getattr(e, "type_args", None) or [])
        want = len(f.type_params or [])
        if given and given != want:
            self.err(f"'{f.name}' takes {want} type argument{'' if want == 1 else 's'}, but {given} "
                     f"{'was' if given == 1 else 'were'} given", e.loc,
                     hint="leave them out to let Nova work them out from the arguments" if want else None)

    def subst(self, t, s):
        if not s or t is None:
            return t
        if isinstance(t, TVar):
            return s.get(t.name, t)
        if isinstance(t, ArrayTy):
            n = t.n
            if isinstance(n, str) and n in s:
                v = s[n]
                n = v.n if isinstance(v, ConstVal) else (v.name if isinstance(v, TVar) else n)
            return ArrayTy(self.subst(t.elem, s), n)
        if isinstance(t, ListTy):
            return type(t)(self.subst(t.elem, s))
        if isinstance(t, MapTy):
            return MapTy(self.subst(t.k, s), self.subst(t.v, s))
        if isinstance(t, NullableTy):
            return NullableTy(self.subst(t.inner, s))
        if isinstance(t, RefTy):
            return RefTy(self.subst(t.inner, s), t.mut)
        if isinstance(t, ResultTy):
            return ResultTy(self.subst(t.ok, s), self.subst(t.err, s))
        if isinstance(t, FnTy):
            return FnTy([self.subst(p, s) for p in t.params], self.subst(t.ret, s), t.pos)
        if isinstance(t, ClassTy) and t.args:
            return ClassTy(t.info, [self.subst(a, s) for a in t.args])
        if isinstance(t, ConcTy):
            return ConcTy(t.kind, self.subst(t.inner, s))
        return t

    def unify(self, pt, at, s):
        """Bind type variables in pt so that `at` fits."""
        if pt is None or at is None:
            return
        if isinstance(pt, TVar):
            a = strip_ref(at)
            if pt.name not in s and a not in (ERROR, NULL):
                s[pt.name] = a
            return
        if isinstance(pt, RefTy):
            self.unify(pt.inner, strip_ref(at), s)
            return
        at = strip_ref(at)
        if isinstance(pt, ArrayTy) and isinstance(at, ArrayTy) and isinstance(pt.n, str) and pt.n not in s:
            # Array<Int, N> given an Array<Int, 4>: N = 4
            s[pt.n] = ConstVal(at.n) if isinstance(at.n, int) else TVar(at.n, CONST_INT)
        if isinstance(pt, ListTy) and isinstance(at, ListTy):
            self.unify(pt.elem, at.elem, s)
        elif isinstance(pt, MapTy) and isinstance(at, MapTy):
            self.unify(pt.k, at.k, s)
            self.unify(pt.v, at.v, s)
        elif isinstance(pt, NullableTy):
            self.unify(pt.inner, at.inner if isinstance(at, NullableTy) else at, s)
        elif isinstance(pt, ResultTy) and isinstance(at, ResultTy):
            self.unify(pt.ok, at.ok, s)
            self.unify(pt.err, at.err, s)
        elif isinstance(pt, FnTy) and isinstance(at, FnTy):
            for a, b in zip(pt.params, at.params):
                self.unify(a, b, s)
            self.unify(pt.ret, at.ret, s)
        elif isinstance(pt, ClassTy) and isinstance(at, ClassTy) and pt.info is at.info:
            for a, b in zip(pt.args, at.args):
                self.unify(a, b, s)
        elif isinstance(pt, ClassTy) and isinstance(at, ClassTy) and pt.info.tparams and at.info.is_subclass_of(pt.info):
            for a, b in zip(pt.args, self.view(at, pt.info).args):
                self.unify(a, b, s)
        elif isinstance(pt, ConcTy) and isinstance(at, ConcTy) and pt.kind == at.kind:
            self.unify(pt.inner, at.inner, s)

    def has_tvar(self, t):
        if isinstance(t, TVar):
            return True
        if isinstance(t, (ListTy,)):
            return self.has_tvar(t.elem)
        if isinstance(t, MapTy):
            return self.has_tvar(t.k) or self.has_tvar(t.v)
        if isinstance(t, (NullableTy, RefTy)):
            return self.has_tvar(t.inner)
        if isinstance(t, ResultTy):
            return self.has_tvar(t.ok) or self.has_tvar(t.err)
        if isinstance(t, FnTy):
            return any(self.has_tvar(p) for p in t.params) or self.has_tvar(t.ret)
        if isinstance(t, ClassTy):
            return any(self.has_tvar(a) for a in t.args)
        if isinstance(t, ConcTy):
            return self.has_tvar(t.inner)
        return False

    def match_args(self, args, params, loc, what):
        """Map call arguments to parameters. Returns list[Arg|None] aligned to params."""
        slots = [None] * len(params)
        pos = 0
        named_seen = False
        extra_varargs = []
        for a in args:
            if a.name is not None:
                named_seen = True
                idx = next((i for i, p in enumerate(params) if p.name == a.name), None)
                if idx is None:
                    self.err(f"{what} has no parameter named '{a.name}'", a.value.loc)
                    continue
                if slots[idx] is not None:
                    self.err(f"parameter '{a.name}' is given twice", a.value.loc)
                slots[idx] = a
            else:
                if named_seen:
                    self.err("positional arguments must come before named ones", a.value.loc)
                if pos < len(params) and params[pos].vararg:
                    extra_varargs.append(a)
                    continue
                if pos >= len(params):
                    self.err(f"too many arguments for {what} (expected {len(params)})", a.value.loc)
                    continue
                slots[pos] = a
                pos += 1
        for i, p in enumerate(params):
            if p.vararg:
                slots[i] = ("vararg", extra_varargs)
            elif slots[i] is None and p.default is None:
                self.err(f"missing argument '{p.name}' for {what}", loc)
        return slots

    def check_args(self, args, params, loc, what, subst=None):
        subst = {} if subst is None else subst
        slots = self.match_args(args, params, loc, what)
        # first pass: non-lambda args to bind type variables
        order = sorted(range(len(params)), key=lambda i: isinstance(slots[i], A.Arg) and isinstance(slots[i].value, A.Lambda))
        for i in order:
            p = params[i]
            a = slots[i]
            if a is None:
                continue
            if isinstance(a, tuple):
                for va in a[1]:
                    et = self.subst(p.ty.elem, subst)
                    self.check_expr(va.value, et if not self.has_tvar(et) else None)
                    self.unify(p.ty.elem, va.value.ty, subst)
                    self.expect_assignable(va.value, self.subst(p.ty.elem, subst))
                continue
            pt = self.subst(p.ty, subst)
            exp = pt if not self.has_tvar(pt) else (pt if isinstance(pt, (FnTy, ArrayTy)) else None)
            if isinstance(exp, FnTy) and self.has_tvar(exp):
                full_ret = self.subst(exp.ret, subst)
                exp = FnTy([self.subst(x, subst) for x in exp.params], None if self.has_tvar(exp.ret) else exp.ret)
                if exp.ret is None and isinstance(full_ret, ResultTy) and isinstance(a.value, A.Lambda):
                    a.value.try_result = full_ret      # `?` may be used inside: the lambda returns a Result
            if isinstance(pt, RefTy):
                exp_inner = self.subst(pt.inner, subst)
                at = self.check_expr(a.value, None if self.has_tvar(exp_inner) else exp_inner)
                if a.ref is None:
                    if isinstance(at, RefTy):
                        pass   # passing along a borrow
                    elif is_cheap(pt.inner) or (getattr(self, "_native_call", False) and not pt.mut):
                        a.auto_ref = True
                    else:
                        self.err(f"parameter '{p.name}' borrows its argument; write `{'mut ref' if pt.mut else 'ref'} {self.short(a.value)}`",
                                 a.value.loc)
                        continue
                elif a.ref == "ref" and pt.mut:
                    self.err(f"parameter '{p.name}' needs `mut ref`", a.value.loc)
                    continue
                if a.ref == "mut":
                    self.check_mutable_arg(a.value)
                self.unify(pt, at, subst)
                inner = self.subst(pt.inner, subst)
                if not self.assignable(strip_ref(at), inner) and not (isinstance(at, RefTy) and self.assignable(at.inner, inner)):
                    self.err(f"expected {inner} but found {strip_ref(at)}", a.value.loc)
                elif pt.mut and isinstance(strip_ref(at), (ListTy, ClassTy)) and strip_ref(at).key() != inner.key() \
                        and inner is not ERROR and strip_ref(at) is not ERROR and not isinstance(inner, TVar):
                    self.err(f"a `mut ref {strip_ref(at)}` can't be lent as `mut ref {inner}`", a.value.loc,
                             hint=f"the function could put any {getattr(inner, 'elem', inner)} into it; "
                                  "pass a list of exactly that type")
                continue
            if a.ref is not None:
                self.err(f"parameter '{p.name}' takes ownership; remove `{a.ref}`", a.value.loc)
            if isinstance(pt, FnTy) and pt.pos in ("impl", "dyn"):
                self.closure_ok(a.value)
                if isinstance(a.value, A.Lambda):
                    a.value.as_closure = True
            at = self.check_expr(a.value, exp)
            self.unify(p.ty, at, subst)
            self.expect_assignable(a.value, self.subst(p.ty, subst))

    def short(self, e):
        if isinstance(e, A.Name):
            return e.name
        return "<value>"

    def check_mutable_arg(self, e):
        e.nova_write = True
        root = e
        while isinstance(root, (A.Member, A.Index)):
            root = root.obj
        if isinstance(root, A.Name) and getattr(root, "var", None) is not None:
            v = root.var
            if isinstance(v.ty, RefTy) and not v.ty.mut:
                self.err(f"'{v.name}' is borrowed read-only and can't be lent as `mut ref`", e.loc)

    def resolve_args(self, args, params, subst):
        slots = self.match_args_quiet(args, params)
        out = []
        for p, a in zip(params, slots):
            pt = self.subst(p.ty, subst)
            if isinstance(a, tuple):
                out.append(("vararg", [x.value for x in a[1]], pt))
            elif a is None:
                out.append(("default", p.default, pt))
            else:
                if getattr(self, "_native_call", False) and isinstance(p.ty, RefTy) and isinstance(p.ty.inner, TVar):
                    a.generic_ref = True     # a native `ref T` takes the value as stored (an open class stays boxed)
                out.append(("arg", a, pt))
        return out

    def match_args_quiet(self, args, params):
        saved = self.errors
        self.errors = []
        try:
            return self.match_args(args, params, None, "")
        finally:
            self.errors = saved

    def check_positional(self, e, ptys):
        if len(e.args) != len(ptys):
            self.err(f"expected {len(ptys)} argument(s) but got {len(e.args)}", e.loc)
        for a, pt in zip(e.args, ptys):
            self.check_expr(a.value, pt)
            self.expect_assignable(a.value, pt)
        for a in e.args[len(ptys):]:
            self.check_expr(a.value)

    # ------------------------------------------------------------ builtins
    def builtin_call(self, e, name, expected):
        e.kind = "builtin"
        e.builtin = name
        args = e.args
        for a in args:
            if a.name is not None and name != "asm":
                self.err(f"{name}() doesn't take named arguments", a.value.loc)

        def arg(i, exp=None):
            t = self.check_expr(args[i].value, exp)
            return t

        def nargs(*ns):
            if len(args) not in ns:
                self.err(f"{name}() takes {' or '.join(map(str, ns))} argument(s)", e.loc)
                for a in args:
                    if getattr(a.value, "ty", None) is None:
                        self.check_expr(a.value)
                return False
            return True

        if name in ("println", "print"):
            if not nargs(0, 1) if name == "println" else not nargs(1):
                return UNIT
            if args:
                t = arg(0)
                if t is UNIT:
                    self.err("this expression has no value (Unit)", args[0].value.loc)
                if isinstance(strip_ref(t), FnTy):
                    self.err("a function can't be printed", args[0].value.loc)
            return UNIT
        if name == "readLine":
            nargs(0)
            return NullableTy(STRING)
        if name in ("Ok", "Err"):
            if not nargs(1):
                return ERROR
            et = strip_ref(expected)
            if isinstance(et, ResultTy):
                inner = et.ok if name == "Ok" else et.err
                arg(0, inner)
                self.expect_assignable(args[0].value, inner)
                return et
            t = strip_ref(arg(0))
            return ResultTy(t, NOTHING) if name == "Ok" else ResultTy(NOTHING, t)
        if name in ("maxOf", "minOf"):
            if not nargs(2):
                return ERROR
            a = strip_ref(arg(0))
            b = strip_ref(arg(1, a))
            if a != b or a not in (INT, FLOAT):
                if ERROR not in (a, b):
                    self.err(f"{name}() needs two Ints or two Floats", e.loc)
                return ERROR
            return a
        if name == "abs":
            if not nargs(1):
                return ERROR
            t = strip_ref(arg(0))
            if t not in (INT, FLOAT, ERROR):
                self.err("abs() needs a number", e.loc)
            return t
        if name in ("sqrt", "floor", "ceil"):
            if not nargs(1):
                return ERROR
            arg(0, FLOAT)
            self.expect_type(args[0].value, FLOAT)
            return FLOAT
        if name == "pow":
            if not nargs(2):
                return ERROR
            arg(0, FLOAT)
            arg(1, FLOAT)
            self.expect_type(args[0].value, FLOAT)
            self.expect_type(args[1].value, FLOAT)
            return FLOAT
        if name in ("listOf", "mutableListOf"):
            exp_elem = strip_ref(expected).elem if isinstance(strip_ref(expected), ListTy) else None
            if e.type_args:
                exp_elem = self.rt(e.type_args[0])
            if not args:
                if exp_elem is None:
                    self.err(f"can't infer the element type; write {name}<Int>()", e.loc)
                    return ListTy(ERROR)
                e.elem_ty = exp_elem
                return ListTy(exp_elem)
            t = None
            for a in args:
                at = self.check_expr(a.value, exp_elem)
                if exp_elem is not None:
                    self.expect_assignable(a.value, exp_elem)
                else:
                    t = at if t is None else self.join(t, at, a.value.loc)
            elem = exp_elem if exp_elem is not None else strip_ref(t)
            e.elem_ty = elem
            return ListTy(elem)
        if name == "emptyList" or name == "List":
            et = strip_ref(expected)
            if e.type_args:
                elem = self.rt(e.type_args[0])
            elif isinstance(et, ListTy):
                elem = et.elem
            else:
                self.err("can't infer the element type; write emptyList<Int>()", e.loc)
                elem = ERROR
            e.elem_ty = elem
            return ListTy(elem)
        if name == "Map":
            if len(e.type_args) != 2:
                self.err("write Map<K, V>() with two type arguments", e.loc)
                return ERROR
            k = self.rt(e.type_args[0])
            v = self.rt(e.type_args[1])
            self.check_key_type(k, e.loc, "map keys")
            return MapTy(k, v)
        if name in ("setOf", "mutableSetOf", "hashSetOf", "emptySet", "Set"):
            et = strip_ref(expected)
            exp_elem = et.elem if isinstance(et, SetTy) else None
            if e.type_args:
                exp_elem = self.rt(e.type_args[0])
            if name in ("emptySet", "Set") and args:
                self.err(f"{name}() takes no arguments; use setOf(a, b, ...)", e.loc)
            t = None
            for a in args:
                at = self.check_expr(a.value, exp_elem)
                if exp_elem is not None:
                    self.expect_assignable(a.value, exp_elem)
                else:
                    t = at if t is None else self.join(t, at, a.value.loc)
            elem = exp_elem if exp_elem is not None else (strip_ref(t) if t is not None else None)
            if elem is None:
                self.err(f"can't infer the element type; write {name}<Int>()", e.loc)
                elem = ERROR
            self.check_key_type(elem, e.loc, "set elements")
            e.elem_ty = elem
            return SetTy(elem)
        if name in ("mapOf", "mutableMapOf", "hashMapOf", "emptyMap"):
            et = strip_ref(expected)
            k = et.k if isinstance(et, MapTy) else None
            v = et.v if isinstance(et, MapTy) else None
            if len(e.type_args) == 2:
                k, v = self.rt(e.type_args[0]), self.rt(e.type_args[1])
            if name == "emptyMap" and args:
                self.err("emptyMap() takes no arguments; use mapOf(k to v, ...)", e.loc)
            pair = self.classes.get("Pair")
            for a in args:
                exp = ClassTy(pair, [k, v]) if (k is not None and v is not None) else None
                at = strip_ref(self.check_expr(a.value, exp))
                if not (isinstance(at, ClassTy) and at.info is pair):
                    if at is not ERROR:
                        self.err(f"{name} takes pairs: {name}(\"a\" to 1, \"b\" to 2)", a.value.loc)
                    continue
                ak, av = at.args
                k = ak if k is None else self.join(k, ak, a.value.loc)
                v = av if v is None else self.join(v, av, a.value.loc)
            if k is None or v is None:
                self.err(f"can't infer the key and value types; write {name}<String, Int>()", e.loc)
                k, v = k or ERROR, v or ERROR
            k, v = strip_ref(k), strip_ref(v)
            self.check_key_type(k, e.loc, "map keys")
            e.key_ty, e.val_ty = k, v
            return MapTy(k, v)
        if name == "with":
            if len(args) != 2 or not isinstance(args[1].value, A.Lambda):
                self.err("write with(value) { ... }", e.loc)
                return ERROR
            t = self.check_expr(args[0].value)
            bt = strip_ref(t)
            return self.check_scope_fn(e, "with", args[0].value, bt, args[1].value)
        if name == "StringBuilder":
            if args:
                self.err("StringBuilder() takes no arguments", e.loc)
            return SBUILDER
        if name in ("compareBy", "compareByDescending"):
            self.err(f"{name} is used inside sortedWith(...) / sortWith(...)", e.loc)
            return ERROR
        if name in ("panic", "TODO"):
            if name == "panic":
                if nargs(1):
                    arg(0)
            else:
                nargs(0, 1) and args and arg(0)
            return NOTHING
        if name == "assert":
            if nargs(1, 2):
                arg(0, BOOL)
                self.expect_type(args[0].value, BOOL)
                if len(args) == 2:
                    arg(1)
            return UNIT
        if name == "context":
            if len(args) < 2 or not isinstance(args[-1].value, A.Lambda) or args[-1].value.params:
                self.err("write context(value1, value2) { ... }", e.loc)
                for a in args:
                    self.check_expr(a.value)
                return ERROR
            frame = []
            self.ctx_block_count = getattr(self, "ctx_block_count", 0)
            e.ctx_slots = []
            for a in args[:-1]:
                t = strip_ref(self.check_expr(a.value))
                if t in (UNIT, NOTHING, ERROR) or isinstance(t, NullableTy):
                    if t is not ERROR:
                        self.err(f"a context value can't be {t}", a.value.loc)
                    continue
                self.ctx_block_count += 1
                n = self.ctx_block_count
                frame.append((t, ("block", n)))
                e.ctx_slots.append(n)
            if not hasattr(self, "ctx_frames"):
                self.ctx_frames = []
            self.ctx_frames.append(frame)
            try:
                ft = self.lam_arg_value(args[-1].value, [], None)
            finally:
                self.ctx_frames.pop()
            return ft.ret if isinstance(ft, FnTy) else ERROR
        if name == "flow":
            # flow { emit(x) }: a cold stream; its block runs each time the flow is collected
            if not nargs(1):
                return ERROR
            lam = args[0].value
            if not isinstance(lam, A.Lambda) or lam.params:
                self.err("write flow { ... emit(value) ... }", lam.loc)
                return ERROR
            elem = None
            if e.type_args:
                elem = self.rt(e.type_args[0])
            else:
                xt = strip_ref(expected)
                if isinstance(xt, ClassTy) and xt.info.name == "Flow" and xt.args:
                    elem = xt.args[0]
            if not hasattr(self, "flow_stack"):
                self.flow_stack = []
            frame = {"elem": elem, "emits": []}
            self.flow_stack.append(frame)
            try:
                self.thread_lambda(lam, "flow { }")
            finally:
                self.flow_stack.pop()
            if frame["elem"] is None:
                self.err("this flow never emits, so its element type is unknown", e.loc,
                         hint="emit a value, or give the type: flow<Int> { ... }")
                frame["elem"] = ERROR
            for em in frame["emits"]:
                em.emit_ty = frame["elem"]
            e.flow_elem = frame["elem"]
            info = self.classes.get("Flow")
            return ClassTy(info, [frame["elem"]]) if info else ERROR
        if name == "emit":
            stack = getattr(self, "flow_stack", [])
            if not stack:
                self.err("emit(...) can only be used inside flow { ... }", e.loc)
                return UNIT
            if nargs(1):
                frame = stack[-1]
                t = self.check_expr(args[0].value, frame["elem"])
                if frame["elem"] is None:
                    frame["elem"] = self.widen(strip_ref(t), args[0].value)
                else:
                    self.expect_assignable(args[0].value, frame["elem"])
                frame["emits"].append(e)
            return UNIT
        if name == "seq":
            if not nargs(1):
                return ERROR
            lam = args[0].value
            if not isinstance(lam, A.Lambda) or lam.params:
                self.err("write seq { ... yield value ... }", lam.loc)
                return ERROR
            elem = None
            if e.type_args:
                elem = self.rt(e.type_args[0])
            elif self.is_seq(expected):
                elem = strip_ref(expected).args[0]
            if not hasattr(self, "seq_stack"):
                self.seq_stack = []
            frame = {"elem": elem, "yields": []}
            self.seq_stack.append(frame)
            try:
                self.thread_lambda(lam, "seq { }")
            finally:
                self.seq_stack.pop()
            if frame["elem"] is None:
                self.err("this seq never yields, so its element type is unknown", e.loc,
                         hint="yield a value, or give the type: seq<Int> { ... }")
                frame["elem"] = ERROR
            for y in frame["yields"]:
                y.elem_ty = frame["elem"]
            e.seq_elem = frame["elem"]
            return self.seq_ty(frame["elem"])
        if name in ("spawn", "async"):
            if not nargs(1):
                return ERROR
            what = "spawn { }" if name == "spawn" else "async { }"
            lam = args[0].value
            if not isinstance(lam, A.Lambda):
                self.err(f"{name} needs a lambda: {what}", lam.loc)
                return ERROR
            r = self.thread_lambda(lam, what)
            return ConcTy("Thread" if name == "spawn" else "Task", r)
        if name == "taskScope":
            if not nargs(1):
                return ERROR
            lam = args[0].value
            ft = self.lam_arg_value(lam, [], expected)
            lam.inline_lambda = True
            r = ft.ret
            return strip_ref(r) if isinstance(r, RefTy) and is_cheap(r.inner) else r
        if name == "parFor":
            if not nargs(2):
                return UNIT
            arg(0)
            if strip_ref(args[0].value.ty) is not RANGE:
                self.err("parFor needs a range, e.g. parFor(0 until n) { i -> ... }", args[0].value.loc)
            self.lam_arg_value(args[1].value, [INT], UNIT)
            self.pure_lambda(args[1].value, "parFor")
            return UNIT
        if name in ("sleep", "delay"):
            if nargs(1):
                at = strip_ref(self.check_expr(args[0].value))
                if isinstance(at, ClassTy) and getattr(at.info, "native", None) == "NDuration":
                    e.sleep_duration = True
                else:
                    self.expect_type(args[0].value, INT)
            return UNIT
        if name in ("sizeOf", "alignOf"):
            nargs(0)
            if len(e.type_args) != 1:
                self.err(f"write {name}<Type>()", e.loc)
                return INT
            e.size_ty = self.rt(e.type_args[0])
            return INT
        if name == "nullPtr":
            nargs(0)
            et = strip_ref(expected)
            if e.type_args:
                return PtrTy(self.rt(e.type_args[0]))
            if isinstance(et, PtrTy):
                return et
            self.err("write nullPtr<Type>()", e.loc)
            return ERROR
        if name == "addressOf":
            if not nargs(1):
                return ERROR
            v = args[0].value
            t = self.check_expr(v)
            if not isinstance(v, (A.Name, A.Member, A.Index)) or isinstance(getattr(v, "ty", None), FnTy):
                self.err("addressOf takes a variable or a property, e.g. addressOf(x)", v.loc)
                return ERROR
            self.check_mutable_arg(v)
            root = v
            while isinstance(root, (A.Member, A.Index)):
                root = root.obj
            if isinstance(root, A.Name) and getattr(root, "var", None) is not None and not root.var.mutable \
                    and root.var.kind != "param" and not isinstance(root.var.ty, RefTy):
                self.err(f"'{root.var.name}' is a `val`; take the address of a `var`", v.loc)
            return PtrTy(strip_ref(t))
        if name == "asm":
            # asm("add {r}, {b}", r = inout(total), b = step): Rust-style operands by name.
            # A plain value is an input register; out(x) / inout(x) write a local variable.
            if not args or not isinstance(args[0].value, A.StrLit):
                self.err('write asm("instruction") with a plain string', e.loc)
                return UNIT
            self.need_unsafe("inline assembly", e.loc)
            ops = []
            regs = (INT, FLOAT, BOOL, CHAR) + tuple(CNUMS)
            for a in args[1:]:
                if a.name is None:
                    self.err('asm operands are named: asm("mov {o}, {a}", o = out(x), a = y)', a.value.loc)
                    continue
                v = a.value
                mode = "in"
                if isinstance(v, A.Call) and isinstance(v.callee, A.Name) and v.callee.name in ("out", "inout") \
                        and len(v.args) == 1:
                    mode = v.callee.name
                    v = v.args[0].value
                    if not (isinstance(v, A.Name)):
                        self.err(f"{mode}(...) takes a local variable", v.loc)
                        continue
                    t = strip_ref(self.check_expr(v))
                    var = getattr(v, "var", None)
                    if var is None or var.kind not in ("local",) or not var.mutable or getattr(var, "cell", False):
                        self.err(f"{mode}(...) needs a local `var`", v.loc)
                        continue
                else:
                    t = strip_ref(self.check_expr(v))
                if t not in regs and not isinstance(t, PtrTy) and t is not ERROR:
                    self.err(f"an asm operand must be a number, Bool, Char or Ptr (not {t})", v.loc)
                ops.append((a.name, mode, v))
            e.asm_ops = ops
            return UNIT
        if name == "cpuCount":
            nargs(0)
            return INT
        if name == "AtomicInt":
            if nargs(0, 1) and args:
                arg(0, INT)
                self.expect_type(args[0].value, INT)
            return ATOMIC
        if name == "AtomicBool":
            if nargs(0, 1) and args:
                arg(0, BOOL)
                self.expect_type(args[0].value, BOOL)
            return ABOOL
        if name in ("Rc", "SharedRw"):
            if not nargs(1):
                return ERROR
            et = strip_ref(expected)
            exp = self.rt(e.type_args[0]) if e.type_args else (
                et.inner if isinstance(et, ConcTy) and et.kind == name else None)
            t = arg(0, exp)
            if exp is not None:
                self.expect_assignable(args[0].value, exp)
                inner = exp
            else:
                if isinstance(t, RefTy) and not is_cheap(t.inner):
                    self.err(f"{name}() takes ownership of its value; this one is borrowed (use .copy())", args[0].value.loc)
                inner = strip_ref(t)
            if name == "SharedRw":
                self.check_send(inner, args[0].value.loc, "a SharedRw")
            e.inner_ty = inner
            return ConcTy(name, inner)
        if name == "Weak":
            nargs(0)
            et = strip_ref(expected)
            if e.type_args:
                inner = self.rt(e.type_args[0])
            elif isinstance(et, ConcTy) and et.kind == "Weak":
                inner = et.inner
            elif isinstance(et, NullableTy) and isinstance(et.inner, ConcTy) and et.inner.kind == "Weak":
                inner = et.inner.inner
            else:
                self.err("write Weak<Type>() for an empty weak reference, or rc.weak() to make one", e.loc)
                return ERROR
            e.inner_ty = inner
            return ConcTy("Weak", inner)
        if name == "Shared":
            if not nargs(1):
                return ERROR
            exp = self.rt(e.type_args[0]) if e.type_args else (
                strip_ref(expected).inner if isinstance(strip_ref(expected), ConcTy) else None)
            t = arg(0, exp)
            if exp is not None:
                self.expect_assignable(args[0].value, exp)
                inner = exp
            else:
                if isinstance(t, RefTy) and not is_cheap(t.inner):
                    self.err("Shared() takes ownership of its value; this one is borrowed (use .copy())", args[0].value.loc)
                inner = strip_ref(t)
            self.check_send(inner, args[0].value.loc, "a Shared")
            e.inner_ty = inner
            return ConcTy("Shared", inner)
        if name == "Channel":
            et = strip_ref(expected)
            if e.type_args:
                inner = self.rt(e.type_args[0])
            elif isinstance(et, ConcTy) and et.kind == "Channel":
                inner = et.inner
            else:
                self.err("write Channel<Int>() so the channel knows what it carries", e.loc)
                inner = ERROR
            if nargs(0, 1) and args:
                arg(0, INT)
                self.expect_type(args[0].value, INT)
            self.check_send(inner, e.loc, "a Channel")
            e.inner_ty = inner
            return ConcTy("Channel", inner)
        if name == "select":
            return self.check_select(e)
        if name == "catchPanic":
            # catchPanic { risky() } : Result<T, String> -- Err(message) if it stopped with an error
            if nargs(1):
                lam = args[0].value
                if isinstance(lam, A.Lambda) and not lam.params:
                    lam.implicit_it = False
                    t = self.check_lambda(lam, [], None)
                    lam.ty = t
                    rt = t.ret if isinstance(t, FnTy) else ERROR
                    if rt is NOTHING:
                        rt = UNIT
                    e.catch_ty = rt
                    return ResultTy(rt, STRING)
                self.err("catchPanic needs a block: catchPanic { ... }", e.loc)
            return ERROR
        if name == "Array":
            # Array(4) { i -> i * i }: a fixed-size array made by a function of the index
            if nargs(2):
                sz = args[0].value
                n = None
                if isinstance(sz, A.IntLit):
                    n = sz.value
                elif isinstance(sz, A.Name) and isinstance(self.const_values.get(sz.name), int):
                    n = self.const_values[sz.name]
                elif isinstance(sz, A.Name) and is_const_tvar(self.cur_tvars().get(sz.name)):
                    n = sz.name               # Array(N) { ... } with a const type parameter
                if n is None or (isinstance(n, int) and n < 0):
                    self.err("an Array's size must be a whole number or a `const val`; for a size known only "
                             "while running, use List(n) { ... }", sz.loc)
                    n = 0
                self.check_expr(sz, INT)
                lam = args[1].value
                if not isinstance(lam, A.Lambda):
                    self.err("Array(n) needs a lambda: Array(4) { i -> i * i }", lam.loc)
                    return ERROR
                t = self.check_lambda(lam, [INT], None)
                lam.ty = t
                elem = strip_ref(t.ret) if isinstance(t, FnTy) else ERROR
                e.array_n = n
                e.array_elem = elem
                return ArrayTy(elem, n)
            return ERROR
        if name == "repeat":
            if nargs(2):
                arg(0, INT)
                self.expect_type(args[0].value, INT)
                lam = args[1].value
                if isinstance(lam, A.Lambda):
                    self.check_lambda(lam, [INT], UNIT)
                    lam.ty = FnTy([INT], UNIT)
                else:
                    self.err("repeat() needs a lambda", lam.loc)
            return UNIT
        self.err(f"unknown function '{name}'", e.loc)
        return ERROR

    # ------------------------------------------------------------ concurrency helpers
    def walk(self, node, fn):
        """Call fn on every AST node under node (expressions, statements, blocks)."""
        seen = set()

        def go(n):
            if n is None or id(n) in seen:
                return
            if isinstance(n, list):
                for x in n:
                    go(x)
                return
            if isinstance(n, (A.Node, A.Arg, A.WhenBranch, A.IsPattern, A.Param)):
                seen.add(id(n))
                fn(n)
                for k, v in vars(n).items():
                    if k in ("ty", "var", "field", "fun", "cls", "loc", "this_ty", "obj_ty", "subject_ty",
                             "decl_ty", "var_info", "elem_ty", "smart", "resolved", "enum", "subst",
                             "param_tys", "ret_ty", "safe_inner", "fun_ret", "target_ty", "captures", "key_ty"):
                        continue
                    if isinstance(v, (list, A.Node, A.Arg, A.WhenBranch, A.IsPattern)):
                        go(v)
        go(node)

    def outer_vars(self):
        out = set()
        s = self.scope
        while s:
            for v in s.vars.values():
                out.add(v)
            s = s.parent
        return out

    def thread_lambda(self, lam, what):
        if not hasattr(self, "thread_lambdas"):
            self.thread_lambdas = []
        self.thread_lambdas.append(lam)
        """Check a lambda that runs on another thread (spawn / async)."""
        outer = self.outer_vars()
        ft = self.lam_arg_value(lam, [], None)
        caps = []

        def visit(n):
            if isinstance(n, A.Name) and getattr(n, "kind", None) == "var" and n.var in outer:
                v = n.var
                if v.kind == "global":
                    return
                if isinstance(v.ty, RefTy):
                    self.err(f"'{v.name}' is borrowed, so it can't be used inside {what}; "
                             f"pass an owned value, a copy, or a Shared", n.loc)
                elif v not in caps:
                    caps.append(v)
                    why = self.not_send(v.ty)
                    if why:
                        self.err(f"'{v.name}' can't be used inside {what}, which runs on another thread: {why}",
                                 n.loc, hint=self.send_hint(why))
            elif isinstance(n, A.This) or (isinstance(n, A.Name) and getattr(n, "kind", None) == "field"):
                self.err(f"`this` can't be used inside {what}; copy the values you need into local variables first", n.loc)
        self.walk(lam.body, visit)
        lam.captures = caps
        lam.thread_lambda = True
        r = ft.ret
        if isinstance(r, RefTy):
            if is_cheap(r.inner):
                r = r.inner
            else:
                self.err(f"{what} must return an owned value, not a borrowed one; use .copy()", lam.loc)
                r = r.inner
        return r

    def pure_lambda(self, lam, what):
        """Parallel lambdas may not change variables from outside (that would be a data race)."""
        if not isinstance(lam, A.Lambda):
            return
        inside = set()

        def collect(n):
            if isinstance(n, A.VarDecl) and getattr(n, "var", None) is not None:
                inside.add(n.var)

        self.walk(lam.body, collect)
        reported = set()

        def visit(n):
            if isinstance(n, A.Name) and getattr(n, "kind", None) == "var" and n.var not in inside \
                    and n.var.kind != "global" and n.var not in reported:
                why = self.not_send(n.var.ty)
                if why and n.var.name not in [p.name for p in lam.params]:
                    reported.add(n.var)
                    self.err(f"{what} runs on several threads, so it can't use '{n.var.name}': {why}", n.loc,
                             hint=self.send_hint(why))
            if isinstance(n, A.Assign):
                t = n.target
                while isinstance(t, (A.Member, A.Index)):
                    t = t.obj
                if isinstance(t, A.Name) and getattr(t, "var", None) is not None and t.var not in inside \
                        and t.var.name not in [p.name for p in lam.params]:
                    self.err(f"{what} runs on several threads at once, so it can't change '{t.var.name}'",
                             n.loc, hint="use an AtomicInt or a Shared, or return values and combine them afterwards")
            if isinstance(n, A.Call) and getattr(n, "builtin", None) in ("add", "put", "set", "insert", "removeAt", "clear") \
                    and isinstance(strip_ref(getattr(getattr(n, "recv", None), "ty", None)), (ListTy, MapTy)):
                r = getattr(n, "recv", None)
                while isinstance(r, (A.Member, A.Index)):
                    r = r.obj
                if isinstance(r, A.Name) and getattr(r, "var", None) is not None and r.var not in inside:
                    self.err(f"{what} runs on several threads at once, so it can't change '{r.var.name}'",
                             n.loc, hint="return values and combine them afterwards, or use a Shared")
        self.walk(lam.body, visit)

    def lam_arg_value(self, v, param_tys, ret):
        if isinstance(v, A.Lambda):
            t = self.check_lambda(v, param_tys, ret)
            v.ty = t
            return t
        self.err("expected a lambda { ... }", v.loc)
        return FnTy(param_tys, ERROR)

    def check_select(self, e):
        if len(e.args) != 1 or not isinstance(e.args[0].value, A.Lambda) or e.args[0].value.params:
            self.err("write select { onReceive(channel) { value -> ... }  onTimeout(ms) { ... } }", e.loc)
            return UNIT
        lam = e.args[0].value
        cases = []
        for st in lam.body.stmts:
            c = st.expr if isinstance(st, A.ExprStmt) else None
            if not (isinstance(c, A.Call) and isinstance(c.callee, A.Name) and c.callee.name in ("onReceive", "onTimeout")
                    and len(c.args) == 2 and isinstance(c.args[1].value, A.Lambda)):
                self.err("each line of select must be `onReceive(channel) { value -> ... }` or `onTimeout(ms) { ... }`", st.loc)
                continue
            if c.callee.name == "onReceive":
                ct = strip_ref(self.check_expr(c.args[0].value))
                if not (isinstance(ct, ConcTy) and ct.kind == "Channel"):
                    if ct is not ERROR:
                        self.err(f"onReceive needs a Channel, not {ct}", c.args[0].value.loc)
                    continue
                lb = c.args[1].value
                self.check_lambda(lb, [ct.inner] if (lb.params or lb.implicit_it) else [], UNIT)
                cases.append(("recv", c.args[0].value, lb))
            else:
                self.check_expr(c.args[0].value, INT)
                self.expect_type(c.args[0].value, INT)
                lb = c.args[1].value
                self.check_lambda(lb, [], UNIT)
                cases.append(("timeout", c.args[0].value, lb))
        if sum(1 for k, _, _ in cases if k == "timeout") > 1:
            self.err("select can have only one onTimeout", e.loc)
        e.select_cases = cases
        return UNIT

    def lam_arg(self, e, i, param_tys, ret):
        """Check argument i as a lambda with given parameter types."""
        if i >= len(e.args):
            self.err("missing lambda argument", e.loc)
            return FnTy(param_tys, ret or ERROR)
        v = e.args[i].value
        if isinstance(v, A.Lambda):
            t = self.check_lambda(v, param_tys, ret)
            v.ty = t
            return t
        self.closure_ok(v)
        t = self.check_expr(v, FnTy(param_tys, ret) if ret is not None else None)
        bt = strip_ref(t)
        if not isinstance(bt, FnTy):
            if bt is not ERROR:
                self.err("expected a lambda", v.loc)
            return FnTy(param_tys, ret or ERROR)
        return bt

    def builtin_method(self, e, bt, name, expected):
        """Type a call to a built-in method. Returns None if unknown."""
        args = e.args
        n = len(args)
        e.kind = "builtin_method"
        e.builtin = name

        def want(k):
            if n != k:
                self.err(f"'{name}' takes {k} argument(s)", e.loc)
                for a in args:
                    if getattr(a.value, "ty", None) is None:
                        self.check_expr(a.value)
                return False
            return True

        def arg(i, t):
            self.check_expr(args[i].value, t)
            if t is not None:
                self.expect_assignable(args[i].value, t)

        if name == "toString":
            want(0)
            return STRING
        if name == "asFlow" and n == 0 and isinstance(bt, ListTy) and not isinstance(bt, SetTy):
            info = self.classes.get("Flow")
            return ClassTy(info, [bt.elem]) if info else ERROR
        if name == "asSequence" and n == 0 and (isinstance(bt, ListTy) or bt in (RANGE, STRING)):
            return self.seq_ty(bt.elem if isinstance(bt, ListTy) else (INT if bt is RANGE else CHAR))
        if name == "copy" and n == 0 and bt is not ERROR:
            if isinstance(bt, ClassTy) and is_ref_class(bt.info):
                self.err(f"a {bt} object is shared by everyone who holds it, so it has no copy()", e.loc,
                         hint="create a new object with the values you want")
            if isinstance(bt, ClassTy) and getattr(bt.info, "view_mut", False):
                self.err(f"a {bt} holds a `mut ref` to another object, so it can't be copied", e.loc,
                         hint="only one object at a time may change what it borrows")
            return bt
        if bt is SBUILDER:
            if name in ("append", "appendLine"):
                if n > 1 or (name == "append" and n == 0):
                    self.err(f"{name} takes one value", e.loc)
                for a in args:
                    t = self.check_expr(a.value)
                    if t is UNIT:
                        self.err("this expression has no value (Unit)", a.value.loc)
                self.check_mutable_arg(e.recv)
                return UNIT
            if name == "clear":
                want(0)
                self.check_mutable_arg(e.recv)
                return UNIT
            if name == "toString":
                want(0)
                return STRING
            if name in ("isEmpty", "isNotEmpty"):
                want(0)
                return BOOL
        if isinstance(bt, ListTy) and name in ("sortedWith", "sortWith") and bt is not ERROR:
            return self.check_sorted_with(e, bt, name)
        if name in ("apply", "run") and n == 1 and isinstance(args[0].value, A.Lambda) and bt is not ERROR:
            return self.check_scope_fn(e, name, e.recv, bt, args[0].value)
        if name in ("let", "also", "takeIf") and n == 1 and bt is not ERROR:
            lp = bt if is_cheap(bt) else RefTy(bt)
            if name == "let":
                ft = self.lam_arg(e, 0, [lp], None)
                r = ft.ret
                if isinstance(r, RefTy):
                    if is_cheap(r.inner):
                        r = r.inner
                    else:
                        self.err("`let` must return a new value, not a borrowed one; use .copy()", e.loc)
                return r
            if name == "also":
                self.lam_arg(e, 0, [lp], UNIT)
                if not is_cheap(bt):
                    self.err("`also` on objects isn't supported yet", e.loc)
                return bt
            self.lam_arg(e, 0, [lp], BOOL)
            if not is_cheap(bt):
                self.err("`takeIf` on objects isn't supported yet", e.loc)
            return nullable(bt)
        if isinstance(bt, EnumTy) and name in ("ordinal", "name"):
            want(0)
            return INT if name == "ordinal" else STRING
        if (bt in (INT, FLOAT) or bt in CNUMS) and name in self.NUM_CONV:
            want(0)
            target = self.NUM_CONV[name]
            if bt in (FLOAT, FLOAT32) and target is CHAR:
                self.err("a Float can't become a Char", e.loc)
            e.builtin = "num_conv"
            e.conv_to = target
            return target
        if name in OVERFLOW_OPS and (bt is INT or bt in CINTS):
            # explicit overflow behaviour: wrapping (two's complement), checked (null), saturating
            if want(1):
                arg(0, bt)
            return nullable(bt) if name.startswith("checked") else bt
        if bt in (INT, FLOAT, CHAR):
            if name in ("toFloat", "toDouble"):
                want(0)
                return FLOAT
            if name in ("toInt", "roundToInt"):
                want(0)
                return INT
            if name == "toChar" and bt is INT:
                want(0)
                return CHAR
            if name == "code" and bt is CHAR:
                want(0)
                return INT
            if name in ("isDigit", "isLetter", "isWhitespace", "isUpperCase", "isLowerCase") and bt is CHAR:
                want(0)
                return BOOL
            if name in ("uppercaseChar", "lowercaseChar") and bt is CHAR:
                want(0)
                return CHAR
            if name in ("uppercase", "lowercase") and bt is CHAR:
                want(0)
                return STRING
            if name in ("coerceIn",) and bt in (INT, FLOAT):
                if want(2):
                    arg(0, bt)
                    arg(1, bt)
                return bt
            if name in ("coerceAtLeast", "coerceAtMost", "pow") and bt in (INT, FLOAT):
                if want(1):
                    arg(0, bt if name != "pow" else (FLOAT if bt is FLOAT else INT))
                return bt
            if name in ("abs",) and bt in (INT, FLOAT):
                want(0)
                return bt
            if name in ("sqrt", "floor", "ceil", "round") and bt is FLOAT:
                want(0)
                return FLOAT
        if bt is STRING:
            table = {
                "uppercase": ([], STRING), "lowercase": ([], STRING), "trim": ([], STRING),
                "isEmpty": ([], BOOL), "isNotEmpty": ([], BOOL), "isBlank": ([], BOOL),
                "contains": ([STRING], BOOL), "startsWith": ([STRING], BOOL), "endsWith": ([STRING], BOOL),
                "split": ([STRING], ListTy(STRING)), "substring": ([INT, INT], STRING),
                "toInt": ([], NullableTy(INT)), "toIntOrNull": ([], NullableTy(INT)),
                "toFloat": ([], NullableTy(FLOAT)), "toFloatOrNull": ([], NullableTy(FLOAT)),
                "repeat": ([INT], STRING), "replace": ([STRING, STRING], STRING),
                "reversed": ([], STRING), "lines": ([], ListTy(STRING)), "toList": ([], ListTy(CHAR)),
                "indexOf": ([STRING], INT), "padStart": ([INT], STRING), "padEnd": ([INT], STRING),
                "trimIndent": ([], STRING), "trimMargin": ([], STRING), "trimStart": ([], STRING),
                "trimEnd": ([], STRING), "lastIndexOf": ([STRING], INT), "removePrefix": ([STRING], STRING),
                "removeSuffix": ([STRING], STRING), "capitalize": ([], STRING),
            }
            if name in table:
                ps, r = table[name]
                if name == "substring" and n == 1:
                    ps = [INT]
                if want(len(ps)):
                    for i, p in enumerate(ps):
                        arg(i, p)
                return r
            if name in ("any", "all", "count") and n == 1:
                self.lam_arg(e, 0, [CHAR], BOOL)
                return BOOL if name != "count" else INT
        if isinstance(bt, NullableTy):
            if name == "isNullOrEmpty" and bt.inner is STRING:
                want(0)
                return BOOL
            if name == "orEmpty" and bt.inner is STRING:
                want(0)
                return STRING
        if isinstance(bt, SetTy):
            el = bt.elem
            if name in ("add", "remove", "contains"):
                if want(1):
                    arg(0, el)
                    if name != "contains":
                        self.check_mutable_arg(e.recv)
                e.builtin = "set_" + name
                return BOOL
            if name == "addAll":
                if want(1):
                    t = strip_ref(self.check_expr(args[0].value))
                    if not (isinstance(t, ListTy) and self.assignable(t.elem, el)) and t is not ERROR:
                        self.err(f"addAll needs a List or Set of {el}", args[0].value.loc)
                    self.check_mutable_arg(e.recv)
                e.builtin = "set_addAll"
                return UNIT
            if name in ("union", "intersect", "subtract"):
                if want(1):
                    t = strip_ref(self.check_expr(args[0].value))
                    if not (isinstance(t, ListTy) and self.assignable(t.elem, el)) and t is not ERROR:
                        self.err(f"{name} needs a List or Set of {el}", args[0].value.loc)
                e.builtin = "set_" + name
                return SetTy(el)
            if name in ("toList", "toMutableList"):
                want(0)
                e.builtin = "set_toList"
                return ListTy(el)
            if name in ("toSet", "toMutableSet", "copy"):
                want(0)
                e.builtin = "set_copy"
                return SetTy(el)
            if name == "clear":
                want(0)
                self.check_mutable_arg(e.recv)
                e.builtin = "set_clear"
                return UNIT
            if name in ("add", "addAll", "insert", "removeAt", "removeLast", "set", "sort", "sortBy",
                        "reverse", "shuffle", "first", "last", "indexOf", "lastIndexOf", "removeIf", "subList"):
                self.err(f"Set has no method '{name}'", e.loc)
                return ERROR
        if isinstance(bt, ListTy) and not isinstance(bt, SetTy) and name in ("toSet", "toMutableSet"):
            want(0)
            self.check_key_type(bt.elem, e.loc, "set elements")
            e.builtin = "list_toSet"
            return SetTy(bt.elem)
        if isinstance(bt, ArrayTy) and name in ("add", "addAll", "insert", "removeAt", "remove", "removeLast",
                                                 "removeFirst", "clear", "removeIf", "removeAll", "retainAll"):
            self.err(f"an {bt} has a fixed size, so it can't {name}; use a List for a growing collection", e.loc,
                     hint="convert it with .toList()")
            return ERROR
        if isinstance(bt, ListTy):
            el = bt.elem
            lp = el if is_cheap(el) else RefTy(el)
            if name in ("isEmpty", "isNotEmpty"):
                want(0)
                return BOOL
            if name == "add":
                if want(1):
                    arg(0, el)
                    self.check_mutable_arg(e.recv)
                return UNIT
            if name == "addAll":
                if want(1):
                    arg(0, ListTy(el))
                return UNIT
            if name == "insert":
                if want(2):
                    arg(0, INT)
                    arg(1, el)
                return UNIT
            if name == "removeAt":
                if want(1):
                    arg(0, INT)
                return el
            if name == "removeLast":
                want(0)
                return el
            if name in ("removeIf", "retainAll", "removeAll") and n == 1 and isinstance(args[0].value, A.Lambda):
                self.lam_arg(e, 0, [lp], BOOL)
                self.check_mutable_arg(e.recv)
                e.builtin = "removeIf" if name in ("removeIf", "removeAll") else "retainAll"
                return BOOL
            if name == "clear":
                want(0)
                return UNIT
            if name in ("contains", "indexOf"):
                if want(1):
                    arg(0, el)
                    if not self.satisfies(el, EQUATABLE):
                        self.err(f"'{name}' compares with ==, which {el} doesn't support", e.loc)
                return BOOL if name == "contains" else INT
            if name in ("first", "last"):
                if n == 0:
                    return lp
                self.lam_arg(e, 0, [lp], BOOL)
                e.builtin = name + "_pred"
                return lp
            if name in ("firstOrNull", "lastOrNull") and n == 0:
                return nullable(lp)
            if name in ("lastOrNull", "findLast"):
                self.lam_arg(e, 0, [lp], BOOL)
                e.builtin = "findLast"
                return nullable(lp)
            if name in ("get",):
                if want(1):
                    arg(0, INT)
                return lp
            if name == "getOrNull":
                if want(1):
                    arg(0, INT)
                return nullable(lp)
            if name == "map":
                ft = self.lam_arg(e, 0, [lp], None)
                r = ft.ret
                if isinstance(r, RefTy):
                    if is_cheap(r.inner):
                        r = r.inner
                    else:
                        self.err("map {} must return a new value, not a borrowed one; use .copy()", e.loc)
                if r is UNIT:
                    self.err("the map lambda returns nothing; did you mean forEach?", e.loc)
                return ListTy(r)
            if name in ("mapIndexed",):
                ft = self.lam_arg(e, 0, [INT, lp], None)
                return ListTy(strip_ref(ft.ret))
            if name in ("filter", "filterNot"):
                self.lam_arg(e, 0, [lp], BOOL)
                return ListTy(el)
            r = self.more_list_methods(e, bt, name, n, want, arg)
            if r is not None:
                return r
            if name in ("forEach",):
                self.lam_arg(e, 0, [lp], UNIT)
                return UNIT
            if name in ("forEachIndexed",):
                self.lam_arg(e, 0, [INT, lp], UNIT)
                return UNIT
            if name in ("any", "all", "none"):
                if n == 0 and name in ("any", "none"):
                    return BOOL
                self.lam_arg(e, 0, [lp], BOOL)
                return BOOL
            if name == "count":
                if n == 0:
                    return INT
                self.lam_arg(e, 0, [lp], BOOL)
                return INT
            if name in ("find", "firstOrNull"):
                self.lam_arg(e, 0, [lp], BOOL)
                e.builtin = "find"
                return nullable(lp)
            if name in ("sum",):
                want(0)
                if el not in (INT, FLOAT):
                    self.err("sum() needs a list of numbers", e.loc)
                    return ERROR
                return el
            if name in ("sumOf",):
                ft = self.lam_arg(e, 0, [lp], None)
                r = strip_ref(ft.ret)
                if r not in (INT, FLOAT, ERROR):
                    self.err("sumOf { } must return a number", e.loc)
                return r
            if name in ("max", "min", "maxOrNull", "minOrNull"):
                want(0)
                if not self.satisfies(el, COMPARABLE):
                    self.err(f"{name}() needs a list of numbers or strings", e.loc)
                    return ERROR
                return nullable(el) if name.endswith("OrNull") else el
            if name in ("maxBy", "minBy", "maxByOrNull", "minByOrNull"):
                ft = self.lam_arg(e, 0, [lp], None)
                e.key_ty = strip_ref(ft.ret)
                if e.key_ty not in (INT, FLOAT, STRING, CHAR, ERROR):
                    self.err(f"{name} {{ }} must return a number or string", e.loc)
                return nullable(lp) if name.endswith("OrNull") else lp
            if name in ("sorted", "sortedDescending"):
                want(0)
                if not self.satisfies(el, COMPARABLE):
                    self.err(f"{name}() needs numbers or strings; use sortedBy {{ }}", e.loc)
                return ListTy(el)
            if name in ("sortedBy", "sortedByDescending"):
                ft = self.lam_arg(e, 0, [lp], None)
                e.key_ty = strip_ref(ft.ret)
                if e.key_ty not in (INT, FLOAT, STRING, CHAR, ERROR):
                    self.err(f"{name} {{ }} must return a number or string", e.loc)
                return ListTy(el)
            if name in ("reversed", "distinct", "toList", "copy"):
                want(0)
                return ListTy(el)
            if name == "view" and not isinstance(bt, SetTy):
                # xs.view(from, to): a Slice of xs, no copying; xs can't change while it's in use
                if n > 2:
                    self.err("view takes a start and an end index: xs.view(from, to)", e.loc)
                for i in range(min(n, 2)):
                    arg(i, INT)
                return RefTy(SliceTy(el))
            if name in ("take", "drop", "takeLast", "dropLast"):
                if want(1):
                    arg(0, INT)
                return ListTy(el)
            if name == "joinToString":
                if n == 0:
                    return STRING
                if n == 1 and isinstance(args[0].value, A.Lambda):
                    self.lam_arg(e, 0, [lp], STRING)
                    e.builtin = "joinToString_map"
                    return STRING
                if n == 2:
                    arg(0, STRING)
                    self.lam_arg(e, 1, [lp], STRING)
                    e.builtin = "joinToString_map"
                    return STRING
                arg(0, STRING)
                return STRING
            if name == "withIndex":
                self.err("use `for ((i, x) in list.withIndex())` only directly in a for loop; or forEachIndexed { i, x -> }", e.loc)
                return ERROR
            if name == "groupBy" or name == "associateBy":
                ft = self.lam_arg(e, 0, [lp], None)
                k = strip_ref(ft.ret)
                if not is_cheap(k):
                    self.err("grouping keys must be simple values", e.loc)
                return MapTy(k, ListTy(el)) if name == "groupBy" else MapTy(k, el)
        if isinstance(bt, MapTy):
            r = self.more_map_methods(e, bt, name, n, want, arg)
            if r is not None:
                return r
            if name in ("containsKey",):
                if want(1):
                    arg(0, bt.k)
                return BOOL
            if name == "get":
                if want(1):
                    arg(0, bt.k)
                return nullable(bt.v)
            if name == "getOrDefault":
                if want(2):
                    arg(0, bt.k)
                    arg(1, bt.v)
                return bt.v
            if name in ("put", "set"):
                if want(2):
                    arg(0, bt.k)
                    arg(1, bt.v)
                return UNIT
            if name == "remove":
                if want(1):
                    arg(0, bt.k)
                return UNIT
            if name in ("isEmpty", "isNotEmpty"):
                want(0)
                return BOOL
            if name == "clear":
                want(0)
                return UNIT
        if bt is ATOMIC:
            if name in ("get", "incrementAndGet", "decrementAndGet"):
                want(0)
                return INT
            if name in ("set",):
                if want(1):
                    arg(0, INT)
                return UNIT
            if name == "add":
                if want(1):
                    arg(0, INT)
                return INT
            if name == "compareAndSet":
                if want(2):
                    arg(0, INT)
                    arg(1, INT)
                return BOOL
        if isinstance(bt, PtrTy):
            t = bt.inner
            if name == "isNull":
                want(0)
                return BOOL
            if name == "address":
                want(0)
                return INT
            if name in ("read", "readVolatile"):
                want(0)
                self.need_unsafe("reading through a pointer", e.loc)
                return t
            if name in ("write", "writeVolatile"):
                if want(1):
                    arg(0, t)
                self.need_unsafe("writing through a pointer", e.loc)
                return UNIT
            if name == "get":
                if want(1):
                    arg(0, INT)
                self.need_unsafe("reading through a pointer", e.loc)
                return t
            if name == "set":
                if want(2):
                    arg(0, INT)
                    arg(1, t)
                self.need_unsafe("writing through a pointer", e.loc)
                return UNIT
            if name == "offset":
                if want(1):
                    arg(0, INT)
                self.need_unsafe("pointer arithmetic", e.loc)
                return bt
            if name == "cast":
                want(0)
                if len(e.type_args) != 1:
                    self.err("write ptr.cast<Type>()", e.loc)
                    return ERROR
                return PtrTy(self.rt(e.type_args[0]))
        if bt is ABOOL:
            if name == "get":
                want(0)
                return BOOL
            if name == "set":
                if want(1):
                    arg(0, BOOL)
                return UNIT
            if name == "getAndSet":
                if want(1):
                    arg(0, BOOL)
                return BOOL
            if name == "compareAndSet":
                if want(2):
                    arg(0, BOOL)
                    arg(1, BOOL)
                return BOOL
        if isinstance(bt, ConcTy) and bt.kind in ("Rc", "SharedRw"):
            inner = bt.inner
            reader = "read"
            writer = "update" if bt.kind == "Rc" else "write"
            if name in (reader, writer):
                ft = self.lam_arg(e, 0, [RefTy(inner, name == writer)], None)
                r = ft.ret
                if isinstance(r, RefTy):
                    if is_cheap(r.inner):
                        r = r.inner
                    else:
                        self.err(f"{name} {{ }} can't return a borrowed value; use .copy()", e.loc)
                e.builtin = "cell_" + ("read" if name == reader else "write")
                return r
            if name == "get":
                want(0)
                return inner
            if name == "set":
                if want(1):
                    arg(0, inner)
                return UNIT
            if bt.kind == "Rc":
                if name == "weak":
                    want(0)
                    return ConcTy("Weak", inner)
                if name == "refCount":
                    want(0)
                    return INT
                if name == "sameAs":
                    if want(1):
                        arg(0, bt)
                    return BOOL
        if isinstance(bt, ConcTy) and bt.kind == "Weak":
            if name == "get":
                want(0)
                return NullableTy(ConcTy("Rc", bt.inner))
            if name == "isAlive":
                want(0)
                return BOOL
        if isinstance(bt, ConcTy):
            inner = bt.inner
            if bt.kind == "Shared":
                if name == "lock":
                    want(0)
                    return RefTy(inner, True)
                if name == "withLock":
                    ft = self.lam_arg(e, 0, [RefTy(inner, True)], None)
                    r = ft.ret
                    if isinstance(r, RefTy):
                        if is_cheap(r.inner):
                            r = r.inner
                        else:
                            self.err("withLock { } can't return a borrowed value; use .copy()", e.loc)
                    return r
                if name == "get":
                    want(0)
                    return inner
                if name == "set":
                    if want(1):
                        arg(0, inner)
                    return UNIT
            if bt.kind == "Channel":
                if name == "send":
                    if want(1):
                        arg(0, inner)
                    return UNIT
                if name in ("receive", "tryReceive"):
                    want(0)
                    return nullable(inner)
                if name == "close":
                    want(0)
                    return UNIT
                if name == "isClosed":
                    want(0)
                    return BOOL
            if bt.kind in ("Thread", "Task"):
                if name in ("join", "await"):
                    want(0)
                    return inner
                if name == "isDone":
                    want(0)
                    return BOOL
        if isinstance(bt, ListTy) and isinstance(bt.elem, ConcTy) and bt.elem.kind in ("Task", "Thread") and name in ("awaitAll", "joinAll"):
            want(0)
            return ListTy(bt.elem.inner)
        if isinstance(bt, ListTy) and name in ("parMap", "parForEach", "parFilter"):
            self.check_send(bt.elem, e.loc, f"{name} (it runs on several threads)")
            el = bt.elem
            lp = el if is_cheap(el) else RefTy(el)
            if name == "parMap":
                ft = self.lam_arg(e, 0, [lp], None)
                self.pure_lambda(e.args[0].value if e.args else None, "parMap { }")
                r = ft.ret
                if isinstance(r, RefTy):
                    if is_cheap(r.inner):
                        r = r.inner
                    else:
                        self.err("parMap { } must return a new value, not a borrowed one; use .copy()", e.loc)
                return ListTy(r)
            if name == "parForEach":
                self.lam_arg(e, 0, [lp], UNIT)
                self.pure_lambda(e.args[0].value if e.args else None, "parForEach { }")
                return UNIT
            self.lam_arg(e, 0, [lp], BOOL)
            self.pure_lambda(e.args[0].value if e.args else None, "parFilter { }")
            return ListTy(el)
        if isinstance(bt, ResultTy):
            if name in ("isOk", "isErr"):
                want(0)
                return BOOL
            if name == "getOrNull":
                want(0)
                return nullable(bt.ok)
            if name == "getOrElse":
                if want(1):
                    arg(0, bt.ok)
                return bt.ok
            if name == "errorOrNull":
                want(0)
                return nullable(bt.err)
        if bt is RANGE:
            if name in ("forEach",):
                self.lam_arg(e, 0, [INT], UNIT)
                return UNIT
            if name == "map":
                ft = self.lam_arg(e, 0, [INT], None)
                return ListTy(strip_ref(ft.ret))
            if name == "toList":
                want(0)
                return ListTy(INT)
            if name == "sum":
                want(0)
                return INT
            if name == "filter":
                self.lam_arg(e, 0, [INT], BOOL)
                return ListTy(INT)
            if name == "reversed":
                want(0)
                return RANGE
        e.kind = None
        e.builtin = None
        return None


def check(program):
    return Checker(program).run()
