"""Nova -> Rust code generator.

Inheritance lowering (see design doc):
  * every class is a struct; a subclass embeds its parent as `__base`
  * every open/abstract class X gets a trait `I_X` with accessors `__X()`/`__X_mut()`
    and all methods introduced in X as default methods calling free functions
    `X__m<S: I_X + ?Sized>(this: &S, ...)`, so base code dispatches to overrides
  * a value whose static type is open/abstract/interface is `::std::boxed::Box<dyn Trait>`
  * the root of each hierarchy carries `__as_Q()` downcast methods
"""
from . import ast as A
import re
from .types import *
from .checker import VarInfo

RUST_KEYWORDS = {"as", "async", "await", "box", "const", "crate", "dyn", "enum", "extern", "fn", "impl",
                 "let", "loop", "match", "mod", "move", "pub", "ref", "self", "Self", "static", "struct",
                 "super", "trait", "type", "unsafe", "use", "where", "yield", "macro", "priv", "virtual",
                 "final", "override", "abstract", "become", "do", "gen", "try", "union", "typeof", "unsized",
                 "main", "std", "core", "alloc", "nova_rt", "Str", "Show", "Vec", "Option", "Some", "None",
                 "Ok", "Err", "Result", "Box", "String", "this"}


def _runtime_names():
    import os, re
    names = set()
    src = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "runtime", "src")
    try:
        for fn in os.listdir(src):
            if fn.endswith(".rs"):
                with open(os.path.join(src, fn), encoding="utf-8") as fh:
                    names |= set(re.findall(r"^pub fn ([a-z_0-9]+)", fh.read(), re.M))
    except OSError:
        pass
    return names


RUNTIME_NAMES = _runtime_names() | {"show", "println_show", "print_show"}


def rid(name):
    if name in ("self", "Self", "crate", "super", "main", "std", "core", "alloc", "nova_rt", "Str",
                "Show", "Vec", "Option", "Some", "None", "Ok", "Err", "Result", "Box", "String", "this", "NFn",
                "NMap", "Task", "Shared", "Channel", "AtomicInt", "IntRange") or name in RUNTIME_NAMES:
        return name + "_"
    if name in RUST_KEYWORDS:
        return "r#" + name
    return name


def rust_str(s):
    out = []
    for ch in s:
        if ch == "\\":
            out.append("\\\\")
        elif ch == '"':
            out.append('\\"')
        elif ch == "\n":
            out.append("\\n")
        elif ch == "\t":
            out.append("\\t")
        elif ch == "\r":
            out.append("\\r")
        elif ch == "\0":
            out.append("\\0")
        elif ord(ch) < 32 or ord(ch) == 127:
            out.append("\\u{%x}" % ord(ch))
        else:
            out.append(ch)
    return '"' + "".join(out) + '"'


def rust_char(c):
    if c == "'":
        return "'\\''"
    s = rust_str(c)[1:-1]
    if s == '\\"':
        s = '"'
    return "'" + s + "'"


def fmt_float(v):
    r = repr(float(v))
    if "e" in r or "E" in r:
        return r.replace("e", "e") + ("" if "." in r.split("e")[0] else "")
    if "." not in r and "inf" not in r and "nan" not in r:
        r += ".0"
    return r + "_f64"


ASYNC_IO = {"NTcpConnection": ("readLine", "read", "write", "writeLine", "writeBytes"),
            "NTcpListener": ("accept",)}
ASYNC_STATIC = {("NTcpConnection", "connect")}


WRAP_OPS = {"+": "wrapping_add", "-": "wrapping_sub", "*": "wrapping_mul"}


def m_owner_ref_dyn(e):
    o = getattr(getattr(e, "fun", None), "owner", None)
    return o is not None and getattr(o, "ref_dyn", False)


def has_tvars(t, depth=0):
    """Does the type mention a type parameter anywhere?"""
    if isinstance(t, TVar):
        return True
    if t is None or depth > 20:
        return False
    for attr in ("args", "elem", "k", "v", "inner", "params", "ret", "elems"):
        x = getattr(t, attr, None)
        if isinstance(x, (list, tuple)):
            if any(has_tvars(y, depth + 1) for y in x):
                return True
        elif x is not None and not isinstance(x, (str, int, bool)) and has_tvars(x, depth + 1):
            return True
    return False


class Ctx:
    """Code generation context for one function body."""

    def __init__(self, cls=None, trait_this=False, fn_style=None, ret=None, ctor=False):
        self.cls = cls                    # ClassInfo whose method we're in
        self.trait_this = trait_this      # `this` is a generic S: I_cls (free function)
        self.ret = ret
        self.ctor = ctor
        self.tmp = 0
        self.async_ = False               # directly inside async code: waits give the thread back


BOUNDS = "Clone + Show + Send + Sync + 'static"


class Gen:
    def __init__(self, checker):
        self.c = checker
        self.out = []
        self.ctx = Ctx()
        self.after_class = []
        self.defer_frames = []      # stack of {"kind": "fn"|"block"|"loop", "label", "items"}
        self.lambda_depth = 0

    # ------------------------------------------------------------ helpers
    def tmp(self, base="t"):
        self.ctx.tmp += 1
        return f"__{base}{self.ctx.tmp}"

    def emit(self, line=""):
        self.out.append(line)

    def marker(self, loc):
        if not loc:
            return ""
        files = self.__dict__.setdefault("marker_files", {})
        fid = files.setdefault(loc.file, len(files))
        return f"// @nova:{loc.line}:{loc.col}:{fid}"

    def marker_file_table(self):
        """`// @nova-files: [...]` -- the source path of each marker's file id (for debug builds)."""
        import json, os
        std = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "stdlib")
        mm = getattr(self.c, "modmap", None)
        paths = []
        for label, _ in sorted(self.__dict__.get("marker_files", {}).items(), key=lambda kv: kv[1]):
            path = None
            if label.startswith("<std/") and label.endswith(">"):
                path = os.path.join(std, label[5:-1])
            elif mm is not None and label in getattr(mm, "file_module", {}):
                path = mm.file_module[label].path
            elif getattr(self.c, "root_path", None) and not label.startswith("<"):
                cand = os.path.join(os.path.dirname(self.c.root_path), label)
                path = cand if os.path.isfile(cand) else None
            paths.append(path)
        return "// @nova-files: " + json.dumps(paths)

    def trait_name(self, info):
        return info.name if info.is_interface else f"I_{info.name}"

    def targs(self, args):
        return "<" + ", ".join(self.rty(a) for a in args) + ">" if args else ""

    def trait_ref(self, t):
        """`I_Base<i64>` / `Repo<User>` for a class or interface type."""
        return self.trait_name(t.info) + self.targs(t.args)

    def own_targs(self, info):
        """`<T, U>` of a generic class itself (or '')."""
        return "<" + ", ".join(tv.name for tv in info.tparams) + ">" if info.tparams else ""

    def view(self, k, a):
        """Ancestor a's type as seen from class k (its type arguments in k's own type parameters)."""
        return self.c.view(k.self_ty(), a)

    def turbofish(self, owner, k):
        """`::<i64, _>` for calling owner__m from class k (owner's type args, then S)."""
        if not owner.tparams:
            return ""
        return "::<" + ", ".join([self.rty(a) for a in self.view(k, owner).args] + ["_"]) + ">"

    def rty(self, t, pos="storage"):
        """Rust type for a Nova type. pos: storage | param | ret."""
        r = self.rty_(t, pos)
        if isinstance(t, ClassTy) and t.args and getattr(t.info, "reflect", False) and t.info.tparams \
                and not has_tvars(t) and self.c.json_codable(t):
            self.__dict__.setdefault("reflect_insts", set()).add(self.rty_unboxed(t) if t.info.boxed else r)
        return r

    def rty_(self, t, pos="storage"):
        if t is None:
            return "()"
        if isinstance(t, RefTy):
            it = t.inner
            if isinstance(it, ClassTy) and (it.info.polymorphic or it.info.boxed):
                # borrow the object itself, not its box: &dyn Trait / &Name
                inner = f"dyn {self.trait_ref(it)}" if it.info.polymorphic else self.rty_unboxed(it)
            else:
                inner = self.rty(it, "storage")
            return f"&mut {inner}" if t.mut else f"&{inner}"
        if t is INT:
            return "i64"
        if t is FLOAT:
            return "f64"
        if t is BOOL:
            return "bool"
        if t is CHAR:
            return "char"
        if t is STRING:
            return "Str"
        if t in (UNIT, ERROR):
            return "()"
        if t is NOTHING:
            return "()" if pos != "ret" else "!"
        if t is NULL:
            return "Option<()>"
        if t is RANGE:
            return "IntRange"
        if t is ABOOL:
            return "NAtomicBool"
        if t in CNUMS:
            return CNUMS[t]
        if t is CSTR:
            return "*const ::std::ffi::c_char"
        if isinstance(t, PtrTy):
            return f"NPtr<{self.rty(t.inner)}>"
        if t is ATOMIC:
            return "AtomicInt"
        if isinstance(t, ConcTy):
            k = {"Task": "Task", "Thread": "Task", "Rc": "NRc", "Weak": "NWeak"}.get(t.kind, t.kind)
            return f"{k}<{self.rty(t.inner)}>"
        if isinstance(t, ClassTy) and getattr(t.info, "native", None):
            if t.args:
                return f"{t.info.native}<{', '.join(self.rty(a) for a in t.args)}>"
            return t.info.native
        if isinstance(t, ClassTy):
            info = t.info
            if info.polymorphic:
                return f"::std::boxed::Box<dyn {self.trait_ref(t)}>"
            name = info.name
            if t.args:
                name += "<" + ", ".join(self.rty(a) for a in t.args) + ">"
            return f"::std::boxed::Box<{name}>" if info.boxed else name
        if isinstance(t, (EnumTy, UnionTy)):
            return t.info.name
        if t is SBUILDER:
            return "NStrBuf"
        if t is ANY:
            return "NAny"
        if isinstance(t, SetTy):
            return f"NSet<{self.rty(t.elem)}>"
        if isinstance(t, SliceTy):
            return f"[{self.rty(t.elem)}]"
        if isinstance(t, ArrayTy):
            return f"[{self.rty(t.elem)}; {t.n}]"
        if isinstance(t, ListTy):
            return f"Vec<{self.rty(t.elem)}>"
        if isinstance(t, MapTy):
            return f"NMap<{self.rty(t.k)}, {self.rty(t.v)}>"
        if isinstance(t, NullableTy):
            if isinstance(t.inner, RefTy):
                return f"Option<{self.rty(t.inner)}>"
            return f"Option<{self.rty(t.inner)}>"
        if isinstance(t, ResultTy):
            return f"Result<{self.rty(t.ok)}, {self.rty(t.err)}>"
        if isinstance(t, TVar):
            return t.name
        if isinstance(t, ConstVal):
            return str(t.n)
        if isinstance(t, FnTy):
            ps = ", ".join(self.rty(p) for p in t.params)
            r = "" if t.ret in (UNIT, None, NOTHING, ERROR) else f" -> {self.rty(t.ret)}"
            if pos == "param":
                return f"impl FnMut({ps}){r}"
            if pos == "dynparam":
                return f"&mut dyn FnMut({ps}){r}"
            return f"NFn<dyn Fn({ps}){r} + Send + Sync>"
        return "()"

    # ------------------------------------------------------------ program
    def generate(self):
        c = self.c
        self.emit("// Generated by the Nova compiler. Do not edit.")
        self.emit("#![allow(unused, non_snake_case, non_camel_case_types, non_upper_case_globals, unused_mut, "
                  "unreachable_code, dead_code, unused_parens, unused_variables, unused_braces, "
                  "unreachable_patterns, redundant_semicolons, irrefutable_let_patterns, unused_assignments, "
                  "arithmetic_overflow, unconditional_panic, unused_unsafe, irrefutable_let_patterns)]")
        self.emit("use nova_rt::*;")
        self.emit()
        for e in c.enums.values():
            self.gen_enum(e)
        for u in c.unions.values():
            self.gen_union(u)
        self.gen_novaobj()
        for info in c.classes.values():
            if info.is_interface:
                self.gen_interface(info)
        for info in c.classes.values():
            feat = getattr(info, "feature", None)
            if feat and feat not in c.used_features:
                continue        # an optional runtime feature (e.g. sqlite) this program doesn't use
            if not info.is_interface:
                self.gen_class(info)
        for name, d in c.topvals.items():
            self.gen_topval(d)
        self.gen_ffi()
        for d in c.prog.decls:
            if isinstance(d, A.FunDecl) and not getattr(d.info, "is_extern", False) \
                    and getattr(d.info, "native", None) is None:
                self.gen_fun(d.info)
        for f in c.local_fun_list:
            self.gen_fun(f)
        self.gen_exports()
        for info in c.classes.values():
            if getattr(info, "deinit", None) is not None and is_ref_class(info):
                # runs when the last handle goes away; `this` is the object's state
                gp, ga = self.gparams(info), self.gparams(info, False)
                self.emit(f"impl{gp} Drop for {info.name}__In{ga} {{")
                self.emit("    fn drop(&mut self) {")
                self.emit("        nova_rt::run_deinit(move || {")
                self.emit("            let this = &*self;")
                ctx = Ctx(cls=info, ret=UNIT)
                ctx.ref_deinit = True
                self.gen_body(info.deinit, ctx, indent=3)
                self.emit("        });")
                self.emit("    }")
                self.emit("}")
            elif getattr(info, "deinit", None) is not None:
                gp, ga = self.gparams(info), self.gparams(info, False)
                self.emit(f"impl{gp} Drop for {info.name}{ga} {{")
                self.emit("    fn drop(&mut self) {")
                self.emit("        nova_rt::run_deinit(move || {")
                self.emit("            let this = self;")
                self.gen_body(info.deinit, Ctx(cls=info, ret=UNIT), indent=3)
                self.emit("        });")
                self.emit("    }")
                self.emit("}")
        for line in self.after_class:
            self.emit(line)
        from . import reflectgen
        reflectgen.generate(self)
        self.emit(self.marker_file_table())
        return "\n".join(self.out) + "\n"

    def gen_enum(self, e):
        self.emit("#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, PartialOrd, Ord)]")
        self.emit(f"pub enum {e.name} {{ {', '.join(e.cases)} }}")
        self.emit(f"impl Show for {e.name} {{ fn show(&self) -> String {{ match self {{ "
                  + " ".join(f'{e.name}::{c} => "{c}".to_string(),' for c in e.cases) + " } } }")
        self.emit(f"impl {e.name} {{")
        self.emit(f"    pub fn name(&self) -> Str {{ Str::from(self.show()) }}")
        self.emit(f"    pub fn ordinal(&self) -> i64 {{ *self as i64 }}")
        self.emit(f"    pub fn __entries() -> Vec<{e.name}> {{ vec![{', '.join(f'{e.name}::{c}' for c in e.cases)}] }}")
        self.emit(f"    pub fn __value_of(s: &Str) -> Option<{e.name}> {{ match s.as_str() {{ "
                  + " ".join(f'"{c}" => Some({e.name}::{c}),' for c in e.cases) + " _ => None } }")
        resolved = getattr(e.decl, "case_resolved", {})
        saved = self.ctx
        self.ctx = Ctx()
        for i, (fname, p) in enumerate(e.fields.items()):
            arms = []
            for c in e.cases:
                kind, a, pt = resolved[c][i]
                if kind == "default":
                    code = self.coerce(self.gen(a), a.ty, pt)
                else:
                    code = self.coerce(self.gen(a.value), a.value.ty, pt)
                arms.append(f"{e.name}::{c} => {code},")
            self.emit(f"    pub fn {rid(fname)}(&self) -> {self.rty(p.ty)} {{ match self {{ {' '.join(arms)} }} }}")
        self.ctx = saved
        for m in e.methods.values():
            g, ps, r = self.method_sig(m, "&self")
            self.emit(f"    pub fn {rid(m.name)}{g}({ps}){r} {{")
            self.emit("        let this = self;")
            self.gen_body(m, Ctx(ret=m.ret), indent=2)
            self.emit("    }")
        self.emit("}")
        self.emit()

    def gen_union(self, u):
        variants = [(u.variant_name(m), m) for m in u.members]
        eq = all(is_copy(m) or m is STRING or (isinstance(m, ClassTy) and m.info.is_data) for m in u.members)
        self.emit("#[derive(Clone" + (", PartialEq" if eq else "") + ")]")
        self.emit(f"pub enum {u.name} {{ " + ", ".join(f"{n}({self.rty(m)})" for n, m in variants) + " }")
        self.emit(f"impl Show for {u.name} {{ fn show(&self) -> String {{ match self {{ "
                  + " ".join(f"{u.name}::{n}(v) => v.show()," for n, _ in variants) + " } } }")
        self.emit()

    # ------------------------------------------------------------ classes
    def gp_decl(self, tv):
        """One generic parameter declaration: `T: Clone + ...` or `const N: usize`."""
        if tv.bound is CONST_INT:
            return f"const {tv.name}: usize"
        return f"{tv.name}: {self.bound_of(tv)}"

    def bound_of(self, tv):
        """Rust bounds for a Nova type parameter."""
        extra = ""
        b = tv.bound
        if b is COMPARABLE:
            extra = " + PartialOrd"
        elif b is REFLECTABLE:
            extra = " + NReflectType"
        elif b is JSONABLE:
            extra = " + NJsonCodec"
        elif b is EQUATABLE:
            extra = " + PartialEq"
        elif isinstance(b, ClassTy):
            extra = " + " + self.trait_ref(b)
        return BOUNDS + extra

    def gparams(self, info, bounds=True):
        """`<T: bounds, U: bounds>` for a generic class, or ''. A class holding borrows gets `<'a>`."""
        if getattr(info, "view", False):
            if not info.tparams:
                return "<'a>"
            if bounds:
                return "<'a, " + ", ".join(self.gp_decl(tv) for tv in info.tparams) + ">"
            return "<'a, " + ", ".join(tv.name for tv in info.tparams) + ">"
        if not info.tparams:
            return ""
        if bounds:
            return "<" + ", ".join(self.gp_decl(tv) for tv in info.tparams) + ">"
        return "<" + ", ".join(tv.name for tv in info.tparams) + ">"

    def fields_in_order(self, info):
        return [f for f in info.fields.values() if f.stored]

    def fn_style(self, pt, dyn):
        """How a function-typed parameter is passed: param (impl FnMut), dynparam (&mut dyn FnMut), storage (NFn)."""
        if pt.pos in (None, "stored"):
            return "storage"
        if dyn or pt.pos == "dyn":
            return "dynparam"
        return "param"

    def fname(self, f):
        return getattr(f, "rust_name", None) or rid(f.name)

    def nfn(self, ft, closure):
        return f"NFn::<{self.rty(ft)[4:-1]}>(::std::sync::Arc::new({closure}))"

    def method_sig(self, m: FunInfo, self_kw="&self", this_param=None, generic=None, decl_only=False, subst=None):
        poly = m.owner is not None and m.owner.polymorphic
        params = []
        if this_param:
            params.append(this_param)
        elif self_kw:
            params.append(self_kw)
        mut = "" if decl_only else "mut "
        for p in m.params:
            pt = self.c.subst(p.ty, subst) if subst else p.ty
            if isinstance(pt, FnTy):
                params.append(f"{mut}{rid(p.name)}: {self.rty(pt, self.fn_style(pt, poly))}")
            elif isinstance(pt, RefTy):
                params.append(f"{rid(p.name)}: {self.rty(pt)}")
            else:
                params.append(f"{mut}{rid(p.name)}: {self.rty(pt)}")
        ret = self.c.fun_ret(m, None) if m.ret is None else m.ret
        if subst:
            ret = self.c.subst(ret, subst)
        r = "" if ret in (UNIT, None, ERROR) else f" -> {self.rty(ret, 'ret')}"
        if "async" in m.modifiers and m.owner is not None:
            r = f" -> Task<{self.rty(ret) if ret not in (UNIT, None, ERROR) else '()'}>"    # async method
        g = f"<{generic}>" if generic else ""
        return g, ", ".join(params), r

    def downcast_targets(self):
        """Open/abstract classes and interfaces that `is` / `as?` can test for at runtime."""
        return [q for q in self.c.classes.values() if q.polymorphic and not q.tparams]

    def gen_box_forwarding(self, info):
        """impl J for Box<dyn I> (J = I and its super-interfaces), forwarding every method."""
        if info.tparams:
            return
        boxed = f"::std::boxed::Box<dyn {info.name}>"
        for j in [info] + info.all_interfaces():
            if j.tparams:
                continue
            self.emit(f"impl {j.name} for {boxed} {{")
            self.emit(f"    fn __clone_{j.name}(&self) -> ::std::boxed::Box<dyn {j.name}> {{ ::std::boxed::Box::new(self.clone()) }}")
            for m in j.methods.values():
                g, ps, r = self.method_sig(m, "&mut self" if m.is_mut else "&self", decl_only=True)
                args = ", ".join(rid(p.name) for p in m.params)
                self.emit(f"    fn {rid(m.name)}{g}({ps}){r} {{ (**self).{rid(m.name)}({args}) }}")
            self.emit("}")

    def gen_novaobj(self):
        self.emit("/// Runtime type checks (`is`, `as?`) for every Nova object.")
        self.emit("pub trait NovaObj {")
        self.emit("    fn __any(&self) -> &dyn std::any::Any;")
        self.emit("    fn __any_mut(&mut self) -> &mut dyn std::any::Any;")
        for q in self.downcast_targets():
            self.emit(f"    fn __as_{q.name}(&self) -> Option<&dyn {self.trait_name(q)}> {{ None }}")
        self.emit("}")
        self.emit("impl<T: NovaObj + ?Sized + 'static> NovaObj for ::std::boxed::Box<T> {")
        self.emit("    fn __any(&self) -> &dyn std::any::Any { (**self).__any() }")
        self.emit("    fn __any_mut(&mut self) -> &mut dyn std::any::Any { (**self).__any_mut() }")
        for q in self.downcast_targets():
            self.emit(f"    fn __as_{q.name}(&self) -> Option<&dyn {self.trait_name(q)}> {{ (**self).__as_{q.name}() }}")
        self.emit("}")
        self.emit()

    def view_ty(self, info, t):
        """A property type inside a class that holds borrows: every borrow lives for the class's 'a."""
        code = self.rty(t)
        if getattr(info, "view", False):
            code = re.sub(r"&(?!')", "&'a ", code)
            for c in self.c.classes.values():
                if getattr(c, "view", False):
                    code = re.sub(rf"\b{re.escape(c.name)}<(?!')", f"{c.name}<'a, ", code)
                    code = re.sub(rf"\b{re.escape(c.name)}\b(?!<)", f"{c.name}<'a>", code)
        return code

    def gen_novaobj_impl(self, k):
        if getattr(k, "view", False):
            return       # runtime type checks need 'static values; borrowing classes don't have them
        self.emit(f"impl{self.gparams(k)} NovaObj for {k.name}{self.gparams(k, False)} {{")
        self.emit("    fn __any(&self) -> &dyn std::any::Any { self }")
        self.emit("    fn __any_mut(&mut self) -> &mut dyn std::any::Any { self }")
        if not k.is_abstract:
            for q in self.downcast_targets():
                if k.is_subclass_of(q):
                    self.emit(f"    fn __as_{q.name}(&self) -> Option<&dyn {self.trait_name(q)}> {{ Some(self) }}")
        self.emit("}")

    def gen_interface(self, info):
        supers = [self.trait_ref(t) for t in getattr(info, "iface_tys", [])] + ["Show", "NovaObj", "Send", "Sync"]
        tn = info.name
        ta = self.own_targs(info)
        defaults = []
        self.emit(f"pub trait {tn}{self.gparams(info)}: {' + '.join(supers)} {{")
        self.emit(f"    fn __clone_{tn}(&self) -> ::std::boxed::Box<dyn {tn}{ta}>;")
        for m in info.methods.values():
            g, ps, r = self.method_sig(m, "&mut self" if m.is_mut else "&self", decl_only=m.is_abstract)
            if m.is_abstract:
                self.emit(f"    fn {rid(m.name)}{g}({ps}){r};")
            elif not info.tparams and not m.type_params:
                # the default body lives in a free function, so `super<I>.m()` can still reach it
                names = ", ".join(rid(p.name) for p in m.params)
                self.emit(f"    fn {rid(m.name)}{g}({ps}){r} {{ {tn}__{m.name}(self{', ' if names else ''}{names}) }}")
                defaults.append(m)
            else:
                self.emit(f"    fn {rid(m.name)}{g}({ps}){r} {{")
                self.emit("        let this = self;")
                self.gen_body(m, Ctx(cls=info, trait_this=True, ret=m.ret), indent=2)
                self.emit("    }")
        self.emit("}")
        for m in defaults:
            sref = "&mut S" if m.is_mut else "&S"
            g, ps, r = self.method_sig(m, None, this_param=f"this: {sref}")
            gp = f"<S: {tn} + ?Sized" + (", " + g[1:-1] if g else "") + ">"
            self.emit(f"pub fn {tn}__{m.name}{gp}({ps}){r} {{")
            self.gen_body(m, Ctx(cls=info, trait_this=True, ret=m.ret), indent=1)
            self.emit("}")
        self.emit(f"impl{self.gparams(info)} Clone for ::std::boxed::Box<dyn {tn}{ta}> {{ fn clone(&self) -> Self {{ self.__clone_{tn}() }} }}")
        self.gen_box_forwarding(info)
        self.gen_variance_adapter(info)
        self.emit()

    def gen_class(self, info: ClassInfo):
        if getattr(info, "native", None):
            # standard-library type implemented in the runtime; only its statics live here
            for sname, sm in info.statics.items():
                if isinstance(sm, A.VarDecl):
                    self.gen_static(f"{info.name}__{sname}", sm)
            return
        if is_ref_class(info):
            return self.gen_ref_class(info)
        name = info.name
        derives = "Clone"
        derived = getattr(info, "derives", set())
        user_eq = self.c.user_equals(info)
        eq_class = (info.is_data or "value" in info.modifiers or "Eq" in derived) and self.c.class_eq_ok(info) \
            and user_eq is None
        manual_eq = eq_class and info.base is not None    # compare only its own properties (like Kotlin)
        if user_eq is not None and not info.is_abstract and not info.is_interface:
            # `override fun equals(other: Any?)`: == calls it; hashCode() feeds Hash
            gp, ga = self.gparams(info), self.gparams(info, False)
            pt = user_eq.params[0].ty
            base_pt = strip_ref(pt)
            if base_pt is ANY:
                arg = "NAny::new(o.clone())"
            elif isinstance(base_pt, NullableTy):
                arg = "Some(NAny::new(o.clone()))" if base_pt.inner is ANY else "Some(o.clone())"
            else:
                arg = "o" if isinstance(pt, RefTy) else "o.clone()"
            self.after_class.append(f"impl{gp} PartialEq for {name}{ga} {{ fn eq(&self, o: &Self) -> bool {{ self.equals({arg}) }} }}")
            if self.c.user_hash(info) is not None:
                self.after_class.append(f"impl{gp} Eq for {name}{ga} {{}}")
                self.after_class.append(f"impl{gp} ::std::hash::Hash for {name}{ga} {{ fn hash<H: ::std::hash::Hasher>(&self, h: &mut H) "
                                        f"{{ self.hashCode().hash(h); }} }}")
        if eq_class and not manual_eq:
            derives += ", PartialEq"
        if getattr(info, "value_copy", False):
            derives += ", Copy"
        hashable = eq_class and self.c.class_hashable(info)
        if hashable and not manual_eq:
            derives += ", Eq, Hash"
        if manual_eq:
            own = [rid(p.name) for p in info.ctor_params if p.name in info.fields]
            gp, ga = self.gparams(info), self.gparams(info, False)
            cmp = " && ".join(f"self.{f} == o.{f}" for f in own) or "true"
            self.after_class.append(f"impl{gp} PartialEq for {name}{ga} {{ fn eq(&self, o: &Self) -> bool {{ {cmp} }} }}")
            if hashable:
                hs = " ".join(f"self.{f}.hash(h);" for f in own)
                self.after_class.append(f"impl{gp} Eq for {name}{ga} {{}}")
                self.after_class.append(f"impl{gp} ::std::hash::Hash for {name}{ga} {{ fn hash<H: ::std::hash::Hasher>(&self, h: &mut H) {{ {hs} }} }}")
        # struct
        if any(a[0] == "repr" for a in getattr(info.decl, "annotations", [])):
            self.emit("#[repr(C)]")
        if getattr(info, "view_mut", False):
            # holds a `mut ref`: one holder at a time, so it can't be copied
            derives = ", ".join(d for d in derives.split(", ") if d not in ("Clone", "Copy")) or None
        if derives:
            self.emit(f"#[derive({derives})]")
        sg = self.gparams(info, False)
        if info.tparams and any(tv.bound is CONST_INT for tv in info.tparams) and not getattr(info, "view", False):
            sg = "<" + ", ".join(f"const {tv.name}: usize" if tv.bound is CONST_INT else tv.name for tv in info.tparams) + ">"
        self.emit(f"pub struct {name}{sg} {{")
        if info.base:
            self.emit(f"    pub __base: {self.rty_unboxed(info.base_ty)},")
        for f in self.fields_in_order(info):
            self.emit(f"    pub {rid(f.name)}: {self.view_ty(info, f.ty)},")
        if self.needs_phantom(info):
            # a type parameter no property mentions (e.g. `class Judge<in T>`): mark it used
            self.emit(f"    pub __ph: ::std::marker::PhantomData<fn() -> ({''.join(tv.name + ', ' for tv in info.tparams if tv.bound is not CONST_INT)})>,")
        self.emit("}")
        # trait for open/abstract classes
        if info.polymorphic:
            self.gen_class_trait(info)
        # inherent impl: constructor + final introduced methods
        self.emit(f"impl{self.gparams(info)} {name}{self.gparams(info, False)} {{")
        self.gen_ctor(info)
        self.gen_upcast(info)
        for m in info.methods.values():
            if m.name == "toString":
                continue
            if not info.polymorphic:
                # overrides too: an inherent method avoids ambiguity when two interfaces share a name
                own = [tv for tv in m.type_params if tv.name not in info.tvars]
                gen = ", ".join(self.gp_decl(tv) for tv in own) or None
                kw = "mut self" if m.is_consume else ("&mut self" if m.is_mut else "&self")
                g, ps, r = self.method_sig(m, kw, generic=gen)
                self.emit(f"    pub fn {rid(m.name)}{g}({ps}){r} {{")
                self.emit("        let mut this = self;" if m.is_consume else "        let this = self;")
                self.gen_body(m, Ctx(cls=info, ret=m.ret), indent=2)
                self.emit("    }")
        for sm in info.statics.values():
            if isinstance(sm, FunInfo):
                g, ps, r = self.method_sig(sm, None)
                self.emit(f"    pub fn {rid(sm.name)}{g}({ps}){r} {{")
                self.gen_body(sm, Ctx(ret=sm.ret), indent=2)
                self.emit("    }")
        if "toString" in info.methods and not info.polymorphic:
            m = info.methods["toString"]
            self.emit("    pub fn toString(&self) -> Str {")
            self.emit("        let this = self;")
            self.gen_body(m, Ctx(cls=info, ret=STRING), indent=2)
            self.emit("    }")
        self.emit("}")
        for sname, sm in info.statics.items():
            if isinstance(sm, A.VarDecl):
                self.gen_static(f"{info.name}__{sname}", sm)
        # free functions for methods of polymorphic classes
        if info.polymorphic:
            for m in info.methods.values():
                if m.is_abstract:
                    continue
                tp = f"this: &mut S" if m.is_mut else "this: &S"
                gen = ", ".join([self.gp_decl(tv) for tv in info.tparams] +
                                [f"S: {self.trait_name(info)}{self.own_targs(info)} + ?Sized"])
                g, ps, r = self.method_sig(m, None, this_param=tp, generic=gen)
                self.emit(f"pub fn {name}__{m.name}{g}({ps}){r} {{")
                self.gen_body(m, Ctx(cls=info, trait_this=True, ret=m.ret), indent=1)
                self.emit("}")
        # Show and runtime type checks
        self.gen_show(info)
        self.gen_novaobj_impl(info)
        if self.c.has_compare(info) and not info.is_abstract:
            gp, ta = self.gparams(info), self.own_targs(info)
            if not info.is_data:
                self.emit(f"impl{gp} PartialEq for {info.name}{ta} {{ fn eq(&self, o: &Self) -> bool {{ self.compareTo(o) == 0 }} }}")
            self.emit(f"impl{gp} PartialOrd for {info.name}{ta} {{ fn partial_cmp(&self, o: &Self) -> Option<std::cmp::Ordering> "
                      f"{{ Some(self.compareTo(o).cmp(&0)) }} }}")
        # trait impls for every polymorphic class in the chain
        for a in info.chain():
            if a.polymorphic:
                self.gen_trait_impl(info, a)
        # interface impls
        for itf in info.all_interfaces():
            self.gen_iface_impl(info, itf)
        if info.polymorphic:
            self.gen_variance_adapter(info)
        self.emit()

    def ref_inner(self, obj, info):
        """The shared state behind a ref/shared object handle (a shared object takes its lock)."""
        return f"({obj}).0" if "ref" in info.modifiers else f"({obj}).0.lock()"

    def ref_held(self, t):
        """What a handle of ref/shared object type t points at."""
        inner = self.rty(t)
        inner = inner.replace(t.info.name, t.info.name + "__In", 1)
        return f"NShared<{inner}>" if "shared" in t.info.modifiers else inner

    def weak_of(self, code, t):
        """Option<handle> -> Option<Weak>."""
        return f"{{ let __o: {self.rty(t)} = {code}; __o.map(|__h| ::std::sync::Arc::downgrade(&__h.0)) }}"

    def ref_read(self, code, ft, et, mode, f=None):
        """Reading a ref/shared object's property: a short borrow, so later writes don't clash."""
        if f is not None and getattr(f, "weak", False):
            return f"({{ let __v = ({code}).as_ref().and_then(|__w| __w.upgrade()).map({f.ty.inner.info.name}); __v }})"
        if isinstance(et, RefTy) and not isinstance(ft, RefTy):
            return code if mode == "place" else f"&({code})"
        if mode == "value" or is_cheap(ft):
            return f"({{ let __v = ({code}).clone(); __v }})"
        return code

    # ---------------------------------------------------------------- ref/shared class hierarchies
    def ref_family(self, root):
        return [root] + root.descendants()

    def ref_virtuals(self, root):
        """Methods a subclass can override, by name (the first declaration in the hierarchy)."""
        out = {}
        for c in self.ref_family(root):
            for m in c.methods.values():
                if m.name not in out and (m.is_open or m.is_abstract):
                    out[m.name] = m
        return out

    def ref_dyn_held(self, info):
        t = f"dyn {info.root().name}__Dyn"
        return f"NShared<{t}>" if "shared" in info.modifiers else t

    def ref_dyn_args(self, m):
        return ", ".join(rid(p.name) for p in m.params)

    def gen_ref_dyn_trait(self, root):
        r = root.name
        self.emit(f"pub trait {r}__Dyn: Send + Sync + 'static {{")
        self.emit("    fn __any(&self) -> &dyn ::std::any::Any;")
        self.emit(f"    fn __show(&self, __h: &{r}) -> String;")
        for c in self.ref_family(root):
            self.emit(f"    fn __in_{c.name}(&self) -> &{c.name}__In {{ unreachable!() }}")
            self.emit(f"    fn __is_{c.name}(&self) -> bool {{ false }}")
        for m in self.ref_virtuals(root).values():
            g, ps, ret = self.method_sig(m, None, this_param=f"&self, __h: &{r}", decl_only=True)
            self.emit(f"    fn __v_{m.name}{g}({ps}){ret};")
        self.emit("}")

    def gen_ref_dyn(self, info):
        """One class of a ref/shared hierarchy. A handle is an Arc of the root's trait object; each
        class's state embeds its base class's (`__base`), and open methods dispatch through the trait."""
        name = info.name
        root = info.root()
        r = root.name
        shared = "shared" in info.modifiers
        if info is root:
            self.gen_ref_dyn_trait(root)
        self.emit(f"pub struct {name}__In {{")
        if info.base is not None:
            self.emit(f"    pub __base: {info.base.name}__In,")
        for f in self.fields_in_order(info):
            if getattr(f, "weak", False):
                self.emit(f"    pub {rid(f.name)}: NField<Option<::std::sync::Weak<{self.ref_held(f.ty.inner)}>>>,")
            else:
                self.emit(f"    pub {rid(f.name)}: NField<{self.rty(f.ty)}>,")
        self.emit("}")
        self.emit(f"pub struct {name}(pub ::std::sync::Arc<{self.ref_dyn_held(info)}>);")
        self.emit(f"impl Clone for {name} {{ fn clone(&self) -> Self {{ {name}(self.0.clone()) }} }}")
        self.emit(f"impl PartialEq for {name} {{ fn eq(&self, o: &Self) -> bool {{ ::std::sync::Arc::ptr_eq(&self.0, &o.0) }} }}")
        self.emit(f"impl Eq for {name} {{}}")
        self.emit(f"impl ::std::hash::Hash for {name} {{ fn hash<H: ::std::hash::Hasher>(&self, h: &mut H) "
                  f"{{ (::std::sync::Arc::as_ptr(&self.0) as *const u8 as usize).hash(h); }} }}")
        peek = ".peek()" if shared else ""
        lock = "        let __lk = this.0.lock();" if shared else None
        virt = self.ref_virtuals(root)
        self.emit(f"impl {name} {{")
        self.gen_ref_dyn_ctor(info)
        # the bodies of this class's own methods
        for m in info.methods.values():
            if m.is_abstract or m.decl is None or m.decl.body is None:
                continue
            own = [tv for tv in m.type_params]
            gen = ", ".join(self.gp_decl(tv) for tv in own) or None
            g, ps, ret = self.method_sig(m, None, this_param=f"this: &{name}", generic=gen)
            self.emit(f"    pub fn __impl_{m.name}{g}({ps}){ret} {{")
            if lock:
                self.emit(lock)
            self.gen_body(m, Ctx(cls=info, ret=m.ret if m.name != "toString" else STRING), indent=2)
            self.emit("    }")
        # every method a handle of this type can call
        seen = set()
        for c in info.chain():
            for m in c.methods.values():
                if m.name in seen:
                    continue
                seen.add(m.name)
                own = [tv for tv in m.type_params]
                gen = ", ".join(self.gp_decl(tv) for tv in own) or None
                g, ps, ret = self.method_sig(m, "&self", generic=gen)
                args = self.ref_dyn_args(m)
                if m.name in virt:
                    body = f"self.0{peek}.__v_{m.name}(&{r}(self.0.clone()){', ' if args else ''}{args})"
                else:
                    impl = next((k for k in info.chain() if m.name in k.methods and not k.methods[m.name].is_abstract), None)
                    if impl is None:
                        continue
                    body = f"{impl.name}::__impl_{m.name}(&{impl.name}(self.0.clone()){', ' if args else ''}{args})"
                self.emit(f"    pub fn {rid(m.name)}{g}({ps}){ret} {{ {body} }}")
        for sm in info.statics.values():
            if isinstance(sm, FunInfo):
                g, ps, ret = self.method_sig(sm, None)
                self.emit(f"    pub fn {rid(sm.name)}{g}({ps}){ret} {{")
                self.gen_body(sm, Ctx(ret=sm.ret), indent=2)
                self.emit("    }")
        self.emit("}")
        for sname, sm in info.statics.items():
            if isinstance(sm, A.VarDecl):
                self.gen_static(f"{info.name}__{sname}", sm)
        # the trait for this class's state (concrete classes only)
        if not info.is_abstract:
            self.emit(f"impl {r}__Dyn for {name}__In {{")
            self.emit("    fn __any(&self) -> &dyn ::std::any::Any { self }")
            chain = info.chain()
            for depth, c in enumerate(chain):
                self.emit(f"    fn __in_{c.name}(&self) -> &{c.name}__In {{ &self{'.__base' * depth} }}")
                self.emit(f"    fn __is_{c.name}(&self) -> bool {{ true }}")
            for m in virt.values():
                impl = next((k for k in chain if m.name in k.methods and not k.methods[m.name].is_abstract
                             and k.methods[m.name].decl is not None and k.methods[m.name].decl.body is not None), None)
                g, ps, ret = self.method_sig(m, None, this_param=f"&self, __h: &{r}")
                if impl is None:
                    self.emit(f"    fn __v_{m.name}{g}({ps}){ret} {{ unreachable!(\"abstract method\") }}")
                    continue
                args = self.ref_dyn_args(m)
                self.emit(f"    fn __v_{m.name}{g}({ps}){ret} {{ {impl.name}::__impl_{m.name}(&{impl.name}(__h.0.clone()){', ' if args else ''}{args}) }}")
            short = getattr(info.decl, "short", name)
            ts = next((k for k in chain if "toString" in k.methods and k.methods["toString"].decl is not None
                       and k.methods["toString"].decl.body is not None), None)
            if ts is not None:
                body = f"{ts.name}::__impl_toString(&{ts.name}(__h.0.clone())).as_str().to_string()"
            else:
                stored = []
                for depth, c in reversed(list(enumerate(chain))):
                    for f in c.fields.values():
                        if f.stored and f.ty is not None and f.ctor_param and not getattr(f, "weak", False):
                            stored.append((depth, f))
                parts = [f'"{f.name}=", self{".__base" * d}.{rid(f.name)}.r().show()' for d, f in stored]
                fmt = ", ".join("{}{}" for _ in parts)
                inner = f'format!("{short}({fmt})", {", ".join(parts)})' if parts else f'"{short}()".to_string()'
                body = f'show_object(self as *const Self as *const u8 as usize, "{short}", || {inner})'
            self.emit(f"    fn __show(&self, __h: &{r}) -> String {{ {body} }}")
            self.emit("}")
        self.emit(f"impl Show for {name} {{ fn show(&self) -> String {{ self.0{'.lock()' if shared else ''}.__show(&{r}(self.0.clone())) }} }}")
        self.gen_novaobj_impl(info)
        for itf in info.all_interfaces():
            vi = self.view(info, itf)
            tref = self.trait_ref(vi)
            sub = self.c.inst(info.self_ty(), itf)
            self.emit(f"impl {tref} for {name} {{")
            self.emit(f"    fn __clone_{itf.name}(&self) -> ::std::boxed::Box<dyn {tref}> {{ ::std::boxed::Box::new(self.clone()) }}")
            for m in itf.methods.values():
                if not any(m.name in c.methods for c in info.chain()):
                    continue        # the interface's default
                g, ps, ret = self.method_sig(m, "&mut self" if m.is_mut else "&self", subst=sub)
                self.emit(f"    fn {rid(m.name)}{g}({ps}){ret} {{ {name}::{rid(m.name)}(self{', ' if m.params else ''}{self.ref_dyn_args(m)}) }}")
            self.emit("}")
        self.emit()

    def gen_ref_dyn_ctor(self, info):
        """`__make_in` builds the state (base first) and queues the init blocks; `__make` wraps it
        in a handle and runs them, base class first."""
        name, r = info.name, info.root().name
        d = info.decl
        ps = []
        for p in info.ctor_params:
            ps.append(f"mut {rid(p.name)}: {self.rty(p.ty, 'storage') if isinstance(p.ty, FnTy) else self.rty(p.ty)}")
        names = ", ".join(rid(p.name) for p in info.ctor_params)
        sig = ", ".join(ps + [f"__inits: &mut Vec<::std::boxed::Box<dyn FnOnce(&{r})>>"])
        self.emit(f"    pub fn __make_in({sig}) -> {name}__In {{")
        saved = self.ctx
        self.ctx = Ctx(cls=info, ctor=True)
        self.ctx.ctor_fields = {}
        inits = []
        if info.base is not None:
            args = self.gen_args(d.base_resolved)
            self.emit(f"        let __b = {info.base.name}::__make_in({args}{', ' if args else ''}__inits);")
            inits.append("__base: __b")
        if any(isinstance(m, A.InitBlock) for m in d.members):
            # the init blocks run on the finished object; they get their own copies of the parameters
            caps = " ".join(f"let {rid(p.name)} = {rid(p.name)}.clone();" for p in info.ctor_params)
            self.emit(f"        {{ {caps}")
            self.emit(f"        __inits.push(::std::boxed::Box::new(move |__r: &{r}| {{")
            self.emit(f"            let this = &{name}(__r.0.clone());")
            if "shared" in info.modifiers:
                self.emit("            let __lk = this.0.lock();")
            self.ctx = Ctx(cls=info)
            for m in d.members:
                if isinstance(m, A.InitBlock):
                    self.gen_block_stmts(m.body, 3)
            self.ctx = Ctx(cls=info, ctor=True)
            self.ctx.ctor_fields = {}
            self.emit("        })); }")
        for f in info.fields.values():
            if f.ctor_param:
                inits.append(f"{rid(f.name)}: NField::new({rid(f.name)}.clone())" if not is_copy(f.ty) else
                             f"{rid(f.name)}: NField::new({rid(f.name)})")
        for m in d.members:
            if isinstance(m, A.PropDecl):
                f = info.fields[m.name]
                if not f.stored or m.init is None:
                    continue
                local = f"__f_{m.name}"
                code = self.coerce(self.gen(m.init), m.init.ty, f.ty)
                self.emit(f"        let mut {local}: {self.rty(f.ty)} = {code};")
                self.ctx.ctor_fields[m.name] = local
                if getattr(f, "weak", False):
                    inits.append(f"{rid(f.name)}: NField::new({self.weak_of(local, f.ty)})")
                else:
                    inits.append(f"{rid(f.name)}: NField::new({local})")
        self.emit(f"        {name}__In {{ {', '.join(inits)} }}")
        self.emit("    }")
        self.ctx = saved
        if info.is_abstract:
            return
        sig = ", ".join(ps)
        held = "NShared::new(__s)" if "shared" in info.modifiers else "__s"
        self.emit(f"    pub fn __make({sig}) -> {name} {{")
        self.emit(f"        let mut __inits: Vec<::std::boxed::Box<dyn FnOnce(&{r})>> = Vec::new();")
        self.emit(f"        let __s = {name}::__make_in({names}{', ' if names else ''}&mut __inits);")
        self.emit(f"        let __w = {name}(::std::sync::Arc::new({held}));")
        self.emit(f"        let __r = {r}(__w.0.clone());")
        self.emit("        for __i in __inits { __i(&__r); }")
        self.emit("        __w")
        self.emit("    }")

    def gen_ref_class(self, info):
        """`ref class` / `shared class`: a handle (Arc) to the properties, each in a checked cell."""
        if info.ref_dyn:
            return self.gen_ref_dyn(info)
        name = info.name
        shared = "shared" in info.modifiers
        gp, ga = self.gparams(info), self.gparams(info, False)
        self.emit(f"pub struct {name}__In{ga} {{")
        for f in self.fields_in_order(info):
            if getattr(f, "weak", False):
                self.emit(f"    pub {rid(f.name)}: NField<Option<::std::sync::Weak<{self.ref_held(f.ty.inner)}>>>,")
            else:
                self.emit(f"    pub {rid(f.name)}: NField<{self.rty(f.ty)}>,")
        if self.needs_phantom(info):
            self.emit(f"    pub __ph: ::std::marker::PhantomData<fn() -> ({''.join(tv.name + ', ' for tv in info.tparams)})>,")
        self.emit("}")
        held = f"NShared<{name}__In{ga}>" if shared else f"{name}__In{ga}"
        self.emit(f"pub struct {name}{ga}(pub ::std::sync::Arc<{held}>);")
        self.emit(f"impl{gp} Clone for {name}{ga} {{ fn clone(&self) -> Self {{ {name}(self.0.clone()) }} }}")
        derived = getattr(info, "derives", set())
        st = "self.0.lock()" if shared else "self.0"
        ot = "o.0.lock()" if shared else "o.0"
        own = [f for f in self.fields_in_order(info) if not getattr(f, "weak", False)]
        user_eq = self.c.user_equals(info)
        if user_eq is not None:
            pt = strip_ref(user_eq.params[0].ty)
            arg = "NAny::new(o.clone())" if pt is ANY else ("Some(NAny::new(o.clone()))" if isinstance(pt, NullableTy) and pt.inner is ANY
                                                            else "Some(o.clone())" if isinstance(pt, NullableTy) else "o.clone()")
            self.emit(f"impl{gp} PartialEq for {name}{ga} {{ fn eq(&self, o: &Self) -> bool {{ "
                      f"::std::sync::Arc::ptr_eq(&self.0, &o.0) || self.equals({arg}) }} }}")
        elif "Eq" in derived:
            # @derive(Eq): equal when the properties are (the same object is always equal to itself)
            cmp = " && ".join(f"*{st}.{rid(f.name)}.r() == *{ot}.{rid(f.name)}.r()" for f in own) or "true"
            self.emit(f"impl{gp} PartialEq for {name}{ga} {{ fn eq(&self, o: &Self) -> bool {{ "
                      f"::std::sync::Arc::ptr_eq(&self.0, &o.0) || ({cmp}) }} }}")
        else:
            self.emit(f"impl{gp} PartialEq for {name}{ga} {{ fn eq(&self, o: &Self) -> bool {{ ::std::sync::Arc::ptr_eq(&self.0, &o.0) }} }}")
        self.emit(f"impl{gp} Eq for {name}{ga} {{}}")
        if user_eq is not None and self.c.user_hash(info) is not None:
            hs = "self.hashCode().hash(h);"
        elif "Hash" in derived or (user_eq is None and "Eq" in derived):
            hs = " ".join(f"(*{st}.{rid(f.name)}.r()).hash(h);" for f in own)
        else:
            hs = "(::std::sync::Arc::as_ptr(&self.0) as *const u8 as usize).hash(h);"
        self.emit(f"impl{gp} ::std::hash::Hash for {name}{ga} {{ fn hash<H: ::std::hash::Hasher>(&self, h: &mut H) {{ {hs} }} }}")
        if self.c.has_compare(info):
            self.emit(f"impl{gp} PartialOrd for {name}{ga} {{ fn partial_cmp(&self, o: &Self) -> Option<std::cmp::Ordering> "
                      f"{{ Some(self.compareTo(o.clone()).cmp(&0)) }} }}")
        lock = "        let __lk = self.0.lock();" if shared else None
        self.emit(f"impl{gp} {name}{ga} {{")
        self.gen_ctor(info)
        for m in info.methods.values():
            if m.name == "toString":
                continue
            own = [tv for tv in m.type_params if tv.name not in info.tvars]
            gen = ", ".join(self.gp_decl(tv) for tv in own) or None
            g, ps, r = self.method_sig(m, "&self", generic=gen)
            self.emit(f"    pub fn {rid(m.name)}{g}({ps}){r} {{")
            if lock:
                self.emit(lock)
            self.emit("        let this = self;")
            self.gen_body(m, Ctx(cls=info, ret=m.ret), indent=2)
            self.emit("    }")
        for sm in info.statics.values():
            if isinstance(sm, FunInfo):
                g, ps, r = self.method_sig(sm, None)
                self.emit(f"    pub fn {rid(sm.name)}{g}({ps}){r} {{")
                self.gen_body(sm, Ctx(ret=sm.ret), indent=2)
                self.emit("    }")
        if "toString" in info.methods:
            m = info.methods["toString"]
            self.emit("    pub fn toString(&self) -> Str {")
            if lock:
                self.emit(lock)
            self.emit("        let this = self;")
            self.gen_body(m, Ctx(cls=info, ret=STRING), indent=2)
            self.emit("    }")
        self.emit("}")
        for sname, sm in info.statics.items():
            if isinstance(sm, A.VarDecl):
                self.gen_static(f"{info.name}__{sname}", sm)
        short = getattr(info.decl, "short", name)
        if "toString" in info.methods:
            body = "self.toString().as_str().to_string()"
        else:
            stored = [f for f in info.fields.values() if f.stored and f.ty is not None]
            shown = stored if "Debug" in getattr(info, "derives", set()) else ([f for f in stored if f.ctor_param] or stored)
            st = "self.0.lock()" if shared else "self.0"
            parts = [f'"{f.name}=", {st}.{rid(f.name)}.r().as_ref().and_then(|__w| __w.upgrade()).map({f.ty.inner.info.name}).show()'
                     if getattr(f, "weak", False) else f'"{f.name}=", {st}.{rid(f.name)}.r().show()' for f in shown]
            fmt = ", ".join("{}{}" for _ in parts)
            inner = f'format!("{short}({fmt})", {", ".join(parts)})' if parts else f'"{short}()".to_string()'
            body = f'show_object(::std::sync::Arc::as_ptr(&self.0) as *const u8 as usize, "{short}", || {inner})'
        self.emit(f"impl{gp} Show for {name}{ga} {{ fn show(&self) -> String {{ {body} }} }}")
        self.gen_novaobj_impl(info)
        for itf in info.all_interfaces():
            self.gen_iface_impl(info, itf)
        self.emit()

    def gen_class_trait(self, info):
        tn = self.trait_name(info)
        ta = self.own_targs(info)
        supers = []
        if info.base:
            supers.append(self.trait_ref(info.base_ty))
        supers += [self.trait_ref(t) for t in getattr(info, "iface_tys", [])]
        supers += ["Show", "NovaObj", "Send", "Sync"]
        self.emit(f"pub trait {tn}{self.gparams(info)}: {' + '.join(supers)} {{")
        self.emit(f"    fn __{info.name}(&self) -> &{info.name}{ta};")
        self.emit(f"    fn __{info.name}_mut(&mut self) -> &mut {info.name}{ta};")
        self.emit(f"    fn __clone_{info.name}(&self) -> ::std::boxed::Box<dyn {tn}{ta}>;")
        fish = "::<" + ", ".join([tv.name for tv in info.tparams] + ["Self"]) + ">" if info.tparams else ""
        for m in info.methods.values():
            if m.is_override or m.name == "toString":
                continue
            g, ps, r = self.method_sig(m, "&mut self" if m.is_mut else "&self", decl_only=m.is_abstract)
            if m.is_abstract:
                self.emit(f"    fn {rid(m.name)}{g}({ps}){r};")
            else:
                args = ", ".join(rid(p.name) for p in m.params)
                self.emit(f"    fn {rid(m.name)}{g}({ps}){r} {{ {info.name}__{m.name}{fish}(self{', ' if args else ''}{args}) }}")
        self.emit("}")
        self.emit(f"impl{self.gparams(info)} Clone for ::std::boxed::Box<dyn {tn}{ta}> {{ fn clone(&self) -> Self {{ self.__clone_{info.name}() }} }}")

    def path_to(self, k, a, mut):
        """Rust expression reaching ancestor a's data inside self (of class k)."""
        p = "self"
        c = k
        while c is not a:
            p += ".__base"
            c = c.base
        if p == "self":
            return "self"
        return ("&mut " if mut else "&") + p

    def impl_for(self, k, a, mname):
        """Most-derived implementation of method `mname` (introduced in a) for class k."""
        for c in k.chain():
            if mname in c.methods and not c.methods[mname].is_abstract:
                return c
            if c is a:
                break
        return None

    def forward(self, k, owner, m, subst, indent="    "):
        """Emit `fn m(&self, ..) { owner__m(self, ..) }` or the inline body for final k."""
        g, ps, r = self.method_sig(m, "&mut self" if m.is_mut else "&self", subst=subst)
        impl_m = owner.methods[m.name]
        args = ", ".join(rid(p.name) for p in m.params)
        if owner.polymorphic:
            self.emit(f"{indent}fn {rid(m.name)}{g}({ps}){r} {{ {owner.name}__{m.name}{self.turbofish(owner, k)}(self{', ' if args else ''}{args}) }}")
        else:
            self.emit(f"{indent}fn {rid(m.name)}{g}({ps}){r} {{")
            self.emit(f"{indent}    let this = self;")
            for p_decl, p_impl in zip(m.params, impl_m.params):
                if p_decl.name != p_impl.name:
                    self.emit(f"{indent}    let {rid(p_impl.name)} = {rid(p_decl.name)};")
            self.gen_body(impl_m, Ctx(cls=owner, ret=impl_m.ret), indent=len(indent) // 4 + 1)
            self.emit(f"{indent}}}")

    def gen_trait_impl(self, k: ClassInfo, a: ClassInfo):
        va = self.view(k, a)
        tref = self.trait_ref(va)
        sub = self.c.inst(k.self_ty(), a)
        self.emit(f"impl{self.gparams(k)} {tref} for {k.name}{self.own_targs(k)} {{")
        data = self.rty_unboxed(va)
        self.emit(f"    fn __{a.name}(&self) -> &{data} {{ {self.path_to(k, a, False)} }}")
        self.emit(f"    fn __{a.name}_mut(&mut self) -> &mut {data} {{ {self.path_to(k, a, True)} }}")
        if k.is_abstract:
            self.emit(f"    fn __clone_{a.name}(&self) -> ::std::boxed::Box<dyn {tref}> {{ unreachable!() }}")
        else:
            self.emit(f"    fn __clone_{a.name}(&self) -> ::std::boxed::Box<dyn {tref}> {{ ::std::boxed::Box::new(self.clone()) }}")
        for m in a.methods.values():
            if m.is_override or m.name == "toString":
                continue
            owner = self.impl_for(k, a, m.name)
            if owner is a and not m.is_abstract:
                continue  # trait default
            if owner is None:
                g, ps, r = self.method_sig(m, "&mut self" if m.is_mut else "&self", subst=sub)
                self.emit(f"    fn {rid(m.name)}{g}({ps}){r} {{ unreachable!(\"abstract method\") }}")
                continue
            self.forward(k, owner, m, sub)
        self.emit("}")

    def gen_iface_impl(self, k: ClassInfo, itf: ClassInfo):
        vi = self.view(k, itf)
        tref = self.trait_ref(vi)
        sub = self.c.inst(k.self_ty(), itf)
        self.emit(f"impl{self.gparams(k)} {tref} for {k.name}{self.own_targs(k)} {{")
        if k.is_abstract:
            self.emit(f"    fn __clone_{itf.name}(&self) -> ::std::boxed::Box<dyn {tref}> {{ unreachable!() }}")
        else:
            self.emit(f"    fn __clone_{itf.name}(&self) -> ::std::boxed::Box<dyn {tref}> {{ ::std::boxed::Box::new(self.clone()) }}")
        for m in itf.methods.values():
            owner = None
            for c in k.chain():
                if m.name in c.methods and not c.methods[m.name].is_abstract:
                    owner = c
                    break
            if owner is None:
                if not m.is_abstract:
                    continue  # interface default
                g, ps, r = self.method_sig(m, "&mut self" if m.is_mut else "&self", subst=sub)
                self.emit(f"    fn {rid(m.name)}{g}({ps}){r} {{ unreachable!(\"abstract method\") }}")
                continue
            self.forward(k, owner, m, sub)
        self.emit("}")

    def gen_show(self, info):
        name = info.name
        impl = None
        for c in info.chain():
            if "toString" in c.methods:
                impl = c
                break
        if impl is not None:
            if impl.polymorphic:
                body = f"{impl.name}__toString{self.turbofish(impl, info)}(self).as_str().to_string()"
            else:
                body = "self.toString().as_str().to_string()"
        elif info.is_data or "value" in info.modifiers or "Debug" in getattr(info, "derives", ()):
            debug = not (info.is_data or "value" in info.modifiers)
            parts = [f'"{f.name}=", self.{rid(f.name)}.show()' for f in info.fields.values()
                     if (f.stored and f.ty is not None) if debug or f.ctor_param]
            fmt = ", ".join("{}{}" for _ in parts)
            args = ", ".join(parts)
            body = f'format!("{getattr(info.decl, "short", name)}({fmt})", {args})'
        else:
            body = f'"{getattr(info.decl, "short", name)}".to_string()'
        self.emit(f"impl{self.gparams(info)} Show for {name}{self.gparams(info, False)} {{ fn show(&self) -> String {{ {body} }} }}")

    # ---- `out`/`in` conversions for interfaces and open classes: an adapter object

    def adapter_plan(self, info):
        var = getattr(info.decl, "variance", None) or {}
        if not info.tparams or not any(v in ("in", "out") for v in var.values()) or self.c.adapt_problem(info):
            return None
        src, dst, gens, slots = {}, {}, [], []
        for i, tv in enumerate(info.tparams):
            v = var.get(tv.name)
            if v in ("in", "out"):
                src[tv.name], dst[tv.name] = TVar(f"__S{i}"), TVar(f"__D{i}")
                gens += [f"__S{i}: {self.bound_of(tv)}", f"__D{i}: {self.bound_of(tv)}"]
                slots.append((i, v))
            else:
                src[tv.name] = dst[tv.name] = TVar(f"__P{i}")
                gens.append(f"const __P{i}: usize" if tv.bound is CONST_INT else f"__P{i}: {self.bound_of(tv)}")
        idx = {tv.name: i for i, tv in enumerate(info.tparams)}
        return var, src, dst, gens, slots, idx

    def adapt_conv(self, code, t, fwd, plan, pre):
        """Convert a value of type t (over the class's own type parameters) from the wrapped
        object's types to the adapter's (fwd) or back."""
        var, _src, _dst, _g, _s, idx = plan
        if not any(self.c.mentions(t, n) for n, v in var.items() if v in ("in", "out")):
            return code
        if isinstance(t, TVar):
            return f"({pre}__{'o' if fwd else 'i'}{idx[t.name]})({code})"
        if isinstance(t, NullableTy):
            return f"({code}).map(|__v| {self.adapt_conv('__v', t.inner, fwd, plan, pre)})"
        if isinstance(t, ListTy):
            return f"({code}).into_iter().map(|__v| {self.adapt_conv('__v', t.elem, fwd, plan, pre)}).collect::<Vec<_>>()"
        if isinstance(t, RefTy):
            return f"&{self.adapt_conv(f'(*{code}).clone()', t.inner, fwd, plan, pre)}"
        raise AssertionError(f"adapter can't convert {t}")

    def adapt_copy(self, j, src_expr, sub, plan):
        """A copy of class j's data with its converted type arguments (`out` properties converted)."""
        var = plan[0]
        variant = [n for n, v in var.items() if v in ("in", "out")]
        parts = []
        if j.base is not None:
            bt = self.c.subst(j.base_ty, sub)
            if any(self.c.mentions(bt, n) for n in variant):
                bsub = {tv.name: a for tv, a in zip(bt.info.tparams, bt.args)}
                parts.append(f"__base: {self.adapt_copy(bt.info, f'{src_expr}.__base', bsub, plan)}")
            else:
                parts.append(f"__base: {src_expr}.__base.clone()")
        for f in self.fields_in_order(j):
            ft = self.c.subst(f.ty, sub)
            parts.append(f"{rid(f.name)}: {self.adapt_conv(f'{src_expr}.{rid(f.name)}.clone()', ft, True, plan, '')}")
        if self.needs_phantom(j):
            parts.append("__ph: ::std::marker::PhantomData")
        return f"{j.name} {{ {', '.join(parts)} }}"

    def needs_phantom(self, info):
        if not info.tparams or getattr(info, "view", False):
            return False
        used = list(f.ty for f in self.fields_in_order(info))
        if info.base is not None:
            used.append(info.base_ty)
        return any(not any(self.c.mentions(t, tv.name) for t in used) for tv in info.tparams if tv.bound is not CONST_INT)

    def gen_variance_adapter(self, info):
        """`Source<Cat>` used as `Source<Animal>`: a wrapper that implements Source<Animal> by calling
        the wrapped object and converting results (`out`) and arguments (`in`)."""
        plan = self.adapter_plan(info)
        if plan is None:
            return
        var, src, dst, gens, slots, idx = plan
        an = f"{info.name}__Adapt"
        g = "<" + ", ".join(gens) + ">"
        names = "<" + ", ".join(x.split(":")[0] for x in gens) + ">"
        tn = self.trait_name(info)
        src_args = "<" + ", ".join(src[tv.name].name for tv in info.tparams) + ">"
        dst_args = "<" + ", ".join(dst[tv.name].name for tv in info.tparams) + ">"
        fns = []
        for i, v in slots:
            if v == "out":
                fns.append((f"__o{i}", f"__S{i}", f"__D{i}"))
            else:
                fns.append((f"__i{i}", f"__D{i}", f"__S{i}"))
        self.emit("#[derive(Clone)]")
        self.emit(f"pub struct {an}{g} {{")
        self.emit(f"    pub __inner: ::std::boxed::Box<dyn {tn}{src_args}>,")
        for n, a, b in fns:
            self.emit(f"    pub {n}: ::std::sync::Arc<dyn Fn({a}) -> {b} + Send + Sync>,")
        if not info.is_interface:
            self.emit(f"    pub __d: {info.name}{dst_args},")
        self.emit("}")
        self.emit(f"impl{g} {an}{names} {{")
        ps = ", ".join(f"{n}: impl Fn({a}) -> {b} + Send + Sync + 'static" for n, a, b in fns)
        self.emit(f"    pub fn __new(__inner: ::std::boxed::Box<dyn {tn}{src_args}>, {ps}) -> Self {{")
        for n, a, b in fns:
            self.emit(f"        let {n}: ::std::sync::Arc<dyn Fn({a}) -> {b} + Send + Sync> = ::std::sync::Arc::new({n});")
        fields = ["__inner"] + [n for n, _a, _b in fns]
        if not info.is_interface:
            self.emit(f"        let __d = {self.adapt_copy(info, f'__inner.__{info.name}()', {tv.name: tv for tv in info.tparams}, plan)};")
            fields.append("__d")
        self.emit(f"        {an} {{ {', '.join(fields)} }}")
        self.emit("    }")
        self.emit("}")
        dst_sub_of = lambda sub: {k: self.c.subst(v, dst) for k, v in sub.items()}
        for j, sub in self.c.adapter_traits(info):
            jt = ClassTy(j, [self.c.subst(sub[tv.name], dst) for tv in j.tparams])
            jref = self.trait_ref(jt)
            self.emit(f"impl{g} {jref} for {an}{names} {{")
            cl = j.name if j.is_interface else j.name
            self.emit(f"    fn __clone_{cl}(&self) -> ::std::boxed::Box<dyn {jref}> {{ ::std::boxed::Box::new(self.clone()) }}")
            if not j.is_interface:
                path, c = "self.__d", info
                while c is not j:
                    path += ".__base"
                    c = c.base
                data = self.rty_unboxed(jt)
                self.emit(f"    fn __{j.name}(&self) -> &{data} {{ &{path} }}")
                self.emit(f"    fn __{j.name}_mut(&mut self) -> &mut {data} {{ &mut {path} }}")
            for m in self.c.adapter_methods(j):
                gsig, ps2, r = self.method_sig(m, "&mut self" if m.is_mut else "&self", subst=dst_sub_of(sub), decl_only=True)
                args = []
                for p in m.params:
                    pt = self.c.subst(p.ty, sub)
                    args.append(self.adapt_conv(rid(p.name), pt, False, plan, "self."))
                call = f"self.__inner.{rid(m.name)}({', '.join(args)})"
                ret = self.c.subst(self.c.fun_ret(m, None), sub)
                if ret not in (UNIT, None, ERROR):
                    call = self.adapt_conv(call, ret, True, plan, "self.")
                self.emit(f"    fn {rid(m.name)}{gsig}({ps2}){r} {{ {call} }}")
            self.emit("}")
        self.emit(f"impl{g} Show for {an}{names} {{ fn show(&self) -> String {{ self.__inner.show() }} }}")
        self.emit(f"impl{g} NovaObj for {an}{names} {{")
        self.emit("    fn __any(&self) -> &dyn std::any::Any { self.__inner.__any() }")
        self.emit("    fn __any_mut(&mut self) -> &mut dyn std::any::Any { self.__inner.__any_mut() }")
        for q in self.downcast_targets():
            self.emit(f"    fn __as_{q.name}(&self) -> Option<&dyn {self.trait_name(q)}> {{ self.__inner.__as_{q.name}() }}")
        self.emit("}")

    def adapt_value(self, code, src, dst):
        """Wrap a Box<dyn I<A>> as a Box<dyn I<B>> (I has `out`/`in` type parameters)."""
        info = src.info
        plan = self.adapter_plan(info)
        var = plan[0]
        targs = []
        fns = []
        for tv, a, b in zip(info.tparams, src.args, dst.args):
            v = var.get(tv.name)
            if v in ("in", "out"):
                targs += [self.rty(a), self.rty(b)]
                if v == "out":
                    fns.append(f"|__e: {self.rty(a)}| -> {self.rty(b)} {{ {self.coerce('__e', a, b)} }}")
                else:
                    fns.append(f"|__e: {self.rty(b)}| -> {self.rty(a)} {{ {self.coerce('__e', b, a)} }}")
            else:
                targs.append(self.rty(a))
        an = f"{info.name}__Adapt::<{', '.join(targs)}>"
        return (f"(::std::boxed::Box::new({an}::__new({code}, {', '.join(fns)})) "
                f"as ::std::boxed::Box<dyn {self.trait_ref(dst)}>)")

    def gen_upcast(self, info):
        """`class Box<out T>`: Box<Circle> -> Box<Shape> by converting the T-typed properties."""
        var = getattr(info.decl, "variance", None) or {}
        outs = [tv for tv in info.tparams if var.get(tv.name) == "out"]
        if not outs or info.polymorphic:
            return
        new = {tv.name: f"__U{i}" for i, tv in enumerate(outs)}
        gens = ", ".join(f"{new[tv.name]}: {self.bound_of(tv)}" for tv in outs)
        fns = ", ".join(f"__f{i}: impl Fn({tv.name}) -> {new[tv.name]}" for i, tv in enumerate(outs))
        targs = ", ".join(new.get(tv.name, tv.name) for tv in info.tparams)
        inits = []
        for f in self.fields_in_order(info):
            t = f.ty
            code = f"self.{rid(f.name)}"
            for i, tv in enumerate(outs):
                if isinstance(t, TVar) and t.name == tv.name:
                    code = f"__f{i}({code})"
                elif isinstance(t, NullableTy) and isinstance(t.inner, TVar) and t.inner.name == tv.name:
                    code = f"{code}.map(&__f{i})"
                elif isinstance(t, ListTy) and isinstance(t.elem, TVar) and t.elem.name == tv.name:
                    code = f"{code}.into_iter().map(&__f{i}).collect()"
            inits.append(f"{rid(f.name)}: {code}")
        self.emit(f"    pub fn __upcast<{gens}>(self, {fns}) -> {info.name}<{targs}> {{")
        if self.needs_phantom(info):
            inits.append("__ph: ::std::marker::PhantomData")
        self.emit(f"        {info.name} {{ {', '.join(inits)} }}")
        self.emit("    }")

    def gen_ctor(self, info: ClassInfo):
        name = info.name
        ps = []
        for p in info.ctor_params:
            if isinstance(p.ty, FnTy):
                ps.append(f"mut {rid(p.name)}: {self.rty(p.ty, 'storage')}")
            else:
                ps.append(f"mut {rid(p.name)}: {self.view_ty(info, p.ty)}")
        self.emit(f"    pub fn __make({', '.join(ps)}) -> {name}{self.gparams(info, False)} {{")
        saved = self.ctx
        self.ctx = Ctx(cls=info, ctor=True)
        self.ctx.ctor_fields = {}
        d = info.decl
        lines = []
        inits = []
        if info.base:
            args = self.gen_args(d.base_resolved)
            bt = info.base_ty
            path = bt.info.name + ("::" + self.targs(bt.args) if bt.args else "")
            self.emit(f"        let __b = {path}::__make({args});")
            inits.append("__base: __b")
        for f in info.fields.values():
            if f.ctor_param:
                inits.append(f"{rid(f.name)}: {rid(f.name)}.clone()" if not is_copy(f.ty) and not isinstance(f.ty, RefTy)
                             and self.param_used_later(info, f.name)
                             else f"{rid(f.name)}: {rid(f.name)}")
        # property initializers in order, as locals
        for m in d.members:
            if isinstance(m, A.PropDecl):
                f = info.fields[m.name]
                if not f.stored or m.init is None:
                    continue
                local = f"__f_{m.name}"
                code = self.coerce(self.gen(m.init), m.init.ty, f.ty)
                self.emit(f"        {self.marker(m.loc)}")
                self.emit(f"        let mut {local}: {self.rty(f.ty)} = {code};")
                self.ctx.ctor_fields[m.name] = local
                inits.append(f"{rid(f.name)}: {local}")
        if self.needs_phantom(info):
            inits.append("__ph: ::std::marker::PhantomData")
        has_init = any(isinstance(m, A.InitBlock) for m in d.members)
        if is_ref_class(info):
            cells = []
            for i in inits:
                k, v = i.split(": ", 1)
                f = info.fields.get(k.removeprefix("r#"))
                if k == "__ph":
                    cells.append(i)
                elif f is not None and getattr(f, "weak", False):
                    cells.append(f"{k}: NField::new({self.weak_of(v, f.ty)})")
                else:
                    cells.append(f"{k}: NField::new({v})")
            self.emit(f"        let __s = {name}__In {{ {', '.join(cells)} }};")
            held = "NShared::new(__s)" if "shared" in info.modifiers else "__s"
            self.emit(f"        let __w = {name}(::std::sync::Arc::new({held}));")
            if has_init:
                self.ctx.ctor_fields = {}
                self.emit("        {")
                self.emit("            let this = &__w;")
                if "shared" in info.modifiers:
                    self.emit("            let __lk = this.0.lock();")
                for m in d.members:
                    if isinstance(m, A.InitBlock):
                        self.gen_block_stmts(m.body, 3)
                self.emit("        }")
            self.emit("        __w")
            self.emit("    }")
            self.ctx = saved
            return
        self.emit(f"        let mut __s = {name} {{ {', '.join(inits)} }};")
        if has_init:
            self.ctx.ctor_fields = {}
            self.emit("        {")
            self.emit("            let this = &mut __s;")
            for m in d.members:
                if isinstance(m, A.InitBlock):
                    self.gen_block_stmts(m.body, 3)
            self.emit("        }")
        self.emit("        __s")
        self.emit("    }")
        self.ctx = saved

    def param_used_later(self, info, name):
        # a ctor param stored as a field and also used by initializers needs a clone
        for m in info.decl.members:
            if isinstance(m, (A.PropDecl,)) and m.init is not None:
                return True
            if isinstance(m, A.InitBlock):
                return True
        if info.base:
            return True
        return False

    def gen_topval(self, d: A.VarDecl):
        self.gen_static(rid(d.name), d)

    def gen_static(self, rname, d):
        t = d.decl_ty
        code = self.coerce(self.gen(d.init), d.init.ty, t)
        lock = "nova_rt::NRetryLock" if self.c.kotlin_lib else "std::sync::LazyLock"
        if d.mutable:
            self.emit(f"static {rname}: {lock}<Shared<{self.rty(t)}>> = {lock}::new(|| Shared::new({code}));")
        else:
            self.emit(f"static {rname}: {lock}<{self.rty(t)}> = {lock}::new(|| {code});")

    # ------------------------------------------------------------ functions
    def gen_fun(self, f: FunInfo):
        d = f.decl
        generic = None
        if f.type_params:
            generic = ", ".join(self.gp_decl(tv) for tv in f.type_params)
        if f.receiver is not None:
            rt = strip_ref(f.receiver)
            this_p = f"this: &mut {self.rty(rt)}" if f.is_mut else f"this: &{self.rty(rt)}"
            g, ps, r = self.method_sig(f, None, this_param=this_p, generic=generic)
            key = self.c.type_key(rt, True)
            self.emit(self.marker(d.loc))
            self.emit(f"pub fn ext_{key}_{f.name}{g}({ps}){r} {{")
            self.gen_body(f, Ctx(cls=rt.info if isinstance(rt, ClassTy) else None, ret=f.ret), indent=1)
            self.emit("}")
            return
        g, ps, r = self.method_sig(f, None, generic=generic)
        for cp in getattr(f, "ctx_params", []) or []:
            ps += (", " if ps else "") + f"{rid(cp.name)}: &{self.rty(cp.ty.inner)}"
        for v in getattr(f, "captures", None) or []:
            ps += (", " if ps else "") + f"{self.var_name(v)}: NVar<{self.rty(v.ty)}>"   # shared with the enclosing function
        entry = f.name == "main" and not getattr(self.c, "lib_mode", False) and getattr(self.c, "run_mode", None) is None
        name = "main" if entry else self.fname(f)      # under `nova test` the program's main is an ordinary function
        if "async" in f.modifiers and f.name != "main":
            # async fun: a Rust future on Nova's executor; waiting inside it gives the thread back
            self.emit(self.marker(d.loc))
            def owned(p):
                t = p.ty.inner if isinstance(p.ty, RefTy) else p.ty
                return self.rty(t, 'storage' if not isinstance(t, FnTy) else 'param')
            plain = ", ".join(f"{rid(p.name)}: {owned(p)}" for p in f.params)
            outer = ", ".join(f"{rid(p.name)}: {self.rty(p.ty) if isinstance(p.ty, RefTy) else owned(p)}" for p in f.params)
            self.emit(f"async fn {name}__body{g}({plain}){r} {{")
            for p in f.params:
                if isinstance(p.ty, RefTy):
                    self.emit(f"    let {rid(p.name)} = &{rid(p.name)};      // the task's own copy")
            ctx = Ctx(ret=f.ret)
            ctx.async_ = True
            self.gen_body(f, ctx, indent=1)
            self.emit("}")
            args = ", ".join(rid(p.name) + (".clone()" if isinstance(p.ty, RefTy) else "") for p in f.params)
            self.emit(f"pub fn {name}{g}({outer}) -> Task<{self.rty(f.ret)}> {{")
            self.emit(f"    Task::spawn_future({name}__body({args}))")
            self.emit("}")
            return
        self.emit(self.marker(d.loc))
        if f.name == "main" and not getattr(self.c, "lib_mode", False) and getattr(self.c, "run_mode", None) is None \
                and f.ret == INT and "async" not in f.modifiers:
            # `fun main(): Int`: the number is the program's exit code
            self.emit("fn main() {")
            self.emit("    nova_rt::install_panic_hook();")
            self.emit("    __nova_init();")
            self.emit("    let __code: i64 = (move || -> i64 {")
            self.gen_body(f, Ctx(ret=f.ret), indent=2)
            self.emit("    })();")
            self.emit("    { use std::io::Write; let _ = std::io::stdout().flush(); }")
            self.emit("    std::process::exit(__code as i32);")
            self.emit("}")
            return
        if f.name == "main" and not getattr(self.c, "lib_mode", False) and getattr(self.c, "run_mode", None) is None:
            ret = f.ret
            self.emit(f"fn main(){r} {{")
            self.emit("    nova_rt::install_panic_hook();")
            self.emit("    __nova_init();")
        elif "unsafe" in f.modifiers:
            self.emit("#[allow(unsafe_op_in_unsafe_fn)]")
            self.emit(f"pub unsafe fn {name}{g}({ps}){r} {{")
        else:
            feats = getattr(f, "target_features", None)
            tgt = getattr(self.c, "target", None)
            if feats and tgt is not None and f.feature_family == tgt.arch:
                # compiled for these CPU features only when building for that CPU family
                self.emit(f'#[target_feature(enable = "{",".join(feats)}")]')
            self.emit(f"pub fn {name}{g}({ps}){r} {{")
        self.gen_body(f, Ctx(ret=f.ret), indent=1)
        self.emit("}")

    def gen_body(self, f: FunInfo, ctx, indent):
        if f.decl is not None and any(a[0] == "unchecked" for a in getattr(f.decl, "annotations", []) or []):
            ctx.unchecked = True
        if "async" in f.modifiers and f.owner is not None and not getattr(ctx, "async_wrapped", False):
            return self.gen_async_method_body(f, ctx, indent)
        saved = self.ctx
        self.ctx = ctx
        self.defer_frames.append({"kind": "fn", "label": None, "items": []})
        try:
            self.gen_body_inner(f, ctx, indent)
        finally:
            self.defer_frames.pop()
            self.ctx = saved

    def gen_async_method_body(self, f: FunInfo, ctx, indent):
        """An async method: a copy of the object (and of each `ref` argument) goes to a task on Nova's
        executor; the method returns the Task at once."""
        pad = "    " * indent
        trait = getattr(ctx, "trait_this", False)
        self.emit(f"{pad}let __this = " + (f"this.__clone_{f.owner.name}();" if trait else "this.clone();"))
        refs = [p for p in f.params if isinstance(p.ty, RefTy)]
        for p in refs:
            self.emit(f"{pad}let {rid(p.name)} = {rid(p.name)}.clone();")
        self.emit(f"{pad}Task::spawn_future(async move {{")
        self.emit(f"{pad}    let this = {'&*__this' if trait else '&__this'};")
        for p in refs:
            self.emit(f"{pad}    let {rid(p.name)} = &{rid(p.name)};")
        ctx.async_ = True
        ctx.async_wrapped = True
        self.gen_body(f, ctx, indent + 1)
        self.emit(f"{pad}}})")

    def gen_body_inner(self, f: FunInfo, ctx, indent):
        d = f.decl
        pad = "    " * indent
        for pd in d.params:
            pv = getattr(pd, "var_info", None)
            if pv is not None and getattr(pv, "cell", False):
                n = self.var_name(pv)
                self.emit(f"{pad}let {n} = NVar::new({n});")
        if isinstance(d.body, A.Block):
            self.gen_block_stmts(d.body, indent)
        else:
            self.emit(pad + self.marker(d.body.loc))
            ret = f.ret
            code = self.gen(d.body)
            if ret in (UNIT, NOTHING) or d.body.ty in (UNIT,):
                self.emit(f"{pad}{code};")
            else:
                self.emit(f"{pad}{self.coerce(code, d.body.ty, ret)}")

    # ------------------------------------------------------------ statements
    # ------------------------------------------------------------ defer
    def deferred_code(self, frames, indent):
        """The code of the defer blocks in these frames, innermost and latest first."""
        out = []
        for fr in reversed(frames):
            for body, guard in reversed(fr["items"]):
                # from here on the block has run: if it fails itself, its guard mustn't run it again
                off = f"{guard}.0 = None; " if guard else ""
                out.append(off + self.block_expr(body, None) + ";")
        return out

    def frames_until(self, stop):
        """Frames left by a jump: stop(frame) marks the frame the jump lands in (exclusive)."""
        got = []
        for fr in reversed(self.defer_frames):
            if fr["kind"] == "fn" or stop(fr):
                break
            got.append(fr)
        return list(reversed(got))

    def fn_defers(self):
        return self.deferred_code(self.frames_until(lambda fr: False), 0)

    def loop_defers(self, label):
        frames = []
        for fr in reversed(self.defer_frames):
            if fr["kind"] == "fn":
                break
            if fr["kind"] == "loop" and (label is None or fr["label"] == label):
                break
            frames.append(fr)
        return self.deferred_code(list(reversed(frames)), 0)

    def diverges(self, s):
        if isinstance(s, (A.Return, A.Break, A.Continue)):
            return True
        return isinstance(s, A.ExprStmt) and isinstance(s.expr, A.JumpExpr)

    def gen_block_stmts(self, b: A.Block, indent, value_ty=None):
        """Emit statements; if value_ty is given, the last ExprStmt is the block's value."""
        frame = {"kind": "block", "label": None, "items": []}
        self.defer_frames.append(frame)
        try:
            self.gen_block_stmts_inner(b, indent, value_ty, frame)
        finally:
            self.defer_frames.pop()

    def gen_block_stmts_inner(self, b, indent, value_ty, frame):
        pad = "    " * indent
        has_defer = any(isinstance(s, A.Defer) for s in b.stmts)
        for i, s in enumerate(b.stmts):
            last = i == len(b.stmts) - 1
            if isinstance(s, A.Defer):
                frame["items"].append((s.body, self.defer_panic_guard(s, pad)))
                continue
            if last and value_ty is not None and isinstance(s, A.ExprStmt) and getattr(s, "is_value", False):
                self.emit(pad + self.marker(s.loc))
                code = self.gen(s.expr)
                if s.expr.ty is NOTHING:
                    self.emit(f"{pad}{code}")
                elif frame["items"]:
                    self.emit(f"{pad}let __dv = {self.coerce(code, s.expr.ty, value_ty)};")
                    for line in self.deferred_code([frame], indent):
                        self.emit(pad + line)
                    self.emit(f"{pad}__dv")
                else:
                    self.emit(f"{pad}{self.coerce(code, s.expr.ty, value_ty)}")
                return
            else:
                self.gen_stmt(s, indent)
                sc = getattr(s, "after_smart", None)
                if sc:
                    v, kind, target = sc
                    self.emit(f"{pad}let {self.smart_name(sc)} = ({self.smart_source(v, kind, target)}).unwrap();")
        if frame["items"] and not (b.stmts and self.diverges(b.stmts[-1])):
            for line in self.deferred_code([frame], indent):
                self.emit(pad + line)

    def defer_panic_guard(self, s, pad):
        """Normal exits run a defer block inline; this guard runs it if an error (panic) leaves the
        scope instead. It reaches the block's variables through raw pointers: the guard is declared
        after them, so it is dropped (and runs) while they still exist. Returns the guard's name, or
        None when the block has no guard."""
        used, writes, blocked = {}, set(), []

        def root(t):
            while isinstance(t, (A.Member, A.Index)):
                t = t.obj
            return getattr(t, "var", None) if isinstance(t, A.Name) else None

        def visit(n):
            if isinstance(n, (A.This, A.Super)) or (isinstance(n, A.Name) and getattr(n, "kind", None) in
                                                     ("field", "this_prop", "delegated")):
                blocked.append(n)
            elif isinstance(n, A.Name) and getattr(n, "kind", None) == "var" and n.var.kind not in ("global", "localfun"):
                if getattr(n.var, "fn_closure", None):
                    blocked.append(n)
                used[id(n.var)] = n.var
            elif isinstance(n, A.Assign):
                v = root(n.target)
                if v is not None:
                    writes.add(id(v))
            elif isinstance(n, A.Call) and getattr(getattr(n, "recv", None), "nova_write", False):
                v = root(n.recv)
                if v is not None:
                    writes.add(id(v))
            elif isinstance(n, A.Arg) and getattr(n, "ref", None) == "mut":
                v = root(n.value)
                if v is not None:
                    writes.add(id(v))
        self.c.walk(s.body, visit)
        if blocked or getattr(self.ctx, "ctor", False):
            return None       # uses the object itself: runs on normal exits only
        ptrs = {}
        for k, v in used.items():
            p = self.tmp("dp")
            if isinstance(v.ty, RefTy) and not getattr(v, "cell", False):
                # a borrowed parameter: point at what it borrows, and hand the block a reference again
                m = v.ty.mut
                self.emit((f"{pad}let {p} = NSendPtr(&raw mut *{self.var_name(v)});" if m else f"{pad}let {p} = NSendPtr::c(&raw const *{self.var_name(v)});"))
                ptrs[k] = (p, f"(&{'mut ' if m else ''}*{p}.get())")
                continue
            mut = k in writes and not getattr(v, "cell", False)
            self.emit((f"{pad}let {p} = NSendPtr(&raw mut {self.var_name(v)});" if mut else f"{pad}let {p} = NSendPtr::c(&raw const {self.var_name(v)});"))
            ptrs[k] = (p, f"(*{p}.get())")
        saved = getattr(self, "ptr_vars", None)
        saved_async = getattr(self.ctx, "async_", False)
        self.ptr_vars = ptrs
        self.ctx.async_ = False          # the guard runs inside Drop, which can't wait asynchronously
        try:
            body = self.block_expr(s.body, None)
        finally:
            self.ptr_vars = saved
            self.ctx.async_ = saved_async
        guard = self.tmp("dg")
        self.emit(f"{pad}let mut {guard} = NDeferGuard(Some(move || unsafe {{ {body}; }}));")
        return guard

    def block_expr(self, b, value_ty, extra_bind=None):
        """Generate a block as a Rust expression `{ ... }` with value."""
        saved = self.out
        self.out = []
        if extra_bind:
            self.emit(extra_bind)
        self.gen_block_stmts(b, 1, value_ty)
        body = self.out
        self.out = saved
        return "{\n" + "\n".join(body) + "\n}"

    SKIP_KEYS = {"ty", "var", "field", "fun", "cls", "loc", "this_ty", "obj_ty", "subject_ty", "decl_ty", "var_info",
                 "elem_ty", "smart", "resolved", "enum", "subst", "param_tys", "ret_ty", "safe_inner", "fun_ret",
                 "target_ty", "captures", "key_ty", "outer", "decl_node"}

    def shared_conflicts(self, s):
        """Shared (closure) variables of object type that this statement both changes and reads:
        the reads use a copy taken before the statement, so the two never overlap at run time."""
        writes, reads, write_nodes = {}, {}, set()

        def root(t):
            while isinstance(t, (A.Member, A.Index)):
                t = t.obj
            return t if isinstance(t, A.Name) and getattr(getattr(t, "var", None), "cell", False) else None

        def go(n, top=False):
            if n is None:
                return
            if isinstance(n, list):
                for x in n:
                    go(x)
                return
            if not isinstance(n, (A.Node, A.Arg, A.WhenBranch, A.IsPattern)):
                return
            if not top and isinstance(n, (A.Block, A.Lambda, A.LocalFun, A.ClassDecl, A.FunDecl)):
                return
            if isinstance(n, A.Assign):
                r = root(n.target)
                if r is not None:
                    writes[id(r.var)] = r.var
                    write_nodes.add(id(r))
            elif isinstance(n, A.Call) and getattr(getattr(n, "recv", None), "nova_write", False):
                r = root(n.recv)
                if r is not None:
                    writes[id(r.var)] = r.var
                    write_nodes.add(id(r))
            elif isinstance(n, A.Arg) and getattr(n, "ref", None) == "mut":
                r = root(n.value)
                if r is not None:
                    writes[id(r.var)] = r.var
                    write_nodes.add(id(r))
            elif isinstance(n, A.Name) and getattr(getattr(n, "var", None), "cell", False) and id(n) not in write_nodes:
                reads[id(n.var)] = n.var
            for k, v in vars(n).items():
                if k not in self.SKIP_KEYS and isinstance(v, (list, A.Node, A.Arg, A.WhenBranch, A.IsPattern)):
                    go(v)
        go(s, top=True)
        return [v for k, v in writes.items() if k in reads and not is_cheap(v.ty)]

    def gen_stmt(self, s, indent):
        conf = self.shared_conflicts(s) if not isinstance(s, (A.Block, A.LocalFun)) else []
        saved = getattr(self, "snaps", None)
        self.snaps = {}
        if conf:
            pad = "    " * indent
            for v in conf:
                n = self.tmp("snap")
                self.emit(f"{pad}let {n} = {self.var_name(v)}.get();")
                self.snaps[id(v)] = n
        try:
            return self.gen_stmt_inner(s, indent)
        finally:
            self.snaps = saved

    def gen_stmt_inner(self, s, indent):
        pad = "    " * indent
        self.emit(pad + self.marker(s.loc))
        if isinstance(s, A.LocalFun):
            return      # hoisted to the top level
        if isinstance(s, A.Destructure):
            for part in getattr(s, "parts", []):
                self.gen_stmt(part, indent)
            return
        if isinstance(s, A.VarDecl) and getattr(s, "hidden_decl", None) is not None:
            self.gen_stmt(s.hidden_decl, indent)      # `val x by D`: only the delegate is stored
            return
        if isinstance(s, A.VarDecl) and getattr(getattr(s, "var", None), "cell", False) \
                and not getattr(s, "_celling", False):
            orig = s.name
            s._celling = True
            s.name = "__cell_" + orig
            try:
                self.gen_stmt(s, indent)
            finally:
                s.name = orig
                s._celling = False
            self.emit(f"{pad}let {self.var_name(s.var)} = NVar::new({rid('__cell_' + orig)});")
            return
        if isinstance(s, A.VarDecl):
            t = s.decl_ty
            name = rid(s.name)
            if s.init is None:
                self.emit(f"{pad}let mut {name}: {self.rty(t)};")
                return
            code = self.gen(s.init)
            if s.name == "_":
                self.emit(f"{pad}let _ = {code};")
                return
            if getattr(s, "auto_copy", False) == "option":
                self.emit(f"{pad}let mut {name}: {self.rty(t)} = ({code}).cloned();")
                return
            if getattr(s, "auto_copy", False):
                self.emit(f"{pad}let mut {name}: {self.rty(t)} = ({code}).clone();")
                return
            if isinstance(t, FnTy) or isinstance(strip_ref(s.init.ty), FnTy):
                self.emit(f"{pad}let mut {name} = {code};")
            elif self.has_ref(t):
                s.var.box_ref = self.rep_box(s.init) if isinstance(s.init.ty, RefTy) else False
                self.emit(f"{pad}let mut {name} = {code};")
            else:
                self.emit(f"{pad}let mut {name}: {self.rty(t)} = {self.coerce(code, s.init.ty, t)};")
        elif isinstance(s, A.Yield):
            t = self.rty(s.elem_ty)
            if s.all:
                k = getattr(s, "all_kind", "list")
                src = {"list": f"({self.place(s.value)}).iter().cloned()", "range": f"({self.gen(s.value)})",
                       "seq": f"({self.place(s.value)}).iter()"}[k]
                self.emit(f"{pad}for __v in {src} {{ seq_yield::<{t}>(__v); }}")
            else:
                self.emit(f"{pad}seq_yield::<{t}>({self.coerce(self.gen(s.value), s.value.ty, s.elem_ty)});")
        elif isinstance(s, A.ExprStmt):
            e = s.expr
            if isinstance(e, A.IfExpr):
                self.emit(pad + self.gen_if(e, None) + ";")
            elif isinstance(e, A.WhenExpr):
                self.emit(pad + self.gen_when(e, None) + ";")
            else:
                self.emit(f"{pad}{self.gen(e)};")
        elif isinstance(s, A.Assign):
            self.gen_assign(s, pad)
        elif isinstance(s, A.Return):
            ds = " ".join(self.fn_defers())
            if s.value is None:
                self.emit(f"{pad}{{ {ds} return; }}" if ds else f"{pad}return;")
            else:
                code = self.gen(s.value)
                if s.fun_ret in (UNIT,) or s.value.ty is UNIT:
                    self.emit(f"{pad}{{ {code}; {ds} return; }}")
                elif ds:
                    self.emit(f"{pad}{{ let __r = {self.coerce(code, s.value.ty, s.fun_ret)}; {ds} return __r; }}")
                else:
                    self.emit(f"{pad}return {self.coerce(code, s.value.ty, s.fun_ret)};")
        elif isinstance(s, A.Break):
            ds = " ".join(self.loop_defers(s.label))
            self.emit(f"{pad}{{ {ds} break{(' ' + chr(39) + s.label) if s.label else ''}; }}")
        elif isinstance(s, A.Continue):
            ds = " ".join(self.loop_defers(s.label))
            self.emit(f"{pad}{{ {ds} continue{(' ' + chr(39) + s.label) if s.label else ''}; }}")
        elif isinstance(s, (A.While, A.For)):
            self.defer_frames.append({"kind": "loop", "label": s.label, "items": []})
            try:
                self.gen_loop(s, pad, indent)
            finally:
                self.defer_frames.pop()
        else:
            self.emit(f"{pad}/* unsupported statement */")

    def gen_loop(self, s, pad, indent):
        if isinstance(s, A.While):
            lbl = f"'{s.label}: " if s.label else ""
            if s.do_while:
                self.emit(f"{pad}{lbl}loop {{")
                self.gen_block_stmts(s.body, indent + 1)
                self.emit(f"{pad}    if !({self.gen(s.cond)}) {{ break; }}")
                self.emit(f"{pad}}}")
            elif getattr(s, "smart", None):
                v, kind, target = s.smart
                self.emit(f"{pad}{lbl}while let Some({self.smart_name(s.smart)}) = {self.smart_source(v, kind, target)} {{")
                self.gen_block_stmts(s.body, indent + 1)
                self.emit(f"{pad}}}")
            else:
                self.emit(f"{pad}{lbl}while {self.gen(s.cond)} {{")
                self.gen_block_stmts(s.body, indent + 1)
                self.emit(f"{pad}}}")
        elif isinstance(s, A.For):
            self.gen_for(s, pad, indent)

    def gen_for(self, s, pad, indent):
        lbl = f"'{s.label}: " if s.label else ""
        if s.iter_kind == "map":
            self.emit(f"{pad}{lbl}for (__k, __v) in ({self.place(s.iterable)}).iter_pairs() {{")
            if s.key_info is not None:
                self.emit(f"{pad}    let {self.var_code(s.key_info)} = __k.clone();")
            if s.val_info is not None:
                vt = s.val_info.ty
                self.emit(f"{pad}    let {self.var_code(s.val_info)} = " + ("__v;" if isinstance(vt, RefTy) else "__v.clone();"))
            self.gen_block_stmts(s.body, indent + 1)
            self.emit(f"{pad}}}")
            return
        var = rid(s.var)
        if s.iter_kind == "range":
            it = f"({self.native_range(s.iterable) or self.gen(s.iterable)})"
        elif s.iter_kind == "string":
            it = f"({self.place(s.iterable)}).as_str().chars().collect::<Vec<char>>()"
        elif s.iter_kind == "channel":
            if getattr(self.ctx, "async_", False) and not s.index_var:
                # for (x in ch) in async code: receive without holding the thread
                self.emit(f"{pad}{lbl}while let Some({var}) = ({self.place(s.iterable)}).recv_async().await {{")
                self.gen_block_stmts(s.body, indent + 1)
                self.emit(f"{pad}}}")
                return
            it = f"({self.place(s.iterable)}).iter()"
        elif s.iter_kind == "sequence":
            it = f"({self.place(s.iterable)}).iter()"
        else:
            src = self.place(s.iterable)
            if getattr(s, "mut_iter", False):
                it = f"({self.place_mut(s.iterable)}).iter_mut()"
            elif is_cheap(s.elem_ty):
                it = f"({src}).iter().cloned()"
            else:
                it = f"({src}).iter()"
        if s.index_var:
            self.emit(f"{pad}{lbl}for (__i, {var}) in {it}.into_iter().enumerate() {{")
            self.emit(f"{pad}    let {rid(s.index_var)}: i64 = __i as i64;")
        else:
            self.emit(f"{pad}{lbl}for {var} in {it} {{")
        self.gen_block_stmts(s.body, indent + 1)
        self.emit(f"{pad}}}")

    def gen_assign(self, s, pad):
        if getattr(s, "delegated_set", None) is not None:
            self.emit(f"{pad}{self.gen(s.delegated_set)};")
            return
        tgt = s.target
        op = s.op
        if getattr(s, "op_set", False):
            self.emit(f"{pad}{self.op_call(s)};")
            return
        if getattr(s, "op_method", None) is not None:
            # a += b  on a class  ==>  a = a.plus(b)
            val = self.coerce(self.op_call(s), self.c.fun_ret(s.op_method, None), s.target_ty)
            self.emit(f"{pad}{{ let __v = {val}; {self.place_mut(tgt)} = __v; }}")
            return
        if isinstance(tgt, A.Index) and tgt.kind == "ptr":
            val = self.coerce(self.gen(s.value), s.value.ty, tgt.ty)
            if op != "=":
                val = f"({self.gen(tgt)} {op[0]} {val})"
            self.emit(f"{pad}{{ let __v = {val}; ({self.gen(tgt.obj)}).set({self.gen(tgt.index)}, __v); }}")
            return
        if isinstance(tgt, A.Index):
            obj = self.place_mut(tgt.obj)
            idx = self.gen(tgt.index)
            if tgt.kind == "list":
                if op == "=":
                    val = self.coerce(self.gen(s.value), s.value.ty, tgt.ty)
                    self.emit(f"{pad}{{ let __i = {idx}; let __v = {val}; ({obj}).set_at(__i, __v); }}")
                else:
                    if op[0] in WRAP_OPS and getattr(self.ctx, "unchecked", False) and self.is_int(tgt.ty):
                        combine = f"({obj}).get_at(__i).clone().{WRAP_OPS[op[0]]}(__v)"
                    else:
                        combine = f"({obj}).get_at(__i).clone() {op[0]} __v"
                    self.emit(f"{pad}{{ let __i = {idx}; let __v = {self.gen(s.value)}; "
                              f"let __n = {combine}; ({obj}).set_at(__i, __n); }}")
            else:
                if op == "=":
                    val = self.coerce(self.gen(s.value), s.value.ty, tgt.ty)
                    self.emit(f"{pad}{{ let __k = {idx}; let __v = {val}; ({obj}).put(__k, __v); }}")
                else:
                    self.emit(f"{pad}{{ let __k = {idx}; let __v = {self.gen(s.value)}; "
                              f"let __n = ({obj}).get(&__k).cloned().expect(\"key not found\") {op[0]} __v; ({obj}).put(__k, __n); }}")
            return
        if getattr(tgt, "assign_lock", False):
            lock = self.place(tgt)
            val = self.coerce(self.gen(s.value), s.value.ty, s.target_ty)
            if op == "=":
                self.emit(f"{pad}*{lock} = {val};")
            else:
                self.emit(f"{pad}*{lock} {op} {val};")
            return
        gv = None
        if isinstance(tgt, A.Name) and getattr(tgt, "kind", None) == "var" and tgt.var.kind == "global":
            gv = tgt.var
        elif isinstance(tgt, A.Member) and getattr(tgt, "kind", None) == "static_val":
            gv = tgt.static_var
        if gv is not None:
            cell = self.var_code(gv)
            if op == "=":
                val = self.coerce(self.gen(s.value), s.value.ty, gv.ty)
                self.emit(f"{pad}{{ let __v = {val}; *{cell}.lock() = __v; }}")
            elif strip_ref(gv.ty) is STRING:
                self.emit(f"{pad}{{ let __v = show(&({self.place(s.value)})); let mut __g = {cell}.lock(); "
                          f"*__g = Str::from(format!(\"{{}}{{}}\", show(&*__g), __v)); }}")
            else:
                val = self.coerce(self.gen(s.value), s.value.ty, gv.ty)
                self.emit(f"{pad}{{ let __v = {val}; *{cell}.lock() {op} __v; }}")
            return
        setter = getattr(s, "setter", None)
        if setter is not None:
            if isinstance(tgt, A.Name):
                recv = "this"
            else:
                recv = "this" if isinstance(tgt.obj, A.This) else self.place_mut(tgt.obj)
            if op == "=":
                val = self.coerce(self.gen(s.value), s.value.ty, s.target_ty)
            elif s.target_ty is STRING:
                val = f"Str::from(format!(\"{{}}{{}}\", show(&({self.gen(tgt)})), show(&({self.place(s.value)}))))"
            else:
                val = f"({self.gen(tgt)} {op[0]} {self.coerce(self.gen(s.value), s.value.ty, s.target_ty)})"
            self.emit(f"{pad}{{ let __v = {val}; ({recv}).{rid(setter.name)}(__v); }}")
            return
        wf = getattr(tgt, "field", None) if getattr(tgt, "kind", None) == "field" else None
        if wf is not None and getattr(wf, "weak", False):
            val = self.weak_of(self.coerce(self.gen(s.value), s.value.ty, wf.ty), wf.ty)
            self.emit(f"{pad}{{ let __v = {val}; {self.place_mut(tgt)} = __v; }}")
            return
        lhs = self.place_mut(tgt)
        tt = s.target_ty
        if isinstance(tgt, A.Name) and getattr(tgt, "var", None) is not None and isinstance(tgt.var.ty, RefTy) \
                and tgt.var.kind == "param" and op != "=":
            lhs = f"(*{lhs})"
        if op == "=":
            val = self.coerce(self.gen(s.value), s.value.ty, tt)
            if isinstance(tgt, A.Name) and getattr(tgt, "var", None) is not None and isinstance(tgt.var.ty, RefTy) \
                    and tgt.var.kind == "param":
                self.emit(f"{pad}*{lhs} = {val};")
            elif self.ref_place(tgt):
                self.emit(f"{pad}{{ let __v = {val}; {lhs} = __v; }}")    # read first, then write
            else:
                self.emit(f"{pad}{lhs} = {val};")
        elif tt is STRING:
            v = self.place(s.value)
            cur = lhs
            if isinstance(tgt, A.Name) and getattr(getattr(tgt, "var", None), "cell", False):
                cur = f"({self.place(tgt)})"     # read the shared string without holding it for writing
            self.emit(f"{pad}{{ let __v = Str::from(format!(\"{{}}{{}}\", show(&{cur}), show(&({v})))); {lhs} = __v; }}")
        else:
            val = self.coerce(self.gen(s.value), s.value.ty, tt)
            if op[:1] in WRAP_OPS and op.endswith("=") and getattr(self.ctx, "unchecked", False) and self.is_int(tt):
                self.emit(f"{pad}{{ let __v = {val}; {lhs} = ({lhs}).{WRAP_OPS[op[:1]]}(__v); }}")
                return
            if self.ref_place(tgt):
                self.emit(f"{pad}{{ let __v = {val}; {lhs} {op} __v; }}")
                return
            self.emit(f"{pad}{lhs} {op} {val};")

    # ------------------------------------------------------------ coercion
    def coerce(self, code, src, dst):
        if dst is None or src is None or src is ERROR or dst is ERROR:
            return code
        if src == dst:
            return code
        if src is NOTHING:
            return code
        if dst is ANY and strip_ref(src) is not ANY:
            if isinstance(src, RefTy):
                code = f"(*{code})" if is_copy(src.inner) else f"({code}).clone()"
            return f"NAny::new({code})"
        if isinstance(dst, NullableTy) and dst.inner is ANY and strip_ref(src) is not ANY \
                and not isinstance(strip_ref(src), NullableTy) and src is not NULL:
            return f"Some({self.coerce(code, src, ANY)})"
        if isinstance(src, RefTy) and not isinstance(dst, RefTy):
            if is_copy(src.inner):
                return self.coerce(f"(*{code})", src.inner, dst)
            if is_cheap(src.inner):
                return self.coerce(f"({code}).clone()", src.inner, dst)
            return code
        if isinstance(dst, RefTy):
            if isinstance(src, RefTy) and not dst.mut and isinstance(src.inner, ListTy) and isinstance(dst.inner, ListTy) \
                    and not isinstance(dst.inner, SliceTy) and src.inner.elem.key() != dst.inner.elem.key():
                conv = self.coerce("__e.clone()", src.inner.elem, dst.inner.elem)
                return f"&(({code}).iter().map(|__e| {conv}).collect::<Vec<_>>())"
            si_, di_ = strip_ref(src), dst.inner
            if not dst.mut and isinstance(si_, ClassTy) and isinstance(di_, ClassTy) and di_.info.polymorphic \
                    and di_.info.tparams and (si_.info is di_.info or si_.info.is_subclass_of(di_.info)):
                v = self.c.view(si_, di_.info) if si_.info is not di_.info else si_
                if [a.key() for a in v.args] != [a.key() for a in di_.args]:
                    # a converted copy, lent for the call (`out`/`in` adapter)
                    own = f"({code}).clone()" if isinstance(src, RefTy) else code
                    if isinstance(src, RefTy) and si_.info.polymorphic:
                        own = f"({code}).__clone_{si_.info.name}()"
                    return f"&*{self.coerce(own, si_, di_)}"
            return code
        if isinstance(dst, NullableTy):
            if src is NULL:
                return "None"
            if isinstance(src, NullableTy):
                if src.inner == dst.inner:
                    return code
                inner = self.coerce("__v", src.inner, dst.inner)
                return f"({code}).map(|__v| {inner})"
            return f"Some({self.coerce(code, src, dst.inner)})"
        if isinstance(dst, ClassTy) and isinstance(src, ClassTy):
            di, si = dst.info, src.info
            if di is not si and di.polymorphic and di.tparams and si.is_subclass_of(di):
                v = self.c.view(src, di)
                if [a.key() for a in v.args] != [a.key() for a in dst.args]:
                    return self.coerce(self.coerce(code, src, v), v, dst)
            if di is si and di.polymorphic and [a.key() for a in src.args] != [a.key() for a in dst.args] \
                    and self.adapter_plan(di) is not None:
                return self.adapt_value(code, src, dst)
            if di is si:
                if [a.key() for a in src.args] != [a.key() for a in dst.args] and getattr(di.decl, "variance", None):
                    fs = ", ".join(f"|__e| {self.coerce('__e', a, b)}"
                                   for tv, a, b in zip(di.tparams, src.args, dst.args)
                                   if di.decl.variance.get(tv.name) == "out")
                    return f"({code}).__upcast({fs})"
                return code
            if di.ref_dyn and si.ref_dyn:
                return f"{di.name}(({code}).0.clone())"        # the same object, seen as its base class
            if di.polymorphic:
                tn = self.trait_ref(dst)
                if si.polymorphic or si.boxed:
                    return f"({code} as ::std::boxed::Box<dyn {tn}>)"
                return f"(::std::boxed::Box::new({code}) as ::std::boxed::Box<dyn {tn}>)"
            return code
        if isinstance(dst, UnionTy) and not isinstance(src, UnionTy):
            for m in dst.info.members:
                if self.c.assignable(src, m):
                    return f"{dst.info.name}::{dst.info.variant_name(m)}({self.coerce(code, src, m)})"
            return code
        if isinstance(dst, ListTy) and isinstance(src, ListTy):
            if src.elem.key() != dst.elem.key() and src.elem is not NOTHING and not isinstance(dst, (SetTy, SliceTy)):
                conv = self.coerce("__e", src.elem, dst.elem)
                return f"({code}).into_iter().map(|__e| {conv}).collect::<Vec<_>>()"
            return code
        if isinstance(dst, FnTy) and isinstance(src, FnTy):
            return code
        return code

    # ------------------------------------------------------------ expressions
    def ref_place(self, e):
        """Does writing e go through a property of a ref/shared object?"""
        while isinstance(e, (A.Member, A.Index)):
            if isinstance(e, A.Member) and getattr(e, "kind", None) == "field" and is_ref_obj(getattr(e.obj, "ty", None)):
                return True
            e = e.obj
        return isinstance(e, A.Name) and getattr(e, "kind", None) == "field" \
            and isinstance(getattr(e, "this_ty", None), ClassTy) and is_ref_class(e.this_ty.info)

    def hoisted(self, recv, args, make):
        """A call on a ref/shared object's property: evaluate the arguments first, so reading the
        same object in them doesn't clash with the property being in use."""
        if recv is None or not self.ref_place(recv):
            return make()
        binds, done = [], []
        for a in args:
            v = getattr(a, "value", a)
            if v is None or isinstance(v, (A.Lambda, A.Name, A.IntLit, A.StrLit, A.BoolLit, A.FloatLit, A.CharLit, A.NullLit)):
                continue
            tmp = self.tmp("h")
            binds.append(f"let {tmp} = {self.gen(v)};")
            v.pre_code = tmp
            done.append(v)
        try:
            code = make()
        finally:
            for v in done:
                v.pre_code = None
        return f"{{ {' '.join(binds)} {code} }}" if binds else code

    def gen(self, e):
        """Expression as an owned value."""
        pc = getattr(e, "pre_code", None)
        if pc:
            return pc
        if hasattr(e, "const_value") and e.const_value is not None:
            from . import consteval
            lit = consteval.literal(e.const_value, (fmt_float, rust_str, rust_char))
            if lit is not None:
                return lit
        return getattr(self, "g_" + type(e).__name__)(e, "value")

    def place(self, e):
        """Expression as a place (may be borrowed; no implicit clone)."""
        pc = getattr(e, "pre_code", None)
        if pc:
            return pc
        return getattr(self, "g_" + type(e).__name__)(e, "place")

    def ref_of(self, e):
        """Code of type &T for expression e."""
        if isinstance(e.ty, RefTy):
            return self.gen(e)
        return f"&({self.place(e)})"

    def read(self, code, t, mode):
        if mode == "place":
            return code
        if isinstance(t, RefTy):
            if is_copy(t.inner):
                return f"(*{code})"
            if is_cheap(t.inner):
                return f"({code}).clone()"
            return code
        if is_copy(t):
            return code
        if is_cheap(t):
            return f"{code}.clone()"
        return code

    def g_IntLit(self, e, mode):
        if getattr(e, "as_float", False):
            return fmt_float(e.value)
        v = e.value
        ct = getattr(e, "c_ty", None)
        if ct is not None:
            if ct is FLOAT32:
                return f"({fmt_float(float(v))[:-4]}_f32)"
            return f"({v}_{CNUMS[ct]})"
        if v < 0:
            return f"({v}_i64)"
        return f"{v}_i64"

    def g_FloatLit(self, e, mode):
        v = fmt_float(e.value)
        if getattr(e, "c_ty", None) is FLOAT32:
            return f"({v[:-4] if v.endswith('_f64') else v}_f32)"
        return f"({v})" if e.value < 0 else v

    def g_BoolLit(self, e, mode):
        return "true" if e.value else "false"

    def g_CharLit(self, e, mode):
        return rust_char(e.value)

    def g_StrLit(self, e, mode):
        return f"Str::new({rust_str(e.value)})"

    def g_NullLit(self, e, mode):
        return "None"

    # Types whose Rust Display text is exactly what Nova prints (no Float: Nova shows 1.0, Rust 1).
    DISPLAY_PRIMS = {"Int", "Int8", "Int16", "Int32", "UInt8", "UInt16", "UInt32", "UInt64", "Size", "Bool", "Char"}

    def fmt_pieces(self, e, fmt, args):
        """Flatten `"a" + x + "b${y}"` into one format! call: literals go into the format string,
        Strings and numbers are formatted in place, so building a string allocates once."""
        t = strip_ref(e.ty)
        if isinstance(e, A.StrLit):
            fmt.append(e.value.replace("{", "{{").replace("}", "}}"))
        elif isinstance(e, A.Binary) and getattr(e, "string_concat", False):
            self.fmt_pieces(e.left, fmt, args)
            self.fmt_pieces(e.right, fmt, args)
        elif isinstance(e, A.Template):
            for p in e.parts:
                if isinstance(p, str):
                    fmt.append(p.replace("{", "{{").replace("}", "}}"))
                else:
                    self.fmt_pieces(p, fmt, args)
        elif (isinstance(e, A.Call) and isinstance(e.callee, A.Member) and e.callee.name == "toString"
              and not e.args and not e.callee.safe
              and isinstance(strip_ref(getattr(e.callee.obj, "ty", None)), Prim)
              and strip_ref(e.callee.obj.ty).name in self.DISPLAY_PRIMS):
            self.fmt_pieces(e.callee.obj, fmt, args)
        elif t is STRING or (isinstance(t, Prim) and t.name in self.DISPLAY_PRIMS):
            fmt.append("{}")
            args.append(f"({self.place(e)})")
        else:
            fmt.append("{}")
            args.append(f"show(&({self.place(e)}))")

    def g_Template(self, e, mode):
        fmt = []
        args = []
        self.fmt_pieces(e, fmt, args)
        f = rust_str("".join(fmt))
        if not args:
            return f"Str::new({f})"
        return f"Str::from(format!({f}, {', '.join(args)}))"

    def g_This(self, e, mode):
        if mode == "value" and self.ctx is not None and self.ctx.cls is not None and is_ref_class(self.ctx.cls):
            return "this.clone()"       # another handle to the same object
        return "this"

    def g_ListLit(self, e, mode):
        lt = e.ty
        elem = lt.elem if isinstance(lt, ListTy) else None
        if isinstance(lt, ArrayTy):
            return "[" + ", ".join(self.coerce(self.gen(i), i.ty, elem) for i in e.items) + "]"
        if not e.items:
            return f"Vec::<{self.rty(elem)}>::new()"
        items = [self.coerce(self.gen(i), i.ty, elem) for i in e.items]
        return f"vec![{', '.join(items)}]"

    def var_code(self, v: VarInfo):
        pv = getattr(self, "ptr_vars", None)
        if pv and id(v) in pv and not getattr(v, "cell", False):
            return pv[id(v)][1]
        if v.kind == "global":
            return f"(*{getattr(v, 'rust_name', None) or rid(v.name)})"
        if getattr(v, "cell", False):
            return f"(*{self.var_name(v)}.bw())"
        return getattr(v, "rust_name", None) or rid(v.name)

    def var_name(self, v: VarInfo):
        """The Rust variable itself (for a shared variable: its NVar handle)."""
        pv = getattr(self, "ptr_vars", None)
        if pv and id(v) in pv:
            return pv[id(v)][1]
        return getattr(v, "rust_name", None) or rid(v.name)

    def smart_name(self, sc):
        nv = getattr(self.c, "smart_binding", {}).get(id(sc))
        return nv.rust_name if nv is not None else rid(sc[0].name)

    def g_Name(self, e, mode):
        k = getattr(e, "kind", None)
        if k == "delegated":
            return self.gen(e.call)
        if k == "const_param":
            return f"({e.name} as i64)"
        if k == "object_value":
            return self.obj_value(e.obj_info)
        if k == "var" and getattr(e.var, "fn_closure", None):
            return self.var_code(e.var)
        if k == "var" and getattr(e.var, "cell", False):
            v = e.var
            snap = self.snaps.get(id(v)) if getattr(self, "snaps", None) else None
            if snap is not None:
                return self.read(snap, v.ty, mode)
            h = self.var_name(v)
            if mode == "place" and not is_cheap(v.ty):
                return f"(*{h}.br())"
            return f"{h}.get()"
        if k == "var":
            v = e.var
            code = self.var_code(v)
            if v.kind == "global" and v.mutable:
                return f"{code}.get()"
            if v.kind == "global" and mode == "value" and not is_cheap(v.ty) and not isinstance(v.ty, RefTy):
                return f"({code}).clone()"      # constants are read-only: hand out a copy
            return self.read(code, v.ty, mode)
        if k == "field":
            f = e.field
            if self.ctx.ctor and f.name in getattr(self.ctx, "ctor_fields", {}):
                return self.read(self.ctx.ctor_fields[f.name], f.ty, mode)
            if f.getter is not None and not getattr(e, "raw", False):
                return f"this.{rid(f.getter.name)}()"
            if getattr(e, "take_ok", False):
                return f"std::mem::take(&mut {self.place_mut(e)})"
            code = self.field_access("this", e.this_ty.info if isinstance(e.this_ty, ClassTy) else None, f, False,
                                     this_obj=True)
            if isinstance(e.this_ty, ClassTy) and is_ref_class(e.this_ty.info):
                return self.ref_read(code, f.ty, e.ty if e.ty is not None else f.ty, mode, f)
            if getattr(e, "auto_copy", False):
                return f"({code}).clone()"
            if isinstance(e.ty, RefTy) and not isinstance(f.ty, RefTy):
                return code if mode == "place" else f"&({code})"
            return self.read(code, e.ty if e.ty is not None else f.ty, mode)
        if k == "this_prop":
            return getattr(self, "g_Member")(e.member, mode)
        return f"/* {e.name} */"

    def in_init(self):
        return getattr(self.ctx, "ctor_fields", None) == {}

    def field_access(self, obj, static_info, f, mut, this_obj=False):
        owner = f.owner
        if static_info is None:
            return f"({obj}).{rid(f.name)}"
        if is_ref_class(static_info):
            if this_obj and getattr(self.ctx, "ref_deinit", False):
                depth = next((i for i, c in enumerate(static_info.chain()) if c is owner), 0)
                inner = f"({obj}){'.__base' * depth}"
            elif static_info.ref_dyn:
                lock = ".lock()" if "shared" in static_info.modifiers else ""
                inner = f"({obj}).0{lock}.__in_{owner.name}()"
            else:
                inner = self.ref_inner(obj, static_info)
            return f"(*{inner}.{rid(f.name)}.{'w' if mut else 'r'}())"
        if this_obj and self.ctx.trait_this:
            use_accessor = True
        elif this_obj and (self.ctx.ctor or not static_info.polymorphic):
            use_accessor = static_info is not owner
        else:
            use_accessor = static_info.polymorphic or static_info is not owner
        if use_accessor:
            acc = f"__{owner.name}_mut()" if mut else f"__{owner.name}()"
            return f"({obj}).{acc}.{rid(f.name)}"
        return f"({obj}).{rid(f.name)}"

    def obj_value(self, info):
        code = f"{info.name}::__make()"
        if info.polymorphic or info.base is not None:
            return code
        return code

    def g_Member(self, e, mode):
        k = getattr(e, "kind", None)
        if k == "object_value_member":
            return self.gen(e.as_object)
        if k == "native_prop":
            nn = getattr(e, "native_name", e.name)
            if e.safe:
                how = "and_then" if getattr(e, "safe_flat", False) else "map"
                return f"({self.place(e.obj)}).as_ref().{how}(|__o| __o.{nn}())"
            return f"({self.place(e.obj)}).{nn}()"
        if k == "num_const":
            return e.code
        if k == "ext_prop":
            f = e.fun
            key = self.c.type_key(strip_ref(f.receiver), True)
            rc = self.place(e.obj) if isinstance(e.obj.ty, RefTy) else f"&({self.place(e.obj)})"
            return f"ext_{key}_{f.name}({rc})"
        if k == "enum_case":
            return f"{e.enum.name}::{e.name}"
        if k == "enum_entries":
            return f"{e.enum.name}::__entries()"
        if e.safe:
            inner = e.safe_inner
            obj = self.place(e.obj)
            tmp = "__o"
            sub = A.Member(e.loc, A.Name(e.loc, tmp), e.name)
            sub.kind = e.kind
            sub.field = getattr(e, "field", None)
            sub.obj_ty = inner
            sub.ty = e.ty.inner if isinstance(e.ty, NullableTy) else e.ty
            sub.obj.kind = "var"
            sub.obj.var = VarInfo(tmp, RefTy(inner) if not is_cheap(inner) else RefTy(inner), False)
            sub.obj.ty = sub.obj.var.ty
            body = self.g_Member(sub, "value")
            return f"{self.opt_ref(e.obj)}.map(|{tmp}| {body})"
        if k == "enum_field":
            return f"({self.place(e.obj)}).{rid(e.name)}()"
        if k == "field":
            f = e.field
            st = e.obj_ty
            obj = self.place(e.obj)
            if f.getter is not None:
                return f"({obj}).{rid(f.getter.name)}()"
            if getattr(e, "take_ok", False):
                return f"std::mem::take(&mut {self.place_mut(e)})"
            code = self.field_access(obj, st.info if isinstance(st, ClassTy) else None, f, False,
                                     this_obj=isinstance(e.obj, A.This))
            if isinstance(st, ClassTy) and is_ref_class(st.info):
                return self.ref_read(code, f.ty, e.ty if e.ty is not None else f.ty, mode, f)
            if isinstance(e.ty, RefTy) and not isinstance(f.ty, RefTy):
                return code if mode == "place" else f"&({code})"
            return self.read(code, e.ty if e.ty is not None else f.ty, mode)
        if k == "await":
            if getattr(self.ctx, "async_", False):
                return f"({self.place(e.obj)}).wait().await"
            return f"({self.gen(e.obj)}).await_()"
        if k == "static_val":
            v = e.static_var
            if v.mutable:
                return f"{self.var_code(v)}.get()"
            if mode == "value" and not is_cheap(v.ty) and not isinstance(v.ty, RefTy):
                return f"({self.var_code(v)}).clone()"
            return self.read(self.var_code(v), v.ty, mode)
        if k == "builtin_prop" and isinstance(e.obj_ty, EnumTy):
            return f"({self.place(e.obj)}).{e.name}()"
        if k == "builtin_prop":
            obj = self.place(e.obj)
            bt = e.obj_ty
            if bt in (STRING, SBUILDER):
                return f"({obj}).length()"
            if isinstance(bt, ListTy):
                if e.name == "size":
                    return f"(({obj}).len() as i64)"
                if e.name == "lastIndex":
                    return f"(({obj}).len() as i64 - 1)"
                if e.name == "indices":
                    return f"IntRange::until(0, ({obj}).len() as i64)"
            if isinstance(bt, MapTy):
                if e.name == "size":
                    return f"({obj}).size()"
                if e.name == "keys":
                    return f"({obj}).keys()"
                if e.name == "values":
                    return f"({obj}).values()"
                if e.name == "entries":
                    return f"({obj}).iter_pairs().map(|(__k, __v)| MapEntry::__make(__k.clone(), __v.clone())).collect::<Vec<_>>()"
        return f"/* member {e.name} */"

    def g_Index(self, e, mode):
        if e.kind == "operator":
            return self.op_call(e)
        if e.kind == "ptr":
            return f"({self.gen(e.obj)}).get({self.gen(e.index)})"
        obj = self.place(e.obj)
        idx = self.gen(e.index)
        if e.kind == "list":
            code = f"lget(&({obj}), {idx})"
            if is_cheap(e.ty):
                return f"{code}.clone()" if not is_copy(e.ty) else f"(*{code})"
            return code
        if e.kind == "map":
            return f"({obj}).get({self.ref_of(e.index)}).cloned()"
        if e.kind == "string":
            return f"({obj}).char_at({idx})"
        return "()"

    def g_Unary(self, e, mode):
        if getattr(e, "op_method", None) is not None:
            return self.op_call(e)
        o = self.gen(e.operand)
        if e.op == "-" and getattr(self.ctx, "unchecked", False) and self.is_int(e.ty):
            return f"({o}).wrapping_neg()"
        return f"({e.op}{o})"

    def cmp_operand(self, x):
        t = strip_ref(x.ty)
        if is_copy(t) or t is NULL:
            return self.gen(x)
        return f"(*{self.ref_of(x)})"

    def op_call(self, e):
        m = e.op_method
        recv = self.recv_code(e.op_recv, m.is_mut)
        name = getattr(m, "native", None) or rid(m.name)
        return f"{recv}.{name}({self.gen_args(e.op_resolved, m.owner is not None and m.owner.polymorphic)})"

    def g_Binary(self, e, mode):
        if e.op == "&&" and self.has_pattern(e):
            return f"(if {self.pattern_head(e)} {{ true }} else {{ false }})"
        op = e.op
        if getattr(e, "op_method", None) is not None:
            call = self.op_call(e)
            if getattr(e, "op_compare", False):
                return f"({call} {op} 0)"
            return call
        if op in ("&&", "||"):
            sc = getattr(e, "smart", None)
            if getattr(e, "chain", None):
                parts = []
                for cnd, x in e.chain:
                    if x:
                        parts.append(f"let Some({self.smart_name(x)}) = {self.smart_source(x[0], x[1], x[2])}")
                    else:
                        parts.append(f"({self.gen(cnd)})")
                return f"(if {' && '.join(parts)} {{ true }} else {{ false }})"
            left = self.gen(e.left)
            if sc:
                v, kind, target = sc
                pat_src = self.smart_source(v, kind, target)
                if op == "||":
                    return f"(match {pat_src} {{ Some({self.smart_name(sc)}) => {self.gen(e.right)}, None => true }})"
                return f"(match {pat_src} {{ Some({self.smart_name(sc)}) => {self.gen(e.right)}, None => false }})"
            return f"({left} {op} {self.gen(e.right)})"
        if op == "in":
            rt = strip_ref(e.right.ty)
            r = self.place(e.right)
            l = self.ref_of(e.left)
            if rt is RANGE:
                return f"({r}).contains({l})"
            if isinstance(rt, ListTy):
                return f"({r}).contains({l})"
            if isinstance(rt, MapTy):
                return f"({r}).contains_key({l})"
            if rt is STRING:
                return f"({r}).contains({l})"
        if getattr(e, "string_concat", False):
            fmt, args = [], []
            self.fmt_pieces(e, fmt, args)
            if not args:
                return f"Str::new({rust_str(''.join(fmt))})"
            return f"Str::from(format!({rust_str(''.join(fmt))}, {', '.join(args)}))"
        if op in ("==", "!=") and getattr(e, "any_eq", False):
            a, o = (e.left, e.right) if strip_ref(e.left.ty) is ANY else (e.right, e.left)
            code = f"({self.place(a)}).eq_val(&({self.gen(o)}))"
            return code if op == "==" else f"(!{code})"
        if op in ("==", "!="):
            if getattr(e, "null_cmp", False):
                side = e.left if isinstance(e.right, A.NullLit) else e.right
                if isinstance(side, A.NullLit):
                    return "true" if op == "==" else "false"
                s = self.place(side)
                return f"({s}).is_none()" if op == "==" else f"({s}).is_some()"
            lt, rt = strip_ref(e.left.ty), strip_ref(e.right.ty)
            l = self.cmp_operand(e.left)
            r = self.cmp_operand(e.right)
            # Int? == Int  etc.
            if isinstance(lt, NullableTy) and not isinstance(rt, NullableTy):
                r = f"Some({self.gen(e.right)})"
                l = f"({self.place(e.left)}).clone()" if not is_copy(lt) else self.gen(e.left)
            elif isinstance(rt, NullableTy) and not isinstance(lt, NullableTy):
                l = f"Some({self.gen(e.left)})"
                r = f"({self.place(e.right)}).clone()" if not is_copy(rt) else self.gen(e.right)
            return f"({l} {op} {r})"
        if op in ("<", ">", "<=", ">="):
            return f"({self.cmp_operand(e.left)} {op} {self.cmp_operand(e.right)})"
        l = self.gen(e.left)
        r = self.gen(e.right)
        if op in WRAP_OPS and getattr(self.ctx, "unchecked", False) and self.is_int(e.ty):
            return f"({l}).{WRAP_OPS[op]}({r})"         # @unchecked: wraps around instead of stopping
        return f"({l} {op} {r})"

    def is_int(self, t):
        t = strip_ref(t)
        return t is INT or t in CINTS

    def native_range(self, e):
        """A for loop over a step-1 range uses Rust's own range, which the optimizer turns into a plain
        counting loop (Nova's general IntRange handles steps and overflow at every iteration)."""
        if isinstance(e, A.RangeExpr) and e.step is None:
            a, b = self.gen(e.start), self.gen(e.end)
            if e.kind == "until":
                return f"({a})..({b})"
            if e.kind == "..":
                return f"({a})..=({b})"
            return f"(({b})..=({a})).rev()"
        if isinstance(e, A.Member) and e.name == "indices" and isinstance(getattr(e, "obj_ty", None), ListTy):
            return f"0_i64..(({self.place(e.obj)}).len() as i64)"
        return None

    def g_RangeExpr(self, e, mode):
        a = self.gen(e.start)
        b = self.gen(e.end)
        if e.kind == "..":
            code = f"IntRange::inclusive({a}, {b})"
        elif e.kind == "until":
            code = f"IntRange::until({a}, {b})"
        else:
            code = f"IntRange::down_to({a}, {b})"
        if e.step is not None:
            code += f".step({self.gen(e.step)})"
        return code

    def g_NotNull(self, e, mode):
        inner = self.place(e.expr)
        if e.kind == "result":
            return f"({inner}).clone().unwrap_or_else(|e| panic!(\"{{}}\", show(&e)))"
        bt = strip_ref(e.expr.ty)
        if isinstance(e.expr.ty, RefTy) or (isinstance(bt, NullableTy) and not is_cheap(bt.inner) and mode == "place"):
            if isinstance(e.expr.ty, RefTy):
                return f"({inner}).as_ref().expect(\"value was null\")"
        if isinstance(bt, NullableTy) and not is_cheap(bt.inner):
            return f"({self.gen(e.expr)}).expect(\"value was null\")"
        return f"({self.gen(e.expr)}).expect(\"value was null\")"

    def g_Elvis(self, e, mode):
        lt = strip_ref(e.left.ty)
        right_ty = e.right.ty
        target = e.ty
        if isinstance(lt, NullableTy):
            left = self.gen(e.left)
            if right_ty is NOTHING:
                r = self.gen(e.right)
                return f"(match {left} {{ Some(__v) => __v, None => {{ {r} }} }})"
            r = self.coerce(self.gen(e.right), right_ty, target)
            lv = self.coerce("__v", lt.inner, target)
            return f"(match {left} {{ Some(__v) => {lv}, None => {r} }})"
        return self.gen(e.left)

    def g_Try(self, e, mode):
        ds = " ".join(self.fn_defers())
        if not ds:
            return f"({self.gen(e.expr)})?"
        if isinstance(strip_ref(e.expr.ty), NullableTy):
            return f"(match {self.gen(e.expr)} {{ Some(__v) => __v, None => {{ {ds} return None; }} }})"
        return (f"(match {self.gen(e.expr)} {{ Ok(__v) => __v, Err(__e) => {{ {ds} "
                f"return Err(::std::convert::From::from(__e)); }} }})")

    def ref_downcast(self, obj_code, si, ti):
        """Option<Target> for a ref/shared hierarchy class (a new handle to the same object)."""
        peek = ".peek()" if "shared" in ti.modifiers else ""
        if si.ref_dyn:
            return f"(if ({obj_code}).0{peek}.__is_{ti.name}() {{ Some({ti.name}(({obj_code}).0.clone())) }} else {{ None }})"
        # an interface value: it holds the handle type it was made from
        alts = [f"({obj_code}).__any().downcast_ref::<{k.name}>().and_then(|__h| if __h.0{peek}.__is_{ti.name}() "
                f"{{ Some({ti.name}(__h.0.clone())) }} else {{ None }})" for k in self.ref_family(ti.root())]
        return alts[0] + "".join(f".or_else(|| {a})" for a in alts[1:])

    def any_cast(self, obj_code, target, owned):
        """Option<&T> (or Option<T> when owned) from an Any value."""
        if isinstance(target, ClassTy) and target.info.ref_dyn:
            ti = target.info
            peek = ".peek()" if "shared" in ti.modifiers else ""
            alts = [f"({obj_code}).get::<{k.name}>().and_then(|__h| if __h.0{peek}.__is_{ti.name}() "
                    f"{{ Some({ti.name}(__h.0.clone())) }} else {{ None }})" for k in self.ref_family(ti.root())]
            return alts[0] + "".join(f".or_else(|| {a})" for a in alts[1:])
        if isinstance(target, ClassTy) and (target.info.polymorphic or target.info.is_interface):
            q = target.info
            alts = [f"({obj_code}).get::<::std::boxed::Box<dyn {self.trait_ref(target)}>>().map(|__b| &**__b)"]
            for anc in self.any_storage_roots(q):
                alts.append(f"({obj_code}).get::<::std::boxed::Box<dyn {self.trait_name(anc)}>>().and_then(|__b| __b.__as_{q.name}())")
            for k in [q] + q.descendants():
                if not k.polymorphic and not k.is_interface and not k.tparams:
                    alts.append(f"({obj_code}).get::<{self.rty_unboxed(ClassTy(k))}>().map(|__x| __x as &dyn {self.trait_name(q)})")
            code = alts[0] + "".join(f".or_else(|| {a})" for a in alts[1:])
            return f"({code}).map(|__x| __x.__clone_{q.name}())" if owned else code
        rt = self.rty_unboxed(target) if isinstance(target, ClassTy) else self.rty(target)
        alts = [f"({obj_code}).get::<{rt}>()"]
        if isinstance(target, ClassTy):
            for anc in self.any_storage_roots(target.info):
                alts.append(f"({obj_code}).get::<::std::boxed::Box<dyn {self.trait_name(anc)}>>()"
                            f".and_then(|__b| __b.__any().downcast_ref::<{rt}>())")
        code = alts[0] + "".join(f".or_else(|| {a})" for a in alts[1:])
        return f"({code}).cloned()" if owned else code

    def any_storage_roots(self, info):
        """Polymorphic classes and interfaces whose boxed values may hold an `info` inside an Any."""
        out = []
        for c in self.c.classes.values():
            if c is info or c.tparams or not (c.polymorphic or c.is_interface):
                continue
            if info.is_subclass_of(c):
                out.append(c)
        return out

    def downcast_code(self, obj_code, st, target):
        """Code of type Option<&Target> (or Option<&dyn I_Target>)."""
        if st is ANY or (isinstance(st, NullableTy) and st.inner is ANY):
            if isinstance(st, NullableTy):
                return f"({obj_code}).as_ref().and_then(|__dv| {self.any_cast('__dv', target, False)})"
            return self.any_cast(obj_code, target, False)
        if isinstance(st, NullableTy):
            inner = self.downcast_code("__dv", st.inner, target)
            return f"({obj_code}).as_ref().and_then(|__dv| {inner})"
        ti = target.info
        si = st.info
        if ti.ref_dyn and (si.ref_dyn or si.is_interface):
            return self.ref_downcast(obj_code, si, ti)
        if not si.polymorphic and not si.is_interface:
            # the static type is a final class: the answer is known at compile time
            if si.is_subclass_of(ti):
                if ti.polymorphic:
                    return f"Some(&*({obj_code}) as &dyn {self.trait_name(ti)})" if si.boxed else \
                        f"Some(&({obj_code}) as &dyn {self.trait_name(ti)})"
                return f"Some(&*({obj_code}))" if si.boxed else f"Some(&({obj_code}))"
            return "None"
        if ti.polymorphic:
            return f"({obj_code}).__as_{ti.name}()"
        return f"({obj_code}).__any().downcast_ref::<{self.rty_unboxed(target)}>()"

    def is_obj(self, t):
        """A class type stored in a Box (open/abstract/interface, or self-referencing)."""
        t = strip_ref(t)
        return isinstance(t, ClassTy) and (t.info.polymorphic or t.info.boxed)

    def rep_box(self, e):
        """For an expression of borrowed object type: does the Rust value point at the Box?"""
        if isinstance(e, A.Name) and getattr(e, "kind", None) == "var":
            return getattr(e.var, "box_ref", False)
        if isinstance(e, A.Name) and getattr(e, "kind", None) == "field":
            return True
        if isinstance(e, (A.Index, A.Member)):
            return True
        if isinstance(e, A.NotNull):
            return self.rep_box(e.expr)
        if isinstance(e, A.AsExpr):
            return False
        if isinstance(e, A.Call) and getattr(e, "kind", None) == "builtin_method":
            return True
        return True

    def obj_ref(self, e):
        """Code of type &dyn Trait (or &Name for a boxed final class) for an object expression."""
        if isinstance(e.ty, RefTy):
            code = self.gen(e)
            return f"&**({code})" if self.rep_box(e) and self.is_obj(e.ty) else code
        if self.is_obj(e.ty):
            return f"&*({self.place(e)})"
        return f"&({self.place(e)})"

    def has_ref(self, t):
        if isinstance(t, RefTy):
            return True
        if isinstance(t, NullableTy):
            return self.has_ref(t.inner)
        return False

    def rty_unboxed(self, t):
        name = t.info.name
        if t.args:
            name += "<" + ", ".join(self.rty(a) for a in t.args) + ">"
        return name

    def smart_source(self, v, kind, target):
        """The expression to pattern-match `Some(name)` against for a smart cast."""
        name = self.var_code(v)
        vt = v.ty
        if kind == "nonnull":
            inner = strip_ref(vt).inner
            if isinstance(vt, RefTy):
                return f"({name}).as_ref()" if not is_cheap(inner) else f"({name}).clone()"
            if is_copy(inner):
                return name
            if is_cheap(inner):
                return f"{name}.clone()"
            return f"(&{name})"
        if kind == "downcast":
            return self.downcast_code(name, strip_ref(vt), target)
        if kind == "anycast":
            st = strip_ref(vt)
            code = self.downcast_code(name, st, target)
            return f"({code}).cloned()" if is_cheap(target) else code
        return name

    def g_IsExpr(self, e, mode):
        if getattr(e, "pattern", None) is not None:
            return f"(if {self.pattern_head(e)} {{ true }} else {{ false }})"
        st = strip_ref(e.expr.ty)
        target = e.target
        obj = self.place(e.expr)
        if isinstance(st, UnionTy) or (isinstance(st, NullableTy) and isinstance(st.inner, UnionTy)):
            u = st if isinstance(st, UnionTy) else st.inner
            pat = f"{u.info.name}::{u.info.variant_name(target)}(_)"
            if isinstance(st, NullableTy):
                pat = f"Some({pat})"
            code = f"matches!(&({obj}), {pat})" if not isinstance(st, NullableTy) else f"matches!(&({obj}), {pat})"
        else:
            code = f"({self.downcast_code(obj, st, target)}).is_some()"
        return f"(!{code})" if e.negated else code

    def g_AsExpr(self, e, mode):
        if e.kind == "anycast":
            code = self.any_cast(self.place(e.expr), e.target, True)
            return code if e.safe else f"({code}).expect(\"value is not a {e.target}\")"
        if e.kind == "upcast":
            return self.coerce(self.gen(e.expr), strip_ref(e.expr.ty), e.target)
        st = strip_ref(e.expr.ty)
        return self.downcast_code(self.place(e.expr), st, e.target)

    def g_BlockExpr(self, e, mode):
        return self.block_expr(e.block, e.ty)

    # ------------------------------------------------------------ if / when
    def g_IfExpr(self, e, mode):
        return self.gen_if(e, e.ty if e.is_expr else None)

    def branch_code(self, block, value_ty, bind=None):
        if isinstance(block, A.IfExpr):
            return "{ " + self.gen_if(block, value_ty) + " }"
        return self.block_expr(block, value_ty, bind)

    def conj(self, cond):
        if isinstance(cond, A.Binary) and cond.op == "&&":
            return self.conj(cond.left) + self.conj(cond.right)
        return [cond]

    def pattern_head(self, cond):
        """`a is P(x) && b` -> the parts of a Rust `if let` chain (names bound for what follows)."""
        parts = []
        for c in self.conj(cond):
            if isinstance(c, A.IsExpr) and getattr(c, "pattern", None) is not None:
                ref = self.gen(c.expr) if isinstance(c.expr.ty, RefTy) else f"&({self.place(c.expr)})"
                chain = []
                self.pat_chain(c.pattern, ref, chain)
                parts += chain or ["true"]
            else:
                parts.append(f"({self.gen(c)})")
        return " && ".join(parts)

    def has_pattern(self, cond):
        return any(isinstance(c, A.IsExpr) and getattr(c, "pattern", None) is not None for c in self.conj(cond))

    def gen_if(self, e, value_ty):
        vt = value_ty if (value_ty is not None and value_ty is not UNIT) else None
        sc = e.smart
        if getattr(e, "pattern_cond", False):
            head = "if " + self.pattern_head(e.cond)
            then = self.branch_code(e.then, vt)
            if e.els is None:
                return f"{head} {then}"
            if isinstance(e.els, A.IfExpr):
                return f"{head} {then} else {self.gen_if(e.els, vt)}"
            return f"{head} {then} else {self.branch_code(e.els, vt)}"
        if sc:
            v, kind, target = sc
            head = f"if let Some({self.smart_name(sc)}) = {self.smart_source(v, kind, target)}"
        elif getattr(e, "smarts", None):
            parts = []
            for cnd, x in e.smarts:
                if x:
                    parts.append(f"let Some({self.smart_name(x)}) = {self.smart_source(x[0], x[1], x[2])}")
                else:
                    parts.append(f"({self.gen(cnd)})")
            head = "if " + " && ".join(parts)
        else:
            neg = getattr(e, "neg_smart", None) if e.els is not None else None
            if neg:
                # if (x == null) A else B   ==>   if let Some(x) = .. { B } else { A }
                v, kind, target = neg
                head = f"if let Some({self.smart_name(neg)}) = {self.smart_source(v, kind, target)}"
                then = self.branch_code(e.els, vt)
                els = self.branch_code(e.then, vt)
                return f"{head} {then} else {els}"
            head = f"if {self.gen(e.cond)}"
        then = self.branch_code(e.then, vt)
        if e.els is None:
            return f"{head} {then}"
        if isinstance(e.els, A.IfExpr):
            return f"{head} {then} else {self.gen_if(e.els, vt)}"
        return f"{head} {then} else {self.branch_code(e.els, vt)}"

    def g_WhenExpr(self, e, mode):
        return self.gen_when(e, e.ty if e.is_expr else None)

    def gen_when(self, e, value_ty):
        vt = value_ty if (value_ty is not None and value_ty is not UNIT) else None
        st = e.subject_ty
        pre = ""
        subj = None
        if e.subject is not None:
            if isinstance(e.subject, A.Name) and getattr(e.subject, "kind", None) == "var":
                subj = e.subject
            else:
                tmpname = self.tmp("w")
                pre = f"let {tmpname} = {self.gen(e.subject)}; "
                subj = A.Name(e.subject.loc, tmpname)
                subj.kind = "var"
                subj.var = VarInfo(tmpname, e.subject.ty, False)
                subj.ty = e.subject.ty
        parts = []
        else_code = None
        for br in e.branches:
            body = self.branch_code(br.body, vt)
            guard = getattr(br, "guard", None)
            if not br.conds and guard is None:
                else_code = body
                continue
            gcode = f" && ({self.gen(guard)})" if guard is not None else ""
            if not br.conds:
                parts.append(f"if {self.gen(guard)} {body}")
                continue
            if any(isinstance(c, A.Pattern) for c in br.conds):
                sref = self.subject_ref(subj)
                if len(br.conds) == 1:
                    chain = []
                    self.pat_chain(br.conds[0], sref, chain)
                    parts.append(f"if {' && '.join(chain) or 'true'}{gcode} {body}")
                else:
                    tests = []
                    for c in br.conds:
                        if isinstance(c, A.Pattern):
                            chain = []
                            self.pat_chain(c, sref, chain)
                            tests.append(f"(if {' && '.join(chain) or 'true'} {{ true }} else {{ false }})")
                        else:
                            tests.append(self.when_cond(c, subj, st))
                    parts.append(f"if ({' || '.join(tests)}){gcode} {body}")
                continue
            sc = br.smart
            if sc:
                v, kind, target = sc
                if kind == "union":
                    u = strip_ref(v.ty)
                    if isinstance(u, NullableTy):
                        u = u.inner
                    head = f"if let {u.info.name}::{u.info.variant_name(target)}({self.smart_name(sc)}) = &{self.var_code(v)}" \
                        if not isinstance(v.ty, RefTy) else \
                        f"if let {u.info.name}::{u.info.variant_name(target)}({self.smart_name(sc)}) = {self.var_code(v)}"
                else:
                    head = f"if let Some({self.smart_name(sc)}) = {self.smart_source(v, kind, target)}"
                parts.append(f"{head}{gcode} {body}")
                continue
            conds = []
            for c in br.conds:
                conds.append(self.when_cond(c, subj, st))
            cond = " || ".join(conds)
            parts.append(f"if ({cond}){gcode} {body}" if gcode else f"if {cond} {body}")
        if else_code is None:
            if vt is not None or e.exhaustive:
                else_code = "{ unreachable!() }" if parts else None
        code = " else ".join(parts)
        if else_code is not None:
            code = f"{code} else {else_code}" if parts else else_code
        if not code:
            code = "{}"
        if pre:
            return "{ " + pre + code + " }"
        return code

    def subject_ref(self, subj):
        """Code of type &T for the `when` subject."""
        v = getattr(subj, "var", None)
        if v is not None and isinstance(v.ty, RefTy) and not getattr(v, "cell", False):
            return self.place(subj)
        return f"&({self.place(subj)})"

    def pat_chain(self, p, code, out):
        """Append `if let`-chain parts testing pattern p against `code` (of type &T) and binding its names."""
        k = p.kind
        t = p.subject_ty
        if k == "wild":
            return
        if k == "bind":
            out.append(f"let {self.var_name(p.var)} = ({code}).clone()")
            return
        if k == "value":
            if isinstance(p.expr, A.NullLit):
                out.append(f"({code}).is_none()")
                return
            val = self.coerce(self.gen(p.expr), p.expr.ty, t)
            out.append(f"(*{code}) == ({val})")
            return
        if k == "range":
            out.append(f"({self.place(p.expr)}).contains({code})")
            return
        if k == "is":
            if isinstance(t, UnionTy):
                out.append(f"matches!({code}, {t.info.name}::{t.info.variant_name(p.target)}(_))")
            else:
                out.append(f"({self.downcast_code(f'(*{code})', t, p.target)}).is_some()")
            return
        cur = code
        inner = getattr(p, "inner_ty", t)
        if getattr(p, "nullable", False):
            n = self.tmp("pn")
            out.append(f"let Some({n}) = ({code}).as_ref()")
            cur = n
        if k == "list":
            fixed = len(p.subs)
            rest = p.rest
            out.append(f"({cur}).len() {'>=' if rest is not None else '=='} {fixed}")
            before = p.rest_at if rest is not None else fixed
            for i, sub in enumerate(p.subs):
                idx = str(i) if i < before else f"({cur}).len() - {fixed - i}"
                self.pat_chain(sub, f"&({cur})[{idx}]", out)
            if rest not in (None, "_"):
                out.append(f"let {self.var_name(p.rest_var)} = ({cur})[{before}..({cur}).len() - {fixed - before}].to_vec()")
            return
        # class pattern
        target = p.target
        if p.need_test:
            n = self.tmp("pc")
            if isinstance(inner, UnionTy):
                out.append(f"let {inner.info.name}::{inner.info.variant_name(target)}({n}) = {cur}")
            else:
                out.append(f"let Some({n}) = {self.downcast_code(f'(*{cur})', inner, target)}")
            cur = n
        info = target.info
        for sub, f in zip(p.subs, getattr(p, "fields", [])):
            if sub.kind == "wild":
                continue
            fa = self.field_access(f"(*{cur})", info, f, False)
            self.pat_chain(sub, f"&({fa})", out)

    def when_cond(self, c, subj, st):
        if isinstance(c, A.IsPattern):
            target = c.target
            obj = self.place(subj)
            if isinstance(st, UnionTy):
                code = f"matches!(&({obj}), {st.info.name}::{st.info.variant_name(target)}(_))"
            else:
                code = f"({self.downcast_code(obj, st, target)}).is_some()"
            return f"(!{code})" if c.negated else code
        if isinstance(c, A.Binary) and c.op == "in" and c.left is None:
            rt = strip_ref(c.right.ty)
            r = self.place(c.right)
            if isinstance(rt, MapTy):
                return f"({r}).contains_key({self.ref_of(subj)})"
            return f"({r}).contains({self.ref_of(subj)})"
        if subj is None:
            return self.gen(c)
        b = A.Binary(c.loc, "==", subj, c)
        b.ty = BOOL
        if isinstance(c, A.NullLit):
            b.null_cmp = True
        return self.g_Binary(b, "value")

    # ------------------------------------------------------------ lambdas
    def g_Lambda(self, e, mode, by_ref=None, move=False, as_async=False):
        saved = getattr(self.ctx, "async_", False)
        self.ctx.async_ = as_async
        try:
            return self.g_Lambda_async_wrap(e, mode, by_ref, move, as_async)
        finally:
            self.ctx.async_ = saved

    def g_Lambda_async_wrap(self, e, mode, by_ref=None, move=False, as_async=False):
        self.defer_frames.append({"kind": "fn", "label": None, "items": []})
        try:
            return self.g_Lambda_inner(e, mode, by_ref, move, as_async)
        finally:
            self.defer_frames.pop()

    def g_Lambda_inner(self, e, mode, by_ref=None, move=False, as_async=False):
        """by_ref: list of bools; param i is received as &T (list helpers)."""
        ps = []
        binds = []
        for i, (p, t) in enumerate(zip(e.params, e.param_tys)):
            name = rid(p.name)
            if by_ref and by_ref[i]:
                if isinstance(t, RefTy):
                    ps.append(f"{name}: &{self.rty(t.inner)}")
                else:
                    ps.append(f"__p{i}: &{self.rty(t)}")
                    binds.append(f"let mut {name}: {self.rty(t)} = (*__p{i}).clone();")
            else:
                ps.append(f"mut {name}: {self.rty(t)}" if not isinstance(t, RefTy) else f"{name}: {self.rty(t)}")
        ret = e.ret_ty
        saved_ret = self.ctx.ret
        r = "" if ret in (UNIT, None, NOTHING, ERROR) else f" -> {self.rty(ret)}"
        stored = getattr(e, "stored", False) and not by_ref
        outer = []
        if stored:
            for v in getattr(e, "captures", []):
                if getattr(v, "cell", False):
                    outer.append(f"let {self.var_name(v)} = {self.var_name(v)}.clone();")
                    continue
                name = self.var_code(v)
                if is_copy(v.ty):
                    continue
                if is_cheap(v.ty):
                    outer.append(f"let {name} = {name}.clone();")
                else:
                    outer.append(f"let __cap_{name} = {name}.clone();")
                    binds.append(f"let {name} = __cap_{name}.clone();")
        if stored and getattr(e, "uses_this", False):
            # the stored function keeps its own copy of the object
            if getattr(self.ctx, "trait_this", False):
                outer.append(f"let __this_c = this.__clone_{self.ctx.cls.name}();")
                binds.insert(0, "let this = &*__this_c;")
            else:
                outer.append("let __this_c = this.clone();")
                binds.insert(0, "let this = &__this_c;")
        body = self.block_expr(e.body, ret if ret not in (UNIT, None) else None,
                               extra_bind=" ".join(binds) if binds else None)
        kw = "move " if (move or stored) else ""
        if as_async:
            return f"(async move {body})"
        code = f"({kw}|{', '.join(ps)}|{r} {body})"
        if stored:
            code = self.nfn(FnTy(list(e.param_tys), ret), code)
            if outer:
                code = f"{{ {' '.join(outer)} {code} }}"
        return code

    def lam(self, e, i, by_ref):
        v = e.args[i].value
        if isinstance(v, A.Lambda):
            return self.g_Lambda(v, "value", by_ref)
        ft = strip_ref(v.ty)
        if not isinstance(ft, FnTy):
            return self.gen(v)
        ps, args = [], []
        for j, pt in enumerate(ft.params):
            if by_ref and j < len(by_ref) and by_ref[j]:
                ps.append(f"__a{j}: &{self.rty(pt)}")
                args.append(f"(*__a{j}).clone()")
            else:
                ps.append(f"__a{j}: {self.rty(pt)}")
                args.append(f"__a{j}")
        fv = getattr(v, "var", None) if isinstance(v, A.Name) else None
        if fv is not None:
            return f"(|{', '.join(ps)}| ({self.var_code(fv)})({', '.join(args)}))"
        return f"{{ let __f = {self.gen(v)}; move |{', '.join(ps)}| (__f)({', '.join(args)}) }}"

    def g_JumpExpr(self, e, mode):
        return self.block_expr(A.Block(e.loc, [e.stmt]), None)

    def g_ObjectExpr(self, e, mode):
        vals = []
        for n, v, t in e.caps:
            code = self.var_code(v)
            if isinstance(v.ty, RefTy):
                code = f"(*{code})" if is_copy(v.ty.inner) else f"({code}).clone()"
            elif not is_copy(t):
                code = f"{code}.clone()"
            vals.append(code)
        return f"{e.info.name}::__make({', '.join(vals)})"

    def extern_call(self, e):
        f = e.fun
        binds, args = [], []
        for i, (kind, a, pt) in enumerate(e.resolved):
            v = a.value
            if pt is CSTR:
                binds.append(f"let __cs{i} = NCStr::new(&({self.place(v)}));")
                args.append(f"__cs{i}.ptr()")
            else:
                args.append(self.coerce(self.gen(v), v.ty, pt))
        call = f"__ffi::{f.name}({', '.join(args)})"
        if getattr(f, "cstr_ret", False):
            call = f"cstr_to_str({call})"
        return f"{{ {' '.join(binds)} {call} }}" if binds else call

    def gen_ffi(self):
        externs = [f for f in self.c.funs.values() if getattr(f, "is_extern", False)]
        if not externs:
            return
        self.emit("mod __ffi {")
        self.emit("    use super::*;")
        groups = {}
        for f in externs:
            groups.setdefault((f.link, f.abi), []).append(f)
        for (link, abi), fs in groups.items():
            if link:
                self.emit(f'    #[link(name = "{link}")]')
            self.emit(f'    unsafe extern "{abi}" {{')
            for f in fs:
                ps = ", ".join(f"{rid(p.name)}: {self.rty(p.ty)}" for p in f.params)
                ret = CSTR if getattr(f, "cstr_ret", False) else f.ret
                r = "" if ret in (UNIT, None) else f" -> {self.rty(ret)}"
                self.emit(f"        pub fn {f.name}({ps}){r};")
            self.emit("    }")
        self.emit("}")
        self.emit()

    def gen_exports(self):
        if self.c.exports_to == "Kotlin":
            return               # androidgen.jni_rust writes them
        exports = [f for f in self.c.funs.values() if getattr(f, "is_export", False)]
        if self.c.exports_to is None:       # not a library build: some may be for Kotlin only
            exports = [f for f in exports if all(self.c.c_type_ok(p.ty) for p in f.params)
                       and self.c.c_type_ok(self.c.fun_ret(f, None), ret=True)]
        for f in exports:
            ps, args = [], []
            for p in f.params:
                n = rid(p.name)
                if p.ty is STRING:
                    ps.append(f"{n}: *const ::std::ffi::c_char")
                    args.append(f"unsafe {{ cstr_arg({n}) }}")
                else:
                    ps.append(f"{n}: {self.rty(p.ty)}")
                    args.append(n)
            ret = self.c.fun_ret(f, None)
            call = f"{self.fname(f)}({', '.join(args)})"
            if ret is STRING:
                r, body = " -> *mut ::std::ffi::c_char", f"str_to_c(&{call})"
            else:
                r, body = ("" if ret in (UNIT, None) else f" -> {self.rty(ret)}"), call
            self.emit("#[unsafe(no_mangle)]")
            self.emit(f'pub extern "C" fn {f.name}({", ".join(ps)}){r} {{ {body} }}')
        if exports and any(self.c.fun_ret(f, None) is STRING for f in exports):
            self.emit("#[unsafe(no_mangle)]")
            self.emit("pub extern \"C\" fn nova_free_string(p: *mut ::std::ffi::c_char) { unsafe { free_c_string(p) } }")

    def g_UnsafeBlock(self, e, mode):
        t = e.ty if e.ty not in (UNIT, NOTHING, None) else None
        return "unsafe " + self.block_expr(e.block, t)

    def native_fish(self, f, e):
        """`::<T>` for a generic native call whose type arguments are known (e.g. Json.decode<User>)."""
        sub = getattr(e, "subst", None) or {}
        if not f.type_params or not all(tv.name in sub for tv in f.type_params):
            return ""
        import re as _re
        if all(any(_re.search(rf"\b{tv.name}\b", str(p.ty)) for p in f.params) for tv in f.type_params):
            return ""          # Rust infers them from the arguments (and an open class stays boxed)
        ts = [sub[tv.name] for tv in f.type_params]
        if any(t is ERROR or t is None for t in ts):
            return ""
        return "::<" + ", ".join(self.rty(t) for t in ts) + ">"

    def g_TemplateValue(self, e, mode):
        texts, vals = [], []
        cur = ""
        for p in e.parts:
            if isinstance(p, str):
                cur += p
            else:
                texts.append(cur)
                cur = ""
                t = p.ty
                if strip_ref(t) is ANY:
                    vals.append(f"({self.gen(p)}).clone()")
                else:
                    vals.append(f"NAny::new(({self.gen(p)}).clone())")
        texts.append(cur)
        return (f"NTemplate::new(vec![{', '.join('Str::new(' + rust_str(x) + ')' for x in texts)}], "
                f"vec![{', '.join(vals)}])")

    def g_ClassLit(self, e, mode):
        t = e.target
        if isinstance(t, TVar):
            return f"NTypeInfo::of::<{t.name}>()"
        return f"NTypeInfo::from_desc(&__REFLECT_{t.info.name})"

    def g_FunRef(self, e, mode):
        f = e.fun
        ps = ", ".join(f"__a{i}: {self.rty(p.ty)}" for i, p in enumerate(f.params))
        names = ", ".join(f"__a{i}" for i in range(len(f.params)))
        return self.nfn(strip_ref(e.ty), f"|{ps}| {self.fname(f)}({names})")

    # ------------------------------------------------------------ calls
    def gen_args(self, resolved, dyn_fn=False):
        out = []
        for kind, a, pt in resolved:
            if kind == "vararg":
                items = [self.coerce(self.gen(x), x.ty, pt.elem) for x in a]
                out.append(f"vec![{', '.join(items)}]")
            elif kind == "default":
                if isinstance(pt, RefTy) and a is not None and getattr(a, "ty", None) is not None \
                        and not isinstance(a.ty, RefTy):
                    code = ("&mut " if pt.mut else "&") + f"({self.coerce(self.gen(a), a.ty, pt.inner)})"
                else:
                    code = self.coerce(self.gen(a), a.ty, pt) if a is not None else "Default::default()"
                out.append(code)
            else:
                out.append(self.arg_code(a, pt, dyn_fn))
        return ", ".join(out)

    def needs_adapter(self, st, dt):
        """Does lending st as dt need an `out`/`in` conversion?"""
        st = strip_ref(st)
        if not (isinstance(st, ClassTy) and isinstance(dt, ClassTy) and dt.info.polymorphic and dt.info.tparams):
            return False
        if st.info is not dt.info and not st.info.is_subclass_of(dt.info):
            return False
        v = self.c.view(st, dt.info) if st.info is not dt.info else st
        return [a.key() for a in v.args] != [a.key() for a in dt.args]

    def arg_code(self, a: A.Arg, pt, dyn_fn=False):
        v = a.value
        if isinstance(pt, RefTy) and not pt.mut and self.needs_adapter(v.ty, pt.inner):
            st = strip_ref(v.ty)
            if isinstance(v.ty, RefTy):
                own = f"({self.gen(v)}).__clone_{st.info.name}()" if st.info.polymorphic else f"({self.gen(v)}).clone()"
            else:
                own = f"({self.place(v)}).clone()"
            return f"&*{self.coerce(own, st, pt.inner)}"
        if getattr(a, "generic_ref", False) and isinstance(pt, RefTy) and self.is_obj(pt.inner) \
                and isinstance(v, (A.Name, A.Member, A.This)) and not isinstance(v.ty, RefTy):
            return ("&mut " if pt.mut else "&") + (self.place_mut(v) if pt.mut else self.place(v))
        if isinstance(pt, RefTy) and self.is_obj(pt.inner) and not pt.mut:
            return self.obj_ref(v)
        if isinstance(pt, RefTy):
            if isinstance(v.ty, RefTy):
                code = self.place(v)          # pass the borrow on (not a copy of what it points to)
                if pt.mut:
                    return f"&mut *{code}"
                return code
            if a.ref == "mut":
                return f"&mut {self.place_mut(v)}"
            if getattr(a, "auto_ref", False) or a.ref == "ref":
                vt = strip_ref(v.ty)
                if isinstance(pt.inner, ListTy) and isinstance(vt, ListTy) and not isinstance(pt.inner, SliceTy) \
                        and vt.elem.key() != pt.inner.elem.key():
                    # ref List<Circle> where a ref List<Shape> is wanted: lend a converted copy
                    conv = self.coerce("__e.clone()", vt.elem, pt.inner.elem)
                    return f"&(({self.place(v)}).iter().map(|__e| {conv}).collect::<Vec<_>>())"
                if is_copy(pt.inner) and not isinstance(v, (A.Name, A.Member)):
                    return f"&({self.gen(v)})"
                return f"&{self.place(v)}" if isinstance(v, (A.Name, A.Member, A.This)) else f"&({self.gen(v)})"
        if isinstance(pt, FnTy):
            style = self.fn_style(pt, dyn_fn)
            if style == "storage":
                return self.gen(v)
            if isinstance(v, A.Lambda):
                code = self.gen(v)
                return f"&mut {code}" if style == "dynparam" else code
            return self.closure_arg(v, style)
        code = self.gen(v)
        return self.coerce(code, v.ty, pt)

    def closure_arg(self, v, style):
        """A function value passed where a closure parameter is expected."""
        fv = getattr(v, "var", None) if isinstance(v, A.Name) else None
        if fv is not None and getattr(fv, "fn_closure", None):
            name = self.var_code(fv)
            return f"&mut *{name}" if fv.fn_closure == "dyn" else f"&mut {name}"
        code = self.place(v)
        return f"&mut &*({code})" if style == "dynparam" else f"&*({code})"

    def g_Call(self, e, mode):
        if getattr(e, "kind", None) in ("method", "builtin_method", "ext") and getattr(e, "recv", None) is not None \
                and not getattr(e, "_hoisting", False):
            e._hoisting = True
            try:
                return self.hoisted(e.recv, e.args, lambda: self.g_Call(e, mode))
            finally:
                e._hoisting = False
        k = getattr(e, "kind", None)
        if k == "build_string":
            return f"({self.scope_fn(e)}).to_str()"
        if k == "run_block":
            t = e.run_ty
            return self.block_expr(e.args[0].value.body, t if t not in (UNIT, NOTHING) else None)
        if k == "fun" and getattr(e.fun, "is_extern", False):
            return self.extern_call(e)
        if k == "fun" and getattr(e.fun, "native", None) is not None:
            return f"{e.fun.native or e.fun.name}({self.gen_args(e.resolved)})"
        if k == "fun":
            f = e.fun
            name = self.fname(f) + self.native_fish(f, e)
            args = self.gen_args(e.resolved)
            for kind, ref in getattr(e, "ctx_args", []) or []:
                code = rid(ref) if kind == "param" else f"__ctx{ref}"
                args += (", " if args else "") + code
            for v in getattr(f, "captures", None) or []:
                args += (", " if args else "") + f"{self.var_name(v)}.clone()"
            return f"{name}({args})"
        if k == "invoke":
            ft = strip_ref(e.callee.obj.ty)
            if isinstance(ft, NullableTy):
                ft = ft.inner
            args = [self.coerce(self.gen(a.value), a.value.ty, pt) for a, pt in zip(e.args, ft.params)]
            binds = " ".join(f"let __a{i} = {a};" for i, a in enumerate(args))
            names = ", ".join(f"__a{i}" for i in range(len(args)))
            if getattr(e.callee, "safe", False):
                call = self.safe_call(e, lambda recv: f"({recv})({names})")
            else:
                call = f"({self.place(e.callee.obj)})({names})"
            return f"{{ {binds} {call} }}" if binds else call
        if k == "enum_method":
            m = e.fun
            recv = "this" if isinstance(e.recv, A.This) else f"({self.place(e.recv)})"
            return f"{recv}.{rid(m.name)}({self.gen_args(e.resolved)})"
        if k == "enum_valueof":
            return f"{e.enum.name}::__value_of(&({self.place(e.args[0].value)}))"
        if k == "enum_values":
            return f"{e.enum.name}::__entries()"
        if k == "static_call":
            f = e.fun
            if getattr(f, "native", None) is not None:
                nm = f.native or f.name
                if getattr(self.ctx, "async_", False) and (f.static_of.native, nm) in ASYNC_STATIC:
                    return f"{f.static_of.native}::{nm}_async({self.gen_args(e.resolved)}).await"
                return f"{f.static_of.native}::{nm}{self.native_fish(f, e)}({self.gen_args(e.resolved)})"
            return f"{f.static_of.name}::{rid(f.name)}({self.gen_args(e.resolved)})"
        if k == "ctor" and getattr(e.cls, "native", None):
            return f"{e.cls.native}::new({self.gen_args(e.resolved)})"
        if k == "ctor":
            info = e.cls
            targs = ""
            if info.tparams and isinstance(e.ty, ClassTy):
                targs = "::<" + ", ".join(self.rty(a) for a in e.ty.args) + ">"
            code = f"{info.name}{targs}::__make({self.gen_args(e.resolved)})"
            if info.boxed:
                code = f"::std::boxed::Box::new({code})"
            if info.polymorphic:
                code = f"(::std::boxed::Box::new({code}) as ::std::boxed::Box<dyn {self.trait_ref(e.ty)}>)"
            return code
        if k == "lambda":
            callee = self.place(e.callee)
            ft = strip_ref(e.callee.ty)
            args = [self.coerce(self.gen(a.value), a.value.ty, pt) for a, pt in zip(e.args, ft.params)]
            if not args:
                return f"({callee})()"
            binds = " ".join(f"let __a{i} = {a};" for i, a in enumerate(args))
            names = ", ".join(f"__a{i}" for i in range(len(args)))
            return f"{{ {binds} ({callee})({names}) }}"
        if k == "method" and getattr(e.fun, "native", None) is not None:
            m = e.fun
            name = m.native or m.name
            if getattr(e.callee, "safe", False):
                return self.safe_call(e, lambda recv: f"{recv}.{name}({self.gen_args(e.resolved)})")
            owner_native = getattr(m.owner, "native", None) if m.owner is not None else None
            if getattr(self.ctx, "async_", False) and name in ASYNC_IO.get(owner_native, ()):
                # socket I/O inside async code: wait for readiness without holding a thread
                return f"({self.place(e.recv)}).{name}_async({self.gen_args(e.resolved)}).await"
            return f"({self.place(e.recv)}).{name}({self.gen_args(e.resolved)})"
        if k == "method":
            m = e.fun
            dyn = m.owner is not None and m.owner.polymorphic
            if getattr(e.callee, "safe", False):
                return self.safe_call(e, lambda recv: f"{recv}.{rid(m.name)}({self.gen_args(e.resolved, dyn)})")
            recv = self.recv_code(e.recv, m.is_mut)
            fish = "" if dyn else self.native_fish(m, e)
            return f"{recv}.{rid(m.name)}{fish}({self.gen_args(e.resolved, dyn)})"
        if k == "super" and m_owner_ref_dyn(e):
            m = e.fun
            args = self.gen_args(e.resolved)
            impl = next((c for c in m.owner.chain() if m.name in c.methods and not c.methods[m.name].is_abstract), m.owner)
            return f"{impl.name}::__impl_{m.name}(&{impl.name}(this.0.clone()){', ' if args else ''}{args})"
        if k == "super":
            m = e.fun
            owner = m.owner
            args = self.gen_args(e.resolved, owner.polymorphic)
            if owner.is_interface:
                return f"{owner.name}__{m.name}(this{', ' if args else ''}{args})"
            return f"{owner.name}__{m.name}{self.turbofish(owner, self.ctx.cls)}(this{', ' if args else ''}{args})"
        if k == "ext":
            f = e.fun
            key = self.c.type_key(strip_ref(f.receiver), True)
            if getattr(e.callee, "safe", False):
                return self.safe_call(e, lambda recv: f"ext_{key}_{f.name}({recv}{', ' if e.resolved else ''}{self.gen_args(e.resolved)})", as_ref=True)
            recv = e.recv
            if isinstance(recv.ty, RefTy):
                rc = self.place(recv)
                if f.is_mut:
                    rc = f"&mut *{rc}"
            else:
                rc = f"&mut {self.place_mut(recv)}" if f.is_mut else f"&({self.place(recv)})"
            args = self.gen_args(e.resolved)
            return f"ext_{key}_{f.name}({rc}{', ' if args else ''}{args})"
        if k == "data_copy":
            recv = self.place(e.recv)
            info = strip_ref(e.recv.ty).info
            sets = []
            for a in e.args:
                f = info.fields[a.name]
                sets.append(f"__c.{rid(a.name)} = {self.coerce(self.gen(a.value), a.value.ty, f.ty)};")
            return f"{{ let mut __c = ({recv}).clone(); {' '.join(sets)} __c }}"
        if k == "builtin":
            return self.builtin_call(e)
        if k == "builtin_method":
            if getattr(e.callee, "safe", False):
                from .borrows import MUTATING
                if e.builtin in MUTATING:
                    # `x?.add(v)`: change the value inside the optional
                    src = f"({self.place_mut(e.recv)}).as_mut()"
                    e.recv.pre_code = "(*__o)"
                    try:
                        body = self.builtin_method(e, None, strip_ref(e.safe_inner))
                    finally:
                        e.recv.pre_code = None
                    if e.ty is UNIT:
                        return f"if let Some(__o) = {src} {{ {body}; }}"
                    how = "and_then" if getattr(e, "safe_flat", False) else "map"
                    return f"{src}.{how}(|__o| {body})"
                return self.safe_call(e, lambda recv: self.builtin_method(e, recv, strip_ref(e.safe_inner)), raw=True)
            return self.builtin_method(e, None, strip_ref(e.recv.ty))
        return "/* call */"

    def opt_ref(self, recv):
        """`x.as_ref()` for an Option<T> place; Option<&T> is used as it is."""
        t = strip_ref(recv.ty)
        if isinstance(t, NullableTy) and isinstance(t.inner, RefTy):
            return f"({self.gen(recv)})"
        return f"({self.place(recv)}).as_ref()"

    def safe_call(self, e, make, as_ref=False, raw=False):
        src = self.opt_ref(e.recv)
        r = make("__o")
        if e.ty is UNIT:
            return f"if let Some(__o) = {src} {{ {r}; }}"
        if getattr(e, "safe_flat", False):
            return f"{src}.and_then(|__o| {r})"
        return f"{src}.map(|__o| {r})"

    def recv_code(self, recv, mut):
        if isinstance(recv, A.This):
            return "this"
        if mut:
            return self.place_mut(recv)
        code = self.place(recv)
        return code if isinstance(recv, (A.Name, A.Member)) else f"({code})"

    def place_mut(self, e):
        """An lvalue for writing."""
        pc = getattr(e, "pre_code", None)
        if pc:
            return pc
        if isinstance(e, A.Name):
            k = getattr(e, "kind", None)
            if k == "var":
                return self.var_code(e.var)
            if k == "field":
                f = e.field
                if self.ctx.ctor and f.name in getattr(self.ctx, "ctor_fields", {}):
                    return self.ctx.ctor_fields[f.name]
                return self.field_access("this", e.this_ty.info, f, True, this_obj=True)
        if isinstance(e, A.Member) and getattr(e, "kind", None) == "field":
            st = e.obj_ty
            if isinstance(e.obj, A.This):
                obj = "this"
            elif is_ref_obj(getattr(e.obj, "ty", None)):
                obj = self.place(e.obj)     # a handle: its object changes through any copy of it
            else:
                obj = self.place_mut(e.obj)
            return self.field_access(obj, st.info if isinstance(st, ClassTy) else None, e.field, True,
                                     this_obj=isinstance(e.obj, A.This))
        if isinstance(e, A.This):
            return "this"
        if isinstance(e, A.Index):
            obj = self.place_mut(e.obj)
            if e.kind == "list":
                return f"({obj})[({self.gen(e.index)}) as usize]"
        return self.place(e)

    # ------------------------------------------------------------ builtins
    def builtin_call(self, e):
        name = e.builtin
        args = e.args
        if name == "println":
            if not args:
                return "println!()"
            return f"println_show(&({self.place(args[0].value)}))"
        if name == "print":
            return f"print_show(&({self.place(args[0].value)}))"
        if name == "readLine":
            return "read_line()"
        if name in ("Ok", "Err"):
            et = e.ty
            inner = et.ok if name == "Ok" else et.err
            v = self.coerce(self.gen(args[0].value), args[0].value.ty, inner if inner is not NOTHING else None)
            return f"{name}({v})"
        if name in ("maxOf", "minOf"):
            a, b = self.gen(args[0].value), self.gen(args[1].value)
            fn = "max" if name == "maxOf" else "min"
            if e.ty is FLOAT:
                return f"({a}).{fn}({b})"
            return f"std::cmp::{fn}({a}, {b})"
        if name == "abs":
            return f"({self.gen(args[0].value)}).abs()"
        if name in ("sqrt", "floor", "ceil"):
            return f"({self.gen(args[0].value)}).{name}()"
        if name == "pow":
            return f"({self.gen(args[0].value)}).powf({self.gen(args[1].value)})"
        if name in ("listOf", "mutableListOf"):
            elem = e.elem_ty
            if not args:
                return f"Vec::<{self.rty(elem)}>::new()"
            items = [self.coerce(self.gen(a.value), a.value.ty, elem) for a in args]
            return f"vec![{', '.join(items)}]"
        if name in ("setOf", "mutableSetOf", "hashSetOf", "emptySet", "Set"):
            elem = e.elem_ty
            if not args:
                return f"NSet::<{self.rty(elem)}>::new()"
            items = [self.coerce(self.gen(a.value), a.value.ty, elem) for a in args]
            return f"NSet::from_vec(vec![{', '.join(items)}])"
        if name in ("mapOf", "mutableMapOf", "hashMapOf", "emptyMap"):
            kt, vt = e.key_ty, e.val_ty
            if not args:
                return f"NMap::<{self.rty(kt)}, {self.rty(vt)}>::new()"
            items = []
            for a in args:
                v = a.value
                if isinstance(v, A.Call) and isinstance(v.callee, A.Name) and v.callee.name == "Pair" \
                        and len(v.args) == 2 and getattr(v, "kind", None) == "ctor":
                    k0, v0 = v.args[0].value, v.args[1].value
                    items.append(f"({self.coerce(self.gen(k0), k0.ty, kt)}, {self.coerce(self.gen(v0), v0.ty, vt)})")
                else:
                    items.append(f"{{ let __p = {self.gen(v)}; (__p.first, __p.second) }}")
            return f"NMap::from_pairs(vec![{', '.join(items)}])"
        if name == "StringBuilder":
            return "NStrBuf::new()"
        if name in ("sizeOf", "alignOf"):
            fn = "size_of" if name == "sizeOf" else "align_of"
            return f"(::std::mem::{fn}::<{self.rty(e.size_ty)}>() as i64)"
        if name == "nullPtr":
            return f"NPtr::<{self.rty(strip_ref(e.ty).inner)}>::null()"
        if name == "addressOf":
            return f"NPtr::of(&mut {self.place_mut(args[0].value)})"
        if name == "asm":
            text = args[0].value.value.replace("\\", "\\\\").replace('"', '\\"')
            ops = []
            for nm, mode, v in getattr(e, "asm_ops", []):
                if mode == "in":
                    ops.append(f"{nm} = in(reg) {self.gen(v)}")
                else:
                    ops.append(f"{nm} = {mode}(reg) {self.place_mut(v)}")
            return f'::std::arch::asm!("{text}"' + "".join(", " + o for o in ops) + ")"
        if name in ("emptyList", "List"):
            return f"Vec::<{self.rty(e.elem_ty)}>::new()"
        if name == "Map":
            return f"NMap::<{self.rty(e.ty.k)}, {self.rty(e.ty.v)}>::new()"
        if name == "panic":
            return f"panic!(\"{{}}\", show(&({self.place(args[0].value)})))"
        if name == "TODO":
            return "panic!(\"not implemented yet (TODO)\")"
        if name == "assert":
            msg = f"show(&({self.place(args[1].value)}))" if len(args) == 2 else '"assertion failed"'
            return f"if !({self.gen(args[0].value)}) {{ panic!(\"{{}}\", {msg}); }}"
        if name == "context":
            binds = " ".join(f"let __ctx{n} = &({self.gen(a.value)});" for n, a in zip(e.ctx_slots, e.args[:-1]))
            return f"{{ {binds} ({self.g_Lambda(e.args[-1].value, 'value')})() }}"
        if name == "flow":
            lam = e.args[0].value
            t = self.rty(e.flow_elem)
            clones = " ".join(f"let {rid(v.name)} = {self.var_code(v)}.clone();" for v in lam.captures if is_cheap(v.ty))
            body = self.g_Lambda(lam, 'value', None, move=False)
            code = f"NFlow::<{t}>::new(move |__emit: &mut dyn FnMut({t})| {{ ({body})() }})"
            return f"{{ {clones} {code} }}" if clones else code
        if name == "emit":
            return f"__emit({self.coerce(self.gen(e.args[0].value), e.args[0].value.ty, e.emit_ty)})"
        if name == "seq":
            lam = e.args[0].value
            clones = " ".join(f"let {rid(v.name)} = {self.var_code(v)}.clone();" for v in lam.captures if is_cheap(v.ty))
            code = f"NSeq::<{self.rty(e.seq_elem)}>::generate(NFn(::std::sync::Arc::new({self.g_Lambda(lam, 'value', None, move=True)})))"
            return f"{{ {clones} {code} }}" if clones else code
        if name in ("spawn", "async"):
            lam = e.args[0].value
            clones = " ".join(f"let {rid(v.name)} = {self.var_code(v)}.clone();" for v in lam.captures if is_cheap(v.ty))
            if name == "async":
                # async { }: an async block on the executor
                closure = self.g_Lambda(lam, 'value', None, move=True, as_async=True)
                code = f"Task::spawn_future({closure})"
            else:
                code = f"Task::spawn_thread({self.g_Lambda(lam, 'value', None, move=True)})"
            return f"{{ {clones} {code} }}" if clones else code
        if name == "taskScope":
            return f"task_scope({self.g_Lambda(e.args[0].value, 'value')})"
        if name == "parFor":
            return f"par_for({self.gen(args[0].value)}, {self.lam(e, 1, None)})"
        if name in ("sleep", "delay"):
            if getattr(self.ctx, "async_", False):
                if getattr(e, "sleep_duration", False):
                    return f"delay_async(({self.gen(args[0].value)}).std().as_millis() as i64).await"
                return f"delay_async({self.gen(args[0].value)}).await"
            if getattr(e, "sleep_duration", False):
                return f"::std::thread::sleep(({self.gen(args[0].value)}).std())"
            return f"sleep_ms({self.gen(args[0].value)})"
        if name == "cpuCount":
            return "cpu_count()"
        if name == "AtomicInt":
            return f"AtomicInt::new({self.gen(args[0].value) if args else '0'})"
        if name == "AtomicBool":
            return f"NAtomicBool::new({self.gen(args[0].value) if args else 'false'})"
        if name in ("Rc", "SharedRw"):
            v = self.coerce(self.gen(args[0].value), args[0].value.ty, e.inner_ty)
            return f"{'NRc' if name == 'Rc' else 'SharedRw'}::new({v})"
        if name == "Weak":
            return f"NWeak::<{self.rty(e.inner_ty)}>::new()"
        if name == "Shared":
            v = self.coerce(self.gen(args[0].value), args[0].value.ty, e.inner_ty)
            return f"Shared::new({v})"
        if name == "Channel":
            cap = self.gen(args[0].value) if args else "0"
            return f"Channel::<{self.rty(e.inner_ty)}>::new({cap})"
        if name == "select":
            return self.gen_select(e)
        if name == "Array":
            return (f"{{ let mut __f = {self.lam(e, 1, None)}; "
                    f"::std::array::from_fn::<{self.rty(e.array_elem)}, {e.array_n}, _>(|__i| __f(__i as i64)) }}")
        if name == "catchPanic":
            return f"catch_panic({self.lam(e, 0, None)})"
        if name == "repeat":
            lam = self.lam(e, 1, None)
            return f"{{ let mut __f = {lam}; for __i in 0..({self.gen(args[0].value)}) {{ __f(__i); }} }}"
        return f"/* builtin {name} */"

    def gen_select(self, e):
        parts = ["let __start = std::time::Instant::now();", "'__sel: loop {", "let mut __all_closed = true;"]
        timeout = None
        for kind, ch, lam in e.select_cases:
            if kind == "recv":
                c = self.place(ch)
                call = "__f(__v);" if lam.params else "__f();"
                parts.append(f"if let Some(__v) = ({c}).try_receive() {{ let mut __f = {self.g_Lambda(lam, 'value')}; {call} break '__sel; }}")
                parts.append(f"if !({c}).is_closed() {{ __all_closed = false; }}")
            else:
                timeout = (self.gen(ch), lam)
        if timeout:
            ms, lam = timeout
            parts.append(f"if __start.elapsed().as_millis() as i64 >= {ms} {{ let mut __f = {self.g_Lambda(lam, 'value')}; __f(); break '__sel; }}")
        parts.append("if __all_closed { break '__sel; }")
        parts.append("check_cancelled(); std::thread::sleep(std::time::Duration::from_millis(1));")
        parts.append("}")
        return "{ " + " ".join(parts) + " }"

    def pair_make(self, a, b):
        return f"Pair::__make({a}, {b})"

    def more_list_code(self, e, name, r, el, by_ref, a):
        if name == "flatMap":
            ext = "__o.extend(__f(__x).iter().cloned());" if getattr(e, "ret_borrowed", False) else "__o.extend(__f(__x));"
            return f"{{ let mut __f = {self.lam(e, 0, by_ref)}; let mut __o = Vec::new(); for __x in {r}.iter() {{ {ext} }} __o }}"
        if name == "mapNotNull":
            return f"{{ let mut __f = {self.lam(e, 0, by_ref)}; {r}.iter().filter_map(|__x| __f(__x)).collect::<Vec<_>>() }}"
        if name == "filterNotNull":
            return f"{r}.iter().filter_map(|__x| __x.clone()).collect::<Vec<_>>()"
        if name == "fold":
            init = self.gen(e.args[0].value)
            return (f"{{ let mut __f = {self.lam(e, 1, [False, True])}; let mut __acc = {init}; "
                    f"for __x in {r}.iter() {{ __acc = __f(__acc, __x); }} __acc }}")
        if name == "reduce":
            return (f"{{ let mut __f = {self.lam(e, 0, [False, True])}; let mut __it = {r}.iter(); "
                    f"let mut __acc = __it.next().expect(\"reduce on an empty list\").clone(); "
                    f"for __x in __it {{ __acc = __f(__acc, __x); }} __acc }}")
        if name == "partition":
            return (f"{{ let mut __f = {self.lam(e, 0, by_ref)}; let (__a, __b): (Vec<_>, Vec<_>) = "
                    f"{r}.iter().cloned().partition(|__x| __f(__x)); {self.pair_make('__a', '__b')} }}")
        if name == "zip":
            o = self.place(e.args[0].value)
            return (f"{r}.iter().cloned().zip(({o}).iter().cloned())"
                    f".map(|(__a, __b)| {self.pair_make('__a', '__b')}).collect::<Vec<_>>()")
        if name == "chunked":
            return f"{r}.chunks(({a(0)}).max(1) as usize).map(|__c| __c.to_vec()).collect::<Vec<_>>()"
        if name == "windowed":
            return f"{r}.windows(({a(0)}).max(1) as usize).map(|__c| __c.to_vec()).collect::<Vec<_>>()"
        if name == "flatten":
            return f"{r}.iter().flat_map(|__v| __v.iter().cloned()).collect::<Vec<_>>()"
        if name == "indexOfFirst":
            return f"{{ let mut __f = {self.lam(e, 0, by_ref)}; {r}.iter().position(|__x| __f(__x)).map(|__i| __i as i64).unwrap_or(-1) }}"
        if name == "takeWhile":
            return f"{{ let mut __f = {self.lam(e, 0, by_ref)}; {r}.iter().take_while(|__x| __f(*__x)).cloned().collect::<Vec<_>>() }}"
        if name == "dropWhile":
            return f"{{ let mut __f = {self.lam(e, 0, by_ref)}; {r}.iter().skip_while(|__x| __f(*__x)).cloned().collect::<Vec<_>>() }}"
        if name == "distinctBy":
            return (f"{{ let mut __f = {self.lam(e, 0, by_ref)}; let mut __seen = ::std::collections::HashSet::new(); "
                    f"{r}.iter().filter(|__x| __seen.insert(__f(*__x))).cloned().collect::<Vec<_>>() }}")
        if name == "average":
            return (f"{{ let __v = &{r}; if __v.is_empty() {{ f64::NAN }} else "
                    f"{{ __v.iter().map(|__x| *__x as f64).sum::<f64>() / __v.len() as f64 }} }}")
        if name in ("sort", "sortDescending"):
            cmp = "__a.partial_cmp(__b)" if name == "sort" else "__b.partial_cmp(__a)"
            return f"{self.place_mut(e.recv)}.sort_by(|__a, __b| {cmp}.unwrap_or(::std::cmp::Ordering::Equal))"
        if name in ("sortBy", "sortByDescending"):
            x, y = ("__a", "__b") if name == "sortBy" else ("__b", "__a")
            return (f"{{ let mut __f = {self.lam(e, 0, by_ref)}; {self.place_mut(e.recv)}.sort_by(|__a, __b| "
                    f"{{ let __ka = __f({x}); let __kb = __f({y}); __ka.partial_cmp(&__kb).unwrap_or(::std::cmp::Ordering::Equal) }}) }}")
        if name == "associateWith":
            return (f"{{ let mut __f = {self.lam(e, 0, by_ref)}; let mut __m = NMap::new(); "
                    f"for __x in {r}.iter() {{ let __v = __f(__x); __m.put(__x.clone(), __v); }} __m }}")
        if name == "toMap":
            return f"NMap::from_pairs({r}.iter().map(|__p| (__p.first.clone(), __p.second.clone())).collect())"
        if name == "subList":
            return f"{r}[({a(0)} as usize)..({a(1)} as usize)].to_vec()"
        return None

    def more_map_code(self, e, name, r, bt, a, aref):
        if name == "getOrElse":
            return (f"{{ let __k = {a(0)}; match {r}.get(&__k) {{ Some(__v) => __v.clone(), "
                    f"None => {{ let mut __f = {self.lam(e, 1, None)}; __f() }} }} }}")
        if name == "containsValue":
            return f"{r}.values().contains({aref(0)})"
        if e.builtin == "map_forEach":
            return f"{{ let mut __f = {self.lam(e, 0, [False, True])}; for (__k, __v) in {r}.iter_pairs() {{ __f(__k.clone(), __v); }} }}"
        if name == "filterKeys":
            return (f"{{ let mut __f = {self.lam(e, 0, None)}; NMap::from_pairs({r}.iter_pairs()"
                    f".filter(|(__k, _)| __f((*__k).clone())).map(|(__k, __v)| (__k.clone(), __v.clone())).collect()) }}")
        if name == "filterValues":
            return (f"{{ let mut __f = {self.lam(e, 0, [True])}; NMap::from_pairs({r}.iter_pairs()"
                    f".filter(|(_, __v)| __f(*__v)).map(|(__k, __v)| (__k.clone(), __v.clone())).collect()) }}")
        if name == "mapValues":
            return (f"{{ let mut __f = {self.lam(e, 0, None)}; NMap::from_pairs({r}.iter_pairs()"
                    f".map(|(__k, __v)| (__k.clone(), __f(MapEntry::__make(__k.clone(), __v.clone())))).collect()) }}")
        if e.builtin == "map_toList":
            return f"{r}.iter_pairs().map(|(__k, __v)| {self.pair_make('__k.clone()', '__v.clone()')}).collect::<Vec<_>>()"
        return None

    def scope_fn(self, e):
        lam, recv = e.scope_lam, e.scope_recv
        apply = e.builtin == "scope_apply"
        saved = self.ctx
        rt = strip_ref(recv.ty)
        self.ctx = Ctx(cls=rt.info if isinstance(rt, ClassTy) else None, ret=saved.ret)
        self.ctx.locals = getattr(saved, "locals", None)
        body = self.block_expr(lam.body, None if apply else e.scope_ret)
        self.ctx = saved
        if not apply and getattr(e, "scope_copy", False):
            body = f"({body}).clone()"
        if e.scope_place:
            ref = f"&mut {self.place_mut(recv)}" if e.scope_mut else f"&{self.place(recv)}"
            if apply:
                if getattr(e, "is_stmt", False):
                    return f"{{ let this = {ref}; {body}; }}"
                return f"{{ {{ let this = {ref}; {body}; }} ({self.place(recv)}).clone() }}"
            return f"{{ let this = {ref}; {body} }}"
        val = self.gen(recv)
        if apply:
            return f"{{ let mut __r = {val}; {{ let this = &mut __r; {body}; }} __r }}"
        return f"{{ let mut __r = {val}; let this = &mut __r; {body} }}"

    def builtin_method(self, e, recv_override, bt):
        name = e.builtin
        if name == "asFlow" and isinstance(bt, ListTy):
            return f"flow_of(({self.place(e.recv)}).to_vec())"
        if name == "asSequence" and (isinstance(bt, ListTy) or bt in (RANGE, STRING)):
            if bt is RANGE:
                return f"seq_from_range({self.gen(e.recv)})"
            if bt is STRING:
                return f"seq_from_str(({self.place(e.recv)}).clone())"
            return f"NSeq::from_vec(({self.place(e.recv)}).to_vec())"
        if name in ("scope_apply", "scope_run"):
            return self.scope_fn(e)
        if bt is SBUILDER:
            r = self.place(e.recv) if not isinstance(e.recv, A.This) else "this"
            if name in ("append", "appendLine"):
                if e.args:
                    v = e.args[0].value
                    arg = f"&show(&({self.place(v)}))"
                else:
                    arg = '""'
                tgt = self.place_mut(e.recv) if not isinstance(e.recv, A.This) else "this"
                return f"{tgt}.{'append' if name == 'append' else 'append_line'}({arg})"
            if name == "clear":
                return f"{self.place_mut(e.recv)}.clear()"
            if name == "toString":
                return f"{r}.to_str()"
            if name == "isEmpty":
                return f"{r}.is_empty()"
            if name == "isNotEmpty":
                return f"!{r}.is_empty()"
        if name in ("sortedWith", "sortWith"):
            src = self.place(e.recv)
            if getattr(e, "cmp_lambda", False):
                cmp = f"{{ let mut __f = {self.lam(e, 0, [True, True])}; move |__a: &_, __b: &_| __f(__a, __b).cmp(&0) }}"
            else:
                parts = []
                binds = []
                for i, (lam, desc) in enumerate(e.cmp_keys):
                    binds.append(f"let mut __k{i} = {self.g_Lambda(lam, 'value', [True])};")
                    x, y = ("__b", "__a") if desc else ("__a", "__b")
                    parts.append(f"__k{i}({x}).partial_cmp(&__k{i}({y})).unwrap_or(::std::cmp::Ordering::Equal)")
                chain = parts[0] + "".join(f".then_with(|| {p})" for p in parts[1:])
                cmp = f"{{ {' '.join(binds)} move |__a: &_, __b: &_| {chain} }}"
            if name == "sortWith":
                return f"{{ let mut __c = {cmp}; {self.place_mut(e.recv)}.sort_by(|__a, __b| __c(__a, __b)) }}"
            return f"{{ let mut __c = {cmp}; let mut __v = ({src}).to_vec(); __v.sort_by(|__a, __b| __c(__a, __b)); __v }}"
        args = e.args
        recv = recv_override if recv_override is not None else self.place(e.recv)
        r = f"({recv})"

        def a(i):
            return self.gen(args[i].value)

        def aref(i):
            return self.ref_of(args[i].value)

        if name in ("let", "also", "takeIf"):
            cheap = is_cheap(bt)
            if cheap:
                arg = f"({recv}).clone()"
            else:
                arg = recv if recv_override is not None else self.ref_of(e.recv)
            lam = self.lam(e, 0, None)
            if name == "let":
                return f"{{ let mut __f = {lam}; __f({arg}) }}"
            if name == "also":
                return f"{{ let __x = {arg}; let mut __f = {lam}; __f(__x.clone()); __x }}"
            return f"{{ let __x = {arg}; let mut __f = {lam}; if __f(__x.clone()) {{ Some(__x) }} else {{ None }} }}"
        if name == "toString":
            return f"Str::from(show(&{r}))"
        if name.startswith("set_") or name == "list_toSet":
            el = bt.elem
            op = name[4:]
            if name == "list_toSet":
                return f"NSet::from_vec({r}.to_vec())"
            if op == "add":
                return f"{self.place_mut(e.recv)}.add({self.coerce(a(0), args[0].value.ty, el)})"
            if op == "remove":
                return f"{self.place_mut(e.recv)}.remove({aref(0)})"
            if op == "contains":
                return f"{r}.contains({aref(0)})"
            if op == "addAll":
                return f"{self.place_mut(e.recv)}.add_all(&{self.place(args[0].value)})"
            if op in ("union", "intersect", "subtract"):
                return f"{r}.{op}(&{self.place(args[0].value)})"
            if op == "toList":
                return f"{r}.to_vec()"
            if op == "copy":
                return f"{r}.clone()"
            if op == "clear":
                return f"{self.place_mut(e.recv)}.clear()"
        if name == "copy":
            return f"{r}.clone()"
        if name == "ordinal":
            return f"{r}.ordinal()"
        if name == "name" and isinstance(bt, EnumTy):
            return f"{r}.name()"
        if name[:-3] in ("wrapping", "checked", "saturating") and name[-3:] in ("Add", "Sub", "Mul") and self.is_int(bt):
            return f"({r}).{name[:-3]}_{name[-3:].lower()}({a(0)})"
        if bt in (INT, FLOAT, CHAR):
            if name in ("toFloat", "toDouble"):
                return f"({r} as f64)"
            if name in ("toInt",):
                if bt is CHAR:
                    return f"({r} as i64)"
                return f"({r} as i64)"
            if name == "roundToInt":
                return f"({r}.round() as i64)"
            if name == "toChar":
                return f"(char::from_u32({r} as u32).unwrap_or('?'))"
            if name == "code":
                return f"({r} as i64)"
            if name == "isDigit":
                return f"{r}.is_ascii_digit()"
            if name == "isLetter":
                return f"{r}.is_alphabetic()"
            if name == "isWhitespace":
                return f"{r}.is_whitespace()"
            if name == "isUpperCase":
                return f"{r}.is_uppercase()"
            if name == "isLowerCase":
                return f"{r}.is_lowercase()"
            if name in ("uppercase", "lowercase") and bt is CHAR:
                fn = "to_uppercase" if name == "uppercase" else "to_lowercase"
                return f"Str::from({r}.{fn}().collect::<String>())"
            if name == "uppercaseChar":
                return f"{r}.to_uppercase().next().unwrap()"
            if name == "lowercaseChar":
                return f"{r}.to_lowercase().next().unwrap()"
            if name == "coerceIn":
                return f"{r}.clamp({a(0)}, {a(1)})"
            if name == "coerceAtLeast":
                return f"{r}.max({a(0)})"
            if name == "coerceAtMost":
                return f"{r}.min({a(0)})"
            if name == "pow":
                if bt is FLOAT:
                    return f"{r}.powf({a(0)})"
                return f"{r}.pow({a(0)} as u32)"
            if name == "abs":
                return f"{r}.abs()"
            if name in ("sqrt", "floor", "ceil", "round"):
                return f"{r}.{name}()"
        if bt is STRING:
            m = {"uppercase": "uppercase", "lowercase": "lowercase", "trim": "trim", "isEmpty": "is_empty",
                 "contains": "contains", "startsWith": "starts_with", "endsWith": "ends_with", "split": "split",
                 "toInt": "to_int", "toIntOrNull": "to_int", "toFloat": "to_float", "toFloatOrNull": "to_float",
                 "repeat": "repeat", "replace": "replace", "reversed": "reversed", "lines": "lines",
                 "toList": "chars", "indexOf": "index_of", "padStart": "pad_start", "padEnd": "pad_end",
                 "isBlank": "is_blank", "trimIndent": "trim_indent", "trimMargin": "trim_margin",
                 "trimStart": "trim_start", "trimEnd": "trim_end", "lastIndexOf": "last_index_of",
                 "removePrefix": "remove_prefix", "removeSuffix": "remove_suffix", "capitalize": "capitalize"}
            if name == "isNotEmpty":
                return f"!{r}.is_empty()"
            if name == "substring":
                if len(args) == 1:
                    return f"{r}.substring({a(0)}, {r}.length())"
                return f"{r}.substring({a(0)}, {a(1)})"
            if name in ("any", "all", "count"):
                fn = {"any": "sany", "all": "sall", "count": "scount"}[name]
                return f"{fn}(&{r}, {self.lam(e, 0, None)})"
            if name in m:
                ps = []
                for i in range(len(args)):
                    at = strip_ref(args[i].value.ty)
                    ps.append(aref(i) if at is STRING else a(i))
                return f"{r}.{m[name]}({', '.join(ps)})"
        if isinstance(bt, NullableTy):
            if name == "isNullOrEmpty":
                return f"{r}.as_ref().map_or(true, |s| s.is_empty())"
            if name == "orEmpty":
                return f"{r}.clone().unwrap_or_default()"
        if isinstance(bt, ListTy):
            el = bt.elem
            cheap = is_cheap(el)
            by_ref = [True]

            def clone_opt(code):
                return f"{code}.cloned()" if cheap else code

            if name == "isEmpty":
                return f"{r}.is_empty()"
            if name == "isNotEmpty":
                return f"!{r}.is_empty()"
            if name == "add":
                return f"{self.place_mut(e.recv)}.push({self.coerce(a(0), args[0].value.ty, el)})"
            if name == "addAll":
                return f"{self.place_mut(e.recv)}.extend({a(0)})"
            if name == "insert":
                return f"{self.place_mut(e.recv)}.insert({a(0)} as usize, {self.coerce(a(1), args[1].value.ty, el)})"
            if name == "removeAt":
                return f"{self.place_mut(e.recv)}.remove_at({a(0)})"
            if name == "removeLast":
                return f"{self.place_mut(e.recv)}.pop().expect(\"list is empty\")"
            if name in ("removeIf", "retainAll"):
                neg = "!" if name == "removeIf" else ""
                return (f"{{ let mut __f = {self.lam(e, 0, by_ref)}; let __v = &mut {self.place_mut(e.recv)}; let __n = __v.len(); "
                        f"__v.retain(|__x| {neg}__f(__x)); __v.len() != __n }}")
            if name == "clear":
                return f"{self.place_mut(e.recv)}.clear()"
            if name == "contains":
                return f"{r}.contains({aref(0)})"
            if name == "indexOf":
                return f"lindex_of(&{r}, {aref(0)})"
            if name in ("first", "last"):
                code = f"lget(&{r}, 0)" if name == "first" else f"lget(&{r}, {r}.len() as i64 - 1)"
                return f"{code}.clone()" if cheap else code
            if name in ("first_pred", "last_pred"):
                fn = "lfind" if name == "first_pred" else "lfind_last"
                code = f"{fn}(&{r}, {self.lam(e, 0, by_ref)}).expect(\"no element matches\")"
                return f"{code}.clone()" if cheap else code
            if name in ("firstOrNull", "lastOrNull"):
                code = f"{r}.first()" if name == "firstOrNull" else f"{r}.last()"
                return clone_opt(code)
            if name == "get":
                code = f"lget(&{r}, {a(0)})"
                return f"{code}.clone()" if cheap else code
            if name == "getOrNull":
                return clone_opt(f"lget_or_null(&{r}, {a(0)})")
            if name == "map":
                return f"lmap(&{r}, {self.lam(e, 0, by_ref)})"
            if name == "mapIndexed":
                return f"lmap_indexed(&{r}, {self.lam(e, 0, [False, True])})"
            # a list that is thrown away right after (a call's result, `xs.map{}` in a chain): keep its
            # elements instead of copying them
            owned = isinstance(e.recv, (A.Call, A.ListLit)) and isinstance(getattr(e.recv, "ty", None), ListTy) \
                and not isinstance(e.recv.ty, (SliceTy, ArrayTy, SetTy)) and recv_override is None
            src = r if owned else f"&{r}"
            o = "_o" if owned else ""
            if name == "filter":
                return f"lfilter{o}({src}, {self.lam(e, 0, by_ref)})"
            if name == "filterNot":
                return f"{{ let mut __f = {self.lam(e, 0, by_ref)}; lfilter{o}({src}, |__x| !__f(__x)) }}"
            if name == "forEach":
                return f"lforeach(&{r}, {self.lam(e, 0, by_ref)})"
            if name == "forEachIndexed":
                return f"lforeach_indexed(&{r}, {self.lam(e, 0, [False, True])})"
            if name in ("any", "all", "none"):
                if not args:
                    return f"!{r}.is_empty()" if name == "any" else f"{r}.is_empty()"
                fn = {"any": "lany", "all": "lall", "none": "lany"}[name]
                code = f"{fn}(&{r}, {self.lam(e, 0, by_ref)})"
                return f"!{code}" if name == "none" else code
            if name == "count":
                if not args:
                    return f"({r}.len() as i64)"
                return f"lcount(&{r}, {self.lam(e, 0, by_ref)})"
            if name == "find":
                return clone_opt(f"lfind(&{r}, {self.lam(e, 0, by_ref)})")
            if name == "findLast":
                return clone_opt(f"lfind_last(&{r}, {self.lam(e, 0, by_ref)})")
            if name == "sum":
                return f"lsum_i(&{r})" if el is INT else f"lsum_f(&{r})"
            if name == "sumOf":
                fn = "lsum_by_i" if strip_ref(e.ty) is INT else "lsum_by_f"
                return f"{fn}(&{r}, {self.lam(e, 0, by_ref)})"
            if name in ("max", "min"):
                fn = "lmax" if name == "max" else "lmin"
                return f"{fn}(&{r}).expect(\"list is empty\")"
            if name in ("maxOrNull", "minOrNull"):
                return f"{'lmax' if name == 'maxOrNull' else 'lmin'}(&{r})"
            if name in ("maxBy", "minBy", "maxByOrNull", "minByOrNull"):
                fn = "lmax_by" if name.startswith("max") else "lmin_by"
                code = f"{fn}(&{r}, {self.lam(e, 0, by_ref)})"
                if name.endswith("OrNull"):
                    return clone_opt(code)
                code = f"{code}.expect(\"list is empty\")"
                return f"{code}.clone()" if cheap else code
            if name in ("sorted", "sortedDescending"):
                return f"lsorted{o}({src}, {'true' if name == 'sortedDescending' else 'false'})"
            if name in ("sortedBy", "sortedByDescending"):
                return f"lsorted_by{o}({src}, {self.lam(e, 0, by_ref)}, {'true' if name == 'sortedByDescending' else 'false'})"
            if name == "reversed":
                return f"lreversed{o}({src})"
            if name == "distinct":
                return f"ldistinct{o}({src})"
            if name in ("toList", "copy"):
                return f"{r}.to_vec()" if isinstance(bt, (SliceTy, ArrayTy)) and name == "toList" else f"{r}.clone()"
            if name == "view":
                lo = a(0) if args else "0_i64"
                hi = a(1) if len(args) > 1 else f"(({r}).len() as i64)"
                return f"lview(&{r}, {lo}, {hi})"
            if name in ("take", "drop", "takeLast", "dropLast"):
                fn = {"take": "ltake", "drop": "ldrop", "takeLast": "ltake_last", "dropLast": "ldrop_last"}[name]
                return f"{fn}{o}({src}, {a(0)})"
            if name == "joinToString":
                sep = self.place(args[0].value) if args else 'Str::new(", ")'
                return f"join_to_string(&{r}, ({sep}).as_str())"
            if name == "joinToString_map":
                if len(args) == 2:
                    sep = self.place(args[0].value)
                    return f"ljoin_map(&{r}, ({sep}).as_str(), {self.lam(e, 1, by_ref)})"
                return f"ljoin_map(&{r}, \", \", {self.lam(e, 0, by_ref)})"
            more = self.more_list_code(e, name, r, el, by_ref, a)
            if more is not None:
                return more
            if name == "groupBy":
                return f"lgroup_by(&{r}, {self.lam(e, 0, by_ref)})"
            if name == "associateBy":
                return f"lassociate_by(&{r}, {self.lam(e, 0, by_ref)})"
        if isinstance(bt, MapTy):
            more = self.more_map_code(e, name, r, bt, a, aref)
            if more is not None:
                return more
            if name == "containsKey":
                return f"{r}.contains_key({aref(0)})"
            if name == "get":
                return f"{r}.get({aref(0)}).cloned()"
            if name == "getOrDefault":
                return f"{r}.get_or_default({aref(0)}, {a(1)})"
            if name in ("put", "set"):
                return f"{self.place_mut(e.recv)}.put({a(0)}, {self.coerce(a(1), args[1].value.ty, bt.v)})"
            if name == "remove":
                return f"{self.place_mut(e.recv)}.remove({aref(0)})"
            if name == "isEmpty":
                return f"{r}.is_empty()"
            if name == "isNotEmpty":
                return f"!{r}.is_empty()"
            if name == "clear":
                return f"{self.place_mut(e.recv)}.clear()"
        if name == "num_conv":
            return f"({r} as {self.rty(e.conv_to)})"
        if isinstance(bt, PtrTy):
            m = {"isNull": "is_null", "address": "address", "read": "read", "readVolatile": "read_volatile",
                 "write": "write", "writeVolatile": "write_volatile", "get": "get", "set": "set",
                 "offset": "offset"}
            if name in m:
                al = [self.coerce(self.gen(x.value), x.value.ty, pt) for x, pt in
                      zip(args, ([INT, bt.inner] if name == "set" else [INT] if name in ("get", "offset") else [bt.inner]))]
                return f"({r}).{m[name]}({', '.join(al)})"
            if name == "cast":
                return f"({r}).cast::<{self.rty(strip_ref(e.ty).inner)}>()"
        if bt is ABOOL:
            m = {"get": "get", "set": "set", "getAndSet": "get_and_set", "compareAndSet": "compare_and_set"}
            if name in m:
                return f"{r}.{m[name]}({', '.join(a(i) for i in range(len(args)))})"
        if isinstance(bt, ConcTy) and bt.kind in ("Rc", "SharedRw", "Weak"):
            if name == "cell_read":
                return f"{r}.read({self.lam(e, 0, None)})"
            if name == "cell_write":
                return f"{r}.write({self.lam(e, 0, None)})"
            if name == "get" and bt.kind == "Weak":
                return f"{r}.upgrade()"
            if name == "get":
                return f"{r}.get()"
            if name == "set":
                return f"{r}.set({self.coerce(a(0), args[0].value.ty, bt.inner)})"
            if name == "weak":
                return f"{r}.downgrade()"
            if name == "refCount":
                return f"{r}.count()"
            if name == "sameAs":
                return f"{r}.same_as(&{self.place(args[0].value)})"
            if name == "isAlive":
                return f"{r}.is_alive()"
        if bt is ATOMIC:
            m = {"get": "get", "set": "set", "add": "add", "incrementAndGet": "increment_and_get",
                 "decrementAndGet": "decrement_and_get", "compareAndSet": "compare_and_set"}
            if name in m:
                return f"{r}.{m[name]}({', '.join(a(i) for i in range(len(args)))})"
        if isinstance(bt, ConcTy):
            if bt.kind == "Shared":
                if name == "lock":
                    return f"{r}.lock()"
                if name == "withLock":
                    return f"{r}.with_lock({self.lam(e, 0, None)})"
                if name == "get":
                    return f"{r}.get()"
                if name == "set":
                    return f"{r}.set({self.coerce(a(0), args[0].value.ty, bt.inner)})"
            if bt.kind == "Channel":
                if name == "send":
                    if getattr(self.ctx, "async_", False):
                        return f"{r}.send_async({self.coerce(a(0), args[0].value.ty, bt.inner)}).await"
                    return f"{r}.send({self.coerce(a(0), args[0].value.ty, bt.inner)})"
                if name == "receive" and getattr(self.ctx, "async_", False):
                    return f"{r}.recv_async().await"
                m = {"receive": "receive", "tryReceive": "try_receive", "close": "close", "isClosed": "is_closed"}
                if name in m:
                    return f"{r}.{m[name]}()"
            if bt.kind in ("Thread", "Task"):
                if name in ("join", "await"):
                    if getattr(self.ctx, "async_", False):
                        return f"({self.place(e.recv)}).wait().await"
                    return f"({self.gen(e.recv)}).await_()"
                if name == "isDone":
                    return f"{r}.is_done()"
        if isinstance(bt, ListTy):
            if name in ("awaitAll", "joinAll"):
                return f"await_all({self.gen(e.recv)})"
            if name == "parMap":
                return f"lpar_map(&{r}, {self.lam(e, 0, [True])})"
            if name == "parForEach":
                return f"lpar_foreach(&{r}, {self.lam(e, 0, [True])})"
            if name == "parFilter":
                return f"lpar_filter(&{r}, {self.lam(e, 0, [True])})"
        if isinstance(bt, ResultTy):
            if name == "isOk":
                return f"{r}.is_ok()"
            if name == "isErr":
                return f"{r}.is_err()"
            if name == "getOrNull":
                return f"{r}.clone().ok()"
            if name == "getOrElse":
                return f"{r}.clone().unwrap_or({a(0)})"
            if name == "errorOrNull":
                return f"{r}.clone().err()"
        if bt is RANGE:
            if name == "forEach":
                return f"{{ let mut __f = {self.lam(e, 0, None)}; for __x in {r} {{ __f(__x); }} }}"
            if name == "map":
                return f"{{ let mut __f = {self.lam(e, 0, None)}; {r}.into_iter().map(|__x| __f(__x)).collect::<Vec<_>>() }}"
            if name == "filter":
                return f"{{ let mut __f = {self.lam(e, 0, None)}; {r}.into_iter().filter(|__x| __f(*__x)).collect::<Vec<i64>>() }}"
            if name == "toList":
                return f"{r}.to_list()"
            if name == "sum":
                return f"{r}.into_iter().sum::<i64>()"
            if name == "reversed":
                return f"{r}.reversed()"
        return f"/* builtin method {name} */"


def generate(checker):
    return Gen(checker).generate()
