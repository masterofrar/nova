"""Rust code for @Reflect types (static type tables + accessors) and for JSON encoding.

For each reflectable class it emits:
  static __REFLECT_<C>: NTypeDesc     names, kinds, fields, methods, annotations
  fn __refl_get_<C> / set / call / construct
  impl NJsonCodec for C              (fields that can't be JSON are skipped / reported)
  impl NReflectType for C            (so `T : Reflect` generics and T::class work)
Every enum gets an NJsonCodec impl (encoded by case name). The registry is filled in __nova_init().
"""
import json
import os
import re

from . import ast as A
from . import derive as D
from .types import *

FN_ITEMS = ("get", "set", "call", "construct")


def q(s):
    return json.dumps(s)


def annots_code(anns):
    out = []
    for name, args in anns or []:
        if name in ("derive", "native", "feature"):
            continue
        vals = []
        for a in args:
            v = a.value
            if isinstance(v, A.StrLit):
                vals.append(v.value)
            elif isinstance(v, (A.IntLit, A.FloatLit)):
                vals.append(str(v.value))
            elif isinstance(v, A.BoolLit):
                vals.append("true" if v.value else "false")
            elif isinstance(v, A.Name):
                vals.append(v.name)
            else:
                vals.append("?")
        out.append(f"NAnnotDesc {{ name: {q(name)}, args: &[{', '.join(q(x) for x in vals)}] }}")
    return "&[" + ", ".join(out) + "]"


def module_of(decl):
    f = str(getattr(decl.loc, "file", "") or "")
    if f.startswith("<std/"):
        return "std." + f[5:].rstrip(">").removesuffix(".nv")
    return os.path.splitext(f)[0].replace("/", ".").replace("\\", ".") or "main"


def shown(name):
    """The name a program sees for a type: without the module tag the compiler adds to
    names declared in several modules (Point_m_geo_shapes -> Point)."""
    return re.sub(r"_m_[A-Za-z0-9_]+?(?=__|$)", "", name)


class ReflectGen:
    def __init__(self, cg):
        self.cg = cg
        self.c = cg.c
        self.descs = []

    def emit(self, line=""):
        self.cg.emit(line)

    # ---------------------------------------------------------------- type helpers
    def boxable(self, t):
        """Can a value of t be put into an Any?"""
        t = strip_ref(t)
        if isinstance(t, TVar):
            return t in getattr(self, "class_tvars", ())
        if isinstance(t, FnTy) or t in (UNIT, NOTHING, ERROR, None):
            return False
        if isinstance(t, NullableTy):
            return self.boxable(t.inner)
        if isinstance(t, PtrTy):
            return False
        if is_ref_obj(t):
            return True         # a handle (Arc): fine inside an Any
        return self.c.not_send(t) is None

    def from_any(self, t, src, what):
        """Rust expression turning `src` (an Option<NAny> or NAny expression) into a value of type t; uses ?."""
        rt = self.cg.rty(t)
        if t is ANY:
            return f"{src}.clone()"
        if isinstance(t, NullableTy):
            inner = t.inner
            irt = self.cg.rty(inner)
            if inner is ANY:
                return f"Some({src}.clone())"
            return f"Some(any_to::<{irt}>(&{src}, {q(what)}, {q(str(inner))})?)"
        return f"any_to::<{rt}>(&{src}, {q(what)}, {q(str(t))})?"

    def to_any(self, t, code):
        """Rust expression (Option<NAny>) holding the value `code` of type t."""
        t = strip_ref(t)
        if t is ANY:
            return f"Some(({code}).clone())"
        if isinstance(t, NullableTy):
            if t.inner is ANY:
                return f"({code}).clone()"
            return f"({code}).clone().map(|__v| NAny::new(__v))"
        return f"Some(NAny::new(({code}).clone()))"

    def default_code(self, p):
        d = p.default
        if d is None:
            return None
        if getattr(d, "ty", None) is None:
            return "Default::default()"
        return self.cg.coerce(self.cg.gen(d), d.ty, p.ty)

    # ---------------------------------------------------------------- classes
    def acc(self, info, obj, f, path, mut=False):
        """Rust code for property f of `obj` (a ref/shared object's property sits in a checked cell)."""
        if not is_ref_class(info):
            return f"{obj}.{path}"
        inner = f"{obj}.0" if "ref" in info.modifiers else f"{obj}.0.lock()"
        g = f"(*{inner}.{rid_(f.name)}.{'w' if mut else 'r'}())"
        if getattr(f, "weak", False) and not mut:
            return f"({g}).as_ref().and_then(|__w| __w.upgrade()).map({f.ty.inner.info.name})"
        return g

    def set_code(self, info, obj, f, path, value):
        """Rust statement storing `value` in property f."""
        if getattr(f, "weak", False):
            value = f"({value}).map(|__h: {f.ty.inner.info.name}| ::std::sync::Arc::downgrade(&__h.0))"
        if is_ref_class(info):
            return f"{self.acc(info, obj, f, path, True)} = {value};"
        return f"{obj}.{path} = {value};"

    def fields_with_paths(self, info):
        out = []
        chain = info.chain()
        for depth in range(len(chain) - 1, -1, -1):
            k = chain[depth]
            for f in k.fields.values():
                if not f.stored or f.ty is None or f.visibility == "private":
                    continue
                out.append((f, "__base." * depth + rid_(f.name), k))
        return out

    def methods_of(self, info):
        seen, out = set(), []
        for k in info.chain():
            for m in k.methods.values():
                if m.name in seen or m.name in ("compareTo", "toString") and k is not info and False:
                    continue
                seen.add(m.name)
                if m.type_params or "async" in m.modifiers or "private" in m.modifiers or m.name.startswith("__"):
                    continue
                if m.is_abstract and info.is_abstract:
                    continue
                out.append(m)
        return out

    def callable(self, m):
        for p in m.params:
            pt = p.ty
            if p.vararg or isinstance(pt, FnTy) or (isinstance(pt, RefTy) and pt.mut):
                return False
            if not self.boxable(pt) and strip_ref(pt) is not ANY:
                return False
        r = m.ret if m.ret is not None else self.c.fun_ret(m, None)
        return r in (UNIT, None) or self.boxable(r) or strip_ref(r) is ANY

    def gen_class(self, info):
        cg, name = self.cg, info.name
        # a generic class gets generic functions and a description per instantiation
        self.class_tvars = list(info.tparams)
        gd = cg.gparams(info) if info.tparams else ""          # <T: bounds>
        ga = cg.gparams(info, bounds=False) if info.tparams else ""
        tf = ("::" + ga) if ga else ""                         # turbofish ::<T>
        rname = name + ga
        self.g = (gd, tf, rname)
        fields = self.fields_with_paths(info)
        anns = {f.name: self.c.field_annotations(k, f.name) for f, _, k in fields}
        # ---- get
        self.emit(f"fn __refl_get_{name}{gd}(__v: &dyn ::std::any::Any, __f: &str) -> Result<Option<NAny>, NReflectError> {{")
        self.emit(f"    let __o = __v.downcast_ref::<{rname}>().unwrap();")
        self.emit("    match __f {")
        for f, path, _ in fields:
            if self.boxable(f.ty) or strip_ref(f.ty) is ANY:
                self.emit(f"        {q(f.name)} => Ok({self.to_any(f.ty, self.acc(info, '__o', f, path))}),")
            else:
                self.emit(f"        {q(f.name)} => reflect_not_supported(\"{name}.{f.name} has type {f.ty}, which can't be put into an Any\"),")
        self.emit(f"        _ => reflect_no_field({q(name)}, __f),")
        self.emit("    }")
        self.emit("}")
        # ---- set
        self.emit(f"fn __refl_set_{name}{gd}(__v: &mut dyn ::std::any::Any, __f: &str, __x: Option<NAny>) -> Result<(), NReflectError> {{")
        self.emit(f"    let __o = __v.downcast_mut::<{rname}>().unwrap();")
        self.emit("    match __f {")
        for f, path, _ in fields:
            if not f.mutable:
                self.emit(f"        {q(f.name)} => reflect_read_only({q(name)}, __f),")
            elif isinstance(f.ty, FnTy) or not (self.boxable(f.ty) or strip_ref(f.ty) is ANY):
                self.emit(f"        {q(f.name)} => reflect_not_supported(\"{name}.{f.name} has type {f.ty}, which can't come from an Any\"),")
            elif isinstance(f.ty, NullableTy):
                conv = self.from_any(f.ty, "__x", f"{name}.{f.name}")
                self.emit(f"        {q(f.name)} => {{ let __n = match &__x {{ None => None, Some(__x) => {conv} }}; "
                          f"{self.set_code(info, '__o', f, path, '__n')} Ok(()) }}")
            else:
                conv = self.from_any(f.ty, "__x", f"{name}.{f.name}")
                self.emit(f"        {q(f.name)} => {{ let __x = match __x {{ Some(x) => x, None => return reflect_null(\"{name}.{f.name}\") }}; "
                          f"let __n = {conv}; {self.set_code(info, '__o', f, path, '__n')} Ok(()) }}")
        self.emit(f"        _ => reflect_no_field({q(name)}, __f),")
        self.emit("    }")
        self.emit("}")
        # ---- call
        methods = [m for m in self.methods_of(info) if self.callable(m)]
        self.emit(f"fn __refl_call_{name}{gd}(mut __t: NTarget, __m: &str, __a: &Vec<NAny>) -> Result<Option<NAny>, NReflectError> {{")
        self.emit("    match __m {")
        for m in methods:
            lines = [f"reflect_argc({q(name + '.' + m.name)}, {len(m.params)}, __a.len())?;"]
            args = []
            for i, p in enumerate(m.params):
                pt = p.ty
                inner = strip_ref(pt)
                conv = self.from_any(inner, f"__a[{i}]", f"argument '{p.name}' of {name}.{m.name}")
                lines.append(f"let __p{i} = {conv};")
                rs = cg.rty(pt)
                args.append(f"&__p{i}" if rs.startswith("&") else f"__p{i}")
            if m.is_mut:
                lines.append(f"let __o = __t.get_mut::<{rname}>({q(m.name)})?;")
            else:
                lines.append(f"let __o = __t.get::<{rname}>();")
            call = f"__o.{rid_(m.name)}({', '.join(args)})"
            r = m.ret if m.ret is not None else self.c.fun_ret(m, None)
            if r in (UNIT, None):
                lines.append(f"{call}; Ok(None)")
            else:
                lines.append(f"let __r = {call}; Ok({self.to_any(r, '__r')})")
            self.emit(f"        {q(m.name)} => {{ {' '.join(lines)} }}")
        self.emit(f"        _ => reflect_no_method({q(name)}, __m),")
        self.emit("    }")
        self.emit("}")
        # ---- construct
        can_construct = not (info.is_abstract or "object" in info.modifiers or "object_value" in info.modifiers
                             or getattr(info, "private_ctor", False))
        self.emit(f"fn __refl_construct_{name}{gd}(__m: &NMap<Str, NAny>) -> Result<NAny, NReflectError> {{")
        if can_construct:
            names = []
            for i, p in enumerate(info.ctor_params):
                what = f"{name}.{p.name}"
                if p.vararg or isinstance(p.ty, FnTy) or not (self.boxable(p.ty) or strip_ref(p.ty) is ANY):
                    dc = self.default_code(p)
                    if dc is None:
                        self.emit(f"    return reflect_not_supported(\"{name} can't be constructed through reflection: '{p.name}' has type {p.ty}\");")
                        break
                    self.emit(f"    let __c{i}: {cg.rty(p.ty)} = {dc};")
                else:
                    miss = self.default_code(p)
                    if miss is None:
                        miss = "None" if isinstance(p.ty, NullableTy) else f"return reflect_missing({q(what)})"
                    conv = self.from_any(p.ty, "__x", what)
                    self.emit(f"    let __c{i}: {cg.rty(p.ty)} = match map_get(__m, {q(p.name)}) {{ Some(__x) => {conv}, None => {miss} }};")
                names.append(f"__c{i}")
            else:
                self.emit(f"    Ok(NAny::new(<{rname}>::__make({', '.join(names)})))")
        else:
            self.emit(f"    reflect_not_supported(\"{name} can't be constructed through reflection\")")
        self.emit("}")
        # ---- JSON codec
        self.gen_class_codec(info, fields, anns)
        # ---- description
        kind = ("data" if info.is_data else "value" if "value" in info.modifiers
                else "ref class" if "ref" in info.modifiers else "shared class" if "shared" in info.modifiers
                else "abstract class" if info.is_abstract else "open class" if info.is_open else "class")
        fdesc = []
        for f, _, k in fields:
            fdesc.append(f"NFieldDesc {{ name: {q(f.name)}, ty: {q(str(f.ty))}, mutable: {str(bool(f.mutable)).lower()}, "
                         f"annotations: {annots_code(anns[f.name])} }}")
        mdesc = []
        for m in self.methods_of(info):
            ps = ", ".join(f"NParamDesc {{ name: {q(p.name)}, ty: {q(str(p.ty))} }}" for p in m.params)
            r = m.ret if m.ret is not None else self.c.fun_ret(m, None)
            mdesc.append(f"NMethodDesc {{ name: {q(m.name)}, params: &[{ps}], ret: {q(str(r) if r not in (None, UNIT) else 'Unit')}, "
                         f"is_mut: {str(bool(m.is_mut)).lower()}, annotations: {annots_code(getattr(m.decl, 'annotations', []))} }}")
        supers = ([info.base.name] if info.base else []) + [i.name for i in info.interfaces]
        if info.tparams:
            # made at run time for each Box<Int>, Box<String>...: names with the real type arguments
            params = "&[" + ", ".join(f"({q(tv.name)}, nova_rt::nova_type_name::<{tv.name}>())" for tv in info.tparams) + "]"
            sub = lambda text: f"nova_rt::subst_type({q(text)}, __p)"
            fdesc = [re.sub(r'ty: ("(?:[^"\\]|\\.)*")', lambda m: f"ty: {sub(json.loads(m.group(1)))}", x) for x in fdesc]
            mdesc = [re.sub(r'(ty|ret): ("(?:[^"\\]|\\.)*")', lambda m: f"{m.group(1)}: {sub(json.loads(m.group(2)))}", x)
                     .replace("params: &[", "params: ::std::boxed::Box::leak(vec![").replace("}], ret:", "}].into_boxed_slice()), ret:")
                     .replace("params: ::std::boxed::Box::leak(vec![], ret:", "params: &[], ret:") for x in mdesc]
            mdesc = [x.replace("params: &[]", "params: &[]") for x in mdesc]
            disp = f"{shown(name)}<{', '.join(tv.name for tv in info.tparams)}>"
            self.emit(f"fn __reflect_desc_{name}{gd}() -> NTypeDesc {{")
            self.emit(f"    let __p: &[(&str, &'static str)] = {params};")
            self.emit("    NTypeDesc {")
            self.emit(f"    name: {sub(disp)}, module: {q(module_of(info.decl))}, kind: {q(kind)},")
            self.emit(f"    fields: ::std::boxed::Box::leak(vec![{', '.join(fdesc)}].into_boxed_slice()),")
            self.emit(f"    methods: ::std::boxed::Box::leak(vec![{', '.join(mdesc)}].into_boxed_slice()),")
            self.emit(f"    cases: &[], members: &[], supertypes: &[{', '.join(q(x) for x in supers)}],")
            self.emit(f"    annotations: {annots_code(getattr(info.decl, 'annotations', []))},")
            self.emit(f"    type_id: || ::std::any::TypeId::of::<{rname}>(),")
            self.emit(f"    get: __refl_get_{name}{tf}, set: __refl_set_{name}{tf}, call: __refl_call_{name}{tf}, construct: __refl_construct_{name}{tf},")
            self.emit("    enum_value: no_enum_value,")
            self.emit(f"    to_json: |__v| NJsonCodec::to_json(__v.downcast_ref::<{rname}>().unwrap()),")
            self.emit("    }")
            self.emit("}")
            self.emit(f"impl{gd} NReflectType for {rname} {{ fn type_desc() -> &'static NTypeDesc {{ "
                      f"nova_rt::reflect_generic::<{rname}>(__reflect_desc_{name}{tf}) }} }}")
            self.class_tvars = []
            return
        self.emit(f"static __REFLECT_{name}: NTypeDesc = NTypeDesc {{")
        self.emit(f"    name: {q(shown(name))}, module: {q(module_of(info.decl))}, kind: {q(kind)},")
        self.emit(f"    fields: &[{', '.join(fdesc)}],")
        self.emit(f"    methods: &[{', '.join(mdesc)}],")
        self.emit(f"    cases: &[], members: &[], supertypes: &[{', '.join(q(x) for x in supers)}],")
        self.emit(f"    annotations: {annots_code(getattr(info.decl, 'annotations', []))},")
        self.emit(f"    type_id: || ::std::any::TypeId::of::<{rname}>(),")
        self.emit(f"    get: __refl_get_{name}, set: __refl_set_{name}, call: __refl_call_{name}, construct: __refl_construct_{name},")
        self.emit("    enum_value: no_enum_value,")
        self.emit(f"    to_json: |__v| NJsonCodec::to_json(__v.downcast_ref::<{rname}>().unwrap()),")
        self.emit("};")
        self.emit(f"impl NReflectType for {rname} {{ fn type_desc() -> &'static NTypeDesc {{ &__REFLECT_{name} }} }}")
        self.descs.append(f"__REFLECT_{name}")
        self.class_tvars = []

    def json_name(self, anns, fname):
        n = D.ann_arg(anns, "Json")
        return n if n else fname

    def gen_class_codec(self, info, fields, anns):
        cg, name = self.cg, info.name
        gd, tf, rname = getattr(self, "g", ("", "", name))
        self.emit(f"impl{gd} NJsonCodec for {rname} {{")
        self.emit("    fn to_json(&self) -> NJson {")
        if is_ref_class(info):
            # an object graph with a cycle has no JSON form
            self.emit("        let __id = ::std::sync::Arc::as_ptr(&self.0) as *const u8 as usize;")
            self.emit(f"        let __g = json_enter(__id, {q(name)});")
        self.emit("        let mut __o: Vec<(String, NJson)> = Vec::new();")
        for f, path, _ in fields:
            a = anns[f.name]
            if D.ann_arg(a, "JsonIgnore") is not None or not self.c.json_codable(f.ty):
                continue
            if getattr(f, "weak", False):
                continue        # a back-reference: following it would repeat the parent
            self.emit(f"        __o.push(({q(self.json_name(a, f.name))}.to_string(), NJsonCodec::to_json(&{self.acc(info, 'self', f, path)})));")
        self.emit("        json_object(__o)")
        self.emit("    }")
        self.emit("    fn from_json(__j: &NJson, __path: &str) -> Result<Self, Str> {")
        self.emit(f"        let __o = json_obj(__j, __path, {q(name)})?;")
        if info.is_abstract or getattr(info, "private_ctor", False) or "object_value" in info.modifiers:
            self.emit(f"        Err(Str::from(format!(\"JSON error at {{}}: {name} can't be created from JSON\", __path)))")
            self.emit("    }")
            self.emit("}")
            return
        args = []
        stored = {f.name: f for f, _, _ in fields}
        for i, p in enumerate(info.ctor_params):
            a = self.c.field_annotations(info, p.name)
            jn = self.json_name(a, p.name)
            dc = self.default_code(p)
            ignore = D.ann_arg(a, "JsonIgnore") is not None
            if ignore or not self.c.json_codable(p.ty):
                if dc is not None:
                    code = dc
                elif isinstance(p.ty, NullableTy):
                    code = "None"
                else:
                    code = f"return json_not_codable(__path, {q(jn)}, {q(str(p.ty))})" if not ignore else \
                        f"return Err(Str::from(format!(\"JSON error at {{}}: {name}.{p.name} is @JsonIgnore but has no default value\", __path)))"
                self.emit(f"        let __c{i}: {cg.rty(p.ty)} = {code};")
            else:
                if dc is not None:
                    miss = dc
                elif isinstance(p.ty, NullableTy):
                    miss = "None"
                else:
                    miss = f"return json_missing(__path, {q(jn)})"
                self.emit(f"        let __c{i}: {cg.rty(p.ty)} = match json_field(__o, {q(jn)}) {{ "
                          f"Some(__x) => NJsonCodec::from_json(__x, &json_sub(__path, {q(jn)}))?, None => {miss} }};")
            args.append(f"__c{i}")
        self.emit(f"        let mut __r = <{rname}>::__make({', '.join(args)});")
        # body `var` properties that JSON can set after construction
        ctor_names = {p.name for p in info.ctor_params}
        for f, path, k in fields:
            if f.name in ctor_names or not f.mutable or k is not info or getattr(f, "weak", False):
                continue
            a = anns[f.name]
            if D.ann_arg(a, "JsonIgnore") is not None or not self.c.json_codable(f.ty):
                continue
            jn = self.json_name(a, f.name)
            self.emit(f"        if let Some(__x) = json_field(__o, {q(jn)}) {{ let __n: {cg.rty(f.ty)} = NJsonCodec::from_json(__x, &json_sub(__path, {q(jn)}))?; "
                      f"{self.set_code(info, '__r', f, path, '__n')} }}")
        self.emit("        Ok(__r)")
        self.emit("    }")
        self.emit("}")

    # ---------------------------------------------------------------- enums and unions
    def gen_enum_codec(self, e):
        n = e.name
        self.emit(f"impl NJsonCodec for {n} {{")
        self.emit("    fn to_json(&self) -> NJson { NJson::ofStr(Str::from(self.show())) }")
        self.emit("    fn from_json(__j: &NJson, __path: &str) -> Result<Self, Str> {")
        self.emit("        match __j.asString() {")
        self.emit(f"            Some(__s) => {n}::__value_of(&__s).ok_or_else(|| Str::from(format!(\"JSON error at {{}}: \\\"{{}}\\\" isn't a {n} (expected one of {', '.join(e.cases)})\", __path, __s.as_str()))),")
        self.emit(f"            None => json_mismatch(__path, \"a {n} name\", __j),")
        self.emit("        }")
        self.emit("    }")
        self.emit("}")

    def gen_enum(self, e):
        n = e.name
        self.emit(f"static __REFLECT_{n}: NTypeDesc = NTypeDesc {{")
        self.emit(f"    name: {q(shown(n))}, module: {q(module_of(e.decl))}, kind: \"enum\", fields: &[], methods: &[],")
        self.emit(f"    cases: &[{', '.join(q(c) for c in e.cases)}], members: &[], supertypes: &[],")
        self.emit(f"    annotations: {annots_code(getattr(e.decl, 'annotations', []))},")
        self.emit(f"    type_id: || ::std::any::TypeId::of::<{n}>(),")
        self.emit("    get: no_get, set: no_set, call: no_call, construct: no_construct,")
        self.emit(f"    enum_value: |__s| {n}::__value_of(&Str::from(__s)).map(NAny::new),")
        self.emit(f"    to_json: |__v| NJsonCodec::to_json(__v.downcast_ref::<{n}>().unwrap()),")
        self.emit("};")
        self.emit(f"impl NReflectType for {n} {{ fn type_desc() -> &'static NTypeDesc {{ &__REFLECT_{n} }} }}")
        self.descs.append(f"__REFLECT_{n}")

    def gen_union(self, u):
        n = u.name
        members = [str(m) for m in u.members]
        self.emit(f"static __REFLECT_{n}: NTypeDesc = NTypeDesc {{")
        self.emit(f"    name: {q(shown(n))}, module: {q(module_of(u.decl))}, kind: \"union\", fields: &[], methods: &[],")
        self.emit(f"    cases: &[], members: &[{', '.join(q(m) for m in members)}], supertypes: &[],")
        self.emit(f"    annotations: {annots_code(getattr(u.decl, 'annotations', []))},")
        self.emit(f"    type_id: || ::std::any::TypeId::of::<{n}>(),")
        self.emit("    get: no_get, set: no_set, call: no_call, construct: no_construct, enum_value: no_enum_value,")
        self.emit("    to_json: |_| NJson::null(),")
        self.emit("};")
        self.descs.append(f"__REFLECT_{n}")

    # ---------------------------------------------------------------- program
    def generate(self):
        c = self.c
        for e in c.enums.values():
            self.gen_enum_codec(e)
            if getattr(e, "reflect", False):
                self.gen_enum(e)
        for u in c.unions.values():
            if getattr(u, "reflect", False):
                self.gen_union(u)
        for info in c.classes.values():
            feat = getattr(info, "feature", None)
            if feat and feat not in c.used_features:
                continue
            if getattr(info, "reflect", False) and not getattr(info, "native", None) and not info.is_interface:
                self.gen_class(info)
        # registry
        boxes = [k for k in c.classes.values()
                 if (k.polymorphic or k.is_interface) and not k.tparams and not getattr(k, "native", None)]
        self.emit("fn __nova_unbox(__v: &dyn ::std::any::Any) -> Option<&dyn ::std::any::Any> {")
        for k in boxes:
            self.emit(f"    if let Some(__b) = __v.downcast_ref::<::std::boxed::Box<dyn {self.cg.trait_name(k)}>>() {{ return Some(__b.__any()); }}")
        self.emit("    None")
        self.emit("}")
        self.emit("fn __nova_unbox_mut(__v: &mut dyn ::std::any::Any) -> Option<&mut dyn ::std::any::Any> {")
        for k in boxes:
            tn = self.cg.trait_name(k)
            self.emit(f"    if (*__v).is::<::std::boxed::Box<dyn {tn}>>() {{ return Some(__v.downcast_mut::<::std::boxed::Box<dyn {tn}>>().unwrap().__any_mut()); }}")
        self.emit("    None")
        self.emit("}")
        self.emit(f"static __NOVA_TYPES: [&'static NTypeDesc; {len(self.descs)}] = [{', '.join('&' + d for d in self.descs)}];")
        self.emit("pub fn __nova_init() {")
        self.emit("    nova_rt::reflect_register(&__NOVA_TYPES, __nova_unbox, __nova_unbox_mut);")
        # each Box<Int>, Box<String>... of a generic @Reflect class that the program names, so
        # Reflect.typeOf finds values made anywhere (even inside generic code)
        for rt in sorted(getattr(self.cg, "reflect_insts", ())):
            self.emit(f"    let _ = <{rt} as NReflectType>::type_desc();")
        self.emit("}")


def rid_(name):
    from .codegen import rid
    return rid(name)


def generate(cg):
    ReflectGen(cg).generate()
