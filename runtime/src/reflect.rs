//! Reflection (`@Reflect`) and JSON encoding of Nova values (`@derive(Json)`).
//!
//! The compiler emits one static `NTypeDesc` per reflectable type, with small accessor functions,
//! and registers them at start-up. Types without `@Reflect` carry nothing.
use crate::{NAny, NBigInt, NDateTime, NDecimal, NDuration, NJson, NMap, NSet, Show, Str, J};
use std::any::{Any, TypeId};
use std::sync::{Arc, OnceLock};

fn s(x: impl Into<String>) -> Str { Str::from(x.into()) }

// ---------------------------------------------------------------- errors

/// Why a reflective operation failed. Reflection never crashes on a mismatch; it returns one of these.
#[derive(Clone, PartialEq, Debug)]
pub struct NReflectError { kind: &'static str, message: String }
impl Show for NReflectError { fn show(&self) -> String { format!("ReflectError({}): {}", self.kind, self.message) } }
impl NReflectError {
    pub fn new(kind: &'static str, message: impl Into<String>) -> Self { NReflectError { kind, message: message.into() } }
    pub fn kind(&self) -> Str { s(self.kind) }
    pub fn message(&self) -> Str { s(self.message.as_str()) }
}
fn rerr<T>(kind: &'static str, m: impl Into<String>) -> Result<T, NReflectError> { Err(NReflectError::new(kind, m)) }

// ---------------------------------------------------------------- static descriptions (emitted by the compiler)

pub struct NAnnotDesc { pub name: &'static str, pub args: &'static [&'static str] }
pub struct NFieldDesc { pub name: &'static str, pub ty: &'static str, pub mutable: bool, pub annotations: &'static [NAnnotDesc] }
pub struct NParamDesc { pub name: &'static str, pub ty: &'static str }
pub struct NMethodDesc {
    pub name: &'static str, pub params: &'static [NParamDesc], pub ret: &'static str, pub is_mut: bool,
    pub annotations: &'static [NAnnotDesc],
}

/// The receiver of a reflective call: read-only or changeable.
pub enum NTarget<'a> { Ref(&'a dyn Any), Mut(&'a mut dyn Any) }
impl<'a> NTarget<'a> {
    pub fn get<T: 'static>(&self) -> &T {
        match self { NTarget::Ref(r) => r.downcast_ref::<T>().unwrap(), NTarget::Mut(m) => m.downcast_ref::<T>().unwrap() }
    }
    pub fn get_mut<T: 'static>(&mut self, method: &str) -> Result<&mut T, NReflectError> {
        match self {
            NTarget::Mut(m) => Ok(m.downcast_mut::<T>().unwrap()),
            NTarget::Ref(_) => rerr("readOnly", format!("method '{}' changes the object; use Reflect.callMut with a `mut ref`", method)),
        }
    }
}

pub struct NTypeDesc {
    pub name: &'static str,
    pub module: &'static str,
    pub kind: &'static str,
    pub fields: &'static [NFieldDesc],
    pub methods: &'static [NMethodDesc],
    pub cases: &'static [&'static str],
    pub members: &'static [&'static str],
    pub supertypes: &'static [&'static str],
    pub annotations: &'static [NAnnotDesc],
    pub type_id: fn() -> TypeId,
    pub get: fn(&dyn Any, &str) -> Result<Option<NAny>, NReflectError>,
    pub set: fn(&mut dyn Any, &str, Option<NAny>) -> Result<(), NReflectError>,
    pub call: fn(NTarget, &str, &Vec<NAny>) -> Result<Option<NAny>, NReflectError>,
    pub construct: fn(&NMap<Str, NAny>) -> Result<NAny, NReflectError>,
    pub enum_value: fn(&str) -> Option<NAny>,
    pub to_json: fn(&dyn Any) -> NJson,
}

/// Implemented by every reflectable type (`T : Reflect` in Nova generics).
pub trait NReflectType: NJsonCodec + 'static {
    fn type_desc() -> &'static NTypeDesc;
}

type Unbox = fn(&dyn Any) -> Option<&dyn Any>;
type UnboxMut = fn(&mut dyn Any) -> Option<&mut dyn Any>;
struct Registry { types: &'static [&'static NTypeDesc], unbox: Unbox, unbox_mut: UnboxMut }
static REGISTRY: OnceLock<Registry> = OnceLock::new();

/// Called from the generated `main` with every reflectable type of the program.
pub fn reflect_register(types: &'static [&'static NTypeDesc], unbox: Unbox, unbox_mut: UnboxMut) {
    let _ = REGISTRY.set(Registry { types, unbox, unbox_mut });
}
fn registry() -> Option<&'static Registry> { REGISTRY.get() }

fn find_by_id(id: TypeId) -> Option<&'static NTypeDesc> {
    if let Some(d) = registry().and_then(|r| r.types.iter().copied().find(|d| (d.type_id)() == id)) { return Some(d); }
    GENERIC.lock().unwrap().iter().copied().find(|d| (d.type_id)() == id)
}

/// Descriptions of generic @Reflect classes, one per type arguments used (Box<Int>, Box<String>):
/// made the first time each is needed, then kept.
static GENERIC: std::sync::Mutex<Vec<&'static NTypeDesc>> = std::sync::Mutex::new(Vec::new());

pub fn reflect_generic<T: 'static>(make: fn() -> NTypeDesc) -> &'static NTypeDesc {
    let id = TypeId::of::<T>();
    {
        let g = GENERIC.lock().unwrap();
        if let Some(d) = g.iter().copied().find(|d| (d.type_id)() == id) { return d; }
    }
    let d: &'static NTypeDesc = Box::leak(Box::new(make()));
    let mut g = GENERIC.lock().unwrap();
    if let Some(old) = g.iter().copied().find(|d| (d.type_id)() == id) { return old; }
    g.push(d);
    d
}

/// The Nova name of a Rust type, for type arguments in descriptions: i64 -> Int,
/// alloc::vec::Vec<nova_rt::Str> -> List<String>, app::Point -> Point.
pub fn nova_type_name<T: 'static>() -> &'static str {
    static NAMES: std::sync::Mutex<Vec<(TypeId, &'static str)>> = std::sync::Mutex::new(Vec::new());
    let id = TypeId::of::<T>();
    if let Some(n) = NAMES.lock().unwrap().iter().find(|(i, _)| *i == id).map(|(_, n)| *n) { return n; }
    let n: &'static str = Box::leak(rust_to_nova(std::any::type_name::<T>()).into_boxed_str());
    NAMES.lock().unwrap().push((id, n));
    n
}

fn rust_to_nova(t: &str) -> String {
    let t = t.trim();
    if let Some(inner) = t.strip_prefix("core::option::Option<").and_then(|r| r.strip_suffix('>')) {
        return format!("{}?", rust_to_nova(inner));
    }
    let (head, args) = match t.find('<') {
        Some(i) if t.ends_with('>') => (&t[..i], Some(&t[i + 1..t.len() - 1])),
        _ => (t, None),
    };
    let last = head.rsplit("::").next().unwrap_or(head);
    let name = match (head, last) {
        (_, "i64") => "Int", (_, "f64") => "Float", (_, "bool") => "Bool", (_, "char") => "Char",
        (_, "i8") => "Int8", (_, "i16") => "Int16", (_, "i32") => "Int32", (_, "u8") => "UInt8",
        (_, "u16") => "UInt16", (_, "u32") => "UInt32", (_, "u64") => "UInt64", (_, "f32") => "Float32",
        (_, "Str") => "String", (_, "Vec") => "List", (_, "NMap") => "Map", (_, "NSet") => "Set", (_, "NAny") => "Any",
        (_, "()") => "Unit",
        _ => last,
    };
    match args {
        None => name.to_string(),
        Some(a) => {
            // split the arguments at top-level commas
            let (mut parts, mut depth, mut cur) = (vec![], 0, String::new());
            for c in a.chars() {
                match c { '<' => depth += 1, '>' => depth -= 1, ',' if depth == 0 => { parts.push(std::mem::take(&mut cur)); continue } _ => {} }
                cur.push(c);
            }
            parts.push(cur);
            format!("{}<{}>", name, parts.iter().map(|p| rust_to_nova(p)).collect::<Vec<_>>().join(", "))
        }
    }
}

/// A type written with type parameters ("List<T>"), with the parameters replaced.
pub fn subst_type(ty: &str, params: &[(&str, &'static str)]) -> &'static str {
    let mut out = String::new();
    let mut word = String::new();
    let flush = |w: &mut String, out: &mut String| {
        if !w.is_empty() {
            out.push_str(params.iter().find(|(p, _)| p == w).map(|(_, v)| *v).unwrap_or(w));
            w.clear();
        }
    };
    for c in ty.chars() {
        if c.is_alphanumeric() || c == '_' { word.push(c); } else { flush(&mut word, &mut out); out.push(c); }
    }
    flush(&mut word, &mut out);
    Box::leak(out.into_boxed_str())
}

/// The concrete value behind `v`, looking through `Any` and boxed open classes / interfaces.
fn concrete(v: &dyn Any) -> &dyn Any {
    let mut v = v;
    if let Some(a) = v.downcast_ref::<NAny>() { v = a.0.as_any(); }
    if find_by_id((*v).type_id()).is_none() {
        if let Some(r) = registry() { if let Some(inner) = (r.unbox)(v) { return inner; } }
    }
    v
}
fn concrete_mut(v: &mut dyn Any) -> Result<&mut dyn Any, NReflectError> {
    let v: &mut dyn Any = if (*v).is::<NAny>() {
        let a = v.downcast_mut::<NAny>().unwrap();
        match Arc::get_mut(&mut a.0) {
            Some(inner) => inner.as_any_mut(),
            None => return rerr("readOnly", "this Any value is shared, so it can't be changed through reflection; change the original value"),
        }
    } else { v };
    if find_by_id((*v).type_id()).is_some() { return Ok(v); }
    if let Some(r) = registry() {
        if (r.unbox)(&*v).is_some() { return Ok((r.unbox_mut)(v).unwrap()); }
    }
    Ok(v)
}
fn desc_of(v: &dyn Any, what: &str) -> Result<&'static NTypeDesc, NReflectError> {
    find_by_id((*v).type_id()).ok_or_else(|| NReflectError::new("notReflectable",
        format!("{} isn't a @Reflect type (add @Reflect or @derive(Json) to its class)", what)))
}

// ---------------------------------------------------------------- helpers used by generated code

/// Read a value of type T out of an Any (Int widens to Float).
pub fn any_to<T: Clone + 'static>(v: &NAny, what: &str, ty: &str) -> Result<T, NReflectError> {
    let inner = v.0.as_any();
    if let Some(x) = inner.downcast_ref::<T>() { return Ok(x.clone()); }
    if TypeId::of::<T>() == TypeId::of::<f64>() {
        if let Some(i) = inner.downcast_ref::<i64>() {
            return Ok((Box::new(*i as f64) as Box<dyn Any>).downcast::<T>().map(|b| *b).unwrap());
        }
    }
    if let Some(Some(x)) = inner.downcast_ref::<Option<T>>() { return Ok(x.clone()); }
    rerr("typeMismatch", format!("{} needs a {}, but got {}", what, ty, v.show()))
}
pub fn reflect_missing<T>(what: &str) -> Result<T, NReflectError> { rerr("missingValue", format!("no value for {}", what)) }
pub fn reflect_no_field<T>(ty: &str, f: &str) -> Result<T, NReflectError> { rerr("noSuchField", format!("{} has no field '{}'", ty, f)) }
pub fn reflect_no_method<T>(ty: &str, m: &str) -> Result<T, NReflectError> { rerr("noSuchMethod", format!("{} has no method '{}' that reflection can call", ty, m)) }
pub fn reflect_read_only<T>(ty: &str, f: &str) -> Result<T, NReflectError> { rerr("readOnly", format!("{}.{} is a val; only var fields can be set", ty, f)) }
pub fn reflect_not_supported<T>(m: impl Into<String>) -> Result<T, NReflectError> { rerr("notSupported", m) }
pub fn reflect_argc(m: &str, want: usize, got: usize) -> Result<(), NReflectError> {
    if want == got { Ok(()) } else { rerr("argumentCount", format!("{} takes {} argument(s), got {}", m, want, got)) }
}
pub fn reflect_null<T>(what: &str) -> Result<T, NReflectError> { rerr("typeMismatch", format!("{} can't be null", what)) }
pub fn no_get(_: &dyn Any, f: &str) -> Result<Option<NAny>, NReflectError> { reflect_no_field("this type", f) }
pub fn no_set(_: &mut dyn Any, f: &str, _: Option<NAny>) -> Result<(), NReflectError> { reflect_no_field("this type", f) }
pub fn no_call(_: NTarget, m: &str, _: &Vec<NAny>) -> Result<Option<NAny>, NReflectError> { reflect_no_method("this type", m) }
pub fn no_construct(_: &NMap<Str, NAny>) -> Result<NAny, NReflectError> { reflect_not_supported("this type can't be constructed through reflection") }
pub fn no_enum_value(_: &str) -> Option<NAny> { None }
pub fn map_get<'a>(m: &'a NMap<Str, NAny>, k: &str) -> Option<&'a NAny> {
    m.keys.iter().position(|x| x.as_str() == k).map(|i| &m.vals[i])
}

// ---------------------------------------------------------------- Nova-facing info classes

fn annots(a: &'static [NAnnotDesc]) -> Vec<NAnnotationInfo> { a.iter().map(NAnnotationInfo).collect() }

#[derive(Clone)]
pub struct NAnnotationInfo(&'static NAnnotDesc);
impl PartialEq for NAnnotationInfo { fn eq(&self, o: &Self) -> bool { std::ptr::eq(self.0, o.0) } }
impl Show for NAnnotationInfo {
    fn show(&self) -> String {
        if self.0.args.is_empty() { format!("@{}", self.0.name) } else { format!("@{}({})", self.0.name, self.0.args.join(", ")) }
    }
}
impl NAnnotationInfo {
    pub fn name(&self) -> Str { s(self.0.name) }
    pub fn args(&self) -> Vec<Str> { self.0.args.iter().map(|a| s(*a)).collect() }
    pub fn arg(&self, i: i64) -> Option<Str> { if i < 0 { None } else { self.0.args.get(i as usize).map(|a| s(*a)) } }
}

#[derive(Clone)]
pub struct NFieldInfo(&'static NFieldDesc);
impl PartialEq for NFieldInfo { fn eq(&self, o: &Self) -> bool { std::ptr::eq(self.0, o.0) } }
impl Show for NFieldInfo {
    fn show(&self) -> String { format!("{} {}: {}", if self.0.mutable { "var" } else { "val" }, self.0.name, self.0.ty) }
}
impl NFieldInfo {
    pub fn name(&self) -> Str { s(self.0.name) }
    pub fn typeName(&self) -> Str { s(self.0.ty) }
    pub fn isMutable(&self) -> bool { self.0.mutable }
    pub fn isNullable(&self) -> bool { self.0.ty.ends_with('?') }
    pub fn annotations(&self) -> Vec<NAnnotationInfo> { annots(self.0.annotations) }
    pub fn annotation(&self, name: Str) -> Option<NAnnotationInfo> { self.annotations().into_iter().find(|a| a.0.name == name.as_str()) }
    pub fn hasAnnotation(&self, name: Str) -> bool { self.annotation(name).is_some() }
}

#[derive(Clone)]
pub struct NParamInfo(&'static NParamDesc);
impl PartialEq for NParamInfo { fn eq(&self, o: &Self) -> bool { std::ptr::eq(self.0, o.0) } }
impl Show for NParamInfo { fn show(&self) -> String { format!("{}: {}", self.0.name, self.0.ty) } }
impl NParamInfo {
    pub fn name(&self) -> Str { s(self.0.name) }
    pub fn typeName(&self) -> Str { s(self.0.ty) }
}

#[derive(Clone)]
pub struct NMethodInfo(&'static NMethodDesc);
impl PartialEq for NMethodInfo { fn eq(&self, o: &Self) -> bool { std::ptr::eq(self.0, o.0) } }
impl Show for NMethodInfo {
    fn show(&self) -> String {
        let ps: Vec<String> = self.0.params.iter().map(|p| format!("{}: {}", p.name, p.ty)).collect();
        format!("{}fun {}({}): {}", if self.0.is_mut { "mut " } else { "" }, self.0.name, ps.join(", "), self.0.ret)
    }
}
impl NMethodInfo {
    pub fn name(&self) -> Str { s(self.0.name) }
    pub fn params(&self) -> Vec<NParamInfo> { self.0.params.iter().map(NParamInfo).collect() }
    pub fn returnType(&self) -> Str { s(self.0.ret) }
    pub fn isMut(&self) -> bool { self.0.is_mut }
    pub fn annotations(&self) -> Vec<NAnnotationInfo> { annots(self.0.annotations) }
    pub fn annotation(&self, name: Str) -> Option<NAnnotationInfo> { self.annotations().into_iter().find(|a| a.0.name == name.as_str()) }
    pub fn hasAnnotation(&self, name: Str) -> bool { self.annotation(name).is_some() }
}

/// Everything known about a reflectable type.
#[derive(Clone)]
pub struct NTypeInfo(&'static NTypeDesc);
impl PartialEq for NTypeInfo { fn eq(&self, o: &Self) -> bool { std::ptr::eq(self.0, o.0) } }
impl Show for NTypeInfo { fn show(&self) -> String { format!("TypeInfo({})", self.0.name) } }
impl NTypeInfo {
    pub fn of<T: NReflectType>() -> NTypeInfo { NTypeInfo(T::type_desc()) }
    pub fn from_desc(d: &'static NTypeDesc) -> NTypeInfo { NTypeInfo(d) }
    pub fn name(&self) -> Str { s(self.0.name) }
    pub fn module(&self) -> Str { s(self.0.module) }
    pub fn kind(&self) -> Str { s(self.0.kind) }
    pub fn fields(&self) -> Vec<NFieldInfo> { self.0.fields.iter().map(NFieldInfo).collect() }
    pub fn methods(&self) -> Vec<NMethodInfo> { self.0.methods.iter().map(NMethodInfo).collect() }
    pub fn enumCases(&self) -> Vec<Str> { self.0.cases.iter().map(|c| s(*c)).collect() }
    pub fn unionMembers(&self) -> Vec<Str> { self.0.members.iter().map(|c| s(*c)).collect() }
    pub fn supertypes(&self) -> Vec<Str> { self.0.supertypes.iter().map(|c| s(*c)).collect() }
    pub fn annotations(&self) -> Vec<NAnnotationInfo> { annots(self.0.annotations) }
    pub fn annotation(&self, name: Str) -> Option<NAnnotationInfo> { self.annotations().into_iter().find(|a| a.0.name == name.as_str()) }
    pub fn hasAnnotation(&self, name: Str) -> bool { self.annotation(name).is_some() }
    pub fn field(&self, name: Str) -> Option<NFieldInfo> { self.fields().into_iter().find(|f| f.0.name == name.as_str()) }
    pub fn method(&self, name: Str) -> Option<NMethodInfo> { self.methods().into_iter().find(|f| f.0.name == name.as_str()) }
    pub fn isInstance(&self, v: NAny) -> bool { (self.0.type_id)() == (*concrete(&v)).type_id() }
    pub fn construct(&self, values: &NMap<Str, NAny>) -> Result<NAny, NReflectError> {
        if !self.0.cases.is_empty() { return reflect_not_supported(format!("{} is an enum; use enumValue(name)", self.0.name)); }
        (self.0.construct)(values)
    }
    pub fn enumValue(&self, name: Str) -> Result<NAny, NReflectError> {
        if self.0.cases.is_empty() { return reflect_not_supported(format!("{} is not an enum", self.0.name)); }
        (self.0.enum_value)(name.as_str()).ok_or_else(|| NReflectError::new("noSuchField",
            format!("{} has no case '{}' (cases: {})", self.0.name, name.as_str(), self.0.cases.join(", "))))
    }
}

/// `Reflect.typeOf(x)`, `Reflect.get(x, "name")` and friends.
pub struct NReflect;
impl NReflect {
    pub fn typeOf<T: 'static>(v: &T) -> Option<NTypeInfo> {
        find_by_id((*concrete(v)).type_id()).map(NTypeInfo)
    }
    pub fn forName(name: Str) -> Option<NTypeInfo> {
        // "Point", or "geo.shapes.Point" when two modules declare a Point
        let n = name.as_str();
        let types = &registry()?.types;
        types.iter().find(|d| n.len() > d.name.len() && n.ends_with(d.name) && n[..n.len() - d.name.len()].strip_suffix('.') == Some(d.module))
            .or_else(|| types.iter().find(|d| d.name == n))
            .map(|d| NTypeInfo(d))
    }
    pub fn types() -> Vec<NTypeInfo> {
        let mut v: Vec<NTypeInfo> = registry().map(|r| r.types.iter().map(|d| NTypeInfo(d)).collect()).unwrap_or_default();
        v.extend(GENERIC.lock().unwrap().iter().map(|d| NTypeInfo(d)));
        v
    }
    pub fn get<T: 'static>(target: &T, field: Str) -> Result<Option<NAny>, NReflectError> {
        let v = concrete(target);
        (desc_of(v, "this value")?.get)(v, field.as_str())
    }
    pub fn fieldValues<T: 'static>(target: &T) -> Result<NMap<Str, Option<NAny>>, NReflectError> {
        let v = concrete(target);
        let d = desc_of(v, "this value")?;
        let mut m = NMap::new();
        for f in d.fields { if let Ok(x) = (d.get)(v, f.name) { m.put(s(f.name), x); } }
        Ok(m)
    }
    pub fn set<T: 'static>(target: &mut T, field: Str, value: Option<NAny>) -> Result<(), NReflectError> {
        let v = concrete_mut(target)?;
        let d = desc_of(&*v, "this value")?;
        (d.set)(v, field.as_str(), value)
    }
    pub fn call<T: 'static>(target: &T, method: Str, args: &Vec<NAny>) -> Result<Option<NAny>, NReflectError> {
        let v = concrete(target);
        (desc_of(v, "this value")?.call)(NTarget::Ref(v), method.as_str(), args)
    }
    pub fn callMut<T: 'static>(target: &mut T, method: Str, args: &Vec<NAny>) -> Result<Option<NAny>, NReflectError> {
        let v = concrete_mut(target)?;
        let d = desc_of(&*v, "this value")?;
        (d.call)(NTarget::Mut(v), method.as_str(), args)
    }
    pub fn construct<T: Clone + 'static>(values: &NMap<Str, NAny>) -> Result<T, NReflectError> {
        let d = find_by_id(TypeId::of::<T>()).ok_or_else(|| NReflectError::new("notReflectable", "this type isn't a @Reflect type"))?;
        let v = (d.construct)(values)?;
        Ok(v.0.as_any().downcast_ref::<T>().cloned().expect("constructed value has the wrong type"))
    }
    pub fn toJson<T: 'static>(target: &T) -> Result<NJson, NReflectError> {
        let v = concrete(target);
        Ok((desc_of(v, "this value")?.to_json)(v))
    }
}

// ---------------------------------------------------------------- JSON codec

/// Encoding to and decoding from `Json`. Built in for numbers, strings, lists, maps, sets, nullable values
/// and the standard-library value types; the compiler implements it for `@Reflect` / `@derive(Json)` types.
pub trait NJsonCodec: Sized {
    fn to_json(&self) -> NJson;
    fn from_json(j: &NJson, path: &str) -> Result<Self, Str>;
}

fn kind_of(j: &NJson) -> &'static str {
    match &*j.0 { J::Null => "null", J::Bool(_) => "true/false", J::Int(_) | J::Float(_) => "a number",
                  J::Str(_) => "a string", J::Arr(_) => "an array", J::Obj(_) => "an object" }
}
pub fn json_mismatch<T>(path: &str, want: &str, j: &NJson) -> Result<T, Str> {
    Err(s(format!("JSON error at {}: expected {} but found {}", path, want, kind_of(j))))
}
pub fn json_missing<T>(path: &str, field: &str) -> Result<T, Str> {
    Err(s(format!("JSON error at {}: missing field \"{}\"", path, field)))
}
pub fn json_not_codable<T>(path: &str, field: &str, ty: &str) -> Result<T, Str> {
    Err(s(format!("JSON error at {}: field \"{}\" has type {}, which can't be read from JSON", path, field, ty)))
}
/// The fields of a JSON object (or a mismatch error naming the type wanted).
pub fn json_obj<'a>(j: &'a NJson, path: &str, ty: &str) -> Result<&'a Vec<(String, NJson)>, Str> {
    match &*j.0 { J::Obj(o) => Ok(o), _ => json_mismatch(path, &format!("an object ({})", ty), j) }
}
pub fn json_field<'a>(o: &'a [(String, NJson)], k: &str) -> Option<&'a NJson> {
    o.iter().find(|(x, _)| x == k).map(|(_, v)| v).filter(|v| !matches!(&*v.0, J::Null) || true)
}
pub fn json_object(fields: Vec<(String, NJson)>) -> NJson { NJson(Arc::new(J::Obj(fields))) }
pub fn json_sub(path: &str, field: &str) -> String { format!("{}.{}", path, field) }

impl NJsonCodec for i64 {
    fn to_json(&self) -> NJson { NJson::ofInt(*self) }
    fn from_json(j: &NJson, p: &str) -> Result<Self, Str> {
        match &*j.0 {
            J::Int(i) => Ok(*i),
            J::Float(f) if f.fract() == 0.0 && f.abs() < 9.2e18 => Ok(*f as i64),
            _ => json_mismatch(p, "a whole number", j),
        }
    }
}
macro_rules! json_int {
    ($($t:ty),*) => {$(
        impl NJsonCodec for $t {
            fn to_json(&self) -> NJson { NJson::ofInt(*self as i64) }
            fn from_json(j: &NJson, p: &str) -> Result<Self, Str> {
                let v = i64::from_json(j, p)?;
                <$t>::try_from(v).map_err(|_| s(format!("JSON error at {}: {} doesn't fit in {}", p, v, stringify!($t))))
            }
        }
    )*};
}
json_int!(i8, i16, i32, u8, u16, u32, u64, usize);
impl NJsonCodec for f64 {
    fn to_json(&self) -> NJson { NJson::ofFloat(*self) }
    fn from_json(j: &NJson, p: &str) -> Result<Self, Str> {
        match &*j.0 { J::Int(i) => Ok(*i as f64), J::Float(f) => Ok(*f), _ => json_mismatch(p, "a number", j) }
    }
}
impl NJsonCodec for f32 {
    fn to_json(&self) -> NJson { NJson::ofFloat(*self as f64) }
    fn from_json(j: &NJson, p: &str) -> Result<Self, Str> { Ok(f64::from_json(j, p)? as f32) }
}
impl NJsonCodec for bool {
    fn to_json(&self) -> NJson { NJson::ofBool(*self) }
    fn from_json(j: &NJson, p: &str) -> Result<Self, Str> { match &*j.0 { J::Bool(b) => Ok(*b), _ => json_mismatch(p, "true or false", j) } }
}
impl NJsonCodec for Str {
    fn to_json(&self) -> NJson { NJson::ofStr(self.clone()) }
    fn from_json(j: &NJson, p: &str) -> Result<Self, Str> { match &*j.0 { J::Str(t) => Ok(s(t.as_str())), _ => json_mismatch(p, "a string", j) } }
}
impl NJsonCodec for char {
    fn to_json(&self) -> NJson { NJson::ofStr(s(self.to_string())) }
    fn from_json(j: &NJson, p: &str) -> Result<Self, Str> {
        match &*j.0 {
            J::Str(t) if t.chars().count() == 1 => Ok(t.chars().next().unwrap()),
            _ => json_mismatch(p, "a one-character string", j),
        }
    }
}
impl NJsonCodec for NJson {
    fn to_json(&self) -> NJson { self.clone() }
    fn from_json(j: &NJson, _: &str) -> Result<Self, Str> { Ok(j.clone()) }
}
impl<T: NJsonCodec> NJsonCodec for Option<T> {
    fn to_json(&self) -> NJson { match self { Some(v) => v.to_json(), None => NJson::null() } }
    fn from_json(j: &NJson, p: &str) -> Result<Self, Str> { if j.isNull() { Ok(None) } else { T::from_json(j, p).map(Some) } }
}
impl<T: NJsonCodec> NJsonCodec for Vec<T> {
    fn to_json(&self) -> NJson { NJson(Arc::new(J::Arr(self.iter().map(|x| x.to_json()).collect()))) }
    fn from_json(j: &NJson, p: &str) -> Result<Self, Str> {
        match &*j.0 {
            J::Arr(a) => a.iter().enumerate().map(|(i, x)| T::from_json(x, &format!("{}[{}]", p, i))).collect(),
            _ => json_mismatch(p, "an array", j),
        }
    }
}
impl<T: NJsonCodec + Clone + Eq + std::hash::Hash> NJsonCodec for NSet<T> {
    fn to_json(&self) -> NJson { NJson(Arc::new(J::Arr(self.to_vec().iter().map(|x| x.to_json()).collect()))) }
    fn from_json(j: &NJson, p: &str) -> Result<Self, Str> { Ok(NSet::from_vec(Vec::<T>::from_json(j, p)?)) }
}
impl<T: NJsonCodec + Clone> NJsonCodec for NMap<Str, T> {
    fn to_json(&self) -> NJson {
        json_object(self.keys.iter().zip(self.vals.iter()).map(|(k, v)| (k.as_str().to_string(), v.to_json())).collect())
    }
    fn from_json(j: &NJson, p: &str) -> Result<Self, Str> {
        let o = match &*j.0 { J::Obj(o) => o, _ => return json_mismatch(p, "an object", j) };
        let mut m = NMap::new();
        for (k, v) in o { m.put(s(k.as_str()), T::from_json(v, &json_sub(p, k))?); }
        Ok(m)
    }
}
fn from_text<T>(j: &NJson, p: &str, what: &str, f: impl Fn(Str) -> Result<T, Str>) -> Result<T, Str> {
    match &*j.0 {
        J::Str(t) => f(s(t.as_str())).map_err(|e| s(format!("JSON error at {}: {}", p, e.as_str()))),
        _ => json_mismatch(p, what, j),
    }
}
impl NJsonCodec for NBigInt {
    fn to_json(&self) -> NJson { NJson::ofStr(s(self.show())) }
    fn from_json(j: &NJson, p: &str) -> Result<Self, Str> {
        if let J::Int(i) = &*j.0 { return Ok(NBigInt::of(*i)); }
        from_text(j, p, "a whole number as a string", NBigInt::parse)
    }
}
impl NJsonCodec for NDecimal {
    fn to_json(&self) -> NJson { NJson::ofStr(s(self.show())) }
    fn from_json(j: &NJson, p: &str) -> Result<Self, Str> {
        if let J::Int(i) = &*j.0 { return Ok(NDecimal::of(*i)); }
        from_text(j, p, "a decimal number as a string", NDecimal::parse)
    }
}
impl NJsonCodec for NDateTime {
    fn to_json(&self) -> NJson { NJson::ofStr(s(self.show())) }
    fn from_json(j: &NJson, p: &str) -> Result<Self, Str> { from_text(j, p, "an ISO 8601 date-time string", NDateTime::parse) }
}
impl NJsonCodec for NDuration {
    fn to_json(&self) -> NJson { NJson::ofInt(self.millis()) }
    fn from_json(j: &NJson, p: &str) -> Result<Self, Str> { Ok(NDuration::ofMillis(i64::from_json(j, p)?)) }
}

impl NJson {
    pub fn encode<T: NJsonCodec>(v: &T) -> NJson { v.to_json() }
    pub fn encodeText<T: NJsonCodec>(v: &T) -> Str { s(v.to_json().show()) }
    pub fn encodePretty<T: NJsonCodec>(v: &T) -> Str { v.to_json().pretty() }
    pub fn decode<T: NJsonCodec>(j: NJson) -> Result<T, Str> { T::from_json(&j, "$") }
    pub fn decodeText<T: NJsonCodec>(text: Str) -> Result<T, Str> { T::from_json(&NJson::parse(text)?, "$") }
    pub fn isNullValue(&self) -> bool { self.isNull() }
}

thread_local!(static JSON_PATH: std::cell::RefCell<Vec<usize>> = const { std::cell::RefCell::new(Vec::new()) });

/// While a ref/shared object is turned into JSON: meeting it again means the graph has a cycle.
pub struct JsonEnter;
impl Drop for JsonEnter { fn drop(&mut self) { JSON_PATH.with(|p| { p.borrow_mut().pop(); }); } }
pub fn json_enter(id: usize, ty: &str) -> JsonEnter {
    if JSON_PATH.with(|p| p.borrow().contains(&id)) {
        panic!("can't turn this {} into JSON: it contains itself (a cycle); mark the back-reference `weak` or @JsonIgnore", ty);
    }
    JSON_PATH.with(|p| p.borrow_mut().push(id));
    JsonEnter
}
