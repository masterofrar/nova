//! nova_rt: the runtime library every Nova program links to.
//! Stage 1: strings, printing (`Show`), list and string helpers.

use std::fmt;
use std::sync::Arc;

pub mod conc;
pub use conc::*;
pub mod stdtime;
pub use stdtime::*;
pub mod stdos;
pub use stdos::*;
pub mod stdmath;
pub use stdmath::*;
pub mod stddata;
pub use stddata::*;
pub mod stdregex;
pub use stdregex::*;
pub mod stdhash;
pub use stdhash::*;
pub mod stdcrypto;
pub use stdcrypto::*;
pub mod stdcurve;
pub mod stdbig;
pub mod stdpk;
pub use stdpk::{NRsaPrivateKey, NRsaPublicKey, NEcdsaPrivateKey, NEcdsaPublicKey, NPkcs12};
pub mod stdcompress;
pub mod stdtls;
pub mod stdtls13;
pub mod stdquic;
pub mod stdh3;
pub mod stdpkcs12;
pub mod stdh2;
pub mod stdtz;
pub use stdtz::*;
pub use stdcompress::*;
pub mod stdsys;
pub use stdsys::*;
pub mod stdnet;
pub use stdnet::*;
pub mod reflect;
pub use reflect::*;
pub mod seq;
pub use seq::*;
pub mod template;
pub use template::*;
pub mod android;
#[cfg(any(target_os = "android", feature = "jvm", test))]
pub mod jni;
#[cfg(any(target_os = "android", feature = "jvm", test))]
pub mod tls_java;
pub mod platform;
pub mod delegate;
pub mod flow;
pub mod arena;
pub use arena::*;
pub use flow::*;
pub use delegate::*;
pub use platform::*;
pub mod dynlib;
pub mod stdsqlite;
pub use stdsqlite::*;
pub mod stdsql;
pub use stdsql::{NSqlConn, NDbPool};
pub mod stdpg;
pub mod stdmysql;
pub mod stdtds;
pub mod codepages;
pub mod stdodbc;
pub mod stdredis;
pub use stdredis::NRedis;
pub mod stdmongo;
pub use stdmongo::{NMongo, NMongoCollection};

// ---------------------------------------------------------------- Str

/// Nova `String`: immutable, cheap to clone, safe to share across threads.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Str(pub Arc<str>);

impl Str {
    pub fn new(s: &str) -> Str { Str(Arc::from(s)) }
    pub fn from_string(s: String) -> Str { Str(Arc::from(s.as_str())) }
    pub fn as_str(&self) -> &str { &self.0 }
}

impl From<&str> for Str { fn from(s: &str) -> Str { Str::new(s) } }
impl From<String> for Str { fn from(s: String) -> Str { Str::from_string(s) } }
impl fmt::Display for Str { fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result { f.write_str(&self.0) } }
impl fmt::Debug for Str { fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result { write!(f, "{:?}", &*self.0) } }

impl std::ops::Add<&Str> for &Str {
    type Output = Str;
    fn add(self, o: &Str) -> Str { let mut s = String::from(self.as_str()); s.push_str(o.as_str()); Str::from(s) }
}

/// String methods available in Nova.
impl Str {
    pub fn length(&self) -> i64 { self.0.chars().count() as i64 }
    pub fn is_empty(&self) -> bool { self.0.is_empty() }
    pub fn uppercase(&self) -> Str { Str::from(self.0.to_uppercase()) }
    pub fn lowercase(&self) -> Str { Str::from(self.0.to_lowercase()) }
    pub fn trim(&self) -> Str { Str::new(self.0.trim()) }
    pub fn trim_start(&self) -> Str { Str::new(self.0.trim_start()) }
    pub fn trim_end(&self) -> Str { Str::new(self.0.trim_end()) }
    pub fn trim_indent(&self) -> Str {
        let lines: Vec<&str> = self.0.lines().collect();
        let mut start = 0;
        let mut end = lines.len();
        while start < end && lines[start].trim().is_empty() { start += 1; }
        while end > start && lines[end - 1].trim().is_empty() { end -= 1; }
        let body = &lines[start..end];
        let indent = body.iter().filter(|l| !l.trim().is_empty())
            .map(|l| l.len() - l.trim_start().len()).min().unwrap_or(0);
        let out: Vec<String> = body.iter().map(|l| if l.len() >= indent { l[indent..].to_string() } else { l.trim_start().to_string() }).collect();
        Str::from(out.join("\n"))
    }
    pub fn trim_margin(&self) -> Str {
        let lines: Vec<&str> = self.0.lines().collect();
        let mut start = 0;
        let mut end = lines.len();
        while start < end && lines[start].trim().is_empty() { start += 1; }
        while end > start && lines[end - 1].trim().is_empty() { end -= 1; }
        let out: Vec<String> = lines[start..end].iter().map(|l| {
            let t = l.trim_start();
            if let Some(rest) = t.strip_prefix('|') { rest.to_string() } else { l.to_string() }
        }).collect();
        Str::from(out.join("\n"))
    }
    pub fn last_index_of(&self, s: &Str) -> i64 { self.0.rfind(&*s.0).map(|i| self.0[..i].chars().count() as i64).unwrap_or(-1) }
    pub fn remove_prefix(&self, s: &Str) -> Str { Str::new(self.0.strip_prefix(&*s.0).unwrap_or(&self.0)) }
    pub fn remove_suffix(&self, s: &Str) -> Str { Str::new(self.0.strip_suffix(&*s.0).unwrap_or(&self.0)) }
    pub fn capitalize(&self) -> Str {
        let mut c = self.0.chars();
        match c.next() { Some(f) => Str::from(f.to_uppercase().collect::<String>() + c.as_str()), None => self.clone() }
    }
    pub fn contains(&self, o: &Str) -> bool { self.0.contains(o.as_str()) }
    pub fn starts_with(&self, o: &Str) -> bool { self.0.starts_with(o.as_str()) }
    pub fn ends_with(&self, o: &Str) -> bool { self.0.ends_with(o.as_str()) }
    pub fn split(&self, sep: &Str) -> Vec<Str> { self.0.split(sep.as_str()).map(Str::new).collect() }
    pub fn substring(&self, start: i64, end: i64) -> Str {
        let chars: Vec<char> = self.0.chars().collect();
        let n = chars.len() as i64;
        if start < 0 || end > n || start > end {
            panic!("substring({}, {}) out of range for length {}", start, end, n);
        }
        Str::from(chars[start as usize..end as usize].iter().collect::<String>())
    }
    pub fn char_at(&self, i: i64) -> char {
        self.0.chars().nth(i as usize).unwrap_or_else(|| panic!("index {} out of range", i))
    }
    pub fn to_int(&self) -> Option<i64> { self.0.trim().parse().ok() }
    pub fn to_float(&self) -> Option<f64> { self.0.trim().parse().ok() }
    pub fn repeat(&self, n: i64) -> Str { Str::from(self.0.repeat(n.max(0) as usize)) }
    pub fn replace(&self, a: &Str, b: &Str) -> Str { Str::from(self.0.replace(a.as_str(), b.as_str())) }
    pub fn chars(&self) -> Vec<char> { self.0.chars().collect() }
}

// ---------------------------------------------------------------- Show

/// Nova's `toString()`: how every value prints.
pub trait Show {
    fn show(&self) -> String;
}

pub fn show<T: Show + ?Sized>(v: &T) -> String { v.show() }

impl Show for i64 { fn show(&self) -> String { self.to_string() } }
macro_rules! show_num { ($($t:ty),*) => { $(impl Show for $t { fn show(&self) -> String { self.to_string() } })* } }
show_num!(i8, i16, u16, u32, u64, usize);
impl Show for f32 { fn show(&self) -> String { (*self as f64).show() } }
impl Show for i32 { fn show(&self) -> String { self.to_string() } }
impl Show for u8 { fn show(&self) -> String { self.to_string() } }
impl Show for bool { fn show(&self) -> String { self.to_string() } }
impl Show for char { fn show(&self) -> String { self.to_string() } }
impl Show for () { fn show(&self) -> String { "Unit".to_string() } }
impl Show for str { fn show(&self) -> String { self.to_string() } }
impl Show for String { fn show(&self) -> String { self.clone() } }
impl Show for Str { fn show(&self) -> String { self.0.to_string() } }
impl Show for f64 {
    fn show(&self) -> String {
        if self.is_nan() { return "NaN".to_string(); }
        if self.is_infinite() { return if *self > 0.0 { "Infinity".into() } else { "-Infinity".into() }; }
        let a = self.abs();
        if a != 0.0 && (a >= 1e7 || a < 1e-3) {
            // Java/Kotlin style: 5.976E24, 1.0E-4
            let s = format!("{:e}", self);
            let (m, e) = s.split_once('e').unwrap();
            let m = if m.contains('.') { m.to_string() } else { format!("{}.0", m) };
            return format!("{}E{}", m, e);
        }
        if self.fract() == 0.0 { format!("{:.1}", self) } else { self.to_string() }
    }
}
/// A function value that can be stored, shared and sent between threads.
pub struct NFn<F: ?Sized>(pub ::std::sync::Arc<F>);
impl<F: ?Sized> Clone for NFn<F> { fn clone(&self) -> Self { NFn(self.0.clone()) } }
impl<F: ?Sized> ::std::ops::Deref for NFn<F> { type Target = F; fn deref(&self) -> &F { &self.0 } }
impl<F: ?Sized> Show for NFn<F> { fn show(&self) -> String { "<function>".to_string() } }
impl<F: ?Sized> PartialEq for NFn<F> { fn eq(&self, o: &Self) -> bool { ::std::sync::Arc::ptr_eq(&self.0, &o.0) } }

impl<T: Show + ?Sized> Show for &T { fn show(&self) -> String { (**self).show() } }
impl<T: Show + ?Sized> Show for &mut T { fn show(&self) -> String { (**self).show() } }
impl<T: Show + ?Sized> Show for Box<T> { fn show(&self) -> String { (**self).show() } }
impl<T: Show + ?Sized> Show for std::sync::MutexGuard<'_, T> { fn show(&self) -> String { (**self).show() } }
impl<T: Show + ?Sized> Show for std::sync::RwLockReadGuard<'_, T> { fn show(&self) -> String { (**self).show() } }
impl<T: Show + ?Sized> Show for std::sync::RwLockWriteGuard<'_, T> { fn show(&self) -> String { (**self).show() } }
impl<T: Show> Show for Option<T> {
    fn show(&self) -> String { match self { Some(v) => v.show(), None => "null".to_string() } }
}
impl<T: Show> Show for Vec<T> {
    fn show(&self) -> String {
        let parts: Vec<String> = self.iter().map(|x| x.show()).collect();
        format!("[{}]", parts.join(", "))
    }
}
impl<T: Show> Show for [T] {
    fn show(&self) -> String {
        let parts: Vec<String> = self.iter().map(|x| x.show()).collect();
        format!("[{}]", parts.join(", "))
    }
}
impl<T: Show, E: Show> Show for Result<T, E> {
    fn show(&self) -> String {
        match self { Ok(v) => format!("Ok({})", v.show()), Err(e) => format!("Err({})", e.show()) }
    }
}
impl<T: Show> Show for std::ops::Range<T> {
    fn show(&self) -> String { format!("{}..{}", self.start.show(), self.end.show()) }
}

// ---------------------------------------------------------------- printing

pub fn println_show<T: Show + ?Sized>(v: &T) { println!("{}", v.show()); }
pub fn print_show<T: Show + ?Sized>(v: &T) { use std::io::Write; print!("{}", v.show()); let _ = std::io::stdout().flush(); }

/// Read one line from standard input, without the newline. `null` at end of input.
pub fn read_line() -> Option<Str> {
    let mut s = String::new();
    match std::io::stdin().read_line(&mut s) {
        Ok(0) => None,
        Ok(_) => Some(Str::from(s.trim_end_matches(['\n', '\r']).to_string())),
        Err(_) => None,
    }
}

// ---------------------------------------------------------------- lists

/// Nova list methods that Rust's Vec doesn't already have under the same name.
pub trait ListExt<T> {
    fn size(&self) -> i64;
    fn get_at(&self, i: i64) -> &T;
    fn set_at(&mut self, i: i64, v: T);
    fn add(&mut self, v: T);
    fn remove_at(&mut self, i: i64) -> T;
    fn first_or_null(&self) -> Option<&T>;
    fn last_or_null(&self) -> Option<&T>;
}

/// The error for a bad index, kept out of line so list reads and writes stay small and fast.
#[cold]
#[inline(never)]
pub fn index_out_of_bounds(i: i64, n: usize, what: &str) -> ! {
    panic!("index {} out of bounds for {} of size {}", i, what, n)
}

impl<T> ListExt<T> for Vec<T> {
    #[inline(always)]
    fn size(&self) -> i64 { self.len() as i64 }
    #[inline(always)]
    fn get_at(&self, i: i64) -> &T {
        match self.get(i as usize) { Some(x) => x, None => index_out_of_bounds(i, self.len(), "list") }
    }
    #[inline(always)]
    fn set_at(&mut self, i: i64, v: T) {
        let n = self.len();
        match self.get_mut(i as usize) { Some(slot) => *slot = v, None => index_out_of_bounds(i, n, "list") }
    }
    fn add(&mut self, v: T) { self.push(v) }
    fn remove_at(&mut self, i: i64) -> T {
        let n = self.len();
        if (i as usize) >= n { panic!("index {} out of bounds for list of size {}", i, n) }
        self.remove(i as usize)
    }
    fn first_or_null(&self) -> Option<&T> { self.first() }
    fn last_or_null(&self) -> Option<&T> { self.last() }
}

/// The same reads and writes for fixed-size arrays and slices (they can't grow or shrink).
pub trait SliceExt<T> {
    fn size(&self) -> i64;
    fn get_at(&self, i: i64) -> &T;
    fn set_at(&mut self, i: i64, v: T);
    fn first_or_null(&self) -> Option<&T>;
    fn last_or_null(&self) -> Option<&T>;
}
impl<T> SliceExt<T> for [T] {
    fn size(&self) -> i64 { self.len() as i64 }
    #[inline(always)]
    fn get_at(&self, i: i64) -> &T {
        match self.get(i as usize) { Some(x) => x, None => index_out_of_bounds(i, self.len(), "array") }
    }
    #[inline(always)]
    fn set_at(&mut self, i: i64, v: T) {
        let n = self.len();
        match self.get_mut(i as usize) { Some(slot) => *slot = v, None => index_out_of_bounds(i, n, "array") }
    }
    fn first_or_null(&self) -> Option<&T> { self.first() }
    fn last_or_null(&self) -> Option<&T> { self.last() }
}
impl<T: Show, const N: usize> Show for [T; N] {
    fn show(&self) -> String { self[..].show() }
}

pub fn join_to_string<T: Show>(v: &[T], sep: &str) -> Str {
    Str::from(v.iter().map(|x| x.show()).collect::<Vec<_>>().join(sep))
}

/// Integer division and remainder with Kotlin semantics (panics on zero).
#[cold]
#[inline(never)]
fn division_by_zero() -> ! { panic!("division by zero") }
#[inline(always)]
pub fn idiv(a: i64, b: i64) -> i64 { if b == 0 { division_by_zero() } a.wrapping_div(b) }
#[inline(always)]
pub fn irem(a: i64, b: i64) -> i64 { if b == 0 { division_by_zero() } a.wrapping_rem(b) }

/// Clean panic output: Nova programs print `error: <message>` and exit with code 1.
pub fn install_panic_hook() {
    std::panic::set_hook(Box::new(|info| {
        if conc::panics_deferred() { return; }   // reported where the task is awaited
        if info.payload().is::<flow::FlowStop>() { return; }   // take(n)/first() stopping a flow early
        if catching_panic(panic_text(info)) { return; }   // inside catchPanic { }: it becomes an Err
        if stdsys::capture_panic(panic_text(info)) { return; }   // a test is running: the runner reports it
        eprintln!("error: {}", panic_text(info));
    }));
}

/// The friendly text of a panic.
pub fn panic_text(info: &std::panic::PanicHookInfo) -> String {
    {
        let msg = if let Some(s) = info.payload().downcast_ref::<&str>() { s.to_string() }
            else if let Some(s) = info.payload().downcast_ref::<String>() { s.clone() }
            else { "unknown error".to_string() };
        let msg = if msg.starts_with("attempt to ") && msg.ends_with(" with overflow") {
            let op = msg.trim_start_matches("attempt to ").trim_end_matches(" with overflow");
            format!("number overflow: the result of this {} doesn't fit in its type", match op {
                "add" => "addition", "subtract" => "subtraction", "multiply" => "multiplication",
                "divide" => "division", "negate" => "negation", "calculate the remainder" => "remainder",
                "shift left" | "shift right" => "shift", _ => "operation" })
        } else if msg == "attempt to divide by zero" || msg == "attempt to calculate the remainder with a divisor of zero" {
            "division by zero".to_string()
        } else { msg };
        msg
    }
}

// ---------------------------------------------------------------- ranges

/// Nova `IntRange`: `1..10`, `0 until n`, `10 downTo 1 step 2`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct IntRange { pub first: i64, pub last: i64, pub step: i64 }

impl IntRange {
    pub fn inclusive(a: i64, b: i64) -> IntRange { IntRange { first: a, last: b, step: 1 } }
    pub fn until(a: i64, b: i64) -> IntRange { IntRange { first: a, last: b - 1, step: 1 } }
    pub fn down_to(a: i64, b: i64) -> IntRange { IntRange { first: a, last: b, step: -1 } }
    pub fn step(self, s: i64) -> IntRange {
        if s <= 0 { panic!("step must be positive, was {}", s) }
        IntRange { step: if self.step < 0 { -s } else { s }, ..self }
    }
    pub fn contains(&self, x: &i64) -> bool {
        let x = *x;
        if self.step > 0 { x >= self.first && x <= self.last && (x - self.first) % self.step == 0 }
        else { x <= self.first && x >= self.last && (self.first - x) % (-self.step) == 0 }
    }
    pub fn to_list(&self) -> Vec<i64> { self.into_iter().collect() }
    pub fn reversed(&self) -> IntRange {
        let v = self.to_list();
        match (v.first(), v.last()) {
            (Some(&a), Some(&b)) => IntRange { first: b, last: a, step: -self.step },
            _ => IntRange { first: 0, last: -1, step: 1 },
        }
    }
}

pub struct IntRangeIter { next: i64, last: i64, step: i64, done: bool }
impl Iterator for IntRangeIter {
    type Item = i64;
    fn next(&mut self) -> Option<i64> {
        if self.done { return None }
        let v = self.next;
        if (self.step > 0 && v > self.last) || (self.step < 0 && v < self.last) { self.done = true; return None }
        match v.checked_add(self.step) { Some(n) => self.next = n, None => self.done = true }
        Some(v)
    }
}
impl IntoIterator for IntRange {
    type Item = i64;
    type IntoIter = IntRangeIter;
    fn into_iter(self) -> IntRangeIter { IntRangeIter { next: self.first, last: self.last, step: self.step, done: false } }
}
impl IntoIterator for &IntRange {
    type Item = i64;
    type IntoIter = IntRangeIter;
    fn into_iter(self) -> IntRangeIter { (*self).into_iter() }
}
impl Show for IntRange {
    fn show(&self) -> String {
        if self.step == 1 { format!("{}..{}", self.first, self.last) }
        else if self.step == -1 { format!("{} downTo {}", self.first, self.last) }
        else if self.step > 0 { format!("{}..{} step {}", self.first, self.last, self.step) }
        else { format!("{} downTo {} step {}", self.first, self.last, -self.step) }
    }
}

// ---------------------------------------------------------------- maps

/// The hash function behind Nova's Map and Set: a fast multiply-and-fold hash with a random key
/// chosen when the program starts (so an attacker can't predict collisions), several times faster
/// than Rust's default SipHash on short keys like words and numbers.
#[derive(Clone, Copy)]
pub struct FastState { seed: u64 }
impl Default for FastState {
    fn default() -> Self {
        static SEED: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
        let seed = *SEED.get_or_init(|| {
            use std::hash::{BuildHasher, Hasher};
            let mut h = std::collections::hash_map::RandomState::new().build_hasher();
            h.write_u64(0x9E37_79B9_7F4A_7C15);
            h.finish() | 1
        });
        FastState { seed }
    }
}
impl std::hash::BuildHasher for FastState {
    type Hasher = FastHasher;
    fn build_hasher(&self) -> FastHasher { FastHasher { h: self.seed } }
}
pub struct FastHasher { h: u64 }
impl FastHasher {
    #[inline(always)]
    fn mix(&mut self, x: u64) {
        let m = ((self.h ^ x) as u128).wrapping_mul(0x5851_F42D_4C95_7F2D_u128 ^ 0xA076_1D64_78BD_642F);
        self.h = (m as u64) ^ ((m >> 64) as u64);
    }
}
impl std::hash::Hasher for FastHasher {
    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        let mut chunks = bytes.chunks_exact(8);
        for c in &mut chunks { self.mix(u64::from_le_bytes(c.try_into().unwrap())); }
        let rest = chunks.remainder();
        let mut last = [0u8; 8];
        last[..rest.len()].copy_from_slice(rest);
        self.mix(u64::from_le_bytes(last) ^ ((bytes.len() as u64) << 56));
    }
    #[inline] fn write_u8(&mut self, i: u8) { self.mix(i as u64) }
    #[inline] fn write_u32(&mut self, i: u32) { self.mix(i as u64) }
    #[inline] fn write_u64(&mut self, i: u64) { self.mix(i) }
    #[inline] fn write_i64(&mut self, i: i64) { self.mix(i as u64) }
    #[inline] fn write_usize(&mut self, i: usize) { self.mix(i as u64) }
    #[inline] fn finish(&self) -> u64 {
        let m = (self.h as u128).wrapping_mul(0x9E37_79B9_7F4A_7C15);
        (m as u64) ^ ((m >> 64) as u64)
    }
}
pub type FastMap<K, V> = std::collections::HashMap<K, V, FastState>;

/// Nova `Map<K, V>`: a hash map that keeps insertion order (like Kotlin's).
#[derive(Clone)]
pub struct NMap<K, V> { pub(crate) keys: Vec<K>, pub(crate) vals: Vec<V>, idx: FastMap<K, usize> }

impl<K: Clone + Eq + std::hash::Hash, V: Clone> NMap<K, V> {
    pub fn new() -> Self { NMap { keys: Vec::new(), vals: Vec::new(), idx: FastMap::default() } }
    pub fn size(&self) -> i64 { self.keys.len() as i64 }
    pub fn is_empty(&self) -> bool { self.keys.is_empty() }
    pub fn get(&self, k: &K) -> Option<&V> { self.idx.get(k).map(|&i| &self.vals[i]) }
    pub fn contains_key(&self, k: &K) -> bool { self.idx.contains_key(k) }
    pub fn put(&mut self, k: K, v: V) {
        if let Some(&i) = self.idx.get(&k) { self.vals[i] = v; }
        else { self.idx.insert(k.clone(), self.keys.len()); self.keys.push(k); self.vals.push(v); }
    }
    pub fn remove(&mut self, k: &K) {
        if let Some(i) = self.idx.remove(k) {
            self.keys.remove(i);
            self.vals.remove(i);
            for j in self.idx.values_mut() { if *j > i { *j -= 1 } }
        }
    }
    pub fn clear(&mut self) { self.keys.clear(); self.vals.clear(); self.idx.clear(); }
    pub fn keys(&self) -> Vec<K> { self.keys.clone() }
    pub fn values(&self) -> Vec<V> { self.vals.clone() }
    pub fn get_or_default(&self, k: &K, d: V) -> V { self.get(k).cloned().unwrap_or(d) }
    pub fn iter_pairs(&self) -> impl Iterator<Item = (&K, &V)> { self.keys.iter().zip(self.vals.iter()) }
}
impl<K: Show, V: Show> Show for NMap<K, V> {
    fn show(&self) -> String {
        let parts: Vec<String> = self.keys.iter().zip(self.vals.iter()).map(|(k, v)| format!("{}={}", k.show(), v.show())).collect();
        format!("{{{}}}", parts.join(", "))
    }
}
impl<K: PartialEq, V: PartialEq> PartialEq for NMap<K, V> {
    fn eq(&self, o: &Self) -> bool { self.keys == o.keys && self.vals == o.vals }
}

impl<K: Clone + Eq + std::hash::Hash, V: Clone> NMap<K, V> {
    pub fn from_pairs(v: Vec<(K, V)>) -> Self { let mut m = NMap::new(); for (k, x) in v { m.put(k, x); } m }
}

/// Nova `Any`: a shared, type-tagged value of any type.
pub trait AnyVal: Show + Send + Sync {
    fn as_any(&self) -> &dyn std::any::Any;
    fn as_any_mut(&mut self) -> &mut dyn std::any::Any;
}
impl<T: Show + Send + Sync + 'static> AnyVal for T {
    fn as_any(&self) -> &dyn std::any::Any { self }
    fn as_any_mut(&mut self) -> &mut dyn std::any::Any { self }
}
#[derive(Clone)]
pub struct NAny(pub Arc<dyn AnyVal>);
impl NAny {
    pub fn new<T: Show + Send + Sync + 'static>(v: T) -> NAny { NAny(Arc::new(v)) }
    pub fn get<T: 'static>(&self) -> Option<&T> { self.0.as_any().downcast_ref::<T>() }
    pub fn eq_val<T: PartialEq + 'static>(&self, v: &T) -> bool { self.get::<T>().map_or(false, |x| x == v) }
}
impl Show for NAny { fn show(&self) -> String { self.0.show() } }
impl PartialEq for NAny { fn eq(&self, o: &Self) -> bool { Arc::ptr_eq(&self.0, &o.0) } }

/// Kotlin-style StringBuilder.
#[derive(Clone, Default, PartialEq)]
pub struct NStrBuf(String);
impl NStrBuf {
    pub fn new() -> Self { NStrBuf(String::new()) }
    pub fn append(&mut self, s: &str) { self.0.push_str(s); }
    pub fn append_line(&mut self, s: &str) { self.0.push_str(s); self.0.push('\n'); }
    pub fn clear(&mut self) { self.0.clear(); }
    pub fn is_empty(&self) -> bool { self.0.is_empty() }
    pub fn length(&self) -> i64 { self.0.chars().count() as i64 }
    pub fn to_str(&self) -> Str { Str::from(self.0.clone()) }
}
impl Show for NStrBuf { fn show(&self) -> String { self.0.clone() } }

/// Nova `Set<T>`: unique elements, kept in insertion order (like Kotlin's setOf).
#[derive(Clone)]
pub struct NSet<T> { items: Vec<T>, idx: FastMap<T, usize> }

impl<T: Clone + Eq + std::hash::Hash> NSet<T> {
    pub fn new() -> Self { NSet { items: Vec::new(), idx: FastMap::default() } }
    pub fn from_vec(v: Vec<T>) -> Self { let mut s = NSet::new(); for x in v { s.add(x); } s }
    pub fn add(&mut self, x: T) -> bool {
        if self.idx.contains_key(&x) { return false; }
        self.idx.insert(x.clone(), self.items.len());
        self.items.push(x);
        true
    }
    pub fn add_all(&mut self, v: &[T]) { for x in v { self.add(x.clone()); } }
    pub fn contains(&self, x: &T) -> bool { self.idx.contains_key(x) }
    pub fn remove(&mut self, x: &T) -> bool {
        match self.idx.remove(x) {
            Some(i) => {
                self.items.remove(i);
                for j in self.idx.values_mut() { if *j > i { *j -= 1 } }
                true
            }
            None => false,
        }
    }
    pub fn clear(&mut self) { self.items.clear(); self.idx.clear(); }
    pub fn size(&self) -> i64 { self.items.len() as i64 }
    pub fn to_vec(&self) -> Vec<T> { self.items.clone() }
    pub fn union(&self, o: &[T]) -> NSet<T> { let mut s = self.clone(); s.add_all(o); s }
    pub fn intersect(&self, o: &[T]) -> NSet<T> {
        let other: std::collections::HashSet<&T> = o.iter().collect();
        NSet::from_vec(self.items.iter().filter(|x| other.contains(x)).cloned().collect())
    }
    pub fn subtract(&self, o: &[T]) -> NSet<T> {
        let other: std::collections::HashSet<&T> = o.iter().collect();
        NSet::from_vec(self.items.iter().filter(|x| !other.contains(x)).cloned().collect())
    }
}
impl<T> std::ops::Deref for NSet<T> { type Target = [T]; fn deref(&self) -> &[T] { &self.items } }
impl<T: Show> Show for NSet<T> {
    fn show(&self) -> String {
        let parts: Vec<String> = self.items.iter().map(|x| x.show()).collect();
        format!("[{}]", parts.join(", "))
    }
}
impl<T: Eq + std::hash::Hash> PartialEq for NSet<T> {
    fn eq(&self, o: &Self) -> bool { self.items.len() == o.items.len() && self.items.iter().all(|x| o.idx.contains_key(x)) }
}

// ---------------------------------------------------------------- list helpers (closures take &T)

pub fn lmap<T, U>(v: &[T], mut f: impl FnMut(&T) -> U) -> Vec<U> { v.iter().map(|x| f(x)).collect() }
pub fn lmap_indexed<T, U>(v: &[T], mut f: impl FnMut(i64, &T) -> U) -> Vec<U> { v.iter().enumerate().map(|(i, x)| f(i as i64, x)).collect() }
pub fn lfilter<T: Clone>(v: &[T], mut f: impl FnMut(&T) -> bool) -> Vec<T> { v.iter().filter(|x| f(x)).cloned().collect() }
pub fn lforeach<T>(v: &[T], mut f: impl FnMut(&T)) { for x in v { f(x) } }
pub fn lforeach_indexed<T>(v: &[T], mut f: impl FnMut(i64, &T)) { for (i, x) in v.iter().enumerate() { f(i as i64, x) } }
pub fn lany<T>(v: &[T], mut f: impl FnMut(&T) -> bool) -> bool { v.iter().any(|x| f(x)) }
pub fn lall<T>(v: &[T], mut f: impl FnMut(&T) -> bool) -> bool { v.iter().all(|x| f(x)) }
pub fn lcount<T>(v: &[T], mut f: impl FnMut(&T) -> bool) -> i64 { v.iter().filter(|x| f(x)).count() as i64 }
pub fn lfind<'a, T>(v: &'a [T], mut f: impl FnMut(&T) -> bool) -> Option<&'a T> { v.iter().find(|x| f(x)) }
pub fn lfind_last<'a, T>(v: &'a [T], mut f: impl FnMut(&T) -> bool) -> Option<&'a T> { v.iter().rev().find(|x| f(x)) }
pub fn lsum_i(v: &[i64]) -> i64 { v.iter().sum() }
pub fn lsum_f(v: &[f64]) -> f64 { v.iter().sum() }
pub fn lsum_by_i<T>(v: &[T], mut f: impl FnMut(&T) -> i64) -> i64 { v.iter().map(|x| f(x)).sum() }
pub fn lsum_by_f<T>(v: &[T], mut f: impl FnMut(&T) -> f64) -> f64 { v.iter().map(|x| f(x)).sum() }
pub fn lmax<T: Clone + PartialOrd>(v: &[T]) -> Option<T> {
    let mut it = v.iter();
    let mut best = it.next()?.clone();
    for x in it { if *x > best { best = x.clone() } }
    Some(best)
}
pub fn lmin<T: Clone + PartialOrd>(v: &[T]) -> Option<T> {
    let mut it = v.iter();
    let mut best = it.next()?.clone();
    for x in it { if *x < best { best = x.clone() } }
    Some(best)
}
pub fn lmax_by<'a, T, K: PartialOrd>(v: &'a [T], mut f: impl FnMut(&T) -> K) -> Option<&'a T> {
    let mut best: Option<(&T, K)> = None;
    for x in v { let k = f(x); if best.as_ref().map_or(true, |(_, bk)| k > *bk) { best = Some((x, k)) } }
    best.map(|(x, _)| x)
}
pub fn lmin_by<'a, T, K: PartialOrd>(v: &'a [T], mut f: impl FnMut(&T) -> K) -> Option<&'a T> {
    let mut best: Option<(&T, K)> = None;
    for x in v { let k = f(x); if best.as_ref().map_or(true, |(_, bk)| k < *bk) { best = Some((x, k)) } }
    best.map(|(x, _)| x)
}
pub fn lsorted<T: Clone + PartialOrd>(v: &[T], desc: bool) -> Vec<T> {
    let mut out = v.to_vec();
    out.sort_by(|a, b| { let o = a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal); if desc { o.reverse() } else { o } });
    out
}
pub fn lsorted_by<T: Clone, K: PartialOrd>(v: &[T], mut f: impl FnMut(&T) -> K, desc: bool) -> Vec<T> {
    let mut keyed: Vec<(K, T)> = v.iter().map(|x| (f(x), x.clone())).collect();
    keyed.sort_by(|a, b| { let o = a.0.partial_cmp(&b.0).unwrap_or(std::cmp::Ordering::Equal); if desc { o.reverse() } else { o } });
    keyed.into_iter().map(|(_, x)| x).collect()
}
pub fn lreversed<T: Clone>(v: &[T]) -> Vec<T> { v.iter().rev().cloned().collect() }
pub fn ldistinct<T: Clone + PartialEq>(v: &[T]) -> Vec<T> {
    let mut out: Vec<T> = Vec::new();
    for x in v { if !out.contains(x) { out.push(x.clone()) } }
    out
}
pub fn ltake<T: Clone>(v: &[T], n: i64) -> Vec<T> { v.iter().take(n.max(0) as usize).cloned().collect() }
pub fn ldrop<T: Clone>(v: &[T], n: i64) -> Vec<T> { v.iter().skip(n.max(0) as usize).cloned().collect() }
pub fn ltake_last<T: Clone>(v: &[T], n: i64) -> Vec<T> { let k = v.len().saturating_sub(n.max(0) as usize); v[k..].to_vec() }
pub fn ldrop_last<T: Clone>(v: &[T], n: i64) -> Vec<T> { let k = v.len().saturating_sub(n.max(0) as usize); v[..k].to_vec() }
// The same, for a list that is thrown away right after: its elements are kept, not copied.
pub fn lfilter_o<T>(v: Vec<T>, mut f: impl FnMut(&T) -> bool) -> Vec<T> { v.into_iter().filter(|x| f(x)).collect() }
pub fn lsorted_o<T: PartialOrd>(mut v: Vec<T>, desc: bool) -> Vec<T> {
    v.sort_by(|a, b| { let o = a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal); if desc { o.reverse() } else { o } });
    v
}
pub fn lsorted_by_o<T, K: PartialOrd>(v: Vec<T>, mut f: impl FnMut(&T) -> K, desc: bool) -> Vec<T> {
    let mut keyed: Vec<(K, T)> = v.into_iter().map(|x| (f(&x), x)).collect();
    keyed.sort_by(|a, b| { let o = a.0.partial_cmp(&b.0).unwrap_or(std::cmp::Ordering::Equal); if desc { o.reverse() } else { o } });
    keyed.into_iter().map(|(_, x)| x).collect()
}
pub fn lreversed_o<T>(mut v: Vec<T>) -> Vec<T> { v.reverse(); v }
pub fn ldistinct_o<T: PartialEq>(v: Vec<T>) -> Vec<T> {
    let mut out: Vec<T> = Vec::new();
    for x in v { if !out.contains(&x) { out.push(x) } }
    out
}
pub fn ltake_o<T>(mut v: Vec<T>, n: i64) -> Vec<T> { v.truncate(n.max(0) as usize); v }
pub fn ldrop_o<T>(mut v: Vec<T>, n: i64) -> Vec<T> { let k = (n.max(0) as usize).min(v.len()); v.drain(..k); v }
pub fn ltake_last_o<T>(mut v: Vec<T>, n: i64) -> Vec<T> { let k = v.len().saturating_sub(n.max(0) as usize); v.drain(..k); v }
pub fn ldrop_last_o<T>(mut v: Vec<T>, n: i64) -> Vec<T> { let k = v.len().saturating_sub(n.max(0) as usize); v.truncate(k); v }
pub fn lindex_of<T: PartialEq>(v: &[T], x: &T) -> i64 { v.iter().position(|y| y == x).map(|i| i as i64).unwrap_or(-1) }
pub fn ljoin_map<T>(v: &[T], sep: &str, mut f: impl FnMut(&T) -> Str) -> Str {
    Str::from(v.iter().map(|x| f(x).as_str().to_string()).collect::<Vec<_>>().join(sep))
}
pub fn lgroup_by<T: Clone, K: Clone + Eq + std::hash::Hash>(v: &[T], mut f: impl FnMut(&T) -> K) -> NMap<K, Vec<T>> {
    let mut m: NMap<K, Vec<T>> = NMap::new();
    for x in v {
        let k = f(x);
        let mut cur = m.get(&k).cloned().unwrap_or_default();
        cur.push(x.clone());
        m.put(k, cur);
    }
    m
}
pub fn lassociate_by<T: Clone, K: Clone + Eq + std::hash::Hash>(v: &[T], mut f: impl FnMut(&T) -> K) -> NMap<K, T> {
    let mut m = NMap::new();
    for x in v { m.put(f(x), x.clone()) }
    m
}
/// xs.view(from, to): a slice of xs without copying.
pub fn lview<T>(v: &[T], from: i64, to: i64) -> &[T] {
    if from < 0 || to < from || to as usize > v.len() {
        panic!("view({}, {}) is outside the list (size {})", from, to, v.len());
    }
    &v[from as usize..to as usize]
}
#[inline(always)]
pub fn lget<T>(v: &[T], i: i64) -> &T {
    match v.get(i as usize) { Some(x) => x, None => index_out_of_bounds(i, v.len(), "list") }
}
pub fn lget_or_null<T>(v: &[T], i: i64) -> Option<&T> { if i < 0 { None } else { v.get(i as usize) } }

/// String helpers that need closures.
pub fn sany(s: &Str, mut f: impl FnMut(char) -> bool) -> bool { s.as_str().chars().any(|c| f(c)) }
pub fn sall(s: &Str, mut f: impl FnMut(char) -> bool) -> bool { s.as_str().chars().all(|c| f(c)) }
pub fn scount(s: &Str, mut f: impl FnMut(char) -> bool) -> i64 { s.as_str().chars().filter(|c| f(*c)).count() as i64 }

impl Str {
    pub fn reversed(&self) -> Str { Str::from(self.0.chars().rev().collect::<String>()) }
    pub fn lines(&self) -> Vec<Str> { self.0.lines().map(Str::new).collect() }
    pub fn index_of(&self, o: &Str) -> i64 {
        match self.0.find(o.as_str()) { Some(b) => self.0[..b].chars().count() as i64, None => -1 }
    }
    pub fn pad_start(&self, n: i64) -> Str { let k = (n.max(0) as usize).saturating_sub(self.0.chars().count()); Str::from(format!("{}{}", " ".repeat(k), self.0)) }
    pub fn pad_end(&self, n: i64) -> Str { let k = (n.max(0) as usize).saturating_sub(self.0.chars().count()); Str::from(format!("{}{}", self.0, " ".repeat(k))) }
    pub fn is_blank(&self) -> bool { self.0.trim().is_empty() }
}


// ---------------------------------------------------------------- C interop and raw pointers

/// Nova `Ptr<T>`: a raw pointer (`*mut T` with the same layout). Creating, copying and comparing it
/// is safe; reading, writing and moving it need `unsafe` in Nova.
#[repr(transparent)]
pub struct NPtr<T>(pub *mut T);
impl<T> Clone for NPtr<T> { fn clone(&self) -> Self { *self } }
impl<T> Copy for NPtr<T> {}
unsafe impl<T> Send for NPtr<T> {}
unsafe impl<T> Sync for NPtr<T> {}
impl<T> PartialEq for NPtr<T> { fn eq(&self, o: &Self) -> bool { self.0 == o.0 } }
impl<T> Show for NPtr<T> { fn show(&self) -> String { format!("Ptr({:p})", self.0) } }
impl<T> NPtr<T> {
    pub fn null() -> Self { NPtr(std::ptr::null_mut()) }
    pub fn of(r: &mut T) -> Self { NPtr(r as *mut T) }
    pub fn is_null(&self) -> bool { self.0.is_null() }
    pub fn address(&self) -> i64 { self.0 as usize as i64 }
    pub unsafe fn read(&self) -> T where T: Clone { unsafe { (*self.0).clone() } }
    pub unsafe fn write(&self, v: T) { unsafe { std::ptr::write(self.0, v) } }
    pub unsafe fn get(&self, i: i64) -> T where T: Clone { unsafe { (*self.0.offset(i as isize)).clone() } }
    pub unsafe fn set(&self, i: i64, v: T) { unsafe { std::ptr::write(self.0.offset(i as isize), v) } }
    pub unsafe fn offset(&self, i: i64) -> Self { unsafe { NPtr(self.0.offset(i as isize)) } }
    pub unsafe fn read_volatile(&self) -> T { unsafe { std::ptr::read_volatile(self.0) } }
    pub unsafe fn write_volatile(&self, v: T) { unsafe { std::ptr::write_volatile(self.0, v) } }
    pub fn cast<U>(&self) -> NPtr<U> { NPtr(self.0 as *mut U) }
}

/// A Nova String turned into a C string for one call.
pub struct NCStr(std::ffi::CString);
impl NCStr {
    pub fn new(s: &Str) -> Self {
        NCStr(std::ffi::CString::new(s.as_str().replace('\0', "")).unwrap())
    }
    pub fn ptr(&self) -> *const std::ffi::c_char { self.0.as_ptr() }
}

/// A C string returned by a C function, copied into a Nova String (null stays null).
pub unsafe fn cstr_to_str(p: *const std::ffi::c_char) -> Option<Str> {
    if p.is_null() { None } else { Some(Str::from(unsafe { std::ffi::CStr::from_ptr(p) }.to_string_lossy().into_owned())) }
}

/// A C string given to an exported Nova function (null becomes "").
pub unsafe fn cstr_arg(p: *const std::ffi::c_char) -> Str {
    unsafe { cstr_to_str(p) }.unwrap_or_else(|| Str::from(""))
}

/// A Nova String handed back to C; C must release it with nova_free_string.
pub fn str_to_c(s: &Str) -> *mut std::ffi::c_char { NCStr::new(s).0.into_raw() }
pub unsafe fn free_c_string(p: *mut std::ffi::c_char) {
    if !p.is_null() { drop(unsafe { std::ffi::CString::from_raw(p) }) }
}


// ---------------------------------------------------------------- catchPanic { } and defer on panic

thread_local! {
    static CATCHING: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static CAUGHT: std::cell::RefCell<Option<String>> = const { std::cell::RefCell::new(None) };
}

fn catching_panic(msg: String) -> bool {
    if CATCHING.with(|c| c.get()) == 0 { return false; }
    CAUGHT.with(|c| *c.borrow_mut() = Some(msg));
    true
}

/// `catchPanic { ... }`: Ok(value), or Err(message) if the block stopped with an error.
/// Destructors (deinit) and `defer` blocks run while the error travels out.
pub fn catch_panic<T>(f: impl FnOnce() -> T) -> Result<T, Str> {
    CATCHING.with(|c| c.set(c.get() + 1));
    let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(f));
    CATCHING.with(|c| c.set(c.get() - 1));
    match r {
        Ok(v) => Ok(v),
        Err(p) => {
            let msg = CAUGHT.with(|c| c.borrow_mut().take()).unwrap_or_else(|| {
                if let Some(s) = p.downcast_ref::<&str>() { s.to_string() }
                else if let Some(s) = p.downcast_ref::<String>() { s.clone() } else { "unknown error".to_string() }
            });
            Err(Str::from(msg))
        }
    }
}

thread_local! {
    /// Set while an async task that panicked is being dropped, so its defer blocks still run.
    pub static DROPPING_FAILED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Runs a `deinit` block. While another error travels out, an error in the block ends there: Rust
/// stops the whole program when a destructor fails then. The first error is the one that arrives.
#[inline]
pub fn run_deinit(body: impl FnOnce()) {
    if !std::thread::panicking() && !DROPPING_FAILED.with(|c| c.get()) { return body(); }
    let caught = CAUGHT.with(|c| c.borrow_mut().take());
    let captured = stdsys::swap_captured(None);
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(body));
    CAUGHT.with(|c| *c.borrow_mut() = caught);
    stdsys::swap_captured(captured);
}

/// A global of a Kotlin library, made when it's first used. Unlike LazyLock it can be tried again
/// after an error: the app goes on, and may call `init` and then use the global again.
pub struct NRetryLock<T> { value: std::sync::OnceLock<T>, make: fn() -> T }
impl<T> NRetryLock<T> {
    pub const fn new(make: fn() -> T) -> Self { NRetryLock { value: std::sync::OnceLock::new(), make } }
}
impl<T> std::ops::Deref for NRetryLock<T> {
    type Target = T;
    #[inline]
    fn deref(&self) -> &T { self.value.get_or_init(self.make) }
}

/// A raw pointer a defer guard may carry into async code (it only runs on the owning task).
pub struct NSendPtr<T: ?Sized>(pub *mut T);
unsafe impl<T: ?Sized> Send for NSendPtr<T> {}
unsafe impl<T: ?Sized> Sync for NSendPtr<T> {}
impl<T: ?Sized> NSendPtr<T> {
    #[inline] pub fn get(&self) -> *mut T { self.0 }
    #[inline] pub fn c(p: *const T) -> Self { NSendPtr(p as *mut T) }
}

/// Runs a `defer` block when an error (panic) leaves its scope; normal exits run it inline.
pub struct NDeferGuard<F: FnMut()>(pub Option<F>);
impl<F: FnMut()> Drop for NDeferGuard<F> {
    fn drop(&mut self) {
        if std::thread::panicking() || DROPPING_FAILED.with(|c| c.get()) {
            if let Some(mut f) = self.0.take() {
                let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || f()));
            }
        }
    }
}
mod fuzz;
