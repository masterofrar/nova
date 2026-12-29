//! Calls between Java and Nova (JNI), for Nova libraries inside Android apps. compiler/androidgen.py
//! writes the functions that Java calls; each runs inside `entry`, so an error in Nova code becomes a
//! Java exception and never ends the app. The cargo feature `jvm` builds this for desktop Java too,
//! which is how it is tested.

use std::cell::Cell;
use std::ffi::{CStr, c_char, c_void};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicPtr, Ordering};
use crate::{Str, catch_panic};

/// A Java object (or class). Valid until the call from Java, or the `with_env` block, that got it ends.
#[repr(transparent)]
#[derive(Clone, Copy, PartialEq)]
pub struct Obj(pub *mut c_void);

impl Obj {
    pub const NULL: Obj = Obj(std::ptr::null_mut());
    pub fn is_null(self) -> bool { self.0.is_null() }
}
impl Default for Obj { fn default() -> Obj { Obj::NULL } }

/// An argument for a Java method (JNI's `jvalue`).
#[repr(C)]
#[derive(Clone, Copy)]
pub union Value { pub z: u8, pub i: i32, pub j: i64, pub d: f64, pub l: Obj }

// JNI's functions sit in two tables that Java hands over. These are their places, from the JNI
// specification, the same in every Java. The CALL_ ones and NEW_OBJECT take their arguments as an array.
const FIND_CLASS: usize = 6;
const THROW: usize = 13;
const THROW_NEW: usize = 14;
const EXCEPTION_OCCURRED: usize = 15;
const EXCEPTION_CLEAR: usize = 17;
const PUSH_LOCAL_FRAME: usize = 19;
const POP_LOCAL_FRAME: usize = 20;
const NEW_GLOBAL_REF: usize = 21;
const DELETE_GLOBAL_REF: usize = 22;
const DELETE_LOCAL_REF: usize = 23;
const NEW_OBJECT: usize = 30;
const GET_OBJECT_CLASS: usize = 31;
const GET_METHOD_ID: usize = 33;
const CALL_OBJECT_METHOD: usize = 36;
const CALL_BOOLEAN_METHOD: usize = 39;
const CALL_INT_METHOD: usize = 51;
const CALL_LONG_METHOD: usize = 54;
const CALL_DOUBLE_METHOD: usize = 60;
const CALL_VOID_METHOD: usize = 63;
const GET_STATIC_METHOD_ID: usize = 113;
const CALL_STATIC_OBJECT_METHOD: usize = 116;
const NEW_STRING: usize = 163;
const GET_STRING_LENGTH: usize = 164;
const GET_STRING_CHARS: usize = 165;
const RELEASE_STRING_CHARS: usize = 166;
const GET_ARRAY_LENGTH: usize = 171;
const NEW_OBJECT_ARRAY: usize = 172;
const GET_OBJECT_ARRAY_ELEMENT: usize = 173;
const SET_OBJECT_ARRAY_ELEMENT: usize = 174;
const NEW_BYTE_ARRAY: usize = 176;
const GET_BYTE_ARRAY_REGION: usize = 200;
const SET_BYTE_ARRAY_REGION: usize = 208;
const EXCEPTION_CHECK: usize = 228;
// and in the table of a JavaVM:
const DETACH_CURRENT_THREAD: usize = 5;
const GET_ENV: usize = 6;
const ATTACH_CURRENT_THREAD_AS_DAEMON: usize = 7;

/// Calls function number `$index` of the table that `$this` (a JNIEnv or a JavaVM) points to.
macro_rules! jni {
    ($this:expr, $index:expr, ($($arg:expr => $ty:ty),*) -> $ret:ty) => {{
        let table = *($this as *const *const *const c_void);
        let f: unsafe extern "system" fn(*mut c_void, $($ty),*) -> $ret = std::mem::transmute(*table.add($index));
        f($this, $($arg),*)
    }};
}

const VERSION: i32 = 0x0001_0006;      // JNI 1.6, which Android and every desktop Java have

static VM: AtomicPtr<c_void> = AtomicPtr::new(std::ptr::null_mut());
static CONTEXT: AtomicPtr<c_void> = AtomicPtr::new(std::ptr::null_mut());
static OBJECT: OnceLock<&'static str> = OnceLock::new();      // the Kotlin object's name, for messages

// ---------------------------------------------------------------- the way in: Java calls Nova

/// Java has loaded the library. `object` is its Kotlin object, `start` sets up the program's globals.
pub fn on_load(vm: *mut c_void, object: &'static str, start: fn()) -> i32 {
    let loaded = catch_panic(|| {
        crate::install_panic_hook();
        #[cfg(target_os = "android")]
        crate::android::logcat_start("Nova");
        let _ = OBJECT.set(object);
        VM.store(vm, Ordering::Release);
        start()
    });
    match loaded {
        Ok(()) => VERSION,
        Err(e) => {                                   // Java reports that the library can't be loaded
            use std::io::Write;
            let _ = writeln!(std::io::stderr(), "error: {}", e.as_str());       // (eprintln stops at an error of its own)
            -1
        }
    }
}

/// Runs an exported function: its result, or an exception in Java for an `Err` or an error that stops it.
pub fn entry<R: Default>(env: *mut c_void, f: impl FnOnce(&Env) -> Result<R, String>) -> R {
    let env = Env(env);
    let error = match catch_panic(|| f(&env)) {
        Ok(Ok(value)) => return value,
        Ok(Err(e)) => e,
        Err(e) => e.to_string(),
    };
    env.throw(&error);
    R::default()
}

/// `Shop.init(context)`: keeps the app's context, for its folders. Only the first call counts.
pub fn init(e: &Env, context: Obj) -> Result<(), String> {
    if context.is_null() { return Err("init got no context: call it in Application.onCreate or later".into()); }
    if CONTEXT.load(Ordering::Acquire).is_null() {
        let kept = unsafe { jni!(e.0, NEW_GLOBAL_REF, (context => Obj) -> *mut c_void) };
        if kept.is_null() { e.out_of_memory(); }
        if CONTEXT.compare_exchange(std::ptr::null_mut(), kept, Ordering::AcqRel, Ordering::Acquire).is_err() {
            unsafe { jni!(e.0, DELETE_GLOBAL_REF, (kept => *mut c_void) -> ()) };
        }
    }
    Ok(())
}

// ---------------------------------------------------------------- the way out: Nova calls Java

/// Is this library inside an app? (A program that adb runs has no Java.)
pub fn loaded() -> bool { !VM.load(Ordering::Acquire).is_null() }

/// Set on threads that Nova attached to Java: they detach when they end. Threads that Java
/// started, or that something else attached, are left as they are.
struct Attached(Cell<bool>);
impl Drop for Attached {
    fn drop(&mut self) {
        if self.0.get() {
            unsafe { jni!(VM.load(Ordering::Acquire), DETACH_CURRENT_THREAD, () -> i32) };
        }
    }
}
thread_local! { static ATTACHED: Attached = const { Attached(Cell::new(false)) }; }

/// Calls Java from any thread. A Java exception comes back as `Err`. The objects that `f` gets are
/// freed when it returns, so none may leave it. On threads that Nova started, `find_class` knows
/// only the classes of Android and Java, not the app's.
pub fn with_env<T>(f: impl FnOnce(&Env) -> Result<T, String>) -> Result<T, String> {
    let (env, _attached) = attach()?;
    let _frame = Frame::new(&env)?;
    f(&env)
}

/// This thread's way into Java. The second value has to outlive the first: it detaches a thread
/// that is ending already.
fn attach() -> Result<(Env, Option<Attached>), String> {
    let vm = VM.load(Ordering::Acquire);
    if vm.is_null() { return Err("there is no Java here: this works only inside an app".into()); }
    let mut env = std::ptr::null_mut();
    let mut detach_now = None;
    unsafe {
        if jni!(vm, GET_ENV, (&mut env => *mut *mut c_void, VERSION => i32) -> i32) != 0 {
            // as a daemon: the app can end while the thread still runs
            if jni!(vm, ATTACH_CURRENT_THREAD_AS_DAEMON, (&mut env => *mut *mut c_void, std::ptr::null_mut() => *mut c_void) -> i32) != 0 {
                return Err("Java has no room for another thread".into());
            }
            if ATTACHED.try_with(|a| a.0.set(true)).is_err() {                                  // the thread is ending
                detach_now = Some(Attached(Cell::new(true)));
            }
        }
    }
    Ok((Env(env), detach_now))
}

/// A Java object that is kept after the `with_env` block that made it, for any thread to use.
/// `Env::keep` makes one; dropping it, on any thread, lets Java free the object.
pub struct Global(Obj);
unsafe impl Send for Global {}
unsafe impl Sync for Global {}
impl Global {
    pub fn get(&self) -> Obj { self.0 }
}
impl Drop for Global {
    fn drop(&mut self) {
        if let Ok((env, _attached)) = attach() {
            unsafe { jni!(env.0, DELETE_GLOBAL_REF, (self.0 => Obj) -> ()) };
        }
    }
}

/// Frees the Java objects made since `new` when it goes away.
struct Frame<'a>(&'a Env);
impl<'a> Frame<'a> {
    fn new(env: &'a Env) -> Result<Frame<'a>, String> {
        if unsafe { jni!(env.0, PUSH_LOCAL_FRAME, (16 => i32) -> i32) } != 0 {
            env.check()?;
            return Err("Java has no memory left".into());
        }
        Ok(Frame(env))
    }
}
impl Drop for Frame<'_> {
    fn drop(&mut self) { unsafe { jni!((self.0).0, POP_LOCAL_FRAME, (Obj::NULL => Obj) -> Obj) }; }
}

/// Java, as one thread sees it. Every method leaves no exception pending, except `throw`.
/// Names are like "java/io/File", signatures like "(Ljava/lang/String;I)V".
pub struct Env(*mut c_void);

impl Env {
    /// A pending exception as `Err`, with its class and message, and those of its causes.
    fn check(&self) -> Result<(), String> {
        unsafe {
            if jni!(self.0, EXCEPTION_CHECK, () -> u8) == 0 { return Ok(()); }
            let error = jni!(self.0, EXCEPTION_OCCURRED, () -> Obj);
            jni!(self.0, EXCEPTION_CLEAR, () -> ());
            let mut text = self.text_of(error).unwrap_or_else(|| "an error in Java code".into());
            let mut error = error;
            for _ in 0..8 {                                     // (a cause can lead back to the error)
                let cause = self.ask(error, c"getCause", c"()Ljava/lang/Throwable;").unwrap_or_default();
                self.delete(error);
                error = cause;
                if error.is_null() { break; }
                if let Some(why) = self.text_of(error).filter(|why| !text.contains(why)) { text = format!("{text}, because of {why}"); }
            }
            self.delete(error);
            Err(text)
        }
    }

    /// `error.toString()`, or None if that fails too.
    unsafe fn text_of(&self, error: Obj) -> Option<String> {
        let text = unsafe { self.ask(error, c"toString", c"()Ljava/lang/String;") }.filter(|t| !t.is_null())?;
        let s = self.string_to_nova(text).to_string();
        self.delete(text);
        Some(s)
    }

    /// What a method of an exception returns. An exception that this causes is dropped.
    unsafe fn ask(&self, error: Obj, name: &CStr, sig: &CStr) -> Option<Obj> {
        unsafe {
            let failed = || {
                let failed = jni!(self.0, EXCEPTION_CHECK, () -> u8) != 0;
                if failed { jni!(self.0, EXCEPTION_CLEAR, () -> ()); }
                failed
            };
            let class = jni!(self.0, GET_OBJECT_CLASS, (error => Obj) -> Obj);
            let method = jni!(self.0, GET_METHOD_ID, (class => Obj, name.as_ptr() => *const c_char, sig.as_ptr() => *const c_char) -> *mut c_void);
            self.delete(class);
            if failed() { return None; }
            let result = jni!(self.0, CALL_OBJECT_METHOD, (error => Obj, method => *mut c_void, std::ptr::null() => *const Value) -> Obj);
            if failed() { None } else { Some(result) }
        }
    }

    fn delete(&self, o: Obj) { unsafe { jni!(self.0, DELETE_LOCAL_REF, (o => Obj) -> ()) } }

    fn out_of_memory(&self) -> ! {
        unsafe { jni!(self.0, EXCEPTION_CLEAR, () -> ()) };
        panic!("Java has no memory left")
    }

    /// Keeps an object after this block. Null is an error: there is nothing to keep.
    pub fn keep(&self, o: Obj) -> Result<Global, String> {
        if o.is_null() { return Err("Java gave nothing where an object was needed".into()); }
        let kept = unsafe { jni!(self.0, NEW_GLOBAL_REF, (o => Obj) -> Obj) };
        if kept.is_null() { self.out_of_memory(); }
        Ok(Global(kept))
    }

    /// Runs `f` and frees the objects it got, for work that repeats: a block has room for only so many.
    pub fn scope<T>(&self, f: impl FnOnce() -> Result<T, String>) -> Result<T, String> {
        let _frame = Frame::new(self)?;
        f()
    }

    /// Like `scope`, for making one object: that one stays, and what it took to make it is freed.
    pub fn making(&self, f: impl FnOnce() -> Result<Obj, String>) -> Result<Obj, String> {
        let frame = Frame::new(self)?;
        let made = f()?;
        std::mem::forget(frame);
        Ok(unsafe { jni!(self.0, POP_LOCAL_FRAME, (made => Obj) -> Obj) })
    }

    pub fn find_class(&self, name: &CStr) -> Result<Obj, String> {
        let class = unsafe { jni!(self.0, FIND_CLASS, (name.as_ptr() => *const c_char) -> Obj) };
        self.check()?;
        Ok(class)
    }

    /// Calls a method through function `index` of the table, which is the one for its return type.
    fn call<T>(&self, index: usize, obj: Obj, name: &CStr, sig: &CStr, args: &[Value]) -> Result<T, String> {
        if obj.is_null() { return Err(format!("{} was called on null", name.to_string_lossy())); }
        unsafe {
            let class = jni!(self.0, GET_OBJECT_CLASS, (obj => Obj) -> Obj);
            let method = self.method(GET_METHOD_ID, class, name, sig);
            self.delete(class);
            self.apply(index, obj, method?, args)
        }
    }

    unsafe fn method(&self, index: usize, class: Obj, name: &CStr, sig: &CStr) -> Result<*mut c_void, String> {
        let method = unsafe { jni!(self.0, index, (class => Obj, name.as_ptr() => *const c_char, sig.as_ptr() => *const c_char) -> *mut c_void) };
        self.check()?;
        Ok(method)
    }

    unsafe fn apply<T>(&self, index: usize, on: Obj, method: *mut c_void, args: &[Value]) -> Result<T, String> {
        let result = unsafe { jni!(self.0, index, (on => Obj, method => *mut c_void, args.as_ptr() => *const Value) -> T) };
        self.check()?;
        Ok(result)
    }

    pub fn call_object(&self, obj: Obj, name: &CStr, sig: &CStr, args: &[Value]) -> Result<Obj, String> {
        self.call(CALL_OBJECT_METHOD, obj, name, sig, args)
    }
    pub fn call_bool(&self, obj: Obj, name: &CStr, sig: &CStr, args: &[Value]) -> Result<bool, String> {
        self.call::<u8>(CALL_BOOLEAN_METHOD, obj, name, sig, args).map(|b| b != 0)
    }
    pub fn call_int(&self, obj: Obj, name: &CStr, sig: &CStr, args: &[Value]) -> Result<i32, String> {
        self.call(CALL_INT_METHOD, obj, name, sig, args)
    }
    pub fn call_long(&self, obj: Obj, name: &CStr, sig: &CStr, args: &[Value]) -> Result<i64, String> {
        self.call(CALL_LONG_METHOD, obj, name, sig, args)
    }
    pub fn call_double(&self, obj: Obj, name: &CStr, sig: &CStr, args: &[Value]) -> Result<f64, String> {
        self.call(CALL_DOUBLE_METHOD, obj, name, sig, args)
    }
    pub fn call_void(&self, obj: Obj, name: &CStr, sig: &CStr, args: &[Value]) -> Result<(), String> {
        self.call(CALL_VOID_METHOD, obj, name, sig, args)
    }

    /// A static method that returns an object, like `Long.valueOf`.
    pub fn call_static_object(&self, class: &CStr, name: &CStr, sig: &CStr, args: &[Value]) -> Result<Obj, String> {
        let class = self.find_class(class)?;
        unsafe {
            let result = self.method(GET_STATIC_METHOD_ID, class, name, sig)
                .and_then(|m| self.apply(CALL_STATIC_OBJECT_METHOD, class, m, args));
            self.delete(class);
            result
        }
    }

    /// Has the object this method? For what newer versions of Android added.
    pub fn has_method(&self, obj: Obj, name: &CStr, sig: &CStr) -> Result<bool, String> {
        if obj.is_null() { return Err(format!("{} was looked for on null", name.to_string_lossy())); }
        let class = unsafe { jni!(self.0, GET_OBJECT_CLASS, (obj => Obj) -> Obj) };
        let found = unsafe { self.method(GET_METHOD_ID, class, name, sig) };
        self.delete(class);
        match found {
            Ok(_) => Ok(true),
            Err(e) if e.starts_with("java.lang.NoSuchMethodError") => Ok(false),
            Err(e) => Err(e),
        }
    }

    pub fn new_object(&self, class: &CStr, sig: &CStr, args: &[Value]) -> Result<Obj, String> {
        let class = self.find_class(class)?;
        unsafe {
            let result = self.method(GET_METHOD_ID, class, c"<init>", sig).and_then(|m| self.apply(NEW_OBJECT, class, m, args));
            self.delete(class);
            result
        }
    }

    /// A Java string as Nova text (null gives ""). Half of a surrogate pair becomes U+FFFD.
    pub fn string_to_nova(&self, s: Obj) -> Str {
        if s.is_null() { return Str::from(""); }
        unsafe {
            let len = jni!(self.0, GET_STRING_LENGTH, (s => Obj) -> i32);
            let units = jni!(self.0, GET_STRING_CHARS, (s => Obj, std::ptr::null_mut() => *mut u8) -> *const u16);
            if units.is_null() { self.out_of_memory(); }
            let text = String::from_utf16_lossy(std::slice::from_raw_parts(units, len as usize));
            jni!(self.0, RELEASE_STRING_CHARS, (s => Obj, units => *const u16) -> ());
            Str::from(text)
        }
    }

    pub fn nova_to_string(&self, s: &str) -> Obj {
        let units: Vec<u16> = s.encode_utf16().collect();
        let len = java_length(units.len());
        let made = unsafe { jni!(self.0, NEW_STRING, (units.as_ptr() => *const u16, len => i32) -> Obj) };
        if made.is_null() { self.out_of_memory(); }
        made
    }

    /// A `byte[]` as bytes (null gives none).
    pub fn bytes_to_vec(&self, b: Obj) -> Vec<u8> {
        if b.is_null() { return Vec::new(); }
        unsafe {
            let len = jni!(self.0, GET_ARRAY_LENGTH, (b => Obj) -> i32);
            let mut bytes = vec![0u8; len as usize];
            jni!(self.0, GET_BYTE_ARRAY_REGION, (b => Obj, 0 => i32, len => i32, bytes.as_mut_ptr() => *mut u8) -> ());
            bytes
        }
    }

    pub fn vec_to_bytes(&self, b: &[u8]) -> Obj {
        let len = java_length(b.len());
        unsafe {
            let made = jni!(self.0, NEW_BYTE_ARRAY, (len => i32) -> Obj);
            if made.is_null() { self.out_of_memory(); }
            jni!(self.0, SET_BYTE_ARRAY_REGION, (made => Obj, 0 => i32, len => i32, b.as_ptr() => *const u8) -> ());
            made
        }
    }

    /// An array of objects of this class (or of an interface).
    pub fn new_array(&self, class: &CStr, items: &[Obj]) -> Result<Obj, String> {
        let class = self.find_class(class)?;
        let array = unsafe { jni!(self.0, NEW_OBJECT_ARRAY, (java_length(items.len()) => i32, class => Obj, Obj::NULL => Obj) -> Obj) };
        self.delete(class);
        self.check()?;
        for (i, item) in items.iter().enumerate() {
            unsafe { jni!(self.0, SET_OBJECT_ARRAY_ELEMENT, (array => Obj, i as i32 => i32, *item => Obj) -> ()) };
            self.check()?;
        }
        Ok(array)
    }

    pub fn array_length(&self, array: Obj) -> Result<i32, String> {
        if array.is_null() { return Err("Java gave nothing where an array was needed".into()); }
        Ok(unsafe { jni!(self.0, GET_ARRAY_LENGTH, (array => Obj) -> i32) })
    }

    /// One object of an array; an index outside it is an error.
    pub fn array_item(&self, array: Obj, i: i32) -> Result<Obj, String> {
        if array.is_null() { return Err("Java gave nothing where an array was needed".into()); }
        let item = unsafe { jni!(self.0, GET_OBJECT_ARRAY_ELEMENT, (array => Obj, i => i32) -> Obj) };
        self.check()?;
        Ok(item)
    }

    /// Copies bytes to the start of a `byte[]`, which has to have room for them.
    pub fn set_bytes(&self, array: Obj, b: &[u8]) -> Result<(), String> {
        unsafe { jni!(self.0, SET_BYTE_ARRAY_REGION, (array => Obj, 0 => i32, java_length(b.len()) => i32, b.as_ptr() => *const u8) -> ()) };
        self.check()
    }

    /// Adds the first `n` bytes of a `byte[]` to `out`.
    pub fn get_bytes(&self, array: Obj, n: usize, out: &mut Vec<u8>) -> Result<(), String> {
        let at = out.len();
        out.resize(at + n, 0);
        unsafe { jni!(self.0, GET_BYTE_ARRAY_REGION, (array => Obj, 0 => i32, java_length(n) => i32, out[at..].as_mut_ptr() => *mut u8) -> ()) };
        self.check().inspect_err(|_| out.truncate(at))
    }

    /// Leaves a RuntimeException pending: Java throws it when the running native function returns.
    pub fn throw(&self, message: &str) {
        // (not JNI's ThrowNew: that takes "modified UTF-8", where emoji are written differently)
        let made = catch_panic(|| {
            let text = self.nova_to_string(message);
            self.new_object(c"java/lang/RuntimeException", c"(Ljava/lang/String;)V", &[Value { l: text }])
        });
        unsafe {
            match made {
                Ok(Ok(error)) => { jni!(self.0, THROW, (error => Obj) -> i32); }
                _ => if let Ok(class) = self.find_class(c"java/lang/OutOfMemoryError") {
                    jni!(self.0, THROW_NEW, (class => Obj, c"no memory for an error from Nova".as_ptr() => *const c_char) -> i32);
                }
            }
        }
    }

    pub fn from_java<T: Java>(&self, o: Obj) -> Result<T, String> { T::from_java(self, o) }
    pub fn to_java<T: Java>(&self, v: T) -> Result<Obj, String> { v.to_java(self) }
}

fn java_length(n: usize) -> i32 {
    i32::try_from(n).unwrap_or_else(|_| panic!("{} is more than a Java string or array can hold", n))
}

/// Nova values that cross as Java objects: text, bytes, and what a nullable holds (Java has
/// `Long` objects for a number that can be null).
pub trait Java: Sized {
    fn from_java(e: &Env, o: Obj) -> Result<Self, String>;
    fn to_java(self, e: &Env) -> Result<Obj, String>;
}
impl Java for Str {
    fn from_java(e: &Env, o: Obj) -> Result<Str, String> { Ok(e.string_to_nova(o)) }
    fn to_java(self, e: &Env) -> Result<Obj, String> { Ok(e.nova_to_string(self.as_str())) }
}
impl Java for Vec<u8> {
    fn from_java(e: &Env, o: Obj) -> Result<Vec<u8>, String> { Ok(e.bytes_to_vec(o)) }
    fn to_java(self, e: &Env) -> Result<Obj, String> { Ok(e.vec_to_bytes(&self)) }
}
impl<T: Java> Java for Option<T> {
    fn from_java(e: &Env, o: Obj) -> Result<Option<T>, String> {
        if o.is_null() { Ok(None) } else { T::from_java(e, o).map(Some) }
    }
    fn to_java(self, e: &Env) -> Result<Obj, String> { self.map_or(Ok(Obj::NULL), |v| v.to_java(e)) }
}
macro_rules! boxed {
    ($t:ty, $class:literal, $value_of:literal, $get:ident $getter:literal $sig:literal, |$v:ident| $arg:expr) => {
        impl Java for $t {
            fn from_java(e: &Env, o: Obj) -> Result<$t, String> { e.$get(o, $getter, $sig, &[]) }
            fn to_java(self, e: &Env) -> Result<Obj, String> {
                let $v = self;
                e.call_static_object($class, c"valueOf", $value_of, &[$arg])
            }
        }
    };
}
boxed!(i64, c"java/lang/Long", c"(J)Ljava/lang/Long;", call_long c"longValue" c"()J", |v| Value { j: v });
boxed!(i32, c"java/lang/Integer", c"(I)Ljava/lang/Integer;", call_int c"intValue" c"()I", |v| Value { i: v });
boxed!(f64, c"java/lang/Double", c"(D)Ljava/lang/Double;", call_double c"doubleValue" c"()D", |v| Value { d: v });
boxed!(bool, c"java/lang/Boolean", c"(Z)Ljava/lang/Boolean;", call_bool c"booleanValue" c"()Z", |v| Value { z: v as u8 });

// ---------------------------------------------------------------- the network permission

/// A network error as text. In an app without the INTERNET permission it says what to add: Android
/// then refuses every socket, or says only that a name can't be found.
pub fn network_error(e: &std::io::Error, looked_up: bool) -> String {
    let missing = loaded() && if looked_up { may_use_internet() == Some(false) }
        else { e.kind() == std::io::ErrorKind::PermissionDenied && may_use_internet() != Some(true) };
    if !missing { return e.to_string(); }
    format!("{e} (add <uses-permission android:name=\"android.permission.INTERNET\"/> to AndroidManifest.xml)")
}

/// Has the app the INTERNET permission? None if there is no way to know, as before `init`.
fn may_use_internet() -> Option<bool> {
    let context = Obj(CONTEXT.load(Ordering::Acquire));
    if context.is_null() { return None; }
    with_env(|e| {
        let name = e.nova_to_string("android.permission.INTERNET");
        Ok(e.call_int(context, c"checkSelfPermission", c"(Ljava/lang/String;)I", &[Value { l: name }])? == 0)
    }).ok()
}

// ---------------------------------------------------------------- the app's folders

/// The app's cache folder. Android may empty it when the phone runs out of space.
pub fn cache_dir() -> Result<String, String> { app_folder(c"getCacheDir") }

/// The app's own folder for files that stay.
pub fn files_dir() -> Result<String, String> { app_folder(c"getFilesDir") }

fn app_folder(getter: &CStr) -> Result<String, String> {
    let context = Obj(CONTEXT.load(Ordering::Acquire));
    if context.is_null() { return Err(format!("call {}.init(context) first", OBJECT.get().unwrap_or(&"the library's"))); }
    with_env(|e| {
        let folder = e.call_object(context, getter, c"()Ljava/io/File;", &[])?;
        if folder.is_null() { return Err("Android has no folder for this app right now".into()); }
        let path = e.call_object(folder, c"getAbsolutePath", c"()Ljava/lang/String;", &[])?;
        Ok(e.string_to_nova(path).to_string())
    })
}
