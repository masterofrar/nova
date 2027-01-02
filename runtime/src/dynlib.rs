//! Loading a system library at run time (dlopen / LoadLibraryW), so a program that never touches
//! SQLite or ODBC doesn't need them installed to build or start.
use std::ffi::c_void;

pub type P = *mut c_void;

#[derive(Clone, Copy)]
pub struct Lib(P);
unsafe impl Send for Lib {}
unsafe impl Sync for Lib {}

#[cfg(unix)]
mod sys {
    use super::P;
    use std::ffi::{c_char, c_int};
    #[cfg_attr(target_os = "linux", link(name = "dl"))]
    unsafe extern "C" {
        pub fn dlopen(name: *const c_char, flags: c_int) -> P;
        pub fn dlsym(h: P, name: *const c_char) -> P;
    }
    pub const RTLD_NOW: c_int = 2;
}

#[cfg(windows)]
mod sys {
    use super::P;
    #[link(name = "kernel32")]
    unsafe extern "system" {
        pub fn LoadLibraryW(name: *const u16) -> P;
        pub fn GetProcAddress(m: P, name: *const u8) -> P;
    }
}

impl Lib {
    /// The first of `names` that loads.
    pub fn open(names: &[&str]) -> Option<Lib> {
        for n in names {
            #[cfg(unix)]
            let h = {
                let c = std::ffi::CString::new(*n).ok()?;
                unsafe { sys::dlopen(c.as_ptr(), sys::RTLD_NOW) }
            };
            #[cfg(windows)]
            let h = {
                let w: Vec<u16> = n.encode_utf16().chain([0]).collect();
                unsafe { sys::LoadLibraryW(w.as_ptr()) }
            };
            if !h.is_null() { return Some(Lib(h)); }
        }
        None
    }
    /// The address of `name`, or null.
    pub fn sym(&self, name: &str) -> P {
        let c = std::ffi::CString::new(name).unwrap();
        #[cfg(unix)]
        unsafe { sys::dlsym(self.0, c.as_ptr()) }
        #[cfg(windows)]
        unsafe { sys::GetProcAddress(self.0, c.as_ptr() as *const u8) }
    }
}

/// `dyn_api! { pub struct Api ("what") { name: fn(args) -> ret; ... } }` makes a table of
/// functions with `Api::load(&Lib) -> Result<Api, String>` and `Api::linked() -> Api`.
#[macro_export]
macro_rules! dyn_api {
    ($vis:vis struct $Api:ident ($what:expr) { $($name:ident : fn($($a:ty),*) -> $r:ty;)* }) => {
        #[allow(non_snake_case)]
        $vis struct $Api { $(pub $name: unsafe extern "C" fn($($a),*) -> $r,)* }
        impl $Api {
            #[allow(dead_code)]
            pub fn load(lib: &$crate::dynlib::Lib) -> Result<$Api, String> {
                Ok($Api { $($name: {
                    let f = lib.sym(stringify!($name));
                    if f.is_null() { return Err(format!("the {} library has no {}", $what, stringify!($name))); }
                    unsafe { std::mem::transmute::<$crate::dynlib::P, unsafe extern "C" fn($($a),*) -> $r>(f) }
                },)* })
            }
            /// The functions of a library that is linked into the program.
            #[allow(dead_code)]
            pub fn linked() -> $Api {
                unsafe extern "C" { $(fn $name($(_: $a),*) -> $r;)* }
                $Api { $($name,)* }
            }
        }
    };
}
