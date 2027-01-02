//! std.db: a SQLite driver over the system libsqlite3, loaded when the first database opens. Apps on
//! Android can't load that, so Nova compiles SQLite and links it in there (the feature `sqlite`).
//! Values go in and come out as `Json` (null, bool, integer, float, text); BLOBs come out as Base64 text.
use crate::{NJson, Show, Str, J};
use std::ffi::{c_char, c_int, c_void, CStr, CString};
use std::sync::{Arc, Mutex};

#[repr(C)] struct Sqlite3 { _p: [u8; 0] }
#[repr(C)] struct Stmt { _p: [u8; 0] }

crate::dyn_api! { struct Api ("SQLite") {
        sqlite3_open_v2: fn(*const c_char, *mut *mut Sqlite3, c_int, *const c_char) -> c_int;
        sqlite3_close_v2: fn(*mut Sqlite3) -> c_int;
        sqlite3_errmsg: fn(*mut Sqlite3) -> *const c_char;
        sqlite3_prepare_v2: fn(*mut Sqlite3, *const c_char, c_int, *mut *mut Stmt, *mut *const c_char) -> c_int;
        sqlite3_finalize: fn(*mut Stmt) -> c_int;
        sqlite3_step: fn(*mut Stmt) -> c_int;
        sqlite3_bind_parameter_count: fn(*mut Stmt) -> c_int;
        sqlite3_bind_null: fn(*mut Stmt, c_int) -> c_int;
        sqlite3_bind_int64: fn(*mut Stmt, c_int, i64) -> c_int;
        sqlite3_bind_double: fn(*mut Stmt, c_int, f64) -> c_int;
        sqlite3_bind_text: fn(*mut Stmt, c_int, *const c_char, c_int, isize) -> c_int;
        sqlite3_column_count: fn(*mut Stmt) -> c_int;
        sqlite3_column_name: fn(*mut Stmt, c_int) -> *const c_char;
        sqlite3_column_decltype: fn(*mut Stmt, c_int) -> *const c_char;
        sqlite3_column_type: fn(*mut Stmt, c_int) -> c_int;
        sqlite3_column_int64: fn(*mut Stmt, c_int) -> i64;
        sqlite3_column_double: fn(*mut Stmt, c_int) -> f64;
        sqlite3_column_text: fn(*mut Stmt, c_int) -> *const u8;
        sqlite3_column_blob: fn(*mut Stmt, c_int) -> *const c_void;
        sqlite3_column_bytes: fn(*mut Stmt, c_int) -> c_int;
        sqlite3_changes: fn(*mut Sqlite3) -> c_int;
        sqlite3_last_insert_rowid: fn(*mut Sqlite3) -> i64;
        sqlite3_busy_timeout: fn(*mut Sqlite3, c_int) -> c_int;
        sqlite3_get_autocommit: fn(*mut Sqlite3) -> c_int;
        sqlite3_libversion: fn() -> *const c_char;
} }
unsafe impl Send for Api {}
unsafe impl Sync for Api {}

pub const MISSING: &str = "the SQLite library (libsqlite3) isn't installed (Debian/Ubuntu: sudo apt install libsqlite3-0; Fedora: sudo dnf install sqlite-libs)";

fn try_api() -> Result<&'static Api, Str> {
    static A: std::sync::OnceLock<Result<Api, String>> = std::sync::OnceLock::new();
    #[cfg(all(target_os = "android", feature = "sqlite"))]
    let load = || Ok(Api::linked());
    #[cfg(not(all(target_os = "android", feature = "sqlite")))]
    let load = || {
        #[cfg(target_os = "linux")]
        let names = ["libsqlite3.so.0", "libsqlite3.so"];
        #[cfg(target_os = "macos")]
        let names = ["/usr/lib/libsqlite3.dylib", "libsqlite3.dylib", "libsqlite3.0.dylib"];
        #[cfg(windows)]
        let names = ["winsqlite3.dll", "sqlite3.dll"];       // Windows 10 and newer have winsqlite3.dll
        #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
        let names = ["libsqlite3.so"];
        let lib = crate::dynlib::Lib::open(&names).ok_or_else(|| MISSING.to_string())?;
        Api::load(&lib)
    };
    A.get_or_init(load).as_ref().map_err(|e| Str::from(e.as_str()))
}
fn a() -> &'static Api { try_api().unwrap_or_else(|e| panic!("{}", e.as_str())) }
const OK: c_int = 0;
const ROW: c_int = 100;
const DONE: c_int = 101;
const TRANSIENT: isize = -1;

struct Db(*mut Sqlite3);
unsafe impl Send for Db {}
impl Drop for Db { fn drop(&mut self) { if !self.0.is_null() { unsafe { (a().sqlite3_close_v2)(self.0); } } } }

/// An open SQLite database. Safe to share between threads (calls are serialized).
#[derive(Clone)]
pub struct NSqlite(Arc<Mutex<Db>>, Str);
impl PartialEq for NSqlite { fn eq(&self, o: &Self) -> bool { Arc::ptr_eq(&self.0, &o.0) } }
impl Show for NSqlite { fn show(&self) -> String { format!("Sqlite({})", self.1.as_str()) } }

fn errmsg(db: *mut Sqlite3) -> Str { unsafe { Str::from(CStr::from_ptr((a().sqlite3_errmsg)(db)).to_string_lossy().into_owned()) } }

struct Prepared(*mut Stmt);
impl Drop for Prepared { fn drop(&mut self) { unsafe { (a().sqlite3_finalize)(self.0); } } }

impl NSqlite {
    pub fn open(path: Str) -> Result<NSqlite, Str> {
        try_api()?;
        let c = CString::new(path.as_str()).map_err(|_| Str::from("the path contains a NUL character"))?;
        let mut db = std::ptr::null_mut();
        // READWRITE | CREATE | FULLMUTEX | URI
        let rc = unsafe { (a().sqlite3_open_v2)(c.as_ptr(), &mut db, 0x2 | 0x4 | 0x10000 | 0x40, std::ptr::null()) };
        let h = Db(db);
        if rc != OK { return Err(Str::from(format!("can't open database '{}': {}", path.as_str(), errmsg(db)))); }
        unsafe { (a().sqlite3_busy_timeout)(db, 5000); }
        Ok(NSqlite(Arc::new(Mutex::new(h)), path))
    }
    pub fn version() -> Str { unsafe { Str::from(CStr::from_ptr((a().sqlite3_libversion)()).to_string_lossy().into_owned()) } }

    fn run<T>(&self, sql: &Str, params: &[NJson], mut each_row: impl FnMut(*mut Stmt) -> Result<(), Str>, done: impl FnOnce(*mut Sqlite3) -> T) -> Result<T, Str> {
        let g = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let db = g.0;
        let csql = CString::new(sql.as_str()).map_err(|_| Str::from("the SQL contains a NUL character"))?;
        let mut st = std::ptr::null_mut();
        let mut tail = std::ptr::null();
        if unsafe { (a().sqlite3_prepare_v2)(db, csql.as_ptr(), -1, &mut st, &mut tail) } != OK {
            return Err(Str::from(format!("SQL error: {}", errmsg(db))));
        }
        if st.is_null() { return Err(Str::from("the SQL statement is empty")); }
        let st = Prepared(st);
        let rest = unsafe { CStr::from_ptr(tail) }.to_string_lossy();
        if !rest.trim().trim_matches(';').trim().is_empty() {
            return Err(Str::from("only one SQL statement at a time; use executeScript for several"));
        }
        let want = unsafe { (a().sqlite3_bind_parameter_count)(st.0) } as usize;
        if want != params.len() { return Err(Str::from(format!("the SQL has {} '?' parameter(s) but {} value(s) were given", want, params.len()))); }
        for (i, p) in params.iter().enumerate() {
            let i = i as c_int + 1;
            let rc = unsafe {
                match &*p.0 {
                    J::Null => (a().sqlite3_bind_null)(st.0, i),
                    J::Bool(b) => (a().sqlite3_bind_int64)(st.0, i, *b as i64),
                    J::Int(v) => (a().sqlite3_bind_int64)(st.0, i, *v),
                    J::Float(v) => (a().sqlite3_bind_double)(st.0, i, *v),
                    J::Str(t) => (a().sqlite3_bind_text)(st.0, i, t.as_ptr() as *const c_char, t.len() as c_int, TRANSIENT),
                    _ => { let t = p.show(); (a().sqlite3_bind_text)(st.0, i, t.as_ptr() as *const c_char, t.len() as c_int, TRANSIENT) }
                }
            };
            if rc != OK { return Err(Str::from(format!("can't bind parameter {}: {}", i, errmsg(db)))); }
        }
        loop {
            match unsafe { (a().sqlite3_step)(st.0) } {
                ROW => each_row(st.0)?,
                DONE => return Ok(done(db)),
                _ => return Err(Str::from(format!("SQL error: {}", errmsg(db)))),
            }
        }
    }

    /// Run a statement that returns no rows; the result is the number of rows changed.
    pub fn execute(&self, sql: Str, params: Vec<NJson>) -> Result<i64, Str> {
        self.run(&sql, &params, |_| Ok(()), |db| unsafe { (a().sqlite3_changes)(db) as i64 })
    }
    /// Run a query; each row is a Json object keyed by column name.
    pub fn query(&self, sql: Str, params: Vec<NJson>) -> Result<Vec<NJson>, Str> {
        let mut rows = vec![];
        self.run(&sql, &params, |st| {
            let n = unsafe { (a().sqlite3_column_count)(st) };
            let mut obj = vec![];
            for c in 0..n {
                let name = unsafe { CStr::from_ptr((a().sqlite3_column_name)(st, c)) }.to_string_lossy().into_owned();
                let v = unsafe {
                    match (a().sqlite3_column_type)(st, c) {
                        1 => {
                            let v = (a().sqlite3_column_int64)(st, c);
                            // a column declared BOOL/BOOLEAN keeps its 0 and 1 as false and true
                            let d = (a().sqlite3_column_decltype)(st, c);
                            if !d.is_null() && CStr::from_ptr(d).to_string_lossy().to_ascii_uppercase().contains("BOOL") && (v == 0 || v == 1) {
                                NJson::ofBool(v == 1)
                            } else { NJson::ofInt(v) }
                        }
                        2 => NJson::ofFloat((a().sqlite3_column_double)(st, c)),
                        3 => {
                            let p = (a().sqlite3_column_text)(st, c);
                            let len = (a().sqlite3_column_bytes)(st, c) as usize;
                            NJson::ofStr(Str::from(String::from_utf8_lossy(std::slice::from_raw_parts(p, len)).into_owned()))
                        }
                        4 => {
                            let p = (a().sqlite3_column_blob)(st, c) as *const u8;
                            let len = (a().sqlite3_column_bytes)(st, c) as usize;
                            let b = if p.is_null() { vec![] } else { std::slice::from_raw_parts(p, len).to_vec() };
                            NJson::ofStr(crate::NBase64::encodeBytes(&b))
                        }
                        _ => NJson::null(),
                    }
                };
                obj.push((name, v));
            }
            rows.push(NJson(Arc::new(J::Obj(obj))));
            Ok(())
        }, |_| ())?;
        Ok(rows)
    }
    pub fn queryOne(&self, sql: Str, params: Vec<NJson>) -> Result<Option<NJson>, Str> {
        Ok(self.query(sql, params)?.into_iter().next())
    }
    /// Is a transaction open?
    pub fn in_transaction(&self) -> bool { unsafe { (a().sqlite3_get_autocommit)(self.0.lock().unwrap_or_else(|e| e.into_inner()).0) == 0 } }
    pub fn lastInsertId(&self) -> i64 { unsafe { (a().sqlite3_last_insert_rowid)(self.0.lock().unwrap_or_else(|e| e.into_inner()).0) } }
    /// Run several `;`-separated statements (no parameters), e.g. a schema.
    pub fn executeScript(&self, sql: Str) -> Result<(), Str> {
        let mut rest = sql.as_str().to_string();
        loop {
            let trimmed = rest.trim();
            if trimmed.is_empty() { return Ok(()); }
            // find the end of one complete statement by preparing it
            let g = self.0.lock().unwrap_or_else(|e| e.into_inner());
            let c = CString::new(trimmed).map_err(|_| Str::from("the SQL contains a NUL character"))?;
            let mut st = std::ptr::null_mut();
            let mut tail: *const c_char = std::ptr::null();
            if unsafe { (a().sqlite3_prepare_v2)(g.0, c.as_ptr(), -1, &mut st, &mut tail) } != OK {
                return Err(Str::from(format!("SQL error: {}", errmsg(g.0))));
            }
            let used = unsafe { tail.offset_from(c.as_ptr()) } as usize;
            if st.is_null() { return Ok(()); }
            let st = Prepared(st);
            loop {
                match unsafe { (a().sqlite3_step)(st.0) } { ROW => continue, DONE => break, _ => return Err(Str::from(format!("SQL error: {}", errmsg(g.0)))) }
            }
            rest = trimmed[used..].to_string();
        }
    }
}
