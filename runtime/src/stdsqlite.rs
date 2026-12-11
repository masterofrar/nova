//! std.db: a SQLite driver over the system libsqlite3 (cargo feature "sqlite").
//! Values go in and come out as `Json` (null, bool, integer, float, text); BLOBs come out as Base64 text.
use crate::{NJson, Show, Str, J};
use std::ffi::{c_char, c_int, c_void, CStr, CString};
use std::sync::{Arc, Mutex};

#[repr(C)] struct Sqlite3 { _p: [u8; 0] }
#[repr(C)] struct Stmt { _p: [u8; 0] }

#[link(name = "sqlite3")]
unsafe extern "C" {
    fn sqlite3_open_v2(name: *const c_char, db: *mut *mut Sqlite3, flags: c_int, vfs: *const c_char) -> c_int;
    fn sqlite3_close_v2(db: *mut Sqlite3) -> c_int;
    fn sqlite3_errmsg(db: *mut Sqlite3) -> *const c_char;
    fn sqlite3_prepare_v2(db: *mut Sqlite3, sql: *const c_char, n: c_int, st: *mut *mut Stmt, tail: *mut *const c_char) -> c_int;
    fn sqlite3_finalize(st: *mut Stmt) -> c_int;
    fn sqlite3_step(st: *mut Stmt) -> c_int;
    fn sqlite3_bind_parameter_count(st: *mut Stmt) -> c_int;
    fn sqlite3_bind_null(st: *mut Stmt, i: c_int) -> c_int;
    fn sqlite3_bind_int64(st: *mut Stmt, i: c_int, v: i64) -> c_int;
    fn sqlite3_bind_double(st: *mut Stmt, i: c_int, v: f64) -> c_int;
    fn sqlite3_bind_text(st: *mut Stmt, i: c_int, v: *const c_char, n: c_int, d: isize) -> c_int;
    fn sqlite3_column_count(st: *mut Stmt) -> c_int;
    fn sqlite3_column_name(st: *mut Stmt, i: c_int) -> *const c_char;
    fn sqlite3_column_type(st: *mut Stmt, i: c_int) -> c_int;
    fn sqlite3_column_int64(st: *mut Stmt, i: c_int) -> i64;
    fn sqlite3_column_double(st: *mut Stmt, i: c_int) -> f64;
    fn sqlite3_column_text(st: *mut Stmt, i: c_int) -> *const u8;
    fn sqlite3_column_blob(st: *mut Stmt, i: c_int) -> *const c_void;
    fn sqlite3_column_bytes(st: *mut Stmt, i: c_int) -> c_int;
    fn sqlite3_changes(db: *mut Sqlite3) -> c_int;
    fn sqlite3_last_insert_rowid(db: *mut Sqlite3) -> i64;
    fn sqlite3_busy_timeout(db: *mut Sqlite3, ms: c_int) -> c_int;
    fn sqlite3_libversion() -> *const c_char;
}
const OK: c_int = 0;
const ROW: c_int = 100;
const DONE: c_int = 101;
const TRANSIENT: isize = -1;

struct Db(*mut Sqlite3);
unsafe impl Send for Db {}
impl Drop for Db { fn drop(&mut self) { if !self.0.is_null() { unsafe { sqlite3_close_v2(self.0); } } } }

/// An open SQLite database. Safe to share between threads (calls are serialized).
#[derive(Clone)]
pub struct NSqlite(Arc<Mutex<Db>>, Str);
impl PartialEq for NSqlite { fn eq(&self, o: &Self) -> bool { Arc::ptr_eq(&self.0, &o.0) } }
impl Show for NSqlite { fn show(&self) -> String { format!("Sqlite({})", self.1.as_str()) } }

fn errmsg(db: *mut Sqlite3) -> Str { unsafe { Str::from(CStr::from_ptr(sqlite3_errmsg(db)).to_string_lossy().into_owned()) } }

struct Prepared(*mut Stmt);
impl Drop for Prepared { fn drop(&mut self) { unsafe { sqlite3_finalize(self.0); } } }

impl NSqlite {
    pub fn open(path: Str) -> Result<NSqlite, Str> {
        let c = CString::new(path.as_str()).map_err(|_| Str::from("the path contains a NUL character"))?;
        let mut db = std::ptr::null_mut();
        // READWRITE | CREATE | FULLMUTEX | URI
        let rc = unsafe { sqlite3_open_v2(c.as_ptr(), &mut db, 0x2 | 0x4 | 0x10000 | 0x40, std::ptr::null()) };
        let h = Db(db);
        if rc != OK { return Err(Str::from(format!("can't open database '{}': {}", path.as_str(), errmsg(db)))); }
        unsafe { sqlite3_busy_timeout(db, 5000); }
        Ok(NSqlite(Arc::new(Mutex::new(h)), path))
    }
    pub fn version() -> Str { unsafe { Str::from(CStr::from_ptr(sqlite3_libversion()).to_string_lossy().into_owned()) } }

    fn run<T>(&self, sql: &Str, params: &[NJson], mut each_row: impl FnMut(*mut Stmt) -> Result<(), Str>, done: impl FnOnce(*mut Sqlite3) -> T) -> Result<T, Str> {
        let g = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let db = g.0;
        let csql = CString::new(sql.as_str()).map_err(|_| Str::from("the SQL contains a NUL character"))?;
        let mut st = std::ptr::null_mut();
        let mut tail = std::ptr::null();
        if unsafe { sqlite3_prepare_v2(db, csql.as_ptr(), -1, &mut st, &mut tail) } != OK {
            return Err(Str::from(format!("SQL error: {}", errmsg(db))));
        }
        if st.is_null() { return Err(Str::from("the SQL statement is empty")); }
        let st = Prepared(st);
        let rest = unsafe { CStr::from_ptr(tail) }.to_string_lossy();
        if !rest.trim().trim_matches(';').trim().is_empty() {
            return Err(Str::from("only one SQL statement at a time; use executeScript for several"));
        }
        let want = unsafe { sqlite3_bind_parameter_count(st.0) } as usize;
        if want != params.len() { return Err(Str::from(format!("the SQL has {} '?' parameter(s) but {} value(s) were given", want, params.len()))); }
        for (i, p) in params.iter().enumerate() {
            let i = i as c_int + 1;
            let rc = unsafe {
                match &*p.0 {
                    J::Null => sqlite3_bind_null(st.0, i),
                    J::Bool(b) => sqlite3_bind_int64(st.0, i, *b as i64),
                    J::Int(v) => sqlite3_bind_int64(st.0, i, *v),
                    J::Float(v) => sqlite3_bind_double(st.0, i, *v),
                    J::Str(t) => sqlite3_bind_text(st.0, i, t.as_ptr() as *const c_char, t.len() as c_int, TRANSIENT),
                    _ => { let t = p.show(); sqlite3_bind_text(st.0, i, t.as_ptr() as *const c_char, t.len() as c_int, TRANSIENT) }
                }
            };
            if rc != OK { return Err(Str::from(format!("can't bind parameter {}: {}", i, errmsg(db)))); }
        }
        loop {
            match unsafe { sqlite3_step(st.0) } {
                ROW => each_row(st.0)?,
                DONE => return Ok(done(db)),
                _ => return Err(Str::from(format!("SQL error: {}", errmsg(db)))),
            }
        }
    }

    /// Run a statement that returns no rows; the result is the number of rows changed.
    pub fn execute(&self, sql: Str, params: Vec<NJson>) -> Result<i64, Str> {
        self.run(&sql, &params, |_| Ok(()), |db| unsafe { sqlite3_changes(db) as i64 })
    }
    /// Run a query; each row is a Json object keyed by column name.
    pub fn query(&self, sql: Str, params: Vec<NJson>) -> Result<Vec<NJson>, Str> {
        let mut rows = vec![];
        self.run(&sql, &params, |st| {
            let n = unsafe { sqlite3_column_count(st) };
            let mut obj = vec![];
            for c in 0..n {
                let name = unsafe { CStr::from_ptr(sqlite3_column_name(st, c)) }.to_string_lossy().into_owned();
                let v = unsafe {
                    match sqlite3_column_type(st, c) {
                        1 => NJson::ofInt(sqlite3_column_int64(st, c)),
                        2 => NJson::ofFloat(sqlite3_column_double(st, c)),
                        3 => {
                            let p = sqlite3_column_text(st, c);
                            let len = sqlite3_column_bytes(st, c) as usize;
                            NJson::ofStr(Str::from(String::from_utf8_lossy(std::slice::from_raw_parts(p, len)).into_owned()))
                        }
                        4 => {
                            let p = sqlite3_column_blob(st, c) as *const u8;
                            let len = sqlite3_column_bytes(st, c) as usize;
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
    pub fn lastInsertId(&self) -> i64 { unsafe { sqlite3_last_insert_rowid(self.0.lock().unwrap_or_else(|e| e.into_inner()).0) } }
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
            if unsafe { sqlite3_prepare_v2(g.0, c.as_ptr(), -1, &mut st, &mut tail) } != OK {
                return Err(Str::from(format!("SQL error: {}", errmsg(g.0))));
            }
            let used = unsafe { tail.offset_from(c.as_ptr()) } as usize;
            if st.is_null() { return Ok(()); }
            let st = Prepared(st);
            loop {
                match unsafe { sqlite3_step(st.0) } { ROW => continue, DONE => break, _ => return Err(Str::from(format!("SQL error: {}", errmsg(g.0)))) }
            }
            rest = trimmed[used..].to_string();
        }
    }
}
