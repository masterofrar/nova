//! std.db: ODBC, for any database with an ODBC driver (Oracle, DB2, Snowflake, Access, ...).
//! The driver manager is loaded when the first ODBC connection opens: unixODBC on Linux,
//! iODBC (or Homebrew's unixODBC) on macOS, odbc32.dll on Windows. Android has none.
use crate::dynlib::{Lib, P};
use crate::stdsql::*;
use crate::{NJson, J};

type H = P;
type R = i16;

crate::dyn_api! { struct Api ("ODBC") {
    SQLAllocHandle: fn(i16, H, *mut H) -> R;
    SQLFreeHandle: fn(i16, H) -> R;
    SQLSetEnvAttr: fn(H, i32, P, i32) -> R;
    SQLSetConnectAttrW: fn(H, i32, P, i32) -> R;
    SQLGetConnectAttrW: fn(H, i32, P, i32, *mut i32) -> R;
    SQLSetStmtAttrW: fn(H, i32, P, i32) -> R;
    SQLDriverConnectW: fn(H, P, *const u8, i16, *mut u8, i16, *mut i16, u16) -> R;
    SQLDisconnect: fn(H) -> R;
    SQLEndTran: fn(i16, H, i16) -> R;
    SQLPrepareW: fn(H, *const u8, i32) -> R;
    SQLExecDirectW: fn(H, *const u8, i32) -> R;
    SQLExecute: fn(H) -> R;
    SQLNumParams: fn(H, *mut i16) -> R;
    SQLBindParameter: fn(H, u16, i16, i16, i16, usize, i16, P, isize, *mut isize) -> R;
    SQLRowCount: fn(H, *mut isize) -> R;
    SQLNumResultCols: fn(H, *mut i16) -> R;
    SQLDescribeColW: fn(H, u16, *mut u8, i16, *mut i16, *mut i16, *mut usize, *mut i16, *mut i16) -> R;
    SQLFetch: fn(H) -> R;
    SQLGetData: fn(H, u16, i16, P, isize, *mut isize) -> R;
    SQLMoreResults: fn(H) -> R;
    SQLFreeStmt: fn(H, u16) -> R;
    SQLGetDiagRecW: fn(i16, H, i16, *mut u8, *mut i32, *mut u8, i16, *mut i16) -> R;
} }

const ENV: i16 = 1;
const DBC: i16 = 2;
const STMT: i16 = 3;
const NTS: i32 = -3;
const NULL_DATA: isize = -1;
const NO_TOTAL: isize = -4;
const NO_DATA: R = 100;

fn ok(r: R) -> bool { r == 0 || r == 1 }

struct Odbc { api: Api, wide: usize }

fn load() -> Result<&'static Odbc, String> {
    static A: std::sync::OnceLock<Result<Odbc, String>> = std::sync::OnceLock::new();
    A.get_or_init(|| {
        #[cfg(target_os = "linux")]
        let names: &[&str] = &["libodbc.so.2", "libodbc.so.1", "libodbc.so"];
        #[cfg(target_os = "macos")]
        let names: &[&str] = &["/opt/homebrew/lib/libodbc.2.dylib", "/usr/local/lib/libodbc.2.dylib", "libiodbc.2.dylib", "/usr/local/lib/libiodbc.2.dylib"];
        #[cfg(windows)]
        let names: &[&str] = &["odbc32.dll"];
        #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
        let names: &[&str] = &["libodbc.so.2", "libodbc.so"];
        for n in names {
            if let Some(lib) = Lib::open(&[n]) {
                // iODBC's wide characters are 4 bytes (wchar_t); unixODBC's and Windows' are 2
                let wide = if n.contains("iodbc") { 4 } else { 2 };
                return Api::load(&lib).map(|api| Odbc { api, wide });
            }
        }
        Err("ODBC isn't installed (Linux: sudo apt install unixodbc, plus your database's ODBC driver; macOS: brew install unixodbc)".into())
    }).as_ref().map_err(|e| e.clone())
}

impl Odbc {
    fn w(&self, s: &str) -> Vec<u8> {
        let mut v: Vec<u8> = if self.wide == 4 { s.chars().flat_map(|c| (c as u32).to_le_bytes()).collect() }
                             else { s.encode_utf16().flat_map(|u| u.to_le_bytes()).collect() };
        v.extend(std::iter::repeat_n(0, self.wide));
        v
    }
    fn unw(&self, b: &[u8]) -> String {
        if self.wide == 4 {
            b.chunks_exact(4).map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]])).take_while(|c| *c != 0).filter_map(char::from_u32).collect()
        } else {
            let u: Vec<u16> = b.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).take_while(|c| *c != 0).collect();
            String::from_utf16_lossy(&u)
        }
    }
    fn diag(&self, ty: i16, h: H) -> String {
        let mut msgs = vec![];
        for rec in 1..4 {
            let mut state = vec![0u8; 6 * self.wide];
            let mut native = 0i32;
            let mut msg = vec![0u8; 1024 * self.wide];
            let mut len = 0i16;
            let r = unsafe { (self.api.SQLGetDiagRecW)(ty, h, rec, state.as_mut_ptr(), &mut native, msg.as_mut_ptr(), 1023, &mut len) };
            if !ok(r) { break; }
            msgs.push(format!("{} {}", self.unw(&state), self.unw(&msg)));
        }
        if msgs.is_empty() { "odbc: the call failed".into() } else { format!("odbc: {}", msgs.join("; ")) }
    }
}

pub struct Conn { o: &'static Odbc, env: H, dbc: H, autocommit: bool, broken: bool }

const TIMEOUT_SECS: usize = 30;     // login, connection and each statement
unsafe impl Send for Conn {}

struct Stmt<'a> { o: &'a Odbc, h: H }
impl Drop for Stmt<'_> { fn drop(&mut self) { unsafe { (self.o.api.SQLFreeHandle)(STMT, self.h); } } }

pub fn connect_odbc(conn_str: &str) -> Result<Box<dyn SqlDriver>, String> {
    if cfg!(target_os = "android") { return Err("ODBC isn't available on Android".into()); }
    let o = load()?;
    let a = &o.api;
    let mut env: H = std::ptr::null_mut();
    if !ok(unsafe { (a.SQLAllocHandle)(ENV, std::ptr::null_mut(), &mut env) }) { return Err("odbc: can't start the ODBC driver manager".into()); }
    unsafe { (a.SQLSetEnvAttr)(env, 200, 3usize as P, 0); }           // ODBC 3
    let mut dbc: H = std::ptr::null_mut();
    if !ok(unsafe { (a.SQLAllocHandle)(DBC, env, &mut dbc) }) {
        unsafe { (a.SQLFreeHandle)(ENV, env); }
        return Err("odbc: can't make a connection handle".into());
    }
    unsafe {
        (a.SQLSetConnectAttrW)(dbc, 103, TIMEOUT_SECS as P, -5);      // SQL_ATTR_LOGIN_TIMEOUT
        (a.SQLSetConnectAttrW)(dbc, 113, TIMEOUT_SECS as P, -5);      // SQL_ATTR_CONNECTION_TIMEOUT
    }
    let cs = o.w(conn_str);
    let r = unsafe { (a.SQLDriverConnectW)(dbc, std::ptr::null_mut(), cs.as_ptr(), -3, std::ptr::null_mut(), 0, std::ptr::null_mut(), 0) };
    if !ok(r) {
        let e = o.diag(DBC, dbc);
        unsafe { (a.SQLFreeHandle)(DBC, dbc); (a.SQLFreeHandle)(ENV, env); }
        return Err(e);
    }
    Ok(Box::new(Conn { o, env, dbc, autocommit: true, broken: false }))
}

fn col_value(o: &Odbc, h: H, col: u16, sql_type: i16) -> Result<NJson, String> {
    let a = &o.api;
    let mut ind: isize = 0;
    match sql_type {
        4 | 5 | -6 | -5 => {
            let mut v = 0i64;
            let r = unsafe { (a.SQLGetData)(h, col, -25, &mut v as *mut i64 as P, 8, &mut ind) };
            if !ok(r) { return Err(o.diag(STMT, h)); }
            return Ok(if ind == NULL_DATA { NJson::null() } else { NJson::ofInt(v) });
        }
        6 | 7 | 8 => {
            let mut v = 0f64;
            let r = unsafe { (a.SQLGetData)(h, col, 8, &mut v as *mut f64 as P, 8, &mut ind) };
            if !ok(r) { return Err(o.diag(STMT, h)); }
            return Ok(if ind == NULL_DATA { NJson::null() } else if v.is_finite() { NJson::ofFloat(v) } else { jstr(v.to_string()) });
        }
        -7 => {
            let mut v = 0u8;
            let r = unsafe { (a.SQLGetData)(h, col, -7, &mut v as *mut u8 as P, 1, &mut ind) };
            if !ok(r) { return Err(o.diag(STMT, h)); }
            return Ok(if ind == NULL_DATA { NJson::null() } else { NJson::ofBool(v != 0) });
        }
        _ => {}
    }
    // text or binary, read in pieces
    let binary = matches!(sql_type, -2 | -3 | -4);
    let (ctype, term) = if binary { (-2i16, 0usize) } else { (-8i16, o.wide) };
    let mut out = vec![];
    let mut buf = vec![0u8; 8192];
    loop {
        let r = unsafe { (a.SQLGetData)(h, col, ctype, buf.as_mut_ptr() as P, buf.len() as isize, &mut ind) };
        if r == NO_DATA { break; }
        if !ok(r) { return Err(o.diag(STMT, h)); }
        if ind == NULL_DATA { return Ok(NJson::null()); }
        let room = buf.len() - term;
        let got = if ind == NO_TOTAL || ind as usize > room { room - room % o.wide.max(1) } else { ind as usize };
        out.extend_from_slice(&buf[..got]);
        if r == 0 { break; }        // SQL_SUCCESS: that was the last piece
        if out.len() > 1 << 30 { return Err("odbc: a value is larger than 1 GB".into()); }
    }
    if binary { return Ok(jstr(b64(&out))); }
    out.extend(std::iter::repeat_n(0, o.wide));
    let t = o.unw(&out);
    Ok(match sql_type {
        2 | 3 => int_or_text(&t),
        93 | 11 => jstr(t.replacen(' ', "T", 1)),
        _ => jstr(t),
    })
}

impl Conn {
    fn stmt(&self) -> Result<Stmt<'static>, String> {
        let mut h: H = std::ptr::null_mut();
        if self.broken { return Err("odbc: the connection was lost; open a new one".into()); }
        if !ok(unsafe { (self.o.api.SQLAllocHandle)(STMT, self.dbc, &mut h) }) { return Err(self.o.diag(DBC, self.dbc)); }
        unsafe { (self.o.api.SQLSetStmtAttrW)(h, 0, TIMEOUT_SECS as P, -5); }   // SQL_ATTR_QUERY_TIMEOUT
        Ok(Stmt { o: self.o, h })
    }

    fn run(&mut self, sql: &str, p: &[NJson], keep: bool) -> Result<(Vec<NJson>, i64), String> {
        let o = self.o;
        let a = &o.api;
        let st = self.stmt()?;
        let text = o.w(sql);
        if !ok(unsafe { (a.SQLPrepareW)(st.h, text.as_ptr(), NTS) }) { return Err(o.diag(STMT, st.h)); }
        let mut n = 0i16;
        if ok(unsafe { (a.SQLNumParams)(st.h, &mut n) }) { check_count(n.max(0) as usize, p.len())?; }
        else { check_count(rewrite_placeholders(sql, Style::Question).1, p.len())?; }
        // parameter buffers stay alive until SQLExecute
        let mut bufs: Vec<Vec<u8>> = p.iter().map(|v| match &*v.0 {
            J::Int(n) => n.to_le_bytes().to_vec(),
            J::Float(f) => f.to_le_bytes().to_vec(),
            J::Bool(b) => vec![*b as u8],
            J::Null => vec![0],
            _ => o.w(&param_text(v).unwrap_or_default()),
        }).collect();
        let mut inds: Vec<isize> = p.iter().zip(&bufs).map(|(v, b)| match &*v.0 {
            J::Null => NULL_DATA,
            J::Int(_) | J::Float(_) | J::Bool(_) => 0,
            _ => (b.len() - o.wide) as isize,
        }).collect();
        for (i, v) in p.iter().enumerate() {
            let (c, s, size) = match &*v.0 {
                J::Int(_) => (-25i16, -5i16, 0usize),
                J::Float(_) => (8, 8, 15),
                J::Bool(_) => (-7, -7, 1),
                J::Null => (1, 12, 1),
                _ => (-8, -9, ((bufs[i].len() - o.wide) / o.wide).max(1)),
            };
            let len = bufs[i].len() as isize;
            let r = unsafe { (a.SQLBindParameter)(st.h, (i + 1) as u16, 1, c, s, size, 0, bufs[i].as_mut_ptr() as P, len, &mut inds[i]) };
            if !ok(r) { return Err(o.diag(STMT, st.h)); }
        }
        let r = unsafe { (a.SQLExecute)(st.h) };
        if !ok(r) && r != NO_DATA { return Err(o.diag(STMT, st.h)); }
        let mut count = 0isize;
        unsafe { (a.SQLRowCount)(st.h, &mut count); }
        let mut rows = vec![];
        let mut ncols = 0i16;
        unsafe { (a.SQLNumResultCols)(st.h, &mut ncols); }
        if keep && ncols > 0 {
            let mut cols = vec![];
            for c in 1..=ncols as u16 {
                let mut name = vec![0u8; 256 * o.wide];
                let (mut nl, mut ty, mut size, mut dec, mut null) = (0i16, 0i16, 0usize, 0i16, 0i16);
                unsafe { (a.SQLDescribeColW)(st.h, c, name.as_mut_ptr(), 255, &mut nl, &mut ty, &mut size, &mut dec, &mut null); }
                cols.push((o.unw(&name), ty));
            }
            loop {
                let r = unsafe { (a.SQLFetch)(st.h) };
                if r == NO_DATA { break; }
                if !ok(r) { return Err(o.diag(STMT, st.h)); }
                let mut row = Vec::with_capacity(cols.len());
                for (i, (name, ty)) in cols.iter().enumerate() { row.push((name.clone(), col_value(o, st.h, (i + 1) as u16, *ty)?)); }
                rows.push(obj(row));
            }
        }
        drop(bufs);
        Ok((rows, count.max(0) as i64))
    }

    fn direct(&mut self, sql: &str) -> Result<(), String> {
        let st = self.stmt()?;
        let text = self.o.w(sql);
        let r = unsafe { (self.o.api.SQLExecDirectW)(st.h, text.as_ptr(), NTS) };
        if !ok(r) && r != NO_DATA { return Err(self.o.diag(STMT, st.h)); }
        while ok(unsafe { (self.o.api.SQLMoreResults)(st.h) }) {}
        Ok(())
    }
    fn set_autocommit(&mut self, on: bool) -> Result<(), String> {
        let r = unsafe { (self.o.api.SQLSetConnectAttrW)(self.dbc, 102, (on as usize) as P, -5) };
        if !ok(r) { return Err(self.o.diag(DBC, self.dbc)); }
        self.autocommit = on;
        Ok(())
    }
    fn end(&mut self, commit: bool) -> Result<(), String> {
        let r = unsafe { (self.o.api.SQLEndTran)(DBC, self.dbc, if commit { 0 } else { 1 }) };
        if !ok(r) {
            // turning autocommit back on would commit what's open, so leave it and retire the connection
            self.broken = true;
            return Err(self.o.diag(DBC, self.dbc));
        }
        self.set_autocommit(true)
    }
    /// Connection errors (SQLSTATE class 08) retire the connection.
    fn note<T>(&mut self, r: Result<T, String>) -> Result<T, String> {
        if let Err(e) = &r { if e.starts_with("odbc: 08") || e.contains("; 08") { self.broken = true; } }
        r
    }
}

impl SqlDriver for Conn {
    fn execute(&mut self, sql: &str, p: &[NJson]) -> Result<i64, String> { let r = self.run(sql, p, false); Ok(self.note(r)?.1) }
    fn query(&mut self, sql: &str, p: &[NJson]) -> Result<Vec<NJson>, String> { let r = self.run(sql, p, true); Ok(self.note(r)?.0) }
    fn script(&mut self, sql: &str) -> Result<(), String> {
        // drivers differ on several statements at once, so run them one by one
        for part in split_statements(sql) { let r = self.direct(&part); self.note(r)?; }
        Ok(())
    }
    fn last_insert_id(&mut self) -> i64 { 0 }
    fn begin(&mut self) -> Result<(), String> { self.set_autocommit(false) }
    fn commit(&mut self) -> Result<(), String> { self.end(true) }
    fn rollback(&mut self) -> Result<(), String> { self.end(false) }
    fn alive(&mut self) -> bool {
        if self.broken { return false; }
        let mut dead = 0u32;
        let r = unsafe { (self.o.api.SQLGetConnectAttrW)(self.dbc, 1209, &mut dead as *mut u32 as P, 0, std::ptr::null_mut()) };  // SQL_ATTR_CONNECTION_DEAD
        !(ok(r) && dead == 1)
    }
    fn in_transaction(&mut self) -> bool { !self.autocommit }
    fn kind(&self) -> &'static str { "odbc" }
}
impl Drop for Conn {
    fn drop(&mut self) {
        unsafe { (self.o.api.SQLDisconnect)(self.dbc); (self.o.api.SQLFreeHandle)(DBC, self.dbc); (self.o.api.SQLFreeHandle)(ENV, self.env); }
    }
}

/// `a; b; c` split at semicolons that aren't in quotes or comments.
pub fn split_statements(sql: &str) -> Vec<String> {
    let b = sql.as_bytes();
    let (mut out, mut start, mut i) = (vec![], 0, 0);
    while i < b.len() {
        match b[i] {
            q @ (b'\'' | b'"' | b'`') => { i += 1; while i < b.len() && b[i] != q { i += 1; } i += 1; }
            b'-' if b.get(i + 1) == Some(&b'-') => { while i < b.len() && b[i] != b'\n' { i += 1; } }
            b'/' if b.get(i + 1) == Some(&b'*') => { i += 2; while i + 1 < b.len() && !(b[i] == b'*' && b[i + 1] == b'/') { i += 1; } i += 2; }
            b';' => { out.push(sql[start..i].to_string()); i += 1; start = i; }
            _ => i += 1,
        }
    }
    out.push(sql[start.min(sql.len())..].to_string());
    out.into_iter().map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test] fn statements() {
        assert_eq!(split_statements("create table t (a text); insert into t values ('x;y') -- ;\n; ;select 1"),
                   vec!["create table t (a text)", "insert into t values ('x;y') -- ;", "select 1"]);
    }
}
