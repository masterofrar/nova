//! std.db: what every SQL database driver shares: the `SqlDriver` trait, connection URLs,
//! rewriting `?` placeholders, the network link (TCP or TLS) and the `SqlConnection` and
//! `DbPool` native classes behind `Db.connect` and `Db.pool`.
use crate::{NJson, Show, Str, J};
use crate::stdtls::{ClientOptions, TlsStream};
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

/// One open connection to a SQL database. Every call blocks until the server answers.
pub trait SqlDriver: Send {
    /// A statement without rows: the number of rows it changed.
    fn execute(&mut self, sql: &str, p: &[NJson]) -> Result<i64, String>;
    /// A statement with rows: each row is a Json object keyed by column name.
    fn query(&mut self, sql: &str, p: &[NJson]) -> Result<Vec<NJson>, String>;
    /// Several statements, no parameters.
    fn script(&mut self, sql: &str) -> Result<(), String>;
    fn last_insert_id(&mut self) -> i64;
    fn begin(&mut self) -> Result<(), String>;
    fn commit(&mut self) -> Result<(), String>;
    fn rollback(&mut self) -> Result<(), String>;
    /// Is the connection still usable? (The pool asks before it hands an idle one out.)
    fn alive(&mut self) -> bool;
    /// Is a transaction open (BEGIN without COMMIT/ROLLBACK yet)?
    fn in_transaction(&mut self) -> bool;
    fn kind(&self) -> &'static str;
}

// ---------------------------------------------------------------- URLs

#[derive(Clone, Debug, PartialEq)]
pub struct DbUrl {
    pub scheme: String,
    pub user: String,
    pub password: String,
    pub host: String,
    pub port: Option<u16>,
    pub database: String,
    pub options: Vec<(String, String)>,
}

pub const SCHEMES: &str = "postgres://, postgresql://, mysql://, mariadb://, sqlserver://, mssql://, sqlite:, odbc:";

fn pct_decode(s: &str) -> Result<String, String> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            let h = s.get(i + 1..i + 3).and_then(|h| u8::from_str_radix(h, 16).ok())
                .ok_or_else(|| format!("bad %-escape in the database URL at position {}", i))?;
            out.push(h);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| "the database URL's %-escapes aren't UTF-8".to_string())
}

/// `scheme://user:password@host:port/database?key=value&...` (user, password, port and database
/// are optional; user and password may be %-escaped). `sqlite:` and `odbc:` keep the rest as is,
/// in `database`.
pub fn parse_db_url(url: &str) -> Result<DbUrl, String> {
    // a plain SQLite path: app.db, data/shop.sqlite, C:\data\app.db, :memory:
    let lower = url.to_ascii_lowercase();
    if !url.contains("://") && !lower.starts_with("sqlite:") && !lower.starts_with("odbc:")
        && (url == ":memory:" || [".db", ".sqlite", ".sqlite3", ".db3"].iter().any(|e| lower.ends_with(e))) {
        return Ok(DbUrl { scheme: "sqlite".into(), user: String::new(), password: String::new(), host: String::new(),
                          port: None, database: url.to_string(), options: vec![] });
    }
    let bad = || format!("'{}' isn't a database URL (it starts with one of: {})", redact(url), SCHEMES);
    let colon = url.find(':').ok_or_else(bad)?;
    let scheme = url[..colon].to_ascii_lowercase();
    if scheme.is_empty() || !scheme.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'+' || c == b'-') { return Err(bad()); }
    let rest = &url[colon + 1..];
    let mut u = DbUrl { scheme: scheme.clone(), user: String::new(), password: String::new(), host: String::new(),
                        port: None, database: String::new(), options: vec![] };
    if scheme == "sqlite" || scheme == "odbc" {
        u.database = if scheme == "sqlite" { rest.strip_prefix("//").unwrap_or(rest).to_string() } else { rest.to_string() };
        return Ok(u);
    }
    let rest = rest.strip_prefix("//").ok_or_else(bad)?;
    let (main, query) = match rest.find('?') { Some(q) => (&rest[..q], &rest[q + 1..]), None => (rest, "") };
    let (auth_host, db) = match main.find('/') { Some(s) => (&main[..s], &main[s + 1..]), None => (main, "") };
    let (auth, hostport) = match auth_host.rfind('@') { Some(a) => (&auth_host[..a], &auth_host[a + 1..]), None => ("", auth_host) };
    if !auth.is_empty() {
        let (us, pw) = match auth.find(':') { Some(c) => (&auth[..c], &auth[c + 1..]), None => (auth, "") };
        u.user = pct_decode(us)?;
        u.password = pct_decode(pw)?;
    }
    let (host, port) = if let Some(h) = hostport.strip_prefix('[') {
        let end = h.find(']').ok_or_else(bad)?;
        (&h[..end], h[end + 1..].strip_prefix(':'))
    } else {
        match hostport.rfind(':') { Some(c) => (&hostport[..c], Some(&hostport[c + 1..])), None => (hostport, None) }
    };
    u.host = pct_decode(host)?;
    if let Some(p) = port.filter(|p| !p.is_empty()) {
        u.port = Some(p.parse().map_err(|_| format!("the port '{}' in the database URL isn't a number from 1 to 65535", p))?);
    }
    u.database = pct_decode(db)?;
    for kv in query.split('&').filter(|s| !s.is_empty()) {
        let (k, v) = match kv.find('=') { Some(e) => (&kv[..e], &kv[e + 1..]), None => (kv, "") };
        u.options.push((pct_decode(k)?, pct_decode(v)?));
    }
    Ok(u)
}

/// The URL with its password hidden, for error messages.
pub fn redact(url: &str) -> String {
    if let (Some(s), Some(a)) = (url.find("://"), url.rfind('@')) {
        if let Some(c) = url[s + 3..a].find(':') { return format!("{}:***{}", &url[..s + 3 + c], &url[a..]); }
    }
    url.to_string()
}

impl DbUrl {
    pub fn opt(&self, key: &str) -> Option<&str> {
        self.options.iter().rev().find(|(k, _)| k.eq_ignore_ascii_case(key)).map(|(_, v)| v.as_str())
    }
    pub fn host_or_local(&self) -> &str { if self.host.is_empty() { "localhost" } else { &self.host } }
    /// `timeout=` (seconds) for each network call; 30 s when not set.
    pub fn timeout(&self) -> Duration { secs(self.opt("timeout")).unwrap_or(Duration::from_secs(30)) }
    pub fn connect_timeout(&self) -> Duration { secs(self.opt("connectTimeout").or(self.opt("connect_timeout"))).unwrap_or(Duration::from_secs(30)) }
    /// `sslmode=` (or `tls=` / `ssl=`): disable, prefer (the default), require or verify-full.
    pub fn tls_mode(&self) -> Result<TlsMode, String> {
        let v = self.opt("sslmode").or(self.opt("tls")).or(self.opt("ssl")).unwrap_or("prefer").to_ascii_lowercase();
        Ok(match v.as_str() {
            "disable" | "false" | "off" | "no" | "0" => TlsMode::Disable,
            "prefer" | "allow" => TlsMode::Prefer,
            "require" | "true" | "on" | "yes" | "1" | "required" => TlsMode::Require,
            "verify-full" | "verify-ca" | "verify_identity" | "verify" => TlsMode::VerifyFull,
            _ => return Err(format!("sslmode='{}' isn't one of: disable, prefer, require, verify-full", v)),
        })
    }
    /// TLS options for this URL: certificates are checked only with verify-full.
    pub fn tls_options(&self, mode: TlsMode) -> Result<ClientOptions, String> {
        let mut o = ClientOptions { insecure: mode != TlsMode::VerifyFull, ..Default::default() };
        if let Some(path) = self.opt("sslrootcert") {
            o.roots_pem.push(std::fs::read_to_string(path).map_err(|e| format!("can't read sslrootcert '{}': {}", path, e))?);
        }
        Ok(o)
    }
}

fn secs(v: Option<&str>) -> Option<Duration> {
    v.and_then(|s| s.parse::<f64>().ok()).filter(|s| *s > 0.0).map(Duration::from_secs_f64)
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum TlsMode { Disable, Prefer, Require, VerifyFull }

// ---------------------------------------------------------------- placeholders

#[derive(Clone, Copy, PartialEq)]
pub enum Style { Question, Dollar, AtP }

/// Turn each `?` that isn't inside a quoted string, a quoted name, a comment or a PostgreSQL
/// `$tag$...$tag$` body into `$1, $2...` or `@p1, @p2...`. Returns the new SQL and how many.
pub fn rewrite_placeholders(sql: &str, style: Style) -> (String, usize) {
    let b = sql.as_bytes();
    let mut out = String::with_capacity(sql.len() + 8);
    let mut n = 0;
    let mut i = 0;
    let mut last = 0;
    while i < b.len() {
        let c = b[i];
        match c {
            b'\'' | b'"' | b'`' => {
                // a backslash escapes only in MySQL-style strings and PostgreSQL's E'...'
                let e_string = c == b'\'' && i > 0 && (b[i - 1] == b'E' || b[i - 1] == b'e')
                    && (i < 2 || !(b[i - 2].is_ascii_alphanumeric() || b[i - 2] == b'_'));
                let backslash = c != b'"' && (style == Style::Question || e_string);
                i += 1;
                while i < b.len() {
                    if b[i] == c { if i + 1 < b.len() && b[i + 1] == c { i += 2; continue; } break; }
                    if backslash && b[i] == b'\\' && i + 1 < b.len() { i += 1; }
                    i += 1;
                }
                i += 1;
            }
            b'[' if style == Style::AtP => {
                // [name], where ]] is a ] inside the name
                i += 1;
                while i < b.len() {
                    if b[i] == b']' { if b.get(i + 1) == Some(&b']') { i += 2; continue; } break; }
                    i += 1;
                }
                i += 1;
            }
            b'-' if b.get(i + 1) == Some(&b'-') => { while i < b.len() && b[i] != b'\n' { i += 1; } }
            b'#' if style == Style::Question => { while i < b.len() && b[i] != b'\n' { i += 1; } }
            b'/' if b.get(i + 1) == Some(&b'*') => {
                // PostgreSQL's block comments nest; other databases end at the first */
                let nests = style == Style::Dollar;
                let mut depth = 1;
                i += 2;
                while i + 1 < b.len() {
                    if b[i] == b'*' && b[i + 1] == b'/' { depth -= 1; i += 2; if depth == 0 || !nests { break; } continue; }
                    if nests && b[i] == b'/' && b[i + 1] == b'*' { depth += 1; i += 2; continue; }
                    i += 1;
                }
                if depth > 0 && (nests || i + 1 >= b.len()) { i = b.len(); }
            }
            b'$' if i > 0 && (b[i - 1].is_ascii_alphanumeric() || b[i - 1] == b'_' || b[i - 1] == b'$') => i += 1,   // part of a name
            b'$' => {
                // $tag$ ... $tag$ (tag: letters, digits, _ ; not starting with a digit), or $$
                let mut j = i + 1;
                while j < b.len() && (b[j].is_ascii_alphanumeric() || b[j] == b'_') { j += 1; }
                if j < b.len() && b[j] == b'$' && !(j > i + 1 && b[i + 1].is_ascii_digit()) {
                    let tag = &sql[i..=j];
                    match sql[j + 1..].find(tag) { Some(e) => i = j + 1 + e + tag.len(), None => i = b.len() }
                } else { i += 1; }
            }
            b'?' if style != Style::Question && b.get(i + 1) == Some(&b'?') => {
                // ?? is a literal ? (PostgreSQL's jsonb operators)
                out.push_str(&sql[last..i + 1]);
                last = i + 2;
                i += 2;
            }
            b'?' => {
                n += 1;
                if style != Style::Question {
                    out.push_str(&sql[last..i]);
                    out.push_str(&if style == Style::Dollar { format!("${}", n) } else { format!("@p{}", n) });
                    last = i + 1;
                }
                i += 1;
            }
            _ => i += 1,
        }
    }
    out.push_str(&sql[last.min(sql.len())..]);
    (out, n)
}

pub fn check_count(sql_count: usize, given: usize) -> Result<(), String> {
    if sql_count != given {
        return Err(format!("the SQL has {} '?' parameter(s) but {} value(s) were given", sql_count, given));
    }
    Ok(())
}

/// A Json parameter as SQL text (for drivers that send every parameter as text). None: NULL.
pub fn param_text(p: &NJson) -> Option<String> {
    match &*p.0 {
        J::Null => None,
        J::Bool(b) => Some(if *b { "true" } else { "false" }.into()),
        J::Int(v) => Some(v.to_string()),
        J::Float(v) => Some(if v.is_finite() && v.fract() == 0.0 && v.abs() < 1e15 { format!("{:.1}", v) } else { v.to_string() }),
        J::Str(s) => Some(s.clone()),
        _ => Some(p.show()),
    }
}

pub fn obj(cols: Vec<(String, NJson)>) -> NJson { NJson(Arc::new(J::Obj(cols))) }
pub fn jstr(s: impl Into<String>) -> NJson { NJson(Arc::new(J::Str(s.into()))) }

/// An integer column's text: Int when it fits, text otherwise (numeric, BIGINT UNSIGNED...).
pub fn int_or_text(s: &str) -> NJson {
    match s.parse::<i64>() { Ok(v) => NJson::ofInt(v), Err(_) => jstr(s) }
}

pub fn b64(b: &[u8]) -> String { crate::NBase64::encodeBytes(&b.to_vec()).as_str().to_string() }

// ---------------------------------------------------------------- the network link

pub enum Wire { Plain(TcpStream), Tls(Box<TlsStream>) }

/// A buffered connection to a database server (TCP, or TLS over it), with timeouts.
pub struct Link { pub wire: Wire, buf: Vec<u8>, pos: usize, pub timeout: Duration, pub what: &'static str }

impl Link {
    /// Connect to host:port (each address in turn) within `connect_timeout`.
    pub fn connect(what: &'static str, host: &str, port: u16, u: &DbUrl) -> Result<Link, String> {
        let ct = u.connect_timeout();
        let addrs: Vec<_> = (host, port).to_socket_addrs().map_err(|e| format!("{}: can't find the host '{}': {}", what, host, crate::stdnet::net_error(&e, true)))?.collect();
        let mut last = format!("{}: '{}' has no address", what, host);
        let started = Instant::now();
        for a in addrs {
            let left = ct.saturating_sub(started.elapsed()).max(Duration::from_millis(100));
            match TcpStream::connect_timeout(&a, left) {
                Ok(s) => {
                    let _ = s.set_nodelay(true);
                    // connectTimeout covers the login too; drivers switch to `timeout` after it
                    let _ = s.set_read_timeout(Some(ct));
                    let _ = s.set_write_timeout(Some(ct));
                    return Ok(Link { wire: Wire::Plain(s), buf: vec![], pos: 0, timeout: ct, what });
                }
                Err(e) => last = format!("{}: can't connect to {}:{}: {}", what, host, port, crate::stdnet::net_error(&e, false)),
            }
        }
        Err(last)
    }
    /// A link over a socket that's already connected.
    pub fn from_stream(what: &'static str, s: TcpStream) -> Link {
        Link { wire: Wire::Plain(s), buf: vec![], pos: 0, timeout: Duration::from_secs(30), what }
    }
    /// Start TLS on the open connection (after the database's own "let's use TLS" exchange).
    pub fn start_tls(&mut self, host: &str, opts: &ClientOptions) -> Result<(), String> {
        let sock = match &self.wire { Wire::Plain(s) => s.try_clone().map_err(|e| e.to_string())?, Wire::Tls(_) => return Ok(()) };
        let t = TlsStream::connect(sock, host, opts, self.timeout).map_err(|e| format!("{}: TLS: {}", self.what, e))?;
        t.set_timeout(Some(self.timeout));
        self.wire = Wire::Tls(Box::new(t));
        Ok(())
    }
    pub fn is_tls(&self) -> bool { matches!(self.wire, Wire::Tls(_)) }
    /// The time each later network call may take (after the login).
    pub fn use_timeout(&mut self, t: Duration) {
        self.timeout = t;
        match &self.wire {
            Wire::Plain(s) => { let _ = s.set_read_timeout(Some(t)); let _ = s.set_write_timeout(Some(t)); }
            Wire::Tls(x) => x.set_timeout(Some(t)),
        }
    }

    fn fill(&mut self) -> Result<(), String> {
        // drop what's been read, so a long reply isn't kept twice (buffered and decoded)
        if self.pos > 0 { self.buf.drain(..self.pos); self.pos = 0; }
        let mut tmp = [0u8; 16384];
        let n = match &mut self.wire {
            Wire::Plain(s) => s.read(&mut tmp),
            Wire::Tls(t) => t.read_some(&mut tmp),
        }.map_err(|e| self.io_err(e))?;
        if n == 0 { return Err(format!("{}: the server closed the connection", self.what)); }
        self.buf.extend_from_slice(&tmp[..n]);
        Ok(())
    }
    fn io_err(&self, e: std::io::Error) -> String {
        if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) {
            format!("{}: the server didn't answer within {} s", self.what, self.timeout.as_secs_f64())
        } else { format!("{}: {}", self.what, e) }
    }
    pub fn read_exact(&mut self, n: usize) -> Result<Vec<u8>, String> {
        while self.buf.len() - self.pos < n { self.fill()?; }
        let v = self.buf[self.pos..self.pos + n].to_vec();
        self.pos += n;
        Ok(v)
    }
    pub fn read_u8(&mut self) -> Result<u8, String> { Ok(self.read_exact(1)?[0]) }
    /// Bytes waiting already (read, not yet used)?
    pub fn buffered(&self) -> usize { self.buf.len() - self.pos }
    pub fn write_all(&mut self, data: &[u8]) -> Result<(), String> {
        let r = match &mut self.wire { Wire::Plain(s) => s.write_all(data), Wire::Tls(t) => t.write_all_bytes(data) };
        r.map_err(|e| self.io_err(e))
    }
    pub fn close(&mut self) {
        match &self.wire { Wire::Plain(s) => { let _ = s.shutdown(std::net::Shutdown::Both); } Wire::Tls(t) => t.close() }
    }
}

// ---------------------------------------------------------------- opening a connection

/// Open a SQL database by URL.
pub fn open_driver(url: &str) -> Result<Box<dyn SqlDriver>, String> {
    let u = parse_db_url(url)?;
    match u.scheme.as_str() {
        "sqlite" => Ok(Box::new(SqliteDriver(crate::stdsqlite::NSqlite::open(Str::from(u.database.as_str())).map_err(|e| e.as_str().to_string())?))),
        "postgres" | "postgresql" => crate::stdpg::connect_pg(&u),
        "mysql" | "mariadb" => crate::stdmysql::connect_mysql(&u),
        "sqlserver" | "mssql" => crate::stdtds::connect_tds(&u),
        "odbc" => crate::stdodbc::connect_odbc(&u.database),
        s => Err(format!("'{}:' databases aren't supported; the URL starts with one of: {}", s, SCHEMES)),
    }
}

struct SqliteDriver(crate::stdsqlite::NSqlite);
fn es(e: Str) -> String { e.as_str().to_string() }
impl SqlDriver for SqliteDriver {
    fn execute(&mut self, sql: &str, p: &[NJson]) -> Result<i64, String> { self.0.execute(Str::from(sql), p.to_vec()).map_err(es) }
    fn query(&mut self, sql: &str, p: &[NJson]) -> Result<Vec<NJson>, String> { self.0.query(Str::from(sql), p.to_vec()).map_err(es) }
    fn script(&mut self, sql: &str) -> Result<(), String> { self.0.executeScript(Str::from(sql)).map_err(es) }
    fn last_insert_id(&mut self) -> i64 { self.0.lastInsertId() }
    fn begin(&mut self) -> Result<(), String> { self.script("BEGIN") }
    fn commit(&mut self) -> Result<(), String> { self.script("COMMIT") }
    fn rollback(&mut self) -> Result<(), String> { self.script("ROLLBACK") }
    fn alive(&mut self) -> bool { true }
    fn in_transaction(&mut self) -> bool { self.0.in_transaction() }
    fn kind(&self) -> &'static str { "sqlite" }
}

// ---------------------------------------------------------------- SqlConnection

struct ConnIn { d: Option<Box<dyn SqlDriver>>, broken: bool, depth: usize }

/// SQL for savepoint `n`: (create, release, roll back to). SQL Server has no release.
fn savepoint(kind: &str, n: usize) -> (String, Option<String>, String) {
    if kind == "sqlserver" {
        (format!("SAVE TRANSACTION nova_sp{}", n), None, format!("ROLLBACK TRANSACTION nova_sp{}", n))
    } else {
        (format!("SAVEPOINT nova_sp{}", n), Some(format!("RELEASE SAVEPOINT nova_sp{}", n)), format!("ROLLBACK TO SAVEPOINT nova_sp{}", n))
    }
}

/// An open connection to any SQL database (the native side of `SqlConnection`).
/// Calls from several threads take turns.
#[derive(Clone)]
pub struct NSqlConn(Arc<Mutex<ConnIn>>, &'static str);
impl PartialEq for NSqlConn { fn eq(&self, o: &Self) -> bool { Arc::ptr_eq(&self.0, &o.0) } }
impl Show for NSqlConn { fn show(&self) -> String { format!("SqlConnection({})", self.1) } }

fn s(x: String) -> Str { Str::from(x) }

impl NSqlConn {
    pub fn wrap(d: Box<dyn SqlDriver>) -> NSqlConn { let k = d.kind(); NSqlConn(Arc::new(Mutex::new(ConnIn { d: Some(d), broken: false, depth: 0 })), k) }
    pub fn connect(url: Str) -> Result<NSqlConn, Str> { open_driver(url.as_str()).map(NSqlConn::wrap).map_err(s) }

    fn with<T>(&self, f: impl FnOnce(&mut dyn SqlDriver) -> Result<T, String>) -> Result<T, Str> {
        let mut g = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let d = g.d.as_mut().ok_or_else(|| Str::from("the database connection is closed"))?;
        let r = f(&mut **d);
        if let Err(e) = &r { if e.contains("closed the connection") || e.contains("didn't answer") { g.broken = true; } }
        r.map_err(s)
    }
    pub fn execute(&self, sql: Str, params: Vec<NJson>) -> Result<i64, Str> { self.with(|d| d.execute(sql.as_str(), &params)) }
    pub fn query(&self, sql: Str, params: Vec<NJson>) -> Result<Vec<NJson>, Str> { self.with(|d| d.query(sql.as_str(), &params)) }
    pub fn queryOne(&self, sql: Str, params: Vec<NJson>) -> Result<Option<NJson>, Str> { Ok(self.query(sql, params)?.into_iter().next()) }
    pub fn executeScript(&self, sql: Str) -> Result<(), Str> { self.with(|d| d.script(sql.as_str())) }
    pub fn lastInsertId(&self) -> i64 { self.with(|d| Ok(d.last_insert_id())).unwrap_or(0) }
    /// BEGIN, or a savepoint when a transaction is already open (a transaction inside a transaction).
    pub fn begin(&self) -> Result<(), Str> {
        let mut g = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let depth = g.depth;
        let d = g.d.as_mut().ok_or_else(|| Str::from("the database connection is closed"))?;
        if depth == 0 { d.begin().map_err(s)?; } else { let k = d.kind(); d.script(&savepoint(k, depth).0).map_err(s)?; }
        g.depth += 1;
        Ok(())
    }
    pub fn commit(&self) -> Result<(), Str> {
        let mut g = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let depth = g.depth;
        let d = g.d.as_mut().ok_or_else(|| Str::from("the database connection is closed"))?;
        let r = if depth <= 1 { d.commit() } else {
            let k = d.kind();
            match savepoint(k, depth - 1).1 { Some(sql) => d.script(&sql), None => Ok(()) }
        };
        // a failed COMMIT can leave the transaction open: then rollback() still has it to undo
        if r.is_ok() || depth > 1 || !d.in_transaction() { g.depth = depth.saturating_sub(1); }
        r.map_err(s)
    }
    pub fn rollback(&self) -> Result<(), Str> {
        let mut g = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let depth = g.depth;
        let d = g.d.as_mut().ok_or_else(|| Str::from("the database connection is closed"))?;
        let r = if depth <= 1 { d.rollback() } else { let k = d.kind(); d.script(&savepoint(k, depth - 1).2) };
        g.depth = depth.saturating_sub(1);
        r.map_err(s)
    }
    /// Before the pool lends this connection again: roll back what a borrower left open.
    /// False when the connection can't be made clean (the pool closes it).
    fn clean(&self) -> bool {
        let mut g = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if g.broken { return false; }
        let left = g.depth > 0;
        g.depth = 0;
        let Some(d) = g.d.as_mut() else { return false };
        if left || d.in_transaction() {
            if d.rollback().is_err() { return false; }
            return !d.in_transaction();
        }
        true
    }
    pub fn kind(&self) -> Str { Str::from(self.1) }
    pub fn close(&self) { self.0.lock().unwrap_or_else(|e| e.into_inner()).d = None; }
    fn usable(&self) -> bool {
        let mut g = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if g.broken { return false; }
        match g.d.as_mut() { Some(d) => d.alive(), None => false }
    }
}

// ---------------------------------------------------------------- DbPool

struct PoolIn { idle: Vec<NSqlConn>, open: usize, closed: bool }

/// Gives back a pool slot if a new connection fails or panics on the way.
struct Slot<'a>(&'a (Mutex<PoolIn>, Condvar), bool);
impl Drop for Slot<'_> {
    fn drop(&mut self) {
        if !self.1 { self.0.0.lock().unwrap_or_else(|e| e.into_inner()).open -= 1; self.0.1.notify_one(); }
    }
}

/// Up to `size` connections to one database, shared between threads (the native side of `DbPool`).
#[derive(Clone)]
pub struct NDbPool(Arc<(Mutex<PoolIn>, Condvar)>, Str, usize, Duration);
impl PartialEq for NDbPool { fn eq(&self, o: &Self) -> bool { Arc::ptr_eq(&self.0, &o.0) } }
impl Show for NDbPool { fn show(&self) -> String { format!("DbPool(size={})", self.2) } }

impl NDbPool {
    /// Opens one connection right away, so a wrong URL or password shows up here.
    pub fn open(url: Str, size: i64) -> Result<NDbPool, Str> {
        if size < 1 { return Err(Str::from("a pool needs a size of at least 1")); }
        let wait = parse_db_url(url.as_str()).map(|u| u.connect_timeout()).map_err(s)?;
        let first = NSqlConn::connect(url.clone())?;
        Ok(NDbPool(Arc::new((Mutex::new(PoolIn { idle: vec![first], open: 1, closed: false }), Condvar::new())), url, size as usize, wait))
    }
    /// A connection: an idle one that still works, a new one, or (when `size` are in use) the
    /// next one given back, waiting up to the connect timeout.
    pub fn acquire(&self) -> Result<NSqlConn, Str> {
        let (m, cv) = &*self.0;
        let deadline = Instant::now() + self.3;
        let mut g = m.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            if g.closed { return Err(Str::from("the pool is closed")); }
            while let Some(c) = g.idle.pop() {
                drop(g);
                if c.usable() { return Ok(c); }
                c.close();
                g = m.lock().unwrap_or_else(|e| e.into_inner());
                g.open -= 1;
            }
            if g.open < self.2 {
                g.open += 1;
                drop(g);
                let mut slot = Slot(&self.0, false);
                let c = NSqlConn::connect(self.1.clone())?;
                slot.1 = true;
                return Ok(c);
            }
            let now = Instant::now();
            if now >= deadline { return Err(s(format!("all {} connections in the pool stayed busy for {} s", self.2, self.3.as_secs_f64()))); }
            g = cv.wait_timeout(g, deadline - now).unwrap_or_else(|e| e.into_inner()).0;
        }
    }
    /// Give a connection back for the next `acquire`.
    pub fn release(&self, c: NSqlConn) {
        let (m, cv) = &*self.0;
        let usable = c.clean();
        let mut g = m.lock().unwrap_or_else(|e| e.into_inner());
        if !usable || g.closed { g.open -= 1; drop(g); c.close(); } else { g.idle.push(c); }
        cv.notify_one();
    }
    /// Close a connection instead of giving it back (it broke, or a block stopped with an error).
    pub fn discard(&self, c: NSqlConn) {
        c.close();
        let (m, cv) = &*self.0;
        m.lock().unwrap_or_else(|e| e.into_inner()).open -= 1;
        cv.notify_one();
    }
    pub fn size(&self) -> i64 { self.2 as i64 }
    pub fn idle(&self) -> i64 { self.0.0.lock().unwrap_or_else(|e| e.into_inner()).idle.len() as i64 }
    /// Close the idle connections; ones lent out close when they come back, and acquire() fails.
    pub fn close(&self) {
        let mut g = self.0.0.lock().unwrap_or_else(|e| e.into_inner());
        g.closed = true;
        let n = g.idle.len();
        for c in g.idle.drain(..) { c.close(); }
        g.open -= n;
        self.0.1.notify_all();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test] fn placeholders_skip_quotes() {
        let (s, n) = rewrite_placeholders("select '?', \"a?\", x from t where a = ? -- ?\n and b = ? /* ? */ and c = $$?$$", Style::Dollar);
        assert_eq!(s, "select '?', \"a?\", x from t where a = $1 -- ?\n and b = $2 /* ? */ and c = $$?$$");
        assert_eq!(n, 2);
        assert_eq!(rewrite_placeholders("a = ? and b = ?", Style::AtP).0, "a = @p1 and b = @p2");
        assert_eq!(rewrite_placeholders("x = 'it''s ?' and y = $fn$ ? $fn$ and z = ?", Style::Dollar).0, "x = 'it''s ?' and y = $fn$ ? $fn$ and z = $1");
        assert_eq!(rewrite_placeholders("[a?] = ?", Style::AtP).0, "[a?] = @p1");
        assert_eq!(rewrite_placeholders("select $1::int, ?", Style::Dollar).0, "select $1::int, $1");
        assert_eq!(rewrite_placeholders("'unterminated ?", Style::Dollar), ("'unterminated ?".to_string(), 0));
    }
    #[test] fn pool_close_stops_lending() {
        let p = NDbPool::open(Str::from("sqlite::memory:"), 2).unwrap();
        let c = p.acquire().unwrap();
        p.close();
        assert!(p.acquire().err().unwrap().as_str().contains("closed"));
        p.release(c);
        assert_eq!(p.idle(), 0);
    }
    #[test] fn placeholders_identifiers_brackets_nested_comments() {
        // $ inside a name isn't a $tag$ (PostgreSQL and MySQL allow it in identifiers)
        assert_eq!(rewrite_placeholders("select a$b$c, ? from t", Style::Dollar), ("select a$b$c, $1 from t".to_string(), 1));
        // ]] is an escaped ] inside SQL Server brackets
        assert_eq!(rewrite_placeholders("select [a]]?b], ? from t", Style::AtP), ("select [a]]?b], @p1 from t".to_string(), 1));
        // PostgreSQL block comments nest
        assert_eq!(rewrite_placeholders("/* a /* b */ ? */ select ?", Style::Dollar), ("/* a /* b */ ? */ select $1".to_string(), 1));
    }
    #[test] fn placeholders_backslash_and_escape() {
        // a backslash is an ordinary character in standard SQL strings (Windows paths)
        assert_eq!(rewrite_placeholders(r"select 'C:\' as p, ? as x", Style::AtP), (r"select 'C:\' as p, @p1 as x".to_string(), 1));
        assert_eq!(rewrite_placeholders(r"select 'C:\' as p, ? as x", Style::Dollar).1, 1);
        // ... but escapes in PostgreSQL's E'...' strings
        assert_eq!(rewrite_placeholders(r"select E'it\'s ?', ?", Style::Dollar), (r"select E'it\'s ?', $1".to_string(), 1));
        // ?? is a literal ? (PostgreSQL's jsonb operators)
        assert_eq!(rewrite_placeholders("select doc ?? 'a', ? from t", Style::Dollar), ("select doc ? 'a', $1 from t".to_string(), 1));
    }
    #[test] fn urls() {
        let u = parse_db_url("postgres://ana:p%40ss@db.local:5433/shop?sslmode=require").unwrap();
        assert_eq!((u.scheme.as_str(), u.user.as_str(), u.password.as_str(), u.host.as_str(), u.port, u.database.as_str()),
                   ("postgres", "ana", "p@ss", "db.local", Some(5433), "shop"));
        assert_eq!(u.options, vec![("sslmode".to_string(), "require".to_string())]);
        assert!(parse_db_url("nope").is_err());
        assert!(parse_db_url("postgres://h:99999/x").is_err());
        let v = parse_db_url("mysql://[::1]:3306/").unwrap();
        assert_eq!((v.host.as_str(), v.port), ("::1", Some(3306)));
        assert_eq!(parse_db_url("sqlite::memory:").unwrap().database, ":memory:");
        assert_eq!(parse_db_url("odbc:DSN=x;UID=u").unwrap().database, "DSN=x;UID=u");
        assert_eq!(redact("postgres://ana:secret@h/db"), "postgres://ana:***@h/db");
    }
}

// ---------------------------------------------------------------- SCRAM-SHA-256 (PostgreSQL, MongoDB)

/// (ClientProof, ServerSignature) for SCRAM-SHA-256 (RFC 5802 / 7677).
pub fn scram_client_proof(password: &str, salt: &[u8], iterations: u32, auth_message: &[u8]) -> (Vec<u8>, Vec<u8>) {
    use crate::stdcrypto::{pbkdf2, Digest, Hmac, Sha256};
    let salted = pbkdf2::<Sha256>(password.as_bytes(), salt, iterations, 32);
    let client_key = Hmac::<Sha256>::mac(&salted, b"Client Key");
    let stored = Sha256::hash(&client_key);
    let sig = Hmac::<Sha256>::mac(&stored, auth_message);
    let proof: Vec<u8> = client_key.iter().zip(&sig).map(|(a, b)| a ^ b).collect();
    let server_key = Hmac::<Sha256>::mac(&salted, b"Server Key");
    (proof, Hmac::<Sha256>::mac(&server_key, auth_message))
}

/// The SCRAM conversation, client side.
pub struct Scram { pub nonce: String, pub first_bare: String, pub server_sig: Vec<u8> }
impl Scram {
    pub fn start(user: &str) -> Scram {
        let nonce = b64(&crate::stdcrypto::random_bytes(18));
        let u = user.replace('=', "=3D").replace(',', "=2C");
        Scram { first_bare: format!("n={},r={}", u, nonce), nonce, server_sig: vec![] }
    }
    pub fn client_first(&self) -> String { format!("n,,{}", self.first_bare) }
    /// The client-final message for the server-first message.
    pub fn client_final(&mut self, password: &str, server_first: &str) -> Result<String, String> {
        let mut r = None; let mut s = None; let mut i = None;
        for part in server_first.split(',') {
            if let Some(v) = part.strip_prefix("r=") { r = Some(v); }
            if let Some(v) = part.strip_prefix("s=") { s = Some(v); }
            if let Some(v) = part.strip_prefix("i=") { i = v.parse::<u32>().ok(); }
        }
        let (r, s, i) = match (r, s, i) { (Some(r), Some(s), Some(i)) => (r, s, i), _ => return Err("the server's SCRAM message is malformed".into()) };
        if !r.starts_with(&self.nonce) { return Err("the server's SCRAM nonce doesn't match".into()); }
        if i == 0 || i > 10_000_000 { return Err("the server asked for an unreasonable SCRAM iteration count".into()); }
        let salt = crate::NBase64::decodeBytes(Str::from(s)).map_err(|_| "the server's SCRAM salt isn't Base64".to_string())?;
        let without_proof = format!("c=biws,r={}", r);
        let auth = format!("{},{},{}", self.first_bare, server_first, without_proof);
        let (proof, sig) = scram_client_proof(password, &salt, i, auth.as_bytes());
        self.server_sig = sig;
        Ok(format!("{},p={}", without_proof, b64(&proof)))
    }
    pub fn check_final(&self, server_final: &str) -> Result<(), String> {
        if let Some(e) = server_final.strip_prefix("e=") { return Err(format!("the server refused the login: {}", e)); }
        let v = server_final.split(',').find_map(|p| p.strip_prefix("v=")).ok_or("the server's last SCRAM message has no signature")?;
        if v != b64(&self.server_sig) { return Err("the server's SCRAM signature is wrong (it may not be the real server)".into()); }
        Ok(())
    }
}

#[cfg(test)]
mod scram_tests {
    use super::*;
    #[test] fn scram_rfc7677() {
        let salt = crate::NBase64::decodeBytes(Str::from("W22ZaJ0SNY7soEsUEjb6gQ==")).unwrap();
        let auth = b"n=user,r=rOprNGfwEbeRWgbNEkqO,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096,c=biws,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0";
        let (proof, sig) = scram_client_proof("pencil", &salt, 4096, auth);
        assert_eq!(b64(&proof), "dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ=");
        assert_eq!(b64(&sig), "6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4=");
    }
}

/// A made-up server for tests: it reads what the client sends first, answers with `reply`
/// all at once, and hangs up.
#[cfg(test)]
pub fn one_shot(reply: Vec<u8>) -> u16 {
    use std::io::{Read, Write};
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        if let Ok((mut s, _)) = l.accept() {
            let _ = s.set_read_timeout(Some(Duration::from_millis(100)));
            let mut b = [0u8; 4096];
            let _ = s.read(&mut b);
            let _ = s.write_all(&reply);
            std::thread::sleep(Duration::from_millis(300));
        }
    });
    port
}

/// A made-up server that accepts and then says nothing, for timeout tests.
#[cfg(test)]
pub fn silent() -> u16 {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || { if let Ok((s, _)) = l.accept() { std::thread::sleep(Duration::from_secs(20)); drop(s); } });
    port
}

#[cfg(test)]
mod gap_tests {
    use super::*;
    #[test] fn plain_sqlite_paths() {
        let u = parse_db_url("data/app.db").unwrap();
        assert_eq!((u.scheme.as_str(), u.database.as_str()), ("sqlite", "data/app.db"));
        assert_eq!(parse_db_url(":memory:").unwrap().scheme, "sqlite");
        assert!(parse_db_url("nope").is_err());
    }
    #[test] fn connect_timeout_covers_the_login() {
        let started = Instant::now();
        let r = open_driver(&format!("postgres://u:p@127.0.0.1:{}/d?sslmode=disable&connectTimeout=1&timeout=30", silent()));
        assert!(r.is_err());
        assert!(started.elapsed() < Duration::from_secs(5), "took {:?}", started.elapsed());
    }
}
