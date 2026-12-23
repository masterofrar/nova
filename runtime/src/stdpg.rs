//! std.db: PostgreSQL, over its own wire protocol (version 3): password, MD5 and SCRAM-SHA-256
//! logins, TLS, and parameters through the extended query protocol (sent as text).
use crate::stdsql::*;
use crate::{NJson, J};

pub struct Pg { link: Link, url: DbUrl, broken: bool, status: u8, tag: String }

/// md5(md5(password + user) + salt), the way PostgreSQL's MD5 login wants it.
pub fn pg_md5(password: &str, user: &str, salt: &[u8]) -> String {
    use crate::stdcrypto::{Digest, Md5};
    let hex = |b: &[u8]| b.iter().map(|x| format!("{:02x}", x)).collect::<String>();
    let inner = hex(&Md5::hash(format!("{}{}", password, user).as_bytes()));
    let mut v = inner.into_bytes();
    v.extend_from_slice(salt);
    format!("md5{}", hex(&Md5::hash(&v)))
}

fn msg(kind: u8, body: &[u8]) -> Vec<u8> {
    let mut m = Vec::with_capacity(body.len() + 5);
    m.push(kind);
    m.extend_from_slice(&((body.len() + 4) as u32).to_be_bytes());
    m.extend_from_slice(body);
    m
}
fn cstr(out: &mut Vec<u8>, s: &str) { out.extend_from_slice(s.as_bytes()); out.push(0); }

/// A little reader over one message body; every read is checked, so bad server data is an error.
pub struct Rd<'a> { b: &'a [u8], i: usize }
impl<'a> Rd<'a> {
    pub fn new(b: &'a [u8]) -> Rd<'a> { Rd { b, i: 0 } }
    fn bad() -> String { "postgres: the server sent a malformed message".into() }
    pub fn u8(&mut self) -> Result<u8, String> { let v = *self.b.get(self.i).ok_or_else(Self::bad)?; self.i += 1; Ok(v) }
    pub fn i16(&mut self) -> Result<i16, String> { let s = self.take(2)?; Ok(i16::from_be_bytes([s[0], s[1]])) }
    pub fn i32(&mut self) -> Result<i32, String> { let s = self.take(4)?; Ok(i32::from_be_bytes([s[0], s[1], s[2], s[3]])) }
    pub fn take(&mut self, n: usize) -> Result<&'a [u8], String> {
        let end = self.i.checked_add(n).filter(|e| *e <= self.b.len()).ok_or_else(Self::bad)?;
        let s = &self.b[self.i..end];
        self.i = end;
        Ok(s)
    }
    pub fn cstr(&mut self) -> Result<String, String> {
        let rest = &self.b[self.i..];
        let n = rest.iter().position(|c| *c == 0).ok_or_else(Self::bad)?;
        self.i += n + 1;
        Ok(String::from_utf8_lossy(&rest[..n]).into_owned())
    }
    pub fn rest(&self) -> &'a [u8] { &self.b[self.i..] }
}

/// ErrorResponse fields as "postgres: message (code)".
pub fn error_text(body: &[u8]) -> String {
    let mut r = Rd::new(body);
    let (mut m, mut c, mut detail) = (String::new(), String::new(), String::new());
    while let Ok(t) = r.u8() {
        if t == 0 { break; }
        let Ok(v) = r.cstr() else { break };
        match t { b'M' => m = v, b'C' => c = v, b'D' => detail = v, _ => {} }
    }
    let mut s = format!("postgres: {}", if m.is_empty() { "unknown error" } else { &m });
    if !detail.is_empty() { s += &format!(": {}", detail); }
    if !c.is_empty() { s += &format!(" ({})", c); }
    s
}

pub struct Col { name: String, oid: i32 }

/// A text value from the server as Json, by its column type.
pub fn convert(oid: i32, text: &str) -> NJson {
    match oid {
        16 => NJson::ofBool(text == "t" || text == "true"),
        20 | 21 | 23 | 26 => int_or_text(text),
        700 | 701 => match text.parse::<f64>() { Ok(v) if v.is_finite() => NJson::ofFloat(v), _ => jstr(text) },
        17 => match text.strip_prefix("\\x").map(hex_bytes) { Some(Some(b)) => jstr(b64(&b)), _ => jstr(text) },
        114 | 3802 => NJson::parse(crate::Str::from(text)).unwrap_or_else(|_| jstr(text)),
        1114 | 1184 => jstr(iso_time(text)),
        _ => jstr(text),
    }
}

fn hex_bytes(h: &str) -> Option<Vec<u8>> {
    if h.len() % 2 != 0 { return None; }
    (0..h.len()).step_by(2).map(|i| u8::from_str_radix(h.get(i..i + 2)?, 16).ok()).collect()
}

/// "2024-05-06 07:08:09.5+03" -> "2024-05-06T07:08:09.5+03:00"
pub fn iso_time(t: &str) -> String {
    let mut s = t.replacen(' ', "T", 1);
    let tail = s.rfind(['+', '-']).filter(|i| *i > 10).map(|i| s[i..].to_string());
    if let Some(z) = tail { if z.len() == 3 { s.push_str(":00"); } }
    s
}

impl Pg {
    fn send(&mut self, data: &[u8]) -> Result<(), String> { self.link.write_all(data) }
    fn recv(&mut self) -> Result<(u8, Vec<u8>), String> {
        let h = self.link.read_exact(5)?;
        let len = u32::from_be_bytes([h[1], h[2], h[3], h[4]]) as usize;
        if !(4..=1 << 30).contains(&len) { return Err("postgres: the server sent a malformed message".into()); }
        let body = self.link.read_exact(len - 4)?;
        Ok((h[0], body))
    }

    fn login(&mut self) -> Result<(), String> {
        let u = self.url.clone();
        let user = if u.user.is_empty() { "postgres".to_string() } else { u.user.clone() };
        let mut body = vec![];
        body.extend_from_slice(&196608u32.to_be_bytes());
        cstr(&mut body, "user"); cstr(&mut body, &user);
        if !u.database.is_empty() { cstr(&mut body, "database"); cstr(&mut body, &u.database); }
        for (k, v) in [("client_encoding", "UTF8"), ("DateStyle", "ISO, YMD"), ("application_name", "nova")] { cstr(&mut body, k); cstr(&mut body, v); }
        body.push(0);
        let mut start = ((body.len() + 4) as u32).to_be_bytes().to_vec();
        start.extend_from_slice(&body);
        self.send(&start)?;
        let mut scram: Option<Scram> = None;
        let mut proven = false;      // the server showed it knows the password (SCRAM's last message)
        loop {
            let (t, b) = self.recv()?;
            match t {
                b'R' => {
                    let mut r = Rd::new(&b);
                    match r.i32()? {
                        0 => if scram.is_some() && !proven {
                            return Err("postgres: the server ended the SCRAM login without its signature, so it may not be the real server".into());
                        },
                        3 => { let mut p = vec![]; cstr(&mut p, &u.password); self.send(&msg(b'p', &p))?; }
                        5 => {
                            let salt = r.take(4)?.to_vec();
                            let mut p = vec![]; cstr(&mut p, &pg_md5(&u.password, &user, &salt));
                            self.send(&msg(b'p', &p))?;
                        }
                        10 => {
                            let mut mechs = vec![];
                            loop { let m = r.cstr()?; if m.is_empty() { break; } mechs.push(m); }
                            if !mechs.iter().any(|m| m == "SCRAM-SHA-256") {
                                return Err(format!("postgres: the server wants a login method Nova doesn't support ({})", mechs.join(", ")));
                            }
                            let s = Scram::start("");
                            let first = s.client_first();
                            let mut p = vec![]; cstr(&mut p, "SCRAM-SHA-256");
                            p.extend_from_slice(&(first.len() as u32).to_be_bytes());
                            p.extend_from_slice(first.as_bytes());
                            self.send(&msg(b'p', &p))?;
                            scram = Some(s);
                        }
                        11 => {
                            let s = scram.as_mut().ok_or("postgres: the server sent SCRAM data without a SCRAM login")?;
                            let fin = s.client_final(&u.password, &String::from_utf8_lossy(r.rest())).map_err(|e| format!("postgres: {}", e))?;
                            self.send(&msg(b'p', fin.as_bytes()))?;
                        }
                        12 => {
                            let s = scram.as_ref().ok_or("postgres: the server sent SCRAM data without a SCRAM login")?;
                            s.check_final(&String::from_utf8_lossy(r.rest())).map_err(|e| format!("postgres: {}", e))?;
                            proven = true;
                        }
                        n => return Err(format!("postgres: the server wants a login method Nova doesn't support (code {})", n)),
                    }
                }
                b'E' => return Err(error_text(&b)),
                b'Z' => { self.status = b.first().copied().unwrap_or(b'I'); return Ok(()); }
                _ => {}       // ParameterStatus, BackendKeyData, NoticeResponse
            }
        }
    }

    /// Read until ReadyForQuery; the first error, if any, is the result.
    fn drain(&mut self, mut err: Option<String>) -> Result<(), String> {
        loop {
            let (t, b) = self.recv()?;
            match t {
                b'E' => { if err.is_none() { err = Some(error_text(&b)); } }
                b'C' => self.tag = String::from_utf8_lossy(b.strip_suffix(&[0]).unwrap_or(&b)).into_owned(),
                b'Z' => {
                    self.status = b.first().copied().unwrap_or(b'I');
                    return match err { Some(e) => Err(e), None => Ok(()) };
                }
                _ => {}
            }
        }
    }

    /// Run one statement with parameters: (rows, affected count).
    fn run(&mut self, sql: &str, p: &[NJson], want_rows: bool) -> Result<(Vec<NJson>, i64), String> {
        if self.broken { return Err("postgres: the connection was lost; open a new one".into()); }
        let (text, n) = rewrite_placeholders(sql, Style::Dollar);
        check_count(n, p.len())?;
        let mut out = vec![];
        let mut parse = vec![]; cstr(&mut parse, ""); cstr(&mut parse, &text); parse.extend_from_slice(&0u16.to_be_bytes());
        out.extend(msg(b'P', &parse));
        let mut bind = vec![]; cstr(&mut bind, ""); cstr(&mut bind, "");
        bind.extend_from_slice(&0u16.to_be_bytes());
        bind.extend_from_slice(&(p.len() as u16).to_be_bytes());
        for v in p {
            match param_text(v) {
                None => bind.extend_from_slice(&(-1i32).to_be_bytes()),
                Some(t) => { bind.extend_from_slice(&(t.len() as u32).to_be_bytes()); bind.extend_from_slice(t.as_bytes()); }
            }
        }
        bind.extend_from_slice(&0u16.to_be_bytes());
        out.extend(msg(b'B', &bind));
        out.extend(msg(b'D', b"P\0"));
        out.extend(msg(b'E', &[0, 0, 0, 0, 0]));
        out.extend(msg(b'S', &[]));
        let r = self.send(&out).and_then(|_| self.read_results(want_rows));
        if r.as_ref().err().is_some_and(|e| e.contains("closed the connection") || e.contains("didn't answer") || e.contains("malformed")) {
            self.broken = true;
        }
        r
    }

    fn read_results(&mut self, want_rows: bool) -> Result<(Vec<NJson>, i64), String> {
        let mut cols: Vec<Col> = vec![];
        let mut rows = vec![];
        let mut count = 0i64;
        loop {
            let (t, b) = self.recv()?;
            match t {
                b'T' => {
                    let mut r = Rd::new(&b);
                    let n = r.i16()?.max(0) as usize;
                    cols.clear();
                    for _ in 0..n {
                        let name = r.cstr()?;
                        r.take(6)?;
                        let oid = r.i32()?;
                        r.take(8)?;
                        cols.push(Col { name, oid });
                    }
                }
                b'D' if want_rows => {
                    let mut r = Rd::new(&b);
                    let n = r.i16()?.max(0) as usize;
                    let mut o = Vec::with_capacity(n);
                    for i in 0..n {
                        let len = r.i32()?;
                        let c = cols.get(i).ok_or("postgres: the server sent a malformed row (more values than columns)")?;
                        let v = if len < 0 { NJson::null() } else { convert(c.oid, &String::from_utf8_lossy(r.take(len as usize)?)) };
                        o.push((c.name.clone(), v));
                    }
                    rows.push(obj(o));
                }
                b'C' => {
                    let tag = String::from_utf8_lossy(b.strip_suffix(&[0]).unwrap_or(&b)).into_owned();
                    count = tag.rsplit(' ').next().and_then(|n| n.parse().ok()).unwrap_or(0);
                }
                b'E' => { self.drain(Some(error_text(&b)))?; }
                b'Z' => { self.status = b.first().copied().unwrap_or(b'I'); return Ok((rows, count)); }
                _ => {}
            }
        }
    }

    fn simple(&mut self, sql: &str) -> Result<(), String> {
        if self.broken { return Err("postgres: the connection was lost; open a new one".into()); }
        let mut q = vec![]; cstr(&mut q, sql);
        self.send(&msg(b'Q', &q))?;
        self.drain(None)
    }
}

pub fn connect_pg(u: &DbUrl) -> Result<Box<dyn SqlDriver>, String> {
    let mode = u.tls_mode()?;
    let host = u.host_or_local().to_string();
    let mut link = Link::connect("postgres", &host, u.port.unwrap_or(5432), u)?;
    if mode != TlsMode::Disable {
        let mut req = 8u32.to_be_bytes().to_vec();
        req.extend_from_slice(&80877103u32.to_be_bytes());
        link.write_all(&req)?;
        match link.read_u8()? {
            b'S' => link.start_tls(&host, &u.tls_options(mode)?)?,
            b'N' if mode == TlsMode::Prefer => {}
            b'N' => return Err("postgres: the server doesn't offer TLS, and the URL asks for it (sslmode)".into()),
            _ => return Err("postgres: the server's answer to the TLS request isn't PostgreSQL's".into()),
        }
    }
    let mut pg = Pg { link, url: u.clone(), broken: false, status: b'I', tag: String::new() };
    pg.login().map_err(|e| if e.contains("28P01") || e.contains("password authentication failed") {
        format!("{} -- check the user name and password", e)
    } else { e })?;
    pg.link.use_timeout(u.timeout());
    Ok(Box::new(pg))
}

impl SqlDriver for Pg {
    fn execute(&mut self, sql: &str, p: &[NJson]) -> Result<i64, String> { Ok(self.run(sql, p, false)?.1) }
    fn query(&mut self, sql: &str, p: &[NJson]) -> Result<Vec<NJson>, String> { Ok(self.run(sql, p, true)?.0) }
    fn script(&mut self, sql: &str) -> Result<(), String> { self.simple(sql) }
    /// The value the last `serial`/identity insert took (lastval()); 0 when there was none.
    fn last_insert_id(&mut self) -> i64 {
        // lastval() fails when no sequence was used yet; inside a transaction a savepoint keeps that harmless
        let guard = self.status == b'T';
        if guard && self.simple("SAVEPOINT nova_lastval").is_err() { return 0; }
        let v = self.run("select lastval() as id", &[], true).ok()
            .and_then(|(rows, _)| rows.into_iter().next())
            .and_then(|r| match &*r.0 { J::Obj(o) => o.first().map(|(_, v)| v.clone()), _ => None })
            .and_then(|v| match &*v.0 { J::Int(n) => Some(*n), _ => None });
        if guard {
            if v.is_some() { let _ = self.simple("RELEASE SAVEPOINT nova_lastval"); } else { let _ = self.simple("ROLLBACK TO SAVEPOINT nova_lastval"); }
        }
        v.unwrap_or(0)
    }
    fn begin(&mut self) -> Result<(), String> { self.simple("BEGIN") }
    fn commit(&mut self) -> Result<(), String> {
        // PostgreSQL answers COMMIT of a transaction a failed statement aborted with "ROLLBACK"
        self.simple("COMMIT")?;
        if self.tag == "ROLLBACK" { return Err("postgres: the transaction was rolled back because a statement in it failed".into()); }
        Ok(())
    }
    fn rollback(&mut self) -> Result<(), String> { self.simple("ROLLBACK") }
    fn alive(&mut self) -> bool {
        if self.broken { return false; }
        let ok = self.send(&msg(b'S', &[])).and_then(|_| self.drain(None)).is_ok();
        if !ok { self.broken = true; }
        ok
    }
    fn in_transaction(&mut self) -> bool { self.status != b'I' }
    fn kind(&self) -> &'static str { "postgres" }
}
impl Drop for Pg {
    fn drop(&mut self) { if !self.broken { let _ = self.link.write_all(&msg(b'X', &[])); } self.link.close(); }
}

/// The fuzz tests feed made-up server bytes through the same parsers.
#[cfg(test)]
pub fn fuzz_messages(data: &[u8]) {
    let _ = error_text(data);
    let mut r = Rd::new(data);
    let _ = r.i16(); let _ = r.cstr(); let _ = r.i32(); let _ = r.take(data.len());
    for oid in [16, 17, 20, 23, 700, 701, 114, 1114, 1184, 1700, 25] { let _ = convert(oid, &String::from_utf8_lossy(data)); }
    let _ = iso_time(&String::from_utf8_lossy(data));
    let mut s = Scram::start("u");
    let _ = s.client_final("pw", &String::from_utf8_lossy(data));
    let _ = s.check_final(&String::from_utf8_lossy(data));
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test] fn pg_md5_password() {
        assert_eq!(pg_md5("secret", "ana", &[1, 2, 3, 4]), "md58f8b530763ed9afcdb2cb65189075c56");
    }
    #[test] fn pg_values() {
        assert_eq!(convert(23, "42"), NJson::ofInt(42));
        assert_eq!(convert(1700, "12345678901234567890123"), jstr("12345678901234567890123"));
        assert_eq!(convert(16, "t"), NJson::ofBool(true));
        assert_eq!(convert(17, "\\x0102ff"), jstr("AQL/"));
        assert_eq!(convert(1184, "2024-05-06 07:08:09.5+03"), jstr("2024-05-06T07:08:09.5+03:00"));
        assert_eq!(convert(1184, "2024-05-06 07:08:09+05:30"), jstr("2024-05-06T07:08:09+05:30"));
        assert!(matches!(&*convert(3802, "{\"a\": [1]}").0, J::Obj(_)));
        assert!(error_text(b"SERROR\0C28P01\0Mpassword authentication failed for user \"x\"\0\0").contains("(28P01)"));
    }
}

#[cfg(test)]
mod login_tests {
    use super::*;
    fn m(t: u8, body: &[u8]) -> Vec<u8> { msg(t, body) }
    #[test] fn pg_scram_needs_the_server_signature() {
        // the server starts SCRAM, then says "OK" without ever proving it knows the password
        let mut r = m(b'R', b"\x00\x00\x00\x0aSCRAM-SHA-256\x00\x00");
        r.extend(m(b'R', &[0, 0, 0, 0]));
        r.extend(m(b'Z', b"I"));
        let port = one_shot(r);
        let e = connect_pg(&parse_db_url(&format!("postgres://u:p@127.0.0.1:{}/d?sslmode=disable&timeout=2", port)).unwrap()).err().unwrap();
        assert!(e.contains("signature"), "{}", e);
    }
}

#[cfg(test)]
mod malformed_tests {
    use super::*;
    #[test] fn pg_malformed_row_retires_the_connection() {
        let mut r = msg(b'R', &[0, 0, 0, 0]);
        r.extend(msg(b'Z', b"I"));
        r.extend(msg(b'1', &[]));
        r.extend(msg(b'2', &[]));
        let mut desc = vec![0, 1];
        desc.extend_from_slice(b"a\0"); desc.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 23, 0, 4, 255, 255, 255, 255, 0, 0]);
        r.extend(msg(b'T', &desc));
        r.extend(msg(b'D', &[0, 2, 0, 0, 0, 1, b'1', 0, 0, 0, 1, b'2']));       // two values, one column
        r.extend(msg(b'C', b"SELECT 1\0"));
        r.extend(msg(b'Z', b"I"));
        let port = one_shot(r);
        let mut c = connect_pg(&parse_db_url(&format!("postgres://u:p@127.0.0.1:{}/d?sslmode=disable&timeout=2", port)).unwrap()).unwrap();
        assert!(c.query("select 1", &[]).is_err());
        let next = c.query("select 1", &[]).err().unwrap();
        assert!(next.contains("connection was lost"), "{}", next);
    }
}
