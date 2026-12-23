//! std.db: MySQL and MariaDB, over their own wire protocol: caching_sha2_password (MySQL 8's
//! default, with the RSA exchange when there's no TLS) and mysql_native_password logins, TLS,
//! and parameters through server-side prepared statements (the binary protocol).
use crate::stdsql::*;
use crate::{NJson, J};

const LONG_PASSWORD: u32 = 1;
const FOUND_ROWS: u32 = 2;
const LONG_FLAG: u32 = 4;
const CONNECT_WITH_DB: u32 = 8;
const PROTOCOL_41: u32 = 0x200;
const SSL: u32 = 0x800;
const TRANSACTIONS: u32 = 0x2000;
const SECURE_CONNECTION: u32 = 0x8000;
const MULTI_STATEMENTS: u32 = 0x10000;
const MULTI_RESULTS: u32 = 0x20000;
const PS_MULTI_RESULTS: u32 = 0x40000;
const PLUGIN_AUTH: u32 = 0x80000;
const PLUGIN_AUTH_LENENC: u32 = 0x200000;
const MORE_RESULTS: u16 = 0x08;
const UTF8MB4: u8 = 45;      // utf8mb4_general_ci: MySQL and MariaDB both have it
const BINARY: u16 = 63;

/// SHA1(password) XOR SHA1(scramble + SHA1(SHA1(password)))
pub fn native_password(pw: &str, scramble: &[u8]) -> Vec<u8> {
    use crate::stdcrypto::{Digest, Sha1};
    if pw.is_empty() { return vec![]; }
    let h1 = Sha1::hash(pw.as_bytes());
    let h2 = Sha1::hash(&h1);
    let mut m = scramble.to_vec();
    m.extend_from_slice(&h2);
    h1.iter().zip(Sha1::hash(&m)).map(|(a, b)| a ^ b).collect()
}

/// SHA256(password) XOR SHA256(SHA256(SHA256(password)) + scramble)
pub fn caching_sha2(pw: &str, scramble: &[u8]) -> Vec<u8> {
    use crate::stdcrypto::{Digest, Sha256};
    if pw.is_empty() { return vec![]; }
    let d1 = Sha256::hash(pw.as_bytes());
    let mut m = Sha256::hash(&d1);
    m.extend_from_slice(scramble);
    d1.iter().zip(Sha256::hash(&m)).map(|(a, b)| a ^ b).collect()
}

fn auth_response(plugin: &str, pw: &str, scramble: &[u8]) -> Result<Vec<u8>, String> {
    match plugin {
        "mysql_native_password" => Ok(native_password(pw, scramble)),
        "caching_sha2_password" => Ok(caching_sha2(pw, scramble)),
        "mysql_clear_password" => { let mut v = pw.as_bytes().to_vec(); v.push(0); Ok(v) }
        p => Err(format!("mysql: the server wants the login method '{}', which Nova doesn't support", p)),
    }
}

/// A checked reader over one packet.
pub struct Rd<'a> { b: &'a [u8], i: usize }
impl<'a> Rd<'a> {
    pub fn new(b: &'a [u8]) -> Rd<'a> { Rd { b, i: 0 } }
    fn bad() -> String { "mysql: the server sent a malformed packet".into() }
    pub fn u8(&mut self) -> Result<u8, String> { let v = *self.b.get(self.i).ok_or_else(Self::bad)?; self.i += 1; Ok(v) }
    pub fn take(&mut self, n: usize) -> Result<&'a [u8], String> {
        let end = self.i.checked_add(n).filter(|e| *e <= self.b.len()).ok_or_else(Self::bad)?;
        let s = &self.b[self.i..end];
        self.i = end;
        Ok(s)
    }
    pub fn uint(&mut self, n: usize) -> Result<u64, String> {
        Ok(self.take(n)?.iter().rev().fold(0u64, |a, b| a << 8 | *b as u64))
    }
    pub fn lenenc(&mut self) -> Result<Option<u64>, String> {
        Ok(match self.u8()? {
            0xfb => None,
            0xfc => Some(self.uint(2)?),
            0xfd => Some(self.uint(3)?),
            0xfe => Some(self.uint(8)?),
            0xff => return Err(Self::bad()),
            n => Some(n as u64),
        })
    }
    pub fn lenenc_bytes(&mut self) -> Result<Option<&'a [u8]>, String> {
        match self.lenenc()? { None => Ok(None), Some(n) => Ok(Some(self.take(usize::try_from(n).map_err(|_| Self::bad())?)?)) }
    }
    pub fn lenenc_str(&mut self) -> Result<String, String> {
        Ok(String::from_utf8_lossy(self.lenenc_bytes()?.unwrap_or(b"")).into_owned())
    }
    pub fn cstr(&mut self) -> Result<String, String> {
        let rest = &self.b[self.i..];
        let n = rest.iter().position(|c| *c == 0).unwrap_or(rest.len());
        self.i += (n + 1).min(rest.len());
        Ok(String::from_utf8_lossy(&rest[..n]).into_owned())
    }
    pub fn rest(&self) -> &'a [u8] { &self.b[self.i..] }
}

fn put_lenenc(out: &mut Vec<u8>, n: u64) {
    if n < 251 { out.push(n as u8); }
    else if n < 1 << 16 { out.push(0xfc); out.extend_from_slice(&(n as u16).to_le_bytes()); }
    else if n < 1 << 24 { out.push(0xfd); out.extend_from_slice(&(n as u32).to_le_bytes()[..3]); }
    else { out.push(0xfe); out.extend_from_slice(&n.to_le_bytes()); }
}

/// "mysql: message (code)" from an ERR packet.
pub fn err_text(p: &[u8]) -> String {
    let mut r = Rd::new(p);
    let _ = r.u8();
    let code = r.uint(2).unwrap_or(0);
    let mut rest = r.rest();
    if rest.first() == Some(&b'#') && rest.len() >= 6 { rest = &rest[6..]; }
    format!("mysql: {} ({})", String::from_utf8_lossy(rest), code)
}

#[derive(Clone)]
pub struct Col { pub name: String, pub charset: u16, pub length: u32, pub ty: u8, pub flags: u16 }

pub fn parse_col(p: &[u8]) -> Result<Col, String> {
    let mut r = Rd::new(p);
    for _ in 0..4 { r.lenenc_bytes()?; }        // catalog, schema, table, org_table
    let name = r.lenenc_str()?;
    r.lenenc_bytes()?;                          // org_name
    r.lenenc()?;
    let charset = r.uint(2)? as u16;
    let length = r.uint(4)? as u32;
    let ty = r.u8()?;
    let flags = r.uint(2)? as u16;
    Ok(Col { name, charset, length, ty, flags })
}

fn two(n: u64) -> String { format!("{:02}", n) }

/// One value of a binary-protocol row.
pub fn binary_value(r: &mut Rd, c: &Col) -> Result<NJson, String> {
    let unsigned = c.flags & 0x20 != 0;
    Ok(match c.ty {
        0x01 => {
            let v = r.u8()?;
            if c.length == 1 { NJson::ofBool(v != 0) } else if unsigned { NJson::ofInt(v as i64) } else { NJson::ofInt(v as i8 as i64) }
        }
        0x02 | 0x0d => { let v = r.uint(2)?; NJson::ofInt(if unsigned || c.ty == 0x0d { v as i64 } else { v as u16 as i16 as i64 }) }
        0x03 | 0x09 => { let v = r.uint(4)?; NJson::ofInt(if unsigned { v as i64 } else { v as u32 as i32 as i64 }) }
        0x08 => {
            let v = r.uint(8)?;
            if unsigned && v > i64::MAX as u64 { jstr(v.to_string()) } else { NJson::ofInt(v as i64) }
        }
        0x04 => { let v = f32::from_bits(r.uint(4)? as u32) as f64; if v.is_finite() { NJson::ofFloat(v) } else { jstr(v.to_string()) } }
        0x05 => { let v = f64::from_bits(r.uint(8)?); if v.is_finite() { NJson::ofFloat(v) } else { jstr(v.to_string()) } }
        0x06 => NJson::null(),
        0x0a | 0x07 | 0x0c | 0x11 | 0x12 => {
            let n = r.u8()? as usize;
            let d = r.take(n)?;
            let mut q = Rd::new(d);
            let (y, mo, da) = if n >= 4 { (q.uint(2)?, q.u8()? as u64, q.u8()? as u64) } else { (0, 0, 0) };
            let date = format!("{:04}-{}-{}", y, two(mo), two(da));
            if c.ty == 0x0a { jstr(date) } else {
                let (h, mi, s) = if n >= 7 { (q.u8()? as u64, q.u8()? as u64, q.u8()? as u64) } else { (0, 0, 0) };
                let us = if n >= 11 { q.uint(4)? } else { 0 };
                let frac = if us > 0 { format!(".{:06}", us).trim_end_matches('0').to_string() } else { String::new() };
                jstr(format!("{}T{}:{}:{}{}", date, two(h), two(mi), two(s), frac))
            }
        }
        0x0b | 0x13 => {
            let n = r.u8()? as usize;
            let d = r.take(n)?;
            let mut q = Rd::new(d);
            if n == 0 { jstr("00:00:00") } else {
                let neg = q.u8()? != 0;
                let days = q.uint(4)?;
                let (h, mi, s) = (q.u8()? as u64 + days * 24, q.u8()? as u64, q.u8()? as u64);
                let us = if n >= 12 { q.uint(4)? } else { 0 };
                let frac = if us > 0 { format!(".{:06}", us).trim_end_matches('0').to_string() } else { String::new() };
                jstr(format!("{}{}:{}:{}{}", if neg { "-" } else { "" }, two(h), two(mi), two(s), frac))
            }
        }
        _ => {
            let b = r.lenenc_bytes()?.unwrap_or(b"");
            text_value(c, b)
        }
    })
}

/// "07:08:09.500" -> "07:08:09.5", "07:08:09.000" -> "07:08:09" (as the binary protocol gives them).
fn trim_fraction(t: &str) -> String {
    match t.rfind('.') {
        Some(i) if t[i + 1..].bytes().all(|b| b.is_ascii_digit()) => {
            let f = t[i + 1..].trim_end_matches('0');
            if f.is_empty() { t[..i].to_string() } else { format!("{}.{}", &t[..i], f) }
        }
        _ => t.to_string(),
    }
}

/// A value as text (the text protocol, and strings in the binary one), by column type.
pub fn text_value(c: &Col, b: &[u8]) -> NJson {
    let binary = c.charset == BINARY && !matches!(c.ty, 0x00 | 0xf6 | 0x01 | 0x02 | 0x03 | 0x08 | 0x09 | 0x0d | 0x04 | 0x05 | 0x07 | 0x0a | 0x0b | 0x0c | 0xf5);
    if binary || c.ty == 0x10 { return jstr(b64(b)); }
    let t = String::from_utf8_lossy(b);
    match c.ty {
        0xf5 => NJson::parse(crate::Str::from(t.as_ref())).unwrap_or_else(|_| jstr(t.as_ref())),
        0x01 if c.length == 1 => NJson::ofBool(t != "0"),
        0x01 | 0x02 | 0x03 | 0x08 | 0x09 | 0x0d => int_or_text(&t),
        0x04 | 0x05 => match t.parse::<f64>() { Ok(v) if v.is_finite() => NJson::ofFloat(v), _ => jstr(t.as_ref()) },
        0x07 | 0x0c | 0x11 | 0x12 => jstr(trim_fraction(&t.replacen(' ', "T", 1))),
        0x0b | 0x13 => jstr(trim_fraction(&t)),
        _ => jstr(t.as_ref()),
    }
}

pub struct My { link: Link, seq: u8, last_id: i64, broken: bool, tls: bool, status: u16 }

impl My {
    fn send(&mut self, payload: &[u8]) -> Result<(), String> {
        let mut out = Vec::with_capacity(payload.len() + 8);
        let mut chunks = payload.chunks(0xff_ffff).peekable();
        if payload.is_empty() { out.extend_from_slice(&[0, 0, 0, self.seq]); self.seq = self.seq.wrapping_add(1); }
        while let Some(c) = chunks.next() {
            out.extend_from_slice(&(c.len() as u32).to_le_bytes()[..3]);
            out.push(self.seq);
            self.seq = self.seq.wrapping_add(1);
            out.extend_from_slice(c);
            if chunks.peek().is_none() && c.len() == 0xff_ffff { out.extend_from_slice(&[0, 0, 0, self.seq]); self.seq = self.seq.wrapping_add(1); }
        }
        self.link.write_all(&out)
    }
    fn command(&mut self, payload: &[u8]) -> Result<(), String> {
        if self.broken { return Err("mysql: the connection was lost; open a new one".into()); }
        self.seq = 0;
        self.send(payload)
    }
    fn recv(&mut self) -> Result<Vec<u8>, String> {
        let mut out = vec![];
        loop {
            let h = self.link.read_exact(4)?;
            let len = h[0] as usize | (h[1] as usize) << 8 | (h[2] as usize) << 16;
            self.seq = h[3].wrapping_add(1);
            out.extend(self.link.read_exact(len)?);
            if len < 0xff_ffff { return Ok(out); }
            if out.len() > 1 << 30 { return Err("mysql: a packet from the server is too large".into()); }
        }
    }
    fn fail<T>(&mut self, e: String) -> Result<T, String> {
        if e.contains("closed the connection") || e.contains("didn't answer") || e.contains("malformed") { self.broken = true; }
        Err(e)
    }

    /// An OK packet: (affected rows, status); ERR becomes Err.
    fn ok_packet(&mut self, p: &[u8]) -> Result<(i64, u16), String> {
        if p.first() == Some(&0xff) { return Err(err_text(p)); }
        let mut r = Rd::new(p);
        r.u8()?;
        let affected = r.lenenc()?.unwrap_or(0) as i64;
        let id = r.lenenc()?.unwrap_or(0);
        if id != 0 { self.last_id = id as i64; }
        let status = r.uint(2)? as u16;
        self.status = status;
        Ok((affected, status))
    }

    fn read_cols(&mut self, n: usize) -> Result<Vec<Col>, String> {
        let mut cols = Vec::with_capacity(n.min(4096));
        for _ in 0..n { let p = self.recv()?; cols.push(parse_col(&p)?); }
        let eof = self.recv()?;
        if eof.first() != Some(&0xfe) { return Err("mysql: the server sent a malformed result (no end to the column list)".into()); }
        Ok(cols)
    }

    /// The rest of a result set after its column count: rows and the status after it.
    fn read_rows(&mut self, cols: &[Col], binary: bool, keep: bool) -> Result<(Vec<NJson>, u16), String> {
        let mut rows = vec![];
        loop {
            let p = self.recv()?;
            match p.first() {
                Some(0xfe) if p.len() < 9 => {
                    let mut r = Rd::new(&p);
                    r.u8()?; r.uint(2)?;
                    let st = r.uint(2).unwrap_or(0) as u16;
                    self.status = st;
                    return Ok((rows, st));
                }
                Some(0xff) => return Err(err_text(&p)),
                _ => {}
            }
            if !keep { continue; }
            let mut r = Rd::new(&p);
            let mut o = Vec::with_capacity(cols.len());
            if binary {
                r.u8()?;
                let bitmap = r.take((cols.len() + 9) / 8)?.to_vec();
                for (i, c) in cols.iter().enumerate() {
                    let null = bitmap[(i + 2) / 8] & (1 << ((i + 2) % 8)) != 0;
                    o.push((c.name.clone(), if null { NJson::null() } else { binary_value(&mut r, c)? }));
                }
            } else {
                for c in cols {
                    let v = match r.lenenc_bytes()? { None => NJson::null(), Some(b) => text_value(c, b) };
                    o.push((c.name.clone(), v));
                }
            }
            rows.push(obj(o));
        }
    }

    /// A text query (no parameters): every result set is read; the last one's rows are kept.
    fn text_query(&mut self, sql: &str) -> Result<(Vec<NJson>, i64), String> {
        let mut p = vec![0x03];
        p.extend_from_slice(sql.as_bytes());
        self.command(&p)?;
        let mut first_err = None;
        let (mut rows, mut count) = (vec![], 0);
        loop {
            let p = self.recv()?;
            let status = match p.first() {
                Some(0x00) => { let (n, st) = self.ok_packet(&p)?; count = n; st }
                Some(0xff) => { first_err.get_or_insert(err_text(&p)); 0 }
                Some(0xfb) => {
                    // LOAD DATA LOCAL: answer "no file" (an empty packet) and read the server's reply
                    self.send(&[])?;
                    let _ = self.recv()?;
                    first_err.get_or_insert("mysql: the server asked to read a local file, which Nova doesn't allow".into());
                    0
                }
                _ => {
                    let n = Rd::new(&p).lenenc()?.unwrap_or(0) as usize;
                    let cols = self.read_cols(n)?;
                    let (r, st) = self.read_rows(&cols, false, true)?;
                    rows = r;
                    st
                }
            };
            if status & MORE_RESULTS == 0 { break; }
        }
        match first_err { Some(e) => Err(e), None => Ok((rows, count)) }
    }

    fn prepared(&mut self, sql: &str, params: &[NJson], keep: bool) -> Result<(Vec<NJson>, i64), String> {
        let mut p = vec![0x16];
        p.extend_from_slice(sql.as_bytes());
        self.command(&p)?;
        let r = self.recv()?;
        if r.first() == Some(&0xff) { return Err(err_text(&r)); }
        let mut rd = Rd::new(&r);
        rd.u8()?;
        let id = rd.uint(4)? as u32;
        let ncols = rd.uint(2)? as usize;
        let nparams = rd.uint(2)? as usize;
        if nparams > 0 { self.read_cols(nparams)?; }
        if ncols > 0 { self.read_cols(ncols)?; }
        let result = (|| {
            check_count(nparams, params.len())?;
            let mut ex = vec![0x17];
            ex.extend_from_slice(&id.to_le_bytes());
            ex.push(0);
            ex.extend_from_slice(&1u32.to_le_bytes());
            if nparams > 0 {
                let mut bitmap = vec![0u8; (nparams + 7) / 8];
                let mut types = vec![];
                let mut values = vec![];
                for (i, v) in params.iter().enumerate() {
                    match &*v.0 {
                        J::Null => { bitmap[i / 8] |= 1 << (i % 8); types.extend_from_slice(&[0x06, 0]); }
                        J::Int(n) => { types.extend_from_slice(&[0x08, 0]); values.extend_from_slice(&n.to_le_bytes()); }
                        J::Float(f) => { types.extend_from_slice(&[0x05, 0]); values.extend_from_slice(&f.to_le_bytes()); }
                        J::Bool(b) => { types.extend_from_slice(&[0x01, 0]); values.push(*b as u8); }
                        _ => {
                            let t = param_text(v).unwrap_or_default();
                            types.extend_from_slice(&[0xfe, 0]);
                            put_lenenc(&mut values, t.len() as u64);
                            values.extend_from_slice(t.as_bytes());
                        }
                    }
                }
                ex.extend(bitmap);
                ex.push(1);
                ex.extend(types);
                ex.extend(values);
            }
            self.command(&ex)?;
            let mut rows = vec![];
            let mut count = 0;
            let mut first_err = None;
            loop {
                let p = self.recv()?;
                let status = match p.first() {
                    Some(0x00) => { let (n, st) = self.ok_packet(&p)?; count = n; st }
                    Some(0xff) => { first_err.get_or_insert(err_text(&p)); 0 }
                    _ => {
                        let n = Rd::new(&p).lenenc()?.unwrap_or(0) as usize;
                        let cols = self.read_cols(n)?;
                        let (r, st) = self.read_rows(&cols, true, keep && rows.is_empty())?;
                        if rows.is_empty() { rows = r; }
                        st
                    }
                };
                if status & MORE_RESULTS == 0 { break; }
            }
            match first_err { Some(e) => Err(e), None => Ok((rows, count)) }
        })();
        // close the statement (no answer comes back)
        let mut close = vec![0x19];
        close.extend_from_slice(&id.to_le_bytes());
        if self.command(&close).is_err() { self.broken = true; }
        result
    }

    fn login(&mut self, u: &DbUrl, mode: TlsMode, host: &str) -> Result<(), String> {
        let allow_key = matches!(u.opt("allowPublicKeyRetrieval").map(|v| v.to_ascii_lowercase()).as_deref(), Some("true" | "1" | "yes"));
        let hs = self.recv()?;
        if hs.first() == Some(&0xff) { return Err(err_text(&hs)); }
        let mut r = Rd::new(&hs);
        if r.u8()? != 10 { return Err("mysql: the server speaks an old protocol version Nova doesn't support".into()); }
        let version = r.cstr()?;
        r.uint(4)?;
        let mut scramble = r.take(8)?.to_vec();
        r.u8()?;
        let mut caps = r.uint(2)? as u32;
        let mut plugin = "mysql_native_password".to_string();
        if !r.rest().is_empty() {
            r.u8()?; r.uint(2)?;
            caps |= (r.uint(2)? as u32) << 16;
            let alen = r.u8()? as usize;
            r.take(10)?;
            if caps & SECURE_CONNECTION != 0 {
                let n = alen.saturating_sub(8).max(13);
                let part = r.take(n.min(r.rest().len()))?;
                scramble.extend_from_slice(part.strip_suffix(&[0]).unwrap_or(part));
            }
            if caps & PLUGIN_AUTH != 0 { plugin = r.cstr()?; }
        }
        if caps & PROTOCOL_41 == 0 { return Err(format!("mysql: the server ({}) is too old (it needs protocol 4.1)", version)); }
        let mut mine = LONG_PASSWORD | FOUND_ROWS | LONG_FLAG | PROTOCOL_41 | TRANSACTIONS | SECURE_CONNECTION
            | MULTI_STATEMENTS | MULTI_RESULTS | PS_MULTI_RESULTS | PLUGIN_AUTH | PLUGIN_AUTH_LENENC;
        if !u.database.is_empty() { mine |= CONNECT_WITH_DB; }
        mine &= caps | SSL;
        let head = |c: u32| { let mut v = c.to_le_bytes().to_vec(); v.extend_from_slice(&(16u32 << 20).to_le_bytes()); v.push(UTF8MB4); v.extend_from_slice(&[0; 23]); v };
        if mode != TlsMode::Disable {
            if caps & SSL != 0 {
                self.send(&head(mine | SSL))?;
                self.link.start_tls(host, &u.tls_options(mode)?)?;
                self.tls = true;
                mine |= SSL;
            } else if mode != TlsMode::Prefer {
                return Err("mysql: the server doesn't offer TLS, and the URL asks for it (sslmode)".into());
            }
        }
        let user = if u.user.is_empty() { "root" } else { &u.user };
        let mut p = head(mine);
        p.extend_from_slice(user.as_bytes()); p.push(0);
        // never the password itself in the first packet (the server's suggestion could be an impostor's)
        let resp = if plugin == "mysql_clear_password" { vec![] } else { auth_response(&plugin, &u.password, &scramble).unwrap_or_default() };
        if mine & PLUGIN_AUTH_LENENC != 0 { put_lenenc(&mut p, resp.len() as u64); } else { p.push(resp.len() as u8); }
        p.extend_from_slice(&resp);
        if mine & CONNECT_WITH_DB != 0 { p.extend_from_slice(u.database.as_bytes()); p.push(0); }
        if mine & PLUGIN_AUTH != 0 { p.extend_from_slice(plugin.as_bytes()); p.push(0); }
        self.send(&p)?;
        let mut rsa_asked = false;
        for _ in 0..8 {
            let p = self.recv()?;
            match p.first() {
                Some(0x00) => { self.ok_packet(&p)?; return Ok(()); }
                Some(0xff) => return Err(err_text(&p)),
                Some(0xfe) => {
                    // AuthSwitchRequest: another login method, with a new scramble
                    let mut r = Rd::new(&p);
                    r.u8()?;
                    plugin = r.cstr()?;
                    if plugin == "mysql_clear_password" && !self.tls {
                        return Err("mysql: the server asked for the password in clear text without TLS; Nova refuses (use sslmode=require)".into());
                    }
                    let s = r.rest();
                    scramble = s.strip_suffix(&[0]).unwrap_or(s).to_vec();
                    let resp = auth_response(&plugin, &u.password, &scramble)?;
                    self.send(&resp)?;
                }
                Some(0x01) => {
                    let more = &p[1..];
                    if plugin != "caching_sha2_password" { return Err("mysql: the server sent login data Nova didn't expect".into()); }
                    match more.first() {
                        Some(3) => {}                       // fast login worked; OK follows
                        Some(4) if self.tls => {
                            let mut v = u.password.as_bytes().to_vec(); v.push(0);
                            self.send(&v)?;
                        }
                        Some(4) if !allow_key => return Err("mysql: logging in without TLS needs the server's RSA key, which could come from an impostor; \
                            use TLS (sslmode=require), or add allowPublicKeyRetrieval=true to the URL to accept the risk".into()),
                        Some(4) => { self.send(&[2])?; rsa_asked = true; }
                        _ if rsa_asked => {
                            let pem = String::from_utf8_lossy(more);
                            let key = match crate::stdpk::parse_public(&pem).map_err(|e| format!("mysql: the server's public key: {}", e))? {
                                crate::stdpk::AnyPub::Rsa(k) => k,
                                _ => return Err("mysql: the server's public key isn't an RSA key".into()),
                            };
                            let mut v = u.password.as_bytes().to_vec(); v.push(0);
                            for (i, b) in v.iter_mut().enumerate() { *b ^= scramble[i % scramble.len().max(1)]; }
                            let c = key.encrypt_oaep_with::<crate::stdcrypto::Sha1>(&v).map_err(|e| format!("mysql: {}", e))?;
                            self.send(&c)?;
                        }
                        _ => return Err("mysql: the server sent login data Nova didn't expect".into()),
                    }
                }
                _ => return Err("mysql: the server's answer to the login isn't MySQL's".into()),
            }
        }
        Err("mysql: the login didn't finish".into())
    }
}

pub fn connect_mysql(u: &DbUrl) -> Result<Box<dyn SqlDriver>, String> {
    let mode = u.tls_mode()?;
    let host = u.host_or_local().to_string();
    let link = Link::connect("mysql", &host, u.port.unwrap_or(3306), u)?;
    let mut my = My { link, seq: 0, last_id: 0, broken: false, tls: false, status: 0 };
    my.login(u, mode, &host).map_err(|e| if e.contains("(1045)") { format!("{} -- check the user name and password", e) } else { e })?;
    my.link.use_timeout(u.timeout());
    Ok(Box::new(my))
}

impl SqlDriver for My {
    // without parameters, the text protocol: some statements can't be prepared (error 1295)
    fn execute(&mut self, sql: &str, p: &[NJson]) -> Result<i64, String> {
        let r = if p.is_empty() && rewrite_placeholders(sql, Style::Question).1 == 0 { self.text_query(sql) } else { self.prepared(sql, p, false) };
        match r { Ok(r) => Ok(r.1), Err(e) => self.fail(e) }
    }
    fn query(&mut self, sql: &str, p: &[NJson]) -> Result<Vec<NJson>, String> {
        let r = if p.is_empty() && rewrite_placeholders(sql, Style::Question).1 == 0 { self.text_query(sql) } else { self.prepared(sql, p, true) };
        match r { Ok(r) => Ok(r.0), Err(e) => self.fail(e) }
    }
    fn script(&mut self, sql: &str) -> Result<(), String> {
        match self.text_query(sql) { Ok(_) => Ok(()), Err(e) => self.fail(e) }
    }
    fn last_insert_id(&mut self) -> i64 { self.last_id }
    fn begin(&mut self) -> Result<(), String> { self.script("START TRANSACTION") }
    fn commit(&mut self) -> Result<(), String> { self.script("COMMIT") }
    fn rollback(&mut self) -> Result<(), String> { self.script("ROLLBACK") }
    fn alive(&mut self) -> bool {
        if self.broken { return false; }
        let ok = self.command(&[0x0e]).and_then(|_| self.recv()).map(|p| p.first() == Some(&0)).unwrap_or(false);
        if !ok { self.broken = true; }
        ok
    }
    fn in_transaction(&mut self) -> bool { self.status & 1 != 0 }      // SERVER_STATUS_IN_TRANS
    fn kind(&self) -> &'static str { "mysql" }
}
impl Drop for My {
    fn drop(&mut self) { if !self.broken { let _ = self.command(&[0x01]); } self.link.close(); }
}

#[cfg(test)]
pub fn fuzz_values(data: &[u8]) {
    for ty in [0x01u8, 0x02, 0x03, 0x08, 0x04, 0x05, 0x0a, 0x0c, 0x0b, 0xf6, 0xfd, 0xfc, 0xf5, 0x10] {
        for (charset, flags, length) in [(45u16, 0u16, 11u32), (63, 0x20, 1)] {
            let c = Col { name: "x".into(), charset, length, ty, flags };
            let _ = binary_value(&mut Rd::new(data), &c);
            let _ = text_value(&c, data);
        }
    }
    let _ = parse_col(data);
    let _ = err_text(data);
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test] fn mysql_scrambles() {
        let s = b"\x3d\x4c\x4c\x30\x7a\x4e\x2c\x1c\x23\x4b\x58\x3e\x0f\x27\x6b\x3a\x52\x1d\x6b\x6b";
        let hex = |b: &[u8]| b.iter().map(|x| format!("{:02x}", x)).collect::<String>();
        assert_eq!(hex(&native_password("secret", s)), "c2ee8cea1448fe8a357accacda59a0468800af23");
        assert_eq!(hex(&caching_sha2("secret", s)), "1a456e10ae05a26190d21f01ec111e488003b72a8ed4eda03e9d1ba45620973d");
        assert!(native_password("", s).is_empty());
    }
    #[test] fn mysql_values() {
        let c = |ty, charset, flags, length| Col { name: "c".into(), charset, length, ty, flags };
        assert_eq!(binary_value(&mut Rd::new(&u64::MAX.to_le_bytes()), &c(0x08, 63, 0x20, 20)).unwrap(), jstr("18446744073709551615"));
        assert_eq!(binary_value(&mut Rd::new(&(-5i64).to_le_bytes()), &c(0x08, 63, 0, 20)).unwrap(), NJson::ofInt(-5));
        assert_eq!(binary_value(&mut Rd::new(&[1]), &c(0x01, 63, 0, 1)).unwrap(), NJson::ofBool(true));
        assert_eq!(binary_value(&mut Rd::new(&[11, 0xe8, 7, 5, 6, 7, 8, 9, 0x20, 0xa1, 7, 0]), &c(0x0c, 63, 0, 26)).unwrap(),
                   jstr("2024-05-06T07:08:09.5"));
        assert_eq!(binary_value(&mut Rd::new(&[4, 0xe8, 7, 5, 6]), &c(0x0a, 63, 0, 10)).unwrap(), jstr("2024-05-06"));
        assert_eq!(binary_value(&mut Rd::new(&[3, 1, 2, 255]), &c(0xfc, 63, 0x80, 65535)).unwrap(), jstr("AQL/"));
        assert_eq!(binary_value(&mut Rd::new(b"\x0512.50"), &c(0xf6, 63, 0, 10)).unwrap(), jstr("12.50"));
        assert_eq!(text_value(&c(0xfd, 45, 0, 100), "سلام".as_bytes()), jstr("سلام"));
        // the text protocol writes the same times as the binary one
        assert_eq!(text_value(&c(0x0c, 63, 0, 23), b"2024-05-06 07:08:09.500"), jstr("2024-05-06T07:08:09.5"));
        assert_eq!(text_value(&c(0x0c, 63, 0, 23), b"2024-05-06 07:08:09.000"), jstr("2024-05-06T07:08:09"));
        assert_eq!(text_value(&c(0x0b, 63, 0, 14), b"10:00:00.250"), jstr("10:00:00.25"));
        assert_eq!(err_text(b"\xff\x15\x04#28000Access denied"), "mysql: Access denied (1045)");
        assert!(Rd::new(&[0xfe, 1]).lenenc().is_err());
    }
}

#[cfg(test)]
mod login_tests {
    use super::*;
    fn pkt(seq: u8, body: &[u8]) -> Vec<u8> { let mut m = (body.len() as u32).to_le_bytes()[..3].to_vec(); m.push(seq); m.extend_from_slice(body); m }
    fn handshake() -> Vec<u8> {
        let mut hs = vec![10];
        hs.extend_from_slice(b"8.4.0\0");
        hs.extend_from_slice(&7u32.to_le_bytes());
        hs.extend_from_slice(b"abcdefgh\0");
        hs.extend_from_slice(&0xf7ffu16.to_le_bytes()); hs.push(45); hs.extend_from_slice(&2u16.to_le_bytes());
        hs.extend_from_slice(&0x81ffu16.to_le_bytes()); hs.push(21); hs.extend_from_slice(&[0; 10]);
        hs.extend_from_slice(b"ijklmnopqrst\0caching_sha2_password\0");
        pkt(0, &hs)
    }
    fn login(reply: Vec<u8>, extra: &str) -> String {
        let port = one_shot(reply);
        match connect_mysql(&parse_db_url(&format!("mysql://u:p@127.0.0.1:{}/d?sslmode=disable&timeout=2{}", port, extra)).unwrap()) {
            Ok(_) => "logged in".into(),
            Err(e) => e,
        }
    }
    #[test] fn mysql_no_clear_text_password_without_tls() {
        let mut r = handshake();
        r.extend(pkt(2, b"\xfemysql_clear_password\0"));
        let e = login(r, "");
        assert!(e.contains("clear text"), "{}", e);
    }
    #[test] fn mysql_no_public_key_fetch_unless_allowed() {
        let mut r = handshake();
        r.extend(pkt(2, b"\x01\x04"));
        let e = login(r, "");
        assert!(e.contains("allowPublicKeyRetrieval"), "{}", e);
    }
}

#[cfg(test)]
mod malformed_tests {
    use super::*;
    use super::login_tests_support::*;
    #[test] fn mysql_missing_column_end_retires_the_connection() {
        let mut r = handshake();
        r.extend(pkt(2, &[0, 0, 0, 2, 0, 0, 0]));
        r.extend(pkt(1, &[1]));                              // one column...
        r.extend(pkt(2, &col("a")));
        r.extend(pkt(3, &[0, 1, 2]));                       // ...and no end-of-columns marker
        let port = one_shot(r);
        let mut c = connect_mysql(&parse_db_url(&format!("mysql://u:p@127.0.0.1:{}/d?sslmode=disable&timeout=2", port)).unwrap()).unwrap();
        assert!(c.script("select 1").is_err());
        let next = c.script("select 1").err().unwrap();
        assert!(next.contains("connection was lost"), "{}", next);
    }
    #[test] fn mysql_local_infile_refused_and_stays_in_step() {
        let mut r = handshake();
        r.extend(pkt(2, &[0, 0, 0, 2, 0, 0, 0]));
        r.extend(pkt(1, b"\xfb/etc/passwd"));               // the server asks for a local file
        r.extend(pkt(3, b"\xff\x15\x04#HY000no file"));     // its answer to the empty "no file" packet
        r.extend(pkt(1, &[0, 0, 0, 2, 0, 0, 0]));           // the next command's OK
        let port = one_shot(r);
        let mut c = connect_mysql(&parse_db_url(&format!("mysql://u:p@127.0.0.1:{}/d?sslmode=disable&timeout=2", port)).unwrap()).unwrap();
        let e = c.script("load data local infile '/etc/passwd' into table t").err().unwrap();
        assert!(e.contains("local file"), "{}", e);
        assert!(c.script("do 1").is_ok());
    }
}

#[cfg(test)]
pub mod login_tests_support {
    pub fn pkt(seq: u8, body: &[u8]) -> Vec<u8> { let mut m = (body.len() as u32).to_le_bytes()[..3].to_vec(); m.push(seq); m.extend_from_slice(body); m }
    pub fn handshake() -> Vec<u8> {
        let mut hs = vec![10];
        hs.extend_from_slice(b"8.4.0\0");
        hs.extend_from_slice(&7u32.to_le_bytes());
        hs.extend_from_slice(b"abcdefgh\0");
        hs.extend_from_slice(&0xf7ffu16.to_le_bytes()); hs.push(45); hs.extend_from_slice(&2u16.to_le_bytes());
        hs.extend_from_slice(&0x81ffu16.to_le_bytes()); hs.push(21); hs.extend_from_slice(&[0; 10]);
        hs.extend_from_slice(b"ijklmnopqrst\0mysql_native_password\0");
        pkt(0, &hs)
    }
    pub fn col(name: &str) -> Vec<u8> {
        let mut c = vec![];
        for s in ["def", "db", "t", "t", name, name] { c.push(s.len() as u8); c.extend_from_slice(s.as_bytes()); }
        c.push(0x0c); c.extend_from_slice(&45u16.to_le_bytes()); c.extend_from_slice(&10u32.to_le_bytes()); c.push(0xfd); c.extend_from_slice(&[0, 0, 0, 0, 0]);
        c
    }
}

#[cfg(test)]
mod text_protocol_tests {
    use super::*;
    use super::login_tests_support::*;
    #[test] fn mysql_execute_without_parameters_uses_the_text_protocol() {
        let mut r = handshake();
        r.extend(pkt(2, &[0, 0, 0, 2, 0, 0, 0]));
        r.extend(pkt(1, &[0, 3, 0, 2, 0, 0, 0]));           // OK: 3 rows changed (a COM_QUERY answer)
        let port = one_shot(r);
        let mut c = connect_mysql(&parse_db_url(&format!("mysql://u:p@127.0.0.1:{}/d?sslmode=disable&timeout=2", port)).unwrap()).unwrap();
        assert_eq!(c.execute("update t set a = 1", &[]), Ok(3));
    }
}
