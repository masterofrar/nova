//! std.db: a MongoDB client: BSON, the OP_MSG wire protocol, SCRAM-SHA-256 logins, TLS, and the
//! everyday collection calls (insert, find with getMore, update, delete, count) plus any command.
//! Documents go in and come out as Json; BSON-only types use MongoDB's extended JSON forms
//! ({"$oid": ...}, {"$date": ...}, {"$binary": ...}, {"$numberDecimal": ...}).
use crate::stdsql::*;
use crate::{NJson, Show, Str, J};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};

// ---------------------------------------------------------------- dates

/// Milliseconds since 1970 as ISO-8601 UTC ("2024-05-06T07:08:09.500Z").
pub fn iso_from_millis(ms: i64) -> String {
    let days = ms.div_euclid(86_400_000);
    let rest = ms.rem_euclid(86_400_000);
    let z = days + 719468;
    let era = z.div_euclid(146097);
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + if m <= 2 { 1 } else { 0 };
    format!("{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}Z", y, m, d, rest / 3_600_000, rest / 60_000 % 60, rest / 1000 % 60, rest % 1000)
}

/// "2024-05-06T07:08:09.5Z" / "...+03:00" / "2024-05-06" as milliseconds since 1970.
pub fn millis_from_iso(s: &str) -> Option<i64> {
    let b = s.as_bytes();
    let num = |a: usize, n: usize| -> Option<i64> { s.get(a..a + n)?.parse::<i64>().ok() };
    if b.len() < 10 || b[4] != b'-' || b[7] != b'-' { return None; }
    let (y, mo, d) = (num(0, 4)?, num(5, 2)?, num(8, 2)?);
    if !(1..=12).contains(&mo) || !(1..=31).contains(&d) { return None; }
    let (yy, mm) = if mo <= 2 { (y - 1, mo + 9) } else { (y, mo - 3) };
    let era = yy.div_euclid(400);
    let yoe = yy - era * 400;
    let doy = (153 * mm + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146097 + doe - 719468;
    let mut ms = days * 86_400_000;
    if b.len() == 10 { return Some(ms); }
    if b[10] != b'T' && b[10] != b' ' { return None; }
    ms += num(11, 2)? * 3_600_000 + num(14, 2)? * 60_000 + num(17, 2)? * 1000;
    let mut i = 19;
    if b.get(i) == Some(&b'.') {
        i += 1;
        let start = i;
        while i < b.len() && b[i].is_ascii_digit() { i += 1; }
        let frac = &s[start..i];
        let f3 = format!("{:0<3}", &frac[..frac.len().min(3)]);
        ms += f3.parse::<i64>().ok()?;
    }
    match b.get(i) {
        None | Some(b'Z') => {}
        Some(b'+') | Some(b'-') => {
            let sign = if b[i] == b'+' { 1 } else { -1 };
            let off = num(i + 1, 2)? * 60 + if b.get(i + 3) == Some(&b':') { num(i + 4, 2)? } else { num(i + 3, 2).unwrap_or(0) };
            ms -= sign * off * 60_000;
        }
        _ => return None,
    }
    Some(ms)
}

// ---------------------------------------------------------------- BSON

fn hex(b: &[u8]) -> String { b.iter().map(|x| format!("{:02x}", x)).collect() }
fn unhex(h: &str) -> Option<Vec<u8>> {
    if h.len() % 2 != 0 { return None; }
    (0..h.len()).step_by(2).map(|i| u8::from_str_radix(h.get(i..i + 2)?, 16).ok()).collect()
}

/// A BSON document being written.
pub struct Doc(Vec<u8>);
impl Doc {
    pub fn new() -> Doc { Doc(vec![0, 0, 0, 0]) }
    fn key(&mut self, t: u8, k: &str) { self.0.push(t); self.0.extend_from_slice(k.replace('\0', "").as_bytes()); self.0.push(0); }
    pub fn str(mut self, k: &str, v: &str) -> Doc {
        self.key(2, k);
        self.0.extend_from_slice(&((v.len() + 1) as i32).to_le_bytes());
        self.0.extend_from_slice(v.as_bytes());
        self.0.push(0);
        self
    }
    pub fn i32(mut self, k: &str, v: i32) -> Doc { self.key(0x10, k); self.0.extend_from_slice(&v.to_le_bytes()); self }
    pub fn i64(mut self, k: &str, v: i64) -> Doc { self.key(0x12, k); self.0.extend_from_slice(&v.to_le_bytes()); self }
    pub fn bool(mut self, k: &str, v: bool) -> Doc { self.key(8, k); self.0.push(v as u8); self }
    pub fn bin(mut self, k: &str, v: &[u8]) -> Doc {
        self.key(5, k);
        self.0.extend_from_slice(&(v.len() as i32).to_le_bytes());
        self.0.push(0);
        self.0.extend_from_slice(v);
        self
    }
    pub fn doc(mut self, k: &str, d: Vec<u8>) -> Doc { self.key(3, k); self.0.extend(d); self }
    pub fn i64_arr(mut self, k: &str, items: &[i64]) -> Doc {
        self.key(4, k);
        let mut a = Doc::new();
        for (i, v) in items.iter().enumerate() { a = a.i64(&i.to_string(), *v); }
        self.0.extend(a.end());
        self
    }
    pub fn arr(mut self, k: &str, items: Vec<Vec<u8>>) -> Doc {
        self.key(4, k);
        let mut a = Doc::new();
        for (i, it) in items.into_iter().enumerate() { a = a.doc(&i.to_string(), it); }
        self.0.extend(a.end());
        self
    }
    pub fn json(mut self, k: &str, v: &NJson) -> Doc { put_json(&mut self, k, v, 0); self }
    pub fn end(mut self) -> Vec<u8> {
        self.0.push(0);
        let n = self.0.len() as i32;
        self.0[..4].copy_from_slice(&n.to_le_bytes());
        self.0
    }
}

fn put_json(d: &mut Doc, k: &str, v: &NJson, depth: usize) {
    match &*v.0 {
        J::Null => d.key(0x0a, k),
        J::Bool(b) => { d.key(8, k); d.0.push(*b as u8); }
        J::Int(n) => if let Ok(x) = i32::try_from(*n) { d.key(0x10, k); d.0.extend_from_slice(&x.to_le_bytes()); } else { d.key(0x12, k); d.0.extend_from_slice(&n.to_le_bytes()); },
        J::Float(f) => { d.key(1, k); d.0.extend_from_slice(&f.to_le_bytes()); }
        J::Str(s) => {
            d.key(2, k);
            d.0.extend_from_slice(&((s.len() + 1) as i32).to_le_bytes());
            d.0.extend_from_slice(s.as_bytes());
            d.0.push(0);
        }
        J::Arr(items) => {
            d.key(4, k);
            let mut a = Doc::new();
            for (i, it) in items.iter().enumerate() { put_json(&mut a, &i.to_string(), it, depth + 1); }
            d.0.extend(a.end());
        }
        J::Obj(o) => {
            // extended JSON for the types JSON doesn't have
            if o.len() == 1 {
                let (name, inner) = (&o[0].0, &o[0].1);
                match (name.as_str(), &*inner.0) {
                    ("$oid", J::Str(h)) if h.len() == 24 => if let Some(b) = unhex(h) { d.key(7, k); d.0.extend(b); return; },
                    ("$date", J::Str(t)) => if let Some(ms) = millis_from_iso(t) { d.key(9, k); d.0.extend_from_slice(&ms.to_le_bytes()); return; },
                    ("$date", J::Int(ms)) => { d.key(9, k); d.0.extend_from_slice(&ms.to_le_bytes()); return; }
                    ("$numberLong", J::Str(t)) => if let Ok(n) = t.parse::<i64>() { d.key(0x12, k); d.0.extend_from_slice(&n.to_le_bytes()); return; },
                    ("$binary", J::Obj(b)) => {
                        let get = |key: &str| b.iter().find(|(n, _)| n == key).and_then(|(_, v)| if let J::Str(s) = &*v.0 { Some(s.clone()) } else { None });
                        if let Some(data) = get("base64").and_then(|t| crate::NBase64::decodeBytes(Str::from(t.as_str())).ok()) {
                            let sub = get("subType").and_then(|t| u8::from_str_radix(&t, 16).ok()).unwrap_or(0);
                            d.key(5, k);
                            d.0.extend_from_slice(&(data.len() as i32).to_le_bytes());
                            d.0.push(sub);
                            d.0.extend(data);
                            return;
                        }
                    }
                    _ => {}
                }
            }
            d.key(3, k);
            let mut sub = Doc::new();
            for (name, it) in o { put_json(&mut sub, name, it, depth + 1); }
            d.0.extend(sub.end());
        }
    }
}

/// A filter, query or command document: it must be a Json object.
pub fn filter_doc(j: &NJson) -> Result<Vec<u8>, String> {
    match &*j.0 { J::Obj(_) => Ok(json_to_bson(j)), _ => Err(format!("mongo: a filter must be a Json object like {{\"name\": \"ana\"}}, not {}", j.show())) }
}

/// A Json object as a BSON document (anything else is put under "value").
pub fn json_to_bson(j: &NJson) -> Vec<u8> {
    match &*j.0 {
        J::Obj(o) => { let mut d = Doc::new(); for (k, v) in o { put_json(&mut d, k, v, 0); } d.end() }
        _ => Doc::new().json("value", j).end(),
    }
}

struct B<'a> { b: &'a [u8], i: usize }
impl<'a> B<'a> {
    fn bad() -> String { "mongo: the server sent a malformed document".into() }
    fn take(&mut self, n: usize) -> Result<&'a [u8], String> {
        let end = self.i.checked_add(n).filter(|e| *e <= self.b.len()).ok_or_else(Self::bad)?;
        let s = &self.b[self.i..end];
        self.i = end;
        Ok(s)
    }
    fn i32(&mut self) -> Result<i32, String> { let s = self.take(4)?; Ok(i32::from_le_bytes([s[0], s[1], s[2], s[3]])) }
    fn i64(&mut self) -> Result<i64, String> { Ok(i64::from_le_bytes(self.take(8)?.try_into().unwrap())) }
    fn cstr(&mut self) -> Result<String, String> {
        let rest = &self.b[self.i..];
        let n = rest.iter().position(|c| *c == 0).ok_or_else(Self::bad)?;
        self.i += n + 1;
        Ok(String::from_utf8_lossy(&rest[..n]).into_owned())
    }
    fn string(&mut self) -> Result<String, String> {
        let n = self.i32()?;
        if n < 1 { return Err(Self::bad()); }
        let s = self.take(n as usize)?;
        Ok(String::from_utf8_lossy(&s[..s.len() - 1]).into_owned())
    }
}

/// decimal128 (IEEE 754-2008 BID) as text.
pub fn decimal128(b: &[u8]) -> String {
    let lo = u64::from_le_bytes(b[0..8].try_into().unwrap());
    let hi = u64::from_le_bytes(b[8..16].try_into().unwrap());
    let neg = hi >> 63 == 1;
    let sign = if neg { "-" } else { "" };
    if (hi >> 58) & 0x1f == 0x1f { return "NaN".into(); }
    if (hi >> 58) & 0x1f == 0x1e { return format!("{}Infinity", sign); }
    let (exp, coef_hi) = if (hi >> 61) & 3 == 3 { (((hi >> 47) & 0x3fff) as i32, 0u64) } else { (((hi >> 49) & 0x3fff) as i32, hi & 0x1_ffff_ffff_ffff) };
    let coef = (coef_hi as u128) << 64 | lo as u128;
    let exp = exp - 6176;
    let digits = coef.to_string();
    if exp == 0 { return format!("{}{}", sign, digits); }
    if exp > 0 { return format!("{}{}E+{}", sign, digits, exp); }
    let point = digits.len() as i32 + exp;
    if point > 0 {
        format!("{}{}.{}", sign, &digits[..point as usize], &digits[point as usize..])
    } else if point > -6 {
        format!("{}0.{}{}", sign, "0".repeat((-point) as usize), digits)
    } else { format!("{}{}E{}", sign, digits, exp) }
}

fn read_doc(b: &mut B, depth: usize, array: bool) -> Result<NJson, String> {
    if depth > 100 { return Err("mongo: a document is nested too deeply".into()); }
    let start = b.i;
    let len = b.i32()?;
    if len < 5 { return Err(B::bad()); }
    let end = start.checked_add(len as usize).filter(|e| *e <= b.b.len()).ok_or_else(B::bad)?;
    let mut fields = vec![];
    let mut items = vec![];
    loop {
        let t = *b.take(1)?.first().unwrap();
        if t == 0 { break; }
        let name = b.cstr()?;
        let one = |k: &str, v: NJson| obj(vec![(k.to_string(), v)]);
        let v = match t {
            1 => { let f = f64::from_le_bytes(b.take(8)?.try_into().unwrap()); if f.is_finite() { NJson::ofFloat(f) } else { one("$numberDouble", jstr(f.to_string())) } }
            2 | 0x0d | 0x0e => jstr(b.string()?),
            3 => read_doc(b, depth + 1, false)?,
            4 => read_doc(b, depth + 1, true)?,
            5 => {
                let n = b.i32()?;
                if n < 0 { return Err(B::bad()); }
                let sub = b.take(1)?[0];
                let data = b.take(n as usize)?;
                one("$binary", obj(vec![("base64".into(), jstr(b64(data))), ("subType".into(), jstr(format!("{:02x}", sub)))]))
            }
            6 => NJson::null(),
            7 => one("$oid", jstr(hex(b.take(12)?))),
            8 => NJson::ofBool(b.take(1)?[0] != 0),
            9 => one("$date", jstr(iso_from_millis(b.i64()?))),
            0x0a => NJson::null(),
            0x0b => { let p = b.cstr()?; let o = b.cstr()?; one("$regularExpression", obj(vec![("pattern".into(), jstr(p)), ("options".into(), jstr(o))])) }
            0x0c => { let ns = b.string()?; b.take(12)?; jstr(ns) }
            0x0f => { let n = b.i32()?; if n < 4 { return Err(B::bad()); } b.take(n as usize - 4)?; jstr("(code)") }
            0x10 => NJson::ofInt(b.i32()? as i64),
            0x11 => { let v = b.i64()? as u64; one("$timestamp", obj(vec![("t".into(), NJson::ofInt((v >> 32) as i64)), ("i".into(), NJson::ofInt((v & 0xffff_ffff) as i64))])) }
            0x12 => NJson::ofInt(b.i64()?),
            0x13 => one("$numberDecimal", jstr(decimal128(b.take(16)?))),
            0xff => one("$minKey", NJson::ofInt(1)),
            0x7f => one("$maxKey", NJson::ofInt(1)),
            _ => return Err(format!("mongo: a document has a BSON type Nova doesn't read (0x{:02x})", t)),
        };
        if array { items.push(v); } else { fields.push((name, v)); }
        if b.i > end { return Err(B::bad()); }
    }
    if b.i != end { return Err(B::bad()); }
    Ok(if array { NJson(Arc::new(J::Arr(items))) } else { obj(fields) })
}

pub fn bson_to_json(b: &[u8]) -> Result<NJson, String> {
    let mut r = B { b, i: 0 };
    let d = read_doc(&mut r, 0, false)?;
    if r.i != b.len() { return Err(B::bad()); }
    Ok(d)
}

static COUNTER: AtomicU32 = AtomicU32::new(0);
/// A new ObjectId: seconds since 1970, 5 random bytes (per process), a counter.
pub fn object_id() -> String {
    static RANDOM: std::sync::OnceLock<Vec<u8>> = std::sync::OnceLock::new();
    let r = RANDOM.get_or_init(|| crate::stdcrypto::random_bytes(5));
    let secs = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0) as u32;
    let mut b = secs.to_be_bytes().to_vec();
    b.extend_from_slice(r);
    let c = COUNTER.fetch_add(1, Ordering::Relaxed);
    b.extend_from_slice(&c.to_be_bytes()[1..]);
    hex(&b)
}

// ---------------------------------------------------------------- the connection

fn get<'a>(d: &'a NJson, k: &str) -> Option<&'a NJson> { if let J::Obj(o) = &*d.0 { o.iter().find(|(n, _)| n == k).map(|(_, v)| v) } else { None } }
fn num(v: Option<&NJson>) -> i64 { match v.map(|v| &*v.0) { Some(J::Int(n)) => *n, Some(J::Float(f)) => *f as i64, _ => 0 } }
fn bin_payload(v: Option<&NJson>) -> Vec<u8> {
    v.and_then(|p| get(p, "$binary")).and_then(|b| get(b, "base64")).and_then(|t| if let J::Str(s) = &*t.0 { crate::NBase64::decodeBytes(Str::from(s.as_str())).ok() } else { None }).unwrap_or_default()
}

/// The error in a command reply, if any.
pub fn reply_error(r: &NJson) -> Option<String> {
    if let Some(e) = get(r, "writeConcernError") {
        let msg = get(e, "errmsg").map(|m| if let J::Str(s) = &*m.0 { s.clone() } else { m.show() }).unwrap_or_default();
        return Some(format!("mongo: {} ({})", msg, num(get(e, "code"))));
    }
    if let Some(J::Arr(w)) = get(r, "writeErrors").map(|v| &*v.0) {
        if let Some(e) = w.first() {
            let msg = get(e, "errmsg").map(|m| if let J::Str(s) = &*m.0 { s.clone() } else { m.show() }).unwrap_or_default();
            return Some(format!("mongo: {} ({})", msg, num(get(e, "code"))));
        }
    }
    if num(get(r, "ok")) == 1 { return None; }
    let msg = get(r, "errmsg").map(|m| if let J::Str(s) = &*m.0 { s.clone() } else { m.show() }).unwrap_or_else(|| "the command failed".into());
    Some(format!("mongo: {} ({})", msg, num(get(r, "code"))))
}

struct Inner { link: Link, next_id: i32, broken: bool }

#[derive(Clone)]
pub struct NMongo(Arc<Mutex<Option<Inner>>>);
impl PartialEq for NMongo { fn eq(&self, o: &Self) -> bool { Arc::ptr_eq(&self.0, &o.0) } }
impl Show for NMongo { fn show(&self) -> String { "Mongo".into() } }

fn s(x: String) -> Str { Str::from(x) }

impl NMongo {
    fn run(&self, cmd: Vec<u8>) -> Result<NJson, String> {
        let mut g = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let c = g.as_mut().ok_or("the MongoDB connection is closed")?;
        if c.broken { return Err("mongo: the connection was lost; connect again".into()); }
        c.next_id = c.next_id.wrapping_add(1);
        let mut m = Vec::with_capacity(cmd.len() + 21);
        m.extend_from_slice(&((cmd.len() + 21) as i32).to_le_bytes());
        m.extend_from_slice(&c.next_id.to_le_bytes());
        m.extend_from_slice(&0i32.to_le_bytes());
        m.extend_from_slice(&2013i32.to_le_bytes());
        m.extend_from_slice(&0u32.to_le_bytes());
        m.push(0);
        m.extend(cmd);
        let r = (|| {
            c.link.write_all(&m)?;
            let h = c.link.read_exact(16)?;
            let len = i32::from_le_bytes(h[0..4].try_into().unwrap());
            let op = i32::from_le_bytes(h[12..16].try_into().unwrap());
            if !(21..=48_000_000).contains(&len) || op != 2013 { return Err("mongo: the server's reply isn't an OP_MSG".to_string()); }
            let body = c.link.read_exact(len as usize - 16)?;
            let flags = u32::from_le_bytes(body[0..4].try_into().unwrap());
            let end = body.len() - if flags & 1 != 0 { 4 } else { 0 };
            if body.get(4) != Some(&0) || end < 5 { return Err("mongo: the server's reply has no document".to_string()); }
            bson_to_json(&body[5..end])
        })();
        if r.is_err() { c.broken = true; }
        r
    }
    fn command(&self, cmd: Vec<u8>) -> Result<NJson, String> {
        let r = self.run(cmd)?;
        match reply_error(&r) { Some(e) => Err(e), None => Ok(r) }
    }

    pub fn connect(url: Str) -> Result<NMongo, Str> {
        if url.as_str().starts_with("mongodb+srv:") { return Err(Str::from("mongodb+srv:// URLs need DNS SRV lookups, which Nova doesn't do yet; use mongodb://host:27017/")); }
        let first = {
            // several hosts (a replica set): use the first one
            let t = url.as_str();
            match (t.find("://"), t[t.find("://").map(|i| i + 3).unwrap_or(0)..].find(['/', '?'])) {
                (Some(a), Some(rel)) => { let hosts = &t[a + 3..a + 3 + rel]; let one = hosts.split(',').next().unwrap_or(hosts); format!("{}{}{}", &t[..a + 3], one, &t[a + 3 + rel..]) }
                (Some(a), None) => { let hosts = &t[a + 3..]; format!("{}{}", &t[..a + 3], hosts.split(',').next().unwrap_or(hosts)) }
                _ => t.to_string(),
            }
        };
        let u = parse_db_url(&first).map_err(s)?;
        if u.scheme != "mongodb" { return Err(s(format!("'{}' isn't a MongoDB URL (mongodb://user:password@host:27017/?authSource=admin)", redact(url.as_str())))); }
        let host = u.host_or_local().to_string();
        let mut link = Link::connect("mongo", &host, u.port.unwrap_or(27017), &u).map_err(s)?;
        let on = |k: &str| matches!(u.opt(k).map(|v| v.to_ascii_lowercase()).as_deref(), Some("true" | "1" | "yes"));
        if on("tls") || on("ssl") {
            let mode = if on("tlsInsecure") || on("tlsAllowInvalidCertificates") { TlsMode::Require } else { TlsMode::VerifyFull };
            let mut o = u.tls_options(mode).map_err(s)?;
            if let Some(ca) = u.opt("tlsCAFile") { o.roots_pem.push(std::fs::read_to_string(ca).map_err(|e| s(format!("can't read tlsCAFile '{}': {}", ca, e)))?); }
            link.start_tls(&host, &o).map_err(s)?;
        }
        let m = NMongo(Arc::new(Mutex::new(Some(Inner { link, next_id: 0, broken: false }))));
        let client = Doc::new().doc("driver", Doc::new().str("name", "nova").str("version", "1").end())
            .doc("os", Doc::new().str("type", std::env::consts::OS).end()).end();
        m.command(Doc::new().i32("hello", 1).doc("client", client).str("$db", "admin").end()).map_err(s)?;
        if !u.user.is_empty() {
            let source = u.opt("authSource").map(|x| x.to_string()).unwrap_or_else(|| if u.database.is_empty() { "admin".into() } else { u.database.clone() });
            m.login(&u.user, &u.password, &source).map_err(|e| s(if e.contains("(18)") { format!("{} -- check the user name and password", e) } else { e }))?;
        }
        if let Some(c) = m.0.lock().unwrap_or_else(|e| e.into_inner()).as_mut() { c.link.use_timeout(u.timeout()); }
        Ok(m)
    }

    fn login(&self, user: &str, password: &str, source: &str) -> Result<(), String> {
        let mut sc = Scram::start(user);
        let r = self.command(Doc::new().i32("saslStart", 1).str("mechanism", "SCRAM-SHA-256")
            .bin("payload", sc.client_first().as_bytes()).i32("autoAuthorize", 1)
            .doc("options", Doc::new().bool("skipEmptyExchange", true).end()).str("$db", source).end())?;
        let conv = get(&r, "conversationId").cloned().unwrap_or_else(|| NJson::ofInt(1));
        let server_first = String::from_utf8_lossy(&bin_payload(get(&r, "payload"))).into_owned();
        let fin = sc.client_final(password, &server_first).map_err(|e| format!("mongo: {}", e))?;
        let r = self.command(Doc::new().i32("saslContinue", 1).json("conversationId", &conv)
            .bin("payload", fin.as_bytes()).str("$db", source).end())?;
        sc.check_final(&String::from_utf8_lossy(&bin_payload(get(&r, "payload")))).map_err(|e| format!("mongo: {}", e))?;
        let mut done = matches!(get(&r, "done").map(|v| &*v.0), Some(J::Bool(true)));
        let mut rounds = 0;
        while !done && rounds < 3 {
            let r = self.command(Doc::new().i32("saslContinue", 1).json("conversationId", &conv).bin("payload", b"").str("$db", source).end())?;
            done = matches!(get(&r, "done").map(|v| &*v.0), Some(J::Bool(true)));
            rounds += 1;
        }
        Ok(())
    }

    pub fn collection(&self, db: Str, name: Str) -> NMongoCollection { NMongoCollection { m: self.clone(), db, name } }
    /// Any command document, run against `db`; the reply as Json.
    pub fn runCommand(&self, db: Str, cmd: NJson) -> Result<NJson, Str> {
        let mut b = filter_doc(&cmd).map_err(s)?;
        // add $db at the end
        b.pop();
        let mut tail = Doc::new().str("$db", db.as_str()).end();
        tail.drain(..4);
        b.extend(tail);
        let n = b.len() as i32;
        b[..4].copy_from_slice(&n.to_le_bytes());
        self.command(b).map_err(s)
    }
    pub fn close(&self) {
        let mut g = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(c) = g.as_mut() { c.link.close(); }
        *g = None;
    }
}

#[derive(Clone)]
pub struct NMongoCollection { m: NMongo, db: Str, name: Str }
impl PartialEq for NMongoCollection { fn eq(&self, o: &Self) -> bool { self.m == o.m && self.db == o.db && self.name == o.name } }
impl Show for NMongoCollection { fn show(&self) -> String { format!("MongoCollection({}.{})", self.db.as_str(), self.name.as_str()) } }

fn with_id(d: &NJson) -> (NJson, NJson) {
    match &*d.0 {
        J::Obj(o) => match o.iter().find(|(k, _)| k == "_id") {
            Some((_, id)) => (d.clone(), id.clone()),
            None => {
                let id = obj(vec![("$oid".into(), jstr(object_id()))]);
                let mut o2 = vec![("_id".to_string(), id.clone())];
                o2.extend(o.iter().cloned());
                (obj(o2), id)
            }
        },
        _ => (d.clone(), NJson::null()),
    }
}

impl NMongoCollection {
    fn cmd(&self, d: Doc) -> Result<NJson, Str> { self.m.command(d.str("$db", self.db.as_str()).end()).map_err(s) }
    /// Adds an `_id` when the document has none; the result is the `_id`.
    pub fn insertOne(&self, doc: NJson) -> Result<NJson, Str> {
        let (d, id) = with_id(&doc);
        self.cmd(Doc::new().str("insert", self.name.as_str()).arr("documents", vec![json_to_bson(&d)]))?;
        Ok(id)
    }
    pub fn insertMany(&self, docs: Vec<NJson>) -> Result<i64, Str> {
        if docs.is_empty() { return Ok(0); }
        let all: Vec<Vec<u8>> = docs.iter().map(|d| json_to_bson(&with_id(d).0)).collect();
        Ok(num(get(&self.cmd(Doc::new().str("insert", self.name.as_str()).arr("documents", all))?, "n")))
    }
    /// The documents that match `filter` (all of them when limit is 0).
    pub fn find(&self, filter: NJson, limit: i64) -> Result<Vec<NJson>, Str> {
        let mut d = Doc::new().str("find", self.name.as_str()).doc("filter", filter_doc(&filter).map_err(s)?);
        if limit > 0 { d = d.i64("limit", limit); }
        let r = self.cmd(d)?;
        let mut out = vec![];
        let mut cur = get(&r, "cursor").cloned().unwrap_or_else(NJson::null);
        let mut batch = "firstBatch";
        loop {
            if let Some(J::Arr(v)) = get(&cur, batch).map(|b| &*b.0) { out.extend(v.iter().cloned()); }
            let id = num(get(&cur, "id"));
            if id == 0 { break; }
            if limit > 0 && out.len() as i64 >= limit {
                // done early: tell the server to drop the cursor
                let _ = self.cmd(Doc::new().str("killCursors", self.name.as_str()).i64_arr("cursors", &[id]));
                break;
            }
            let r = self.cmd(Doc::new().i64("getMore", id).str("collection", self.name.as_str()))?;
            cur = get(&r, "cursor").cloned().unwrap_or_else(NJson::null);
            batch = "nextBatch";
        }
        if limit > 0 { out.truncate(limit as usize); }
        Ok(out)
    }
    pub fn findOne(&self, filter: NJson) -> Result<Option<NJson>, Str> { Ok(self.find(filter, 1)?.into_iter().next()) }
    fn update(&self, filter: NJson, update: NJson, multi: bool) -> Result<i64, Str> {
        let d = Doc::new().doc("q", filter_doc(&filter).map_err(s)?);
        let d = match &*update.0 {
            J::Arr(stages) => d.arr("u", stages.iter().map(json_to_bson).collect()),     // an aggregation pipeline
            _ => d.doc("u", filter_doc(&update).map_err(|_| s("mongo: an update must be a Json object like {\"$set\": {...}} or a pipeline (a list)".into()))?),
        };
        let u = d.bool("multi", multi).end();
        Ok(num(get(&self.cmd(Doc::new().str("update", self.name.as_str()).arr("updates", vec![u]))?, "n")))
    }
    /// How many documents matched.
    pub fn updateOne(&self, filter: NJson, update: NJson) -> Result<i64, Str> { self.update(filter, update, false) }
    pub fn updateMany(&self, filter: NJson, update: NJson) -> Result<i64, Str> { self.update(filter, update, true) }
    fn delete(&self, filter: NJson, limit: i32) -> Result<i64, Str> {
        let q = Doc::new().doc("q", filter_doc(&filter).map_err(s)?).i32("limit", limit).end();
        Ok(num(get(&self.cmd(Doc::new().str("delete", self.name.as_str()).arr("deletes", vec![q]))?, "n")))
    }
    pub fn deleteOne(&self, filter: NJson) -> Result<i64, Str> { self.delete(filter, 1) }
    pub fn deleteMany(&self, filter: NJson) -> Result<i64, Str> { self.delete(filter, 0) }
    pub fn count(&self, filter: NJson) -> Result<i64, Str> {
        Ok(num(get(&self.cmd(Doc::new().str("count", self.name.as_str()).doc("query", filter_doc(&filter).map_err(s)?))?, "n")))
    }
    pub fn drop(&self) -> Result<(), Str> {
        match self.cmd(Doc::new().str("drop", self.name.as_str())) {
            Ok(_) => Ok(()),
            Err(e) if e.as_str().contains("(26)") => Ok(()),     // it didn't exist
            Err(e) => Err(e),
        }
    }
}

#[cfg(test)]
pub fn fuzz_bson(data: &[u8]) {
    if let Ok(j) = bson_to_json(data) { let _ = bson_to_json(&json_to_bson(&j)).expect("a document Nova wrote must read back"); }
    let _ = millis_from_iso(&String::from_utf8_lossy(data));
    if data.len() >= 16 { let _ = decimal128(&data[..16]); }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test] fn bson_round_trip() {
        let j = NJson::parse(Str::from(r#"{"a": 1, "b": [true, null], "c": {"d": "سلام"}, "e": 2.5, "big": 1099511627776,
            "id": {"$oid": "65f0c0ffee0123456789abcd"}, "when": {"$date": "2024-05-06T07:08:09.500Z"},
            "raw": {"$binary": {"base64": "AQL/", "subType": "00"}}}"#)).unwrap();
        let b = json_to_bson(&j);
        let back = bson_to_json(&b).unwrap();
        assert_eq!(back.show(), j.show());
        assert_eq!(b[b.len() - 1], 0);
        // 1099511627776 (2^40) is an int64 in BSON
        assert!(b.windows(4).any(|w| w == b"\x12big"));
    }
    #[test] fn dates_and_decimals() {
        assert_eq!(iso_from_millis(0), "1970-01-01T00:00:00.000Z");
        assert_eq!(millis_from_iso("2024-05-06T07:08:09.5+03:00"), Some(1714968489500));
        assert_eq!(iso_from_millis(1714968489500), "2024-05-06T04:08:09.500Z");
        assert_eq!(millis_from_iso("1969-12-31T23:59:59Z"), Some(-1000));
        let mut d = [0u8; 16];
        d[0..8].copy_from_slice(&12345u64.to_le_bytes());
        d[8..16].copy_from_slice(&((6176u64 - 2) << 49).to_le_bytes());
        assert_eq!(decimal128(&d), "123.45");
        assert!(bson_to_json(b"\x05\x00\x00\x00").is_err());
        assert!(bson_to_json(b"\x0d\x00\x00\x00\x02a\x00\xff\xff\xff\x7f\x00").is_err());
    }
}

#[cfg(test)]
mod gap_tests {
    use super::*;
    #[test] fn mongo_filters_must_be_documents() {
        assert!(filter_doc(&NJson::ofInt(5)).is_err());
        assert!(filter_doc(&NJson::parse(Str::from("{\"a\": 1}")).unwrap()).is_ok());
    }
    #[test] fn mongo_write_concern_errors_are_errors() {
        let r = NJson::parse(Str::from(r#"{"ok": 1, "n": 1, "writeConcernError": {"code": 64, "errmsg": "waiting for replication timed out"}}"#)).unwrap();
        assert!(reply_error(&r).unwrap().contains("replication"));
    }
}
