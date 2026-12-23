//! std.db: a Redis client over RESP (RESP2 replies, and the RESP3 types when a server sends them),
//! with AUTH, SELECT and TLS (rediss://). One connection, shared safely between threads.
use crate::stdsql::*;
use crate::{NDuration, NJson, NMap, Show, Str, J};
use std::sync::{Arc, Mutex};

/// Where reply bytes come from (the network, or a byte slice in tests).
pub trait Src {
    fn byte(&mut self) -> Result<u8, String>;
    fn exact(&mut self, n: usize) -> Result<Vec<u8>, String>;
    fn line(&mut self) -> Result<String, String> {
        let mut v = vec![];
        loop {
            let b = self.byte()?;
            if b == b'\r' {
                if self.byte()? != b'\n' { return Err("redis: the server sent a malformed reply".into()); }
                return Ok(String::from_utf8_lossy(&v).into_owned());
            }
            v.push(b);
            if v.len() > 1 << 20 { return Err("redis: a reply line is too long".into()); }
        }
    }
}
impl Src for Link {
    fn byte(&mut self) -> Result<u8, String> { self.read_u8() }
    fn exact(&mut self, n: usize) -> Result<Vec<u8>, String> { self.read_exact(n) }
}
pub struct Bytes<'a>(pub &'a [u8], pub usize);
impl Src for Bytes<'_> {
    fn byte(&mut self) -> Result<u8, String> { let b = *self.0.get(self.1).ok_or("redis: the reply ended early")?; self.1 += 1; Ok(b) }
    fn exact(&mut self, n: usize) -> Result<Vec<u8>, String> {
        let end = self.1.checked_add(n).filter(|e| *e <= self.0.len()).ok_or("redis: the reply ended early")?;
        let v = self.0[self.1..end].to_vec();
        self.1 = end;
        Ok(v)
    }
}

fn count(s: &str) -> Result<i64, String> { s.trim().parse::<i64>().map_err(|_| "redis: the server sent a malformed length".to_string()) }

/// One reply as Json; an error reply becomes Err("redis: ..."). An error inside an array is
/// reported only after the whole array is read, so the next reply stays in step.
pub fn read_reply(src: &mut dyn Src, depth: usize) -> Result<NJson, String> {
    let mut first_err = None;
    let v = read_value(src, depth, &mut first_err)?;
    match first_err { Some(e) => Err(e), None => Ok(v) }
}

fn read_value(src: &mut dyn Src, depth: usize, first_err: &mut Option<String>) -> Result<NJson, String> {
    if depth > 64 { return Err("redis: a reply is nested too deeply".into()); }
    let t = src.byte()?;
    let line = src.line()?;
    Ok(match t {
        b'+' => jstr(line),
        b'-' | b'!' => {
            let msg = if t == b'!' { String::from_utf8_lossy(&src.exact(count(&line)?.max(0) as usize + 2)?).trim_end().to_string() } else { line };
            first_err.get_or_insert(format!("redis: {}", msg));
            NJson::null()
        }
        b':' => NJson::ofInt(count(&line)?),
        b'(' => int_or_text(&line),
        b',' => match line.parse::<f64>() { Ok(v) if v.is_finite() => NJson::ofFloat(v), _ => jstr(line) },
        b'#' => NJson::ofBool(line == "t"),
        b'_' => NJson::null(),
        b'$' | b'=' => {
            let n = count(&line)?;
            if n < 0 { return Ok(NJson::null()); }
            if n > 512 << 20 { return Err("redis: a value is larger than 512 MB".into()); }
            let mut b = src.exact(n as usize + 2)?;
            b.truncate(n as usize);
            if t == b'=' && b.len() >= 4 { b.drain(..4); }        // verbatim string: "txt:" first
            jstr(String::from_utf8_lossy(&b).into_owned())
        }
        b'*' | b'~' | b'>' => {
            let n = count(&line)?;
            if n < 0 { return Ok(NJson::null()); }
            let mut v = Vec::with_capacity((n as usize).min(4096));
            for _ in 0..n { v.push(read_value(src, depth + 1, first_err)?); }
            NJson(Arc::new(J::Arr(v)))
        }
        b'%' | b'|' => {
            let n = count(&line)?;
            let mut o = Vec::with_capacity((n.max(0) as usize).min(4096));
            for _ in 0..n.max(0) {
                let k = read_value(src, depth + 1, first_err)?;
                let key = match &*k.0 { J::Str(s) => s.clone(), _ => k.show() };
                o.push((key, read_value(src, depth + 1, first_err)?));
            }
            if t == b'|' { return read_value(src, depth + 1, first_err); }   // attributes come before the real reply
            obj(o)
        }
        _ => return Err("redis: the server sent a reply Nova doesn't understand".into()),
    })
}

pub fn encode(args: &[&str]) -> Vec<u8> {
    let mut out = format!("*{}\r\n", args.len()).into_bytes();
    for a in args {
        out.extend_from_slice(format!("${}\r\n", a.len()).as_bytes());
        out.extend_from_slice(a.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    out
}

struct Inner { link: Link, broken: bool }

/// A Redis connection (the native side of `RedisConnection`).
#[derive(Clone)]
pub struct NRedis(Arc<Mutex<Option<Inner>>>);
impl PartialEq for NRedis { fn eq(&self, o: &Self) -> bool { Arc::ptr_eq(&self.0, &o.0) } }
impl Show for NRedis { fn show(&self) -> String { "Redis".into() } }

fn s(x: String) -> Str { Str::from(x) }
fn text(j: &NJson) -> Option<Str> { match &*j.0 { J::Str(t) => Some(Str::from(t.as_str())), J::Null => None, _ => Some(Str::from(j.show())) } }
fn int(j: &NJson) -> i64 { match &*j.0 { J::Int(n) => *n, _ => 0 } }

impl NRedis {
    pub fn connect(url: Str) -> Result<NRedis, Str> {
        let u = parse_db_url(url.as_str()).map_err(s)?;
        if u.scheme != "redis" && u.scheme != "rediss" { return Err(s(format!("'{}' isn't a Redis URL (redis://host:6379/0 or rediss://...)", redact(url.as_str())))); }
        let host = u.host_or_local().to_string();
        let mut link = Link::connect("redis", &host, u.port.unwrap_or(6379), &u).map_err(s)?;
        if u.scheme == "rediss" {
            let m = match u.tls_mode().map_err(s)? { TlsMode::VerifyFull => TlsMode::VerifyFull, _ => TlsMode::Require };
            link.start_tls(&host, &u.tls_options(m).map_err(s)?).map_err(s)?;
        }
        let r = NRedis(Arc::new(Mutex::new(Some(Inner { link, broken: false }))));
        if !u.password.is_empty() {
            let res = if u.user.is_empty() { r.call(&["AUTH", &u.password]) } else { r.call(&["AUTH", &u.user, &u.password]) };
            res.map_err(|e| s(format!("{} -- check the password", e.as_str())))?;
        }
        let db = u.database.trim_matches('/');
        if !db.is_empty() && db != "0" { r.call(&["SELECT", db])?; }
        if let Some(c) = r.0.lock().unwrap_or_else(|e| e.into_inner()).as_mut() { c.link.use_timeout(u.timeout()); }
        Ok(r)
    }
    fn call(&self, args: &[&str]) -> Result<NJson, Str> {
        let mut g = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let c = g.as_mut().ok_or_else(|| Str::from("the Redis connection is closed"))?;
        if c.broken { return Err(Str::from("redis: the connection was lost; connect again")); }
        let r = c.link.write_all(&encode(args)).and_then(|_| read_reply(&mut c.link, 0));
        if let Err(e) = &r {
            if !e.starts_with("redis: ") || e.contains("closed the connection") || e.contains("didn't answer") || e.contains("malformed") || e.contains("ended") {
                c.broken = true;
            }
        }
        r.map_err(s)
    }
    pub fn get(&self, key: Str) -> Result<Option<Str>, Str> { Ok(text(&self.call(&["GET", key.as_str()])?)) }
    pub fn set(&self, key: Str, value: Str, ttl: Option<NDuration>) -> Result<(), Str> {
        match ttl {
            Some(d) => { let ms = (d.0 / 1_000_000).max(1).to_string(); self.call(&["SET", key.as_str(), value.as_str(), "PX", &ms])?; }
            None => { self.call(&["SET", key.as_str(), value.as_str()])?; }
        }
        Ok(())
    }
    pub fn delete(&self, keys: Vec<Str>) -> Result<i64, Str> {
        let mut a = vec!["DEL"];
        a.extend(keys.iter().map(|k| k.as_str()));
        if keys.is_empty() { return Ok(0); }
        Ok(int(&self.call(&a)?))
    }
    pub fn exists(&self, key: Str) -> Result<bool, Str> { Ok(int(&self.call(&["EXISTS", key.as_str()])?) > 0) }
    pub fn increment(&self, key: Str, by: i64) -> Result<i64, Str> { Ok(int(&self.call(&["INCRBY", key.as_str(), &by.to_string()])?)) }
    pub fn expire(&self, key: Str, ttl: NDuration) -> Result<bool, Str> {
        Ok(int(&self.call(&["PEXPIRE", key.as_str(), &(ttl.0 / 1_000_000).max(1).to_string()])?) == 1)
    }
    pub fn hashGet(&self, key: Str, field: Str) -> Result<Option<Str>, Str> { Ok(text(&self.call(&["HGET", key.as_str(), field.as_str()])?)) }
    pub fn hashSet(&self, key: Str, field: Str, value: Str) -> Result<(), Str> { self.call(&["HSET", key.as_str(), field.as_str(), value.as_str()])?; Ok(()) }
    pub fn hashGetAll(&self, key: Str) -> Result<NMap<Str, Str>, Str> {
        let r = self.call(&["HGETALL", key.as_str()])?;
        let mut m = NMap::new();
        match &*r.0 {
            J::Arr(v) => for p in v.chunks(2) { if let [k, val] = p { m.put(text(k).unwrap_or_default(), text(val).unwrap_or_default()); } },
            J::Obj(o) => for (k, val) in o { m.put(Str::from(k.as_str()), text(val).unwrap_or_default()); },
            _ => {}
        }
        Ok(m)
    }
    pub fn listPush(&self, key: Str, value: Str) -> Result<i64, Str> { Ok(int(&self.call(&["RPUSH", key.as_str(), value.as_str()])?)) }
    pub fn listPop(&self, key: Str) -> Result<Option<Str>, Str> { Ok(text(&self.call(&["LPOP", key.as_str()])?)) }
    pub fn publish(&self, channel: Str, message: Str) -> Result<i64, Str> { Ok(int(&self.call(&["PUBLISH", channel.as_str(), message.as_str()])?)) }
    /// Any command; the reply as Json.
    pub fn command(&self, args: Vec<Str>) -> Result<NJson, Str> {
        if args.is_empty() { return Err(Str::from("a Redis command needs at least its name")); }
        let a: Vec<&str> = args.iter().map(|x| x.as_str()).collect();
        self.call(&a)
    }
    pub fn close(&self) {
        let mut g = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(c) = g.as_mut() { let _ = c.link.write_all(&encode(&["QUIT"])); c.link.close(); }
        *g = None;
    }
}

#[cfg(test)]
pub fn fuzz_reply(data: &[u8]) { let mut b = Bytes(data, 0); while read_reply(&mut b, 0).is_ok() {} }

#[cfg(test)]
mod tests {
    use super::*;
    #[test] fn resp_parse() {
        let r = read_reply(&mut Bytes(b"*3\r\n$3\r\nfoo\r\n:42\r\n_\r\n", 0), 0).unwrap();
        assert_eq!(r.show(), r#"["foo",42,null]"#);
        assert_eq!(read_reply(&mut Bytes(b"-ERR x\r\n", 0), 0), Err("redis: ERR x".to_string()));
        assert_eq!(read_reply(&mut Bytes(b"%1\r\n+a\r\n#t\r\n", 0), 0).unwrap().show(), r#"{"a":true}"#);
        assert_eq!(read_reply(&mut Bytes(b"$-1\r\n", 0), 0).unwrap(), NJson::null());
        assert_eq!(read_reply(&mut Bytes("$8\r\nسلام\r\n".as_bytes(), 0), 0).unwrap(), jstr("سلام"));
        assert!(read_reply(&mut Bytes(b"*99999999999\r\n", 0), 0).is_err());
        assert!(read_reply(&mut Bytes(&b"*1\r\n".repeat(100), 0), 0).is_err());
        assert_eq!(encode(&["SET", "k", "v"]), b"*3\r\n$3\r\nSET\r\n$1\r\nk\r\n$1\r\nv\r\n".to_vec());
    }
}

#[cfg(test)]
mod nested_error_tests {
    use super::*;
    #[test] fn redis_error_inside_array_keeps_stream_in_step() {
        let mut b = Bytes(b"*2\r\n-ERR boom\r\n:42\r\n$1\r\nx\r\n", 0);
        assert_eq!(read_reply(&mut b, 0), Err("redis: ERR boom".to_string()));
        assert_eq!(read_reply(&mut b, 0).unwrap(), jstr("x"));      // the next reply, not the 42
    }
}
