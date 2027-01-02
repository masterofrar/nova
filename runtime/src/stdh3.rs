//! HTTP/3 (RFC 9114) on Nova's QUIC, with QPACK (RFC 9204) using the static table only: Nova
//! asks peers not to use a dynamic table, which RFC 9204 allows, so no QPACK streams are needed.

use crate::stdquic::{initial_token, new_cid, put_var, retry_packet, route, version_negotiation, Conn, Rd, ServerIdentity};
use crate::stdtls::{ClientOptions, TrustKey};
use std::collections::HashMap;
use std::net::{SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

type R<T> = Result<T, String>;

static TABLE: [(&str, &str); 99] = [
    (":authority", ""), (":path", "/"), ("age", "0"), ("content-disposition", ""), ("content-length", "0"), ("cookie", ""),
    ("date", ""), ("etag", ""), ("if-modified-since", ""), ("if-none-match", ""), ("last-modified", ""), ("link", ""),
    ("location", ""), ("referer", ""), ("set-cookie", ""), (":method", "CONNECT"), (":method", "DELETE"), (":method", "GET"),
    (":method", "HEAD"), (":method", "OPTIONS"), (":method", "POST"), (":method", "PUT"), (":scheme", "http"), (":scheme", "https"),
    (":status", "103"), (":status", "200"), (":status", "304"), (":status", "404"), (":status", "503"), ("accept", "*/*"),
    ("accept", "application/dns-message"), ("accept-encoding", "gzip, deflate, br"), ("accept-ranges", "bytes"),
    ("access-control-allow-headers", "cache-control"), ("access-control-allow-headers", "content-type"),
    ("access-control-allow-origin", "*"), ("cache-control", "max-age=0"), ("cache-control", "max-age=2592000"),
    ("cache-control", "max-age=604800"), ("cache-control", "no-cache"), ("cache-control", "no-store"),
    ("cache-control", "public, max-age=31536000"), ("content-encoding", "br"), ("content-encoding", "gzip"),
    ("content-type", "application/dns-message"), ("content-type", "application/javascript"), ("content-type", "application/json"),
    ("content-type", "application/x-www-form-urlencoded"), ("content-type", "image/gif"), ("content-type", "image/jpeg"),
    ("content-type", "image/png"), ("content-type", "text/css"), ("content-type", "text/html; charset=utf-8"),
    ("content-type", "text/plain"), ("content-type", "text/plain;charset=utf-8"), ("range", "bytes=0-"),
    ("strict-transport-security", "max-age=31536000"), ("strict-transport-security", "max-age=31536000; includesubdomains"),
    ("strict-transport-security", "max-age=31536000; includesubdomains; preload"), ("vary", "accept-encoding"), ("vary", "origin"),
    ("x-content-type-options", "nosniff"), ("x-xss-protection", "1; mode=block"), (":status", "100"), (":status", "204"),
    (":status", "206"), (":status", "302"), (":status", "400"), (":status", "403"), (":status", "421"), (":status", "425"),
    (":status", "500"), ("accept-language", ""), ("access-control-allow-credentials", "FALSE"),
    ("access-control-allow-credentials", "TRUE"), ("access-control-allow-headers", "*"), ("access-control-allow-methods", "get"),
    ("access-control-allow-methods", "get, post, options"), ("access-control-allow-methods", "options"),
    ("access-control-expose-headers", "content-length"), ("access-control-request-headers", "content-type"),
    ("access-control-request-method", "get"), ("access-control-request-method", "post"), ("alt-svc", "clear"), ("authorization", ""),
    ("content-security-policy", "script-src 'none'; object-src 'none'; base-uri 'none'"), ("early-data", "1"), ("expect-ct", ""),
    ("forwarded", ""), ("if-range", ""), ("origin", ""), ("purpose", "prefetch"), ("server", ""), ("timing-allow-origin", "*"),
    ("upgrade-insecure-requests", "1"), ("user-agent", ""), ("x-forwarded-for", ""), ("x-frame-options", "deny"),
    ("x-frame-options", "sameorigin"),
];

// ---------------------------------------------------------------- QPACK

fn enc_int(out: &mut Vec<u8>, first: u8, prefix: u32, mut v: u64) {
    let max = (1u64 << prefix) - 1;
    if v < max { out.push(first | v as u8); return; }
    out.push(first | max as u8);
    v -= max;
    while v >= 128 { out.push((v as u8 & 0x7f) | 0x80); v >>= 7; }
    out.push(v as u8);
}

fn dec_int(b: &[u8], p: &mut usize, prefix: u32) -> R<u64> {
    let max = (1u64 << prefix) - 1;
    let mut v = (*b.get(*p).ok_or("a QPACK field was cut short")? as u64) & max;
    *p += 1;
    if v < max { return Ok(v); }
    let mut shift = 0;
    loop {
        let x = *b.get(*p).ok_or("a QPACK field was cut short")?;
        *p += 1;
        if shift > 56 { return Err("a QPACK number is too large".into()); }
        v += ((x & 0x7f) as u64) << shift;
        shift += 7;
        if x & 0x80 == 0 { return Ok(v); }
    }
}

fn dec_str(b: &[u8], p: &mut usize, prefix: u32) -> R<String> {
    let huff = *b.get(*p).ok_or("a QPACK field was cut short")? & (1 << prefix) != 0;
    let n = dec_int(b, p, prefix)? as usize;
    let raw = b.get(*p..p.checked_add(n).ok_or("bad QPACK length")?).ok_or("a QPACK field was cut short")?;
    *p += n;
    let bytes = if huff { crate::stdh2::huff_decode(raw)? } else { raw.to_vec() };
    String::from_utf8(bytes).map_err(|_| "a header isn't valid text".into())
}

/// A field section: everything literal or from the static table (no dynamic table).
pub fn encode_fields(fields: &[(String, String)]) -> Vec<u8> {
    let mut out = vec![0u8, 0u8];
    for (n, v) in fields {
        if let Some(i) = TABLE.iter().position(|(a, b)| a == n && b == v) {
            enc_int(&mut out, 0xc0, 6, i as u64);
        } else if let Some(i) = TABLE.iter().position(|(a, _)| a == n) {
            enc_int(&mut out, 0x50, 4, i as u64);
            enc_int(&mut out, 0, 7, v.len() as u64);
            out.extend_from_slice(v.as_bytes());
        } else {
            enc_int(&mut out, 0x20, 3, n.len() as u64);
            out.extend_from_slice(n.as_bytes());
            enc_int(&mut out, 0, 7, v.len() as u64);
            out.extend_from_slice(v.as_bytes());
        }
    }
    out
}

pub fn decode_fields(b: &[u8]) -> R<Vec<(String, String)>> {
    let mut p = 0;
    if dec_int(b, &mut p, 8)? != 0 { return Err("the peer used a QPACK dynamic table, which Nova turned off".into()); }
    dec_int(b, &mut p, 7)?;
    let mut out = Vec::new();
    let mut size = 0usize;
    while p < b.len() {
        let x = b[p];
        let (n, v) = if x & 0x80 != 0 {
            if x & 0x40 == 0 { return Err("the peer used a QPACK dynamic table, which Nova turned off".into()); }
            let i = dec_int(b, &mut p, 6)? as usize;
            let (n, v) = TABLE.get(i).ok_or("a QPACK index is out of range")?;
            (n.to_string(), v.to_string())
        } else if x & 0x40 != 0 {
            if x & 0x10 == 0 { return Err("the peer used a QPACK dynamic table, which Nova turned off".into()); }
            let i = dec_int(b, &mut p, 4)? as usize;
            let n = TABLE.get(i).ok_or("a QPACK index is out of range")?.0.to_string();
            (n, dec_str(b, &mut p, 7)?)
        } else if x & 0x20 != 0 {
            let n = dec_str(b, &mut p, 3)?;
            (n, dec_str(b, &mut p, 7)?)
        } else {
            return Err("the peer used a QPACK dynamic table, which Nova turned off".into());
        };
        size += n.len() + v.len() + 32;
        if size > 256 << 10 { return Err("the headers are too large".into()); }
        out.push((n, v));
    }
    Ok(out)
}

// ---------------------------------------------------------------- frames

fn frame(ty: u64, payload: &[u8]) -> Vec<u8> {
    let mut f = Vec::new();
    put_var(&mut f, ty);
    put_var(&mut f, payload.len() as u64);
    f.extend_from_slice(payload);
    f
}

/// The next whole frame in a stream's buffer.
fn next_frame(buf: &mut Vec<u8>, max: usize) -> R<Option<(u64, Vec<u8>)>> {
    let mut r = Rd::new(buf);
    let ty = match r.var() { Ok(t) => t, Err(_) => return Ok(None) };
    let len = match r.var() { Ok(l) => l as usize, Err(_) => return Ok(None) };
    if len > max { return Err(if ty == 0 { "too large".into() } else { "an HTTP/3 frame is too large".into() }); }
    if r.left() < len { return Ok(None); }
    let start = r.p;
    let payload = buf[start..start + len].to_vec();
    buf.drain(..start + len);
    Ok(Some((ty, payload)))
}

const HOP: [&str; 6] = ["connection", "keep-alive", "proxy-connection", "transfer-encoding", "upgrade", "host"];

/// What one request or response stream carried: header fields and body.
#[derive(Default)]
struct Message { buf: Vec<u8>, fields: Option<Vec<(String, String)>>, body: Vec<u8>, done: bool }

impl Message {
    /// Take in stream data; `fin` when the stream ended. Interim (1xx) responses are skipped.
    fn feed(&mut self, data: &[u8], fin: bool, max_body: usize) -> R<()> {
        self.buf.extend_from_slice(data);
        while let Some((ty, payload)) = next_frame(&mut self.buf, max_body.max(1 << 16) + 1024)? {
            match ty {
                0x01 => {
                    let f = decode_fields(&payload)?;
                    let interim = f.iter().any(|(n, v)| n == ":status" && v.starts_with('1'));
                    if self.fields.is_none() && !interim { self.fields = Some(f); }
                }
                0x00 => {
                    if self.fields.is_none() { return Err("HTTP/3 data arrived before the headers".into()); }
                    self.body.extend_from_slice(&payload);
                    if self.body.len() > max_body { return Err("too large".into()); }
                }
                0x03 | 0x04 | 0x07 | 0x0d => return Err("an HTTP/3 control frame arrived on a request stream".into()),
                _ => {}                                  // unknown and reserved frame types are ignored
            }
        }
        if fin {
            if self.fields.is_none() { return Err("the HTTP/3 stream ended without headers".into()); }
            self.done = true;
        }
        Ok(())
    }
}

#[cfg(test)]
pub fn fuzz_message(b: &[u8]) { let mut m = Message::default(); let _ = m.feed(b, true, 1 << 20); }

fn settings() -> Vec<u8> {
    let mut v = vec![0u8];                                        // a control stream
    v.extend_from_slice(&frame(0x04, &[]));                       // SETTINGS: no QPACK table (the defaults)
    v
}

/// Read and drop what the peer sends on its own unidirectional streams (control, QPACK, others).
fn drain_uni(c: &mut Conn, uni: &mut Vec<u64>) {
    while let Some(id) = c.new_streams.pop_front() { if id & 2 != 0 { uni.push(id); } else { c.new_streams.push_front(id); break; } }
    uni.retain(|&id| { let (_, fin) = c.read(id); !fin });
}

// ---------------------------------------------------------------- client

struct Client { conn: Conn, sock: UdpSocket, control: bool, uni: Vec<u64> }

impl Client {
    /// For a connection that was kept: takes in what came meanwhile, and notices when it's too old.
    fn catch_up(&mut self) {
        let mut buf = vec![0u8; 65536];
        let _ = self.sock.set_nonblocking(true);
        while let Ok(n) = self.sock.recv(&mut buf) { self.conn.recv(&buf[..n]); }
        let _ = self.sock.set_nonblocking(false);
        if self.conn.timeout().is_some_and(|t| t <= Instant::now()) { self.conn.on_timeout(); }
    }

    /// Send what is ready, then wait for packets until `done` says so (or the deadline).
    fn drive(&mut self, deadline: Instant, mut done: impl FnMut(&mut Conn) -> R<bool>) -> R<()> {
        let mut buf = vec![0u8; 65536];
        loop {
            while let Some(d) = self.conn.poll_send() { let _ = self.sock.send(&d); }
            drain_uni(&mut self.conn, &mut self.uni);
            if done(&mut self.conn)? { return Ok(()); }
            if self.conn.is_closed() {
                return Err(self.conn.error.clone().unwrap_or_else(|| "the HTTP/3 connection closed".into()));
            }
            let now = Instant::now();
            if now >= deadline { return Err("timed out".into()); }
            let wake = self.conn.timeout().unwrap_or(deadline).min(deadline);
            let wait = wake.saturating_duration_since(now).max(Duration::from_millis(1));
            let _ = self.sock.set_read_timeout(Some(wait));
            match self.sock.recv(&mut buf) {
                Ok(n) => {
                    self.conn.recv(&buf[..n]);
                    let _ = self.sock.set_nonblocking(true);
                    while let Ok(n) = self.sock.recv(&mut buf) { self.conn.recv(&buf[..n]); }
                    let _ = self.sock.set_nonblocking(false);
                }
                Err(e) if matches!(e.kind(), std::io::ErrorKind::ConnectionRefused | std::io::ErrorKind::ConnectionReset)
                    && !self.conn.is_open() => {
                    // an ICMP "port unreachable" (Windows reports it as a reset)
                    return Err("nothing answers on this UDP port (no HTTP/3 server)".into());
                }
                Err(_) => {}
            }
            if self.conn.timeout().is_some_and(|t| t <= Instant::now()) { self.conn.on_timeout(); }
        }
    }
}

type Slot = Arc<Mutex<Option<Client>>>;
type Pool = Mutex<HashMap<(String, u16, TrustKey), Slot>>;

fn pool() -> &'static Pool {
    static P: std::sync::OnceLock<Pool> = std::sync::OnceLock::new();
    P.get_or_init(Default::default)
}

/// The kept connection to a server, if there is one, for requests that trust it by the same rules.
fn slot(host: &str, port: u16, opts: &ClientOptions) -> Slot {
    pool().lock().unwrap().entry((host.to_string(), port, opts.trust_key())).or_default().clone()
}

/// Close the kept HTTP/3 connections (the next request starts a new one, resuming the session).
pub fn close_all() {
    let slots: Vec<_> = pool().lock().unwrap().drain().map(|(_, v)| v).collect();
    for slot in slots {
        if let Some(mut c) = slot.lock().unwrap().take() {
            c.conn.close(0x100, "", true);
            while let Some(d) = c.conn.poll_send() { let _ = c.sock.send(&d); }
        }
    }
}

/// Why an HTTP/3 request failed: `no_answer` means the server never completed a QUIC handshake
/// (so HTTP/1.1 or HTTP/2 over TCP may still work).
pub struct H3Error { pub no_answer: bool, pub message: String }

/// How long a kept connection has to say that a packet of a new request arrived, before it counts as
/// dead: the server may have been restarted, or a phone be in another network. (Whatever else comes
/// may have been on its way since before that.)
const KEPT_SILENT: Duration = Duration::from_secs(3);
const MAYBE: &str = "the server may or may not have got the request";
/// A server's word that it did nothing with a request (RFC 9114, H3_REQUEST_REJECTED).
const REQUEST_REJECTED: u64 = 0x10b;

/// One HTTP/3 request. Connections are kept and reused per host, port and trust options.
#[allow(clippy::too_many_arguments)]
pub fn request(host: &str, port: u16, method: &str, authority: &str, path: &str, headers: &[(String, String)], body: Option<&[u8]>,
               opts: &ClientOptions, timeout: Duration, verify: crate::stdtls13::Verifier)
               -> Result<(u16, Vec<(String, String)>, Vec<u8>), H3Error> {
    let slot = slot(host, port, opts);
    let mut guard = slot.lock().unwrap();
    let deadline = Instant::now() + timeout;
    if let Some(c) = guard.as_mut() { c.catch_up(); }
    if guard.as_ref().is_some_and(|c| !c.conn.is_open()) { *guard = None; }
    let reused = guard.is_some();
    let first_packet = guard.as_ref().map_or(0, |c| c.conn.next_packet());
    let started = Instant::now();
    let hs_deadline = deadline.min(started + Duration::from_secs(3));
    // these change nothing, so they can be sent again
    let safe = matches!(method.to_ascii_uppercase().as_str(), "GET" | "HEAD" | "OPTIONS");
    if guard.is_none() {
        let addr = crate::stdnet::resolve_any(host, port).map_err(|m| H3Error { no_answer: true, message: m })?;
        let local = if addr.is_ipv6() { "[::]:0" } else { "0.0.0.0:0" };
        let sock = UdpSocket::bind(local).and_then(|s| { s.connect(addr)?; Ok(s) })
            .map_err(|e| H3Error { no_answer: true, message: format!("can't open a UDP socket: {}", crate::stdnet::net_error(&e, false)) })?;
        let mut o = opts.clone();
        o.alpn = vec!["h3".into()];
        let name = opts.name_of(host).map_err(|m| H3Error { no_answer: false, message: m })?;
        let mut c = Client { conn: Conn::client(name, o, verify, Some(format!("{}:{}", name, port))), sock, control: false, uni: vec![] };
        // the handshake: give up quickly if nobody answers, so the caller can use TCP instead. A
        // resumed connection sends a safe request at once, in 0-RTT.
        let early = c.conn.can_send_early() && safe;
        let r = if early { Ok(()) } else { c.drive(hs_deadline, |conn| Ok(conn.is_open())) };
        if let Err(m) = r {
            let quiet = m == "timed out" && c.conn.error.is_none();
            let refused = m.starts_with("nothing answers");
            return Err(H3Error { no_answer: quiet || refused, message: if quiet { "no HTTP/3 answer (QUIC handshake timed out)".into() } else { m } });
        }
        *guard = Some(c);
    }
    let c = guard.as_mut().unwrap();
    if !c.control {
        match c.conn.open(true) {
            Ok(id) => { c.conn.write(id, &settings(), false); c.control = true; }
            Err(e) => return Err(H3Error { no_answer: false, message: e }),
        }
    }
    let id = match c.conn.open(false) {
        Ok(id) => id,
        Err(_) => {
            // out of streams on this connection: start a new one next time
            *guard = None;
            drop(guard);
            return request(host, port, method, authority, path, headers, body, opts, timeout, verify);
        }
    };
    let mut fields = vec![(":method".to_string(), method.to_string()), (":scheme".into(), "https".into()),
                          (":authority".into(), authority.to_string()), (":path".into(), path.to_string())];
    for (k, v) in headers {
        let k = k.to_ascii_lowercase();
        if HOP.contains(&k.as_str()) || k.starts_with(':') { continue; }
        fields.push((k, v.replace(['\r', '\n'], " ")));
    }
    let mut out = frame(0x01, &encode_fields(&fields));
    if let Some(b) = body { if !b.is_empty() { out.extend_from_slice(&frame(0x00, b)); } }
    c.conn.write(id, &out, true);
    let mut msg = Message::default();
    let head = method.eq_ignore_ascii_case("HEAD");
    let mut answer = |conn: &mut Conn| {
        if !conn.is_open() && Instant::now() > hs_deadline { return Err("no handshake".into()); }
        let (data, fin) = conn.read(id);
        if let Some(code) = conn.stream_error(id) { return Err(format!("the server reset the request (HTTP/3 error {:#x})", code)); }
        msg.feed(&data, fin, 1 << 30)?;
        Ok(msg.done)
    };
    let mut r = c.drive(if reused { deadline.min(started + KEPT_SILENT) } else { deadline }, &mut answer);
    if reused && Instant::now() < deadline && matches!(&r, Err(m) if m == "timed out") {
        if !c.conn.has_got(first_packet) {
            *guard = None;
            drop(guard);
            if safe { return request(host, port, method, authority, path, headers, body, opts, deadline.saturating_duration_since(Instant::now()), verify); }
            return Err(H3Error { no_answer: false, message: format!("no answer for {} seconds on the HTTP/3 connection from before; {MAYBE}", KEPT_SILENT.as_secs()) });
        }
        r = c.drive(deadline, &mut answer);
    }
    if let Err(m) = r {
        let open = c.conn.is_open();
        let rejected = c.conn.stream_error(id) == Some(REQUEST_REJECTED);
        *guard = None;
        if !reused && !open && (m == "no handshake" || m.starts_with("nothing answers")) {
            return Err(H3Error { no_answer: true, message: "no HTTP/3 answer (QUIC handshake timed out)".into() });
        }
        if reused && msg.fields.is_none() && m != "timed out" {
            // the kept connection was closed by the server meanwhile: once more on a new one, unless the
            // request can change something and the server may have begun with it
            if !safe && !rejected { return Err(H3Error { no_answer: false, message: format!("the HTTP/3 connection from before ended ({m}); {MAYBE}") }); }
            drop(guard);
            return request(host, port, method, authority, path, headers, body, opts, deadline.saturating_duration_since(Instant::now()), verify);
        }
        return Err(H3Error { no_answer: false, message: m });
    }
    let fields = msg.fields.unwrap_or_default();
    let status = fields.iter().find(|(n, _)| n == ":status").and_then(|(_, v)| v.parse::<u16>().ok())
        .ok_or(H3Error { no_answer: false, message: "the HTTP/3 response has no status".into() })?;
    let hdrs: Vec<(String, String)> = fields.into_iter().filter(|(n, _)| !n.starts_with(':')).collect();
    Ok((status, hdrs, if head { vec![] } else { msg.body }))
}

// ---------------------------------------------------------------- server

pub struct H3Request { pub method: String, pub path: String, pub headers: Vec<(String, String)>, pub body: Vec<u8>, pub remote: String }
pub struct H3Response { pub status: u16, pub headers: Vec<(String, String)>, pub body: Vec<u8> }

pub type Handler = Arc<dyn Fn(H3Request) -> H3Response + Send + Sync>;

struct SConn { conn: Conn, peer: SocketAddr, control: bool, uni: Vec<u64>, reqs: HashMap<u64, Message> }

struct Server { conns: HashMap<u64, SConn>, cids: HashMap<Vec<u8>, u64>, next: u64 }

const MAX_CONNS: usize = 10_000;

fn flush(sock: &UdpSocket, c: &mut SConn) { while let Some(d) = c.conn.poll_send() { let _ = sock.send_to(&d, c.peer); } }

/// Serve HTTP/3 on a bound UDP socket until `running` turns false. Each request runs `handler`
/// on its own thread.
/// Retry tokens: sealed with a key that lives as long as the server, bound to the client's address.
struct Tokens(crate::stdcrypto::Aes);

impl Tokens {
    fn make(&self, peer: SocketAddr, odcid: &[u8], rscid: &[u8]) -> Vec<u8> {
        let mut plain = (std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_secs()).to_be_bytes().to_vec();
        plain.push(odcid.len() as u8);
        plain.extend_from_slice(odcid);
        plain.push(rscid.len() as u8);
        plain.extend_from_slice(rscid);
        let nonce: [u8; 12] = crate::stdcrypto::random_bytes(12).try_into().unwrap();
        let mut t = nonce.to_vec();
        t.extend(crate::stdcrypto::gcm_seal(&self.0, &nonce, &plain, peer.to_string().as_bytes()));
        t
    }
    /// (original destination id, retry source id) from a valid token.
    fn check(&self, peer: SocketAddr, t: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
        if t.len() < 12 + 16 + 8 { return None; }
        let nonce: [u8; 12] = t[..12].try_into().ok()?;
        let p = crate::stdcrypto::gcm_open(&self.0, &nonce, &t[12..], peer.to_string().as_bytes())?;
        let when = u64::from_be_bytes(p.get(..8)?.try_into().ok()?);
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_secs();
        if now.saturating_sub(when) > 60 || when > now + 5 { return None; }
        let ol = *p.get(8)? as usize;
        let odcid = p.get(9..9 + ol)?.to_vec();
        let rl = *p.get(9 + ol)? as usize;
        let rscid = p.get(10 + ol..10 + ol + rl)?.to_vec();
        Some((odcid, rscid))
    }
}

/// Clients awaiting address validation before new ones get a Retry first.
const UNVALIDATED_BEFORE_RETRY: usize = 256;

pub fn serve(sock: UdpSocket, id: Arc<ServerIdentity>, handler: Handler, running: Box<dyn Fn() -> bool + Send>, max_body: usize,
             always_retry: bool) {
    let tokens = Tokens(crate::stdcrypto::Aes::new(&crate::stdcrypto::random_bytes(16)).unwrap());
    let sock = Arc::new(sock);
    let state = Arc::new(Mutex::new(Server { conns: HashMap::new(), cids: HashMap::new(), next: 1 }));
    let mut buf = vec![0u8; 65536];
    while running() {
        let wait = {
            let st = state.lock().unwrap();
            let now = Instant::now();
            st.conns.values().filter_map(|c| c.conn.timeout()).min().map_or(Duration::from_millis(100), |t| t.saturating_duration_since(now))
                .clamp(Duration::from_millis(1), Duration::from_millis(100))
        };
        let _ = sock.set_read_timeout(Some(wait));
        let got = sock.recv_from(&mut buf);
        let mut st = state.lock().unwrap();
        if let Ok((n, peer)) = got {
            let d = &buf[..n];
            if let Some((dcid, scid, initial)) = route(d) {
                let key = match st.cids.get(&dcid) {
                    Some(&k) => Some(k),
                    None if initial && n >= crate::stdquic::MAX_DATAGRAM && dcid.len() >= 8 && st.conns.len() < MAX_CONNS => {
                        let scid = scid.unwrap_or_default();
                        let token = initial_token(d).unwrap_or_default();
                        let unvalidated = st.conns.values().filter(|c| !c.conn.is_validated()).count();
                        let retry = if !token.is_empty() {
                            tokens.check(peer, &token)
                        } else if always_retry || unvalidated >= UNVALIDATED_BEFORE_RETRY {
                            // prove the address first: the client must come back with this token
                            let rscid = new_cid();
                            let t = tokens.make(peer, &dcid, &rscid);
                            let _ = sock.send_to(&retry_packet(&scid, &rscid, &dcid, &t), peer);
                            None
                        } else {
                            Some((vec![], vec![]))           // no Retry: start right away
                        };
                        match retry {
                            None => None,                     // a Retry was sent, or the token was bad
                            Some((odcid, rscid)) => {
                                let r = if odcid.is_empty() { None } else { Some((odcid, rscid)) };
                                let c = Conn::server(&dcid, &scid, id.clone(), vec!["h3".into()], r);
                                let k = st.next;
                                st.next += 1;
                                st.cids.insert(dcid.clone(), k);
                                st.cids.insert(c.scid.clone(), k);
                                st.conns.insert(k, SConn { conn: c, peer, control: false, uni: vec![], reqs: HashMap::new() });
                                Some(k)
                            }
                        }
                    }
                    None => {
                        if let Some(vn) = version_negotiation(d) { let _ = sock.send_to(&vn, peer); }
                        None
                    }
                };
                if let Some(k) = key {
                    let c = st.conns.get_mut(&k).unwrap();
                    let newest = c.conn.recv(d);
                    if newest && peer != c.peer && c.conn.is_open() {
                        // the client's address changed (a new network, or NAT rebinding): follow it
                        c.peer = peer;
                        c.conn.path_changed(n);
                    }
                    let ready = requests(c, max_body);
                    for (sid, req) in ready {
                        let (handler, state, sock) = (handler.clone(), state.clone(), sock.clone());
                        std::thread::spawn(move || {
                            let resp = match req {
                                Ok(r) => (handler)(r),
                                Err(code) => H3Response { status: code, headers: vec![("content-type".into(), "text/plain; charset=utf-8".into())],
                                                         body: if code == 413 { b"request body too large".to_vec() } else { b"bad request".to_vec() } },
                            };
                            let mut st = state.lock().unwrap();
                            if let Some(c) = st.conns.get_mut(&k) {
                                respond(&mut c.conn, sid, resp);
                                flush(&sock, c);
                            }
                        });
                    }
                }
            }
        }
        // timers, sending, and forgetting closed connections
        let now = Instant::now();
        let mut gone = Vec::new();
        let mut routes = Vec::new();
        for (&k, c) in st.conns.iter_mut() {
            for cid in c.conn.take_new_cids() { routes.push((cid, k)); }
            if c.conn.timeout().is_some_and(|t| t <= now) { c.conn.on_timeout(); }
            if c.conn.is_open() && !c.control {
                if let Ok(id) = c.conn.open(true) { c.conn.write(id, &settings(), false); c.control = true; }
            }
            flush(&sock, c);
            if c.conn.is_closed() { gone.push(k); }
        }
        for (cid, k) in routes { st.cids.insert(cid, k); }
        for k in gone {
            st.conns.remove(&k);
            st.cids.retain(|_, v| *v != k);
        }
    }
    let mut st = state.lock().unwrap();
    for c in st.conns.values_mut() {
        c.conn.close(0x100, "", true);
        flush(&sock, c);
    }
}

/// Requests whose streams are complete: (stream, request or an error status).
fn requests(c: &mut SConn, max_body: usize) -> Vec<(u64, Result<H3Request, u16>)> {
    let mut ready = Vec::new();
    loop {
        drain_uni(&mut c.conn, &mut c.uni);
        match c.conn.new_streams.pop_front() {
            Some(id) => { c.reqs.insert(id, Message::default()); }
            None => break,
        }
    }
    let ids: Vec<u64> = c.reqs.keys().copied().collect();
    for id in ids {
        let m = c.reqs.get_mut(&id).unwrap();
        if !m.done {
            let (data, fin) = c.conn.read(id);
            if data.is_empty() && !fin { continue; }
            if let Err(e) = m.feed(&data, fin, max_body) {
                c.reqs.remove(&id);
                c.conn.stop_sending(id, 0x10c);                       // H3_REQUEST_CANCELLED: the rest isn't needed
                ready.push((id, Err(if e == "too large" { 413 } else { 400 })));
                continue;
            }
            if !m.done { continue; }
        }
        let f = m.fields.clone().unwrap_or_default();
        let get = |n: &str| f.iter().find(|(k, _)| k == n).map(|(_, v)| v.clone());
        let (method, path) = match (get(":method"), get(":path")) {
            (Some(m), Some(p)) => (m, p),
            _ => { c.reqs.remove(&id); ready.push((id, Err(400))); continue; }
        };
        // a 0-RTT request could be a replay: only safe ones run before the handshake proves the client
        if c.conn.stream_was_early(id) && !matches!(method.as_str(), "GET" | "HEAD" | "OPTIONS") && !c.conn.is_open() {
            continue;
        }
        let mut headers: Vec<(String, String)> = f.iter().filter(|(k, _)| !k.starts_with(':')).cloned().collect();
        if let Some(a) = get(":authority") { if !headers.iter().any(|(k, _)| k == "host") { headers.push(("host".into(), a)); } }
        let body = std::mem::take(&mut c.reqs.get_mut(&id).unwrap().body);
        c.reqs.remove(&id);
        ready.push((id, Ok(H3Request { method, path, headers, body, remote: c.peer.to_string() })));
    }
    ready
}

fn respond(conn: &mut Conn, id: u64, r: H3Response) {
    let mut fields = vec![(":status".to_string(), r.status.to_string())];
    for (k, v) in &r.headers {
        let k = k.to_ascii_lowercase();
        if HOP.contains(&k.as_str()) || k == "content-length" { continue; }
        fields.push((k, v.clone()));
    }
    fields.push(("content-length".into(), r.body.len().to_string()));
    let mut out = frame(0x01, &encode_fields(&fields));
    for chunk in r.body.chunks(1 << 16) { out.extend_from_slice(&frame(0x00, chunk)); }
    conn.write(id, &out, true);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn qpack_round_trip() {
        let f: Vec<(String, String)> = [(":method", "GET"), (":path", "/x?y=1"), ("content-type", "application/json"), ("x-custom", "value")]
            .iter().map(|(a, b)| (a.to_string(), b.to_string())).collect();
        let e = encode_fields(&f);
        assert_eq!(decode_fields(&e).unwrap(), f);
        assert_eq!(e[2], 0xc0 | 17);                                // :method GET is static entry 17
    }

    #[test]
    fn qpack_rfc9204_example() {
        // RFC 9204 B.1: a literal with a static name reference, :path /index.html
        let b = [0x00, 0x00, 0x51, 0x0b, 0x2f, 0x69, 0x6e, 0x64, 0x65, 0x78, 0x2e, 0x68, 0x74, 0x6d, 0x6c];
        assert_eq!(decode_fields(&b).unwrap(), vec![(":path".to_string(), "/index.html".to_string())]);
        // Huffman-coded value: www.example.com (from HPACK's examples)
        let mut h = vec![0x00, 0x00, 0x50 | 0];
        let w = crate::stdh2::huff_encode(b"www.example.com");
        h.push(0x80 | w.len() as u8);
        h.extend_from_slice(&w);
        assert_eq!(decode_fields(&h).unwrap(), vec![(":authority".to_string(), "www.example.com".to_string())]);
    }

    #[test]
    fn frames_split_across_reads() {
        let mut m = Message::default();
        let mut all = frame(0x01, &encode_fields(&[(":status".into(), "200".into())]));
        all.extend_from_slice(&frame(0x21, b"reserved"));             // a reserved frame type, ignored
        all.extend_from_slice(&frame(0x00, b"hello"));
        for (i, b) in all.iter().enumerate() { m.feed(&[*b], i == all.len() - 1, 1000).unwrap(); }
        assert!(m.done);
        assert_eq!(m.body, b"hello");
    }

    fn accept_any(_: &[Vec<u8>], _: &str, _: &ClientOptions) -> Result<(), String> { Ok(()) }

    #[test]
    fn client_and_server_over_udp() { over_udp(false); }

    #[test]
    fn with_retry_and_migration() { over_udp(true); }

    fn over_udp(retry: bool) {
        let id = Arc::new(ServerIdentity::from_pem(include_str!("../testdata/quic_ec_cert.pem"), include_str!("../testdata/quic_ec_key.pem")).unwrap());
        let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        let port = sock.local_addr().unwrap().port();
        let running = Arc::new(AtomicBool::new(true));
        let r2 = running.clone();
        let handler: Handler = Arc::new(|r: H3Request| H3Response {
            status: 200, headers: vec![("Content-Type".into(), "text/plain".into()), ("X-Method".into(), r.method.clone())],
            body: format!("{} {} {}", r.method, r.path, r.body.len()).into_bytes(),
        });
        let t = std::thread::spawn(move || serve(sock, id, handler, Box::new(move || r2.load(Ordering::Relaxed)), 1 << 20, retry));
        let opts = ClientOptions { roots_pem: vec![], only_these_roots: false, insecure: false, alpn: vec![], server_name: None, system_tls: false, max_tls12: false };
        let mut ids = Vec::new();
        for i in 0..3 {
            if retry && i == 2 {
                // the client's address changes (as with NAT rebinding): same connection, new socket
                let slot = slot("127.0.0.1", port, &opts);
                let mut g = slot.lock().unwrap();
                let c = g.as_mut().unwrap();
                let s2 = UdpSocket::bind("127.0.0.1:0").unwrap();
                s2.connect(("127.0.0.1", port)).unwrap();
                c.sock = s2;
            }
            let body = vec![b'x'; 100_000 * i];
            let (status, hdrs, b) = request("127.0.0.1", port, "POST", "localhost", &format!("/p{}", i), &[("X-A".into(), "1".into())],
                                            Some(&body), &opts, Duration::from_secs(10), accept_any).map_err(|e| e.message).unwrap();
            assert_eq!(status, 200);
            assert!(hdrs.iter().any(|(k, v)| k == "x-method" && v == "POST"));
            assert_eq!(String::from_utf8(b).unwrap(), format!("POST /p{} {}", i, 100_000 * i));
            let slot = slot("127.0.0.1", port, &opts);
            let g = slot.lock().unwrap();
            let c = g.as_ref().unwrap();
            assert_eq!(c.conn.was_retried(), retry);
            ids.push(c.conn.scid.clone());
        }
        assert!(ids.iter().all(|x| *x == ids[0]), "one connection throughout");
        if !retry {
            // a new connection resumes with the ticket from the last one: the GET goes out in 0-RTT
            let slot = slot("127.0.0.1", port, &opts);
            *slot.lock().unwrap() = None;
            let (status, _, b) = request("127.0.0.1", port, "GET", "localhost", "/again", &[], None, &opts, Duration::from_secs(10), accept_any)
                .map_err(|e| e.message).unwrap();
            assert_eq!((status, String::from_utf8(b).unwrap()), (200, "GET /again 0".to_string()));
            let g = slot.lock().unwrap();
            let c = g.as_ref().unwrap();
            assert!(c.conn.resumed(), "resumed with a ticket");
            assert_eq!(c.conn.early_data(), Some(true), "0-RTT accepted");
            drop(g);
            let (status, _, _) = request("127.0.0.1", port, "POST", "localhost", "/after", &[], Some(b"x"), &opts, Duration::from_secs(10), accept_any)
                .map_err(|e| e.message).unwrap();
            assert_eq!(status, 200);
        }
        // too large
        let big = vec![0u8; 2 << 20];
        let (status, _, _) = request("127.0.0.1", port, "POST", "localhost", "/big", &[], Some(&big), &opts, Duration::from_secs(10), accept_any)
            .map_err(|e| e.message).unwrap();
        assert_eq!(status, 413);
        running.store(false, Ordering::Relaxed);
        t.join().unwrap();
        // nobody there: the error says so quickly (so callers can use TCP)
        let started = Instant::now();
        let e = request("127.0.0.1", port, "GET", "localhost", "/", &[], None, &opts, Duration::from_secs(10), accept_any).err().unwrap();
        assert!(e.no_answer, "{}", e.message);
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    /// Passes datagrams on between clients and the server on `to`. After a call of what it returns,
    /// everything from the clients that it knows by then is lost, as after a restart of the server or in a
    /// new network; only what the server had sent already still arrives, just when they send something.
    fn network(to: u16) -> (u16, impl Fn()) {
        type Held = Arc<Mutex<Option<Vec<Vec<u8>>>>>;                    // (None: it all goes through)
        let clients: Arc<Mutex<HashMap<SocketAddr, (Arc<UdpSocket>, Held)>>> = Default::default();
        let front = Arc::new(UdpSocket::bind("127.0.0.1:0").unwrap());
        let port = front.local_addr().unwrap().port();
        let known = clients.clone();
        std::thread::spawn(move || {
            let mut buf = vec![0; 65536];
            while let Ok((n, from)) = front.recv_from(&mut buf) {
                let mut clients = known.lock().unwrap();
                let (back, held) = clients.entry(from).or_insert_with(|| {
                    let (back, held) = (Arc::new(UdpSocket::bind("127.0.0.1:0").unwrap()), Held::default());
                    back.connect(("127.0.0.1", to)).unwrap();
                    let (front, back2, held2) = (front.clone(), back.clone(), held.clone());
                    std::thread::spawn(move || {
                        let mut buf = vec![0; 65536];
                        while let Ok(n) = back2.recv(&mut buf) {
                            match held2.lock().unwrap().as_mut() { Some(held) => held.push(buf[..n].to_vec()), None => { let _ = front.send_to(&buf[..n], from); } }
                        }
                    });
                    (back, held)
                });
                match held.lock().unwrap().as_mut() {
                    Some(held) => for d in held.drain(..) { let _ = front.send_to(&d, from); },
                    None => { let _ = back.send(&buf[..n]); }
                }
            }
        });
        let cut = move || for (_, held) in clients.lock().unwrap().values() {
            if held.lock().unwrap().is_some() { continue; }
            *held.lock().unwrap() = Some(Vec::new());
            // (the server sends again what the client hasn't acknowledged)
            while held.lock().unwrap().as_ref().unwrap().is_empty() { std::thread::sleep(Duration::from_millis(5)); }
        };
        (port, cut)
    }

    #[test]
    fn a_kept_connection_that_is_dead_is_left_soon() {
        crate::conc::limited::limited(|_| {
            let id = Arc::new(ServerIdentity::from_pem(include_str!("../testdata/quic_ec_cert.pem"), include_str!("../testdata/quic_ec_key.pem")).unwrap());
            let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
            let to = sock.local_addr().unwrap().port();
            let running = Arc::new(AtomicBool::new(true));
            let (r2, asked) = (running.clone(), Arc::new(Mutex::new(Vec::new())));
            let handler: Handler = { let asked = asked.clone(); Arc::new(move |r| {
                asked.lock().unwrap().push(format!("{} {}", r.method, r.path));
                if r.path == "/slow" { std::thread::sleep(2 * KEPT_SILENT); }
                H3Response { status: 200, headers: vec![], body: vec![] }
            }) };
            let t = std::thread::spawn(move || serve(sock, id, handler, Box::new(move || r2.load(Ordering::Relaxed)), 1 << 20, false));
            let (port, cut) = network(to);
            let opts = ClientOptions::default();
            let ask = |method: &str, path: &str, body: Option<&[u8]>| {
                let start = Instant::now();
                let r = request("127.0.0.1", port, method, "localhost", path, &[], body, &opts, Duration::from_secs(12), accept_any).map(|r| r.0).map_err(|e| (e.no_answer, e.message));
                std::thread::sleep(Duration::from_millis(200));         // for what the server still sends
                (r, start.elapsed())
            };
            let first = || slot("127.0.0.1", port, &opts).lock().unwrap().as_ref().unwrap().conn.scid.clone();
            assert_eq!(ask("GET", "/1", None).0, Ok(200));
            let one = first();
            // slow, but it says that the request has arrived
            let (r, took) = ask("GET", "/slow", None);
            assert!(r == Ok(200) && took > 2 * KEPT_SILENT, "{r:?} after {took:?}");
            assert!(first() == one, "the same connection");
            cut();
            let (r, took) = ask("GET", "/2", None);
            assert!(r == Ok(200) && took < 3 * KEPT_SILENT, "{r:?} after {took:?}");
            assert!(first() != one, "a new connection");
            // what can change something isn't sent twice
            cut();
            let (r, took) = ask("POST", "/3", Some(b"x"));
            assert!(matches!(&r, Err((false, m)) if m.contains("may or may not")) && took < 3 * KEPT_SILENT, "{r:?} after {took:?}");
            assert_eq!(ask("POST", "/4", Some(b"x")).0, Ok(200));
            assert_eq!(*asked.lock().unwrap(), ["GET /1", "GET /slow", "GET /2", "POST /4"]);
            running.store(false, Ordering::Relaxed);
            t.join().unwrap();
        })
    }

    /// Trusts a server only with `roots_pem`, as the system's check does with a private CA.
    fn needs_a_root(_: &[Vec<u8>], _: &str, opts: &ClientOptions) -> Result<(), String> {
        if opts.roots_pem.is_empty() { Err("not trusted".into()) } else { Ok(()) }
    }

    /// The server ends while a request on a kept connection is under way, and another one takes its place.
    /// Only what changes nothing is sent once more.
    #[test]
    fn a_request_that_may_have_arrived_isnt_sent_twice() {
        crate::conc::limited::limited(|_| for (method, body, again) in [("POST", Some(&b"x"[..]), false), ("DELETE", None, false), ("GET", None, true)] {
            let id = Arc::new(ServerIdentity::from_pem(include_str!("../testdata/quic_ec_cert.pem"), include_str!("../testdata/quic_ec_key.pem")).unwrap());
            let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
            let port = sock.local_addr().unwrap().port();
            let asked = Arc::new(Mutex::new(Vec::new()));
            let (one, two) = (Arc::new(AtomicBool::new(true)), Arc::new(AtomicBool::new(true)));
            let handler: Handler = { let (asked, one) = (asked.clone(), one.clone()); Arc::new(move |r| {
                asked.lock().unwrap().push(format!("{} {}", r.method, r.path));
                if r.path == "/end" && one.swap(false, Ordering::Relaxed) { std::thread::sleep(Duration::from_secs(1)); }     // the server ends before the answer
                H3Response { status: 200, headers: vec![], body: vec![] }
            }) };
            let servers = { let (one, two) = (one.clone(), two.clone()); std::thread::spawn(move || {
                let next = sock.try_clone().unwrap();
                serve(sock, id.clone(), handler.clone(), Box::new(move || one.load(Ordering::Relaxed)), 1 << 20, false);
                serve(next, id, handler, Box::new(move || two.load(Ordering::Relaxed)), 1 << 20, false);
            }) };
            let ask = |method: &str, path: &str, body: Option<&[u8]>| request("127.0.0.1", port, method, "localhost", path, &[], body,
                &ClientOptions::default(), Duration::from_secs(10), accept_any).map(|r| r.0).map_err(|e| (e.no_answer, e.message));
            assert_eq!(ask("GET", "/", None), Ok(200));
            let r = ask(method, "/end", body);
            let end = format!("{method} /end");
            if again {
                assert_eq!(r, Ok(200));
                assert_eq!(*asked.lock().unwrap(), ["GET /", &end, &end]);
            } else {
                assert!(matches!(&r, Err((false, m)) if m.contains("may or may not")), "{r:?}");
                assert_eq!(*asked.lock().unwrap(), ["GET /", &end]);
            }
            assert_eq!(ask("POST", "/next", Some(b"x")), Ok(200), "the next request gets a new connection");
            two.store(false, Ordering::Relaxed);
            servers.join().unwrap();
        })
    }

    #[test]
    fn kept_connections_and_tickets_follow_the_trust_options() {
        let id = Arc::new(ServerIdentity::from_pem(include_str!("../testdata/quic_ec_cert.pem"), include_str!("../testdata/quic_ec_key.pem")).unwrap());
        let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        let port = sock.local_addr().unwrap().port();
        let running = Arc::new(AtomicBool::new(true));
        let r2 = running.clone();
        let handler: Handler = Arc::new(|_| H3Response { status: 200, headers: vec![], body: vec![] });
        let t = std::thread::spawn(move || serve(sock, id, handler, Box::new(move || r2.load(Ordering::Relaxed)), 1 << 20, false));
        let get = |opts: &ClientOptions| request("127.0.0.1", port, "GET", "localhost", "/", &[], None, opts, Duration::from_secs(10), needs_a_root)
            .map(|r| r.0).map_err(|e| e.message);
        let close = |opts: &ClientOptions| *slot("127.0.0.1", port, opts).lock().unwrap() = None;
        let kept = |opts: &ClientOptions| slot("127.0.0.1", port, opts).lock().unwrap().as_ref().map(|c| (c.conn.scid.clone(), c.conn.resumed())).unwrap();

        let plain = ClientOptions::default();
        let unchecked = ClientOptions { insecure: true, ..Default::default() };
        let root = |pem: &str| ClientOptions { roots_pem: vec![pem.to_string()], ..Default::default() };
        let (ours, others) = (root("ours"), root("others"));
        let only = ClientOptions { only_these_roots: true, ..ours.clone() };
        let named = ClientOptions { server_name: Some("shop.example".into()), ..ours.clone() };
        let mut wrong = Vec::new();
        for (name, first) in [("unchecked", &unchecked), ("an extra root", &ours)] {
            assert_eq!(get(first), Ok(200));
            if get(&plain).is_ok() { wrong.push(format!("the kept connection, after {name}")); }
            close(first);
            if get(&plain).is_ok() { wrong.push(format!("a new connection, after {name}")); }
        }
        // an unchecked connection leaves no ticket, not even for the next unchecked one
        assert_eq!(get(&unchecked), Ok(200));
        if kept(&unchecked).1 { wrong.push("a ticket from an unchecked connection".into()); }
        // the same options share; the order of the roots, or one given twice, makes no difference
        assert_eq!(get(&ours), Ok(200));
        let one = kept(&ours);
        assert_eq!(get(&ours), Ok(200));
        let twice = ClientOptions { roots_pem: vec!["ours".into(), "ours".into()], ..Default::default() };
        assert_eq!(get(&twice), Ok(200));
        assert_eq!((kept(&ours).0, kept(&twice).0), (one.0.clone(), one.0.clone()), "one connection for the same options");
        close(&ours);
        assert_eq!(get(&ours), Ok(200));
        let two = kept(&ours);
        assert!(two.0 != one.0 && two.1, "a new connection that resumes the session");
        // each of these decides trust as well
        for (name, other) in [("other roots", &others), ("only these roots", &only), ("another name", &named)] {
            assert_eq!(get(other), Ok(200));
            let k = kept(other);
            if k.0 == two.0 { wrong.push(format!("the kept connection, for {name}")); }
            if k.1 { wrong.push(format!("the ticket, for {name}")); }
        }
        running.store(false, Ordering::Relaxed);
        t.join().unwrap();
        assert!(wrong.is_empty(), "reused although the options differ: {wrong:#?}");
    }
}
