//! std.net and std.http: TCP, UDP, DNS lookups, TLS connections, WebSockets, and the HTTP client and
//! server (HTTP/1.1 here, HTTP/2 in stdh2.rs, HTTP/3 in stdh3.rs).
use crate::{NDuration, NFn, NJson, NMap, Show, Str};
use std::collections::VecDeque;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream, ToSocketAddrs, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

fn s(x: impl Into<String>) -> Str { Str::from(x.into()) }
fn e2s(e: std::io::Error) -> Str { s(e.to_string()) }

/// A network error as text (`looked_up`: from looking up a name). In an Android app it says so when
/// the app has no permission to use the network.
pub(crate) fn net_error(e: &std::io::Error, looked_up: bool) -> String {
    #[cfg(any(target_os = "android", feature = "jvm"))]
    { crate::jni::network_error(e, looked_up) }
    #[cfg(not(any(target_os = "android", feature = "jvm")))]
    { let _ = looked_up; e.to_string() }
}

fn resolve(host: &str, port: i64) -> Result<std::net::SocketAddr, Str> {
    if !(0..=65535).contains(&port) { return Err(s(format!("port {} is out of range (0-65535)", port))); }
    (host, port as u16).to_socket_addrs().map_err(|e| s(format!("can't resolve '{}': {}", host, net_error(&e, true))))?
        .next().ok_or_else(|| s(format!("'{}' has no address", host)))
}

/// Connect to the first address of `host` that answers (a name can have IPv6 and IPv4 addresses).
fn connect_any(host: &str, port: i64, timeout: Option<std::time::Duration>) -> Result<TcpStream, Str> {
    if !(0..=65535).contains(&port) { return Err(s(format!("port {} is out of range (0-65535)", port))); }
    let addrs: Vec<std::net::SocketAddr> = (host, port as u16).to_socket_addrs().map_err(|e| s(format!("can't resolve '{}': {}", host, net_error(&e, true))))?.collect();
    if addrs.is_empty() { return Err(s(format!("'{}' has no address", host))); }
    let mut last = None;
    for a in &addrs {
        let r = match timeout { Some(t) => TcpStream::connect_timeout(a, t), None => TcpStream::connect(a) };
        match r { Ok(st) => return Ok(st), Err(e) => last = Some(e) }
    }
    Err(s(format!("can't connect to {}:{}: {}", host, port, net_error(&last.unwrap(), false))))
}

/// The first address for a host (IPv4 first: UDP to IPv6 often isn't routed).
pub(crate) fn resolve_any(host: &str, port: u16) -> Result<std::net::SocketAddr, String> {
    let addrs: Vec<std::net::SocketAddr> = (host, port).to_socket_addrs().map_err(|e| format!("can't resolve '{}': {}", host, net_error(&e, true)))?.collect();
    addrs.iter().find(|a| a.is_ipv4()).or(addrs.first()).copied().ok_or_else(|| format!("'{}' has no address", host))
}

// ---------------------------------------------------------------- DNS

pub struct NDns;
impl NDns {
    pub fn lookup(host: Str) -> Result<Vec<Str>, Str> {
        let addrs = (host.as_str(), 0u16).to_socket_addrs().map_err(|e| s(format!("can't resolve '{}': {}", host.as_str(), net_error(&e, true))))?;
        let mut out: Vec<Str> = vec![];
        for a in addrs { let ip = s(a.ip().to_string()); if !out.contains(&ip) { out.push(ip); } }
        Ok(out)
    }
}

// ---------------------------------------------------------------- TCP

#[cfg(unix)]
fn raw_listener(s: &TcpListener) -> crate::conc::reactor::Raw { use std::os::fd::AsRawFd; s.as_raw_fd() }
#[cfg(windows)]
fn raw_listener(s: &TcpListener) -> crate::conc::reactor::Raw { use std::os::windows::io::AsRawSocket; s.as_raw_socket() as usize }

/// A TCP connection: what a TLS connection is, over a stream without TLS. So both wait, take turns
/// to write, and are closed in the same way.
#[derive(Clone, PartialEq)]
pub struct NTcpConnection(NTlsConnection);
impl Show for NTcpConnection { fn show(&self) -> String { format!("TcpConnection({})", self.peerAddress().as_str()) } }

impl NTcpConnection {
    fn wrap(st: TcpStream) -> Result<NTcpConnection, Str> { Ok(NTcpConnection(NTlsConnection::wrap(TlsStream::plain(st).map_err(s)?))) }
    /// connect() inside async code: the handshake runs on its own short-lived thread, not the pool.
    pub async fn connect_async(host: Str, port: i64, timeout: Option<NDuration>) -> Result<NTcpConnection, Str> {
        crate::conc::Task::spawn_thread(move || NTcpConnection::connect(host, port, timeout)).wait().await
    }
    pub fn connect(host: Str, port: i64, timeout: Option<NDuration>) -> Result<NTcpConnection, Str> {
        let st = connect_any(host.as_str(), port, timeout.map(|t| t.std()))?;
        Self::wrap(st)
    }
    pub fn peerAddress(&self) -> Str { self.0.peerAddress() }
    pub fn setTimeout(&self, t: Option<NDuration>) { self.0.setTimeout(t) }
    pub fn readLine(&self) -> Option<Str> { self.0.readLine() }
    pub fn read(&self, max: i64) -> Vec<u8> { self.0.read(max) }
    pub fn readAll(&self) -> Str { self.0.readAll() }
    pub fn write(&self, text: Str) -> Result<(), Str> { self.0.write(text) }
    pub fn writeLine(&self, text: Str) -> Result<(), Str> { self.0.writeLine(text) }
    pub fn writeBytes(&self, b: &Vec<u8>) -> Result<(), Str> { self.0.writeBytes(b) }
    pub fn close(&self) { self.0.close() }
    pub async fn readLine_async(&self) -> Option<Str> { self.0.readLine_async().await }
    pub async fn read_async(&self, max: i64) -> Vec<u8> { self.0.read_async(max).await }
    pub async fn write_async(&self, text: Str) -> Result<(), Str> { self.0.write_async(text).await }
    pub async fn writeLine_async(&self, text: Str) -> Result<(), Str> { self.0.writeLine_async(text).await }
    pub async fn writeBytes_async(&self, b: &Vec<u8>) -> Result<(), Str> { self.0.writeBytes_async(b).await }
}

#[derive(Clone)]
pub struct NTcpListener(Arc<TcpListener>, i64);
impl PartialEq for NTcpListener { fn eq(&self, o: &Self) -> bool { Arc::ptr_eq(&self.0, &o.0) } }
impl Show for NTcpListener { fn show(&self) -> String { format!("TcpListener(port={})", self.1) } }
impl NTcpListener {
    pub fn bind(host: Str, port: i64) -> Result<NTcpListener, Str> {
        let addr = resolve(host.as_str(), port)?;
        let l = TcpListener::bind(addr).map_err(|e| s(format!("can't listen on {}:{}: {}", host.as_str(), port, net_error(&e, false))))?;
        let p = l.local_addr().map(|a| a.port() as i64).unwrap_or(port);
        Ok(NTcpListener(Arc::new(l), p))
    }
    pub fn localPort(&self) -> i64 { self.1 }
    pub fn accept(&self) -> Result<NTcpConnection, Str> { NTcpConnection::wrap(self.0.accept().map_err(e2s)?.0) }
    /// accept() inside async code.
    pub async fn accept_async(&self) -> Result<NTcpConnection, Str> {
        loop {
            crate::conc::reactor::ready(raw_listener(&self.0), crate::conc::reactor::READ).await;
            let _ = self.0.set_nonblocking(true);
            let r = self.0.accept();
            let _ = self.0.set_nonblocking(false);
            match r {
                Ok((st, _)) => { let _ = st.set_nonblocking(false); return NTcpConnection::wrap(st); }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
                Err(e) => return Err(e2s(e)),
            }
        }
    }
}

// ---------------------------------------------------------------- UDP

#[derive(Clone, PartialEq)]
pub struct NUdpPacket { data: Vec<u8>, host: Str, port: i64 }
impl Show for NUdpPacket { fn show(&self) -> String { format!("UdpPacket({} bytes from {}:{})", self.data.len(), self.host, self.port) } }
impl NUdpPacket {
    pub fn text(&self) -> Str { s(String::from_utf8_lossy(&self.data)) }
    pub fn bytes(&self) -> Vec<u8> { self.data.clone() }
    pub fn host(&self) -> Str { self.host.clone() }
    pub fn port(&self) -> i64 { self.port }
}

#[derive(Clone)]
pub struct NUdpSocket(Arc<UdpSocket>, i64);
impl PartialEq for NUdpSocket { fn eq(&self, o: &Self) -> bool { Arc::ptr_eq(&self.0, &o.0) } }
impl Show for NUdpSocket { fn show(&self) -> String { format!("UdpSocket(port={})", self.1) } }
impl NUdpSocket {
    pub fn bind(host: Str, port: i64) -> Result<NUdpSocket, Str> {
        let u = UdpSocket::bind(resolve(host.as_str(), port)?).map_err(|e| s(format!("can't bind UDP {}:{}: {}", host.as_str(), port, net_error(&e, false))))?;
        let p = u.local_addr().map(|a| a.port() as i64).unwrap_or(port);
        Ok(NUdpSocket(Arc::new(u), p))
    }
    pub fn localPort(&self) -> i64 { self.1 }
    pub fn sendBytes(&self, b: &Vec<u8>, host: Str, port: i64) -> Result<(), Str> {
        self.0.send_to(b, resolve(host.as_str(), port)?).map(|_| ()).map_err(|e| s(net_error(&e, false)))
    }
    pub fn send(&self, text: Str, host: Str, port: i64) -> Result<(), Str> { self.sendBytes(&text.as_str().as_bytes().to_vec(), host, port) }
    pub fn receive(&self, max: i64) -> Result<NUdpPacket, Str> {
        let mut buf = vec![0u8; max.clamp(1, 65536) as usize];
        let (n, from) = self.0.recv_from(&mut buf).map_err(|e| s(format!("UDP receive failed: {}", e)))?;
        buf.truncate(n);
        Ok(NUdpPacket { data: buf, host: s(from.ip().to_string()), port: from.port() as i64 })
    }
    pub fn setTimeout(&self, t: Option<NDuration>) { let _ = self.0.set_read_timeout(t.map(|t| t.std())); }
}

// ---------------------------------------------------------------- HTTP shared pieces

fn reason(code: i64) -> &'static str {
    match code {
        200 => "OK", 201 => "Created", 202 => "Accepted", 204 => "No Content", 301 => "Moved Permanently", 302 => "Found",
        303 => "See Other", 304 => "Not Modified", 307 => "Temporary Redirect", 308 => "Permanent Redirect",
        400 => "Bad Request", 401 => "Unauthorized", 403 => "Forbidden", 404 => "Not Found", 405 => "Method Not Allowed",
        409 => "Conflict", 413 => "Content Too Large", 415 => "Unsupported Media Type", 422 => "Unprocessable Content",
        429 => "Too Many Requests", 431 => "Request Header Fields Too Large", 500 => "Internal Server Error",
        501 => "Not Implemented", 502 => "Bad Gateway", 503 => "Service Unavailable", 504 => "Gateway Timeout",
        _ => "",
    }
}

pub fn url_decode(t: &str, plus_space: bool) -> String {
    let b = t.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'%' if i + 2 < b.len() => {
                match u8::from_str_radix(std::str::from_utf8(&b[i + 1..i + 3]).unwrap_or("zz"), 16) {
                    Ok(v) => { out.push(v); i += 3; continue; }
                    Err(_) => out.push(b'%'),
                }
            }
            b'+' if plus_space => out.push(b' '),
            c => out.push(c),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}
pub fn url_encode(t: &str) -> String {
    let mut o = String::new();
    for &c in t.as_bytes() {
        if c.is_ascii_alphanumeric() || b"-_.~".contains(&c) { o.push(c as char) } else { o += &format!("%{:02X}", c) }
    }
    o
}
fn parse_query(q: &str) -> Vec<(String, String)> {
    q.split('&').filter(|p| !p.is_empty()).map(|p| match p.split_once('=') {
        Some((k, v)) => (url_decode(k, true), url_decode(v, true)),
        None => (url_decode(p, true), String::new()),
    }).collect()
}
fn find<'a>(h: &'a [(String, String)], name: &str) -> Option<&'a str> {
    h.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
}
fn to_map(v: &[(String, String)]) -> NMap<Str, Str> {
    let mut m = NMap::new();
    for (k, x) in v { m.put(s(k.as_str()), s(x.as_str())); }
    m
}

/// Read headers (after the first line). Fails on oversize input.
pub(crate) fn read_headers<R: BufRead>(r: &mut R) -> Result<Vec<(String, String)>, (i64, String)> {
    let mut headers = vec![];
    let mut total = 0;
    loop {
        let mut line = String::new();
        let n = r.read_line(&mut line).map_err(|e| (400, e.to_string()))?;
        if n == 0 { return Err((400, "connection closed in the headers".into())); }
        total += n;
        if total > 64 * 1024 || headers.len() > 100 { return Err((431, "headers too large".into())); }
        let line = line.trim_end_matches(['\r', '\n']);
        if line.is_empty() { return Ok(headers); }
        let (k, v) = line.split_once(':').ok_or((400, format!("bad header line '{}'", line)))?;
        headers.push((k.trim().to_string(), v.trim().to_string()));
    }
}

/// Read a message body using Content-Length or chunked encoding (`to_eof` for responses without either).
fn read_body<R: BufRead>(r: &mut R, headers: &[(String, String)], limit: usize, to_eof: bool) -> Result<Vec<u8>, (i64, String)> {
    if find(headers, "transfer-encoding").map_or(false, |v| v.to_ascii_lowercase().contains("chunked")) {
        let mut body = vec![];
        loop {
            let mut size = String::new();
            r.read_line(&mut size).map_err(|e| (400, e.to_string()))?;
            let n = usize::from_str_radix(size.trim().split(';').next().unwrap_or("").trim(), 16)
                .map_err(|_| (400, "bad chunk size".to_string()))?;
            if n == 0 { let _ = read_headers(r); return Ok(body); }
            if body.len() + n > limit { return Err((413, "body too large".into())); }
            let start = body.len();
            body.resize(start + n, 0);
            r.read_exact(&mut body[start..]).map_err(|e| (400, e.to_string()))?;
            let mut crlf = String::new();
            r.read_line(&mut crlf).map_err(|e| (400, e.to_string()))?;
        }
    }
    if let Some(cl) = find(headers, "content-length") {
        let n: usize = cl.parse().map_err(|_| (400, "bad Content-Length".to_string()))?;
        if n > limit { return Err((413, "body too large".into())); }
        let mut body = vec![0u8; n];
        r.read_exact(&mut body).map_err(|e| (400, e.to_string()))?;
        return Ok(body);
    }
    let mut body = vec![];
    if to_eof { r.take(limit as u64 + 1).read_to_end(&mut body).map_err(|e| (400, e.to_string()))?; }
    if body.len() > limit { return Err((413, "body too large".into())); }
    Ok(body)
}

// ---------------------------------------------------------------- request / response

#[derive(Clone, PartialEq)]
struct Req { method: String, path: String, query: Vec<(String, String)>, headers: Vec<(String, String)>, body: Vec<u8>,
             params: Vec<(String, String)>, remote: String }

/// An HTTP request as a server handler sees it.
#[derive(Clone, PartialEq)]
pub struct NHttpRequest(Arc<Req>);
impl Show for NHttpRequest { fn show(&self) -> String { format!("HttpRequest({} {})", self.0.method, self.0.path) } }
impl NHttpRequest {
    pub fn method(&self) -> Str { s(self.0.method.as_str()) }
    pub fn path(&self) -> Str { s(self.0.path.as_str()) }
    pub fn query(&self, name: Str) -> Option<Str> { find(&self.0.query, name.as_str()).map(|v| s(v)) }
    pub fn queries(&self) -> NMap<Str, Str> { to_map(&self.0.query) }
    pub fn param(&self, name: Str) -> Option<Str> { find(&self.0.params, name.as_str()).map(|v| s(v)) }
    pub fn header(&self, name: Str) -> Option<Str> { find(&self.0.headers, name.as_str()).map(|v| s(v)) }
    pub fn headers(&self) -> NMap<Str, Str> { to_map(&self.0.headers) }
    pub fn body(&self) -> Str { s(String::from_utf8_lossy(&self.0.body)) }
    pub fn bodyBytes(&self) -> Vec<u8> { self.0.body.clone() }
    pub fn json(&self) -> Result<NJson, Str> { NJson::parse(self.body()) }
    pub fn form(&self) -> NMap<Str, Str> { to_map(&parse_query(&String::from_utf8_lossy(&self.0.body))) }
    pub fn remoteAddress(&self) -> Str { s(self.0.remote.as_str()) }
}

#[derive(Clone, PartialEq)]
struct Resp { status: i64, headers: Vec<(String, String)>, body: Vec<u8> }

/// An HTTP response: built by server handlers, or received by the client.
#[derive(Clone, PartialEq)]
pub struct NHttpResponse(Arc<Resp>);
impl Show for NHttpResponse { fn show(&self) -> String { format!("HttpResponse({} {})", self.0.status, reason(self.0.status)) } }
fn resp(status: i64, ctype: &str, body: Vec<u8>) -> NHttpResponse {
    NHttpResponse(Arc::new(Resp { status, headers: vec![("Content-Type".into(), ctype.into())], body }))
}
impl NHttpResponse {
    pub fn text(body: Str, status: i64) -> NHttpResponse { resp(status, "text/plain; charset=utf-8", body.as_str().as_bytes().to_vec()) }
    pub fn html(body: Str, status: i64) -> NHttpResponse { resp(status, "text/html; charset=utf-8", body.as_str().as_bytes().to_vec()) }
    pub fn json(v: NJson, status: i64) -> NHttpResponse { resp(status, "application/json", v.show().into_bytes()) }
    pub fn bytes(b: &Vec<u8>, contentType: Str, status: i64) -> NHttpResponse { resp(status, contentType.as_str(), b.clone()) }
    pub fn status(code: i64) -> NHttpResponse {
        let r = reason(code);
        resp(code, "text/plain; charset=utf-8", if code == 204 || code == 304 { vec![] } else { r.as_bytes().to_vec() })
    }
    pub fn redirect(location: Str, status: i64) -> NHttpResponse { Self::status(status).withHeader(s("Location"), location) }
    pub fn withHeader(&self, name: Str, value: Str) -> NHttpResponse {
        let mut r = (*self.0).clone();
        r.headers.retain(|(k, _)| !k.eq_ignore_ascii_case(name.as_str()));
        r.headers.push((name.as_str().into(), value.as_str().into()));
        NHttpResponse(Arc::new(r))
    }
    pub fn withStatus(&self, code: i64) -> NHttpResponse { let mut r = (*self.0).clone(); r.status = code; NHttpResponse(Arc::new(r)) }
    pub fn statusCode(&self) -> i64 { self.0.status }
    pub fn isOk(&self) -> bool { (200..300).contains(&self.0.status) }
    pub fn header(&self, name: Str) -> Option<Str> { find(&self.0.headers, name.as_str()).map(|v| s(v)) }
    pub fn headers(&self) -> NMap<Str, Str> { to_map(&self.0.headers) }
    pub fn body(&self) -> Str { s(String::from_utf8_lossy(&self.0.body)) }
    pub fn bodyBytes(&self) -> Vec<u8> { self.0.body.clone() }
    pub fn bodyJson(&self) -> Result<NJson, Str> { NJson::parse(self.body()) }

    fn write_to(&self, w: &mut impl Write, head_only: bool, keep_alive: bool) -> std::io::Result<()> {
        let r = &*self.0;
        let mut out = format!("HTTP/1.1 {} {}\r\n", r.status, reason(r.status));
        for (k, v) in &r.headers {
            if k.eq_ignore_ascii_case("content-length") || k.eq_ignore_ascii_case("connection") { continue; }
            out += &format!("{}: {}\r\n", k, v.replace(['\r', '\n'], " "));
        }
        out += &format!("Content-Length: {}\r\nConnection: {}\r\nServer: nova\r\n\r\n", r.body.len(), if keep_alive { "keep-alive" } else { "close" });
        w.write_all(out.as_bytes())?;
        if !head_only { w.write_all(&r.body)?; }
        w.flush()
    }
}

// ---------------------------------------------------------------- server

type Handler = NFn<dyn Fn(NHttpRequest) -> NHttpResponse + Send + Sync>;
enum Seg { Lit(String), Param(String), Rest(String) }
type WsHandler = NFn<dyn Fn(NHttpRequest, NWebSocket) + Send + Sync>;
struct Route { method: String, segs: Vec<Seg>, handler: Handler, ws: Option<WsHandler> }

struct Server {
    routes: Mutex<Vec<Route>>,
    running: AtomicBool,
    port: AtomicI64,
    accept: Mutex<Option<std::thread::JoinHandle<()>>>,
    active: AtomicUsize,
    h2_running: Arc<AtomicUsize>,         // requests over HTTP/2 that run now
    max_body: AtomicUsize,
    log: AtomicBool,
    gzip: AtomicBool,
    h2: AtomicBool,
    h3: AtomicBool,
    h3_port: AtomicI64,                   // the UDP port HTTP/3 is served on (0: not)
    h3_thread: Mutex<Option<std::thread::JoinHandle<()>>>,
    idle: Mutex<Option<Arc<Idle>>>,       // keep-alive connections waiting for their next request
}

/// Hands a server's connection over to a WebSocket.
type Upgrade = Box<dyn FnOnce() -> Option<Arc<TlsStream>> + Send>;

/// Setting a read timeout on the stream a connection's requests come from.
trait ReadTimeout { fn read_timeout(&self, d: Option<Duration>); }
impl ReadTimeout for TcpStream { fn read_timeout(&self, d: Option<Duration>) { let _ = self.set_read_timeout(d); } }
impl ReadTimeout for ArcTls { fn read_timeout(&self, d: Option<Duration>) { self.0.set_timeout(d) } }

/// How long a server waits for the next part of a request.
const REQUEST_STEP: Duration = Duration::from_secs(if cfg!(test) { 3 } else { 15 });
/// How long a request may take to say what it wants: its first line and headers, or HTTP/2's greeting.
const REQUEST_HEAD: Duration = Duration::from_secs(if cfg!(test) { 5 } else { 30 });

/// How many requests over HTTP/2 a server runs at once, each on a thread; more are refused, which tells
/// the client that it may ask again. (Connections, and requests over HTTP/1.1, have the same limit.)
const H2_REQUESTS: usize = if cfg!(test) { 40 } else { 1024 };

/// How long an open HTTP/2 connection may be quiet.
const H2_QUIET: Duration = Duration::from_secs(if cfg!(test) { 4 } else { 120 });

/// How long a server waits for a client that takes nothing of an answer. There's no limit for all of it.
const ANSWER_STILL: Duration = Duration::from_secs(if cfg!(test) { 3 } else { 30 });
/// A client that reads this many bytes a second isn't cut off, whatever its system does.
const SLOW_CLIENT: u64 = if cfg!(test) { 400_000 } else { 40_000 };

/// The same for a client whose system has taken so many bytes already. They may still be waiting there
/// to be read, and a system with a large buffer asks for more only when a good part of it is free again
/// (2 MB and more have been seen). Until then a client that reads slowly looks like one that doesn't.
fn answer_patience(taken: u64) -> Duration { ANSWER_STILL + (Duration::from_secs(1) * (taken / SLOW_CLIENT).min(1000) as u32).min(3 * ANSWER_STILL) }

/// Where a server writes its answers, on one connection.
enum Answers { Plain(TcpStream), Tls(Arc<TlsStream>) }
impl Write for Answers {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self {
            Answers::Tls(t) => t.write_while_it_moves(buf, answer_patience, None)?,
            Answers::Plain(st) => {
                st.set_nonblocking(true)?;                          // (nobody reads from it meanwhile)
                let r = Self::plain(st, buf);
                st.set_nonblocking(false)?;
                r?
            }
        }
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> { Ok(()) }
}
impl Answers {
    fn plain(st: &mut TcpStream, buf: &[u8]) -> std::io::Result<()> {
        use crate::conc::reactor;
        use std::io::ErrorKind;
        let raw = crate::stdtls::raw_of(st);
        let (mut moving, mut done) = (crate::stdtls::Moving::new(raw, 0), 0);
        while done < buf.len() {
            let end = if cfg!(windows) { buf.len().min(done + (1 << 16)) } else { buf.len() };     // (it would take all of it into memory)
            match st.write(&buf[done..end]) {
                Ok(0) => return Err(ErrorKind::WriteZero.into()),
                Ok(n) => done += n,
                Err(e) if e.kind() == ErrorKind::Interrupted => {}
                Err(e) if e.kind() == ErrorKind::WouldBlock => {
                    let still = moving.still_for(done as u64);
                    if still >= answer_patience(moving.taken()) { return Err(ErrorKind::TimedOut.into()); }
                    reactor::wait_ready(raw, reactor::WRITE, Some(crate::stdtls::LOOK), &Default::default());
                }
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }
}

/// Where HTTP/2 answers go, all on one connection. It closes the connection when it gives up, which
/// ends the reading side too.
struct SharedAnswers { t: Arc<TlsStream>, sent: u64 }
impl Write for SharedAnswers {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let sent = self.sent;
        self.t.write_while_it_moves(buf, |_| answer_patience(sent), None).inspect_err(|_| self.t.close())?;
        self.sent += buf.len() as u64;
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> { Ok(()) }
}

/// Where HTTP/2 requests come from. The connection may be quiet for `H2_QUIET`, and it isn't quiet while
/// requests run on it or the client takes what has been written.
struct SharedRequests { t: Arc<TlsStream>, running: Arc<AtomicUsize>, moving: crate::stdtls::Moving }
impl Read for SharedRequests {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let mut quiet_since = Instant::now();
        loop {
            match self.t.read_some(buf) {                       // (it looks around several times in H2_QUIET)
                Err(e) if e.kind() == std::io::ErrorKind::TimedOut => {
                    let still = self.moving.still_for(self.t.written());
                    let now = Instant::now();
                    if self.running.load(Ordering::SeqCst) > 0 { quiet_since = now; }
                    if still < now - quiet_since { quiet_since = now - still; }
                    if now - quiet_since >= H2_QUIET { return Err(e); }
                }
                r => return r,
            }
        }
    }
}

/// A stream where each read has a time limit, `each`, and all reads between `begin` and `end` have
/// one together: whoever sends a byte now and then can't stay in that part for ever.
struct Timely<R> { r: R, each: Duration, until: Option<Instant>, shortened: bool }
impl<R: ReadTimeout> Timely<R> {
    fn new(r: R, each: Duration) -> Timely<R> {
        r.read_timeout(Some(each));
        Timely { r, each, until: None, shortened: false }
    }
    /// The part with a limit starts, unless it has already.
    fn begin(&mut self, all: Duration) { self.until.get_or_insert_with(|| Instant::now() + all); }
    fn end(&mut self) {
        self.until = None;
        if std::mem::take(&mut self.shortened) { self.r.read_timeout(Some(self.each)); }
    }
}
impl<R: Read + ReadTimeout> Read for Timely<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if let Some(until) = self.until {
            let left = until.saturating_duration_since(Instant::now());
            if left.is_zero() { return Err(std::io::ErrorKind::TimedOut.into()); }
            if left < self.each { self.r.read_timeout(Some(left)); self.shortened = true; }
        }
        self.r.read(buf)
    }
}

// ---------------------------------------------------------------- idle connections
//
// A plain-HTTP keep-alive connection that has been quiet for IDLE_AFTER gives its thread back
// and waits in one poller thread (poll() on Unix, WSAPoll on Windows). When it has a request
// again, a thread is started for it. So a server can hold tens of thousands of open but quiet
// connections; only connections that are sending requests need threads.

const IDLE_AFTER: std::time::Duration = std::time::Duration::from_secs(2);
const IDLE_CLOSE_AFTER: std::time::Duration = std::time::Duration::from_secs(120);
const MAX_IDLE: usize = 100_000;

struct Idle { add: Mutex<Vec<(TcpStream, std::time::Instant)>>, count: AtomicUsize }

#[cfg(unix)]
mod poller {
    use std::os::unix::io::AsRawFd;
    #[repr(C)] pub struct PollFd { fd: i32, events: i16, pub revents: i16 }
    #[cfg(target_os = "linux")] type Nfds = std::os::raw::c_ulong;
    #[cfg(not(target_os = "linux"))] type Nfds = std::os::raw::c_uint;
    unsafe extern "C" { fn poll(fds: *mut PollFd, n: Nfds, timeout: i32) -> i32; }
    pub fn entry(s: &std::net::TcpStream) -> PollFd { PollFd { fd: s.as_raw_fd(), events: 0x0001, revents: 0 } }
    pub fn wait(fds: &mut [PollFd], ms: i32) -> i32 { unsafe { poll(fds.as_mut_ptr(), fds.len() as Nfds, ms) } }
}
#[cfg(windows)]
mod poller {
    use std::os::windows::io::AsRawSocket;
    #[repr(C)] pub struct PollFd { fd: usize, events: i16, pub revents: i16 }
    #[link(name = "ws2_32")]
    unsafe extern "system" { fn WSAPoll(fds: *mut PollFd, n: u32, timeout: i32) -> i32; }
    pub fn entry(s: &std::net::TcpStream) -> PollFd { PollFd { fd: s.as_raw_socket() as usize, events: 0x0300, revents: 0 } }
    pub fn wait(fds: &mut [PollFd], ms: i32) -> i32 { unsafe { WSAPoll(fds.as_mut_ptr(), fds.len() as u32, ms) } }
}

impl NHttpServer {
    fn idle(&self) -> Arc<Idle> {
        let mut g = self.0.idle.lock().unwrap();
        if let Some(i) = g.as_ref() { return i.clone(); }
        let idle = Arc::new(Idle { add: Mutex::new(vec![]), count: AtomicUsize::new(0) });
        *g = Some(idle.clone());
        let (me, id) = (self.clone(), idle.clone());
        let _ = std::thread::Builder::new().name("nova-http-idle".into()).spawn(move || me.poll_idle(id));
        idle
    }

    /// Park a quiet connection (its reader's buffer is empty). False: too many already.
    fn park(&self, st: TcpStream) -> bool {
        let idle = self.idle();
        if idle.count.load(Ordering::Relaxed) >= MAX_IDLE { return false; }
        idle.count.fetch_add(1, Ordering::Relaxed);
        idle.add.lock().unwrap().push((st, std::time::Instant::now()));
        true
    }

    fn poll_idle(&self, idle: Arc<Idle>) {
        let mut conns: Vec<(TcpStream, std::time::Instant)> = vec![];
        while self.isRunning() {
            conns.extend(idle.add.lock().unwrap().drain(..));
            if conns.is_empty() { std::thread::sleep(std::time::Duration::from_millis(20)); continue; }
            let mut fds: Vec<poller::PollFd> = conns.iter().map(|(c, _)| poller::entry(c)).collect();
            if poller::wait(&mut fds, 20) < 0 { std::thread::sleep(std::time::Duration::from_millis(20)); continue; }
            let now = std::time::Instant::now();
            let mut keep = Vec::with_capacity(conns.len());
            for ((c, since), f) in conns.into_iter().zip(fds.iter()) {
                if f.revents != 0 {
                    // readable (a request, or the client closed it): serve it on a thread again
                    idle.count.fetch_sub(1, Ordering::Relaxed);
                    self.spawn_conn(c, None);
                } else if now.duration_since(since) > IDLE_CLOSE_AFTER {
                    idle.count.fetch_sub(1, Ordering::Relaxed);
                    let _ = c.shutdown(Shutdown::Both);
                } else {
                    keep.push((c, since));
                }
            }
            conns = keep;
        }
        for (c, _) in conns { let _ = c.shutdown(Shutdown::Both); }
        for (c, _) in idle.add.lock().unwrap().drain(..) { let _ = c.shutdown(Shutdown::Both); }
        idle.count.store(0, Ordering::Relaxed);
        // a later start() gets a new poller
        let mut g = self.0.idle.lock().unwrap();
        if g.as_ref().is_some_and(|i| Arc::ptr_eq(i, &idle)) { *g = None; }
    }

    fn spawn_conn(&self, st: TcpStream, tls: Option<Arc<crate::stdtls::backend::ServerCtx>>) {
        if self.0.active.load(Ordering::Relaxed) >= 1024 {
            let mut st = st;
            let _ = NHttpResponse::status(503).write_to(&mut st, false, false);
            return;
        }
        self.0.active.fetch_add(1, Ordering::Relaxed);
        let me2 = self.clone();
        let _ = std::thread::Builder::new().name("nova-http-conn".into()).spawn(move || {
            me2.serve_conn(st, tls);
            me2.0.active.fetch_sub(1, Ordering::Relaxed);
        });
    }

    /// Open connections waiting for their next request (they don't hold threads).
    pub fn idleConnections(&self) -> i64 {
        self.0.idle.lock().unwrap().as_ref().map_or(0, |i| i.count.load(Ordering::Relaxed) as i64)
    }
    /// Requests being served right now (each on its own thread).
    pub fn activeConnections(&self) -> i64 { self.0.active.load(Ordering::Relaxed) as i64 }
}

/// An HTTP/1.1 server with routing (`/users/:id`, `/files/*rest`), keep-alive and JSON helpers.
#[derive(Clone)]
pub struct NHttpServer(Arc<Server>);

fn listen_tcp(port: i64, host: &str) -> Result<TcpListener, Str> {
    TcpListener::bind(resolve(host, port)?).map_err(|e| s(format!("can't listen on {}:{}: {}", host, port, net_error(&e, false))))
}
/// HTTPS and HTTP/3 share a port number, one on TCP and one on UDP. When the system may choose it (port 0),
/// it knows only what is free for TCP; another program, or Windows itself, can hold that number for UDP.
/// Then the next one is tried.
fn listen_with_udp(port: i64, host: &str, udp: impl Fn(std::net::SocketAddr) -> std::io::Result<std::net::UdpSocket>)
                   -> Result<(TcpListener, std::net::UdpSocket), Str> {
    let mut passed = Vec::new();             // kept open, so that the system doesn't offer the same one again
    loop {
        let l = listen_tcp(port, host)?;
        let a = l.local_addr().map_err(e2s)?;
        match udp(a) {
            Ok(u) => return Ok((l, u)),
            Err(_) if port == 0 && passed.len() < 50 => passed.push(l),
            Err(e) => return Err(s(format!("can't listen for HTTP/3 on UDP {}:{}: {}", host, a.port(), net_error(&e, false)))),
        }
    }
}
impl PartialEq for NHttpServer { fn eq(&self, o: &Self) -> bool { Arc::ptr_eq(&self.0, &o.0) } }
impl Show for NHttpServer { fn show(&self) -> String { format!("HttpServer(port={})", self.0.port.load(Ordering::Relaxed)) } }

fn split_path(p: &str) -> Vec<&str> { p.split('/').filter(|x| !x.is_empty()).collect() }

fn match_route(segs: &[Seg], parts: &[&str]) -> Option<Vec<(String, String)>> {
    let mut params = vec![];
    for (i, seg) in segs.iter().enumerate() {
        match seg {
            Seg::Rest(name) => { params.push((name.clone(), parts[i.min(parts.len())..].iter().map(|p| url_decode(p, false)).collect::<Vec<_>>().join("/"))); return Some(params); }
            Seg::Lit(l) => if parts.get(i).map(|p| url_decode(p, false)) != Some(l.clone()) { return None; },
            Seg::Param(name) => match parts.get(i) { Some(p) => params.push((name.clone(), url_decode(p, false))), None => return None },
        }
    }
    if parts.len() == segs.len() { Some(params) } else { None }
}

impl NHttpServer {
    pub fn new() -> NHttpServer {
        NHttpServer(Arc::new(Server {
            routes: Mutex::new(vec![]), running: AtomicBool::new(false), port: AtomicI64::new(0),
            accept: Mutex::new(None), active: AtomicUsize::new(0), h2_running: Default::default(), max_body: AtomicUsize::new(10 << 20), log: AtomicBool::new(false),
            gzip: AtomicBool::new(false), h2: AtomicBool::new(true), h3: AtomicBool::new(false), h3_port: AtomicI64::new(0),
            h3_thread: Mutex::new(None), idle: Mutex::new(None),
        }))
    }
    pub fn route(&self, method: Str, path: Str, handler: Handler) -> NHttpServer {
        let segs = split_path(path.as_str()).into_iter().map(|p| {
            if let Some(n) = p.strip_prefix(':') { Seg::Param(n.into()) }
            else if let Some(n) = p.strip_prefix('*') { Seg::Rest(if n.is_empty() { "rest".into() } else { n.into() }) }
            else { Seg::Lit(p.into()) }
        }).collect();
        self.0.routes.lock().unwrap().push(Route { method: method.as_str().to_ascii_uppercase(), segs, handler, ws: None });
        self.clone()
    }
    /// A WebSocket endpoint: the handler runs for each connection and owns it until it returns.
    pub fn websocket(&self, path: Str, handler: WsHandler) -> NHttpServer {
        let dummy: Handler = NFn(Arc::new(|_r: NHttpRequest| NHttpResponse::status(426)));
        self.route(s("GET"), path, dummy);
        self.0.routes.lock().unwrap().last_mut().unwrap().ws = Some(handler);
        self.clone()
    }
    fn find_ws(&self, path: &str) -> Option<(WsHandler, Vec<(String, String)>)> {
        let parts: Vec<&str> = split_path(path);
        let routes = self.0.routes.lock().unwrap();
        for r in routes.iter() {
            if let Some(params) = match_route(&r.segs, &parts) {
                return r.ws.clone().map(|h| (h, params));
            }
        }
        None
    }
    pub fn get(&self, p: Str, h: Handler) -> NHttpServer { self.route(s("GET"), p, h) }
    pub fn post(&self, p: Str, h: Handler) -> NHttpServer { self.route(s("POST"), p, h) }
    pub fn put(&self, p: Str, h: Handler) -> NHttpServer { self.route(s("PUT"), p, h) }
    pub fn patch(&self, p: Str, h: Handler) -> NHttpServer { self.route(s("PATCH"), p, h) }
    pub fn delete(&self, p: Str, h: Handler) -> NHttpServer { self.route(s("DELETE"), p, h) }
    pub fn setMaxBodySize(&self, bytes: i64) { self.0.max_body.store(bytes.max(0) as usize, Ordering::Relaxed) }
    pub fn setLogging(&self, on: bool) { self.0.log.store(on, Ordering::Relaxed) }
    /// gzip text responses over 1 KB for clients that accept it.
    pub fn setCompression(&self, on: bool) { self.0.gzip.store(on, Ordering::Relaxed) }
    /// Offer HTTP/2 to HTTPS clients (on by default; browsers and curl use it when offered).
    pub fn setHttp2(&self, on: bool) { self.0.h2.store(on, Ordering::Relaxed) }
    /// Also serve HTTP/3 (QUIC, on the same port number over UDP) when serving HTTPS, and tell
    /// HTTP/1.1 and HTTP/2 clients about it with an Alt-Svc header. Off by default.
    pub fn setHttp3(&self, on: bool) { self.0.h3.store(on, Ordering::Relaxed) }

    /// After the handler: gzip and the access log, the same for HTTP/1.1 and HTTP/2.
    fn finish(&self, mut resp: NHttpResponse, method: &str, path: &str, started: std::time::Instant, gzip_ok: bool) -> NHttpResponse {
        if gzip_ok && resp.0.body.len() > 1024 && find(&resp.0.headers, "content-encoding").is_none()
            && find(&resp.0.headers, "content-type").is_some_and(|t| ["text/", "json", "javascript", "xml", "svg"].iter().any(|k| t.contains(k))) {
            let mut r2 = (*resp.0).clone();
            r2.body = crate::stdcompress::gzip_compress(&r2.body, 6);
            r2.headers.push(("Content-Encoding".into(), "gzip".into()));
            r2.headers.push(("Vary".into(), "Accept-Encoding".into()));
            resp = NHttpResponse(Arc::new(r2));
        }
        let h3 = self.0.h3_port.load(Ordering::Relaxed);
        if h3 > 0 && find(&resp.0.headers, "alt-svc").is_none() {
            let mut r2 = (*resp.0).clone();
            r2.headers.push(("Alt-Svc".into(), format!("h3=\":{}\"; ma=86400", h3)));
            resp = NHttpResponse(Arc::new(r2));
        }
        if self.0.log.load(Ordering::Relaxed) {
            crate::NLogger::new(s("http")).info(s(format!("{} {} -> {} ({} µs)", method, path, resp.0.status, started.elapsed().as_micros())));
        }
        resp
    }

    /// HTTP/3 on a UDP socket with the same port as the HTTPS server.
    fn start_h3(&self, sock: std::net::UdpSocket, cert: &ServerCert) -> Result<(), Str> {
        let id = match cert {
            ServerCert::Pem { chain, key } => crate::stdquic::ServerIdentity::from_pem(chain, key).map_err(|e| s(format!("HTTP/3: {}", e)))?,
            ServerCert::Pkcs12 { data, password } => crate::stdquic::ServerIdentity::from_pkcs12(data, password).map_err(|e| s(format!("HTTP/3: {}", e)))?,
        };
        let me = self.clone();
        let handler: crate::stdh3::Handler = Arc::new(move |r: crate::stdh3::H3Request| {
            let (path, query) = match r.path.split_once('?') { Some((p, q)) => (p.to_string(), parse_query(q)), None => (r.path.clone(), vec![]) };
            let started = std::time::Instant::now();
            let gzip_ok = me.0.gzip.load(Ordering::Relaxed)
                && find(&r.headers, "accept-encoding").is_some_and(|v| v.to_ascii_lowercase().contains("gzip"));
            let method = r.method.to_ascii_uppercase();
            let head = method == "HEAD";
            let req = Req { method: method.clone(), path: path.clone(), query, headers: r.headers, body: r.body, params: vec![], remote: r.remote };
            let resp = me.finish(me.dispatch(req), &method, &path, started, gzip_ok);
            crate::stdh3::H3Response { status: resp.0.status as u16, headers: resp.0.headers.clone(), body: if head { vec![] } else { resp.0.body.clone() } }
        });
        let me = self.clone();
        let max_body = self.0.max_body.load(Ordering::Relaxed);
        let h = std::thread::Builder::new().name("nova-http3".into())
            .spawn(move || crate::stdh3::serve(sock, Arc::new(id), handler, Box::new(move || me.isRunning()), max_body,
                                               std::env::var("NOVA_HTTP3_RETRY").is_ok_and(|v| v == "1"))).map_err(e2s)?;
        *self.0.h3_thread.lock().unwrap() = Some(h);
        self.0.h3_port.store(self.port(), Ordering::Relaxed);
        Ok(())
    }

    fn serve_h2(&self, t: Arc<TlsStream>, remote: String) {
        // it has to say something first; after that an open connection may be quiet for a while
        let mut greeting = [0; crate::stdh2::PREFACE.len()];
        let mut first = Timely::new(ArcTls(t.clone()), REQUEST_STEP);
        first.begin(REQUEST_HEAD);
        if first.read_exact(&mut greeting).is_err() { return t.close(); }
        t.set_timeout(Some(H2_QUIET / 24));
        let me = self.clone();
        let handler: Arc<dyn Fn(crate::stdh2::H2Request) -> crate::stdh2::H2Response + Send + Sync> = Arc::new(move |r| {
            let (path, query) = match r.path.split_once('?') { Some((p, q)) => (p.to_string(), parse_query(q)), None => (r.path.clone(), vec![]) };
            let started = std::time::Instant::now();
            let gzip_ok = me.0.gzip.load(Ordering::Relaxed)
                && find(&r.headers, "accept-encoding").is_some_and(|v| v.to_ascii_lowercase().contains("gzip"));
            let method = r.method.to_ascii_uppercase();
            let req = Req { method: method.clone(), path: path.clone(), query, headers: r.headers, body: r.body, params: vec![], remote: remote.clone() };
            let resp = me.finish(me.dispatch(req), &method, &path, started, gzip_ok);
            crate::stdh2::H2Response { status: resp.0.status as u16, headers: resp.0.headers.clone(), body: resp.0.body.clone() }
        });
        let limits = crate::stdh2::Limits { patience: answer_patience, running: self.0.h2_running.clone(), most: H2_REQUESTS, own: Default::default() };
        let requests = SharedRequests { t: t.clone(), running: limits.own.clone(), moving: crate::stdtls::Moving::new(t.raw(), t.written()) };
        crate::stdh2::serve(greeting.chain(requests), SharedAnswers { t: t.clone(), sent: 0 }, self.0.max_body.load(Ordering::Relaxed), limits, handler);
        t.close();
    }
    pub fn port(&self) -> i64 { self.0.port.load(Ordering::Relaxed) }
    pub fn isRunning(&self) -> bool { self.0.running.load(Ordering::Relaxed) }

    fn dispatch(&self, mut req: Req) -> NHttpResponse {
        let method = if req.method == "HEAD" { "GET".to_string() } else { req.method.clone() };
        let parts: Vec<String> = split_path(&req.path).into_iter().map(String::from).collect();
        let parts: Vec<&str> = parts.iter().map(|x| x.as_str()).collect();
        let mut allowed = vec![];
        let mut chosen = None;
        {
            let routes = self.0.routes.lock().unwrap();
            for r in routes.iter() {
                if let Some(params) = match_route(&r.segs, &parts) {
                    if r.method == method || r.method == "*" { chosen = Some((r.handler.clone(), params)); break; }
                    allowed.push(r.method.clone());
                }
            }
        }
        let Some((h, params)) = chosen else {
            if !allowed.is_empty() {
                return NHttpResponse::status(405).withHeader(s("Allow"), s(allowed.join(", ")));
            }
            return NHttpResponse::status(404);
        };
        req.params = params;
        let what = format!("{} {}", req.method, req.path);
        crate::conc::defer_panics(true);
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| h(NHttpRequest(Arc::new(req)))));
        crate::conc::defer_panics(false);
        match r {
            Ok(resp) => resp,
            Err(e) => {
                let m = e.downcast_ref::<String>().cloned().or_else(|| e.downcast_ref::<&str>().map(|x| x.to_string())).unwrap_or_default();
                crate::NLogger::new(s("http")).error(s(format!("handler for {} failed: {}", what, m)));
                NHttpResponse::status(500)
            }
        }
    }

    fn serve_conn(&self, st: TcpStream, tls: Option<Arc<crate::stdtls::backend::ServerCtx>>) {
        let remote = st.peer_addr().map(|a| a.to_string()).unwrap_or_default();
        let _ = st.set_nodelay(true);
        match tls {
            None => {
                let Ok(w) = st.try_clone() else { return };
                let Ok(c) = st.try_clone() else { return };
                let upgrade: Upgrade = Box::new(move || TlsStream::plain(c).ok().map(Arc::new));
                if let Some(reader) = self.serve_stream(st, Answers::Plain(w), remote, upgrade, true) {
                    let st = reader.into_inner().r;
                    let _ = st.set_read_timeout(None);
                    self.park(st);           // false (too many idle): it is dropped, which closes it
                }
            }
            Some(ctx) => {
                let Ok(t) = TlsStream::accept(st, &ctx, crate::stdtls::SERVER_HANDSHAKE) else { return };
                let t = Arc::new(t);
                if t.alpn().as_deref() == Some("h2") { return self.serve_h2(t, remote); }
                let (t2, taken) = (t.clone(), Arc::new(AtomicBool::new(false)));
                let upgrade: Upgrade = { let taken = taken.clone(); Box::new(move || { taken.store(true, Ordering::Relaxed); t2.set_timeout(None); Some(t2) }) };
                self.serve_stream(ArcTls(t.clone()), Answers::Tls(t.clone()), remote, upgrade, false);
                // a WebSocket closes it itself, maybe on another thread, after its last frame
                if !taken.load(Ordering::Relaxed) { t.close(); }
            }
        }
    }

    /// Serve requests until the connection closes. With `quiet` (plain TCP), a keep-alive
    /// connection that stays quiet for IDLE_AFTER between requests is handed back (Some) to be
    /// parked rather than holding this thread.
    fn serve_stream<R: Read + ReadTimeout + Send + 'static>(&self, r: R, mut w: Answers, remote: String, upgrade: Upgrade, quiet: bool) -> Option<BufReader<Timely<R>>> {
        let mut r = BufReader::new(Timely::new(r, REQUEST_STEP));
        let mut upgrade_hook = Some(upgrade);
        let mut first = true;
        loop {
            if quiet && !first {
                if r.buffer().is_empty() {
                    // wait a little for the next request on this thread, then park the connection;
                    // when many threads are busy, park at once
                    let busy = self.0.active.load(Ordering::Relaxed) >= 256;
                    let wait = if busy { std::time::Duration::from_millis(1) } else { IDLE_AFTER };
                    // (on the stream itself: on Windows a cloned socket keeps its own timeout)
                    r.get_ref().r.read_timeout(Some(wait));
                    match r.fill_buf() {
                        Ok([]) => return None,
                        Ok(_) => {}
                        Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => {
                            if self.isRunning() { return Some(r); }
                            return None;
                        }
                        Err(_) => return None,
                    }
                    r.get_ref().r.read_timeout(Some(REQUEST_STEP));
                }
            }
            first = false;
            r.get_mut().begin(REQUEST_HEAD);
            let mut line = String::new();
            match r.read_line(&mut line) { Ok(0) | Err(_) => return None, Ok(_) => {} }
            let line = line.trim_end_matches(['\r', '\n']).to_string();
            if line.is_empty() { continue; }
            let fail = |w: &mut Answers, code: i64, msg: &str| {
                let _ = NHttpResponse::text(s(format!("{}: {}", reason(code), msg)), code).write_to(w, false, false);
            };
            let mut it = line.split_whitespace();
            let (Some(method), Some(target), Some(version)) = (it.next(), it.next(), it.next()) else { fail(&mut w, 400, "bad request line"); return None };
            let headers = match read_headers(&mut r) { Ok(h) => h, Err((c, m)) => { fail(&mut w, c, &m); return None } };
            r.get_mut().end();
            let body = match read_body(&mut r, &headers, self.0.max_body.load(Ordering::Relaxed), false) {
                Ok(b) => b, Err((c, m)) => { fail(&mut w, c, &m); return None }
            };
            let conn = find(&headers, "connection").unwrap_or("").to_ascii_lowercase();
            let keep = if version == "HTTP/1.0" { conn.contains("keep-alive") } else { !conn.contains("close") };
            let (path, query) = match target.split_once('?') { Some((p, q)) => (p, parse_query(q)), None => (target, vec![]) };
            let started = std::time::Instant::now();
            let gzip_ok = self.0.gzip.load(Ordering::Relaxed)
                && find(&headers, "accept-encoding").is_some_and(|v| v.to_ascii_lowercase().contains("gzip"));
            let mut req = Req { method: method.to_ascii_uppercase(), path: path.to_string(), query, headers, body, params: vec![], remote: remote.clone() };
            if req.method == "GET" {
                if let Some((h, params)) = self.find_ws(&req.path) {
                    let upgrade = find(&req.headers, "upgrade").is_some_and(|u| u.eq_ignore_ascii_case("websocket"));
                    let Some(key) = find(&req.headers, "sec-websocket-key").map(|k| k.trim().to_string()).filter(|_| upgrade) else {
                        let _ = NHttpResponse::text(s("this endpoint takes WebSocket connections"), 426).withHeader(s("Upgrade"), s("websocket")).write_to(&mut w, false, false);
                        return None;
                    };
                    let hs = format!("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {}\r\n\r\n", ws_accept(&key));
                    if w.write_all(hs.as_bytes()).and_then(|_| w.flush()).is_err() { return None; }
                    req.params = params;
                    let ws = NWebSocket::new(r.buffer(), (upgrade_hook.take().unwrap())()?, false);
                    let ws2 = ws.clone();
                    crate::conc::defer_panics(true);
                    let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| h(NHttpRequest(Arc::new(req)), ws2)));
                    crate::conc::defer_panics(false);
                    if res.is_err() { ws.close(1011, s("server error")); } else { ws.close(1000, s("")); }
                    return None;
                }
            }
            let head = req.method == "HEAD";
            let (m, p) = (req.method.clone(), req.path.clone());
            let resp = self.finish(self.dispatch(req), &m, &p, started, gzip_ok);
            if resp.write_to(&mut w, head, keep && self.isRunning()).is_err() || !keep { return None; }
        }
    }

    /// Start serving in the background. Port 0 picks a free port; the chosen port is returned.
    pub fn start(&self, port: i64, host: Str) -> Result<i64, Str> { self.start_with(port, host, None) }

    /// Serve HTTPS with this certificate.
    pub fn startTls(&self, port: i64, certificate: NTlsCertificate, host: Str) -> Result<i64, Str> {
        let alpn: Vec<String> = if self.0.h2.load(Ordering::Relaxed) { vec!["h2".into(), "http/1.1".into()] } else { vec!["http/1.1".into()] };
        let ctx = crate::stdtls::backend::server_ctx(&certificate.0, &alpn).map_err(s)?;
        if !self.0.h3.load(Ordering::Relaxed) { return self.start_with(port, host, Some(Arc::new(ctx))); }
        if self.isRunning() { return Err(s("the server is already running")); }
        let (l, udp) = listen_with_udp(port, host.as_str(), |a| std::net::UdpSocket::bind(a))?;
        let p = self.start_on(l, Some(Arc::new(ctx)))?;
        if let Err(e) = self.start_h3(udp, &certificate.0) { self.stop(); return Err(e); }
        Ok(p)
    }
    pub fn listenTls(&self, port: i64, certificate: NTlsCertificate, host: Str) -> Result<(), Str> {
        let p = self.startTls(port, certificate, host.clone())?;
        crate::NLogger::new(s("http")).info(s(format!("listening on https://{}:{}", host.as_str(), p)));
        let h = self.0.accept.lock().unwrap().take();
        if let Some(h) = h { let _ = h.join(); }
        Ok(())
    }

    fn start_with(&self, port: i64, host: Str, tls: Option<Arc<crate::stdtls::backend::ServerCtx>>) -> Result<i64, Str> {
        if self.isRunning() { return Err(s("the server is already running")); }
        self.start_on(listen_tcp(port, host.as_str())?, tls)
    }
    fn start_on(&self, l: TcpListener, tls: Option<Arc<crate::stdtls::backend::ServerCtx>>) -> Result<i64, Str> {
        let p = l.local_addr().map(|a| a.port() as i64).map_err(e2s)?;
        self.0.port.store(p, Ordering::Relaxed);
        self.0.running.store(true, Ordering::Relaxed);
        let me = self.clone();
        let h = std::thread::Builder::new().name("nova-http-accept".into()).spawn(move || {
            for st in l.incoming() {
                if !me.isRunning() { break; }
                let Ok(st) = st else { continue };
                me.spawn_conn(st, tls.clone());
            }
        }).map_err(e2s)?;
        *self.0.accept.lock().unwrap() = Some(h);
        Ok(p)
    }
    /// Start and keep serving until `stop()` is called (from a handler or another thread).
    pub fn listen(&self, port: i64, host: Str) -> Result<(), Str> {
        let p = self.start(port, host.clone())?;
        crate::NLogger::new(s("http")).info(s(format!("listening on http://{}:{}", host.as_str(), p)));
        let h = self.0.accept.lock().unwrap().take();
        if let Some(h) = h { let _ = h.join(); }
        Ok(())
    }
    pub fn stop(&self) {
        if !self.0.running.swap(false, Ordering::Relaxed) { return; }
        let port = self.port();
        let _ = TcpStream::connect_timeout(&std::net::SocketAddr::from(([127, 0, 0, 1], port as u16)), std::time::Duration::from_secs(1));
        let h = self.0.accept.lock().unwrap().take();
        if let Some(h) = h { let _ = h.join(); }
        let h = self.0.h3_thread.lock().unwrap().take();
        if let Some(h) = h { let _ = h.join(); }
        self.0.h3_port.store(0, Ordering::Relaxed);
    }
}

// ---------------------------------------------------------------- client

static TIMEOUT_MS: AtomicI64 = AtomicI64::new(30_000);

pub struct NHttp;
pub(crate) struct Url { host: String, port: u16, target: String, tls: bool }
impl Url {
    /// The host, and the port if it isn't the usual one, as in a URL and the `Host` header.
    fn authority(&self) -> String {
        let host = if self.host.contains(':') { format!("[{}]", self.host) } else { self.host.clone() };         // IPv6
        if self.port == if self.tls { 443 } else { 80 } { host } else { format!("{host}:{}", self.port) }
    }
    fn same_server(&self, other: &Url) -> bool { self.tls == other.tls && self.port == other.port && self.host.eq_ignore_ascii_case(&other.host) }
}
pub(crate) fn parse_url(u: &str) -> Result<Url, Str> {
    let (rest, tls) = if let Some(r) = u.strip_prefix("http://") { (r, false) }
        else if let Some(r) = u.strip_prefix("https://") { (r, true) }
        else { return Err(s(format!("'{}' is not an http:// or https:// URL", u))) };
    let (authority, target) = match rest.find(['/', '?']) { Some(i) => (&rest[..i], &rest[i..]), None => (rest, "/") };
    let target = if target.starts_with('?') { format!("/{}", target) } else { target.to_string() };
    let target = target.split('#').next().unwrap_or("/").to_string();
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) if !p.ends_with(']') =>                    // (that would be all of an IPv6 address)
            (h.trim_matches(['[', ']']).to_string(), p.parse().map_err(|_| s(format!("bad port in '{}'", u)))?),
        _ => (authority.trim_matches(['[', ']']).to_string(), if tls { 443 } else { 80 }),
    };
    if host.is_empty() { return Err(s(format!("no host in '{}'", u))); }
    Ok(Url { host, port, target, tls })
}

static HTTP2: AtomicBool = AtomicBool::new(true);
static HTTP3: AtomicBool = AtomicBool::new(false);
static CLIENT_TLS: Mutex<ClientOptions> = Mutex::new(ClientOptions { roots_pem: Vec::new(), only_these_roots: false, insecure: false, alpn: Vec::new(), server_name: None, system_tls: false, max_tls12: false });

type Exchanged = (i64, Vec<(String, String)>, Vec<u8>);

fn exchange<R: Read, W: Write>(r: R, mut w: W, req: &str, body: Option<&[u8]>, method: &str, host: &str) -> Result<Exchanged, Str> {
    w.write_all(req.as_bytes()).map_err(e2s)?;
    if let Some(b) = body { w.write_all(b).map_err(e2s)?; }
    w.flush().map_err(e2s)?;
    let mut r = BufReader::new(r);
    let mut status_line = String::new();
    r.read_line(&mut status_line).map_err(|e| s(format!("no response from {}: {}", host, e)))?;
    let status: i64 = status_line.split_whitespace().nth(1).and_then(|c| c.parse().ok())
        .ok_or_else(|| s(format!("bad response from {}: '{}'", host, status_line.trim())))?;
    let mut hdrs = read_headers(&mut r).map_err(|(_, m)| s(m))?;
    let mut rbody = if method == "HEAD" || status == 204 || status == 304 { vec![] }
        else { read_body(&mut r, &hdrs, 256 << 20, true).map_err(|(_, m)| s(m))? };
    if find(&hdrs, "content-encoding").is_some_and(|e| e.eq_ignore_ascii_case("gzip")) && !rbody.is_empty() {
        rbody = crate::stdcompress::gzip_decompress(&rbody, 1 << 30).map_err(|e| s(format!("{}: {}", host, e)))?;
        hdrs.retain(|(k, _)| !k.eq_ignore_ascii_case("content-encoding") && !k.eq_ignore_ascii_case("content-length"));
    }
    Ok((status, hdrs, rbody))
}

/// Where a redirect from `url` (which is `from`) leads.
fn redirect_to(url: &str, from: &Url, location: &str) -> Result<String, Str> {
    let scheme = if from.tls { "https" } else { "http" };
    let refuse = |why: &str| Err(s(format!("{url} redirects to '{}', {why}", location.escape_debug())));
    if location.chars().any(char::is_control) { return refuse("which isn't a valid address"); }
    let name = &location[..location.find(['/', '?', '#']).unwrap_or(location.len())];
    let to = match name.split_once(':') {
        Some((kind, _)) if kind.starts_with(|c: char| c.is_ascii_alphabetic()) && kind.chars().all(|c| c.is_ascii_alphanumeric() || "+-.".contains(c)) => {
            let (kind, rest) = (kind.to_ascii_lowercase(), &location[kind.len() + 1..]);
            if !["http", "https"].contains(&kind.as_str()) || !rest.starts_with("//") { return refuse("which is not an http:// or https:// URL"); }
            format!("{kind}:{rest}")
        }
        _ if location.starts_with("//") => format!("{scheme}:{location}"),
        _ => format!("{scheme}://{}{}{location}", from.authority(), if location.starts_with('/') { "" } else { "/" }),
    };
    if from.tls && to.starts_with("http:") { return refuse("which isn't encrypted, so Nova doesn't follow it"); }
    Ok(to)
}

/// Headers that are for one server alone.
const CREDENTIALS: [&str; 3] = ["authorization", "cookie", "proxy-authorization"];
/// Headers that describe a request's body.
const ABOUT_BODY: [&str; 4] = ["content-type", "content-encoding", "content-language", "content-location"];
fn without(headers: &mut Vec<(Str, Str)>, names: &[&str]) { headers.retain(|(k, _)| !names.iter().any(|n| k.as_str().trim().eq_ignore_ascii_case(n))) }

/// Request headers for HTTP/2 and HTTP/3 (lowercase names; the host goes in :authority).
fn h2_headers(headers: &[(Str, Str)], body: Option<&[u8]>) -> Vec<(String, String)> {
    let mut hs: Vec<(String, String)> = vec![("user-agent".into(), "nova".into()), ("accept".into(), "*/*".into()), ("accept-encoding".into(), "gzip".into())];
    let mut has_type = false;
    for (k, v) in headers {
        if k.as_str().eq_ignore_ascii_case("content-type") { has_type = true; }
        hs.retain(|(n, _)| !n.eq_ignore_ascii_case(k.as_str()));
        hs.push((k.as_str().to_ascii_lowercase(), v.as_str().replace(['\r', '\n'], " ")));
    }
    if let Some(b) = body {
        if !has_type { hs.push(("content-type".into(), "text/plain; charset=utf-8".into())); }
        hs.push(("content-length".into(), b.len().to_string()));
    }
    hs
}

impl NHttp {
    pub fn setTimeout(d: NDuration) { TIMEOUT_MS.store(d.millis().max(1), Ordering::Relaxed) }
    /// Also trust these certificates (PEM) for https:// requests.
    pub fn trust(pem: Str) { CLIENT_TLS.lock().unwrap().roots_pem.push(pem.as_str().into()) }
    /// Use HTTP/2 for https:// when the server offers it (on by default).
    pub fn setHttp2(on: bool) { HTTP2.store(on, Ordering::Relaxed) }
    /// Try HTTP/3 (QUIC) first for https:// URLs; servers that don't answer over UDP get
    /// HTTP/2 or HTTP/1.1 instead. Off by default.
    pub fn setHttp3(on: bool) { HTTP3.store(on, Ordering::Relaxed) }
    /// Close the HTTP/3 connections kept for reuse.
    pub fn closeConnections() { crate::stdh3::close_all() }
    /// Skip certificate checks for https:// requests. For local testing only.
    pub fn acceptInvalidCertificates(on: bool) { CLIENT_TLS.lock().unwrap().insecure = on }
    pub fn urlEncode(t: Str) -> Str { s(url_encode(t.as_str())) }
    pub fn urlDecode(t: Str) -> Str { s(url_decode(t.as_str(), true)) }

    pub fn send(method: Str, url: Str, body: Option<Str>, headers: &NMap<Str, Str>) -> Result<NHttpResponse, Str> {
        let mut method = method.as_str().to_ascii_uppercase();
        let mut url = url.as_str().to_string();
        let mut body = body.map(|b| b.as_str().as_bytes().to_vec());
        let mut headers: Vec<(Str, Str)> = headers.keys.iter().cloned().zip(headers.vals.iter().cloned()).collect();
        for _ in 0..6 {
            let u = parse_url(&url)?;
            let timeout = std::time::Duration::from_millis(TIMEOUT_MS.load(Ordering::Relaxed) as u64);
            let host_hdr = u.authority();
            let mut req = format!("{} {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: nova\r\nAccept: */*\r\nAccept-Encoding: gzip\r\nConnection: close\r\n", method, u.target, host_hdr);
            let mut has_type = false;
            for (k, v) in &headers {
                if k.as_str().eq_ignore_ascii_case("content-type") { has_type = true; }
                if ["host", "content-length", "connection"].iter().any(|h| k.as_str().eq_ignore_ascii_case(h)) { continue; }
                req += &format!("{}: {}\r\n", k.as_str(), v.as_str().replace(['\r', '\n'], " "));
            }
            if let Some(b) = &body {
                if !has_type { req += "Content-Type: text/plain; charset=utf-8\r\n"; }
                req += &format!("Content-Length: {}\r\n", b.len());
            }
            req += "\r\n";
            let h3 = if u.tls && HTTP3.load(Ordering::Relaxed) {
                let opts = CLIENT_TLS.lock().unwrap().clone();
                let hs = h2_headers(&headers, body.as_deref());
                match crate::stdh3::request(&u.host, u.port, &method, &host_hdr, &u.target, &hs, body.as_deref(), &opts, timeout,
                                            crate::stdtls::verify_chain) {
                    Ok((status, mut hdrs, mut rbody)) => {
                        if find(&hdrs, "content-encoding").is_some_and(|e| e.eq_ignore_ascii_case("gzip")) && !rbody.is_empty() {
                            rbody = crate::stdcompress::gzip_decompress(&rbody, 1 << 30).map_err(|e| s(format!("{}: {}", u.host, e)))?;
                            hdrs.retain(|(k, _)| !k.eq_ignore_ascii_case("content-encoding") && !k.eq_ignore_ascii_case("content-length"));
                        }
                        hdrs.push(("x-nova-http-version".into(), "3".into()));
                        Some((status as i64, hdrs, rbody))
                    }
                    Err(e) if e.no_answer => None,
                    Err(e) => return Err(s(format!("{}: {}", u.host, e.message))),
                }
            } else { None };
            let connect = || -> Result<TcpStream, Str> {
                let sock = connect_any(&u.host, u.port as i64, Some(timeout))?;
                let _ = sock.set_nodelay(true);
                Ok(sock)
            };
            let (status, hdrs, rbody) = if let Some(r) = h3 { r } else if u.tls {
                let sock = connect()?;
                let mut opts = CLIENT_TLS.lock().unwrap().clone();
                if HTTP2.load(Ordering::Relaxed) { opts.alpn = vec!["h2".into(), "http/1.1".into()]; }
                let t = TlsStream::connect(sock, &u.host, &opts, timeout).map_err(|e| s(format!("{}: {}", u.host, e)))?;
                t.set_timeout(Some(timeout));
                let r = if t.alpn().as_deref() == Some("h2") {
                    // HTTP/2: same request, framed and with compressed headers
                    let hs = h2_headers(&headers, body.as_deref());
                    let mut st: &TlsStream = &t;
                    crate::stdh2::request(&mut st, &method, &host_hdr, &u.target, &hs, body.as_deref())
                        .map_err(|e| s(format!("{}: {}", u.host, e)))
                        .and_then(|(status, mut hdrs, mut rbody)| {
                            if find(&hdrs, "content-encoding").is_some_and(|e| e.eq_ignore_ascii_case("gzip")) && !rbody.is_empty() {
                                rbody = crate::stdcompress::gzip_decompress(&rbody, 1 << 30).map_err(|e| s(format!("{}: {}", u.host, e)))?;
                                hdrs.retain(|(k, _)| !k.eq_ignore_ascii_case("content-encoding") && !k.eq_ignore_ascii_case("content-length"));
                            }
                            hdrs.push(("x-nova-http-version".into(), "2".into()));
                            Ok((status, hdrs, rbody))
                        })
                } else {
                    exchange(&t, &t, &req, body.as_deref(), &method, &u.host)
                };
                t.close();
                r?
            } else {
                let sock = connect()?;
                let _ = sock.set_read_timeout(Some(timeout));
                let _ = sock.set_write_timeout(Some(timeout));
                let w = sock.try_clone().map_err(e2s)?;
                exchange(sock, w, &req, body.as_deref(), &method, &u.host)?
            };
            if [301, 302, 303, 307, 308].contains(&status) {
                if let Some(loc) = find(&hdrs, "location") {
                    let to = redirect_to(&url, &u, loc)?;
                    // what lets us in here is nobody else's business, and stays off when the way leads back
                    if !parse_url(&to)?.same_server(&u) { without(&mut headers, &CREDENTIALS); }
                    url = to;
                    if (status == 303 && method != "HEAD") || ((status == 301 || status == 302) && method == "POST") {
                        method = "GET".into();
                        body = None;
                        without(&mut headers, &ABOUT_BODY);
                    }
                    continue;
                }
            }
            return Ok(NHttpResponse(Arc::new(Resp { status, headers: hdrs, body: rbody })));
        }
        Err(s("too many redirects"))
    }
    pub fn get(url: Str) -> Result<NHttpResponse, Str> { Self::send(s("GET"), url, None, &NMap::new()) }
    pub fn getWith(url: Str, headers: &NMap<Str, Str>) -> Result<NHttpResponse, Str> { Self::send(s("GET"), url, None, headers) }
    pub fn delete(url: Str) -> Result<NHttpResponse, Str> { Self::send(s("DELETE"), url, None, &NMap::new()) }
    pub fn post(url: Str, body: Str, contentType: Str) -> Result<NHttpResponse, Str> {
        let mut h = NMap::new(); h.put(s("Content-Type"), contentType);
        Self::send(s("POST"), url, Some(body), &h)
    }
    pub fn put(url: Str, body: Str, contentType: Str) -> Result<NHttpResponse, Str> {
        let mut h = NMap::new(); h.put(s("Content-Type"), contentType);
        Self::send(s("PUT"), url, Some(body), &h)
    }
    pub fn postJson(url: Str, v: NJson) -> Result<NHttpResponse, Str> { Self::post(url, s(v.show()), s("application/json")) }
    pub fn putJson(url: Str, v: NJson) -> Result<NHttpResponse, Str> { Self::put(url, s(v.show()), s("application/json")) }
}

// ---------------------------------------------------------------- TLS

use crate::stdtls::{ClientOptions, Engine, Io, ServerCert, TlsStream};

/// Options for TLS clients: extra trusted certificates, ALPN protocols.
#[derive(Clone, Default)]
pub struct NTlsOptions(ClientOptions);
impl Show for NTlsOptions {
    fn show(&self) -> String { format!("TlsOptions(extraRoots={}, verify={})", self.0.roots_pem.len(), !self.0.insecure) }
}
impl NTlsOptions {
    pub fn create() -> NTlsOptions { NTlsOptions::default() }
    /// Also trust these certificates (PEM): your own CA, or a self-signed server certificate.
    pub fn trust(&self, pem: Str) -> NTlsOptions { let mut o = self.clone(); o.0.roots_pem.push(pem.as_str().into()); o }
    /// Trust only these certificates, not the system's.
    pub fn trustOnly(&self, pem: Str) -> NTlsOptions { let mut o = self.trust(pem); o.0.only_these_roots = true; o }
    /// Don't check the server's certificate at all. For local testing only: anyone can intercept.
    pub fn acceptInvalidCertificates(&self) -> NTlsOptions { let mut o = self.clone(); o.0.insecure = true; o }
    /// Check the server's certificate against this name (and send it as SNI) instead of the host.
    pub fn serverName(&self, name: Str) -> NTlsOptions { let mut o = self.clone(); o.0.server_name = Some(name.as_str().into()); o }
    pub fn alpn(&self, protocols: Vec<Str>) -> NTlsOptions {
        let mut o = self.clone();
        o.0.alpn = protocols.iter().map(|p| p.as_str().to_string()).collect();
        o
    }
}

/// A server certificate with its private key.
#[derive(Clone)]
pub struct NTlsCertificate(ServerCert);
impl Show for NTlsCertificate { fn show(&self) -> String { "TlsCertificate(…)".into() } }
impl NTlsCertificate {
    pub fn fromPem(certificateChain: Str, privateKey: Str) -> Result<NTlsCertificate, Str> {
        if crate::stdtls::pem_blocks(certificateChain.as_str(), "CERTIFICATE").is_empty() { return Err(s("the certificate text has no PEM certificate in it")); }
        if crate::stdtls::pem_blocks(privateKey.as_str(), "PRIVATE KEY").is_empty() { return Err(s("the key text has no PEM private key in it")); }
        Ok(NTlsCertificate(ServerCert::Pem { chain: certificateChain.as_str().into(), key: privateKey.as_str().into() }))
    }
    pub fn fromFiles(certificateFile: Str, keyFile: Str) -> Result<NTlsCertificate, Str> {
        let c = std::fs::read_to_string(certificateFile.as_str()).map_err(|e| s(format!("can't read {}: {}", certificateFile.as_str(), e)))?;
        let k = std::fs::read_to_string(keyFile.as_str()).map_err(|e| s(format!("can't read {}: {}", keyFile.as_str(), e)))?;
        Self::fromPem(s(c), s(k))
    }
    pub fn fromPkcs12(bytes: &Vec<u8>, password: Str) -> Result<NTlsCertificate, Str> {
        Ok(NTlsCertificate(ServerCert::Pkcs12 { data: bytes.clone(), password: password.as_str().into() }))
    }
}

/// What has been read from a connection and not been asked for yet: `data` from `at` on. Before
/// `searched` there is no end of a line.
#[derive(Default)]
struct Held { data: Vec<u8>, at: usize, searched: usize }

/// How much is read at a time, also for whoever asks for less: a small read empties the socket like
/// a large one (a system answers a close with bytes unread by dropping what isn't sent yet), and the
/// next ones cost no call to the system.
const BLOCK: usize = 16384;

impl Held {
    fn bytes(&self) -> &[u8] { &self.data[self.at..] }
    fn skip(&mut self, n: usize) {
        self.at += n;
        if self.at >= self.data.len() { *self = Held::default(); }       // (and its memory goes)
    }
    fn take(&mut self, n: usize) -> Vec<u8> {
        let n = n.min(self.bytes().len());
        if self.at == 0 && n == self.data.len() && 2 * n >= self.data.capacity() { return std::mem::take(self).data; }
        let part = self.bytes()[..n].to_vec();
        self.skip(n);
        part
    }
    /// The next `n` bytes as a line, without its end.
    fn text(&mut self, n: usize) -> Str {
        let line = s(String::from_utf8_lossy(&self.bytes()[..n]).trim_end_matches(['\n', '\r']));
        self.skip(n);
        line
    }
    fn line(&mut self) -> Option<Str> {
        let from = self.searched.max(self.at);
        match self.data[from..].iter().position(|&b| b == b'\n') {
            Some(i) => Some(self.text(from + i + 1 - self.at)),
            None => { self.searched = self.data.len(); None }
        }
    }
    /// One step of reading, straight into here: bytes that have left the socket can't get lost. The
    /// memory for what didn't come goes again: many connections may be waiting.
    fn fill(&mut self, e: &mut dyn Engine, block: usize) -> Result<Io<usize>, String> {
        if self.at > self.data.len() / 2 {
            self.data.drain(..self.at);
            self.searched = self.searched.saturating_sub(self.at);
            self.at = 0;
        }
        let old = self.data.len();
        // (a new large block costs nothing until it's filled; writing zeros to an old one does)
        if old == 0 { self.data = vec![0; block]; } else { self.data.resize(old + block, 0); }
        let r = e.read(&mut self.data[old..]);
        self.data.truncate(old + if let Ok(Io::Done(n)) = r { n } else { 0 });
        if self.data.len() < BLOCK / 2 { self.data.shrink_to_fit(); }    // (more isn't copied each time)
        r
    }
}

/// A connection with what is held from it. Whoever reads takes a turn for all of one call, so that
/// each gets connected bytes and none waits for the socket while another one has what it wants.
/// A reader that gives up, for whatever reason, leaves what there is to the next.
struct TlsConn { st: Arc<TlsStream>, held: Mutex<Held> }

impl TlsConn {
    fn new(st: Arc<TlsStream>, data: Vec<u8>) -> TlsConn { TlsConn { st, held: Mutex::new(Held { data, ..Default::default() }) } }
    fn held(&self) -> std::sync::MutexGuard<'_, Held> { self.held.lock().unwrap_or_else(|e| e.into_inner()) }

    /// Reads until `want` finds what it wants. It's asked once more at the end of the connection, or
    /// when the time is up. For the one whose turn it is.
    fn next<T>(&self, block: usize, timeout: Option<std::time::Duration>, mut want: impl FnMut(&mut Held, bool) -> Option<T>) -> Option<T> {
        loop {
            if let Some(found) = want(&mut self.held(), false) { return Some(found); }
            if let Ok(0) | Err(_) = self.st.drive(timeout, |e| self.held().fill(e, block)) { return want(&mut self.held(), true); }
        }
    }
    fn get<T>(&self, block: usize, want: impl FnMut(&mut Held, bool) -> Option<T>) -> Option<T> {
        let timeout = self.st.timeout();
        let _turn = self.st.readers.take(timeout).ok()?;
        self.next(block, timeout, want)
    }
    /// The same in async code: waiting gives the thread back.
    async fn get_async<T>(&self, block: usize, mut want: impl FnMut(&mut Held, bool) -> Option<T>) -> Option<T> {
        std::future::poll_fn(|cx| crate::conc::poll_turn(cx, 1)).await;      // what is held already is there at once
        let _turn = self.st.readers.take_async(None).await.ok()?;
        loop {
            if let Some(found) = want(&mut self.held(), false) { return Some(found); }
            if let Ok(0) | Err(_) = self.st.drive_async(None, |e| self.held().fill(e, block)).await { return want(&mut self.held(), true); }
        }
    }
}

// what the ways of reading want: (what is held, is that all?)
fn a_line(h: &mut Held, ended: bool) -> Option<Str> {
    h.line().or_else(|| { let n = h.bytes().len(); (ended && n > 0).then(|| h.text(n)) })
}
fn some(n: usize) -> impl FnMut(&mut Held, bool) -> Option<Vec<u8>> { move |h, _| (!h.bytes().is_empty()).then(|| h.take(n)) }
/// How many bytes `read` may give at once, and how many to read for them.
fn sizes(max: i64) -> (usize, usize) { let n = max.clamp(1, 1 << 24) as usize; (n, n.max(BLOCK)) }

/// A TLS connection (client or server side).
#[derive(Clone)]
pub struct NTlsConnection(Arc<TlsConn>);
impl PartialEq for NTlsConnection { fn eq(&self, o: &Self) -> bool { Arc::ptr_eq(&self.0, &o.0) } }
impl Show for NTlsConnection { fn show(&self) -> String { format!("TlsConnection({})", self.0.st.peer) } }

const HANDSHAKE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(20);

impl NTlsConnection {
    fn wrap(st: TlsStream) -> NTlsConnection { NTlsConnection(Arc::new(TlsConn::new(Arc::new(st), Vec::new()))) }

    pub fn connect(host: Str, port: i64, options: Option<NTlsOptions>, timeout: Option<NDuration>) -> Result<NTlsConnection, Str> {
        let t = timeout.map(|t| t.std()).unwrap_or(HANDSHAKE_TIMEOUT);
        let sock = connect_any(host.as_str(), port, Some(t))?;
        let _ = sock.set_nodelay(true);
        let opts = options.map(|o| o.0).unwrap_or_default();
        let st = TlsStream::connect(sock, host.as_str(), &opts, t).map_err(|e| s(format!("{}:{}: {}", host.as_str(), port, e)))?;
        Ok(Self::wrap(st))
    }
    pub async fn connect_async(host: Str, port: i64, options: Option<NTlsOptions>, timeout: Option<NDuration>) -> Result<NTlsConnection, Str> {
        crate::conc::Task::spawn_thread(move || NTlsConnection::connect(host, port, options, timeout)).wait().await
    }
    pub fn peerAddress(&self) -> Str { s(self.0.st.peer.as_str()) }
    pub fn alpnProtocol(&self) -> Option<Str> { self.0.st.alpn().map(s) }
    pub fn setTimeout(&self, t: Option<NDuration>) { self.0.st.set_timeout(t.map(|t| t.std())) }

    pub fn readLine(&self) -> Option<Str> { self.0.get(BLOCK, a_line) }
    pub fn read(&self, max: i64) -> Vec<u8> { let (n, block) = sizes(max); self.0.get(block, some(n)).unwrap_or_default() }
    pub fn readAll(&self) -> Str {
        let all = self.0.get(4 * BLOCK, |h, ended| ended.then(|| { let n = h.bytes().len(); h.take(n) }));
        s(String::from_utf8_lossy(&all.unwrap_or_default()))
    }
    pub fn write(&self, text: Str) -> Result<(), Str> { self.writeBytes(&text.as_str().as_bytes().to_vec()) }
    pub fn writeLine(&self, text: Str) -> Result<(), Str> { self.write(s(format!("{}\n", text.as_str()))) }
    pub fn writeBytes(&self, b: &Vec<u8>) -> Result<(), Str> { self.0.st.write_all_bytes(b).map_err(e2s) }
    pub fn close(&self) { self.0.st.close() }

    // async versions: waiting on the socket gives the thread back
    pub async fn readLine_async(&self) -> Option<Str> { self.0.get_async(BLOCK, a_line).await }
    pub async fn read_async(&self, max: i64) -> Vec<u8> { let (n, block) = sizes(max); self.0.get_async(block, some(n)).await.unwrap_or_default() }
    pub async fn writeBytes_async(&self, b: &Vec<u8>) -> Result<(), Str> { self.0.st.write_async(b).await.map_err(e2s) }
    pub async fn write_async(&self, text: Str) -> Result<(), Str> { self.writeBytes_async(&text.as_str().as_bytes().to_vec()).await }
    pub async fn writeLine_async(&self, text: Str) -> Result<(), Str> { self.write_async(s(format!("{}\n", text.as_str()))).await }
}

/// Accepts TLS connections.
#[derive(Clone)]
pub struct NTlsListener(Arc<TlsAccept>, i64);
impl PartialEq for NTlsListener { fn eq(&self, o: &Self) -> bool { Arc::ptr_eq(&self.0, &o.0) } }
impl Show for NTlsListener { fn show(&self) -> String { format!("TlsListener(port={})", self.1) } }

/// Each handshake runs on a thread of its own, so that a client that is slow or says nothing holds
/// up no other. New clients are taken in only while somebody waits in `accept`.
struct TlsAccept { listener: TcpListener, ctx: Arc<crate::stdtls::backend::ServerCtx>, shaking: Arc<Handshakes> }

/// How many handshakes one listener has under way at most; further clients wait for the system to
/// hand them over.
const HANDSHAKES: usize = 200;

/// The handshakes of one listener.
struct Handshakes { state: Mutex<(usize, VecDeque<Result<NTlsConnection, Str>>)>, bell: UdpSocket }

impl Handshakes {
    fn state(&self) -> std::sync::MutexGuard<'_, (usize, VecDeque<Result<NTlsConnection, Str>>)> { self.state.lock().unwrap_or_else(|e| e.into_inner()) }
    /// Wakes those who wait in `accept` (one of them takes the byte from the bell).
    fn ring(&self) { let _ = self.bell.send(&[1]); }
    /// The next connection whose handshake is over.
    fn next(&self) -> Option<Result<NTlsConnection, Str>> {
        let mut state = self.state();
        let found = state.1.pop_front();
        if !state.1.is_empty() { self.ring(); }                  // for another one who waits
        found
    }
}

impl NTlsListener {
    pub fn bind(host: Str, port: i64, certificate: NTlsCertificate, alpn: Vec<Str>) -> Result<NTlsListener, Str> {
        let alpn: Vec<String> = alpn.iter().map(|p| p.as_str().to_string()).collect();
        let ctx = crate::stdtls::backend::server_ctx(&certificate.0, &alpn).map_err(s)?;
        let l = TcpListener::bind(resolve(host.as_str(), port)?).map_err(|e| s(format!("can't listen on {}:{}: {}", host.as_str(), port, net_error(&e, false))))?;
        let p = l.local_addr().map(|a| a.port() as i64).unwrap_or(port);
        l.set_nonblocking(true).map_err(e2s)?;
        let bell = UdpSocket::bind("127.0.0.1:0").and_then(|b| { b.connect(b.local_addr()?)?; b.set_nonblocking(true)?; Ok(b) }).map_err(e2s)?;
        Ok(NTlsListener(Arc::new(TlsAccept { listener: l, ctx: Arc::new(ctx), shaking: Arc::new(Handshakes { state: Default::default(), bell }) }), p))
    }
    pub fn localPort(&self) -> i64 { self.1 }

    /// The next client. One whose handshake failed is a connection that has ended already: it isn't
    /// an error of the listener, and mustn't end a server that stops at one.
    pub fn accept(&self) -> Result<NTlsConnection, Str> {
        use crate::conc::reactor;
        let me = &*self.0;
        loop {
            if let Some(connection) = me.shaking.next() { return connection; }
            let full = me.shaking.state().0 >= HANDSHAKES;
            let bell = reactor::raw_udp(&me.shaking.bell);
            let [rung, _] = reactor::wait_for_any([bell, if full { bell } else { raw_listener(&me.listener) }], 1000);
            if rung { while me.shaking.bell.recv(&mut [0; 16]).is_ok() {} continue; }
            if full { continue; }
            match me.listener.accept() {
                Ok((sock, _)) => me.shake(sock)?,
                Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted | std::io::ErrorKind::ConnectionAborted) => {}
                // (no room for one more, perhaps: a handshake that ends makes some)
                Err(_) if me.shaking.state().0 > 0 => { reactor::wait_for_any([bell, bell], 100); }
                Err(e) => return Err(e2s(e)),
            }
        }
    }
    pub async fn accept_async(&self) -> Result<NTlsConnection, Str> {
        let me = self.clone();
        crate::conc::Task::spawn_thread(move || me.accept()).wait().await
    }
}

impl TlsAccept {
    fn shake(&self, sock: TcpStream) -> Result<(), Str> {
        let _ = sock.set_nodelay(true);
        let (ctx, shaking) = (self.ctx.clone(), self.shaking.clone());
        shaking.state().0 += 1;
        let started = std::thread::Builder::new().name("nova-tls-accept".into()).spawn(move || {
            let done = crate::catch_panic(|| TlsStream::accept_or_ended(sock, &ctx, crate::stdtls::SERVER_HANDSHAKE).map(NTlsConnection::wrap).map_err(s))
                .unwrap_or_else(|e| Err(s(e.to_string())));
            let mut state = shaking.state();
            state.0 -= 1;
            state.1.push_back(done);
            drop(state);
            shaking.ring();
        });
        if let Err(e) = started { self.shaking.state().0 -= 1; return Err(e2s(e)); }
        Ok(())
    }
}


// ---------------------------------------------------------------- WebSockets (RFC 6455)

/// Shares one TLS connection between a reader and a writer.
struct ArcTls(Arc<TlsStream>);
impl Read for ArcTls { fn read(&mut self, b: &mut [u8]) -> std::io::Result<usize> { self.0.read_some(b) } }
impl Write for ArcTls {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> { self.0.write_all_bytes(b)?; Ok(b.len()) }
    fn flush(&mut self) -> std::io::Result<()> { Ok(()) }
}

fn ws_accept(key: &str) -> String {
    use crate::stdcrypto::Digest;
    let h = crate::stdcrypto::Sha1::hash(format!("{}258EAFA5-E914-47DA-95CA-C5AB0DC85B11", key).as_bytes());
    crate::NBase64::encodeBytes(&h).as_str().to_string()
}

struct WsInner {
    conn: TlsConn,
    begun: Mutex<Option<(bool, Vec<u8>)>>,        // a message of which more frames have to come: (is it text, what there is)
    client: bool,
    closed: AtomicBool,
    max: AtomicUsize,
}

#[derive(Clone)]
pub struct NWebSocket(Arc<WsInner>);
impl PartialEq for NWebSocket { fn eq(&self, o: &Self) -> bool { Arc::ptr_eq(&self.0, &o.0) } }
impl Show for NWebSocket { fn show(&self) -> String { format!("WebSocket({})", if self.isOpen() { "open" } else { "closed" }) } }

#[derive(Clone, PartialEq)]
pub struct NWebSocketMessage { text: bool, data: Vec<u8> }
impl Show for NWebSocketMessage {
    fn show(&self) -> String {
        if self.text { format!("WebSocketMessage({:?})", String::from_utf8_lossy(&self.data)) } else { format!("WebSocketMessage({} bytes)", self.data.len()) }
    }
}
impl NWebSocketMessage {
    pub fn isText(&self) -> bool { self.text }
    pub fn text(&self) -> Str { s(String::from_utf8_lossy(&self.data)) }
    pub fn bytes(&self) -> Vec<u8> { self.data.clone() }
}

impl NWebSocket {
    /// `read`: what came with the handshake already.
    fn new(read: &[u8], st: Arc<TlsStream>, client: bool) -> NWebSocket {
        NWebSocket(Arc::new(WsInner { conn: TlsConn::new(st, read.to_vec()), begun: Mutex::new(None), client,
                                      closed: AtomicBool::new(false), max: AtomicUsize::new(16 << 20) }))
    }

    /// Connect to ws://host[:port]/path or wss://... (TLS).
    pub fn connect(url: Str, options: Option<NTlsOptions>, headers: Option<NMap<Str, Str>>) -> Result<NWebSocket, Str> {
        let u = url.as_str();
        let (rest, tls) = if let Some(r) = u.strip_prefix("ws://") { (r, false) }
            else if let Some(r) = u.strip_prefix("wss://") { (r, true) }
            else { return Err(s(format!("'{}' is not a ws:// or wss:// URL", u))) };
        let p = parse_url(&format!("{}://{}", if tls { "https" } else { "http" }, rest))?;
        let timeout = std::time::Duration::from_millis(TIMEOUT_MS.load(Ordering::Relaxed) as u64);
        let sock = connect_any(&p.host, p.port as i64, Some(timeout))?;
        let _ = sock.set_nodelay(true);
        let key = crate::NBase64::encodeBytes(&crate::stdcrypto::random_bytes(16)).as_str().to_string();
        let mut req = format!("GET {} HTTP/1.1\r\nHost: {}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {}\r\nSec-WebSocket-Version: 13\r\nUser-Agent: nova\r\n", p.target, p.authority(), key);
        if let Some(h) = &headers {
            for (k, v) in h.keys.iter().zip(h.vals.iter()) { req += &format!("{}: {}\r\n", k.as_str(), v.as_str().replace(['\r', '\n'], " ")); }
        }
        req += "\r\n";
        let st = Arc::new(if tls {
            let mut opts = options.map(|o| o.0).unwrap_or_else(|| CLIENT_TLS.lock().unwrap().clone());
            opts.alpn = vec!["http/1.1".into()];
            TlsStream::connect(sock, &p.host, &opts, timeout).map_err(|e| s(format!("{}: {}", p.host, e)))?
        } else {
            TlsStream::plain(sock).map_err(s)?
        });
        let mut r = BufReader::new(Timely::new(ArcTls(st.clone()), timeout));
        r.get_mut().begin(timeout);
        st.write_all_bytes(req.as_bytes()).map_err(e2s)?;
        let mut status = String::new();
        r.read_line(&mut status).map_err(|e| s(format!("no response from {}: {}", p.host, e)))?;
        let hdrs = read_headers(&mut r).map_err(|(_, m)| s(m))?;
        if status.split_whitespace().nth(1) != Some("101") {
            return Err(s(format!("{} refused the WebSocket connection: {}", p.host, status.trim())));
        }
        if find(&hdrs, "sec-websocket-accept").map(|a| a.trim().to_string()) != Some(ws_accept(&key)) {
            return Err(s("the server's WebSocket handshake is wrong (Sec-WebSocket-Accept)"));
        }
        st.set_timeout(None);
        Ok(NWebSocket::new(r.buffer(), st, true))
    }

    pub fn isOpen(&self) -> bool { !self.0.closed.load(Ordering::Relaxed) }
    pub fn setMaxMessageSize(&self, bytes: i64) { self.0.max.store(bytes.max(1) as usize, Ordering::Relaxed) }

    fn write_frame(&self, op: u8, data: &[u8]) -> std::io::Result<()> { self.0.conn.st.write_all_bytes(&self.frame(op, data)) }

    fn frame(&self, op: u8, data: &[u8]) -> Vec<u8> {
        let mut f = Vec::with_capacity(data.len() + 14);
        f.push(0x80 | op);
        let m = if self.0.client { 0x80 } else { 0 };
        match data.len() {
            n if n < 126 => f.push(m | n as u8),
            n if n < 65536 => { f.push(m | 126); f.extend_from_slice(&(n as u16).to_be_bytes()); }
            n => { f.push(m | 127); f.extend_from_slice(&(n as u64).to_be_bytes()); }
        }
        if self.0.client {
            let key = crate::stdcrypto::random_bytes(4);
            f.extend_from_slice(&key);
            f.extend(data.iter().enumerate().map(|(i, b)| b ^ key[i & 3]));
        } else {
            f.extend_from_slice(data);
        }
        f
    }

    /// The next frame, once all of it is there: (is it the last of its message, the kind, the data).
    fn read_frame(&self, held: &mut Held) -> Option<Result<(bool, u8, Vec<u8>), &'static str>> {
        let b = held.bytes();
        let &[first, second, ..] = b else { return None };
        if first & 0x70 != 0 { return Some(Err("WebSocket frame uses an extension that wasn't negotiated")); }
        let masked = second & 0x80 != 0;
        if masked == self.0.client { return Some(Err(if self.0.client { "the server masked a frame" } else { "the client sent an unmasked frame" })); }
        let (len, mut at) = match second & 0x7f {
            126 => (u16::from_be_bytes(b.get(2..4)?.try_into().unwrap()) as u64, 4),
            127 => (u64::from_be_bytes(b.get(2..10)?.try_into().unwrap()), 10),
            n => (n as u64, 2),
        };
        if len > self.0.max.load(Ordering::Relaxed) as u64 { return Some(Err("WebSocket message is too big")); }
        let mut key = [0u8; 4];
        if masked { key.copy_from_slice(b.get(at..at + 4)?); at += 4; }
        let mut data = b.get(at..at + len as usize)?.to_vec();
        if masked { for (i, b) in data.iter_mut().enumerate() { *b ^= key[i & 3]; } }
        held.skip(at + len as usize);
        Some(Ok((first & 0x80 != 0, first & 0x0f, data)))
    }

    /// The next message, or null once the connection is closed.
    pub fn receive(&self) -> Option<NWebSocketMessage> {
        if !self.isOpen() { return None; }
        let _turn = self.0.conn.st.readers.take(None).ok()?;               // for all frames of one message
        loop {
            if !self.isOpen() { return None; }
            let (fin, op, data) = match self.0.conn.next(4 * BLOCK, None, |held, _| self.read_frame(held)) {
                Some(Ok(frame)) => frame,
                Some(Err(why)) => { self.close(1002, s(why)); return None; }
                None => { self.finish(); return None; }
            };
            let mut begun = self.0.begun.lock().unwrap_or_else(|e| e.into_inner());
            match op {
                0x8 => {
                    drop(begun);
                    if self.isOpen() {
                        let code = if data.len() >= 2 { data[..2].to_vec() } else { vec![] };
                        self.goodbye(&code);
                    }
                    self.finish();
                    return None;
                }
                0x9 => { drop(begun); let _ = self.write_frame(0xA, &data); continue; }
                0xA => {}
                0x1 | 0x2 => {
                    if begun.is_some() { drop(begun); self.close(1002, s("a new message started inside another")); return None; }
                    *begun = Some((op == 0x1, data));
                }
                0x0 => match begun.as_mut() {
                    Some(m) => {
                        if m.1.len() + data.len() > self.0.max.load(Ordering::Relaxed) { drop(begun); self.close(1009, s("message too big")); return None; }
                        m.1.extend_from_slice(&data);
                    }
                    None => { drop(begun); self.close(1002, s("a continuation frame with no message")); return None; }
                },
                _ => { drop(begun); self.close(1002, s("unknown WebSocket frame type")); return None; }
            }
            if fin && op != 0x9 && op != 0xA {
                if let Some((text, data)) = begun.take() {
                    drop(begun);
                    if text && std::str::from_utf8(&data).is_err() { self.close(1007, s("text message isn't UTF-8")); return None; }
                    return Some(NWebSocketMessage { text, data });
                }
            }
        }
    }

    pub fn receiveText(&self) -> Option<Str> {
        loop {
            let m = self.receive()?;
            if m.text { return Some(m.text()); }
        }
    }

    pub fn send(&self, text: Str) -> Result<(), Str> {
        if !self.isOpen() { return Err(s("the WebSocket is closed")); }
        self.write_frame(0x1, text.as_str().as_bytes()).map_err(e2s)
    }
    pub fn sendBytes(&self, bytes: &Vec<u8>) -> Result<(), Str> {
        if !self.isOpen() { return Err(s("the WebSocket is closed")); }
        self.write_frame(0x2, bytes).map_err(e2s)
    }
    pub fn ping(&self) -> Result<(), Str> { self.write_frame(0x9, b"nova").map_err(e2s) }

    fn finish(&self) {
        self.0.closed.store(true, Ordering::Relaxed);
        self.0.conn.st.close();
    }

    /// The close frame, unless the connection is stuck.
    fn goodbye(&self, data: &[u8]) { let _ = self.0.conn.st.write_last(&self.frame(0x8, data)); }

    pub fn close(&self, code: i64, reason: Str) {
        if self.0.closed.swap(true, Ordering::Relaxed) { return; }
        // whatever goes wrong with the goodbye: every later `close` leaves it to this one
        struct End<'a>(&'a TlsStream);
        impl Drop for End<'_> { fn drop(&mut self) { self.0.close(); } }
        let _end = End(&self.0.conn.st);
        let mut p = (code.clamp(1000, 4999) as u16).to_be_bytes().to_vec();
        p.extend_from_slice(&reason.as_str().as_bytes()[..reason.as_str().len().min(123)]);
        self.goodbye(&p);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::conc::limited::{limited, limited_alone, wait, Parts};
    use std::future::Future;
    use std::sync::mpsc::channel;
    use std::time::{Duration, Instant};

    const SECOND: Duration = Duration::from_secs(1);
    const BIG: usize = 64 << 20;                       // more than any system keeps on the way

    fn tcp_pair() -> (NTcpConnection, NTcpConnection) {
        let l = NTcpListener::bind(s("127.0.0.1"), 0).ok().unwrap();
        let c = NTcpConnection::connect(s("127.0.0.1"), l.localPort(), None).ok().unwrap();
        (c, l.accept().ok().unwrap())
    }

    /// `n` bytes of text without a repeating pattern, so that lost or doubled parts show.
    fn text(n: usize) -> String { let mut t = String::with_capacity(n + 10); let mut i = 0; while t.len() < n { t += &format!("{i} "); i += 1; } t.truncate(n); t }

    /// Closing one side ends every read and write on it, at once, though the other side stays and
    /// neither reads nor writes. Blocking calls and async ones; those under way and later ones.
    #[test] fn close_ends_every_read_and_write_over_tcp() {
        limited(|parts| {
            type Call = fn(&NTcpConnection) -> bool;                    // -> did it get anything through?
            let calls: [(&str, Call); 11] = [
                ("read", |c| !c.read(10).is_empty()),
                ("readLine", |c| c.readLine().is_some()),
                ("readAll", |c| !c.readAll().as_str().is_empty()),
                ("write", |c| c.write(s("x".repeat(BIG))).is_ok()),
                ("writeBytes", |c| c.writeBytes(&vec![1; BIG]).is_ok()),
                ("async read", |c| !wait(c.read_async(10)).is_empty()),
                ("async readLine", |c| wait(c.readLine_async()).is_some()),
                ("async write", |c| wait(c.write_async(s("x".repeat(BIG)))).is_ok()),
                ("async writeLine", |c| wait(c.writeLine_async(s("x".repeat(BIG)))).is_ok()),
                ("async writeBytes", |c| wait(c.writeBytes_async(&vec![1; BIG])).is_ok()),
                ("async writeBytes, begun while full", |c| {
                    c.setTimeout(Some(NDuration::ofMillis(100)));
                    while c.writeBytes(&vec![1; 1 << 20]).is_ok() {}
                    c.setTimeout(None);
                    wait(c.writeBytes_async(&vec![1; BIG])).is_ok()
                }),
            ];
            let all: Vec<_> = calls.into_iter().map(|(name, call)| {
                let (c, other) = tcp_pair();
                let c1 = c.clone();
                (name, call, c, other, parts.spawn(name, move || (call(&c1), Instant::now())))
            }).collect();
            std::thread::sleep(SECOND);
            // each on a thread of its own, so that one that hangs doesn't hide the others
            let ends: Vec<_> = all.into_iter().map(|(name, call, c, other, call_under_way)| parts.spawn(&format!("the end of {name}"), {
                let parts = parts.clone();
                move || {
                    assert!(!call_under_way.is_finished(), "{name} ended by itself");
                    let start = Instant::now();
                    { let c = c.clone(); parts.spawn(&format!("close during {name}"), move || c.close()) }.join().unwrap();
                    assert!(start.elapsed() < SECOND / 2, "close during {name} took {:?}", start.elapsed());
                    let (through, end) = call_under_way.join().unwrap();
                    assert!(!through && end - start < 5 * SECOND, "{name}: {through}, {:?}", end - start);     // (a busy Mac needed 3.7)
                    let later = parts.spawn(&format!("{name} after the close"), move || call(&c));
                    assert!(!later.join().unwrap(), "{name} after the close");
                    drop(other);
                }
            })).collect();
            for end in ends { end.join().unwrap(); }
        });
    }

    #[test] fn a_long_async_write_gives_its_thread_back() {
        limited(|parts| {
            let (c, other) = tcp_pair();
            let data = text(BIG);
            let sent = s(data.clone());
            let writer = parts.spawn("the async write", move || {
                let mut longest = Duration::ZERO;                        // that it held the thread
                let mut writing = Box::pin(c.write_async(sent));
                let ok = wait(std::future::poll_fn(|cx| {
                    let start = Instant::now();
                    let r = writing.as_mut().poll(cx);
                    longest = longest.max(start.elapsed());
                    r
                })).is_ok();
                c.close();
                (ok, longest)
            });
            std::thread::sleep(3 * SECOND);                              // nobody reads for a while
            assert!(other.readAll().as_str() == data);
            let (ok, longest) = writer.join().unwrap();
            assert!(ok && longest < SECOND, "{ok}, {longest:?}");
        });
    }

    #[test] fn writers_dont_mix_over_tcp() {
        limited(|parts| {
            let (c, other) = tcp_pair();
            let n = 12_000_000;
            let writers = [b'a', b'b', b'c', b'd'].map(|byte| { let c = c.clone(); parts.spawn(&format!("writer {}", byte as char), move || {
                let data = vec![byte; n];
                if byte % 2 == 0 { wait(c.writeBytes_async(&data)).is_ok() } else { c.writeBytes(&data).is_ok() }
            }) });
            let all = { let other = other.clone(); parts.spawn("the reader", move || other.readAll()) };
            for w in writers { assert!(w.join().unwrap()); }
            c.close();
            let all = all.join().unwrap();
            assert_eq!(all.as_str().len(), 4 * n);
            for block in all.as_str().as_bytes().chunks(n) { assert!(block.iter().all(|b| *b == block[0]), "mixed"); }
        });
    }

    #[test] fn what_was_written_before_a_close_arrives() {
        limited(|parts| {
            for later in [false, true] {
                let (c, other) = tcp_pair();
                let data = text(3_000_000);
                let sent = s(data.clone());
                let writer = parts.spawn("the writer", move || {
                    let ok = if later { wait(c.write_async(sent)) } else { c.write(sent) }.is_ok();
                    c.close();
                    ok
                });
                std::thread::sleep(SECOND / 5);                          // some of it is still on its way
                let mut got = Vec::new();
                loop { let part = other.read(50_000); if part.is_empty() { break; } got.extend(part); std::thread::sleep(SECOND / 1000); }
                assert!(writer.join().unwrap());
                assert!(got == data.as_bytes(), "{} of {} bytes arrived", got.len(), data.len());
            }
        });
    }

    /// A timeout is for each wait: a read gives up, a stuck write too, and the connection goes on.
    #[test] fn timeouts_over_tcp() {
        limited(|_| {
            for later in [false, true] {
                let (c, other) = tcp_pair();
                let write = |data: &str| if later { wait(c.write_async(s(data))) } else { c.write(s(data)) };
                c.setTimeout(Some(NDuration::ofMillis(300)));
                let start = Instant::now();
                assert!(c.read(10).is_empty() && c.readLine().is_none());
                assert!((SECOND / 2..3 * SECOND).contains(&start.elapsed()), "{:?}", start.elapsed());
                assert!(write("half a line").is_ok() && other.read(100) == b"half a line");
                let start = Instant::now();
                assert!(write(&"x".repeat(BIG)).is_err());
                assert!((SECOND / 4..5 * SECOND).contains(&start.elapsed()), "{:?}", start.elapsed());
                // what comes in bits of less than the timeout is no reason to give up
                other.write(s("one")).ok().unwrap();
                assert_eq!(c.read(10), b"one");
                other.setTimeout(Some(NDuration::ofMillis(300)));
                while !other.read(1 << 20).is_empty() {}
                assert!(write("more").is_ok() && other.read(100) == b"more", "later: {later}");
            }
        });
    }

    #[test] fn nothing_is_sent_after_a_cancelled_write_over_tcp() {
        limited(|_| {
            let (c, other) = tcp_pair();
            let data = vec![1; BIG];
            let mut writing = Box::pin(c.writeBytes_async(&data));
            assert!(writing.as_mut().poll(&mut std::task::Context::from_waker(std::task::Waker::noop())).is_pending());
            drop(writing);
            for r in [c.writeBytes(&vec![2]), wait(c.writeBytes_async(&vec![2]))] { assert!(r.err().unwrap().as_str().contains("stopped part-way")); }
            other.write(s("still here")).ok().unwrap();
            assert_eq!(c.read(100), b"still here");
        });
    }

    /// Runs a task in a `taskScope` that fails after a while.
    fn cancelled_after(ms: i64, task: impl FnOnce()) {
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| crate::conc::task_scope(|| {
            task();
            crate::conc::Task::spawn_future(async move { crate::conc::delay_async(ms).await; if true { panic!("enough"); } });
        })));
        assert!(r.is_err());
    }

    /// A write that is dropped before any of it was sent does no harm.
    #[test] fn a_write_dropped_before_it_began_does_no_harm() {
        limited(|_| {
            for tls in [false, true] {
                // (some of these writes end their task's turn before they do anything)
                let (c, server) = pair(tls);
                let (data, mut dropped) = (vec![b'x'; 10], 0);
                for i in 0..200 {
                    let mut write = Box::pin(c.writeBytes_async(&data));
                    match write.as_mut().poll(&mut std::task::Context::from_waker(std::task::Waker::noop())) {
                        std::task::Poll::Ready(r) => if let Err(e) = r { panic!("tls: {tls}, write {i}, {dropped} dropped: {}", e.as_str()) },
                        std::task::Poll::Pending => dropped += 1,
                    }
                }
                assert!(dropped > 0);
                c.close();
                assert_eq!(server.readAll().as_str().len(), 10 * (200 - dropped), "tls: {tls}");
            }
        });
    }

    /// A handler that sends rows, and whose scope fails, can still tell its client.
    #[test] fn after_a_failed_scope_the_connection_goes_on() {
        limited_alone(|parts| {
            /// Ends the four tasks below, also when the test fails: they would keep every core busy.
            struct Stop(Arc<AtomicBool>);
            impl Drop for Stop { fn drop(&mut self) { self.0.store(true, Ordering::SeqCst); } }
            for tls in [false, true] {
                let stop = Arc::new(AtomicBool::new(false));
                let _stop = Stop(stop.clone());
                for _ in 0..4 { let stop = stop.clone(); crate::conc::Task::spawn_future(async move { while !stop.load(Ordering::SeqCst) { crate::conc::delay_async(0).await; } }); }
                let mut lost = Vec::new();
                for round in 0..40 {
                    let (c, server) = pair(tls);
                    let reader = parts.spawn("the client", move || std::iter::from_fn(|| server.readLine()).last());
                    let c2 = c.clone();
                    cancelled_after(20, || { crate::conc::Task::spawn_future(async move { loop {
                        for _ in 0..200 { c2.writeLine_async(s("a row")).await.ok().unwrap(); }
                        crate::conc::delay_async(1).await;
                    } }); });
                    if let Err(e) = c.writeLine(s("ERROR the end")) { lost.push((round, e.as_str().to_string())); }
                    c.close();
                    let last = reader.join().unwrap();
                    assert!(!lost.is_empty() || last.unwrap().as_str() == "ERROR the end");
                }
                assert!(lost.is_empty(), "tls: {tls}: the last line was refused in {} of 40 rounds: {:?}", lost.len(), lost[0]);
            }
        });
    }

    /// A write that is cancelled while it waits for room: with nothing sent, the connection goes on;
    /// with a part sent, nothing more can follow. (Over TLS a part may always be in the engine.)
    #[test] fn a_write_cancelled_while_it_waits_for_room() {
        limited(|_| {
            type Write = fn(&NWebSocket, usize) -> Result<(), Str>;
            let kinds: [(&str, Write); 3] = [
                ("blocking", |ws, n| ws.0.conn.st.write_all_bytes(&vec![2; n]).map_err(e2s)),
                ("async", |ws, n| wait(ws.0.conn.st.write_async(&vec![2; n])).map_err(e2s)),
                ("send", |ws, n| ws.sendBytes(&vec![2; n])),
            ];
            for (tls, full) in [(false, true), (false, false), (true, false)] {
                for (name, write) in kinds {
                    let name = format!("{name}, tls: {tls}, full before: {full}");
                    let (ws, peer) = websocket(tls);
                    let st = ws.0.conn.st.clone();
                    if full {
                        st.set_timeout(Some(SECOND / 5));
                        for block in [1 << 20, 1] { while st.write_all_bytes(&vec![1; block]).is_ok() {} }
                        st.set_timeout(None);
                    }
                    if name.starts_with("async") {                       // (it's dropped; a scope would wait until there is room)
                        let data = vec![2; BIG / 4];
                        let mut write = Box::pin(st.write_async(&data));
                        for _ in 0..3 { assert!(write.as_mut().poll(&mut std::task::Context::from_waker(std::task::Waker::noop())).is_pending(), "{name}"); }
                    } else {
                        let ws2 = ws.clone();
                        let (tell, told) = channel();
                        cancelled_after(300, || { crate::conc::Task::spawn_async(move || {
                            let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| write(&ws2, BIG / 4)));
                            let _ = tell.send(r.is_err());
                        }); });
                        assert!(told.recv().unwrap(), "{name}: the write wasn't cancelled");
                    }
                    let reader = std::thread::spawn(move || peer.rest(Vec::new()));
                    let later = write(&ws, 3).map_err(|e| e.as_str().to_string());
                    ws.finish();
                    let got = reader.join().unwrap();
                    if full {
                        assert!(later.is_ok(), "{name}: {later:?}");
                        // (a frame's length and key come on top of the three bytes)
                        assert!(got.iter().rev().take_while(|b| **b != 1).count() <= 20, "{name}: a part was sent");
                    } else {
                        assert!(later.as_ref().is_err_and(|e| e.contains("stopped part-way")), "{name}: {later:?}");
                    }
                }
            }
        });
    }

    #[test] fn lines_and_blocks_over_tcp() {
        limited(|_| {
            let (c, other) = tcp_pair();
            other.write(s("one\r\ntwo\nthree\nfour\nfive")).ok().unwrap();
            other.close();
            assert_eq!(c.readLine().unwrap().as_str(), "one");
            assert_eq!(wait(c.readLine_async()).unwrap().as_str(), "two");
            assert_eq!(c.read(2), b"th");
            assert_eq!(wait(c.read_async(4)), b"ree\n");
            assert_eq!(c.readLine().unwrap().as_str(), "four");
            assert_eq!(c.readLine().unwrap().as_str(), "five");
            assert!(c.readLine().is_none() && wait(c.readLine_async()).is_none() && c.read(10).is_empty());
        });
    }

    // ------------------------------------------------ reading, over TCP and TLS alike

    /// Two ends of a connection. (A TCP connection has the same inside as a TLS one.)
    fn pair(tls: bool) -> (NTlsConnection, NTlsConnection) {
        if !tls { let (c, other) = tcp_pair(); return (c.0, other.0); }
        let l = NTlsListener::bind(s("127.0.0.1"), 0, certificate(), vec![]).ok().unwrap();
        let port = l.localPort();
        let server = std::thread::spawn(move || l.accept().ok().unwrap());
        let c = NTlsConnection::connect(s("127.0.0.1"), port, Some(unchecked()), None).ok().unwrap();
        (c, server.join().unwrap())
    }

    /// A server that reads only the beginning of a request, answers and closes: the whole answer
    /// arrives. (With bytes unread, a system resets the connection and drops what isn't sent yet.)
    #[test] fn an_answer_arrives_whole_after_a_small_read() {
        limited(|parts| {
            let all: Vec<_> = [(100, 4), (6000, 1000)].into_iter().flat_map(|x| [(x, false), (x, true)]).flat_map(|x| [(x, false), (x, true)])
                .map(|(((request, first), later), tls)| {
                    let name = format!("read({first}) of {request}, async: {later}, tls: {tls}");
                    parts.spawn(&name.clone(), move || {
                        let (c, server) = pair(tls);
                        c.writeBytes(&vec![b'q'; request]).ok().unwrap();
                        std::thread::sleep(SECOND / 5);
                        let answer = std::thread::spawn(move || {
                            assert_eq!(if later { wait(server.read_async(first as i64)) } else { server.read(first as i64) }.len(), first);
                            assert!(server.writeBytes(&vec![b'a'; 3_000_000]).is_ok());
                            server.close();
                        });
                        let mut got = 0;
                        loop {
                            let n = c.read(64_000).len();
                            if n == 0 { break; }
                            got += n;
                            std::thread::sleep(SECOND / 200);
                        }
                        answer.join().unwrap();
                        (name, got)
                    })
                }).collect();
            for one in all { let (name, got) = one.join().unwrap(); assert_eq!(got, 3_000_000, "{name}"); }
        });
    }

    /// Several threads and tasks that read lines from one connection each get whole ones, in their
    /// order, and every line goes to one of them.
    #[test] fn several_readers_get_whole_lines() {
        limited(|parts| {
            for (tls, n, rounds) in [(false, 200_000, 5), (true, 100_000, 3)] {
                for round in 0..rounds {
                    let (c, server) = pair(tls);
                    let writer = parts.spawn("the writer", move || {
                        let mut block = String::new();
                        for i in 0..n {
                            block += &format!("line {i} of the text\n");
                            if block.len() > 5000 { server.write(s(std::mem::take(&mut block))).ok().unwrap(); }
                        }
                        server.write(s(block + "the last one")).ok().unwrap();
                        server.close();
                    });
                    let readers: Vec<_> = (0..4).map(|k| { let c = c.clone(); parts.spawn(&format!("reader {k}"), move || {
                        let mut mine = Vec::new();
                        while let Some(l) = if k % 2 == round % 2 { wait(c.readLine_async()) } else { c.readLine() } { mine.push(l.as_str().to_string()); }
                        mine
                    }) }).collect();
                    writer.join().unwrap();
                    let (mut seen, mut last) = (vec![false; n], 0);
                    for r in readers {
                        let mut before = None;
                        for l in r.join().unwrap() {
                            if l == "the last one" { last += 1; continue; }
                            let i: usize = l.strip_prefix("line ").and_then(|l| l.strip_suffix(" of the text")).and_then(|i| i.parse().ok())
                                .unwrap_or_else(|| panic!("tls: {tls}, round {round}: a broken line: {l:?}"));
                            assert!(!std::mem::replace(&mut seen[i], true) && before < Some(i), "tls: {tls}: line {i} came twice or late");
                            before = Some(i);
                        }
                    }
                    assert!(last == 1 && seen.iter().all(|x| *x), "tls: {tls}: a line is missing");
                }
            }
        });
    }

    /// Lines that lie ready go to whoever asks, without a change of threads for each (which took 12 s
    /// here), and none of the readers is left out.
    #[test] fn several_readers_are_fast_and_fair() {
        limited(|parts| {
            let (c, server) = tcp_pair();
            let writer = parts.spawn("the writer", move || { let ok = server.write(s("a short line\n".repeat(1_000_000))).is_ok(); server.close(); ok });
            let start = Instant::now();
            let readers: Vec<_> = (0..4).map(|k| { let c = c.clone(); parts.spawn(&format!("reader {k}"), move || std::iter::from_fn(|| c.readLine()).count()) }).collect();
            let counts: Vec<_> = readers.into_iter().map(|r| r.join().unwrap()).collect();
            assert!(writer.join().unwrap() && counts.iter().sum::<usize>() == 1_000_000);
            assert!(start.elapsed() < 6 * SECOND && counts.iter().all(|n| *n > 10_000), "{:?}, {counts:?}", start.elapsed());
        });
    }

    /// Readers that give up, by a timeout or because their task ended, lose nothing and hold up nobody.
    #[test] fn readers_that_give_up_lose_nothing() {
        limited(|parts| {
            for tls in [false, true] {
                let (c, server) = pair(tls);
                let noop = || std::task::Context::from_waker(std::task::Waker::noop());
                server.write(s("the first ha")).ok().unwrap();
                std::thread::sleep(SECOND / 5);
                let mut dropped = Box::pin(c.readLine_async());
                assert!(dropped.as_mut().poll(&mut noop()).is_pending());         // it has taken half a line from the socket
                let mut waiting = Box::pin(c.readLine_async());
                assert!(waiting.as_mut().poll(&mut noop()).is_pending());
                let other = { let c = c.clone(); parts.spawn("the other reader", move || c.readLine().unwrap().as_str().to_string()) };
                std::thread::sleep(SECOND / 5);
                drop(waiting);
                drop(dropped);
                server.write(s("lf\nthe second")).ok().unwrap();
                assert_eq!(other.join().unwrap(), "the first half");
                // a timeout in the middle of a line gives what there is, and the rest comes next
                c.setTimeout(Some(NDuration::ofMillis(300)));
                assert_eq!(c.readLine().unwrap().as_str(), "the second");
                assert!(c.readLine().is_none() && c.read(10).is_empty() && c.readAll().as_str().is_empty());
                server.write(s(" line\nxyz")).ok().unwrap();
                c.setTimeout(None);
                assert_eq!(c.readLine().unwrap().as_str(), " line");
                assert_eq!((c.read(1), wait(c.read_async(1))), (b"x".to_vec(), b"y".to_vec()));
                server.close();
                assert_eq!(c.readAll().as_str(), "z");
            }
        });
    }

    #[test] fn a_long_line_is_searched_once() {
        limited(|parts| {
            for (tls, later) in [(false, false), (false, true), (true, false)] {
                let (c, server) = pair(tls);
                let n = 60_000_000;
                let writer = parts.spawn("the writer", move || server.write(s("x".repeat(n) + "\nnext\n")).is_ok());
                let start = Instant::now();
                let line = if later { wait(c.readLine_async()) } else { c.readLine() }.unwrap();
                // (about 0.1 s, on a busy Mac 7 s; with a search from the start after each block, about 50 s)
                assert!(line.as_str().len() == n && start.elapsed() < 15 * SECOND, "tls: {tls}: {:?}", start.elapsed());
                assert_eq!(c.readLine().unwrap().as_str(), "next");
                assert!(writer.join().unwrap());
            }
        });
    }

    // ------------------------------------------------ async code on busy connections

    /// Endless async calls that never have to wait, one kind at a time: (its name, starts one, stops it).
    fn busy(name: &str, parts: &Parts) -> (std::pin::Pin<Box<dyn Future<Output = ()> + Send>>, Box<dyn Fn() + Send>) {
        let tls = name.starts_with("TLS");
        match name.trim_start_matches("TLS ") {
            "readLine" | "read" | "small read" | "mixed" => {
                let ((c, server), what) = (pair(tls), name.trim_start_matches("TLS ").to_string());
                let block = s("a short line\n".repeat(20_000));
                { let server = server.clone(); parts.spawn(&format!("{name}: the other side"), move || while server.write(block.clone()).is_ok() {}); }
                let c2 = c.clone();
                (Box::pin(async move { loop {
                    let ended = match what.as_str() {
                        "readLine" => c2.readLine_async().await.is_none(),
                        "read" => c2.read_async(1 << 16).await.is_empty(),
                        "small read" => c2.read_async(3).await.is_empty(),
                        _ => c2.readLine_async().await.is_none() || c2.read_async(5).await.is_empty(),
                    };
                    if ended { return; }
                } }), Box::new(move || { c.close(); server.close(); }))
            }
            what @ ("write" | "long write" | "empty write") => {
                let (c, server) = pair(tls);
                { let server = server.clone(); parts.spawn(&format!("{name}: the other side"), move || while !server.read(1 << 20).is_empty() {}); }
                let (c2, data) = (c.clone(), s("x".repeat(match what { "write" => 1000, "empty write" => 0, _ => BIG / 8 })));
                (Box::pin(async move { while c2.write_async(data.clone()).await.is_ok() {} }), Box::new(move || { c.close(); server.close(); }))
            }
            what @ ("channel" | "delay(0)" | "await") => {
                let (stop, what) = (Arc::new(AtomicBool::new(false)), what.to_string());
                let stop2 = stop.clone();
                (Box::pin(async move {
                    let (ch, done) = (crate::conc::Channel::new(0), crate::conc::Task::spawn_future(async { 1 }));
                    while !stop2.load(Ordering::SeqCst) {
                        match what.as_str() {
                            "channel" => { ch.send_async(1).await; ch.recv_async().await; }
                            "delay(0)" => crate::conc::delay_async(0).await,
                            _ => { done.wait().await; }
                        }
                    }
                }), Box::new(move || stop.store(true, Ordering::SeqCst)))
            }
            _ => unreachable!(),
        }
    }

    const BUSY: [&str; 10] = ["readLine", "read", "small read", "mixed", "write", "long write", "empty write", "channel", "delay(0)", "await"];
    const BUSY_TLS: [&str; 6] = ["TLS readLine", "TLS read", "TLS small read", "TLS mixed", "TLS write", "TLS long write"];

    /// Async code on connections where there's always something to do leaves the pool's threads to others.
    #[test] fn busy_connections_let_other_tasks_run() { others_run_beside(&BUSY) }
    #[test] fn busy_tls_connections_let_other_tasks_run() { others_run_beside(&BUSY_TLS) }
    fn others_run_beside(kinds: &'static [&'static str]) {
        limited_alone(move |parts| {
            let mut faults = Vec::new();
            for name in kinds {
                let stops: Vec<_> = (0..crate::conc::cpu_count().max(2) + 1).map(|_| {
                    let (work, stop) = busy(name, parts);
                    crate::conc::Task::spawn_future(work);
                    stop
                }).collect();
                std::thread::sleep(SECOND / 20);
                let (tell, told) = channel();
                crate::conc::Task::spawn_future(async move {
                    let mut longest = Duration::ZERO;
                    for _ in 0..5 {
                        let start = Instant::now();
                        crate::conc::delay_async(5).await;
                        longest = longest.max(start.elapsed());
                    }
                    let _ = tell.send(longest);
                });
                let longest = told.recv_timeout(5 * SECOND);
                if !longest.is_ok_and(|l| l < 2 * SECOND) { faults.push(format!("{name}: {longest:?}")); }
                for stop in stops { stop(); }
                if faults.len() == 3 { break; }                          // (before the time is up)
            }
            assert!(faults.is_empty(), "delay(5) beside them took: {faults:?}");
        });
    }

    /// The same calls notice that their `taskScope` has failed.
    #[test] fn busy_connections_notice_a_cancelled_scope() {
        limited_alone(|parts| {
            let mut faults = Vec::new();
            for name in BUSY.into_iter().chain(BUSY_TLS) {
                let (work, stop) = busy(name, parts);
                let (tell, told) = channel();
                parts.spawn(&format!("{name}: the scope"), move || {
                    let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| crate::conc::task_scope(|| {
                        crate::conc::Task::spawn_future(work);
                        crate::conc::Task::spawn_future(async { crate::conc::delay_async(100).await; if true { panic!("enough"); } });
                    })));
                    let _ = tell.send(r.is_err());
                });
                let ended = told.recv_timeout(5 * SECOND);
                if ended != Ok(true) { faults.push(format!("{name}: {ended:?}")); }
                stop();
                if faults.len() == 3 { break; }
            }
            assert!(faults.is_empty(), "the scope didn't end: {faults:?}");
        });
    }

    /// While a connection waits, it keeps no block for what may come.
    #[test] fn an_idle_connection_keeps_no_memory() {
        limited(|_| {
            for tls in [false, true] {
                // (twice: its turn may end before it reads)
                fn waits<T>(f: &mut std::pin::Pin<Box<impl Future<Output = T>>>) -> bool {
                    (0..2).all(|_| f.as_mut().poll(&mut std::task::Context::from_waker(std::task::Waker::noop())).is_pending())
                }
                let (c, server) = pair(tls);
                let kept = || c.0.held().data.capacity();
                for (message, rest) in [("hi\n", 0), ("hi\nha", 2)] {
                    server.write(s(message)).ok().unwrap();
                    assert_eq!(wait(c.readLine_async()).unwrap().as_str(), "hi");
                    assert!(rest > 0 || kept() == 0, "tls: {tls}: {} bytes after a line", kept());
                    let mut line = Box::pin(c.readLine_async());
                    assert!(waits(&mut line));
                    assert!(kept() < 100, "tls: {tls}: {} bytes while readLine waits with {rest}", kept());
                    drop(line);
                }
                assert_eq!(c.read(10), b"ha");
                let mut read = Box::pin(c.read_async(1 << 20));
                assert!(waits(&mut read));
                assert!(kept() == 0, "tls: {tls}: {} bytes while read waits", kept());
            }
        });
    }

    // ------------------------------------------------ WebSockets

    /// The other side of a WebSocket, which reads and writes only when it's told to.
    enum Peer { Plain(NTcpConnection), Tls(NTlsConnection) }
    impl Peer {
        fn read(&self, n: i64) -> Vec<u8> { match self { Peer::Plain(c) => c.read(n), Peer::Tls(c) => c.read(n) } }
        fn line(&self) -> String { match self { Peer::Plain(c) => c.readLine(), Peer::Tls(c) => c.readLine() }.unwrap().as_str().into() }
        fn write(&self, t: &str) { match self { Peer::Plain(c) => c.write(s(t)), Peer::Tls(c) => c.write(s(t)) }.ok().unwrap() }
        fn bytes(&self, b: &[u8]) { match self { Peer::Plain(c) => c.writeBytes(&b.to_vec()), Peer::Tls(c) => c.writeBytes(&b.to_vec()) }.ok().unwrap() }
        /// The first `n` bytes or more: whoever sends them has begun.
        fn begin(&self, n: usize) -> Vec<u8> { let mut all = Vec::new(); while all.len() < n { all.extend(self.read(1000)); } all }
        /// Everything until the end of the connection, after `all`.
        fn rest(&self, mut all: Vec<u8>) -> Vec<u8> {
            loop { let part = self.read(100_000); if part.is_empty() { return all; } all.extend(part); }
        }
    }

    fn certificate() -> NTlsCertificate {
        NTlsCertificate::fromPem(s(include_str!("../testdata/quic_rsa_cert.pem")), s(include_str!("../testdata/quic_rsa_key.pem"))).ok().unwrap()
    }
    fn unchecked() -> NTlsOptions { NTlsOptions::create().acceptInvalidCertificates() }

    /// A client's WebSocket, and the server that it's connected to.
    fn websocket(tls: bool) -> (NWebSocket, Peer) {
        let (port, accept): (i64, Box<dyn FnOnce() -> Peer + Send>) = if tls {
            let l = NTlsListener::bind(s("127.0.0.1"), 0, certificate(), vec![]).ok().unwrap();
            (l.localPort(), Box::new(move || Peer::Tls(l.accept().ok().unwrap())))
        } else {
            let l = NTcpListener::bind(s("127.0.0.1"), 0).ok().unwrap();
            (l.localPort(), Box::new(move || Peer::Plain(l.accept().ok().unwrap())))
        };
        let server = std::thread::spawn(move || {
            let peer = accept();
            let mut key = String::new();
            loop {
                let line = peer.line();
                if line.is_empty() { break; }
                if let Some(k) = line.strip_prefix("Sec-WebSocket-Key: ") { key = k.into(); }
            }
            peer.write(&format!("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {}\r\n\r\n", ws_accept(&key)));
            peer
        });
        let ws = NWebSocket::connect(s(format!("{}://127.0.0.1:{port}/", if tls { "wss" } else { "ws" })), Some(unchecked()), None).ok().unwrap();
        (ws, server.join().unwrap())
    }

    /// The other way round: a server's WebSocket, and a client that reads nothing by itself.
    fn server_websocket(tls: bool) -> (NHttpServer, NWebSocket, Peer) {
        let (tell, told) = channel();
        let tell = Mutex::new(tell);
        let server = NHttpServer::new();
        server.websocket(s("/"), NFn(Arc::new(move |_: NHttpRequest, ws: NWebSocket| {
            tell.lock().unwrap().send(ws.clone()).unwrap();
            while ws.isOpen() { std::thread::sleep(SECOND / 100); }
        })));
        let port = if tls { server.startTls(0, certificate(), s("127.0.0.1")) } else { server.start(0, s("127.0.0.1")) }.ok().unwrap();
        let peer = if tls { Peer::Tls(NTlsConnection::connect(s("127.0.0.1"), port, Some(unchecked()), None).ok().unwrap()) }
            else { Peer::Plain(NTcpConnection::connect(s("127.0.0.1"), port, None).ok().unwrap()) };
        peer.write("GET / HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: AAAAAAAAAAAAAAAAAAAAAA==\r\n\r\n");
        while !peer.line().is_empty() {}
        (server, told.recv().unwrap(), peer)
    }

    /// Takes a WebSocket's frames apart. -> (the kind, the data) of each, and what is left over
    fn frames(mut b: &[u8]) -> (Vec<(u8, Vec<u8>)>, usize) {
        let mut out = Vec::new();
        loop {
            let whole = (|| {
                let (n, mut at) = match *b.get(1)? & 0x7f {
                    126 => (u16::from_be_bytes(b.get(2..4)?.try_into().unwrap()) as usize, 4),
                    127 => (u64::from_be_bytes(b.get(2..10)?.try_into().unwrap()) as usize, 10),
                    n => (n as usize, 2),
                };
                let mut key = [0; 4];
                if b[1] & 0x80 != 0 { key.copy_from_slice(b.get(at..at + 4)?); at += 4; }
                let data = b.get(at..at + n)?.iter().enumerate().map(|(i, x)| x ^ key[i & 3]).collect();
                Some((b[0], data, at + n))
            })();
            let Some((kind, data, n)) = whole else { return (out, b.len()) };
            out.push((kind & 0x0f, data));
            b = &b[n..];
        }
    }

    #[test] fn a_websocket_closes_although_a_send_is_stuck() {
        limited(|parts| {
            let ends: Vec<_> = [(false, false), (true, false), (false, true), (true, true)].into_iter().map(|(tls, server)| {
                let name = format!("{} {}", if server { "a server's" } else { "a client's" }, if tls { "wss" } else { "ws" });
                parts.spawn(&format!("the end of {name}"), { let parts = parts.clone(); move || {
                    let (_server, ws, _peer) = if server { let (s, w, p) = server_websocket(tls); (Some(s), w, p) } else { let (w, p) = websocket(tls); (None, w, p) };
                    let big = s("x".repeat(BIG));
                    let sends: Vec<_> = (0..2).map(|i| { let (ws, big) = (ws.clone(), big.clone());
                        parts.spawn(&format!("{name}: send {i}"), move || (ws.send(big).is_ok(), Instant::now())) }).collect();
                    let receive = { let ws = ws.clone(); parts.spawn(&format!("{name}: receive"), move || (ws.receive().is_some(), Instant::now())) };
                    std::thread::sleep(SECOND);
                    assert!(!receive.is_finished() && sends.iter().all(|x| !x.is_finished()), "{name}");
                    let start = Instant::now();
                    { let ws = ws.clone(); parts.spawn(&format!("{name}: close"), move || ws.close(1000, s("bye"))) }.join().unwrap();
                    assert!(start.elapsed() < 5 * SECOND, "{name}: {:?}", start.elapsed());
                    for call in sends.into_iter().chain([receive]) {
                        let (through, end) = call.join().unwrap();
                        assert!(!through && end - start < 6 * SECOND, "{name}: {through}, {:?}", end - start);
                    }
                    assert!(ws.send(s("x")).is_err() && ws.receive().is_none());
                } })
            }).collect();
            for end in ends { end.join().unwrap(); }
        });
    }

    #[test] fn a_websocket_says_goodbye_when_it_can() {
        limited(|parts| {
            for (tls, server) in [(false, false), (true, false), (false, true), (true, true)] {
                let (_server, ws, peer) = if server { let (s, w, p) = server_websocket(tls); (Some(s), w, p) } else { let (w, p) = websocket(tls); (None, w, p) };
                let data = text(8_000_000);                              // more than fits on the way: the other side has to read
                let big = { let (ws, data) = (ws.clone(), data.clone()); parts.spawn("the send", move || { ws.send(s("hi")).and_then(|_| ws.send(s(data))) }) };
                let all = peer.begin(100);
                let close = parts.spawn("the close", move || ws.close(1001, s("bye")));
                std::thread::sleep(SECOND / 5);                          // (by now the server's handler has returned)
                let all = peer.rest(all);
                if let Err(e) = big.join().unwrap() { panic!("tls: {tls}, server: {server}: {}", e.as_str()); }
                close.join().unwrap();
                let (got, left) = frames(&all);
                let kinds: Vec<_> = got.iter().map(|(kind, data)| (*kind, data.len())).collect();
                assert_eq!((&kinds[..], left), (&[(1, 2), (1, data.len()), (8, 5)][..], 0), "tls: {tls}, server: {server}");
                assert!(got[1].1 == data.as_bytes() && got[2].1 == b"\x03\xe9bye");
            }
        });
    }

    /// `close` ends the connection whatever state the calling task is in, with a send stuck and another
    /// thread in `receive`: every call on it returns.
    #[test] fn closing_works_in_every_state() {
        use std::panic::{catch_unwind, AssertUnwindSafe};
        use crate::conc::{task_scope, Task};
        type Close = Arc<dyn Fn() + Send + Sync>;
        fn quietly(f: impl FnOnce()) { let _ = catch_unwind(AssertUnwindSafe(f)); }
        fn cancelled() { while catch_unwind(crate::conc::check_cancelled).is_ok() { std::thread::sleep(SECOND / 100); } }
        struct Deinit(Close);
        impl Drop for Deinit { fn drop(&mut self) { crate::run_deinit(|| (self.0)()) } }
        fn failing_scope(task: impl FnOnce() + Send + 'static, after: Duration) {
            quietly(|| task_scope(|| { Task::spawn_async(task); Task::spawn_async(move || { std::thread::sleep(after); panic!("enough"); }); }));
        }
        let states: [(&str, fn(Close)); 8] = [
            ("an ordinary thread", |close| close()),
            ("cancelled before", |close| failing_scope(move || { cancelled(); close() }, Duration::ZERO)),
            ("cancelled during it", |close| failing_scope(move || close(), SECOND / 3)),
            ("a deinit while an error is under way", |close| quietly(|| { let _d = Deinit(close); panic!("an error"); })),
            ("a deinit in a cancelled task", |close| failing_scope(move || { let _d = Deinit(close); cancelled(); crate::conc::check_cancelled(); }, Duration::ZERO)),
            ("a deinit in cancelled async code", |close| quietly(|| task_scope(|| {
                Task::spawn_future(async move { let _d = Deinit(close); loop { crate::conc::delay_async(5).await; } });
                Task::spawn_future(async { crate::conc::delay_async(20).await; if true { panic!("enough"); } });
            }))),
            ("cancelled async code", |close| quietly(|| task_scope(|| {
                Task::spawn_future(async move { crate::conc::delay_async(50).await; close() });
                Task::spawn_future(async { crate::conc::delay_async(200).await; if true { panic!("enough"); } });
            }))),
            ("a flow that stops", |close| { crate::NFlow::new(move |emit| { let _d = Deinit(close.clone()); loop { emit(1); } }).take(2).toList(); }),
        ];
        limited_alone(move |parts| for some in states.chunks(2) {
            let all: Vec<_> = some.iter().flat_map(|x| ["ws", "wss", "server ws", "server wss", "tcp", "tls"].map(|kind| (*x, kind))).map(|((state, run), kind)| {
                let name = format!("{kind}, {state}");
                parts.spawn(&name.clone(), { let parts = parts.clone(); move || {
                    let tls = kind.ends_with("wss") || kind == "tls";
                    let big = s("x".repeat(BIG / 2));
                    type Call = Box<dyn FnOnce() -> bool + Send>;
                    let (calls, close, _others): ([Call; 2], Close, Box<dyn std::any::Any>) = if kind.ends_with('s') && kind != "tls" {
                        let (server, ws, peer) = if kind.starts_with("server") { let (s, w, p) = server_websocket(tls); (Some(s), w, p) } else { let (w, p) = websocket(tls); (None, w, p) };
                        let (a, b) = (ws.clone(), ws.clone());
                        ([Box::new(move || a.send(big).is_ok()), Box::new(move || b.receive().is_some())], Arc::new(move || ws.close(1000, s("bye"))), Box::new((server, peer)))
                    } else {
                        let (c, server) = pair(tls);
                        let (a, b) = (c.clone(), c.clone());
                        ([Box::new(move || a.write(big).is_ok()), Box::new(move || b.readLine().is_some())], Arc::new(move || c.close()), Box::new(server))
                    };
                    let [send, receive] = calls;
                    let calls = [parts.spawn(&format!("{name}: send"), send), parts.spawn(&format!("{name}: receive"), receive)];
                    std::thread::sleep(SECOND);
                    assert!(calls.iter().all(|c| !c.is_finished()), "{name}");
                    let start = Instant::now();
                    { let close = close.clone(); parts.spawn(&format!("{name}: close"), move || run(close)) }.join().unwrap();
                    while calls.iter().any(|c| !c.is_finished()) && start.elapsed() < 6 * SECOND { std::thread::sleep(SECOND / 100); }
                    let left: Vec<_> = calls.iter().zip(["send", "receive"]).filter(|(c, _)| !c.is_finished()).map(|(_, what)| what).collect();
                    if left.is_empty() { None } else { Some(format!("{name}: {left:?}")) }
                } })
            }).collect();
            let faults: Vec<_> = all.into_iter().filter_map(|one| one.join().unwrap()).collect();
            assert!(faults.is_empty(), "still going on 6 s after close(): {faults:#?}");
        });
    }

    /// A send that goes out slowly isn't stuck: closing waits for it, but not for ever.
    #[test] fn closing_a_websocket_waits_for_a_send_that_moves() {
        limited(|parts| {
            let all: Vec<_> = [false, true].into_iter().flat_map(|tls| [(tls, false), (tls, true)]).map(|(tls, trickle)| {
                let name = format!("tls: {tls}, trickle: {trickle}");
                parts.spawn(&name.clone(), { let parts = parts.clone(); move || {
                    let (ws, peer) = websocket(tls);
                    let data = s("x".repeat(if trickle { BIG } else { 30_000_000 }));
                    let send = { let (ws, data) = (ws.clone(), data.clone()); parts.spawn(&format!("{name}: the send"), move || ws.send(data).is_ok()) };
                    let mut all = peer.begin(100);
                    let close = { let ws = ws.clone(); parts.spawn(&format!("{name}: the close"), move || {
                        let start = Instant::now();
                        ws.close(1000, s("bye"));
                        start.elapsed()
                    }) };
                    let start = Instant::now();
                    loop {                                               // 10 MB a second, or 10 KB
                        let part = peer.read(if trickle { 1000 } else { 100_000 });
                        if part.is_empty() || (trickle && close.is_finished()) { break; }
                        all.extend(part);
                        let due = start + SECOND.mul_f64(all.len() as f64 / if trickle { 1e4 } else { 1e7 });
                        std::thread::sleep(due.saturating_duration_since(Instant::now()));
                    }
                    let (sent, took) = (send.join().unwrap(), close.join().unwrap());
                    if trickle { assert!(!sent && took < 13 * SECOND, "{name}: {sent}, {took:?}"); return; }
                    let (got, left) = frames(&all);
                    let kinds: Vec<_> = got.iter().map(|(kind, data)| (*kind, data.len())).collect();
                    assert!(sent && kinds == [(1, 30_000_000), (8, 5)] && left == 0, "{name}: {sent}, {kinds:?}, {left} left, after {took:?}");
                } })
            }).collect();
            for one in all { one.join().unwrap(); }
        });
    }

    /// A task that is cancelled while it waits in `receive` leaves the WebSocket as it was, also in
    /// the middle of a frame or of a message in several frames.
    #[test] fn a_cancelled_receive_loses_nothing() {
        limited(|_| {
            for tls in [false, true] {
                let (ws, peer) = websocket(tls);
                for (before, after) in [(&b""[..], &b"\x81\x05first"[..]), (b"\x81\x06sec", b"ond"), (b"\x81", b"\x05third"), (b"\x01\x03fou\x00", b"\x01r\x80\x02th")] {
                    peer.bytes(before);
                    let ws2 = ws.clone();
                    let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| crate::conc::task_scope(|| {
                        crate::conc::Task::spawn_async(move || { ws2.receive(); });
                        crate::conc::Task::spawn_async(|| { std::thread::sleep(SECOND / 5); panic!("enough"); });
                    })));
                    assert!(r.is_err());
                    peer.bytes(after);
                    let got = ws.receive().map(|m| m.text().as_str().to_string());
                    assert!(["first", "second", "third", "fourth"].contains(&got.as_deref().unwrap_or("nothing")), "tls: {tls}: {got:?}");
                }
                assert!(ws.isOpen());
            }
        });
    }

    #[test] fn several_threads_receive_whole_messages() {
        limited(|parts| {
            let (ws, peer) = websocket(false);
            let writer = parts.spawn("the writer", move || {
                for i in 0..20_000 {                                     // each in two frames, with a ping between them
                    let (a, b) = (format!("message "), format!("{i}"));
                    peer.bytes(&[&[0x01, a.len() as u8], a.as_bytes(), &[0x89, 0], &[0x80, b.len() as u8], b.as_bytes()].concat());
                }
                peer.bytes(b"\x88\x00");
                peer.rest(Vec::new())
            });
            let readers: Vec<_> = (0..4).map(|k| { let ws = ws.clone(); parts.spawn(&format!("receiver {k}"), move || {
                std::iter::from_fn(|| ws.receiveText()).map(|t| t.as_str().strip_prefix("message ").unwrap().parse::<usize>().unwrap()).collect::<Vec<_>>()
            }) }).collect();
            let mut all: Vec<usize> = readers.into_iter().flat_map(|r| r.join().unwrap()).collect();
            all.sort();
            assert!(all.into_iter().eq(0..20_000));
            let (pongs, _) = frames(&writer.join().unwrap());
            assert_eq!(pongs.iter().filter(|(kind, _)| *kind == 10).count(), 20_000);
        });
    }

    /// How long it takes at most until a server leaves a client that reads nothing: the rule's longest
    /// patience after the last movement. A sender on macOS asks a full client again every 5 seconds, and
    /// the client's system may take some more then: up to two times in 176 measured connections. (The
    /// 30 seconds of `limited` come next.)
    fn left_at_last() -> Duration {
        let last_movement = if cfg!(target_os = "macos") { 15 * SECOND } else { 2 * SECOND };
        last_movement + answer_patience(u64::MAX) + SECOND / 2
    }

    /// A server with an answer of `size` bytes, and `n` connections that have asked for it.
    fn asked_for_a_large_answer(tls: bool, size: usize, n: usize) -> (NHttpServer, Vec<Peer>) {
        let server = NHttpServer::new();
        server.get(s("/"), NFn(Arc::new(move |_| NHttpResponse::text(s("x".repeat(size)), 200))));
        let port = if tls { server.startTls(0, certificate(), s("127.0.0.1")) } else { server.start(0, s("127.0.0.1")) }.ok().unwrap();
        let peers = (0..n).map(|_| {
            let c = if tls { Peer::Tls(NTlsConnection::connect(s("127.0.0.1"), port, Some(unchecked()), None).ok().unwrap()) }
                else { Peer::Plain(NTcpConnection::connect(s("127.0.0.1"), port, None).ok().unwrap()) };
            c.write("GET / HTTP/1.1\r\nConnection: close\r\n\r\n");
            c
        }).collect();
        (server, peers)
    }

    #[test] fn a_port_that_is_taken_for_udp_is_passed_over() {
        use std::{cell::RefCell, io::ErrorKind::{AddrInUse, PermissionDenied}, net::{SocketAddr, UdpSocket}};
        let seen = RefCell::new(Vec::new());
        // Windows says "access denied" for numbers it keeps for itself
        let udp = |busy: usize| { let seen = &seen; move |a: SocketAddr| {
            seen.borrow_mut().push(a.port());
            if seen.borrow().len() <= busy { Err((if busy % 2 == 0 { AddrInUse } else { PermissionDenied }).into()) } else { UdpSocket::bind(a) }
        } };
        let (l, u) = listen_with_udp(0, "127.0.0.1", udp(3)).unwrap();
        assert_eq!(l.local_addr().unwrap(), u.local_addr().unwrap());
        let mut ports = seen.take();
        ports.sort(); ports.dedup();
        assert_eq!(ports.len(), 4, "a new number each time");
        // a number that the program asked for isn't replaced, and it doesn't go on for ever
        drop((l, u));
        assert!(listen_with_udp(ports[0] as i64, "127.0.0.1", udp(1)).err().unwrap().as_str().contains(&format!("HTTP/3 on UDP 127.0.0.1:{}", ports[0])));
        assert_eq!(seen.take().len(), 1);
        assert!(listen_with_udp(0, "127.0.0.1", udp(1000)).is_err());
        assert_eq!(seen.take().len(), 51);
    }

    #[test] fn a_server_leaves_clients_that_dont_take_their_answer() {
        limited(|parts| for server in [false, true].map(|tls| parts.spawn(&format!("tls: {tls}"), move || {
            let (server, peers) = asked_for_a_large_answer(tls, BIG / 4, 5);
            while server.activeConnections() < 5 { std::thread::sleep(SECOND / 50); }
            let took = until_free(&server);
            assert!(took > SECOND && took < left_at_last(), "tls: {tls}, {took:?}");
            drop(peers);
            server.stop();
        })) { server.join().unwrap(); });
        assert_eq!([0, SLOW_CLIENT, 1 << 40].map(answer_patience), [ANSWER_STILL, ANSWER_STILL + SECOND, 4 * ANSWER_STILL]);
    }

    /// One that takes a little at a time gets all of it, though for longer than `ANSWER_STILL` nothing may
    /// seem to move: a system with a large buffer that is full (macOS, or Linux with a large tcp_rmem) says
    /// only now and then that there's room again.
    #[test] fn a_slow_client_gets_all_of_a_large_answer() {
        limited(|parts| {
            for client in [false, true].map(|tls| parts.spawn(&format!("tls: {tls}"), move || {
                const SIZE: usize = 40 << 20;                     // (a busy Mac takes seconds for more over TLS)
                let (server, peers) = asked_for_a_large_answer(tls, SIZE, 1);
                let (start, mut got) = (Instant::now(), 0);
                // quickly at first, so that its system makes the buffer large; then slowly, so that it
                // takes seconds until the system asks for more; and the rest quickly
                while got < SIZE / 4 { got += peers[0].read(1 << 20).len(); }
                let mut slowly = 0;
                loop {
                    let slow = start.elapsed() < 4 * ANSWER_STILL;
                    let n = peers[0].read(if slow { 16384 } else { 1 << 24 }).len();
                    if n == 0 { break; }
                    got += n;
                    if slow {
                        slowly += n as u64;
                        let due = Duration::from_micros(slowly * 1_000_000 / SLOW_CLIENT);
                        std::thread::sleep(due.saturating_sub(start.elapsed()));
                    }
                }
                assert!(got > SIZE && start.elapsed() > 4 * ANSWER_STILL, "tls: {tls}: {got} bytes in {:?}", start.elapsed());
                server.stop();
            })) { client.join().unwrap(); }
        })
    }

    // ------------------------------------------------ HTTP/2 clients that give little room for answers

    /// An HTTP/2 client of a server with /big (`size` bytes) and /small, made of single frames. It
    /// reads and counts what comes on a thread of its own, if it `reads`.
    struct H2Client { conn: NTlsConnection, seen: Arc<Mutex<H2Seen>> }
    #[derive(Default)]
    struct H2Seen { data: std::collections::HashMap<u32, usize>, whole: Vec<u32>, reset: Vec<(u32, u32)>, ended: bool }
    fn number(b: &[u8]) -> u32 { u32::from_be_bytes(b[..4].try_into().unwrap()) }
    fn h2_server(size: usize) -> (NHttpServer, i64) {
        let server = NHttpServer::new();
        server.get(s("/big"), NFn(Arc::new(move |_| NHttpResponse::text(s("x".repeat(size)), 200))));
        server.get(s("/small"), NFn(Arc::new(|_| NHttpResponse::text(s("hello"), 200))));
        server.get(s("/late"), NFn(Arc::new(|_| { std::thread::sleep(2 * H2_QUIET + SECOND); NHttpResponse::text(s("at last"), 200) })));
        let port = server.startTls(0, certificate(), s("127.0.0.1")).ok().unwrap();
        (server, port)
    }
    impl H2Client {
        /// `each`: the window of each new stream. With `gives`, it opens the windows again as it reads.
        fn new(port: i64, each: u32, reads: bool, gives: bool) -> H2Client {
            Self::with(port, each, reads, move |conn, id, n| if gives { Self::give(conn, id, n) })
        }
        fn give(conn: &NTlsConnection, id: u32, n: usize) {
            for id in [0, id] { let _ = conn.writeBytes(&crate::stdh2::frame(8, 0, id, &(n as u32).to_be_bytes())); }
        }
        /// `took`: what it does when it has read so much of a stream's data.
        fn with(port: i64, each: u32, reads: bool, mut took: impl FnMut(&NTlsConnection, u32, usize) + Send + 'static) -> H2Client {
            let options = NTlsOptions(ClientOptions { alpn: vec!["h2".into()], ..unchecked().0 });
            let conn = NTlsConnection::connect(s("127.0.0.1"), port, Some(options), None).ok().unwrap();
            let seen = Arc::new(Mutex::new(H2Seen::default()));
            let c = H2Client { conn, seen };
            c.send(crate::stdh2::PREFACE);
            c.frame(4, 0, 0, &[&4u16.to_be_bytes()[..], &each.to_be_bytes()].concat());
            if reads {
                let (conn, seen) = (c.conn.clone(), c.seen.clone());
                std::thread::spawn(move || {
                    let mut from = ArcTls(conn.0.st.clone());
                    while let Ok((kind, flags, id, data)) = crate::stdh2::read_frame(&mut from, 1 << 24) {
                        {
                            let mut seen = seen.lock().unwrap();
                            if kind == 0 { *seen.data.entry(id).or_default() += data.len(); }
                            if kind == 3 { seen.reset.push((id, number(&data))); }
                            if (kind == 0 || kind == 1) && flags & 1 != 0 { seen.whole.push(id); }
                        }
                        if kind == 0 && !data.is_empty() { took(&conn, id, data.len()); }
                    }
                    seen.lock().unwrap().ended = true;
                });
            }
            c
        }
        fn send(&self, b: &[u8]) { let _ = self.conn.writeBytes(&b.to_vec()); }
        fn frame(&self, kind: u8, flags: u8, id: u32, data: &[u8]) { self.send(&crate::stdh2::frame(kind, flags, id, data)); }
        fn get(&self, id: u32, path: &str) {
            let headers = [(":method", "GET"), (":scheme", "https"), (":authority", "x"), (":path", path)].map(|(a, b)| (a.to_string(), b.to_string()));
            self.frame(1, 5, id, &crate::stdh2::encode_headers(&headers));
        }
        fn room(&self, id: u32, n: u32) { self.frame(8, 0, id, &n.to_be_bytes()); }
        fn seen(&self) -> std::sync::MutexGuard<'_, H2Seen> { self.seen.lock().unwrap() }
        /// Waits until this holds, with a ping now and then. -> how long that took
        fn until(&self, mut what: impl FnMut(&H2Seen) -> bool) -> Duration {
            let start = Instant::now();
            for i in 1.. {
                if what(&self.seen()) { break; }
                std::thread::sleep(SECOND / 20);
                if i % 5 == 0 { self.frame(6, 0, 0, &[0; 8]); }
            }
            start.elapsed()
        }
    }

    #[test] fn http2_streams_without_room_are_reset() {
        limited(|_| {
            let (server, port) = h2_server(100_000);
            let c = H2Client::new(port, 0, true, false);
            c.room(0, 1 << 20);
            for i in 0..20 { c.get(2 * i + 1, "/big"); }
            // one of them goes on, in small steps, and longer than the others may stand still
            let mut steps = 0;
            let took = c.until(|seen| { steps += 1; if steps % 10 == 0 { c.room(1, 5000); } seen.reset.len() >= 19 });
            assert!(took > ANSWER_STILL - SECOND && took < 3 * ANSWER_STILL, "{took:?}");
            c.room(1, 100_000);
            c.until(|seen| seen.whole.contains(&1));
            let mut reset = c.seen().reset.clone();
            reset.sort();
            assert_eq!(reset, (1..20).map(|i| (2 * i + 1, 8)).collect::<Vec<_>>());
            assert_eq!(c.seen().data[&1], 100_000);
            let start = Instant::now();
            while server.0.h2_running.load(Ordering::SeqCst) > 0 { std::thread::sleep(SECOND / 50); }
            assert!(start.elapsed() < 5 * SECOND);
            // and the connection still works
            c.get(41, "/small");
            c.room(41, 100);
            c.until(|seen| seen.whole.contains(&41));
            server.stop();
        })
    }

    /// The room for all streams together is small and opened slowly: whoever gets none of it now waits.
    #[test] fn http2_streams_wait_their_turn_for_the_connection() {
        limited(|_| {
            let (server, port) = h2_server(100_000);
            let c = H2Client::new(port, 1 << 20, true, false);
            for i in 0..5 { c.get(2 * i + 1, "/big"); }
            let start = Instant::now();
            while { let seen = c.seen(); seen.whole.len() + seen.reset.len() } < 5 { std::thread::sleep(SECOND); c.room(0, 60_000); }
            assert!(start.elapsed() > 2 * ANSWER_STILL, "{:?}", start.elapsed());
            assert_eq!(c.seen().reset, []);
            assert!(c.seen().data.values().all(|n| *n == 100_000));
            server.stop();
        })
    }

    #[test] fn http2_gives_a_browser_all_its_large_answers() {
        limited(|_| {
            let (server, port) = h2_server(5_000_000);
            let c = H2Client::new(port, 65535, true, true);
            for i in 0..12 { c.get(2 * i + 1, "/big"); }
            c.until(|seen| seen.whole.len() + seen.reset.len() >= 12);
            assert_eq!(c.seen().reset, []);
            assert!(c.seen().data.values().copied().eq([5_000_000; 12]));
            server.stop();
        })
    }

    /// Many answers at once to a client that uses up what it gets slowly, in the order in which it came, and
    /// only then makes room for more: each waits long for the data of the others.
    #[test] fn http2_answers_wait_behind_each_other() {
        limited(|_| {
            const EACH: u32 = 100_000;
            const N: u32 = 40;
            let (server, port) = h2_server(2 * EACH as usize);
            let (work, todo) = channel::<(NTlsConnection, u32, usize)>();
            std::thread::spawn(move || {
                let (start, mut used) = (Instant::now(), 0);
                for (conn, id, n) in todo {
                    used += n;                                         // all windows in two times the limit
                    let due = (2 * ANSWER_STILL).mul_f64(used as f64 / (N * EACH) as f64);
                    std::thread::sleep(due.saturating_sub(start.elapsed()));
                    H2Client::give(&conn, id, n);
                }
            });
            let c = H2Client::with(port, EACH, true, move |conn, id, n| { let _ = work.send((conn.clone(), id, n)); });
            c.room(0, 1 << 30);
            let start = Instant::now();
            for i in 0..N { c.get(2 * i + 1, "/big"); }
            c.until(|seen| seen.whole.len() + seen.reset.len() >= N as usize);
            assert_eq!(c.seen().reset, []);
            assert!(c.seen().data.values().all(|n| *n == 2 * EACH as usize));
            assert!(start.elapsed() > ANSWER_STILL + SECOND, "{:?}", start.elapsed());
            server.stop();
        })
    }

    /// A client that has made much room may have nothing to say while a long answer is on its way.
    #[test] fn an_http2_answer_that_moves_goes_on() {
        limited(|_| {
            const SIZE: usize = 40 << 20;
            let (server, port) = h2_server(SIZE);
            let (start, mut got, mut slowly) = (Instant::now(), 0, 0);
            // quickly at first, then about 400 KB a second, and the rest quickly
            let c = H2Client::with(port, 1 << 30, true, move |_, _, n| {
                got += n;
                if got < SIZE / 4 || start.elapsed() > 2 * H2_QUIET + SECOND { return; }
                slowly += n as u64;
                std::thread::sleep(Duration::from_micros(slowly * 1_000_000 / SLOW_CLIENT).saturating_sub(start.elapsed()));
            });
            c.room(0, 1 << 30);
            c.get(1, "/big");
            while { let seen = c.seen(); seen.whole.is_empty() && !seen.ended } { std::thread::sleep(SECOND / 50); }
            assert_eq!(c.seen().data[&1], SIZE);
            assert!(start.elapsed() > 2 * H2_QUIET, "{:?}", start.elapsed());
            server.stop();
        })
    }

    /// Nor has it while the server works on an answer. But a connection on which nothing happens ends.
    #[test] fn only_a_quiet_http2_connection_ends() {
        limited(|_| {
            let (server, port) = h2_server(1);
            let c = H2Client::new(port, 65535, true, false);
            c.get(1, "/late");
            while { let seen = c.seen(); seen.whole.is_empty() && !seen.ended } { std::thread::sleep(SECOND / 50); }
            assert_eq!(c.seen().whole, [1]);
            let start = Instant::now();
            while !c.seen().ended { std::thread::sleep(SECOND / 50); }
            let took = start.elapsed();
            assert!(took > H2_QUIET / 2 && took < 3 * H2_QUIET, "{took:?}");
            while server.activeConnections() > 0 { std::thread::sleep(SECOND / 50); }
            server.stop();
        })
    }

    /// There's room by HTTP/2's count, but the client takes nothing from the connection.
    #[test] fn an_http2_connection_that_stands_still_ends() {
        limited(|_| {
            let (server, port) = h2_server(BIG / 4);
            let c = H2Client::new(port, 1 << 30, false, false);
            c.room(0, 1 << 30);
            for i in 0..5 { c.get(2 * i + 1, "/big"); }
            while server.activeConnections() < 1 { std::thread::sleep(SECOND / 50); }
            let start = Instant::now();
            while server.activeConnections() > 0 { c.frame(6, 0, 0, &[0; 8]); std::thread::sleep(SECOND / 5); }
            assert!(start.elapsed() < left_at_last(), "{:?}", start.elapsed());
            while server.0.h2_running.load(Ordering::SeqCst) > 0 { std::thread::sleep(SECOND / 50); }
            server.stop();
        })
    }

    #[test] fn http2_requests_at_once_are_limited() {
        limited(|_| {
            let (server, port) = h2_server(1000);
            let c = H2Client::new(port, 0, true, false);
            for i in 0..60 { c.get(2 * i + 1, "/big"); }
            c.until(|seen| seen.reset.len() >= 20);
            let refused = c.seen().reset.clone();
            assert!(refused.iter().all(|r| r.1 == 7) && refused.len() == 20, "{refused:?}");
            // others get their answers all the same
            let other = H2Client::new(port, 1 << 20, true, true);
            for i in 0..5 { other.get(2 * i + 1, "/small"); other.until(|seen| seen.whole.len() > i as usize); }
            server.stop();
        })
    }

    #[test] fn where_redirects_lead() {
        let to = |from: &str, location: &str| redirect_to(from, &parse_url(from).ok().unwrap(), location).map_err(|e| e.as_str().to_string()).map(|t| {
            let (a, b) = (parse_url(from).ok().unwrap(), parse_url(&t).ok().unwrap());
            (t, a.same_server(&b))
        });
        let ok = |t: &str, same: bool| Ok((t.to_string(), same));
        assert_eq!(to("http://a:81/x", "/y"), ok("http://a:81/y", true));
        assert_eq!(to("http://a/x", "y"), ok("http://a/y", true));
        assert_eq!(to("http://a/x", "http.html"), ok("http://a/http.html", true));
        assert_eq!(to("https://[::1]/x", "/y"), ok("https://[::1]/y", true));
        assert_eq!(to("https://[::1]:81/x", "/y"), ok("https://[::1]:81/y", true));
        assert_eq!(to("https://a/x", "HTTPS://A:443/y"), ok("https://A:443/y", true));
        assert_eq!(to("https://a/x", "//b/y"), ok("https://b/y", false));              // the same scheme, another host
        assert_eq!(to("http://a/x", "https://a/y"), ok("https://a/y", false));
        assert_eq!(to("http://a/x", "http://a:81/y"), ok("http://a:81/y", false));
        assert_eq!(to("https://a/x", "https://a.b/y"), ok("https://a.b/y", false));
        assert_eq!(to("http://a/x", "?u=http://b/"), ok("http://a/?u=http://b/", true));
        for (from, location, why) in [
            ("https://a/x", "http://a/y", "redirects to 'http://a/y', which isn't encrypted"),
            ("https://a/x", "Http://b:8080/y", "isn't encrypted"),
            ("http://a/x", "ftp://b/y", "redirects to 'ftp://b/y', which is not an http:// or https:// URL"),
            ("http://a/x", "file:///etc/passwd", "not an http://"),
            ("https://a/x", "javascript:alert(1)", "not an http://"),
            ("https://a/x", "http:/b", "not an http://"),
            ("http://a/x", "http://b/y HTTP/1.1\r\nX: 1", "isn't a valid address"),
        ] {
            let error = to(from, location).unwrap_err();
            assert!(error.starts_with(from) && error.contains(why), "{error}");
        }
    }

    // ------------------------------------------------ the other side says nothing, or a byte now and then

    /// Peers that never finish what they have to say first.
    #[derive(Clone, Copy, Debug)]
    enum Peers { Silent, Dripping }
    /// Keeps `sock` open, saying nothing or a byte of `text` every 50 ms, until the other side ends it.
    fn hold(mut sock: TcpStream, how: Peers, text: &'static [u8]) {
        std::thread::spawn(move || {
            let _ = sock.set_read_timeout(Some(Duration::from_millis(50)));
            for i in 0.. {
                if let Peers::Dripping = how { if sock.write_all(&[text.get(i).copied().unwrap_or(b'a')]).is_err() { return; } }
                match sock.read(&mut [0; 4096]) {
                    Ok(0) => return,
                    Err(e) if !matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => return,
                    _ => {}
                }
            }
        });
    }
    /// The start of a TLS record of 16 KB with a handshake message in it.
    const RECORD: &[u8] = &[22, 3, 3, 0x40, 0, 2, 0, 0x3f, 0xfc, 3, 3];
    /// A server that behaves like that to everybody.
    fn holding_server(how: Peers, text: &'static [u8]) -> i64 {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        std::thread::spawn(move || for sock in l.incoming() { hold(sock.unwrap(), how, text) });
        port as i64
    }
    /// Waits until the server has no thread for a connection any more. -> how long that took
    fn until_free(server: &NHttpServer) -> Duration {
        let start = Instant::now();
        while server.activeConnections() > 0 { std::thread::sleep(SECOND / 50); }
        start.elapsed()
    }

    #[test] fn a_client_leaves_a_tls_server_that_never_finishes() {
        limited(|parts| {
            for (how, options) in [Peers::Silent, Peers::Dripping].into_iter().flat_map(|how| [(how, None), (how, Some(unchecked()))]) {
                let port = holding_server(how, RECORD);
                let (result, took) = parts.spawn(&format!("connect to a {how:?} server"), move || {
                    let start = Instant::now();
                    (NTlsConnection::connect(s("127.0.0.1"), port, options, Some(NDuration::ofMillis(700))), start.elapsed())
                }).join().unwrap();
                let error = result.err().unwrap();
                assert!(error.as_str().contains("handshake timed out"), "{how:?}: {error}");
                assert!(took >= SECOND / 2 && took < 4 * SECOND, "{how:?}: {took:?}");
            }
        })
    }

    #[test] fn a_tls_listener_serves_others_beside_slow_and_broken_clients() {
        limited(|parts| {
            let l = NTlsListener::bind(s("127.0.0.1"), 0, certificate(), vec![]).ok().unwrap();
            let port = l.localPort();
            let connect = move || TcpStream::connect(("127.0.0.1", port as u16)).unwrap();
            for how in [Peers::Silent, Peers::Dripping, Peers::Silent] { hold(connect(), how, RECORD); }
            drop(connect());                                              // one that goes at once, as port scanners do
            let _ = connect().write_all(b"GET / HTTP/1.1\r\n\r\n");       // and one that speaks something else
            // the simplest server there is: it stops at the first error
            { let l = l.clone(); parts.spawn("the server", move || for _ in 0..8 {
                let c = l.accept().ok().unwrap();
                std::thread::spawn(move || while let Some(line) = c.readLine() { let _ = c.writeLine(line); });
            }); }
            std::thread::sleep(SECOND / 5);
            for i in 0..3 {
                let start = Instant::now();
                let c = NTlsConnection::connect(s("127.0.0.1"), port, Some(unchecked()), Some(NDuration::ofMillis(10_000))).ok().unwrap();
                c.setTimeout(Some(NDuration::ofMillis(10_000)));
                c.writeLine(s(format!("client {i}"))).ok().unwrap();
                assert_eq!(c.readLine().unwrap().as_str(), format!("client {i}"));
                assert!(start.elapsed() < 3 * SECOND, "client {i} waited {:?}", start.elapsed());
            }
        })
    }

    #[test] fn a_failed_tls_handshake_gives_a_connection_that_has_ended() {
        limited(|_| {
            let l = NTlsListener::bind(s("127.0.0.1"), 0, certificate(), vec![]).ok().unwrap();
            for how in [None, Some(Peers::Silent), Some(Peers::Dripping)] {
                let mut sock = TcpStream::connect(("127.0.0.1", l.localPort() as u16)).unwrap();
                match how { None => sock.write_all(b"GET / HTTP/1.1\r\n\r\n").unwrap(), Some(how) => hold(sock.try_clone().unwrap(), how, RECORD) }
                let start = Instant::now();
                let c = l.accept().ok().unwrap();
                assert!(start.elapsed() < 12 * SECOND, "{how:?}: {:?}", start.elapsed());
                assert!(c.readLine().is_none() && c.read(10).is_empty() && c.readAll().as_str().is_empty());
                let error = c.write(s("x")).err().unwrap();
                assert!(error.as_str().contains("TLS handshake"), "{how:?}: {error}");
                assert!(!c.peerAddress().as_str().is_empty() && c.alpnProtocol().is_none());
                c.close();
            }
        })
    }

    #[test] fn connections_that_say_nothing_dont_keep_an_http_server_busy() {
        limited(|_| {
            for tls in [false, true] {
                let server = NHttpServer::new();
                server.get(s("/"), NFn(Arc::new(|_| NHttpResponse::text(s("hi"), 200))));
                let port = if tls { server.startTls(0, certificate(), s("127.0.0.1")) } else { server.start(0, s("127.0.0.1")) }.ok().unwrap();
                for how in [Peers::Silent, Peers::Dripping] {
                    for _ in 0..5 { hold(TcpStream::connect(("127.0.0.1", port as u16)).unwrap(), how, if tls { RECORD } else { b"GET /" }); }
                }
                // clients that are slow only to send a request, over TLS
                if tls {
                    for (alpn, text) in [("http/1.1", "GET / HTTP/1.1\r\nX: "), ("h2", "PRI")] {
                        let options = NTlsOptions(ClientOptions { alpn: vec![alpn.into()], ..unchecked().0 });
                        let c = NTlsConnection::connect(s("127.0.0.1"), port, Some(options), None).ok().unwrap();
                        assert_eq!(c.alpnProtocol().unwrap().as_str(), alpn);
                        std::thread::spawn(move || { let _ = c.write(s(text)); while c.write(s("a")).is_ok() { std::thread::sleep(SECOND / 20); } });
                    }
                }
                while server.activeConnections() < if tls { 12 } else { 10 } { std::thread::sleep(SECOND / 50); }
                let took = until_free(&server);
                assert!(took < 15 * SECOND, "tls: {tls}, {took:?}");
                server.stop();
            }
        })
    }
}
