//! std.net and std.http: TCP, UDP, DNS lookups, and an HTTP/1.1 client and server (plain HTTP; TLS comes later).
use crate::{NDuration, NFn, NJson, NMap, Show, Str};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream, ToSocketAddrs, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

fn s(x: impl Into<String>) -> Str { Str::from(x.into()) }
fn e2s(e: std::io::Error) -> Str { s(e.to_string()) }

fn resolve(host: &str, port: i64) -> Result<std::net::SocketAddr, Str> {
    if !(0..=65535).contains(&port) { return Err(s(format!("port {} is out of range (0-65535)", port))); }
    (host, port as u16).to_socket_addrs().map_err(|e| s(format!("can't resolve '{}': {}", host, e)))?
        .next().ok_or_else(|| s(format!("'{}' has no address", host)))
}

// ---------------------------------------------------------------- DNS

pub struct NDns;
impl NDns {
    pub fn lookup(host: Str) -> Result<Vec<Str>, Str> {
        let addrs = (host.as_str(), 0u16).to_socket_addrs().map_err(|e| s(format!("can't resolve '{}': {}", host.as_str(), e)))?;
        let mut out: Vec<Str> = vec![];
        for a in addrs { let ip = s(a.ip().to_string()); if !out.contains(&ip) { out.push(ip); } }
        Ok(out)
    }
}

// ---------------------------------------------------------------- TCP

struct Conn { reader: Mutex<BufReader<TcpStream>>, writer: Mutex<TcpStream>, peer: String, pending: Mutex<Vec<u8>>, raw: crate::conc::reactor::Raw }

#[cfg(unix)]
fn raw_of(s: &TcpStream) -> crate::conc::reactor::Raw { use std::os::fd::AsRawFd; s.as_raw_fd() }
#[cfg(windows)]
fn raw_of(s: &TcpStream) -> crate::conc::reactor::Raw { use std::os::windows::io::AsRawSocket; s.as_raw_socket() as usize }
#[cfg(unix)]
fn raw_listener(s: &TcpListener) -> crate::conc::reactor::Raw { use std::os::fd::AsRawFd; s.as_raw_fd() }
#[cfg(windows)]
fn raw_listener(s: &TcpListener) -> crate::conc::reactor::Raw { use std::os::windows::io::AsRawSocket; s.as_raw_socket() as usize }

fn take_line(buf: &mut Vec<u8>) -> Option<Str> {
    let i = buf.iter().position(|&b| b == b'\n')?;
    let line: Vec<u8> = buf.drain(..=i).collect();
    Some(s(String::from_utf8_lossy(&line).trim_end_matches(['\n', '\r']).to_string()))
}

#[derive(Clone)]
pub struct NTcpConnection(Arc<Conn>);
impl PartialEq for NTcpConnection { fn eq(&self, o: &Self) -> bool { Arc::ptr_eq(&self.0, &o.0) } }
impl Show for NTcpConnection { fn show(&self) -> String { format!("TcpConnection({})", self.0.peer) } }

impl NTcpConnection {
    fn wrap(st: TcpStream) -> Result<NTcpConnection, Str> {
        let peer = st.peer_addr().map(|a| a.to_string()).unwrap_or_default();
        let w = st.try_clone().map_err(e2s)?;
        let raw = raw_of(&st);
        Ok(NTcpConnection(Arc::new(Conn { reader: Mutex::new(BufReader::new(st)), writer: Mutex::new(w), peer,
                                          pending: Mutex::new(Vec::new()), raw })))
    }
    /// connect() inside async code: the handshake runs on its own short-lived thread, not the pool.
    pub async fn connect_async(host: Str, port: i64, timeout: Option<NDuration>) -> Result<NTcpConnection, Str> {
        crate::conc::Task::spawn_thread(move || NTcpConnection::connect(host, port, timeout)).wait().await
    }
    pub fn connect(host: Str, port: i64, timeout: Option<NDuration>) -> Result<NTcpConnection, Str> {
        let addr = resolve(host.as_str(), port)?;
        let st = match timeout { Some(t) => TcpStream::connect_timeout(&addr, t.std()), None => TcpStream::connect(addr) }
            .map_err(|e| s(format!("can't connect to {}:{}: {}", host.as_str(), port, e)))?;
        Self::wrap(st)
    }
    pub fn peerAddress(&self) -> Str { s(self.0.peer.as_str()) }
    pub fn setTimeout(&self, t: Option<NDuration>) {
        let d = t.map(|t| t.std());
        let _ = self.0.writer.lock().unwrap().set_read_timeout(d);
        let _ = self.0.writer.lock().unwrap().set_write_timeout(d);
    }
    pub fn readLine(&self) -> Option<Str> {
        let mut pend = self.0.pending.lock().unwrap();
        if let Some(l) = take_line(&mut pend) { return Some(l); }
        let mut line = String::new();
        let got = self.0.reader.lock().unwrap().read_line(&mut line);
        let mut all = std::mem::take(&mut *pend);
        all.extend_from_slice(line.as_bytes());
        match got {
            Ok(0) | Err(_) if all.is_empty() => None,
            _ => Some(s(String::from_utf8_lossy(&all).trim_end_matches(['\n', '\r']).to_string())),
        }
    }

    // ---- the same operations inside async code: they wait for the socket without holding a thread

    async fn fill_async(&self) -> bool {
        crate::conc::reactor::ready(self.0.raw, crate::conc::reactor::READ).await;
        let mut buf = vec![0u8; 16384];
        let n = { let mut r = self.0.reader.lock().unwrap(); r.read(&mut buf).unwrap_or(0) };
        if n == 0 { return false; }
        self.0.pending.lock().unwrap().extend_from_slice(&buf[..n]);
        true
    }
    pub async fn readLine_async(&self) -> Option<Str> {
        loop {
            {
                let mut pend = self.0.pending.lock().unwrap();
                if let Some(l) = take_line(&mut pend) { return Some(l); }
                let has = !self.0.reader.lock().unwrap().buffer().is_empty();
                if has {
                    let mut r = self.0.reader.lock().unwrap();
                    let b = r.buffer().to_vec();
                    r.consume(b.len());
                    pend.extend_from_slice(&b);
                    continue;
                }
            }
            if !self.fill_async().await {
                let mut pend = self.0.pending.lock().unwrap();
                if pend.is_empty() { return None; }
                let rest = std::mem::take(&mut *pend);
                return Some(s(String::from_utf8_lossy(&rest).trim_end_matches(['\n', '\r']).to_string()));
            }
        }
    }
    pub async fn read_async(&self, max: i64) -> Vec<u8> {
        {
            let mut pend = self.0.pending.lock().unwrap();
            if !pend.is_empty() {
                let n = (max.max(1) as usize).min(pend.len());
                return pend.drain(..n).collect();
            }
        }
        if self.0.reader.lock().unwrap().buffer().is_empty() {
            crate::conc::reactor::ready(self.0.raw, crate::conc::reactor::READ).await;
        }
        self.read(max)
    }
    pub async fn writeBytes_async(&self, b: &Vec<u8>) -> Result<(), Str> {
        crate::conc::reactor::ready(self.0.raw, crate::conc::reactor::WRITE).await;
        self.writeBytes(b)
    }
    pub async fn write_async(&self, text: Str) -> Result<(), Str> { self.writeBytes_async(&text.as_str().as_bytes().to_vec()).await }
    pub async fn writeLine_async(&self, text: Str) -> Result<(), Str> { self.write_async(s(format!("{}\n", text.as_str()))).await }
    pub fn read(&self, max: i64) -> Vec<u8> {
        let mut buf = vec![0u8; max.clamp(1, 1 << 24) as usize];
        match self.0.reader.lock().unwrap().read(&mut buf) { Ok(n) => { buf.truncate(n); buf } Err(_) => vec![] }
    }
    pub fn readAll(&self) -> Str {
        let mut out = Vec::new();
        let _ = self.0.reader.lock().unwrap().read_to_end(&mut out);
        s(String::from_utf8_lossy(&out))
    }
    pub fn write(&self, text: Str) -> Result<(), Str> { self.writeBytes(&text.as_str().as_bytes().to_vec()) }
    pub fn writeLine(&self, text: Str) -> Result<(), Str> { self.write(s(format!("{}\n", text.as_str()))) }
    pub fn writeBytes(&self, b: &Vec<u8>) -> Result<(), Str> {
        let mut w = self.0.writer.lock().unwrap();
        w.write_all(b).and_then(|_| w.flush()).map_err(e2s)
    }
    pub fn close(&self) { let _ = self.0.writer.lock().unwrap().shutdown(Shutdown::Both); }
}

#[derive(Clone)]
pub struct NTcpListener(Arc<TcpListener>, i64);
impl PartialEq for NTcpListener { fn eq(&self, o: &Self) -> bool { Arc::ptr_eq(&self.0, &o.0) } }
impl Show for NTcpListener { fn show(&self) -> String { format!("TcpListener(port={})", self.1) } }
impl NTcpListener {
    pub fn bind(host: Str, port: i64) -> Result<NTcpListener, Str> {
        let addr = resolve(host.as_str(), port)?;
        let l = TcpListener::bind(addr).map_err(|e| s(format!("can't listen on {}:{}: {}", host.as_str(), port, e)))?;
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
        let u = UdpSocket::bind(resolve(host.as_str(), port)?).map_err(|e| s(format!("can't bind UDP {}:{}: {}", host.as_str(), port, e)))?;
        let p = u.local_addr().map(|a| a.port() as i64).unwrap_or(port);
        Ok(NUdpSocket(Arc::new(u), p))
    }
    pub fn localPort(&self) -> i64 { self.1 }
    pub fn sendBytes(&self, b: &Vec<u8>, host: Str, port: i64) -> Result<(), Str> {
        self.0.send_to(b, resolve(host.as_str(), port)?).map(|_| ()).map_err(e2s)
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
fn read_headers<R: BufRead>(r: &mut R) -> Result<Vec<(String, String)>, (i64, String)> {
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
struct Route { method: String, segs: Vec<Seg>, handler: Handler }

struct Server {
    routes: Mutex<Vec<Route>>,
    running: AtomicBool,
    port: AtomicI64,
    accept: Mutex<Option<std::thread::JoinHandle<()>>>,
    active: AtomicUsize,
    max_body: AtomicUsize,
    log: AtomicBool,
}

/// An HTTP/1.1 server with routing (`/users/:id`, `/files/*rest`), keep-alive and JSON helpers.
#[derive(Clone)]
pub struct NHttpServer(Arc<Server>);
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
            accept: Mutex::new(None), active: AtomicUsize::new(0), max_body: AtomicUsize::new(10 << 20), log: AtomicBool::new(false),
        }))
    }
    pub fn route(&self, method: Str, path: Str, handler: Handler) -> NHttpServer {
        let segs = split_path(path.as_str()).into_iter().map(|p| {
            if let Some(n) = p.strip_prefix(':') { Seg::Param(n.into()) }
            else if let Some(n) = p.strip_prefix('*') { Seg::Rest(if n.is_empty() { "rest".into() } else { n.into() }) }
            else { Seg::Lit(p.into()) }
        }).collect();
        self.0.routes.lock().unwrap().push(Route { method: method.as_str().to_ascii_uppercase(), segs, handler });
        self.clone()
    }
    pub fn get(&self, p: Str, h: Handler) -> NHttpServer { self.route(s("GET"), p, h) }
    pub fn post(&self, p: Str, h: Handler) -> NHttpServer { self.route(s("POST"), p, h) }
    pub fn put(&self, p: Str, h: Handler) -> NHttpServer { self.route(s("PUT"), p, h) }
    pub fn patch(&self, p: Str, h: Handler) -> NHttpServer { self.route(s("PATCH"), p, h) }
    pub fn delete(&self, p: Str, h: Handler) -> NHttpServer { self.route(s("DELETE"), p, h) }
    pub fn setMaxBodySize(&self, bytes: i64) { self.0.max_body.store(bytes.max(0) as usize, Ordering::Relaxed) }
    pub fn setLogging(&self, on: bool) { self.0.log.store(on, Ordering::Relaxed) }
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

    fn serve_conn(&self, st: TcpStream) {
        let remote = st.peer_addr().map(|a| a.to_string()).unwrap_or_default();
        let _ = st.set_read_timeout(Some(std::time::Duration::from_secs(15)));
        let _ = st.set_nodelay(true);
        let Ok(mut w) = st.try_clone() else { return };
        let mut r = BufReader::new(st);
        loop {
            let mut line = String::new();
            match r.read_line(&mut line) { Ok(0) | Err(_) => return, Ok(_) => {} }
            let line = line.trim_end_matches(['\r', '\n']).to_string();
            if line.is_empty() { continue; }
            let fail = |w: &mut TcpStream, code: i64, msg: &str| {
                let _ = NHttpResponse::text(s(format!("{}: {}", reason(code), msg)), code).write_to(w, false, false);
            };
            let mut it = line.split_whitespace();
            let (Some(method), Some(target), Some(version)) = (it.next(), it.next(), it.next()) else { fail(&mut w, 400, "bad request line"); return };
            let headers = match read_headers(&mut r) { Ok(h) => h, Err((c, m)) => { fail(&mut w, c, &m); return } };
            let body = match read_body(&mut r, &headers, self.0.max_body.load(Ordering::Relaxed), false) {
                Ok(b) => b, Err((c, m)) => { fail(&mut w, c, &m); return }
            };
            let conn = find(&headers, "connection").unwrap_or("").to_ascii_lowercase();
            let keep = if version == "HTTP/1.0" { conn.contains("keep-alive") } else { !conn.contains("close") };
            let (path, query) = match target.split_once('?') { Some((p, q)) => (p, parse_query(q)), None => (target, vec![]) };
            let started = std::time::Instant::now();
            let req = Req { method: method.to_ascii_uppercase(), path: path.to_string(), query, headers, body, params: vec![], remote: remote.clone() };
            let head = req.method == "HEAD";
            let (m, p) = (req.method.clone(), req.path.clone());
            let resp = self.dispatch(req);
            if self.0.log.load(Ordering::Relaxed) {
                crate::NLogger::new(s("http")).info(s(format!("{} {} -> {} ({} µs)", m, p, resp.0.status, started.elapsed().as_micros())));
            }
            if resp.write_to(&mut w, head, keep && self.isRunning()).is_err() || !keep { let _ = w.shutdown(Shutdown::Both); return; }
        }
    }

    /// Start serving in the background. Port 0 picks a free port; the chosen port is returned.
    pub fn start(&self, port: i64, host: Str) -> Result<i64, Str> {
        if self.isRunning() { return Err(s("the server is already running")); }
        let l = TcpListener::bind(resolve(host.as_str(), port)?).map_err(|e| s(format!("can't listen on {}:{}: {}", host.as_str(), port, e)))?;
        let p = l.local_addr().map(|a| a.port() as i64).map_err(e2s)?;
        self.0.port.store(p, Ordering::Relaxed);
        self.0.running.store(true, Ordering::Relaxed);
        let me = self.clone();
        let h = std::thread::Builder::new().name("nova-http-accept".into()).spawn(move || {
            for st in l.incoming() {
                if !me.isRunning() { break; }
                let Ok(st) = st else { continue };
                if me.0.active.load(Ordering::Relaxed) >= 1024 {
                    let mut st = st;
                    let _ = NHttpResponse::status(503).write_to(&mut st, false, false);
                    continue;
                }
                me.0.active.fetch_add(1, Ordering::Relaxed);
                let me2 = me.clone();
                let _ = std::thread::Builder::new().name("nova-http-conn".into()).spawn(move || {
                    me2.serve_conn(st);
                    me2.0.active.fetch_sub(1, Ordering::Relaxed);
                });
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
    }
}

// ---------------------------------------------------------------- client

static TIMEOUT_MS: AtomicI64 = AtomicI64::new(30_000);

pub struct NHttp;
struct Url { host: String, port: u16, target: String }
fn parse_url(u: &str) -> Result<Url, Str> {
    let rest = if let Some(r) = u.strip_prefix("http://") { r }
        else if u.starts_with("https://") { return Err(s("https:// needs TLS, which the standard library doesn't include yet; use http://")) }
        else { return Err(s(format!("'{}' is not an http:// URL", u))) };
    let (authority, target) = match rest.find(['/', '?']) { Some(i) => (&rest[..i], &rest[i..]), None => (rest, "/") };
    let target = if target.starts_with('?') { format!("/{}", target) } else { target.to_string() };
    let target = target.split('#').next().unwrap_or("/").to_string();
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) if !h.ends_with(']') || p.chars().all(|c| c.is_ascii_digit()) =>
            (h.trim_matches(['[', ']']).to_string(), p.parse().map_err(|_| s(format!("bad port in '{}'", u)))?),
        _ => (authority.trim_matches(['[', ']']).to_string(), 80),
    };
    if host.is_empty() { return Err(s(format!("no host in '{}'", u))); }
    Ok(Url { host, port, target })
}

impl NHttp {
    pub fn setTimeout(d: NDuration) { TIMEOUT_MS.store(d.millis().max(1), Ordering::Relaxed) }
    pub fn urlEncode(t: Str) -> Str { s(url_encode(t.as_str())) }
    pub fn urlDecode(t: Str) -> Str { s(url_decode(t.as_str(), true)) }

    pub fn send(method: Str, url: Str, body: Option<Str>, headers: &NMap<Str, Str>) -> Result<NHttpResponse, Str> {
        let mut method = method.as_str().to_ascii_uppercase();
        let mut url = url.as_str().to_string();
        let mut body = body.map(|b| b.as_str().as_bytes().to_vec());
        for _ in 0..6 {
            let u = parse_url(&url)?;
            let timeout = std::time::Duration::from_millis(TIMEOUT_MS.load(Ordering::Relaxed) as u64);
            let addr = resolve(&u.host, u.port as i64)?;
            let mut st = TcpStream::connect_timeout(&addr, timeout).map_err(|e| s(format!("can't connect to {}:{}: {}", u.host, u.port, e)))?;
            let _ = st.set_read_timeout(Some(timeout));
            let _ = st.set_write_timeout(Some(timeout));
            let host_hdr = if u.port == 80 { u.host.clone() } else { format!("{}:{}", u.host, u.port) };
            let mut req = format!("{} {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: nova\r\nAccept: */*\r\nConnection: close\r\n", method, u.target, host_hdr);
            let mut has_type = false;
            for (k, v) in headers.keys.iter().zip(headers.vals.iter()) {
                if k.as_str().eq_ignore_ascii_case("content-type") { has_type = true; }
                if ["host", "content-length", "connection"].iter().any(|h| k.as_str().eq_ignore_ascii_case(h)) { continue; }
                req += &format!("{}: {}\r\n", k.as_str(), v.as_str().replace(['\r', '\n'], " "));
            }
            if let Some(b) = &body {
                if !has_type { req += "Content-Type: text/plain; charset=utf-8\r\n"; }
                req += &format!("Content-Length: {}\r\n", b.len());
            }
            req += "\r\n";
            st.write_all(req.as_bytes()).map_err(e2s)?;
            if let Some(b) = &body { st.write_all(b).map_err(e2s)?; }
            let mut r = BufReader::new(st);
            let mut status_line = String::new();
            r.read_line(&mut status_line).map_err(|e| s(format!("no response from {}: {}", u.host, e)))?;
            let status: i64 = status_line.split_whitespace().nth(1).and_then(|c| c.parse().ok())
                .ok_or_else(|| s(format!("bad response from {}: '{}'", u.host, status_line.trim())))?;
            let hdrs = read_headers(&mut r).map_err(|(_, m)| s(m))?;
            let rbody = if method == "HEAD" || status == 204 || status == 304 { vec![] }
                else { read_body(&mut r, &hdrs, 256 << 20, true).map_err(|(_, m)| s(m))? };
            if [301, 302, 303, 307, 308].contains(&status) {
                if let Some(loc) = find(&hdrs, "location") {
                    url = if loc.starts_with("http") { loc.to_string() }
                          else if loc.starts_with('/') { format!("http://{}{}", host_hdr, loc) }
                          else { format!("http://{}/{}", host_hdr, loc) };
                    if status == 303 || ((status == 301 || status == 302) && method == "POST") { method = "GET".into(); body = None; }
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
