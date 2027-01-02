//! HTTP/2 (RFC 9113) for the HTTP client, with HPACK header compression (RFC 7541).
//! Used when a server agrees to "h2" during the TLS handshake.
use std::io::{Read, Write};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

const STATIC: [(&str, &str); 61] = [
    (":authority", ""),
    (":method", "GET"),
    (":method", "POST"),
    (":path", "/"),
    (":path", "/index.html"),
    (":scheme", "http"),
    (":scheme", "https"),
    (":status", "200"),
    (":status", "204"),
    (":status", "206"),
    (":status", "304"),
    (":status", "400"),
    (":status", "404"),
    (":status", "500"),
    ("accept-charset", ""),
    ("accept-encoding", "gzip, deflate"),
    ("accept-language", ""),
    ("accept-ranges", ""),
    ("accept", ""),
    ("access-control-allow-origin", ""),
    ("age", ""),
    ("allow", ""),
    ("authorization", ""),
    ("cache-control", ""),
    ("content-disposition", ""),
    ("content-encoding", ""),
    ("content-language", ""),
    ("content-length", ""),
    ("content-location", ""),
    ("content-range", ""),
    ("content-type", ""),
    ("cookie", ""),
    ("date", ""),
    ("etag", ""),
    ("expect", ""),
    ("expires", ""),
    ("from", ""),
    ("host", ""),
    ("if-match", ""),
    ("if-modified-since", ""),
    ("if-none-match", ""),
    ("if-range", ""),
    ("if-unmodified-since", ""),
    ("last-modified", ""),
    ("link", ""),
    ("location", ""),
    ("max-forwards", ""),
    ("proxy-authenticate", ""),
    ("proxy-authorization", ""),
    ("range", ""),
    ("referer", ""),
    ("refresh", ""),
    ("retry-after", ""),
    ("server", ""),
    ("set-cookie", ""),
    ("strict-transport-security", ""),
    ("transfer-encoding", ""),
    ("user-agent", ""),
    ("vary", ""),
    ("via", ""),
    ("www-authenticate", ""),
];

/// Huffman code lengths for symbols 0..=256 (RFC 7541 appendix B); the code is canonical.
const HUFF_LEN: [u8; 257] = [13,23,28,28,28,28,28,28,28,24,30,28,28,30,28,28,28,28,28,28,28,28,30,28,28,28,28,28,28,28,28,28,6,10,10,12,13,6,8,11,10,10,8,11,8,6,6,6,5,5,5,6,6,6,6,6,6,6,7,8,15,6,12,10,13,6,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,8,7,8,13,19,13,14,6,15,5,6,5,6,5,6,6,6,5,7,7,6,6,6,5,6,7,6,5,5,6,7,7,7,7,7,15,11,14,13,28,20,22,20,20,22,22,22,23,22,23,23,23,23,23,24,23,24,24,22,23,24,23,23,23,23,21,22,23,22,23,23,24,22,21,20,22,22,23,23,21,23,22,22,24,21,22,23,23,21,21,22,21,23,22,23,23,20,22,22,22,23,22,22,23,26,26,20,19,22,23,22,25,26,26,26,27,27,26,24,25,19,21,26,27,27,26,27,24,21,21,26,26,28,27,27,27,20,24,20,21,22,21,21,23,22,22,25,25,24,24,26,23,26,27,26,26,27,27,27,27,27,28,27,27,27,27,27,26,30];

fn huff_codes() -> &'static [(u32, u8); 257] {
    static T: std::sync::OnceLock<[(u32, u8); 257]> = std::sync::OnceLock::new();
    T.get_or_init(|| {
        let mut order: Vec<usize> = (0..257).collect();
        order.sort_by_key(|&i| (HUFF_LEN[i], i));
        let mut t = [(0u32, 0u8); 257];
        let mut code = 0u32;
        let mut prev = HUFF_LEN[order[0]];
        for (k, &i) in order.iter().enumerate() {
            if k > 0 { code = (code + 1) << (HUFF_LEN[i] - prev); prev = HUFF_LEN[i]; }
            t[i] = (code, HUFF_LEN[i]);
        }
        t
    })
}

/// Decoding tree: node -> (child for 0, child for 1); leaves hold symbol + 1000.
fn huff_tree() -> &'static Vec<[i32; 2]> {
    static T: std::sync::OnceLock<Vec<[i32; 2]>> = std::sync::OnceLock::new();
    T.get_or_init(|| {
        let mut nodes: Vec<[i32; 2]> = vec![[-1, -1]];
        for (sym, &(code, len)) in huff_codes().iter().enumerate() {
            let mut n = 0usize;
            for b in (0..len).rev() {
                let bit = ((code >> b) & 1) as usize;
                if b == 0 { nodes[n][bit] = 1000 + sym as i32; break; }
                if nodes[n][bit] < 0 { nodes.push([-1, -1]); let k = nodes.len() as i32 - 1; nodes[n][bit] = k; }
                n = nodes[n][bit] as usize;
            }
        }
        nodes
    })
}

pub fn huff_decode(data: &[u8]) -> Result<Vec<u8>, String> {
    let t = huff_tree();
    let mut out = Vec::new();
    let mut n = 0usize;
    let mut depth = 0;
    let mut all_ones = true;
    for &byte in data {
        for b in (0..8).rev() {
            let bit = ((byte >> b) & 1) as usize;
            all_ones &= bit == 1;
            depth += 1;
            let next = t[n][bit];
            if next < 0 { return Err("bad Huffman data in HTTP/2 headers".into()); }
            if next >= 1000 {
                if next == 1256 { return Err("Huffman data contains EOS".into()); }
                out.push((next - 1000) as u8);
                n = 0;
                depth = 0;
                all_ones = true;
            } else {
                n = next as usize;
            }
        }
    }
    if depth > 7 || !all_ones { return Err("bad Huffman padding in HTTP/2 headers".into()); }
    Ok(out)
}

pub fn huff_encode(data: &[u8]) -> Vec<u8> {
    let codes = huff_codes();
    let (mut acc, mut bits) = (0u64, 0u32);
    let mut out = Vec::new();
    for &b in data {
        let (c, l) = codes[b as usize];
        acc = (acc << l) | c as u64;
        bits += l as u32;
        while bits >= 8 { bits -= 8; out.push((acc >> bits) as u8); }
    }
    if bits > 0 { out.push(((acc << (8 - bits)) | ((1 << (8 - bits)) - 1)) as u8); }
    out
}

// ---------------------------------------------------------------- HPACK

fn enc_int(out: &mut Vec<u8>, first: u8, prefix: u8, mut v: usize) {
    let max = (1usize << prefix) - 1;
    if v < max { out.push(first | v as u8); return; }
    out.push(first | max as u8);
    v -= max;
    while v >= 128 { out.push((v % 128 + 128) as u8); v /= 128; }
    out.push(v as u8);
}

fn dec_int(d: &[u8], p: &mut usize, prefix: u8) -> Result<usize, String> {
    let max = (1usize << prefix) - 1;
    let b = *d.get(*p).ok_or("truncated HTTP/2 headers")?;
    *p += 1;
    let mut v = (b as usize) & max;
    if v < max { return Ok(v); }
    let mut m = 0;
    loop {
        let b = *d.get(*p).ok_or("truncated HTTP/2 headers")?;
        *p += 1;
        v += ((b & 127) as usize) << m;
        m += 7;
        if m > 28 { return Err("HTTP/2 header integer too big".into()); }
        if b & 128 == 0 { return Ok(v); }
    }
}

fn enc_str(out: &mut Vec<u8>, s: &[u8]) {
    let h = huff_encode(s);
    if h.len() < s.len() { enc_int(out, 0x80, 7, h.len()); out.extend_from_slice(&h); }
    else { enc_int(out, 0, 7, s.len()); out.extend_from_slice(s); }
}

fn dec_str(d: &[u8], p: &mut usize) -> Result<Vec<u8>, String> {
    let huff = d.get(*p).ok_or("truncated HTTP/2 headers")? & 0x80 != 0;
    let n = dec_int(d, p, 7)?;
    let raw = d.get(*p..*p + n).ok_or("truncated HTTP/2 headers")?;
    *p += n;
    if huff { huff_decode(raw) } else { Ok(raw.to_vec()) }
}

/// Header block for a request: names from the static table where possible, values literal.
pub fn encode_headers(headers: &[(String, String)]) -> Vec<u8> {
    let mut out = Vec::new();
    for (n, v) in headers {
        if let Some(i) = STATIC.iter().position(|(sn, sv)| *sn == n.as_str() && *sv == v.as_str()) {
            enc_int(&mut out, 0x80, 7, i + 1);
            continue;
        }
        match STATIC.iter().position(|(sn, _)| *sn == n.as_str()) {
            Some(i) => enc_int(&mut out, 0x00, 4, i + 1),     // literal without indexing, indexed name
            None => { out.push(0x00); enc_str(&mut out, n.as_bytes()); }
        }
        enc_str(&mut out, v.as_bytes());
    }
    out
}

pub struct Decoder { table: std::collections::VecDeque<(String, String)>, size: usize, max: usize }

impl Default for Decoder { fn default() -> Self { Decoder { table: Default::default(), size: 0, max: 4096 } } }

impl Decoder {
    fn get(&self, i: usize) -> Result<(String, String), String> {
        if i == 0 { return Err("HTTP/2 header index 0".into()); }
        if i <= 61 { let (n, v) = STATIC[i - 1]; return Ok((n.into(), v.into())); }
        self.table.get(i - 62).cloned().ok_or_else(|| "HTTP/2 header index out of range".to_string())
    }
    fn evict(&mut self) {
        while self.size > self.max { if let Some((n, v)) = self.table.pop_back() { self.size -= n.len() + v.len() + 32; } else { break; } }
    }
    fn add(&mut self, n: String, v: String) {
        self.size += n.len() + v.len() + 32;
        self.table.push_front((n, v));
        self.evict();
    }
    pub fn decode(&mut self, d: &[u8]) -> Result<Vec<(String, String)>, String> {
        let mut out = Vec::new();
        let mut p = 0;
        let txt = |b: Vec<u8>| String::from_utf8_lossy(&b).into_owned();
        while p < d.len() {
            let b = d[p];
            if b & 0x80 != 0 {
                let i = dec_int(d, &mut p, 7)?;
                out.push(self.get(i)?);
            } else if b & 0xc0 == 0x40 {
                let i = dec_int(d, &mut p, 6)?;
                let n = if i == 0 { txt(dec_str(d, &mut p)?) } else { self.get(i)?.0 };
                let v = txt(dec_str(d, &mut p)?);
                self.add(n.clone(), v.clone());
                out.push((n, v));
            } else if b & 0xe0 == 0x20 {
                let m = dec_int(d, &mut p, 5)?;
                if m > 65536 { return Err("HTTP/2 header table too big".into()); }
                self.max = m;
                self.evict();
            } else {
                let i = dec_int(d, &mut p, 4)?;              // literal without indexing / never indexed
                let n = if i == 0 { txt(dec_str(d, &mut p)?) } else { self.get(i)?.0 };
                let v = txt(dec_str(d, &mut p)?);
                out.push((n, v));
            }
        }
        Ok(out)
    }
}

// ---------------------------------------------------------------- one request over a connection

pub(crate) fn frame(kind: u8, flags: u8, stream: u32, payload: &[u8]) -> Vec<u8> {
    let mut f = Vec::with_capacity(9 + payload.len());
    f.extend_from_slice(&(payload.len() as u32).to_be_bytes()[1..]);
    f.push(kind);
    f.push(flags);
    f.extend_from_slice(&(stream & 0x7fff_ffff).to_be_bytes());
    f.extend_from_slice(payload);
    f
}

pub(crate) fn read_frame<R: Read>(r: &mut R, max: usize) -> Result<(u8, u8, u32, Vec<u8>), String> {
    let mut h = [0u8; 9];
    r.read_exact(&mut h).map_err(|e| format!("HTTP/2 connection ended: {}", e))?;
    let len = ((h[0] as usize) << 16) | ((h[1] as usize) << 8) | h[2] as usize;
    if len > max { return Err("HTTP/2 frame too big".into()); }
    let stream = u32::from_be_bytes([h[5], h[6], h[7], h[8]]) & 0x7fff_ffff;
    let mut p = vec![0u8; len];
    r.read_exact(&mut p).map_err(|e| format!("HTTP/2 connection ended: {}", e))?;
    Ok((h[3], h[4], stream, p))
}

const WINDOW: u32 = 1 << 24;

/// Send one request on a fresh HTTP/2 connection and read the whole response.
pub fn request<S: Read + Write>(st: &mut S, method: &str, authority: &str, path: &str, headers: &[(String, String)],
                                body: Option<&[u8]>) -> Result<(i64, Vec<(String, String)>, Vec<u8>), String> {
    let io = |e: std::io::Error| e.to_string();
    let mut out = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
    let mut settings = Vec::new();
    for (id, v) in [(2u16, 0u32), (4, WINDOW)] { settings.extend_from_slice(&id.to_be_bytes()); settings.extend_from_slice(&v.to_be_bytes()); }
    out.extend(frame(4, 0, 0, &settings));
    out.extend(frame(8, 0, 0, &(WINDOW - 65535).to_be_bytes()));       // connection window up to WINDOW
    let mut hs = vec![(":method".to_string(), method.to_string()), (":scheme".into(), "https".into()),
                      (":authority".into(), authority.to_string()), (":path".into(), path.to_string())];
    for (k, v) in headers {
        let k = k.to_ascii_lowercase();
        if ["host", "connection", "keep-alive", "proxy-connection", "transfer-encoding", "upgrade"].contains(&k.as_str()) { continue; }
        hs.push((k, v.clone()));
    }
    let block = encode_headers(&hs);
    let has_body = body.is_some_and(|b| !b.is_empty());
    let mut max_frame = 16384usize;
    // header block in HEADERS + CONTINUATION frames
    let chunks: Vec<&[u8]> = block.chunks(max_frame).collect();
    for (i, c) in chunks.iter().enumerate() {
        let last = i + 1 == chunks.len();
        let flags = (if last { 0x4 } else { 0 }) | (if i == 0 && !has_body { 0x1 } else { 0 });
        out.extend(frame(if i == 0 { 1 } else { 9 }, flags, 1, c));
    }
    st.write_all(&out).map_err(io)?;
    st.flush().map_err(io)?;

    let mut send_window: i64 = 65535;
    let mut stream_window: i64 = 65535;
    let mut to_send: &[u8] = body.unwrap_or(&[]);
    let mut dec = Decoder::default();
    let (mut status, mut resp_headers, mut resp_body) = (0i64, Vec::new(), Vec::new());
    let mut header_buf: Vec<u8> = Vec::new();
    let mut in_headers = false;
    let mut got_headers = false;
    loop {
        // send body as far as the windows allow
        while !to_send.is_empty() && send_window > 0 && stream_window > 0 {
            let n = to_send.len().min(max_frame).min(send_window as usize).min(stream_window as usize);
            let last = n == to_send.len();
            st.write_all(&frame(0, if last { 1 } else { 0 }, 1, &to_send[..n])).map_err(io)?;
            send_window -= n as i64;
            stream_window -= n as i64;
            to_send = &to_send[n..];
            st.flush().map_err(io)?;
        }
        let (kind, flags, sid, p) = read_frame(st, 1 << 24)?;
        match kind {
            4 => {
                if flags & 1 == 0 {
                    for c in p.chunks(6) {
                        if c.len() < 6 { break; }
                        let id = u16::from_be_bytes([c[0], c[1]]);
                        let v = u32::from_be_bytes([c[2], c[3], c[4], c[5]]);
                        if id == 5 { max_frame = (v as usize).clamp(16384, 1 << 24); }
                        if id == 4 { stream_window += v as i64 - 65535; }
                    }
                    st.write_all(&frame(4, 1, 0, &[])).map_err(io)?;
                    st.flush().map_err(io)?;
                }
            }
            6 => if flags & 1 == 0 { st.write_all(&frame(6, 1, 0, &p)).map_err(io)?; st.flush().map_err(io)?; },
            8 => {
                let inc = u32::from_be_bytes(p.get(..4).ok_or("bad WINDOW_UPDATE")?.try_into().unwrap()) & 0x7fff_ffff;
                if sid == 0 { send_window += inc as i64; } else if sid == 1 { stream_window += inc as i64; }
            }
            7 => {
                let code = p.get(4..8).map(|c| u32::from_be_bytes(c.try_into().unwrap())).unwrap_or(0);
                if !(got_headers && code == 0) { return Err(format!("the server closed the HTTP/2 connection (error {})", code)); }
            }
            3 if sid == 1 => {
                let code = p.get(..4).map(|c| u32::from_be_bytes(c.try_into().unwrap())).unwrap_or(0);
                return Err(format!("the server reset the HTTP/2 request (error {})", code));
            }
            1 | 9 if sid == 1 => {
                let mut data = &p[..];
                if kind == 1 {
                    if flags & 0x8 != 0 { let pad = *data.first().ok_or("bad HEADERS")? as usize; data = data.get(1..data.len().saturating_sub(pad)).ok_or("bad HEADERS padding")?; }
                    if flags & 0x20 != 0 { data = data.get(5..).ok_or("bad HEADERS priority")?; }
                    in_headers = true;
                    header_buf.clear();
                }
                if !in_headers { return Err("unexpected CONTINUATION frame".into()); }
                header_buf.extend_from_slice(data);
                if kind == 1 && flags & 1 != 0 { resp_body.truncate(resp_body.len()); }
                let end_stream = kind == 1 && flags & 1 != 0;
                if flags & 0x4 != 0 {
                    in_headers = false;
                    let hs = dec.decode(&header_buf)?;
                    if !got_headers {
                        for (n, v) in hs {
                            if n == ":status" { status = v.parse().unwrap_or(0); } else if !n.starts_with(':') { resp_headers.push((n, v)); }
                        }
                        if (100..200).contains(&status) { status = 0; resp_headers.clear(); } else { got_headers = true; }
                    } else {
                        resp_headers.extend(hs.into_iter().filter(|(n, _)| !n.starts_with(':')));   // trailers
                    }
                }
                if end_stream { break; }
            }
            0 if sid == 1 => {
                let mut data = &p[..];
                if flags & 0x8 != 0 { let pad = *data.first().ok_or("bad DATA")? as usize; data = data.get(1..data.len().saturating_sub(pad)).ok_or("bad DATA padding")?; }
                resp_body.extend_from_slice(data);
                if resp_body.len() > 256 << 20 { return Err("the response is bigger than 256 MB".into()); }
                if !p.is_empty() {
                    let inc = (p.len() as u32).to_be_bytes();
                    let mut w = frame(8, 0, 0, &inc);
                    if flags & 1 == 0 { w.extend(frame(8, 0, 1, &inc)); }
                    st.write_all(&w).map_err(io)?;
                    st.flush().map_err(io)?;
                }
                if flags & 1 != 0 { break; }
            }
            _ => {}            // PRIORITY, other streams, unknown frames
        }
    }
    let _ = st.write_all(&frame(7, 0, 0, &[0, 0, 0, 1, 0, 0, 0, 0]));       // GOAWAY: last stream 1, no error
    let _ = st.flush();
    Ok((status, resp_headers, resp_body))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn hpack_rfc_examples() {
        // RFC 7541 C.4.1: "www.example.com" Huffman-coded
        let h = huff_encode(b"www.example.com");
        assert_eq!(h, vec![0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4, 0xff]);
        assert_eq!(huff_decode(&h).unwrap(), b"www.example.com");
        // C.4.1 request: :method GET, :scheme http, :path /, :authority www.example.com
        let block = [0x82, 0x86, 0x84, 0x41, 0x8c, 0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4, 0xff];
        let mut d = Decoder::default();
        let hs = d.decode(&block).unwrap();
        assert_eq!(hs[3], (":authority".to_string(), "www.example.com".to_string()));
        assert_eq!(d.size, 57);
        // C.4.2: the next request reuses the dynamic table entry (index 62)
        let block2 = [0x82, 0x86, 0x84, 0xbe, 0x58, 0x86, 0xa8, 0xeb, 0x10, 0x64, 0x9c, 0xbf];
        let hs2 = d.decode(&block2).unwrap();
        assert_eq!(hs2[3].1, "www.example.com");
        assert_eq!(hs2[4], ("cache-control".to_string(), "no-cache".to_string()));
        for s in ["", "a", "custom-key", "Mozilla/5.0 (X11) éé", "\u{0}\u{7f}"] {
            assert_eq!(huff_decode(&huff_encode(s.as_bytes())).unwrap(), s.as_bytes());
        }
        let mut d = Decoder::default();
        let enc = encode_headers(&[(":method".into(), "GET".into()), ("x-thing".into(), "v".repeat(300))]);
        assert_eq!(d.decode(&enc).unwrap()[1].1.len(), 300);
    }
}

// ---------------------------------------------------------------- server

/// A request as the HTTP/2 server hands it to the application.
pub struct H2Request { pub method: String, pub path: String, pub headers: Vec<(String, String)>, pub body: Vec<u8> }
/// The application's answer.
pub struct H2Response { pub status: u16, pub headers: Vec<(String, String)>, pub body: Vec<u8> }

/// How much the client lets us send, over the whole connection (`conn`) and on each stream.
struct Windows { conn: i64, conn_opened: Instant, conn_sent: u64, streams: std::collections::HashMap<u32, i64>, initial: i64, max_frame: usize, closed: bool }

/// What a server grants the clients of its HTTP/2 connections.
#[derive(Clone)]
pub struct Limits {
    /// How long an answer waits for room, when the client has taken so many bytes already.
    pub patience: fn(u64) -> Duration,
    /// The requests that run on all of the server's connections, each on a thread, and how many may.
    pub running: Arc<AtomicUsize>,
    pub most: usize,
    /// The requests that run on this connection.
    pub own: Arc<AtomicUsize>,
}
/// So many requests a client may always run on one connection, however busy the others keep the server.
const ALWAYS: usize = 2;
/// Our settings let a client have this many requests open at once. (It may start the next one before
/// the thread of the last one has ended, so nobody is refused at this number.)
const STREAMS: usize = 100;

/// Counts a request for as long as it runs.
struct Running([Arc<AtomicUsize>; 2]);
impl Running {
    fn start(limits: &Limits) -> Option<Running> {
        let (mine, all) = (limits.own.load(Ordering::SeqCst), limits.running.load(Ordering::SeqCst));
        if mine >= 2 * STREAMS || all >= limits.most && mine >= ALWAYS { return None; }
        for n in [&limits.own, &limits.running] { n.fetch_add(1, Ordering::SeqCst); }
        Some(Running([limits.own.clone(), limits.running.clone()]))
    }
}
impl Drop for Running { fn drop(&mut self) { for n in &self.0 { n.fetch_sub(1, Ordering::SeqCst); } } }

// error codes of RST_STREAM
const REFUSED_STREAM: u32 = 7;        // nothing was done, so the client may ask again
const CANCEL: u32 = 8;

struct Out<W: Write> { w: std::sync::Mutex<W>, win: std::sync::Mutex<Windows>, cv: std::sync::Condvar }

impl<W: Write> Out<W> {
    fn send(&self, f: &[u8]) -> bool {
        let mut w = self.w.lock().unwrap();
        w.write_all(f).and_then(|_| w.flush()).is_ok()
    }

    fn reset(&self, id: u32, code: u32) { self.send(&frame(3, 0, id, &code.to_be_bytes())); }

    /// Send a response on a stream, waiting for flow-control credit as needed. When the client gives
    /// none for too long the stream is reset: it holds a thread and the answer.
    fn respond(&self, id: u32, resp: H2Response, head_only: bool, patience: fn(u64) -> Duration) {
        let mut hs: Vec<(String, String)> = vec![(":status".into(), resp.status.to_string())];
        for (n, v) in resp.headers {
            let n = n.to_ascii_lowercase();
            if matches!(n.as_str(), "connection" | "keep-alive" | "transfer-encoding" | "upgrade" | "proxy-connection" | "content-length") { continue; }
            hs.push((n, v));
        }
        hs.push(("content-length".into(), resp.body.len().to_string()));
        let block = encode_headers(&hs);
        let max = self.win.lock().unwrap().max_frame;
        let end_now = resp.body.is_empty() || head_only;
        // HEADERS (+ CONTINUATION) go out together, so no other stream's frames come between them
        {
            let mut w = self.w.lock().unwrap();
            let chunks: Vec<&[u8]> = if block.is_empty() { vec![&block[..]] } else { block.chunks(max).collect() };
            for (i, c) in chunks.iter().enumerate() {
                let last = i + 1 == chunks.len();
                let (kind, mut flags) = if i == 0 { (1u8, 0u8) } else { (9u8, 0u8) };
                if last { flags |= 0x4; }
                if i == 0 && end_now { flags |= 0x1; }
                if w.write_all(&frame(kind, flags, id, c)).is_err() { return; }
            }
            let _ = w.flush();
        }
        if end_now { self.forget(id); return; }
        let mut sent = 0;
        let body = resp.body;
        while sent < body.len() {
            // take as much credit as the connection and the stream allow
            let n = {
                let start = Instant::now();
                let mut win = self.win.lock().unwrap();
                loop {
                    if win.closed || !win.streams.contains_key(&id) { return; }
                    let sw = win.streams[&id];
                    let avail = win.conn.min(sw).min(win.max_frame as i64);
                    if avail > 0 {
                        let n = (avail as usize).min(body.len() - sent);
                        win.conn -= n as i64;
                        *win.streams.get_mut(&id).unwrap() -= n as i64;
                        win.conn_sent += n as u64;
                        break Some(n);
                    }
                    // Only room for this stream counts. But when the connection's window is what holds it
                    // up, other streams may have been quicker to take what the client gave.
                    let since = if sw > 0 { start.max(win.conn_opened) } else { start };
                    // (what the client has to read before it gets to this stream's data is all streams')
                    let left = patience(win.conn_sent).saturating_sub(since.elapsed());
                    if left.is_zero() { break None; }
                    win = self.cv.wait_timeout(win, left).unwrap().0;
                }
            };
            let Some(n) = n else { self.forget(id); return self.reset(id, CANCEL) };
            let last = sent + n == body.len();
            if !self.send(&frame(0, if last { 0x1 } else { 0 }, id, &body[sent..sent + n])) { return; }
            sent += n;
        }
        self.forget(id);
    }

    fn forget(&self, id: u32) { self.win.lock().unwrap().streams.remove(&id); }
}

struct Pending { headers: Vec<(String, String)>, block: Vec<u8>, body: Vec<u8>, headers_done: bool, end: bool }

/// What a client says first on an HTTP/2 connection.
pub const PREFACE: &[u8; 24] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

/// Serve one HTTP/2 connection (after the TLS handshake chose "h2"). Each request runs `handle` on
/// its own thread; responses respect the client's flow control. Returns when the connection ends.
pub fn serve<R: Read, W: Write + Send + 'static>(mut r: R, w: W, max_body: usize, limits: Limits,
                                                  handle: std::sync::Arc<dyn Fn(H2Request) -> H2Response + Send + Sync>) {
    let mut preface = [0u8; 24];
    if r.read_exact(&mut preface).is_err() || &preface != PREFACE { return; }
    let out = std::sync::Arc::new(Out {
        w: std::sync::Mutex::new(w),
        win: std::sync::Mutex::new(Windows { conn: 65535, conn_opened: Instant::now(), conn_sent: 0, streams: Default::default(), initial: 65535, max_frame: 16384, closed: false }),
        cv: std::sync::Condvar::new(),
    });
    // our settings: 100 streams at once, a 1 MB window per stream; and a bigger connection window
    let mut settings = Vec::new();
    for (id, v) in [(3u16, STREAMS as u32), (4, 1 << 20)] { settings.extend_from_slice(&id.to_be_bytes()); settings.extend_from_slice(&v.to_be_bytes()); }
    if !out.send(&frame(4, 0, 0, &settings)) { return; }
    out.send(&frame(8, 0, 0, &((1u32 << 24) - 65535).to_be_bytes()));
    let mut dec = Decoder::default();
    let mut streams: std::collections::HashMap<u32, Pending> = Default::default();
    let mut last_id = 0u32;
    let mut continuing: Option<u32> = None;
    let goaway = |out: &Out<W>, last: u32, code: u32| {
        let mut p = last.to_be_bytes().to_vec();
        p.extend_from_slice(&code.to_be_bytes());
        out.send(&frame(7, 0, 0, &p));
        out.win.lock().unwrap().closed = true;
        out.cv.notify_all();
    };
    loop {
        let Ok((kind, flags, id, payload)) = read_frame(&mut r, 1 << 24) else { break };
        if let Some(c) = continuing {
            if kind != 9 || id != c { goaway(&out, last_id, 1); break; }       // CONTINUATION must follow
        }
        match kind {
            0 => {                                                      // DATA
                let Some(st) = streams.get_mut(&id) else {
                    out.send(&frame(3, 0, id, &5u32.to_be_bytes()));    // RST_STREAM: STREAM_CLOSED
                    continue;
                };
                let mut d = &payload[..];
                if flags & 0x8 != 0 && !d.is_empty() { let pad = d[0] as usize; d = &d[1..d.len().saturating_sub(pad).max(1)]; }
                st.body.extend_from_slice(d);
                if st.body.len() > max_body {
                    out.send(&frame(3, 0, id, &11u32.to_be_bytes()));   // ENHANCE_YOUR_CALM
                    streams.remove(&id);
                    continue;
                }
                if !payload.is_empty() {                                // give the credit back at once
                    let n = (payload.len() as u32).to_be_bytes();
                    out.send(&frame(8, 0, 0, &n));
                    if flags & 0x1 == 0 { out.send(&frame(8, 0, id, &n)); }
                }
                if flags & 0x1 != 0 { st.end = true; }
            }
            1 | 9 => {                                                  // HEADERS / CONTINUATION
                if id == 0 || id % 2 == 0 { goaway(&out, last_id, 1); break; }
                if kind == 1 {
                    if id <= last_id && !streams.contains_key(&id) { goaway(&out, last_id, 1); break; }
                    last_id = last_id.max(id);
                    let mut p = &payload[..];
                    let mut pad = 0usize;
                    if flags & 0x8 != 0 && !p.is_empty() { pad = p[0] as usize; p = &p[1..]; }
                    if flags & 0x20 != 0 && p.len() >= 5 { p = &p[5..]; }                 // PRIORITY fields
                    let p = &p[..p.len().saturating_sub(pad)];
                    let st = streams.entry(id).or_insert(Pending { headers: vec![], block: vec![], body: vec![], headers_done: false, end: false });
                    if st.headers_done { st.end = st.end || flags & 0x1 != 0; continue; } // trailers: ignored
                    st.block.extend_from_slice(p);
                    if flags & 0x1 != 0 { st.end = true; }
                } else if let Some(st) = streams.get_mut(&id) {
                    st.block.extend_from_slice(&payload);
                }
                if flags & 0x4 != 0 {
                    continuing = None;
                    if let Some(st) = streams.get_mut(&id) {
                        match dec.decode(&std::mem::take(&mut st.block)) {
                            Ok(h) => { st.headers = h; st.headers_done = true; }
                            Err(_) => { goaway(&out, last_id, 9); break; }            // COMPRESSION_ERROR
                        }
                        let mut win = out.win.lock().unwrap();
                        let initial = win.initial;
                        win.streams.insert(id, initial);
                    }
                } else {
                    continuing = Some(id);
                }
            }
            3 => { streams.remove(&id); out.forget(id); out.cv.notify_all(); }     // RST_STREAM
            4 => {                                                                   // SETTINGS
                if flags & 0x1 != 0 { continue; }
                let mut win = out.win.lock().unwrap();
                for c in payload.chunks_exact(6) {
                    let (k, v) = (u16::from_be_bytes([c[0], c[1]]), u32::from_be_bytes([c[2], c[3], c[4], c[5]]));
                    match k {
                        4 => {                                  // INITIAL_WINDOW_SIZE: adjust open streams
                            let delta = v as i64 - win.initial;
                            win.initial = v as i64;
                            for w in win.streams.values_mut() { *w += delta; }
                        }
                        5 => win.max_frame = (v as usize).clamp(16384, (1 << 24) - 1),
                        _ => {}
                    }
                }
                drop(win);
                out.cv.notify_all();
                out.send(&frame(4, 0x1, 0, &[]));
            }
            6 => { if flags & 0x1 == 0 { out.send(&frame(6, 0x1, 0, &payload)); } }      // PING
            7 => break,                                                               // GOAWAY
            8 => {                                                                    // WINDOW_UPDATE
                if payload.len() == 4 {
                    let inc = (u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]) & 0x7fff_ffff) as i64;
                    let mut win = out.win.lock().unwrap();
                    if id == 0 { win.conn += inc; if inc > 0 { win.conn_opened = Instant::now(); } } else if let Some(w) = win.streams.get_mut(&id) { *w += inc; }
                    drop(win);
                    out.cv.notify_all();
                }
            }
            _ => {}                                                                   // PRIORITY, unknown
        }
        // requests that are complete: run them
        let ready: Vec<u32> = streams.iter().filter(|(_, s)| s.headers_done && s.end).map(|(k, _)| *k).collect();
        for sid in ready {
            let st = streams.remove(&sid).unwrap();
            let mut req = H2Request { method: String::new(), path: "/".into(), headers: vec![], body: st.body };
            let mut authority = None;
            for (n, v) in st.headers {
                match n.as_str() {
                    ":method" => req.method = v,
                    ":path" => req.path = v,
                    ":authority" => authority = Some(v),
                    ":scheme" => {}
                    _ => req.headers.push((n, v)),
                }
            }
            if let Some(a) = authority {
                if !req.headers.iter().any(|(n, _)| n == "host") { req.headers.push(("host".into(), a)); }
            }
            let Some(running) = Running::start(&limits) else { out.forget(sid); out.reset(sid, REFUSED_STREAM); continue };
            let (out2, patience) = (out.clone(), limits.patience);
            let h = handle.clone();
            let head = req.method == "HEAD";
            let _ = std::thread::Builder::new().name("nova-h2-stream".into()).spawn(move || {
                let _running = running;
                let resp = h(req);
                out2.respond(sid, resp, head, patience);
            });
        }
    }
    let mut win = out.win.lock().unwrap();
    win.closed = true;
    drop(win);
    out.cv.notify_all();
}
