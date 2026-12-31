//! std.db: Microsoft SQL Server (and Azure SQL), over TDS 7.4: PRELOGIN, TLS inside TDS packets
//! (the handshake travels in PRELOGIN messages, then TLS runs directly), LOGIN7 with SQL Server
//! logins, SQL batches, and parameters through sp_executesql.
use crate::stdsql::*;
use crate::{NJson, J};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

const PRELOGIN: u8 = 0x12;
const LOGIN7: u8 = 0x10;
const SQL_BATCH: u8 = 0x01;
const RPC: u8 = 0x03;
const REPLY: u8 = 0x04;
const COLLATION: [u8; 5] = [0x09, 0x04, 0xd0, 0x00, 0x34];     // Latin1_General_CI_AS

/// The password as LOGIN7 wants it: UTF-16LE, each byte's halves swapped, then XOR 0xA5.
pub fn tds_password(pw: &str) -> Vec<u8> {
    utf16(pw).into_iter().map(|b| ((b << 4) | (b >> 4)) ^ 0xa5).collect()
}
fn utf16(s: &str) -> Vec<u8> { s.encode_utf16().flat_map(|u| u.to_le_bytes()).collect() }
fn from_utf16(b: &[u8]) -> String {
    let u: Vec<u16> = b.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
    String::from_utf16_lossy(&u)
}

/// One TDS message as packets of at most `size` bytes.
fn packets(ty: u8, body: &[u8], size: usize) -> Vec<u8> {
    let room = size.max(512) - 8;
    let mut out = Vec::with_capacity(body.len() + 8 * (body.len() / room + 1));
    let chunks: Vec<&[u8]> = if body.is_empty() { vec![&[]] } else { body.chunks(room).collect() };
    for (i, c) in chunks.iter().enumerate() {
        out.push(ty);
        out.push(if i + 1 == chunks.len() { 1 } else { 0 });
        out.extend_from_slice(&((c.len() + 8) as u16).to_be_bytes());
        out.extend_from_slice(&[0, 0, (i + 1) as u8, 0]);
        out.extend_from_slice(c);
    }
    out
}

/// A checked reader over a token stream.
pub struct Rd<'a> { b: &'a [u8], pub i: usize }
impl<'a> Rd<'a> {
    pub fn new(b: &'a [u8]) -> Rd<'a> { Rd { b, i: 0 } }
    fn bad() -> String { "sqlserver: the server sent a malformed reply".into() }
    pub fn done(&self) -> bool { self.i >= self.b.len() }
    pub fn u8(&mut self) -> Result<u8, String> { let v = *self.b.get(self.i).ok_or_else(Self::bad)?; self.i += 1; Ok(v) }
    pub fn take(&mut self, n: usize) -> Result<&'a [u8], String> {
        let end = self.i.checked_add(n).filter(|e| *e <= self.b.len()).ok_or_else(Self::bad)?;
        let s = &self.b[self.i..end];
        self.i = end;
        Ok(s)
    }
    pub fn le(&mut self, n: usize) -> Result<u64, String> { Ok(self.take(n)?.iter().rev().fold(0u64, |a, b| a << 8 | *b as u64)) }
    pub fn u16(&mut self) -> Result<u16, String> { Ok(self.le(2)? as u16) }
    pub fn u32(&mut self) -> Result<u32, String> { Ok(self.le(4)? as u32) }
    pub fn b_varchar(&mut self) -> Result<String, String> { let n = self.u8()? as usize; Ok(from_utf16(self.take(n * 2)?)) }
    pub fn us_varchar(&mut self) -> Result<String, String> { let n = self.u16()? as usize; Ok(from_utf16(self.take(n * 2)?)) }
}

#[derive(Clone, Debug)]
pub struct Col { pub name: String, pub ty: u8, pub size: usize, pub scale: u8, pub plp: bool, pub codepage: u16 }

/// The code page a collation stores VARCHAR text in (65001: UTF-8).
pub fn codepage_of(c: &[u8]) -> u16 {
    if c.len() < 5 { return 1252; }
    let info = u32::from_le_bytes([c[0], c[1], c[2], c[3]]);
    if info & (1 << 26) != 0 { return 65001; }
    let sort = c[4];
    if sort != 0 {
        return match sort {
            30..=34 => 437,
            40..=50 | 55..=61 => 850,
            80..=86 => 1250,
            104..=108 => 1251,
            112..=114 | 120..=124 => 1253,
            128..=130 => 1254,
            136..=138 => 1255,
            144..=146 => 1256,
            152..=154 => 1257,
            _ => 1252,
        };
    }
    match info & 0x3ff {          // the primary language of the LCID
        0x01 | 0x20 | 0x29 | 0x8c => 1256,                                   // Arabic, Urdu, Persian, Dari
        0x0d => 1255,                                                        // Hebrew
        0x08 => 1253,                                                        // Greek
        0x1f | 0x2c | 0x43 => 1254,                                          // Turkish, Azeri (Latin), Uzbek (Latin)
        0x02 | 0x19 | 0x22 | 0x23 | 0x2f | 0x3f | 0x40 | 0x44 | 0x50 | 0x6d => 1251,   // Cyrillic
        0x05 | 0x0e | 0x15 | 0x18 | 0x1a | 0x1b | 0x1c | 0x24 | 0x2e => 1250, // Central European
        0x25 | 0x26 | 0x27 => 1257,                                          // Baltic
        0x2a => 1258,                                                        // Vietnamese
        0x1e => 874,                                                         // Thai
        0x11 => 932, 0x12 => 949,                                            // Japanese, Korean
        0x04 => if (info & 0xffff) == 0x0404 || (info & 0xffff) == 0x0c04 || (info & 0xffff) == 0x1404 { 950 } else { 936 },
        _ => 1252,
    }
}

fn type_info(r: &mut Rd) -> Result<Col, String> {
    let ty = r.u8()?;
    let mut c = Col { name: String::new(), ty, size: 0, scale: 0, plp: false, codepage: 1252 };
    match ty {
        0x1f => {}
        0x30 | 0x32 => c.size = 1,
        0x34 => c.size = 2,
        0x38 | 0x3a | 0x3b | 0x7a => c.size = 4,
        0x7f | 0x3c | 0x3d | 0x3e => c.size = 8,
        0x26 | 0x68 | 0x6d | 0x6e | 0x6f | 0x24 => c.size = r.u8()? as usize,
        0x6a | 0x6c | 0x37 | 0x3f => { c.size = r.u8()? as usize; r.u8()?; c.scale = r.u8()?; }
        0x28 => {}
        0x29 | 0x2a | 0x2b => { c.scale = r.u8()?; if c.scale > 7 { return Err(Rd::bad()); } }
        0xa7 | 0xaf | 0xe7 | 0xef => { c.size = r.u16()? as usize; c.codepage = codepage_of(r.take(5)?); c.plp = c.size == 0xffff; }
        0xa5 | 0xad => { c.size = r.u16()? as usize; c.plp = c.size == 0xffff; }
        0x23 | 0x63 | 0x22 => {
            c.size = r.u32()? as usize;
            if ty != 0x22 { c.codepage = codepage_of(r.take(5)?); }
            let parts = r.u8()?;
            for _ in 0..parts { r.us_varchar()?; }
        }
        0xf1 => {
            c.plp = true;
            if r.u8()? != 0 { r.b_varchar()?; r.b_varchar()?; r.us_varchar()?; }
        }
        0x62 => c.size = r.u32()? as usize,
        0xf0 => {
            c.size = r.u16()? as usize;
            c.plp = c.size == 0xffff;
            r.b_varchar()?; r.b_varchar()?; r.b_varchar()?; r.us_varchar()?;
        }
        t => return Err(format!("sqlserver: a column has a type Nova doesn't read yet (0x{:02x})", t)),
    }
    Ok(c)
}

fn plp(r: &mut Rd) -> Result<Option<Vec<u8>>, String> {
    let total = r.le(8)?;
    if total == u64::MAX { return Ok(None); }
    let mut out = Vec::new();
    loop {
        let n = r.u32()? as usize;
        if n == 0 { return Ok(Some(out)); }
        out.extend_from_slice(r.take(n)?);
    }
}

fn two(n: u64) -> String { format!("{:02}", n) }

/// Days since 0001-01-01 (DATE) as y-m-d.
fn civil(days: i64) -> String {
    // days from 1970-01-01, then Howard Hinnant's civil_from_days
    let z = days - 719162 + 719468;
    let era = z.div_euclid(146097);
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let d = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * d + 2) / 153;
    let day = d - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + if m <= 2 { 1 } else { 0 };
    format!("{:04}-{}-{}", y, two(m as u64), two(day as u64))
}

fn clock(units: u64, scale: u8) -> String {
    let per = 10u64.pow(scale as u32);
    let secs = units / per;
    let frac = units % per;
    let mut s = format!("{}:{}:{}", two(secs / 3600), two(secs / 60 % 60), two(secs % 60));
    if frac > 0 { s += &format!(".{:0w$}", frac, w = scale as usize).trim_end_matches('0').to_string(); }
    s
}

fn decimal(sign: u8, mag: &[u8], scale: u8) -> String {
    let mut v: u128 = 0;
    for b in mag.iter().rev() { v = v.wrapping_shl(8) | *b as u128; }
    let digits = v.to_string();
    let sc = scale as usize;
    let s = if sc == 0 { digits } else {
        let d = format!("{:0>w$}", digits, w = sc + 1);
        format!("{}.{}", &d[..d.len() - sc], &d[d.len() - sc..])
    };
    if sign == 0 && v != 0 { format!("-{}", s) } else { s }
}

fn money(v: i64) -> String {
    let neg = v < 0;
    let a = v.unsigned_abs();
    let s = format!("{}.{:04}", a / 10000, a % 10000);
    let s = s.trim_end_matches('0').trim_end_matches('.').to_string();
    if neg { format!("-{}", s) } else { s }
}

fn guid(b: &[u8]) -> String {
    let h = |x: &[u8]| x.iter().map(|v| format!("{:02X}", v)).collect::<String>();
    let r = |x: &[u8]| { let mut v = x.to_vec(); v.reverse(); v };
    format!("{}-{}-{}-{}-{}", h(&r(&b[0..4])), h(&r(&b[4..6])), h(&r(&b[6..8])), h(&b[8..10]), h(&b[10..16]))
}

/// VARCHAR bytes in the column's code page.
fn text8(b: &[u8], cp: u16) -> String {
    if let Some(t) = crate::codepages::table(cp) {
        return b.iter().map(|&c| if c < 0x80 { c as char } else { char::from_u32(t[(c - 0x80) as usize] as u32).unwrap_or('\u{fffd}') }).collect();
    }
    // UTF-8 collations; the double-byte Asian code pages aren't mapped yet
    String::from_utf8_lossy(b).into_owned()
}

fn time_len(scale: u8) -> usize { if scale <= 2 { 3 } else if scale <= 4 { 4 } else { 5 } }

/// One column value of a ROW.
pub fn value(r: &mut Rd, c: &Col) -> Result<NJson, String> {
    let fixed = |r: &mut Rd, ty: u8, n: usize| -> Result<NJson, String> {
        let b = r.take(n)?;
        let mut q = Rd::new(b);
        Ok(match (ty, n) {
            (0x30 | 0x26, 1) => NJson::ofInt(q.u8()? as i64),
            (0x34 | 0x26, 2) => NJson::ofInt(q.u16()? as i16 as i64),
            (0x38 | 0x26, 4) => NJson::ofInt(q.u32()? as i32 as i64),
            (0x7f | 0x26, 8) => NJson::ofInt(q.le(8)? as i64),
            (0x32 | 0x68, _) => NJson::ofBool(b.first() != Some(&0)),
            (0x3b | 0x6d, 4) => NJson::ofFloat(f32::from_bits(q.u32()?) as f64),
            (0x3e | 0x6d, 8) => { let v = f64::from_bits(q.le(8)?); if v.is_finite() { NJson::ofFloat(v) } else { jstr(v.to_string()) } }
            (0x3c | 0x6e, 8) => { let hi = q.u32()? as i32 as i64; let lo = q.u32()? as i64; jstr(money(hi << 32 | lo)) }
            (0x7a | 0x6e, 4) => jstr(money(q.u32()? as i32 as i64)),
            (0x3d | 0x6f, 8) => {
                let days = q.u32()? as i32 as i64;
                let t = q.u32()? as u64;          // 1/300 s
                let ms = (t * 10 + 1) / 3;
                jstr(format!("{}T{}", civil(days + 693595), clock(ms, 3)))
            }
            (0x3a | 0x6f, 4) => {
                let days = q.u16()? as i64;
                let mins = q.u16()? as u64;
                jstr(format!("{}T{}", civil(days + 693595), clock(mins * 60, 0)))
            }
            (0x24, 16) => jstr(guid(b)),
            _ => return Err(format!("sqlserver: a value of type 0x{:02x} has an odd length ({})", ty, n)),
        })
    };
    match c.ty {
        0x1f => Ok(NJson::null()),
        0x30 | 0x32 | 0x34 | 0x38 | 0x3a | 0x3b | 0x7a | 0x7f | 0x3c | 0x3d | 0x3e => fixed(r, c.ty, c.size),
        0x26 | 0x68 | 0x6d | 0x6e | 0x6f | 0x24 => {
            let n = r.u8()? as usize;
            if n == 0 { Ok(NJson::null()) } else { fixed(r, c.ty, n) }
        }
        0x6a | 0x6c | 0x37 | 0x3f => {
            let n = r.u8()? as usize;
            if n == 0 { return Ok(NJson::null()); }
            let b = r.take(n)?;
            if b.len() > 17 { return Err(Rd::bad()); }
            Ok(jstr(decimal(b[0], &b[1..], c.scale)))
        }
        0x28 => {
            let n = r.u8()? as usize;
            if n == 0 { return Ok(NJson::null()); }
            let d = Rd::new(r.take(n)?).le(3)? as i64;
            Ok(jstr(civil(d)))
        }
        0x29 | 0x2a | 0x2b => {
            if c.scale > 7 { return Err(Rd::bad()); }
            let n = r.u8()? as usize;
            if n == 0 { return Ok(NJson::null()); }
            let b = r.take(n)?;
            let mut q = Rd::new(b);
            let units = q.le(time_len(c.scale))?;
            let t = clock(units, c.scale);
            if c.ty == 0x29 { return Ok(jstr(t)); }
            let days = q.le(3)? as i64;
            if c.ty == 0x2a { return Ok(jstr(format!("{}T{}", civil(days), t))); }
            // DATETIMEOFFSET: the stored time is UTC; show it in its own offset
            let off = q.u16()? as i16 as i64;
            let per = 10i64.pow(c.scale as u32);
            let total = days * 86400 * per + units as i64 + off * 60 * per;
            let (d2, u2) = (total.div_euclid(86400 * per), total.rem_euclid(86400 * per) as u64);
            let sign = if off < 0 { '-' } else { '+' };
            Ok(jstr(format!("{}T{}{}{}:{}", civil(d2), clock(u2, c.scale), sign, two(off.unsigned_abs() / 60), two(off.unsigned_abs() % 60))))
        }
        0xa7 | 0xaf | 0xe7 | 0xef | 0xa5 | 0xad | 0xf1 | 0xf0 => {
            let bytes = if c.plp { plp(r)? } else {
                let n = r.u16()?;
                if n == 0xffff { None } else { Some(r.take(n as usize)?.to_vec()) }
            };
            Ok(match bytes {
                None => NJson::null(),
                Some(b) => match c.ty {
                    0xe7 | 0xef | 0xf1 => jstr(from_utf16(&b)),
                    0xa7 | 0xaf => jstr(text8(&b, c.codepage)),
                    _ => jstr(b64(&b)),
                },
            })
        }
        0x23 | 0x63 | 0x22 => {
            let ptr = r.u8()? as usize;
            if ptr == 0 { return Ok(NJson::null()); }
            r.take(ptr + 8)?;
            let n = r.u32()? as usize;
            let b = r.take(n)?;
            Ok(match c.ty { 0x63 => jstr(from_utf16(b)), 0x23 => jstr(text8(b, c.codepage)), _ => jstr(b64(b)) })
        }
        0x62 => {
            let n = r.u32()? as usize;
            if n == 0 { return Ok(NJson::null()); }
            let b = r.take(n)?;
            // sql_variant: base type, property bytes, then the value in that type
            let mut q = Rd::new(b);
            let ty = q.u8()?;
            if ty == 0x62 { return Err(Rd::bad()); }          // a sql_variant can't hold a sql_variant
            let props = q.u8()? as usize;
            let p = q.take(props)?.to_vec();
            let rest = q.take(b.len().saturating_sub(2 + props))?;
            let mut inner = Col { name: String::new(), ty, size: rest.len(), scale: p.last().copied().unwrap_or(0), plp: false,
                                  codepage: if matches!(ty, 0xa7 | 0xaf) && p.len() >= 5 { codepage_of(&p[..5]) } else { 1252 } };
            let mut data = vec![];
            match ty {
                0x26 | 0x68 | 0x6d | 0x6e | 0x6f | 0x24 | 0x6a | 0x6c | 0x28 | 0x29 | 0x2a | 0x2b => data.push(rest.len() as u8),
                0xa7 | 0xaf | 0xe7 | 0xef | 0xa5 | 0xad => data.extend_from_slice(&(rest.len() as u16).to_le_bytes()),
                _ => {}
            }
            if matches!(ty, 0x30 | 0x32 | 0x34 | 0x38 | 0x7f | 0x3b | 0x3e | 0x3c | 0x3d | 0x7a | 0x3a) { inner.size = rest.len(); }
            data.extend_from_slice(rest);
            value(&mut Rd::new(&data), &inner)
        }
        t => Err(format!("sqlserver: can't read a value of type 0x{:02x}", t)),
    }
}

// ---------------------------------------------------------------- TLS inside TDS

/// A TLS stream to SQL Server: the handshake goes inside PRELOGIN packets, so TLS runs on one
/// end of a local socket pair while two threads carry its bytes to the server, framing them
/// during the handshake and copying them as they are afterwards.
fn tls_in_tds(server: TcpStream, host: &str, opts: &crate::stdtls::ClientOptions, timeout: std::time::Duration) -> Result<crate::stdtls::TlsStream, String> {
    let l = TcpListener::bind("127.0.0.1:0").map_err(|e| e.to_string())?;
    let a = TcpStream::connect(l.local_addr().map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
    let (b, _) = l.accept().map_err(|e| e.to_string())?;
    let _ = a.set_nodelay(true);
    let _ = b.set_nodelay(true);
    let _ = server.set_read_timeout(None);
    let raw = Arc::new(AtomicBool::new(false));
    {
        // client -> server: framed in PRELOGIN packets until the handshake is over, then as is
        let (mut from_tls, mut to_server, raw) = (b.try_clone().map_err(|e| e.to_string())?, server.try_clone().map_err(|e| e.to_string())?, raw.clone());
        std::thread::spawn(move || {
            let mut buf = vec![0u8; 16384];
            loop {
                let n = match from_tls.read(&mut buf) { Ok(0) | Err(_) => break, Ok(n) => n };
                let out = if raw.load(Ordering::SeqCst) { buf[..n].to_vec() } else { packets(PRELOGIN, &buf[..n], 4096) };
                if to_server.write_all(&out).is_err() { break; }
            }
            let _ = to_server.shutdown(std::net::Shutdown::Both);
        });
    }
    {
        // server -> client: each message says what it is by its first byte: 0x12 is a PRELOGIN
        // packet (unwrap it), 0x14-0x17 a TLS record (from then on, copy everything as is)
        let (mut from_server, mut to_tls) = (server, b);
        std::thread::spawn(move || {
            let mut first = [0u8; 1];
            loop {
                if from_server.read_exact(&mut first).is_err() { break; }
                if first[0] != PRELOGIN {
                    if to_tls.write_all(&first).is_err() { break; }
                    let mut buf = vec![0u8; 16384];
                    loop {
                        let n = match from_server.read(&mut buf) { Ok(0) | Err(_) => break, Ok(n) => n };
                        if to_tls.write_all(&buf[..n]).is_err() { break; }
                    }
                    break;
                }
                let mut h = [0u8; 7];
                if from_server.read_exact(&mut h).is_err() { break; }
                let len = (u16::from_be_bytes([h[1], h[2]]) as usize).saturating_sub(8);
                let mut body = vec![0u8; len];
                if from_server.read_exact(&mut body).is_err() || to_tls.write_all(&body).is_err() { break; }
            }
            let _ = to_tls.shutdown(std::net::Shutdown::Both);
        });
    }
    let t = crate::stdtls::TlsStream::connect(a, host, opts, timeout);
    raw.store(true, Ordering::SeqCst);
    let t = t.map_err(|e| format!("sqlserver: TLS: {}", e))?;
    t.set_timeout(Some(timeout));
    Ok(t)
}

// ---------------------------------------------------------------- the connection

pub struct Tds { link: Link, packet: usize, txn: [u8; 8], broken: bool, route: Option<(String, u16)> }

/// What one request returned.
#[derive(Default)]
pub struct Reply { pub rows: Vec<NJson>, pub count: i64, pub error: Option<String> }

impl Tds {
    fn send(&mut self, ty: u8, body: &[u8]) -> Result<(), String> {
        if self.broken { return Err("sqlserver: the connection was lost; open a new one".into()); }
        let p = packets(ty, body, self.packet);
        if !self.link.is_tls() { return self.link.write_all(&p); }
        // over TLS, SQL Server wants each TDS packet in TLS records of its own
        let mut rest = &p[..];
        while rest.len() >= 8 {
            let n = (u16::from_be_bytes([rest[2], rest[3]]) as usize).min(rest.len());
            self.link.write_all(&rest[..n])?;
            rest = &rest[n..];
        }
        Ok(())
    }
    fn recv(&mut self) -> Result<Vec<u8>, String> {
        let mut out = vec![];
        loop {
            let h = self.link.read_exact(8)?;
            let len = u16::from_be_bytes([h[2], h[3]]) as usize;
            if len < 8 { return Err(Rd::bad()); }
            out.extend(self.link.read_exact(len - 8)?);
            if h[1] & 1 != 0 { return Ok(out); }
            if out.len() > 1 << 30 { return Err("sqlserver: a reply is too large".into()); }
        }
    }
    fn headers(&self) -> Vec<u8> {
        let mut h = 22u32.to_le_bytes().to_vec();
        h.extend_from_slice(&18u32.to_le_bytes());
        h.extend_from_slice(&2u16.to_le_bytes());
        h.extend_from_slice(&self.txn);
        h.extend_from_slice(&1u32.to_le_bytes());
        h
    }

    /// Read a reply's tokens: the first result set's rows, the row count and the first error.
    pub fn parse(&mut self, data: &[u8], keep: bool) -> Result<Reply, String> {
        let mut r = Rd::new(data);
        let mut cols: Vec<Col> = vec![];
        let mut out = Reply::default();
        let mut sets = 0;
        while !r.done() {
            match r.u8()? {
                0x81 => {
                    let n = r.u16()?;
                    cols.clear();
                    if n != 0xffff {
                        for _ in 0..n {
                            r.u32()?; r.u16()?;
                            let mut c = type_info(&mut r)?;
                            c.name = r.b_varchar()?;
                            cols.push(c);
                        }
                    }
                    sets += 1;
                }
                t @ (0xd1 | 0xd2) => {
                    let bitmap = if t == 0xd2 { r.take(cols.len().div_ceil(8))?.to_vec() } else { vec![] };
                    let mut o = Vec::with_capacity(cols.len());
                    for (i, c) in cols.iter().enumerate() {
                        let null = t == 0xd2 && bitmap[i / 8] & (1 << (i % 8)) != 0;
                        let v = if null { NJson::null() } else { value(&mut r, c)? };
                        o.push((c.name.clone(), v));
                    }
                    if keep && sets == 1 { out.rows.push(obj(o)); }
                }
                0xfd | 0xfe | 0xff => {
                    let status = r.u16()?;
                    r.u16()?;
                    let n = r.le(8)? as i64;
                    if status & 0x10 != 0 { out.count = n; }
                }
                t @ (0xaa | 0xab) => {
                    let len = r.u16()? as usize;
                    let body = r.take(len)?;
                    let mut q = Rd::new(body);
                    let num = q.u32()?;
                    q.u8()?;
                    let class = q.u8()?;
                    let msg = q.us_varchar()?;
                    if t == 0xaa && class > 10 && out.error.is_none() { out.error = Some(format!("sqlserver: {} ({})", msg, num)); }
                }
                0xe3 => {
                    let len = r.u16()? as usize;
                    let body = r.take(len)?;
                    let mut q = Rd::new(body);
                    match q.u8()? {
                        4 => if let Ok(s) = q.b_varchar() { if let Ok(n) = s.parse::<usize>() { if (512..=32767).contains(&n) { self.packet = n; } } },
                        8 => { if q.u8()? == 8 { self.txn.copy_from_slice(q.take(8)?); } }
                        20 => {
                            // Azure SQL's redirect: log in again at this server
                            q.u16()?;
                            if q.u8()? == 0 {
                                let port = q.u16()?;
                                let host = q.us_varchar()?;
                                if !host.is_empty() && port != 0 { self.route = Some((host, port)); }
                            }
                        }
                        9 | 10 | 17 | 18 => self.txn = [0; 8],
                        _ => {}
                    }
                }
                0x79 => { r.u32()?; }
                0xad | 0xa9 | 0xa4 | 0xa5 | 0xed | 0xae => {
                    if data.get(r.i - 1) == Some(&0xae) {
                        // FEATUREEXTACK: id, length, data ... 0xFF
                        loop { let id = r.u8()?; if id == 0xff { break; } let n = r.u32()? as usize; r.take(n)?; }
                    } else { let len = r.u16()? as usize; r.take(len)?; }
                }
                0xac => {
                    // RETURNVALUE (output parameters): skip it
                    r.u16()?; r.b_varchar()?; r.u8()?; r.u32()?; r.u16()?;
                    let c = type_info(&mut r)?;
                    value(&mut r, &c)?;
                }
                t => return Err(format!("sqlserver: the server sent a token Nova doesn't read (0x{:02x})", t)),
            }
        }
        Ok(out)
    }

    fn request(&mut self, ty: u8, body: &[u8], keep: bool) -> Result<Reply, String> {
        let r = self.send(ty, body).and_then(|_| self.recv()).and_then(|d| self.parse(&d, keep));
        if let Err(e) = &r { if e.contains("closed the connection") || e.contains("didn't answer") || e.contains("malformed") { self.broken = true; } }
        r
    }

    fn batch(&mut self, sql: &str, keep: bool) -> Result<Reply, String> {
        let mut b = self.headers();
        b.extend(utf16(sql));
        let r = self.request(SQL_BATCH, &b, keep)?;
        match r.error { Some(e) => Err(e), None => Ok(r) }
    }

    fn rpc(&mut self, sql: &str, p: &[NJson], keep: bool) -> Result<Reply, String> {
        let (text, n) = rewrite_placeholders(sql, Style::AtP);
        check_count(n, p.len())?;
        if p.is_empty() { return self.batch(sql, keep); }
        let mut b = self.headers();
        b.extend_from_slice(&0xffffu16.to_le_bytes());
        b.extend_from_slice(&10u16.to_le_bytes());        // sp_executesql
        b.extend_from_slice(&0u16.to_le_bytes());
        let nvarchar = |b: &mut Vec<u8>, name: &str, s: Option<&str>| {
            b.push(name.encode_utf16().count() as u8);
            b.extend(utf16(name));
            b.push(0);
            let data = s.map(utf16);
            let big = data.as_ref().is_some_and(|d| d.len() > 8000);
            b.push(0xe7);
            b.extend_from_slice(&(if big { 0xffffu16 } else { 8000 }).to_le_bytes());
            b.extend_from_slice(&COLLATION);
            match data {
                None => b.extend_from_slice(&0xffffu16.to_le_bytes()),
                Some(d) if big => {
                    b.extend_from_slice(&(d.len() as u64).to_le_bytes());
                    b.extend_from_slice(&(d.len() as u32).to_le_bytes());
                    b.extend_from_slice(&d);
                    b.extend_from_slice(&0u32.to_le_bytes());
                }
                Some(d) => { b.extend_from_slice(&(d.len() as u16).to_le_bytes()); b.extend_from_slice(&d); }
            }
        };
        let decl: Vec<String> = p.iter().enumerate().map(|(i, v)| format!("@p{} {}", i + 1, match &*v.0 {
            J::Int(_) => "bigint", J::Float(_) => "float", J::Bool(_) => "bit",
            _ => if param_text(v).is_some_and(|t| t.encode_utf16().count() > 4000) { "nvarchar(max)" } else { "nvarchar(4000)" },
        })).collect();
        nvarchar(&mut b, "@stmt", Some(&text));
        nvarchar(&mut b, "@params", Some(&decl.join(",")));
        for (i, v) in p.iter().enumerate() {
            let name = format!("@p{}", i + 1);
            match &*v.0 {
                J::Int(n) => {
                    b.push(name.len() as u8); b.extend(utf16(&name)); b.push(0);
                    b.extend_from_slice(&[0x26, 8, 8]); b.extend_from_slice(&n.to_le_bytes());
                }
                J::Float(f) => {
                    b.push(name.len() as u8); b.extend(utf16(&name)); b.push(0);
                    b.extend_from_slice(&[0x6d, 8, 8]); b.extend_from_slice(&f.to_le_bytes());
                }
                J::Bool(x) => {
                    b.push(name.len() as u8); b.extend(utf16(&name)); b.push(0);
                    b.extend_from_slice(&[0x68, 1, 1, *x as u8]);
                }
                _ => nvarchar(&mut b, &name, param_text(v).as_deref()),
            }
        }
        let r = self.request(RPC, &b, keep)?;
        match r.error { Some(e) => Err(e), None => Ok(r) }
    }

    fn login(&mut self, u: &DbUrl, host: &str) -> Result<(), String> {
        let user = if u.user.is_empty() { "sa" } else { &u.user };
        let fields: [&str; 9] = [ "nova", user, "", "nova", host, "", "nova", "", &u.database ];
        let mut data = vec![];
        let mut offs = vec![];
        let mut pos = 94usize;
        for (i, f) in fields.iter().enumerate() {
            let bytes = if i == 2 { tds_password(&u.password) } else { utf16(f) };
            let chars = if i == 2 { u.password.encode_utf16().count() } else { f.encode_utf16().count() };
            offs.extend_from_slice(&(pos as u16).to_le_bytes());
            offs.extend_from_slice(&(chars as u16).to_le_bytes());
            pos += bytes.len();
            data.extend(bytes);
        }
        let mut p = vec![];
        p.extend_from_slice(&0u32.to_le_bytes());              // length, set below
        p.extend_from_slice(&0x74000004u32.to_le_bytes());     // TDS 7.4
        p.extend_from_slice(&(self.packet as u32).to_le_bytes());
        p.extend_from_slice(&0x0100_0000u32.to_le_bytes());
        p.extend_from_slice(&std::process::id().to_le_bytes());
        p.extend_from_slice(&0u32.to_le_bytes());
        p.extend_from_slice(&[0xe0, 0x03, 0x00, 0x00]);
        p.extend_from_slice(&0i32.to_le_bytes());
        p.extend_from_slice(&0x0409u32.to_le_bytes());
        p.extend_from_slice(&offs);
        p.extend_from_slice(&[0; 6]);                          // client id
        for _ in 0..3 { p.extend_from_slice(&(pos as u16).to_le_bytes()); p.extend_from_slice(&0u16.to_le_bytes()); }   // SSPI, attach file, change password
        p.extend_from_slice(&0u32.to_le_bytes());
        debug_assert_eq!(p.len(), 94);
        p.extend(data);
        let n = p.len() as u32;
        p[..4].copy_from_slice(&n.to_le_bytes());
        let r = self.request(LOGIN7, &p, false)?;
        if let Some(e) = r.error {
            return Err(if e.contains("(18456)") { format!("{} -- check the user name and password", e) } else { e });
        }
        Ok(())
    }
}

/// The server's PRELOGIN answer: its ENCRYPTION choice.
pub fn prelogin_encryption(reply: &[u8]) -> Result<u8, String> {
    let mut r = Rd::new(reply);
    loop {
        let t = r.u8()?;
        if t == 0xff { return Err("sqlserver: the PRELOGIN answer has no encryption choice".into()); }
        let off = u16::from_be_bytes([r.u8()?, r.u8()?]) as usize;
        let len = u16::from_be_bytes([r.u8()?, r.u8()?]) as usize;
        if t == 1 {
            if len < 1 { return Err(Rd::bad()); }
            return reply.get(off).copied().ok_or_else(Rd::bad);
        }
    }
}

pub fn connect_tds(u: &DbUrl) -> Result<Box<dyn SqlDriver>, String> {
    let trust = matches!(u.opt("trustServerCertificate").map(|s| s.to_ascii_lowercase()).as_deref(), Some("true" | "yes" | "1"));
    let mode = match u.opt("encrypt").map(|s| s.to_ascii_lowercase()) {
        Some(e) if matches!(e.as_str(), "true" | "yes" | "mandatory" | "strict" | "1") => if trust { TlsMode::Require } else { TlsMode::VerifyFull },
        Some(e) if matches!(e.as_str(), "false" | "no" | "optional" | "0") => TlsMode::Prefer,
        Some(e) if e == "disable" => TlsMode::Disable,
        Some(e) => return Err(format!("encrypt='{}' isn't one of: true, false, disable", e)),
        None => { let m = u.tls_mode()?; if trust && m == TlsMode::VerifyFull { TlsMode::Require } else { m } }
    };
    let mut host = u.host_or_local().to_string();
    let mut port = u.port.unwrap_or(1433);
    for _ in 0..3 {
        let t = connect_once(u, mode, &host, port)?;
        match t.route.clone() {
            // the routing target has its own name (ServerName in LOGIN7 and the TLS check)
            Some((h, p)) => { drop(t); host = h; port = p; }
            None => return Ok(Box::new(t)),
        }
    }
    Err("sqlserver: the server redirected the login too many times".into())
}

fn connect_once(u: &DbUrl, mode: TlsMode, host: &str, port: u16) -> Result<Tds, String> {
    let host = host.to_string();
    let link = Link::connect("sqlserver", &host, port, u)?;
    let mut t = Tds { link, packet: 4096, txn: [0; 8], broken: false, route: None };
    // PRELOGIN: version, encryption, instance, thread id, MARS
    let want: u8 = if mode == TlsMode::Disable { 2 } else { 1 };
    let opts: [(u8, Vec<u8>); 5] = [(0, vec![16, 0, 0, 0, 0, 0]), (1, vec![want]), (2, vec![0]), (3, std::process::id().to_be_bytes().to_vec()), (4, vec![0])];
    let mut head = vec![];
    let mut body = vec![];
    let mut off = 5 * opts.len() + 1;
    for (k, v) in &opts {
        head.push(*k);
        head.extend_from_slice(&(off as u16).to_be_bytes());
        head.extend_from_slice(&(v.len() as u16).to_be_bytes());
        off += v.len();
        body.extend_from_slice(v);
    }
    head.push(0xff);
    head.extend(body);
    t.send(PRELOGIN, &head)?;
    let reply = t.recv()?;
    let enc = prelogin_encryption(&reply)?;
    let tls = match (mode, enc) {
        (TlsMode::Disable, 3) => return Err("sqlserver: the server requires TLS (encrypt), and the URL turns it off".into()),
        (TlsMode::Disable, _) => false,
        (TlsMode::Prefer, 2) => false,
        (_, 2) => return Err("sqlserver: the server doesn't offer TLS, and the URL asks for it (encrypt)".into()),
        _ => true,
    };
    if tls {
        let sock = match &t.link.wire { Wire::Plain(s) => s.try_clone().map_err(|e| e.to_string())?, Wire::Tls(_) => unreachable!() };
        let mut o = u.tls_options(mode)?;
        o.system_tls = true;     // the handshake can't be started over, so no TLS 1.3 attempt with a fallback (macOS)
        o.max_tls12 = true;      // TDS 7.4 wraps the handshake for TLS 1.2; TLS 1.3 belongs to TDS 8
        let stream = tls_in_tds(sock, &host, &o, t.link.timeout)?;
        t.link.wire = Wire::Tls(Box::new(stream));
    }
    t.login(u, &host)?;
    t.link.use_timeout(u.timeout());
    Ok(t)
}

impl SqlDriver for Tds {
    fn execute(&mut self, sql: &str, p: &[NJson]) -> Result<i64, String> { Ok(self.rpc(sql, p, false)?.count) }
    fn query(&mut self, sql: &str, p: &[NJson]) -> Result<Vec<NJson>, String> { Ok(self.rpc(sql, p, true)?.rows) }
    fn script(&mut self, sql: &str) -> Result<(), String> { self.batch(sql, false).map(|_| ()) }
    fn last_insert_id(&mut self) -> i64 {
        match self.batch("SELECT CAST(@@IDENTITY AS BIGINT) AS id", true) {
            Ok(r) => r.rows.first().and_then(|row| match &*row.0 { J::Obj(o) => o.first().map(|(_, v)| v.clone()), _ => None })
                .and_then(|v| match &*v.0 { J::Int(n) => Some(*n), _ => None }).unwrap_or(0),
            Err(_) => 0,
        }
    }
    fn begin(&mut self) -> Result<(), String> { self.script("BEGIN TRANSACTION") }
    fn commit(&mut self) -> Result<(), String> { self.script("COMMIT TRANSACTION") }
    fn rollback(&mut self) -> Result<(), String> { self.script("IF @@TRANCOUNT > 0 ROLLBACK TRANSACTION") }
    fn alive(&mut self) -> bool {
        if self.broken { return false; }
        let ok = self.batch("SELECT 1", false).is_ok();
        if !ok { self.broken = true; }
        ok
    }
    fn in_transaction(&mut self) -> bool { self.txn != [0; 8] }
    fn kind(&self) -> &'static str { "sqlserver" }
}
impl Drop for Tds { fn drop(&mut self) { self.link.close(); } }

#[cfg(test)]
pub fn fuzz_reply(data: &[u8]) {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let s = TcpStream::connect(l.local_addr().unwrap()).unwrap();
    let u = parse_db_url("sqlserver://x@127.0.0.1/").unwrap();
    let _ = &u;
    let mut t = Tds { link: Link::from_stream("sqlserver", s), packet: 4096, txn: [0; 8], broken: false, route: None };
    let _ = t.parse(data, true);
    let _ = prelogin_encryption(data);
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test] fn tds_password_scramble() {
        assert_eq!(tds_password("ab"), vec![0xb3, 0xa5, 0x83, 0xa5]);   // 'a'=0x61 -> 0x16 ^ 0xA5; 0x00 -> 0xA5; 'b' -> 0x26 ^ 0xA5
    }
    #[test] fn tds_values() {
        let c = |ty, size, scale| Col { name: "c".into(), ty, size, scale, plp: false, codepage: 1252 };
        assert_eq!(civil(0), "0001-01-01");
        assert_eq!(civil(738_645), "2023-05-06");
        assert_eq!(decimal(1, &[0x39, 0x30], 2), "123.45");
        assert_eq!(decimal(0, &[5], 3), "-0.005");
        assert_eq!(money(-12345), "-1.2345");
        assert_eq!(value(&mut Rd::new(&[8, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f]), &c(0x26, 8, 0)).unwrap(), NJson::ofInt(i64::MAX));
        assert_eq!(value(&mut Rd::new(&[0]), &c(0x26, 8, 0)).unwrap(), NJson::null());
        // DATETIME2(7) 2024-05-06 07:08:09.5: 256895000000 units of 100 ns, then the days
        let mut d = vec![8];
        d.extend_from_slice(&256_895_000_000u64.to_le_bytes()[..5]);
        d.extend_from_slice(&739_011u32.to_le_bytes()[..3]);
        assert_eq!(value(&mut Rd::new(&d), &c(0x2a, 0, 7)).unwrap(), jstr("2024-05-06T07:08:09.5"));
        let mut n = vec![];
        n.extend_from_slice(&(utf16("سلام").len() as u16).to_le_bytes());
        n.extend(utf16("سلام"));
        assert_eq!(value(&mut Rd::new(&n), &c(0xe7, 8000, 0)).unwrap(), jstr("سلام"));
        assert_eq!(guid(&[0x33, 0x22, 0x11, 0x00, 0x55, 0x44, 0x77, 0x66, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]),
                   "00112233-4455-6677-8899-AABBCCDDEEFF");
        assert_eq!(packets(0x12, &[1, 2, 3], 4096), vec![0x12, 1, 0, 11, 0, 0, 1, 0, 1, 2, 3]);
    }
}

#[cfg(test)]
mod collation_tests {
    use super::*;
    #[test] fn varchar_follows_the_collation() {
        // Arabic_CI_AS: LCID 0x0401, no sort id -> code page 1256
        let arabic = codepage_of(&[0x01, 0x04, 0xd0, 0x00, 0x00]);
        assert_eq!(arabic, 1256);
        // SQL_Latin1_General_CP1_CI_AS: sort id 52 -> code page 1252
        let latin = codepage_of(&[0x09, 0x04, 0xd0, 0x00, 0x34]);
        assert_eq!(latin, 1252);
        assert_eq!(codepage_of(&[0x09, 0x04, 0xd0, 0x04, 0x00]), 65001);    // a _UTF8 collation
        let col = |cp| Col { name: "c".into(), ty: 0xa7, size: 100, scale: 0, plp: false, codepage: cp };
        assert_eq!(value(&mut Rd::new(&[4, 0, 0xd3, 0xe1, 0xc7, 0xe3]), &col(arabic)).unwrap(), jstr("سلام"));
        assert_eq!(value(&mut Rd::new(&[4, 0, 0x80, 0x92, 0x93, 0x94]), &col(latin)).unwrap(), jstr("€’“”"));
    }
}

#[cfg(test)]
mod hostile_tests {
    use super::*;
    #[test] fn tds_scale_above_7_is_an_error() {
        assert!(type_info(&mut Rd::new(&[0x2a, 200])).is_err());
        let c = Col { name: "c".into(), ty: 0x2a, size: 0, scale: 200, plp: false, codepage: 1252 };
        assert!(value(&mut Rd::new(&[8, 0, 0, 0, 0, 0, 0, 0, 0]), &c).is_err());
    }
    #[test] fn tds_variant_inside_variant_is_an_error() {
        // sql_variant holding a "sql_variant" holding ... : must not recurse
        // each level: length, base type 0x62, no properties, then the next level
        let mut d: Vec<u8> = vec![4, 0, 0, 0, 0x26, 0, 1, 7];
        for _ in 0..20_000 {
            let mut outer = ((d.len() + 2) as u32).to_le_bytes().to_vec();
            outer.extend_from_slice(&[0x62, 0]);
            outer.extend(d);
            d = outer;
        }
        let c = Col { name: "c".into(), ty: 0x62, size: 8000, scale: 0, plp: false, codepage: 1252 };
        assert!(value(&mut Rd::new(&d), &c).is_err());
    }
}

#[cfg(test)]
mod routing_tests {
    use super::*;
    fn reply(body: &[u8]) -> Vec<u8> { let mut m = vec![0x04, 1]; m.extend_from_slice(&((body.len() + 8) as u16).to_be_bytes()); m.extend_from_slice(&[0, 0, 1, 0]); m.extend_from_slice(body); m }
    fn done() -> Vec<u8> { let mut d = vec![0xfd, 0x10, 0, 0xc1, 0]; d.extend_from_slice(&1u64.to_le_bytes()); d }
    #[test] fn tds_follows_an_azure_redirect() {
        let pre = reply(&[0, 0, 11, 0, 6, 1, 0, 17, 0, 1, 0xff, 16, 0, 0, 0, 0, 0, 2]);
        // the second server: a login, then one row
        let mut rows = vec![0x81, 1, 0, 0, 0, 0, 0, 0, 0, 0x26, 8, 1];
        rows.extend(utf16("n"));
        rows.extend_from_slice(&[0xd1, 8]); rows.extend_from_slice(&7i64.to_le_bytes());
        rows.extend(done());
        let mut second = pre.clone();
        second.extend(reply(&[[0xadu8, 4, 0, 1, 2, 3, 4].as_slice(), &done()].concat()));
        second.extend(reply(&rows));
        let port2 = one_shot(second);
        // the first server answers the login with a redirect (ENVCHANGE 20) to the second
        let host = utf16("127.0.0.1");
        let mut route = vec![0u8];                                   // protocol: TCP
        route.extend_from_slice(&port2.to_le_bytes());
        route.extend_from_slice(&9u16.to_le_bytes());
        route.extend(host);
        let mut env = vec![20u8];
        env.extend_from_slice(&(route.len() as u16).to_le_bytes());
        env.extend(route);
        env.extend_from_slice(&[0, 0]);                              // old value: none
        let mut login = vec![0xe3];
        login.extend_from_slice(&(env.len() as u16).to_le_bytes());
        login.extend(env);
        login.extend_from_slice(&[0xad, 4, 0, 1, 2, 3, 4]);
        login.extend(done());
        let mut first = pre;
        first.extend(reply(&login));
        let port1 = one_shot(first);
        let mut c = connect_tds(&parse_db_url(&format!("sqlserver://sa:p@127.0.0.1:{}/db?timeout=2", port1)).unwrap()).unwrap();
        let rows = c.query("select ?", &[NJson::ofInt(1)]).unwrap();
        assert_eq!(crate::Show::show(&rows[0]), r#"{"n":7}"#);
    }
}
