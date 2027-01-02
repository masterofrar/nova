//! QUIC version 1 (RFC 9000, 9001, 9002), the transport under HTTP/3, on Nova's own TLS 1.3.
//!
//! `Conn` is one connection as a state machine with no I/O of its own: feed it datagrams with
//! `recv`, take datagrams to send from `poll_send`, and call `on_timeout` when `timeout()` passes.
//! It covers the TLS handshake (client and server), packet protection, acknowledgements, loss
//! recovery with NewReno congestion control, flow control and streams. Not covered: 0-RTT,
//! connection migration, and sending key updates (a peer's key update is followed).

use crate::stdcrypto::{chacha20_xor, chacha_open, chacha_seal, ct_eq, gcm_open, gcm_seal, random_bytes, Aes};
use crate::stdtls::{ClientOptions, TrustKey};
use crate::stdtls13::{client_hello, ext, handshake, order, parse_server_hello, put16, put24, u16be, u24be, Share, Suite};
use std::collections::{BTreeMap, VecDeque};
use std::time::{Duration, Instant};

pub const MAX_DATAGRAM: usize = 1200;
const INITIAL_SALT: [u8; 20] = [0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a];
const RETRY_KEY: [u8; 16] = [0xbe, 0x0c, 0x69, 0x0b, 0x9f, 0x66, 0x57, 0x5a, 0x1d, 0x76, 0x6b, 0x54, 0xe3, 0x68, 0xc8, 0x4e];
const RETRY_NONCE: [u8; 12] = [0x46, 0x15, 0x99, 0xd3, 0x5d, 0x63, 0x2b, 0xf2, 0x23, 0x98, 0x25, 0xbb];
const CID_LEN: usize = 8;

type R<T> = Result<T, String>;

// ---------------------------------------------------------------- variable-length integers

pub fn put_var(v: &mut Vec<u8>, x: u64) {
    if x < 64 { v.push(x as u8) }
    else if x < 16384 { v.extend_from_slice(&(x as u16 | 0x4000).to_be_bytes()) }
    else if x < 1 << 30 { v.extend_from_slice(&(x as u32 | 0x8000_0000).to_be_bytes()) }
    else { v.extend_from_slice(&(x | 0xc000_0000_0000_0000).to_be_bytes()) }
}

pub fn var_len(x: u64) -> usize { if x < 64 { 1 } else if x < 16384 { 2 } else if x < 1 << 30 { 4 } else { 8 } }

pub struct Rd<'a> { pub b: &'a [u8], pub p: usize }

impl<'a> Rd<'a> {
    pub fn new(b: &'a [u8]) -> Self { Rd { b, p: 0 } }
    pub fn left(&self) -> usize { self.b.len() - self.p }
    pub fn u8(&mut self) -> R<u8> { let x = *self.b.get(self.p).ok_or_else(trunc)?; self.p += 1; Ok(x) }
    pub fn bytes(&mut self, n: usize) -> R<&'a [u8]> {
        let s = self.b.get(self.p..self.p.checked_add(n).ok_or_else(trunc)?).ok_or_else(trunc)?;
        self.p += n;
        Ok(s)
    }
    pub fn var(&mut self) -> R<u64> {
        let first = self.u8()?;
        let n = 1usize << (first >> 6);
        let mut x = (first & 0x3f) as u64;
        for _ in 1..n { x = (x << 8) | self.u8()? as u64; }
        Ok(x)
    }
    pub fn var_bytes(&mut self) -> R<&'a [u8]> { let n = self.var()?; self.bytes(usize::try_from(n).map_err(|_| trunc())?) }
}

fn trunc() -> String { "a QUIC packet was cut short".into() }

// ---------------------------------------------------------------- ranges

/// Sorted, non-overlapping half-open ranges [start, end).
#[derive(Default, Clone, Debug)]
pub struct Ranges(pub Vec<(u64, u64)>);

impl Ranges {
    pub fn insert(&mut self, s: u64, e: u64) {
        if s >= e { return; }
        let v = &mut self.0;
        let mut i = v.partition_point(|r| r.1 < s);
        let (mut s, mut e) = (s, e);
        while i < v.len() && v[i].0 <= e {
            s = s.min(v[i].0);
            e = e.max(v[i].1);
            v.remove(i);
        }
        v.insert(i, (s, e));
        i += 0;
    }
    pub fn contains(&self, x: u64) -> bool { self.0.iter().any(|&(s, e)| s <= x && x < e) }
    pub fn covers(&self, s: u64, e: u64) -> bool { self.0.iter().any(|&(a, b)| a <= s && e <= b) }
    /// The end of the range that starts at or before `from` and covers it (how far data is contiguous).
    pub fn contiguous_from(&self, from: u64) -> u64 {
        for &(s, e) in &self.0 { if s <= from && from < e { return e; } }
        from
    }
    pub fn remove_below(&mut self, x: u64) {
        self.0.retain(|r| r.1 > x);
        if let Some(f) = self.0.first_mut() { if f.0 < x { f.0 = x; } }
    }
}

// ---------------------------------------------------------------- packet protection

#[derive(Clone)]
enum Cipher { Aes(Aes), Chacha([u8; 32]) }

impl Cipher {
    fn new(suite: Suite, key: &[u8]) -> Cipher {
        if suite == Suite::Chacha { Cipher::Chacha(key.try_into().unwrap()) } else { Cipher::Aes(Aes::new(key).unwrap()) }
    }
}

#[derive(Clone)]
struct PKeys { suite: Suite, aead: Cipher, iv: [u8; 12], hp: Cipher, secret: Vec<u8> }

impl PKeys {
    fn new(suite: Suite, secret: &[u8]) -> PKeys {
        let key = suite.expand_label(secret, "quic key", b"", suite.key_len());
        let iv: [u8; 12] = suite.expand_label(secret, "quic iv", b"", 12).try_into().unwrap();
        let hp = suite.expand_label(secret, "quic hp", b"", suite.key_len());
        PKeys { suite, aead: Cipher::new(suite, &key), iv, hp: Cipher::new(suite, &hp), secret: secret.to_vec() }
    }
    fn initial(dcid: &[u8], server: bool) -> PKeys {
        let s = Suite::Aes128;
        let init = s.extract(&INITIAL_SALT, dcid);
        PKeys::new(s, &s.expand_label(&init, if server { "server in" } else { "client in" }, b"", 32))
    }
    /// The next generation after a key update (the header protection key stays).
    fn next(&self) -> PKeys {
        let secret = self.suite.expand_label(&self.secret, "quic ku", b"", self.suite.hash_len());
        let mut k = PKeys::new(self.suite, &secret);
        k.hp = self.hp.clone();
        k
    }
    fn nonce(&self, pn: u64) -> [u8; 12] {
        let mut n = self.iv;
        for (i, b) in pn.to_be_bytes().iter().enumerate() { n[4 + i] ^= b; }
        n
    }
    fn seal(&self, pn: u64, header: &[u8], payload: &[u8]) -> Vec<u8> {
        let n = self.nonce(pn);
        match &self.aead { Cipher::Aes(a) => gcm_seal(a, &n, payload, header), Cipher::Chacha(k) => chacha_seal(k, &n, payload, header) }
    }
    fn open(&self, pn: u64, header: &[u8], payload: &[u8]) -> Option<Vec<u8>> {
        let n = self.nonce(pn);
        match &self.aead { Cipher::Aes(a) => gcm_open(a, &n, payload, header), Cipher::Chacha(k) => chacha_open(k, &n, payload, header) }
    }
    fn mask(&self, sample: &[u8]) -> [u8; 5] {
        match &self.hp {
            Cipher::Aes(a) => {
                let mut b: [u8; 16] = sample[..16].try_into().unwrap();
                a.encrypt_block(&mut b);
                b[..5].try_into().unwrap()
            }
            Cipher::Chacha(k) => {
                let counter = u32::from_le_bytes(sample[..4].try_into().unwrap());
                let nonce: [u8; 12] = sample[4..16].try_into().unwrap();
                let mut m = [0u8; 5];
                chacha20_xor(k, counter, &nonce, &mut m);
                m
            }
        }
    }
}

fn retry_tag(odcid: &[u8], packet: &[u8]) -> Vec<u8> {
    let mut pseudo = vec![odcid.len() as u8];
    pseudo.extend_from_slice(odcid);
    pseudo.extend_from_slice(packet);
    gcm_seal(&Aes::new(&RETRY_KEY).unwrap(), &RETRY_NONCE, &[], &pseudo)
}

fn decode_pn(largest: Option<u64>, truncated: u64, bits: u32) -> u64 {
    let expected = largest.map_or(0, |l| l + 1);
    let win = 1u64 << bits;
    let half = win / 2;
    let cand = (expected & !(win - 1)) | truncated;
    if cand + half <= expected && cand < (1u64 << 62) - win { cand + win }
    else if cand > expected + half && cand >= win { cand - win }
    else { cand }
}

// ---------------------------------------------------------------- transport parameters

#[derive(Clone, Debug, Default)]
pub struct Params {
    pub odcid: Option<Vec<u8>>, pub idle_ms: u64, pub max_udp: u64, pub max_data: u64,
    pub bidi_local: u64, pub bidi_remote: u64, pub uni: u64, pub max_bidi: u64, pub max_uni: u64,
    pub ack_exp: u64, pub max_ack_delay: u64, pub iscid: Option<Vec<u8>>, pub retry_scid: Option<Vec<u8>>,
    pub no_migration: bool, pub cid_limit: u64,
}

impl Params {
    fn ours(scid: &[u8]) -> Params {
        Params { odcid: None, idle_ms: 30_000, max_udp: 1500, max_data: 16 << 20, bidi_local: 4 << 20, bidi_remote: 4 << 20,
                 uni: 1 << 20, max_bidi: 128, max_uni: 16, ack_exp: 3, max_ack_delay: 25, iscid: Some(scid.to_vec()), retry_scid: None,
                 no_migration: true, cid_limit: 4 }
    }
    fn encode(&self) -> Vec<u8> {
        let mut v = Vec::new();
        let mut num = |v: &mut Vec<u8>, id: u64, x: u64| { put_var(v, id); put_var(v, var_len(x) as u64); put_var(v, x); };
        num(&mut v, 0x01, self.idle_ms);
        num(&mut v, 0x03, self.max_udp);
        num(&mut v, 0x04, self.max_data);
        num(&mut v, 0x05, self.bidi_local);
        num(&mut v, 0x06, self.bidi_remote);
        num(&mut v, 0x07, self.uni);
        num(&mut v, 0x08, self.max_bidi);
        num(&mut v, 0x09, self.max_uni);
        if self.no_migration {
            put_var(&mut v, 0x0c);
            put_var(&mut v, 0);                   // disable_active_migration (a client: it doesn't move)
        }
        num(&mut v, 0x0e, 4);                     // active_connection_id_limit
        let mut bytes = |v: &mut Vec<u8>, id: u64, b: &[u8]| { put_var(v, id); put_var(v, b.len() as u64); v.extend_from_slice(b); };
        if let Some(c) = &self.odcid { bytes(&mut v, 0x00, c); }
        if let Some(c) = &self.iscid { bytes(&mut v, 0x0f, c); }
        if let Some(c) = &self.retry_scid { bytes(&mut v, 0x10, c); }
        v
    }
    fn decode(b: &[u8]) -> R<Params> {
        let mut p = Params { max_udp: 65527, ack_exp: 3, max_ack_delay: 25, cid_limit: 2, ..Default::default() };
        let mut r = Rd::new(b);
        while r.left() > 0 {
            let id = r.var()?;
            let body = r.var_bytes()?;
            let n = || -> R<u64> { let mut x = Rd::new(body); x.var() };
            match id {
                0x00 => p.odcid = Some(body.to_vec()),
                0x01 => p.idle_ms = n()?,
                0x03 => p.max_udp = n()?,
                0x04 => p.max_data = n()?,
                0x05 => p.bidi_local = n()?,
                0x06 => p.bidi_remote = n()?,
                0x07 => p.uni = n()?,
                0x08 => p.max_bidi = n()?,
                0x09 => p.max_uni = n()?,
                0x0a => p.ack_exp = n()?.min(20),
                0x0b => p.max_ack_delay = n()?.min(1 << 14),
                0x0c => p.no_migration = true,
                0x0e => p.cid_limit = n()?.min(8),
                0x0f => p.iscid = Some(body.to_vec()),
                0x10 => p.retry_scid = Some(body.to_vec()),
                _ => {}
            }
        }
        Ok(p)
    }
}

// ---------------------------------------------------------------- the TLS handshake inside QUIC

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Level { Initial = 0, Handshake = 1, App = 2 }

enum TlsEvent { Send(Level, Vec<u8>), Keys(Level, Suite, Vec<u8>, Vec<u8>), EarlyKeys(Suite, Vec<u8>), Done }

/// A session ticket a server gave: resuming with it skips the certificate and allows 0-RTT.
#[derive(Clone)]
struct Resume { ticket: Vec<u8>, psk: Vec<u8>, suite: Suite, issued: Instant, lifetime: u32, age_add: u32, alpn: String, early: bool, params: Params }

/// Which connections a ticket is for: the server, and the rules by which it was checked.
type TicketKey = (String, TrustKey);
type Tickets = std::sync::Mutex<std::collections::HashMap<TicketKey, Vec<Resume>>>;

fn tickets() -> &'static Tickets {
    static T: std::sync::OnceLock<Tickets> = std::sync::OnceLock::new();
    T.get_or_init(Default::default)
}

/// A fresh ticket for this server (each ticket is used once).
fn take_ticket(key: &TicketKey, alpn: &[String]) -> Option<Resume> {
    let mut t = tickets().lock().unwrap();
    let list = t.get_mut(key)?;
    list.retain(|r| r.issued.elapsed() < Duration::from_secs(r.lifetime.min(7 * 86400) as u64));
    let i = list.iter().position(|r| alpn.contains(&r.alpn))?;
    Some(list.remove(i))
}

const TICKET_LIFETIME: u32 = 86400;

/// A server's signing key.
pub enum SignKey { Rsa(crate::stdpk::RsaPriv), Ec(crate::stdpk::EcPriv) }

impl SignKey {
    pub fn from_pem(pem: &str) -> R<SignKey> {
        match crate::stdpk::parse_private(pem)? {
            crate::stdpk::AnyPriv::Rsa(k) => Ok(SignKey::Rsa(k)),
            crate::stdpk::AnyPriv::Ec(k) => Ok(SignKey::Ec(k)),
        }
    }
    fn scheme(&self) -> u16 {
        match self {
            SignKey::Rsa(_) => 0x0804,
            SignKey::Ec(k) => match k.curve() { crate::stdpk::CurveId::P256 => 0x0403, crate::stdpk::CurveId::P384 => 0x0503, _ => 0x0603 },
        }
    }
    pub(crate) fn sign(&self, content: &[u8]) -> Vec<u8> {
        match self { SignKey::Rsa(k) => k.sign_pss(content), SignKey::Ec(k) => k.sign_der(content) }
    }
}

/// What a server needs for TLS: its certificate chain (leaf first, DER) and key.
/// `ticket_key` seals the session tickets this server hands out (they stay valid while it runs).
pub struct ServerIdentity { pub chain: Vec<Vec<u8>>, pub key: SignKey, pub ticket_key: [u8; 16] }

impl ServerIdentity {
    /// From a .p12 / .pfx file (as `TlsCertificate.fromPkcs12` takes it).
    pub fn from_pkcs12(data: &[u8], password: &str) -> R<ServerIdentity> {
        let (chain, key) = crate::stdpkcs12::parse(data, password)?;
        let key = match crate::stdpk::parse_pkcs8(&key)? {
            crate::stdpk::AnyPriv::Rsa(k) => SignKey::Rsa(k),
            crate::stdpk::AnyPriv::Ec(k) => SignKey::Ec(k),
        };
        Ok(ServerIdentity { chain, key, ticket_key: random_bytes(16).try_into().unwrap() })
    }

    pub fn from_pem(chain_pem: &str, key_pem: &str) -> R<ServerIdentity> {
        let chain = crate::stdtls::pem_blocks(chain_pem, "CERTIFICATE");
        if chain.is_empty() { return Err("the certificate PEM has no CERTIFICATE block".into()); }
        Ok(ServerIdentity { chain, key: SignKey::from_pem(key_pem)?, ticket_key: random_bytes(16).try_into().unwrap() })
    }
}

/// Handshake messages arrive in pieces; this gives back whole ones.
#[derive(Default)]
struct MsgBuf(Vec<u8>);

impl MsgBuf {
    fn next(&mut self) -> R<Option<Vec<u8>>> {
        if self.0.len() < 4 { return Ok(None); }
        let len = u24be(&self.0, 1)?;
        if len > 1 << 16 { return Err("a TLS handshake message is too large".into()); }
        if self.0.len() < 4 + len { return Ok(None); }
        Ok(Some(self.0.drain(..4 + len).collect()))
    }
}

/// Handshake data at any but the level whose turn it is means that messages are out of order, or
/// that one goes on after new keys.
fn in_place(level: Level, now: Level, left: &MsgBuf) -> R<()> {
    if level == now || left.0.is_empty() { return Ok(()); }
    Err(format!("TLS handshake data came at the wrong time (level {:?}, not {:?})", level, now))
}

struct TlsClient {
    name: String, opts: ClientOptions, verify: crate::stdtls13::Verifier, share: Share, ch: Vec<u8>, params: Vec<u8>,
    transcript: Vec<u8>, suite: Option<Suite>, hs_secret: Vec<u8>, c_hs: Vec<u8>, s_hs: Vec<u8>,
    order: order::Order, alpn: Option<String>, peer_params: Option<Params>, bufs: [MsgBuf; 3],
    resume: Option<Resume>, cache_key: Option<TicketKey>, early_secret: Vec<u8>, psk_accepted: bool, early_accepted: bool, res_master: Vec<u8>,
}

impl TlsClient {
    /// The ClientHello, and with a session ticket that allows it, the 0-RTT secret.
    fn new(name: &str, opts: ClientOptions, verify: crate::stdtls13::Verifier, params: Vec<u8>, cache_key: Option<String>)
           -> (TlsClient, Vec<u8>, Option<(Suite, Vec<u8>, Params)>) {
        let share = Share::new(0x001d);
        // a resumed connection shows no certificate, so an unchecked one must never leave a ticket
        let cache_key = cache_key.filter(|_| !opts.insecure).map(|server| (server, opts.trust_key()));
        let resume = cache_key.as_ref().and_then(|k| take_ticket(k, &opts.alpn));
        let (ch, early_secret, early) = TlsClient::hello(name, &opts.alpn, &share, &params, resume.as_ref());
        let c = TlsClient { name: name.to_string(), opts, verify, share, ch: ch.clone(), params, transcript: ch.clone(), suite: None,
                            hs_secret: vec![], c_hs: vec![], s_hs: vec![], order: order::Order::new(), alpn: None, peer_params: None,
                            bufs: Default::default(), resume: resume.clone(), cache_key, early_secret,
                            psk_accepted: false, early_accepted: false, res_master: vec![] };
        let early = early.map(|(s, k)| (s, k, resume.unwrap().params));
        (c, ch, early)
    }

    /// A ClientHello, offering a ticket (pre_shared_key, last, with its binder) when there is one.
    fn hello(name: &str, alpn: &[String], share: &Share, params: &[u8], resume: Option<&Resume>)
             -> (Vec<u8>, Vec<u8>, Option<(Suite, Vec<u8>)>) {
        let mut extra = Vec::new();
        ext(&mut extra, 0x39, params);
        let Some(r) = resume else { return (client_hello(name, alpn, share, &[], None, &extra), vec![], None) };
        if r.early { ext(&mut extra, 42, &[]); }
        let hl = r.suite.hash_len();
        let age = (r.issued.elapsed().as_millis() as u32).wrapping_add(r.age_add);
        let mut ids = Vec::new();
        put16(&mut ids, r.ticket.len());
        ids.extend_from_slice(&r.ticket);
        ids.extend_from_slice(&age.to_be_bytes());
        let mut body = Vec::new();
        put16(&mut body, ids.len());
        body.extend_from_slice(&ids);
        put16(&mut body, hl + 1);
        body.push(hl as u8);
        body.extend(std::iter::repeat(0u8).take(hl));
        ext(&mut extra, 41, &body);
        let mut ch = client_hello(name, alpn, share, &[], None, &extra);
        let es = r.suite.extract(&[], &r.psk);
        let bk = r.suite.derive(&es, "res binder", b"");
        let fk = r.suite.expand_label(&bk, "finished", b"", hl);
        let n = ch.len();
        let binder = r.suite.hmac(&fk, &r.suite.hash(&ch[..n - (2 + 1 + hl)]));
        ch[n - hl..].copy_from_slice(&binder);
        let early = if r.early { Some((r.suite, r.suite.derive(&es, "c e traffic", &ch))) } else { None };
        (ch, es, early)
    }

    /// The level at which the server's next message has to come.
    fn level(&self) -> Level { if self.order.is_over() { Level::App } else if self.suite.is_some() { Level::Handshake } else { Level::Initial } }

    /// Takes handshake data. After an error it takes nothing any more.
    fn feed(&mut self, level: Level, data: &[u8]) -> R<Vec<TlsEvent>> {
        let r = self.take(level, data);
        if r.is_err() { self.order.fail(); }
        r
    }

    fn take(&mut self, level: Level, data: &[u8]) -> R<Vec<TlsEvent>> {
        let mut out = Vec::new();
        self.bufs[level as usize].0.extend_from_slice(data);
        while level == self.level() {
            let Some(msg) = self.bufs[level as usize].next()? else { break };
            self.message(level, msg, &mut out)?;
        }
        in_place(level, self.level(), &self.bufs[level as usize])?;
        Ok(out)
    }

    fn message(&mut self, level: Level, msg: Vec<u8>, out: &mut Vec<TlsEvent>) -> R<()> {
        let body = &msg[4..];
        match (level, msg[0]) {
            (Level::Initial, 2) => {
                let sh = parse_server_hello(body)?;
                if !sh.version13 { return Err("the server doesn't speak TLS 1.3".into()); }
                let suite = Suite::from(sh.suite).ok_or("the server chose an unknown TLS cipher suite")?;
                if sh.hrr {
                    let g = sh.share.as_ref().map(|s| s.0).ok_or("the server's retry request has no group")?;
                    if g != 0x0017 && g != 0x001d { return Err("the server wants a key exchange group Nova doesn't have".into()); }
                    self.order.retry(suite, self.share.group(), g)?;
                    self.share = Share::new(g);
                    self.resume = None;                 // retried hellos don't offer the ticket (no 0-RTT)
                    let mut t = vec![254u8, 0, 0, suite.hash_len() as u8];
                    t.extend_from_slice(&suite.hash(&self.transcript));
                    t.extend_from_slice(&msg);
                    let mut extra = Vec::new();
                    ext(&mut extra, 0x39, &self.params);
                    let ch2 = client_hello(&self.name, &self.opts.alpn, &self.share, &[], sh.cookie.as_deref(), &extra);
                    t.extend_from_slice(&ch2);
                    self.transcript = t;
                    out.push(TlsEvent::Send(Level::Initial, ch2));
                    return Ok(());
                }
                self.order.hello(suite, sh.psk)?;
                self.transcript.extend_from_slice(&msg);
                let (group, peer) = sh.share.ok_or("the server sent no key share")?;
                if group != self.share.group() { return Err("the server answered with a key share Nova didn't offer".into()); }
                let ecdhe = self.share.shared(&peer)?;
                let early = if sh.psk {
                    // the server took the ticket: no certificate this time
                    let r = self.resume.as_ref().ok_or("the server accepted a ticket Nova didn't offer")?;
                    if r.suite.hash_len() != suite.hash_len() { return Err("the server resumed with a different hash".into()); }
                    self.psk_accepted = true;
                    self.early_secret.clone()
                } else {
                    suite.extract(&[], &vec![0u8; suite.hash_len()])
                };
                let derived = suite.derive(&early, "derived", b"");
                self.hs_secret = suite.extract(&derived, &ecdhe);
                self.c_hs = suite.derive(&self.hs_secret, "c hs traffic", &self.transcript);
                self.s_hs = suite.derive(&self.hs_secret, "s hs traffic", &self.transcript);
                self.suite = Some(suite);
                out.push(TlsEvent::Keys(Level::Handshake, suite, self.s_hs.clone(), self.c_hs.clone()));
            }
            (Level::Handshake, 8) => {                                       // EncryptedExtensions
                self.order.extensions()?;
                let end = 2 + u16be(body, 0)?;
                let mut p = 2;
                while p + 4 <= end {
                    let (id, l) = (u16be(body, p)?, u16be(body, p + 2)?);
                    let e = body.get(p + 4..p + 4 + l).ok_or("a TLS extension was cut short")?;
                    if id == 16 {
                        let n = *e.get(2).ok_or("bad ALPN")? as usize;
                        self.alpn = Some(String::from_utf8_lossy(e.get(3..3 + n).ok_or("bad ALPN")?).into_owned());
                    }
                    if id == 0x39 { self.peer_params = Some(Params::decode(e)?); }
                    if id == 42 {
                        if !self.psk_accepted || !self.resume.as_ref().is_some_and(|r| r.early) {
                            return Err("the server accepted early data Nova didn't send".into());
                        }
                        self.early_accepted = true;
                    }
                    p += 4 + l;
                }
                self.transcript.extend_from_slice(&msg);
            }
            (Level::Handshake, 13) => return Err("the server asks for a client certificate, which Nova's HTTP/3 doesn't send".into()),
            (Level::Handshake, 11) => { self.order.certificate(body)?; self.transcript.extend_from_slice(&msg); }
            (Level::Handshake, 15) => {
                let suite = self.suite.ok_or("TLS messages out of order")?;
                let check = order::Check { name: &self.name, opts: &self.opts, verify: self.verify };
                self.order.signature(body, suite, &self.transcript, check).map_err(|e| if e == crate::stdtls13::FALLBACK {
                    "the server's certificate uses a key type Nova's TLS 1.3 doesn't support".to_string() } else { e })?;
                self.transcript.extend_from_slice(&msg);
            }
            (Level::Handshake, 20) => {
                let suite = self.suite.ok_or("TLS messages out of order")?;
                self.order.finished(body, suite, &self.s_hs, &self.transcript)?;
                self.transcript.extend_from_slice(&msg);
                let derived2 = suite.derive(&self.hs_secret, "derived", b"");
                let master = suite.extract(&derived2, &vec![0u8; suite.hash_len()]);
                let c_ap = suite.derive(&master, "c ap traffic", &self.transcript);
                let s_ap = suite.derive(&master, "s ap traffic", &self.transcript);
                let fk = suite.expand_label(&self.c_hs, "finished", b"", suite.hash_len());
                let fin = handshake(20, &suite.hmac(&fk, &suite.hash(&self.transcript)));
                match &self.alpn {
                    Some(a) if self.opts.alpn.contains(a) => {}
                    Some(_) => return Err("the server chose an ALPN protocol Nova didn't offer".into()),
                    None => return Err("the server didn't agree to HTTP/3 (no ALPN)".into()),
                }
                if self.peer_params.is_none() { return Err("the server sent no QUIC transport parameters".into()); }
                let mut t2 = self.transcript.clone();
                t2.extend_from_slice(&fin);
                self.res_master = suite.derive(&master, "res master", &t2);
                out.push(TlsEvent::Send(Level::Handshake, fin));
                out.push(TlsEvent::Keys(Level::App, suite, s_ap, c_ap));
                out.push(TlsEvent::Done);
            }
            (Level::App, 4) => self.new_ticket(body)?,
            (_, k) => return Err(format!("unexpected TLS handshake message {} in QUIC", k)),
        }
        Ok(())
    }
}

impl TlsClient {
    /// NewSessionTicket: keep it for the next connection to this server.
    fn new_ticket(&mut self, b: &[u8]) -> R<()> {
        let (Some(key), Some(suite), Some(alpn), Some(params)) = (self.cache_key.clone(), self.suite, self.alpn.clone(), self.peer_params.clone())
            else { return Ok(()) };
        let lifetime = u32::from_be_bytes(b.get(..4).ok_or("bad ticket")?.try_into().unwrap());
        let age_add = u32::from_be_bytes(b.get(4..8).ok_or("bad ticket")?.try_into().unwrap());
        let nl = *b.get(8).ok_or("bad ticket")? as usize;
        let nonce = b.get(9..9 + nl).ok_or("bad ticket")?;
        let mut p = 9 + nl;
        let tl = u16be(b, p)?;
        let ticket = b.get(p + 2..p + 2 + tl).ok_or("bad ticket")?.to_vec();
        p += 2 + tl;
        let end = p + 2 + u16be(b, p)?;
        p += 2;
        let mut early = false;
        while p + 4 <= end {
            let (id, l) = (u16be(b, p)?, u16be(b, p + 2)?);
            if id == 42 && l == 4 { early = b.get(p + 4..p + 8) == Some(&[0xff, 0xff, 0xff, 0xff][..]); }
            p += 4 + l;
        }
        if lifetime == 0 || ticket.is_empty() { return Ok(()); }
        let psk = suite.expand_label(&self.res_master, "resumption", nonce, suite.hash_len());
        let r = Resume { ticket, psk, suite, issued: Instant::now(), lifetime, age_add, alpn, early, params };
        let mut t = tickets().lock().unwrap();
        let list = t.entry(key).or_default();
        list.push(r);
        if list.len() > 4 { list.remove(0); }
        Ok(())
    }
}

struct TlsServer {
    id: std::sync::Arc<ServerIdentity>, alpn: Vec<String>, params: Params, transcript: Vec<u8>, suite: Option<Suite>,
    c_hs: Vec<u8>, c_ap_pending: Option<Vec<u8>>, peer_params: Option<Params>, alpn_chosen: Option<String>, done: bool, bufs: [MsgBuf; 3],
    master: Vec<u8>, psk: bool, early: bool, failed: bool,
}

impl TlsServer {
    /// The level at which the client's next message has to come. (After its Finished none may.)
    fn level(&self) -> Level { if self.done { Level::App } else if self.suite.is_some() { Level::Handshake } else { Level::Initial } }

    /// Takes handshake data. After an error it takes nothing any more.
    fn feed(&mut self, level: Level, data: &[u8]) -> R<Vec<TlsEvent>> {
        if self.failed { return Err("the TLS handshake has failed already".into()); }
        let r = self.take(level, data);
        self.failed = r.is_err();
        r
    }

    fn take(&mut self, level: Level, data: &[u8]) -> R<Vec<TlsEvent>> {
        let mut out = Vec::new();
        self.bufs[level as usize].0.extend_from_slice(data);
        while level == self.level() {
            let Some(msg) = self.bufs[level as usize].next()? else { break };
            match (level, msg[0]) {
                (Level::Initial, 1) => self.client_hello(msg, &mut out)?,
                (Level::Handshake, 20) => {
                    let suite = self.suite.ok_or("TLS messages out of order")?;
                    let fk = suite.expand_label(&self.c_hs, "finished", b"", suite.hash_len());
                    let want = suite.hmac(&fk, &suite.hash(&self.transcript));
                    if !ct_eq(&want, &msg[4..]) { return Err("the client's TLS Finished message is wrong".into()); }
                    self.done = true;
                    self.transcript.extend_from_slice(&msg);
                    out.push(TlsEvent::Done);
                    out.push(TlsEvent::Send(Level::App, self.ticket(suite)));
                }
                (_, k) => return Err(format!("unexpected TLS handshake message {} from the client", k)),
            }
        }
        in_place(level, self.level(), &self.bufs[level as usize])?;
        Ok(out)
    }

    fn client_hello(&mut self, msg: Vec<u8>, out: &mut Vec<TlsEvent>) -> R<()> {
        if self.suite.is_some() { return Err("a second ClientHello".into()); }
        let b = &msg[4..];
        let mut p = 34;
        let sid_len = *b.get(p).ok_or("bad ClientHello")? as usize;
        let sid = b.get(p + 1..p + 1 + sid_len).ok_or("bad ClientHello")?.to_vec();
        p += 1 + sid_len;
        let n = u16be(b, p)?;
        let suites: Vec<u16> = b.get(p + 2..p + 2 + n).ok_or("bad ClientHello")?.chunks_exact(2).map(|c| ((c[0] as u16) << 8) | c[1] as u16).collect();
        p += 2 + n;
        p += 1 + *b.get(p).ok_or("bad ClientHello")? as usize;          // compression methods
        let end = p + 2 + u16be(b, p)?;
        p += 2;
        let (mut shares, mut alpn, mut v13, mut sigs, mut params) = (Vec::new(), Vec::new(), false, Vec::new(), None);
        let (mut psk_ext, mut early_offered, mut psk_dhe) = (None, false, false);
        while p + 4 <= end {
            let (id, l) = (u16be(b, p)?, u16be(b, p + 2)?);
            let e = b.get(p + 4..p + 4 + l).ok_or("bad ClientHello")?;
            match id {
                43 => v13 = e.get(1..).unwrap_or(&[]).chunks(2).any(|c| c == [3, 4]),
                51 => {
                    let mut q = 2;
                    while q + 4 <= e.len() {
                        let (g, kl) = (u16be(e, q)? as u16, u16be(e, q + 2)?);
                        shares.push((g, e.get(q + 4..q + 4 + kl).ok_or("bad key share")?.to_vec()));
                        q += 4 + kl;
                    }
                }
                16 => {
                    let mut q = 2;
                    while q < e.len() {
                        let n = e[q] as usize;
                        alpn.push(String::from_utf8_lossy(e.get(q + 1..q + 1 + n).ok_or("bad ALPN")?).into_owned());
                        q += 1 + n;
                    }
                }
                13 => sigs = e.get(2..).unwrap_or(&[]).chunks(2).filter(|c| c.len() == 2).map(|c| ((c[0] as u16) << 8) | c[1] as u16).collect(),
                0x39 => params = Some(Params::decode(e)?),
                41 => psk_ext = Some(e.to_vec()),
                42 => early_offered = true,
                45 => psk_dhe = e.get(1..).unwrap_or(&[]).contains(&1),
                _ => {}
            }
            p += 4 + l;
        }
        if !v13 { return Err("the client doesn't offer TLS 1.3".into()); }
        self.peer_params = Some(params.ok_or("the client sent no QUIC transport parameters")?);
        let chosen = alpn.iter().find(|a| self.alpn.contains(a)).cloned().ok_or("the client doesn't offer HTTP/3 (ALPN h3)")?;
        let scheme = self.id.key.scheme();
        if !sigs.contains(&scheme) { return Err("the client doesn't accept this server's signature algorithm".into()); }
        // a ticket from this server (pre_shared_key, which must come last): resume, maybe with 0-RTT
        let resumed = match (&psk_ext, psk_dhe) { (Some(e), true) => self.check_ticket(e, &msg, &suites, &chosen), _ => None };
        let suite = match &resumed {
            Some((s, _, _)) => *s,
            None => [0x1301u16, 0x1303, 0x1302].iter().find(|s| suites.contains(s)).and_then(|&s| Suite::from(s))
                .ok_or("the client offers no TLS 1.3 cipher suite Nova has")?,
        };
        let (group, peer) = shares.iter().find(|s| s.0 == 0x001d).or_else(|| shares.iter().find(|s| s.0 == 0x0017)).cloned()
            .ok_or("the client offers no X25519 or P-256 key share")?;
        let share = Share::new(group);
        let ecdhe = share.shared(&peer)?;
        self.transcript.extend_from_slice(&msg);
        // ServerHello
        let mut sh = vec![3u8, 3];
        sh.extend_from_slice(&random_bytes(32));
        sh.push(sid.len() as u8);
        sh.extend_from_slice(&sid);
        put16(&mut sh, match suite { Suite::Aes128 => 0x1301, Suite::Aes256 => 0x1302, Suite::Chacha => 0x1303 });
        sh.push(0);
        let mut e = Vec::new();
        ext(&mut e, 43, &[3, 4]);
        if resumed.is_some() { ext(&mut e, 41, &[0, 0]); }
        let pk = share.public();
        let mut ks = Vec::new();
        put16(&mut ks, group as usize);
        put16(&mut ks, pk.len());
        ks.extend_from_slice(&pk);
        ext(&mut e, 51, &ks);
        put16(&mut sh, e.len());
        sh.extend_from_slice(&e);
        let sh = handshake(2, &sh);
        self.transcript.extend_from_slice(&sh);
        out.push(TlsEvent::Send(Level::Initial, sh));
        let early = match &resumed {
            Some((_, es, early_ok)) => {
                self.psk = true;
                if *early_ok && early_offered {
                    self.early = true;
                    // 0-RTT keys come from the ClientHello alone
                    out.push(TlsEvent::EarlyKeys(suite, suite.derive(es, "c e traffic", &msg)));
                }
                es.clone()
            }
            None => suite.extract(&[], &vec![0u8; suite.hash_len()]),
        };
        let derived = suite.derive(&early, "derived", b"");
        let hs_secret = suite.extract(&derived, &ecdhe);
        let c_hs = suite.derive(&hs_secret, "c hs traffic", &self.transcript);
        let s_hs = suite.derive(&hs_secret, "s hs traffic", &self.transcript);
        out.push(TlsEvent::Keys(Level::Handshake, suite, c_hs.clone(), s_hs.clone()));
        // EncryptedExtensions, Certificate, CertificateVerify, Finished
        let mut ee = Vec::new();
        let mut a = vec![0u8, (chosen.len() + 1) as u8, chosen.len() as u8];
        a.extend_from_slice(chosen.as_bytes());
        ext(&mut ee, 16, &a);
        ext(&mut ee, 0x39, &self.params.encode());
        if self.early { ext(&mut ee, 42, &[]); }
        let mut eeb = Vec::new();
        put16(&mut eeb, ee.len());
        eeb.extend_from_slice(&ee);
        let mut flight = handshake(8, &eeb);
        if self.psk {
            self.transcript.extend_from_slice(&flight);
        } else {
        let mut list = Vec::new();
        for c in &self.id.chain {
            put24(&mut list, c.len());
            list.extend_from_slice(c);
            put16(&mut list, 0);
        }
        let mut cb = vec![0u8];
        put24(&mut cb, list.len());
        cb.extend_from_slice(&list);
        flight.extend_from_slice(&handshake(11, &cb));
        self.transcript.extend_from_slice(&flight);
        let mut content = vec![0x20u8; 64];
        content.extend_from_slice(b"TLS 1.3, server CertificateVerify\0");
        content.extend_from_slice(&suite.hash(&self.transcript));
        let sig = self.id.key.sign(&content);
        let mut cv = Vec::new();
        put16(&mut cv, scheme as usize);
        put16(&mut cv, sig.len());
        cv.extend_from_slice(&sig);
        let cv = handshake(15, &cv);
        self.transcript.extend_from_slice(&cv);
        flight.extend_from_slice(&cv);
        }
        let fk = suite.expand_label(&s_hs, "finished", b"", suite.hash_len());
        let fin = handshake(20, &suite.hmac(&fk, &suite.hash(&self.transcript)));
        self.transcript.extend_from_slice(&fin);
        flight.extend_from_slice(&fin);
        out.push(TlsEvent::Send(Level::Handshake, flight));
        let derived2 = suite.derive(&hs_secret, "derived", b"");
        let master = suite.extract(&derived2, &vec![0u8; suite.hash_len()]);
        let c_ap = suite.derive(&master, "c ap traffic", &self.transcript);
        let s_ap = suite.derive(&master, "s ap traffic", &self.transcript);
        out.push(TlsEvent::Keys(Level::App, suite, c_ap, s_ap));
        self.master = master;
        self.c_hs = c_hs;
        self.suite = Some(suite);
        self.alpn_chosen = Some(chosen);
        Ok(())
    }
}

impl TlsServer {
    /// A NewSessionTicket. The ticket is the resumption secret, sealed with the server's key.
    fn ticket(&self, suite: Suite) -> Vec<u8> {
        let res_master = suite.derive(&self.master, "res master", &self.transcript);
        let nonce = random_bytes(8);
        let psk = suite.expand_label(&res_master, "resumption", &nonce, suite.hash_len());
        let age_add = u32::from_be_bytes(random_bytes(4).try_into().unwrap());
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_secs();
        let alpn = self.alpn_chosen.clone().unwrap_or_default();
        let mut plain = vec![1u8];
        put16(&mut plain, match suite { Suite::Aes128 => 0x1301, Suite::Aes256 => 0x1302, Suite::Chacha => 0x1303 });
        plain.extend_from_slice(&now.to_be_bytes());
        plain.extend_from_slice(&age_add.to_be_bytes());
        plain.push(alpn.len() as u8);
        plain.extend_from_slice(alpn.as_bytes());
        plain.push(psk.len() as u8);
        plain.extend_from_slice(&psk);
        let n12: [u8; 12] = random_bytes(12).try_into().unwrap();
        let mut ticket = n12.to_vec();
        ticket.extend(gcm_seal(&Aes::new(&self.id.ticket_key).unwrap(), &n12, &plain, b"nova quic ticket"));
        let mut b = TICKET_LIFETIME.to_be_bytes().to_vec();
        b.extend_from_slice(&age_add.to_be_bytes());
        b.push(nonce.len() as u8);
        b.extend_from_slice(&nonce);
        put16(&mut b, ticket.len());
        b.extend_from_slice(&ticket);
        let mut e = Vec::new();
        ext(&mut e, 42, &[0xff, 0xff, 0xff, 0xff]);        // QUIC: 0-RTT allowed (no byte limit)
        put16(&mut b, e.len());
        b.extend_from_slice(&e);
        handshake(4, &b)
    }

    /// The client's pre_shared_key extension: (suite, early secret, 0-RTT allowed) when its first
    /// ticket is ours, unexpired, and its binder proves the client knows the secret.
    fn check_ticket(&self, e: &[u8], ch: &[u8], suites: &[u16], alpn: &str) -> Option<(Suite, Vec<u8>, bool)> {
        let il = u16be(e, 0).ok()?;
        let ids = e.get(2..2 + il)?;
        let tl = u16be(ids, 0).ok()?;
        let ticket = ids.get(2..2 + tl)?;
        let obf_age = u32::from_be_bytes(ids.get(2 + tl..6 + tl)?.try_into().ok()?);
        let binders = e.get(2 + il..)?;
        let bl = u16be(binders, 0).ok()?;
        if binders.len() != 2 + bl { return None; }
        let b0l = *binders.get(2)? as usize;
        let binder = binders.get(3..3 + b0l)?;
        if ticket.len() < 12 + 16 { return None; }
        let n12: [u8; 12] = ticket[..12].try_into().ok()?;
        let plain = gcm_open(&Aes::new(&self.id.ticket_key).unwrap(), &n12, &ticket[12..], b"nova quic ticket")?;
        let mut r = Rd::new(&plain);
        if r.u8().ok()? != 1 { return None; }
        let sid = u16::from_be_bytes(r.bytes(2).ok()?.try_into().ok()?);
        let issued = u64::from_be_bytes(r.bytes(8).ok()?.try_into().ok()?);
        let age_add = u32::from_be_bytes(r.bytes(4).ok()?.try_into().ok()?);
        let al = r.u8().ok()? as usize;
        let talpn = r.bytes(al).ok()?.to_vec();
        let pl = r.u8().ok()? as usize;
        let psk = r.bytes(pl).ok()?.to_vec();
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_secs();
        if now < issued || now - issued > TICKET_LIFETIME as u64 || !suites.contains(&sid) { return None; }
        let suite = Suite::from(sid)?;
        let hl = suite.hash_len();
        let es = suite.extract(&[], &psk);
        let bk = suite.derive(&es, "res binder", b"");
        let fk = suite.expand_label(&bk, "finished", b"", hl);
        let want = suite.hmac(&fk, &suite.hash(&ch[..ch.len() - binders.len()]));
        if !ct_eq(&want, binder) { return None; }
        // 0-RTT only for the same protocol, and when the client's clock agrees (a replay comes late)
        let client_age = obf_age.wrapping_sub(age_add) as u64;
        let real_age = (now - issued) * 1000;
        let early = talpn == alpn.as_bytes() && client_age.abs_diff(real_age) < 10_000;
        Some((suite, es, early))
    }
}

enum Tls { Client(Box<TlsClient>), Server(Box<TlsServer>) }

// ---------------------------------------------------------------- stream buffers

/// Data received at arbitrary offsets, read in order.
#[derive(Default)]
pub struct RecvBuf { chunks: BTreeMap<u64, Vec<u8>>, pub off: u64, pub fin: Option<u64>, pub highest: u64 }

impl RecvBuf {
    fn insert(&mut self, off: u64, data: &[u8], fin: bool) -> R<()> {
        let end = off + data.len() as u64;
        if let Some(f) = self.fin { if end > f || (fin && end != f) { return Err("a peer changed the final size of a stream".into()); } }
        if fin { self.fin = Some(end); }
        self.highest = self.highest.max(end);
        if end <= self.off || data.is_empty() { return Ok(()); }
        let (off, data) = if off < self.off { (self.off, &data[(self.off - off) as usize..]) } else { (off, data) };
        match self.chunks.get(&off) {
            Some(c) if c.len() >= data.len() => {}
            _ => { self.chunks.insert(off, data.to_vec()); }
        }
        Ok(())
    }
    /// The data that is now contiguous from the read offset.
    fn take(&mut self) -> Vec<u8> {
        let mut out = Vec::new();
        while let Some((&o, _)) = self.chunks.iter().next() {
            if o > self.off { break; }
            let c = self.chunks.remove(&o).unwrap();
            let skip = (self.off - o) as usize;
            if skip < c.len() {
                out.extend_from_slice(&c[skip..]);
                self.off += (c.len() - skip) as u64;
            }
        }
        out
    }
    pub fn finished(&self) -> bool { self.fin == Some(self.off) }
}

/// Data to send: kept until acknowledged, with lost ranges sent again first.
#[derive(Default)]
pub struct SendBuf { buf: VecDeque<u8>, base: u64, sent: u64, pub fin: bool, fin_sent: bool, fin_acked: bool, lost: Ranges, acked: Ranges }

impl SendBuf {
    fn write(&mut self, data: &[u8]) { self.buf.extend(data.iter()); }
    fn end(&self) -> u64 { self.base + self.buf.len() as u64 }
    fn has_data(&self) -> bool { !self.lost.0.is_empty() || self.sent < self.end() || (self.fin && !self.fin_sent) }
    fn slice(&self, s: u64, e: u64) -> Vec<u8> { self.buf.range((s - self.base) as usize..(e - self.base) as usize).copied().collect() }
    /// The next piece to send: (offset, data, fin). `new_limit` caps how far new data may go (flow control).
    fn next(&mut self, max: usize, new_limit: u64) -> Option<(u64, Vec<u8>, bool)> {
        if let Some(&(s, e)) = self.lost.0.first() {
            let e2 = e.min(s + max as u64);
            self.lost.0[0].0 = e2;
            if self.lost.0[0].0 >= self.lost.0[0].1 { self.lost.0.remove(0); }
            let s = s.max(self.base);
            if s >= e2 { return self.next(max, new_limit); }
            let fin = self.fin && e2 == self.end();
            return Some((s, self.slice(s, e2), fin));
        }
        let end = self.end().min(new_limit).min(self.sent + max as u64);
        if end > self.sent || (self.fin && !self.fin_sent && end == self.end()) {
            let s = self.sent;
            self.sent = end;
            let fin = self.fin && end == self.end();
            if fin { self.fin_sent = true; }
            if end == s && !fin { return None; }
            return Some((s, self.slice(s, end), fin));
        }
        None
    }
    fn on_ack(&mut self, off: u64, len: u64, fin: bool) {
        if fin { self.fin_acked = true; }
        self.acked.insert(off, off + len);
        let upto = self.acked.contiguous_from(self.base);
        if upto > self.base {
            let n = (upto - self.base) as usize;
            self.buf.drain(..n);
            self.base = upto;
            self.acked.remove_below(upto);
            self.lost.remove_below(upto);
        }
    }
    fn on_lost(&mut self, off: u64, len: u64, fin: bool) {
        if fin && !self.fin_acked { self.fin_sent = false; if len == 0 && self.sent >= self.end() { self.sent = self.end(); } }
        let (s, e) = (off.max(self.base), off + len);
        if s < e && !self.acked.covers(s, e) { self.lost.insert(s, e); }
    }
    pub fn all_acked(&self) -> bool { self.buf.is_empty() && (!self.fin || self.fin_acked) }
}

pub struct Stream {
    pub send: SendBuf, pub recv: RecvBuf, max_send: u64, max_recv: u64, window: u64, send_msd: bool,
    pub reset: Option<u64>, pub stopped: Option<u64>, discard: Option<u64>, send_stop: bool,
}

// ---------------------------------------------------------------- the connection

#[derive(Clone)]
enum Fr { Crypto(u64, u64), Stream(u64, u64, u64, bool), MaxData, MaxStreamData(u64), MaxStreams(bool), HandshakeDone, Ping, StopSending(u64), PathChallenge, NewCid(usize) }

struct Sent { time: Instant, size: usize, eliciting: bool, frames: Vec<Fr> }

#[derive(Default)]
struct Space {
    rx: Option<PKeys>, tx: Option<PKeys>, next_pn: u64, largest_rx: Option<u64>, rx_pns: Ranges, ack_needed: bool,
    sent: BTreeMap<u64, Sent>, largest_acked: Option<u64>, crypto_tx: SendBuf, crypto_rx: RecvBuf,
    loss_time: Option<Instant>, last_eliciting: Option<Instant>, discarded: bool, probe: bool,
}

#[derive(PartialEq, Clone, Copy, Debug)]
pub enum State { Handshake, Open, Closing, Closed }

pub struct Conn {
    pub server: bool, pub dcid: Vec<u8>, pub scid: Vec<u8>, pub odcid: Vec<u8>, token: Vec<u8>, retried: bool, got_peer_cid: bool,
    spaces: [Space; 3], tls: Tls, pub state: State, confirmed: bool, send_hs_done: bool,
    pub streams: BTreeMap<u64, Stream>, next_bidi: u64, next_uni: u64, peer_bidi: u64, peer_uni: u64,
    our_bidi: u64, our_uni: u64, opened_by_peer: [u64; 2], send_max_streams: [bool; 2],
    peer: Params, ours: Params, max_send_data: u64, sent_data: u64, max_recv_data: u64, recv_data: u64, read_data: u64, send_md: bool,
    cwnd: usize, in_flight: usize, ssthresh: usize, recovery_start: Option<Instant>,
    rtt: Duration, srtt: Duration, rttvar: Duration, min_rtt: Duration, has_rtt: bool, pto_count: u32,
    handshake_until: Option<Instant>,        // a server's patience with a client, whatever it sends
    last_rx: Instant, closing_until: Option<Instant>, close_frame: Option<Vec<u8>>, close_sent: bool, rx_closing: u32, pub error: Option<String>,
    rx_bytes: usize, tx_bytes: usize, validated: bool, pub new_streams: VecDeque<u64>, key_phase: bool, next_rx: Option<PKeys>,
    pub alpn: Option<String>, path_response: Option<Vec<u8>>, rr: u64,
    our_cids: Vec<Vec<u8>>, cids_to_route: Vec<Vec<u8>>, cids_issued: bool, path_challenge: Option<[u8; 8]>,
    path_wait: Option<[u8; 8]>, newest: bool, cid_frames: Vec<Vec<u8>>, cid_pending: Vec<usize>,
    zero_tx: Option<PKeys>, zero_rx: Option<PKeys>, zero_sent: bool, in_early: bool, early_streams: std::collections::HashSet<u64>,
}

fn now() -> Instant { Instant::now() }

impl Conn {
    fn base(server: bool, dcid: Vec<u8>, scid: Vec<u8>, tls: Tls, ours: Params) -> Conn {
        Conn {
            server, odcid: dcid.clone(), dcid, scid, token: vec![], retried: false, got_peer_cid: false,
            spaces: Default::default(), tls, state: State::Handshake, confirmed: false, send_hs_done: false,
            streams: BTreeMap::new(), next_bidi: 0, next_uni: 0, peer_bidi: 0, peer_uni: 0,
            our_bidi: ours.max_bidi, our_uni: ours.max_uni, opened_by_peer: [0, 0], send_max_streams: [false, false],
            max_recv_data: ours.max_data, ours, peer: Params::default(), max_send_data: 0, sent_data: 0, recv_data: 0, read_data: 0, send_md: false,
            cwnd: 10 * MAX_DATAGRAM, in_flight: 0, ssthresh: usize::MAX, recovery_start: None,
            rtt: Duration::from_millis(333), srtt: Duration::from_millis(333), rttvar: Duration::from_millis(166),
            min_rtt: Duration::MAX, has_rtt: false, pto_count: 0, handshake_until: server.then(|| now() + crate::stdtls::SERVER_HANDSHAKE), last_rx: now(), closing_until: None, close_frame: None,
            close_sent: false, rx_closing: 0, error: None, rx_bytes: 0, tx_bytes: 0, validated: !server, new_streams: VecDeque::new(),
            key_phase: false, next_rx: None, alpn: None, path_response: None, rr: 0,
            our_cids: vec![], cids_to_route: vec![], cids_issued: false, path_challenge: None, path_wait: None, newest: false,
            cid_frames: vec![], cid_pending: vec![],
            zero_tx: None, zero_rx: None, zero_sent: false, in_early: false, early_streams: Default::default(),
        }
    }

    /// A client connection to `name`, speaking `opts.alpn`. With a `cache_key` (host and port),
    /// session tickets from this server are kept, and the next connection with the same trust
    /// options resumes with one: no certificate exchange, and requests can go out at once (0-RTT).
    /// Connections that don't check the certificate leave and use none.
    pub fn client(name: &str, opts: ClientOptions, verify: crate::stdtls13::Verifier, cache_key: Option<String>) -> Conn {
        let dcid = random_bytes(CID_LEN);
        let scid = random_bytes(CID_LEN);
        let ours = Params::ours(&scid);
        let (tls, ch, early) = TlsClient::new(name, opts, verify, ours.encode(), cache_key);
        let mut c = Conn::base(false, dcid.clone(), scid, Tls::Client(Box::new(tls)), ours);
        c.spaces[0].tx = Some(PKeys::initial(&dcid, false));
        c.spaces[0].rx = Some(PKeys::initial(&dcid, true));
        c.spaces[0].crypto_tx.write(&ch);
        if let Some((suite, secret, mut p)) = early {
            c.zero_tx = Some(PKeys::new(suite, &secret));
            // until the server says otherwise, the limits it gave last time hold (RFC 9000 7.4.1)
            p.odcid = None;
            p.iscid = None;
            p.retry_scid = None;
            c.max_send_data = p.max_data;
            c.peer_bidi = p.max_bidi;
            c.peer_uni = p.max_uni;
            c.peer = p;
        }
        c
    }

    /// Can requests go out now, before the handshake ends (a resumed connection, 0-RTT)?
    pub fn can_send_early(&self) -> bool { self.zero_tx.is_some() && self.state == State::Handshake }
    /// For a client that tried 0-RTT: whether the server took it.
    pub fn early_data(&self) -> Option<bool> {
        match &self.tls { Tls::Client(c) if self.zero_sent => Some(c.early_accepted), _ => None }
    }
    /// Did the handshake resume an earlier session (a ticket)?
    pub fn resumed(&self) -> bool { match &self.tls { Tls::Client(c) => c.psk_accepted, Tls::Server(s) => s.psk } }
    /// Did data for this stream arrive as 0-RTT (and so might be a replay)?
    pub fn stream_was_early(&self, id: u64) -> bool { self.early_streams.contains(&id) }

    /// A server connection for a client's first Initial packet (to `dcid`, from `peer_scid`).
    /// After a Retry, `retry` is (the client's original destination id, the id the Retry gave it):
    /// the client's address is then already proven.
    pub fn server(dcid: &[u8], peer_scid: &[u8], id: std::sync::Arc<ServerIdentity>, alpn: Vec<String>,
                  retry: Option<(Vec<u8>, Vec<u8>)>) -> Conn {
        let scid = match &retry { Some((_, rs)) => rs.clone(), None => random_bytes(CID_LEN) };
        let mut ours = Params::ours(&scid);
        ours.no_migration = false;               // a client may move (NAT rebinding, a new network)
        ours.odcid = Some(retry.as_ref().map_or(dcid.to_vec(), |r| r.0.clone()));
        if retry.is_some() { ours.retry_scid = Some(scid.clone()); }
        let tls = TlsServer { id, alpn, params: ours.clone(), transcript: vec![], suite: None, c_hs: vec![], c_ap_pending: None,
                              peer_params: None, alpn_chosen: None, done: false, bufs: Default::default(),
                              master: vec![], psk: false, early: false, failed: false };
        let mut c = Conn::base(true, peer_scid.to_vec(), scid, Tls::Server(Box::new(tls)), ours);
        c.odcid = dcid.to_vec();
        c.got_peer_cid = true;
        c.validated = retry.is_some();
        c.spaces[0].rx = Some(PKeys::initial(dcid, false));
        c.spaces[0].tx = Some(PKeys::initial(dcid, true));
        c
    }

    pub fn is_validated(&self) -> bool { self.validated }
    pub fn was_retried(&self) -> bool { self.retried }

    /// Connection ids this connection now answers to that the caller doesn't know yet (for routing).
    pub fn take_new_cids(&mut self) -> Vec<Vec<u8>> { std::mem::take(&mut self.cids_to_route) }

    /// The peer's packets now come from a new address: check it (PATH_CHALLENGE) and start the
    /// congestion window again, sending at most three times what arrives until it answers.
    pub fn path_changed(&mut self, received: usize) {
        let token: [u8; 8] = random_bytes(8).try_into().unwrap();
        self.path_challenge = Some(token);
        self.path_wait = Some(token);
        self.rx_bytes = received;
        self.tx_bytes = 0;
        self.cwnd = 10 * MAX_DATAGRAM;
        self.in_flight = 0;
        self.recovery_start = None;
    }

    pub fn is_closed(&self) -> bool { self.state == State::Closed }
    pub fn is_open(&self) -> bool { self.state == State::Open }
    /// The number of the next (1-RTT) packet, and whether the other side has got one from `number` on.
    pub fn next_packet(&self) -> u64 { self.spaces[2].next_pn }
    pub fn has_got(&self, number: u64) -> bool { self.spaces[2].largest_acked.is_some_and(|n| n >= number) }

    // ------------------------------------------------------------ receiving

    /// Handle one UDP datagram (it may hold several coalesced packets). Returns whether it held
    /// the newest 1-RTT packet so far (a server follows the client's address on such packets).
    pub fn recv(&mut self, dgram: &[u8]) -> bool {
        self.newest = false;
        self.recv_inner(dgram);
        self.newest
    }

    fn recv_inner(&mut self, dgram: &[u8]) {
        if self.state == State::Closed { return; }
        self.rx_bytes += dgram.len();
        if self.state == State::Closing {
            // our close may have got lost: say it again, less and less often (RFC 9000, 10.2.1)
            self.rx_closing += 1;
            if self.rx_closing.is_power_of_two() { self.close_sent = false; }
        }
        let mut p = 0;
        while p < dgram.len() {
            match self.recv_packet(&dgram[p..]) {
                Ok(n) => p += n.max(1),
                Err(e) => { if let Some(why) = e.strip_prefix('!') { self.fail(0x0a, why); } break; }
            }
            if self.state == State::Closed { return; }
        }
    }

    /// One packet; returns its length. An error starting with '!' closes the connection. Once it's
    /// closing, a packet can only say that the peer closes too: nothing else in it counts.
    fn recv_packet(&mut self, pkt: &[u8]) -> R<usize> {
        let first = pkt[0];
        let (level, pn_off, end, long);
        let mut early_pkt = false;
        if first & 0x80 != 0 {
            let mut r = Rd::new(pkt);
            r.u8()?;
            let version = u32::from_be_bytes(r.bytes(4)?.try_into().unwrap());
            let dl = r.u8()? as usize;
            let dcid = r.bytes(dl)?.to_vec();
            let sl = r.u8()? as usize;
            let scid = r.bytes(sl)?.to_vec();
            if dl > 20 || sl > 20 { return Ok(pkt.len()); }
            if dcid != self.scid && !(self.server && dcid == self.odcid) { return Ok(pkt.len()); }
            let closing = self.state == State::Closing;
            if version == 0 {
                if closing { return Ok(pkt.len()); }
                // Version Negotiation: only believed before the server has answered at all
                let mut vs = Rd::new(&pkt[r.p..]);
                let mut has_v1 = false;
                while vs.left() >= 4 { if vs.bytes(4)? == [0, 0, 0, 1] { has_v1 = true; } }
                if !self.server && !self.got_peer_cid && scid == self.dcid && !has_v1 {
                    return Err("!the server doesn't support QUIC version 1".into());
                }
                return Ok(pkt.len());
            }
            if version != 1 { return Ok(pkt.len()); }
            let ty = (first >> 4) & 3;
            if ty == 3 {
                // Retry (client only, once, before any server Initial)
                if closing || self.server || self.retried || self.got_peer_cid || pkt.len() < r.p + 16 { return Ok(pkt.len()); }
                let tag = &pkt[pkt.len() - 16..];
                if !ct_eq(&retry_tag(&self.dcid, &pkt[..pkt.len() - 16]), tag) { return Ok(pkt.len()); }
                self.retried = true;
                self.token = pkt[r.p..pkt.len() - 16].to_vec();
                self.dcid = scid.clone();
                self.spaces[0].tx = Some(PKeys::initial(&scid, false));
                self.spaces[0].rx = Some(PKeys::initial(&scid, true));
                // send the ClientHello again
                let s = &mut self.spaces[0];
                for (_, sent) in std::mem::take(&mut s.sent) { if sent.eliciting { self.in_flight = self.in_flight.saturating_sub(sent.size); } }
                s.crypto_tx.lost.insert(0, s.crypto_tx.end());
                return Ok(pkt.len());
            }
            early_pkt = ty == 1;
            level = match ty { 0 => Level::Initial, 1 if self.server => Level::App, 2 => Level::Handshake, _ => return Ok(pkt.len()) };
            if level == Level::Initial {
                let _token = r.var_bytes()?;
            }
            let len = r.var()? as usize;
            pn_off = r.p;
            end = pn_off.checked_add(len).filter(|&e| e <= pkt.len()).ok_or_else(trunc)?;
            long = true;
            if level == Level::Initial && !self.server && !self.got_peer_cid && !closing {
                self.dcid = scid;
                self.got_peer_cid = true;
            }
        } else {
            let n = self.scid.len();
            if pkt.len() < 1 + n || (pkt[1..1 + n] != self.scid[..] && !self.our_cids.iter().any(|c| pkt[1..1 + n] == c[..])) {
                return Ok(pkt.len());
            }
            level = Level::App;
            pn_off = 1 + self.scid.len();
            end = pkt.len();
            long = false;
        }
        // a client's data counts only after its Finished (RFC 9001, 5.7); it sends again what comes too early
        if self.server && level == Level::App && !early_pkt && self.state == State::Handshake { return Ok(end); }
        let space = &self.spaces[level as usize];
        let keys = if early_pkt {
            match &self.zero_rx { Some(k) => k.clone(), None => return Ok(end) }
        } else {
            match &space.rx { Some(k) => k.clone(), None => return Ok(end) }
        };
        if end < pn_off + 4 + 16 { return Ok(end); }
        let mask = keys.mask(&pkt[pn_off + 4..pn_off + 20]);
        let mut header = pkt[..pn_off + 4].to_vec();
        header[0] ^= mask[0] & if long { 0x0f } else { 0x1f };
        let pn_len = (header[0] & 3) as usize + 1;
        header.truncate(pn_off + pn_len);
        let mut trunc_pn = 0u64;
        for i in 0..pn_len { header[pn_off + i] ^= mask[1 + i]; trunc_pn = (trunc_pn << 8) | header[pn_off + i] as u64; }
        let pn = decode_pn(space.largest_rx, trunc_pn, 8 * pn_len as u32);
        let body = &pkt[pn_off + pn_len..end];
        let plain = if !long && ((header[0] >> 2) & 1 == 1) != self.key_phase {
            // the peer updated its keys
            let next = self.next_rx.clone().unwrap_or_else(|| keys.next());
            match next.open(pn, &header, body) {
                Some(p) => {
                    self.key_phase = !self.key_phase;
                    self.spaces[2].rx = Some(next.clone());
                    self.next_rx = Some(next.next());
                    if let Some(t) = &self.spaces[2].tx { self.spaces[2].tx = Some(t.next()); }
                    p
                }
                None => return Ok(end),
            }
        } else {
            match keys.open(pn, &header, body) { Some(p) => p, None => return Ok(end) }
        };
        if self.state == State::Closing {
            if says_closed(&plain).unwrap_or(false) { self.state = State::Closed; }
            return Ok(end);
        }
        if header[0] & if long { 0x0c } else { 0x18 } != 0 { return Err("!a QUIC packet had reserved bits set".into()); }
        self.last_rx = now();
        if self.server && level == Level::Handshake && !self.validated {
            self.validated = true;
            self.discard(Level::Initial);
        }
        {
            let s = &mut self.spaces[level as usize];
            if s.rx_pns.contains(pn) { return Ok(end); }
            if level == Level::App && s.largest_rx.is_none_or(|l| pn > l) { self.newest = true; }
            s.rx_pns.insert(pn, pn + 1);
            if s.rx_pns.0.len() > 64 { s.rx_pns.0.remove(0); }
            s.largest_rx = Some(s.largest_rx.map_or(pn, |l| l.max(pn)));
        }
        self.in_early = early_pkt;
        let r = self.frames(level, &plain);
        self.in_early = false;
        let eliciting = r.map_err(|e| if e.starts_with('!') { e } else { format!("!{}", e) })?;
        if eliciting { self.spaces[level as usize].ack_needed = true; }
        Ok(end)
    }

    /// Process a packet's frames; returns whether any asks for an acknowledgement.
    fn frames(&mut self, level: Level, b: &[u8]) -> R<bool> {
        let mut r = Rd::new(b);
        let mut eliciting = false;
        while r.left() > 0 {
            let ty = r.var()?;
            if !matches!(ty, 0x00 | 0x02 | 0x03 | 0x1c | 0x1d) { eliciting = true; }
            if level != Level::App && !matches!(ty, 0x00 | 0x01 | 0x02 | 0x03 | 0x06 | 0x1c | 0x1d) {
                return Err("!a frame arrived in the wrong packet type".into());
            }
            match ty {
                0x00 | 0x01 => {}
                0x02 | 0x03 => {
                    let largest = r.var()?;
                    let delay = r.var()?;
                    let count = r.var()?;
                    let first = r.var()?;
                    let mut ranges = vec![(largest.checked_sub(first).ok_or("!a bad ACK frame")?, largest + 1)];
                    let mut lo = ranges[0].0;
                    for _ in 0..count {
                        let gap = r.var()?;
                        let len = r.var()?;
                        let hi = lo.checked_sub(gap + 2).ok_or("!a bad ACK frame")?;
                        let l2 = hi.checked_sub(len).ok_or("!a bad ACK frame")?;
                        ranges.push((l2, hi + 1));
                        lo = l2;
                    }
                    if ty == 0x03 { r.var()?; r.var()?; r.var()?; }
                    self.on_ack(level, largest, delay, &ranges)?;
                }
                0x04 => {
                    let id = r.var()?;
                    let err = r.var()?;
                    let fin = r.var()?;
                    if let Some(s) = self.stream_rx(id)? { s.reset = Some(err); let _ = s.recv.insert(fin, &[], true); }
                }
                0x05 => {
                    let id = r.var()?;
                    let err = r.var()?;
                    if let Some(s) = self.streams.get_mut(&id) { s.stopped = Some(err); }
                }
                0x06 => {
                    if self.in_early { return Err("!TLS handshake data came as 0-RTT".into()); }
                    let off = r.var()?;
                    let data = r.var_bytes()?;
                    self.crypto(level, off, data)?;
                }
                0x07 => { r.var_bytes()?; }
                0x08..=0x0f => {
                    let id = r.var()?;
                    let off = if ty & 4 != 0 { r.var()? } else { 0 };
                    let data = if ty & 2 != 0 { r.var_bytes()? } else { let d = &r.b[r.p..]; r.p = r.b.len(); d };
                    let fin = ty & 1 != 0;
                    if off + data.len() as u64 >= 1 << 62 { return Err("!a stream grew too large".into()); }
                    if self.in_early { self.early_streams.insert(id); }
                    let before;
                    {
                        let s = match self.stream_rx(id)? { Some(s) => s, None => continue };
                        if off + data.len() as u64 > s.max_recv { return Err("!the peer sent more than the stream allows (flow control)".into()); }
                        before = s.recv.highest;
                        if s.discard.is_some() {
                            // we asked the peer to stop: count the data, don't keep it
                            s.recv.highest = s.recv.highest.max(off + data.len() as u64);
                            if fin { s.recv.fin = Some(off + data.len() as u64); s.recv.off = off + data.len() as u64; }
                        } else {
                            s.recv.insert(off, data, fin)?;
                        }
                    }
                    let after = self.streams[&id].recv.highest;
                    self.recv_data += after - before;
                    if self.recv_data > self.max_recv_data { return Err("!the peer sent more than the connection allows (flow control)".into()); }
                }
                0x10 => { let m = r.var()?; if m > self.max_send_data { self.max_send_data = m; } }
                0x11 => {
                    let id = r.var()?;
                    let m = r.var()?;
                    if let Some(s) = self.streams.get_mut(&id) { if m > s.max_send { s.max_send = m; } }
                }
                0x12 => { let m = r.var()?; self.peer_bidi = self.peer_bidi.max(m); }
                0x13 => { let m = r.var()?; self.peer_uni = self.peer_uni.max(m); }
                0x14 => { r.var()?; }
                0x15 => { r.var()?; r.var()?; }
                0x16 | 0x17 => { r.var()?; }
                0x18 => {
                    r.var()?; r.var()?;
                    let n = r.u8()? as usize;
                    r.bytes(n)?;
                    r.bytes(16)?;
                }
                0x19 => { r.var()?; }
                0x1a => { let d = r.bytes(8)?.to_vec(); self.path_response = Some(d); }
                0x1b => {
                    let d = r.bytes(8)?;
                    if self.path_wait.is_some_and(|w| w[..] == d[..]) { self.path_wait = None; }
                }
                0x1c | 0x1d => {
                    let code = r.var()?;
                    if ty == 0x1c { r.var()?; }
                    let reason = String::from_utf8_lossy(r.var_bytes()?).into_owned();
                    let what = if ty == 0x1c { "the connection was closed" } else { "the peer closed the connection" };
                    if self.error.is_none() && !(ty == 0x1d && code == 0x100) {
                        self.error = Some(if reason.is_empty() { format!("{} (error {:#x})", what, code) } else { format!("{}: {} (error {:#x})", what, reason, code) });
                    }
                    self.state = State::Closed;
                    return Ok(false);
                }
                0x1e => {
                    if self.server { return Err("!a client sent HANDSHAKE_DONE".into()); }
                    self.confirmed = true;
                    self.discard(Level::Handshake);
                }
                0x30 | 0x31 => { if ty == 0x31 { r.var_bytes()?; } else { r.p = r.b.len(); } }
                _ => return Err(format!("!an unknown QUIC frame type {:#x}", ty)),
            }
        }
        Ok(eliciting)
    }

    fn crypto(&mut self, level: Level, off: u64, data: &[u8]) -> R<()> {
        let s = &mut self.spaces[level as usize];
        if off + data.len() as u64 > s.crypto_rx.off + (1 << 16) { return Err("!too much TLS data at once".into()); }
        s.crypto_rx.insert(off, data, false)?;
        let bytes = s.crypto_rx.take();
        if bytes.is_empty() { return Ok(()); }
        let events = match &mut self.tls {
            Tls::Client(c) => c.feed(level, &bytes),
            Tls::Server(sv) => sv.feed(level, &bytes),
        }.map_err(|e| format!("!{}", e))?;
        // new keys end this level's data, so nothing may be waiting behind a gap in it
        if events.iter().any(|e| matches!(e, TlsEvent::Keys(..) | TlsEvent::Done)) && !self.spaces[level as usize].crypto_rx.chunks.is_empty() {
            return Err("!TLS handshake data goes on after new keys".into());
        }
        for ev in events {
            match ev {
                TlsEvent::Send(l, m) => self.spaces[l as usize].crypto_tx.write(&m),
                TlsEvent::EarlyKeys(suite, secret) => self.zero_rx = Some(PKeys::new(suite, &secret)),
                TlsEvent::Keys(l, suite, rx, tx) => {
                    self.spaces[l as usize].rx = Some(PKeys::new(suite, &rx));
                    self.spaces[l as usize].tx = Some(PKeys::new(suite, &tx));
                    if l == Level::App && !self.server { self.zero_tx = None; }
                    if l == Level::App {
                        let pp = match &self.tls { Tls::Client(c) => c.peer_params.clone(), Tls::Server(s) => s.peer_params.clone() };
                        if let Some(p) = pp { self.apply_peer_params(p)?; }
                    }
                }
                TlsEvent::Done => {
                    if self.state != State::Handshake { return Err("!the TLS handshake ended twice".into()); }
                    self.state = State::Open;
                    match &self.tls {
                        Tls::Client(c) => {
                            self.alpn = c.alpn.clone();
                            if self.zero_sent && !c.early_accepted {
                                // the server refused the 0-RTT data: everything in it goes again
                                let sent = std::mem::take(&mut self.spaces[2].sent);
                                for (_, p) in sent {
                                    if p.eliciting { self.in_flight = self.in_flight.saturating_sub(p.size); }
                                    self.requeue(Level::App, p.frames);
                                }
                            }
                        }
                        Tls::Server(s) => {
                            self.zero_rx = None;
                            self.alpn = s.alpn_chosen.clone();
                            self.confirmed = true;
                            self.send_hs_done = true;
                            self.discard(Level::Handshake);
                        }
                    }
                }
            }
        }
        Ok(())
    }

    fn apply_peer_params(&mut self, p: Params) -> R<()> {
        if !self.server {
            if p.odcid.as_deref() != Some(&self.odcid[..]) { return Err("!the server's transport parameters don't match the connection".into()); }
            if p.iscid.as_deref() != Some(&self.dcid[..]) { return Err("!the server's connection id doesn't match its parameters".into()); }
            if self.retried && p.retry_scid.as_deref() != Some(&self.dcid[..]) { return Err("!the server's retry doesn't match its parameters".into()); }
        } else if p.iscid.as_deref() != Some(&self.dcid[..]) {
            return Err("!the client's connection id doesn't match its parameters".into());
        }
        self.max_send_data = p.max_data;
        self.peer_bidi = p.max_bidi;
        self.peer_uni = p.max_uni;
        for (&id, s) in self.streams.iter_mut() {
            if s.max_send == 0 { s.max_send = Self::send_limit(&p, self.server, id); }
        }
        self.peer = p;
        Ok(())
    }

    fn send_limit(p: &Params, server: bool, id: u64) -> u64 {
        let ours = (id & 1 == 1) == server;
        if id & 2 != 0 { p.uni } else if ours { p.bidi_remote } else { p.bidi_local }
    }

    /// The stream a received frame is for (created when the peer opens it), or None if gone/ours-closed.
    fn stream_rx(&mut self, id: u64) -> R<Option<&mut Stream>> {
        let ours = (id & 1 == 1) == self.server;
        if ours && id & 2 != 0 { return Err("!the peer sent data on a stream it can't write".into()); }
        if !self.streams.contains_key(&id) {
            if ours { return Ok(None); }
            let n = id / 4 + 1;
            let k = ((id >> 1) & 1) as usize;
            let limit = if k == 0 { self.our_bidi } else { self.our_uni };
            if n > limit { return Err("!the peer opened more streams than allowed".into()); }
            while self.opened_by_peer[k] < n {
                let sid = self.opened_by_peer[k] * 4 + (id & 3);
                self.opened_by_peer[k] += 1;
                let win = if k == 0 { self.ours.bidi_remote } else { self.ours.uni };
                let max_send = if k == 0 { Self::send_limit(&self.peer, self.server, sid) } else { 0 };
                self.streams.insert(sid, Stream { send: SendBuf::default(), recv: RecvBuf::default(), max_send, max_recv: win, window: win,
                                                  send_msd: false, reset: None, stopped: None, discard: None, send_stop: false });
                self.new_streams.push_back(sid);
            }
        }
        Ok(self.streams.get_mut(&id))
    }

    fn on_ack(&mut self, level: Level, largest: u64, delay: u64, ranges: &[(u64, u64)]) -> R<()> {
        let t = now();
        let li = level as usize;
        if largest >= self.spaces[li].next_pn { return Err("!the peer acknowledged a packet that was never sent".into()); }
        let mut acked = Vec::new();
        for &(s, e) in ranges {
            let keys: Vec<u64> = self.spaces[li].sent.range(s..e).map(|(k, _)| *k).collect();
            for k in keys { acked.push((k, self.spaces[li].sent.remove(&k).unwrap())); }
        }
        if acked.is_empty() { return Ok(()); }
        let sp = &mut self.spaces[li];
        sp.largest_acked = Some(sp.largest_acked.map_or(largest, |l| l.max(largest)));
        if let Some((_, p)) = acked.iter().find(|(k, _)| *k == largest) {
            if p.eliciting {
                let latest = t.duration_since(p.time);
                let mut ack_delay = Duration::from_micros(delay << self.peer.ack_exp.min(20));
                if level != Level::App { ack_delay = Duration::ZERO; }
                ack_delay = ack_delay.min(Duration::from_millis(self.peer.max_ack_delay));
                self.rtt_sample(latest, ack_delay);
            }
        }
        for (_, p) in acked {
            if p.eliciting {
                self.in_flight = self.in_flight.saturating_sub(p.size);
                if self.recovery_start.map_or(true, |r| p.time > r) {
                    if self.cwnd < self.ssthresh { self.cwnd += p.size; }
                    else { self.cwnd += MAX_DATAGRAM * p.size / self.cwnd; }
                }
            }
            for f in p.frames {
                match f {
                    Fr::Crypto(o, l) => self.spaces[li].crypto_tx.on_ack(o, l, false),
                    Fr::Stream(id, o, l, fin) => if let Some(s) = self.streams.get_mut(&id) { s.send.on_ack(o, l, fin); },
                    _ => {}
                }
            }
        }
        self.pto_count = 0;
        self.detect_lost(level, t);
        self.gc_streams();
        Ok(())
    }

    fn rtt_sample(&mut self, latest: Duration, ack_delay: Duration) {
        self.min_rtt = self.min_rtt.min(latest);
        let adj = if latest >= self.min_rtt + ack_delay { latest - ack_delay } else { latest };
        self.rtt = latest;
        if !self.has_rtt {
            self.has_rtt = true;
            self.srtt = adj;
            self.rttvar = adj / 2;
        } else {
            let diff = if self.srtt > adj { self.srtt - adj } else { adj - self.srtt };
            self.rttvar = (self.rttvar * 3 + diff) / 4;
            self.srtt = (self.srtt * 7 + adj) / 8;
        }
    }

    fn detect_lost(&mut self, level: Level, t: Instant) {
        let li = level as usize;
        let largest = match self.spaces[li].largest_acked { Some(l) => l, None => return };
        let delay = (self.rtt.max(self.srtt) * 9 / 8).max(Duration::from_millis(1));
        let mut lost = Vec::new();
        let mut loss_time: Option<Instant> = None;
        for (&pn, p) in self.spaces[li].sent.range(..largest) {
            if p.time + delay <= t || largest >= pn + 3 { lost.push(pn); }
            else {
                let lt = p.time + delay;
                loss_time = Some(loss_time.map_or(lt, |x| x.min(lt)));
            }
        }
        self.spaces[li].loss_time = loss_time;
        let mut newest = None;
        for pn in lost {
            let p = self.spaces[li].sent.remove(&pn).unwrap();
            if p.eliciting { self.in_flight = self.in_flight.saturating_sub(p.size); newest = Some(newest.map_or(p.time, |n: Instant| n.max(p.time))); }
            self.requeue(level, p.frames);
        }
        if let Some(sent_time) = newest {
            if self.recovery_start.map_or(true, |r| sent_time > r) {
                self.recovery_start = Some(t);
                self.cwnd = (self.cwnd / 2).max(2 * MAX_DATAGRAM);
                self.ssthresh = self.cwnd;
            }
        }
    }

    fn requeue(&mut self, level: Level, frames: Vec<Fr>) {
        for f in frames {
            match f {
                Fr::Crypto(o, l) => self.spaces[level as usize].crypto_tx.on_lost(o, l, false),
                Fr::Stream(id, o, l, fin) => if let Some(s) = self.streams.get_mut(&id) { if s.reset.is_none() { s.send.on_lost(o, l, fin); } },
                Fr::MaxData => self.send_md = true,
                Fr::MaxStreamData(id) => if let Some(s) = self.streams.get_mut(&id) { s.send_msd = true; },
                Fr::MaxStreams(uni) => self.send_max_streams[uni as usize] = true,
                Fr::HandshakeDone => self.send_hs_done = true,
                Fr::StopSending(id) => if let Some(s) = self.streams.get_mut(&id) { s.send_stop = true; },
                Fr::PathChallenge => if let Some(t) = self.path_wait { self.path_challenge = Some(t); },
                Fr::NewCid(i) => self.cid_pending.push(i),
                Fr::Ping => {}
            }
        }
    }

    fn discard(&mut self, level: Level) {
        let s = &mut self.spaces[level as usize];
        if s.discarded { return; }
        s.discarded = true;
        for (_, p) in std::mem::take(&mut s.sent) { if p.eliciting { self.in_flight = self.in_flight.saturating_sub(p.size); } }
        let s = &mut self.spaces[level as usize];
        s.tx = None;
        s.rx = None;
        s.loss_time = None;
        s.ack_needed = false;
        s.crypto_tx = SendBuf::default();
    }

    /// Forget streams both sides have finished with (and let the peer open new ones).
    fn gc_streams(&mut self) {
        let server = self.server;
        let done: Vec<u64> = self.streams.iter().filter(|&(&id, s)| {
            let ours = (id & 1 == 1) == server;
            let uni = id & 2 != 0;
            // both directions over: everything we wrote (with its end) acknowledged, everything sent to us read
            let send_done = (uni && !ours) || (s.send.fin && s.send.all_acked()) || s.stopped.is_some();
            let recv_done = (uni && ours) || s.recv.finished() || s.reset.is_some() || (s.discard.is_some() && !s.send_stop);
            send_done && recv_done
        }).map(|(&id, _)| id).collect();
        for id in done {
            let s = self.streams.remove(&id).unwrap();
            let ours = (id & 1 == 1) == server;
            if !ours {
                let k = ((id >> 1) & 1) as usize;
                if k == 0 { self.our_bidi += 1; } else { self.our_uni += 1; }
                self.send_max_streams[k] = true;
                let _ = s;
            }
        }
    }

    // ------------------------------------------------------------ the application's side

    /// Open a stream: bidirectional, or unidirectional when `uni`.
    pub fn open(&mut self, uni: bool) -> R<u64> {
        let (n, limit) = if uni { (self.next_uni, self.peer_uni) } else { (self.next_bidi, self.peer_bidi) };
        if n >= limit { return Err("the peer doesn't allow more streams yet".into()); }
        let id = n * 4 + if uni { 2 } else { 0 } + self.server as u64;
        if uni { self.next_uni += 1 } else { self.next_bidi += 1 }
        let win = if uni { 0 } else { self.ours.bidi_local };
        self.streams.insert(id, Stream { send: SendBuf::default(), recv: RecvBuf::default(), max_send: Self::send_limit(&self.peer, self.server, id),
                                         max_recv: win, window: win, send_msd: false, reset: None, stopped: None, discard: None, send_stop: false });
        Ok(id)
    }

    pub fn write(&mut self, id: u64, data: &[u8], fin: bool) {
        if let Some(s) = self.streams.get_mut(&id) {
            if s.send.fin { return; }
            s.send.write(data);
            if fin { s.send.fin = true; }
        }
    }

    /// Data that arrived in order on a stream, and whether the stream has ended.
    pub fn read(&mut self, id: u64) -> (Vec<u8>, bool) {
        let s = match self.streams.get_mut(&id) {
            Some(s) => s,
            None => {
                // a stream the peer hasn't opened yet, or one that is finished and forgotten
                let ours = (id & 1 == 1) == self.server;
                let uni = id & 2 != 0;
                let opened = if ours { if uni { self.next_uni } else { self.next_bidi } } else { self.opened_by_peer[uni as usize] };
                return (vec![], id / 4 < opened);
            }
        };
        let data = s.recv.take();
        self.read_data += data.len() as u64;
        if s.recv.off + s.window / 2 > s.max_recv && s.recv.fin.is_none() {
            s.max_recv = s.recv.off + s.window;
            s.send_msd = true;
        }
        let fin = s.recv.finished() || s.reset.is_some();
        if self.read_data + self.ours.max_data / 2 > self.max_recv_data {
            self.max_recv_data = self.read_data + self.ours.max_data;
            self.send_md = true;
        }
        if fin { self.gc_streams(); }
        (data, fin)
    }

    /// Ask the peer to stop sending on a stream (the rest of what it sends is dropped).
    pub fn stop_sending(&mut self, id: u64, code: u64) {
        if let Some(s) = self.streams.get_mut(&id) {
            if s.discard.is_none() && !s.recv.finished() {
                s.discard = Some(code);
                s.send_stop = true;
                s.recv.chunks.clear();
                s.recv.off = s.recv.highest;
            }
        }
    }

    pub fn stream_error(&self, id: u64) -> Option<u64> { self.streams.get(&id).and_then(|s| s.reset) }

    /// Close the connection (an application error code when `app`).
    pub fn close(&mut self, code: u64, reason: &str, app: bool) {
        if matches!(self.state, State::Closing | State::Closed) { return; }
        let mut f = Vec::new();
        put_var(&mut f, if app { 0x1d } else { 0x1c });
        put_var(&mut f, code);
        if !app { put_var(&mut f, 0); }
        put_var(&mut f, reason.len() as u64);
        f.extend_from_slice(reason.as_bytes());
        self.close_frame = Some(f);
        self.state = State::Closing;
        self.closing_until = Some(now() + self.pto() * 3);
    }

    fn fail(&mut self, code: u64, msg: &str) {
        if self.error.is_none() { self.error = Some(msg.to_string()); }
        self.close(code, msg, false);
    }

    // ------------------------------------------------------------ timers

    fn pto(&self) -> Duration {
        let base = self.srtt + (self.rttvar * 4).max(Duration::from_millis(1));
        base * (1u32 << self.pto_count.min(8))
    }

    /// When `on_timeout` should run next.
    pub fn timeout(&self) -> Option<Instant> {
        match self.state {
            State::Closed => return None,
            State::Closing => return self.closing_until,
            _ => {}
        }
        let idle = Duration::from_millis(if self.peer.idle_ms > 0 { self.peer.idle_ms.min(self.ours.idle_ms) } else { self.ours.idle_ms });
        let mut t = self.last_rx + idle;
        if let Some(until) = self.handshake_until.filter(|_| self.state == State::Handshake) { t = t.min(until); }
        for s in &self.spaces {
            if let Some(lt) = s.loss_time { t = t.min(lt); }
        }
        if let Some(pt) = self.pto_time() { t = t.min(pt); }
        Some(t)
    }

    fn pto_time(&self) -> Option<Instant> {
        let mut best: Option<Instant> = None;
        for (i, s) in self.spaces.iter().enumerate() {
            if s.discarded || s.tx.is_none() { continue; }
            let has = s.sent.values().any(|p| p.eliciting);
            let waiting = !self.server && self.state == State::Handshake && i < 2;
            if !has && !waiting { continue; }
            if i == 2 && !self.confirmed { continue; }
            let from = s.last_eliciting.unwrap_or(self.last_rx);
            let mut d = self.pto();
            if i == 2 { d += Duration::from_millis(self.peer.max_ack_delay) * (1u32 << self.pto_count.min(8)); }
            let at = from + d;
            best = Some(best.map_or(at, |b| b.min(at)));
        }
        best
    }

    pub fn on_timeout(&mut self) {
        let t = now();
        match self.state {
            State::Closed => return,
            State::Closing => { if self.closing_until.map_or(true, |c| t >= c) { self.state = State::Closed; } return; }
            _ => {}
        }
        let idle = Duration::from_millis(if self.peer.idle_ms > 0 { self.peer.idle_ms.min(self.ours.idle_ms) } else { self.ours.idle_ms });
        let late = self.state == State::Handshake && self.handshake_until.is_some_and(|until| t >= until);
        if late || t >= self.last_rx + idle {
            if self.error.is_none() { self.error = Some("the QUIC connection timed out (no answer from the peer)".into()); }
            self.state = State::Closed;
            return;
        }
        for l in [Level::Initial, Level::Handshake, Level::App] {
            if self.spaces[l as usize].loss_time.map_or(false, |lt| t >= lt) { self.detect_lost(l, t); return; }
        }
        if self.pto_time().map_or(false, |p| t >= p) {
            self.pto_count += 1;
            for l in [Level::Initial, Level::Handshake, Level::App] {
                let s = &mut self.spaces[l as usize];
                if s.discarded || s.tx.is_none() { continue; }
                // send the unacknowledged data again (or a PING)
                let frames: Vec<Fr> = s.sent.values().filter(|p| p.eliciting).flat_map(|p| p.frames.clone()).collect();
                s.probe = true;
                self.requeue(l, frames);
            }
        }
    }

    // ------------------------------------------------------------ sending

    /// The next datagram to send, if any.
    pub fn poll_send(&mut self) -> Option<Vec<u8>> {
        if self.state == State::Closed { return None; }
        let t = now();
        let mut budget = MAX_DATAGRAM;
        if self.server && (!self.validated || self.path_wait.is_some()) {
            let allowed = (self.rx_bytes * 3).saturating_sub(self.tx_bytes);
            if allowed < budget { if allowed < 100 { return None; } budget = allowed; }
        }
        if self.state == State::Closing {
            if self.close_sent { return None; }
            self.close_sent = true;
            let f = self.close_frame.clone().unwrap_or_default();
            let mut d = Vec::new();
            for l in [Level::Initial, Level::Handshake, Level::App] {
                if self.spaces[l as usize].tx.is_none() { continue; }
                if l == Level::App && self.state != State::Closing { continue; }
                let mut frame = f.clone();
                if l != Level::App && frame[0] == 0x1d {
                    // an application close in a handshake packet becomes a plain transport close
                    frame = vec![0x1c, 0, 0, 0];
                }
                if let Some(pk) = self.build(l, frame, vec![], false, budget.saturating_sub(d.len()), false) { d.extend_from_slice(&pk.0); }
            }
            return if d.is_empty() { None } else { self.tx_bytes += d.len(); Some(d) };
        }
        let mut parts: Vec<(Level, Vec<u8>, Vec<Fr>, bool, bool)> = Vec::new();
        let mut used = 0usize;
        let mut need_pad = false;
        // in the order of their keys: Initial, 0-RTT (a client resuming), Handshake, 1-RTT
        for (l, early) in [(Level::Initial, false), (Level::App, true), (Level::Handshake, false), (Level::App, false)] {
            let li = l as usize;
            if early {
                if self.server || self.zero_tx.is_none() || self.spaces[2].tx.is_some() { continue; }
            } else if self.spaces[li].tx.is_none() {
                continue;
            }
            let ov = if early { self.overhead(Level::Handshake) } else { self.overhead(l) };
            let room = budget.saturating_sub(used).saturating_sub(ov);
            if room < 30 { break; }
            let (payload, frames, eliciting) = self.frames_for(l, room, t, early);
            if payload.is_empty() { continue; }
            if l == Level::Initial && eliciting { need_pad = true; }
            if early { self.zero_sent = true; }
            used += payload.len() + ov;
            parts.push((l, payload, frames, eliciting, early));
        }
        if parts.is_empty() { return None; }
        if need_pad && (!self.server || budget >= MAX_DATAGRAM) {
            let total: usize = parts.iter().map(|p| p.1.len() + if p.4 { self.overhead(Level::Handshake) } else { self.overhead(p.0) }).sum();
            if total < MAX_DATAGRAM {
                let last = parts.last_mut().unwrap();
                last.1.extend(std::iter::repeat(0u8).take(MAX_DATAGRAM - total));
            }
        }
        let mut d = Vec::new();
        for (l, payload, frames, eliciting, early) in parts {
            if let Some((pk, pn)) = self.build(l, payload, frames.clone(), eliciting, usize::MAX, early) {
                let size = pk.len();
                d.extend_from_slice(&pk);
                let s = &mut self.spaces[l as usize];
                if eliciting {
                    s.last_eliciting = Some(t);
                    self.in_flight += size;
                }
                self.spaces[l as usize].sent.insert(pn, Sent { time: t, size, eliciting, frames });
            }
        }
        // the client stops using Initial keys once it sends a Handshake packet
        if !self.server && self.spaces[1].tx.is_some() && self.spaces[1].next_pn > 0 { self.discard(Level::Initial); }
        self.tx_bytes += d.len();
        Some(d)
    }

    fn overhead(&self, l: Level) -> usize {
        match l {
            Level::App => 1 + self.dcid.len() + 4 + 16,
            Level::Handshake => 1 + 4 + 1 + self.dcid.len() + 1 + self.scid.len() + 2 + 4 + 16,
            Level::Initial => 1 + 4 + 1 + self.dcid.len() + 1 + self.scid.len() + var_len(self.token.len() as u64) + self.token.len() + 2 + 4 + 16,
        }
    }

    /// The frames for one packet at a level, at most `room` bytes.
    fn frames_for(&mut self, l: Level, room: usize, t: Instant, early: bool) -> (Vec<u8>, Vec<Fr>, bool) {
        let li = l as usize;
        let mut b = Vec::new();
        let mut frames = Vec::new();
        let mut eliciting = false;
        let cc_ok = self.in_flight + MAX_DATAGRAM <= self.cwnd || self.spaces[li].probe;
        let ack_exp = self.ours.ack_exp;
        let s = &mut self.spaces[li];
        if !early && (s.ack_needed || (s.probe && s.largest_rx.is_some())) && !s.rx_pns.0.is_empty() {
            let ack = ack_frame(&s.rx_pns, s.largest_rx.unwrap_or(0), ack_exp);
            if ack.len() <= room { b.extend_from_slice(&ack); s.ack_needed = false; }
        }
        if cc_ok {
            // TLS data
            while b.len() + 20 < room {
                let max = room - b.len() - 16;
                match s.crypto_tx.next(max, u64::MAX) {
                    Some((off, data, _)) => {
                        put_var(&mut b, 0x06);
                        put_var(&mut b, off);
                        put_var(&mut b, data.len() as u64);
                        b.extend_from_slice(&data);
                        frames.push(Fr::Crypto(off, data.len() as u64));
                        eliciting = true;
                    }
                    None => break,
                }
            }
        }
        // stream data: once open; a resuming client in 0-RTT; a server after its own flight (0.5-RTT)
        if l == Level::App && cc_ok && (self.state == State::Open || early || (self.server && self.state == State::Handshake)) {
            if self.send_hs_done && b.len() < room { b.push(0x1e); frames.push(Fr::HandshakeDone); self.send_hs_done = false; eliciting = true; }
            if let Some(d) = self.path_response.take() { b.push(0x1b); b.extend_from_slice(&d); eliciting = true; }
            if let Some(t) = self.path_challenge.take() { b.push(0x1a); b.extend_from_slice(&t); frames.push(Fr::PathChallenge); eliciting = true; }
            if self.server && self.confirmed && !self.cids_issued {
                // spare connection ids, so the client can change its address without being tracked
                self.cids_issued = true;
                for seq in 1..self.peer.cid_limit.clamp(1, 4) {
                    let cid = random_bytes(CID_LEN);
                    let mut f = vec![0x18];
                    put_var(&mut f, seq);
                    put_var(&mut f, 0);
                    f.push(cid.len() as u8);
                    f.extend_from_slice(&cid);
                    f.extend_from_slice(&random_bytes(16));
                    self.our_cids.push(cid.clone());
                    self.cids_to_route.push(cid);
                    self.cid_frames.push(f);
                    self.cid_pending.push(self.cid_frames.len() - 1);
                }
            }
            while let Some(&i) = self.cid_pending.last() {
                if b.len() + self.cid_frames[i].len() + 10 >= room { break; }
                self.cid_pending.pop();
                b.extend_from_slice(&self.cid_frames[i]);
                frames.push(Fr::NewCid(i));
                eliciting = true;
            }
            if self.send_md && b.len() + 10 < room {
                put_var(&mut b, 0x10);
                put_var(&mut b, self.max_recv_data);
                frames.push(Fr::MaxData);
                self.send_md = false;
                eliciting = true;
            }
            for k in 0..2 {
                if self.send_max_streams[k] && b.len() + 10 < room {
                    put_var(&mut b, 0x12 + k as u64);
                    put_var(&mut b, if k == 0 { self.our_bidi } else { self.our_uni });
                    frames.push(Fr::MaxStreams(k == 1));
                    self.send_max_streams[k] = false;
                    eliciting = true;
                }
            }
            let ids: Vec<u64> = self.streams.iter().filter(|(_, s)| s.send_msd).map(|(&id, _)| id).collect();
            for id in ids {
                if b.len() + 20 >= room { break; }
                let s = self.streams.get_mut(&id).unwrap();
                put_var(&mut b, 0x11);
                put_var(&mut b, id);
                put_var(&mut b, s.max_recv);
                s.send_msd = false;
                frames.push(Fr::MaxStreamData(id));
                eliciting = true;
            }
            let ids: Vec<u64> = self.streams.iter().filter(|(_, s)| s.send_stop).map(|(&id, _)| id).collect();
            for id in ids {
                if b.len() + 20 >= room { break; }
                let s = self.streams.get_mut(&id).unwrap();
                put_var(&mut b, 0x05);
                put_var(&mut b, id);
                put_var(&mut b, s.discard.unwrap_or(0));
                s.send_stop = false;
                frames.push(Fr::StopSending(id));
                eliciting = true;
            }
            // stream data, round robin from where the last packet stopped
            let ids: Vec<u64> = self.streams.iter().filter(|(_, s)| s.send.has_data() && s.stopped.is_none()).map(|(&id, _)| id).collect();
            let start = ids.iter().position(|&id| id > self.rr).unwrap_or(0);
            for &id in ids[start..].iter().chain(ids[..start].iter()) {
                if b.len() + 30 >= room { break; }
                let conn_left = self.max_send_data.saturating_sub(self.sent_data);
                let s = self.streams.get_mut(&id).unwrap();
                let header = 1 + var_len(id) + 8 + 2;
                let max = room - b.len() - header;
                let limit = s.max_send.min(s.send.sent + conn_left);
                let before = s.send.sent;
                if let Some((off, data, fin)) = s.send.next(max, limit) {
                    self.sent_data += s.send.sent - before;
                    put_var(&mut b, 0x08 | 0x04 | 0x02 | fin as u64);
                    put_var(&mut b, id);
                    put_var(&mut b, off);
                    put_var(&mut b, data.len() as u64);
                    b.extend_from_slice(&data);
                    frames.push(Fr::Stream(id, off, data.len() as u64, fin));
                    eliciting = true;
                    self.rr = id;
                }
            }
        }
        let s = &mut self.spaces[li];
        if s.probe && !eliciting && b.len() < room {
            b.push(0x01);
            frames.push(Fr::Ping);
            eliciting = true;
        }
        if eliciting { s.probe = false; }
        let _ = t;
        // a packet needs 4 bytes after the packet number for the header protection sample
        if !b.is_empty() && b.len() < 4 { b.resize(4, 0); }
        (b, frames, eliciting)
    }

    /// Protect one packet. Returns (bytes, packet number).
    fn build(&mut self, l: Level, mut payload: Vec<u8>, _frames: Vec<Fr>, _eliciting: bool, room: usize, early: bool) -> Option<(Vec<u8>, u64)> {
        let li = l as usize;
        let keys = if early { self.zero_tx.clone()? } else { self.spaces[li].tx.clone()? };
        if payload.len() < 4 { payload.resize(4, 0); }
        let pn = self.spaces[li].next_pn;
        self.spaces[li].next_pn += 1;
        let mut h = Vec::new();
        let pn_len = 4usize;
        if l == Level::App && !early {
            h.push(0x40 | ((self.key_phase as u8) << 2) | (pn_len as u8 - 1));
            h.extend_from_slice(&self.dcid);
        } else {
            h.push(0xc0 | (if l == Level::Initial { 0 } else if early { 1 } else { 2 } << 4) | (pn_len as u8 - 1));
            h.extend_from_slice(&1u32.to_be_bytes());
            h.push(self.dcid.len() as u8);
            h.extend_from_slice(&self.dcid);
            h.push(self.scid.len() as u8);
            h.extend_from_slice(&self.scid);
            if l == Level::Initial {
                put_var(&mut h, self.token.len() as u64);
                h.extend_from_slice(&self.token);
            }
            let len = pn_len + payload.len() + 16;
            h.extend_from_slice(&(len as u16 | 0x4000).to_be_bytes());
        }
        let pn_off = h.len();
        h.extend_from_slice(&(pn as u32).to_be_bytes());
        let sealed = keys.seal(pn, &h, &payload);
        let mut pkt = h;
        pkt.extend_from_slice(&sealed);
        if pkt.len() > room { return None; }
        let mask = keys.mask(&pkt[pn_off + 4..pn_off + 20]);
        pkt[0] ^= mask[0] & if l == Level::App && !early { 0x1f } else { 0x0f };
        for i in 0..pn_len { pkt[pn_off + i] ^= mask[1 + i]; }
        Some((pkt, pn))
    }
}

#[cfg(test)]
impl Conn {
    /// For the fuzz tests: frames as if they arrived in a 1-RTT packet.
    pub fn fuzz_frames(&mut self, b: &[u8]) { let _ = self.frames(Level::App, b); let _ = self.poll_send(); }
    /// For the fuzz tests: TLS handshake bytes at a level (0, 1, 2).
    pub fn fuzz_crypto(&mut self, level: u8, b: &[u8]) {
        let l = [Level::Initial, Level::Handshake, Level::App][level as usize % 3];
        let _ = self.crypto(l, 0, b);
    }
    /// The TLS bytes queued at a level.
    pub fn queued_crypto(&self, level: usize) -> Vec<u8> { let c = &self.spaces[level].crypto_tx; c.slice(c.base, c.end()) }
    pub fn mark_open(&mut self) { self.state = State::Open; self.confirmed = true; self.peer.max_bidi = 100; self.peer_bidi = 100; self.max_send_data = 1 << 20; }
}

/// Does a packet close the connection? (A close comes alone, or after padding, a PING or an ACK.)
fn says_closed(b: &[u8]) -> R<bool> {
    let mut r = Rd::new(b);
    while r.left() > 0 {
        match r.var()? {
            0x00 | 0x01 => {}
            ty @ (0x02 | 0x03) => {
                r.var()?;
                r.var()?;
                let more = r.var()?;
                r.var()?;
                for _ in 0..more { r.var()?; r.var()?; }
                if ty == 0x03 { for _ in 0..3 { r.var()?; } }
            }
            ty => return Ok(matches!(ty, 0x1c | 0x1d)),
        }
    }
    Ok(false)
}

fn ack_frame(rx: &Ranges, largest: u64, _exp: u64) -> Vec<u8> {
    let mut f = Vec::new();
    let ranges: Vec<&(u64, u64)> = rx.0.iter().rev().take(32).collect();
    put_var(&mut f, 0x02);
    put_var(&mut f, largest);
    put_var(&mut f, 0);
    put_var(&mut f, ranges.len() as u64 - 1);
    let (s0, e0) = *ranges[0];
    put_var(&mut f, e0 - 1 - s0);
    let mut lo = s0;
    for &&(s, e) in &ranges[1..] {
        put_var(&mut f, lo - e - 1);
        put_var(&mut f, e - 1 - s);
        lo = s;
    }
    f
}

/// The destination connection id of a datagram's first packet (for routing on a server), and
/// whether it is a client's Initial packet that may start a connection.
pub fn route(dgram: &[u8]) -> Option<(Vec<u8>, Option<Vec<u8>>, bool)> {
    let first = *dgram.first()?;
    if first & 0x80 != 0 {
        let mut r = Rd::new(dgram);
        r.u8().ok()?;
        let version = u32::from_be_bytes(r.bytes(4).ok()?.try_into().ok()?);
        let dl = r.u8().ok()? as usize;
        let dcid = r.bytes(dl).ok()?.to_vec();
        let sl = r.u8().ok()? as usize;
        let scid = r.bytes(sl).ok()?.to_vec();
        let initial = version == 1 && (first >> 4) & 3 == 0;
        Some((dcid, Some(scid), initial))
    } else {
        Some((dgram.get(1..1 + CID_LEN)?.to_vec(), None, false))
    }
}

/// The token in a client's Initial packet (empty when it has none).
pub fn initial_token(dgram: &[u8]) -> Option<Vec<u8>> {
    let mut r = Rd::new(dgram);
    let first = r.u8().ok()?;
    if first & 0xf0 != 0xc0 { return None; }
    r.bytes(4).ok()?;
    let dl = r.u8().ok()? as usize;
    r.bytes(dl).ok()?;
    let sl = r.u8().ok()? as usize;
    r.bytes(sl).ok()?;
    Some(r.var_bytes().ok()?.to_vec())
}

/// A Retry packet (RFC 9000 17.2.5) answering a client's Initial: it must come back with `token`
/// and use `new_scid` as the server's id.
pub fn retry_packet(client_scid: &[u8], new_scid: &[u8], odcid: &[u8], token: &[u8]) -> Vec<u8> {
    let mut v = vec![0xf0 | (random_bytes(1)[0] & 0x0f)];
    v.extend_from_slice(&1u32.to_be_bytes());
    v.push(client_scid.len() as u8);
    v.extend_from_slice(client_scid);
    v.push(new_scid.len() as u8);
    v.extend_from_slice(new_scid);
    v.extend_from_slice(token);
    let tag = retry_tag(odcid, &v);
    v.extend_from_slice(&tag);
    v
}

pub fn new_cid() -> Vec<u8> { random_bytes(CID_LEN) }

/// A Version Negotiation packet for a client that spoke an unknown version.
pub fn version_negotiation(dgram: &[u8]) -> Option<Vec<u8>> {
    let (dcid, scid, _) = route(dgram)?;
    let version = u32::from_be_bytes(dgram.get(1..5)?.try_into().ok()?);
    if version == 1 || version == 0 || dgram.len() < MAX_DATAGRAM { return None; }
    let scid = scid?;
    let mut v = vec![0x80 | (random_bytes(1)[0] & 0x7f)];
    v.extend_from_slice(&[0, 0, 0, 0]);
    v.push(scid.len() as u8);
    v.extend_from_slice(&scid);
    v.push(dcid.len() as u8);
    v.extend_from_slice(&dcid);
    v.extend_from_slice(&1u32.to_be_bytes());
    Some(v)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn varints() {
        for x in [0u64, 63, 64, 16383, 16384, (1 << 30) - 1, 1 << 30, (1 << 62) - 1] {
            let mut v = Vec::new();
            put_var(&mut v, x);
            assert_eq!(v.len(), var_len(x));
            assert_eq!(Rd::new(&v).var().unwrap(), x);
        }
        // RFC 9000 A.1 examples
        assert_eq!(Rd::new(&[0xc2, 0x19, 0x7c, 0x5e, 0xff, 0x14, 0xe8, 0x8c]).var().unwrap(), 151288809941952652);
        assert_eq!(Rd::new(&[0x9d, 0x7f, 0x3e, 0x7d]).var().unwrap(), 494878333);
        assert_eq!(Rd::new(&[0x7b, 0xbd]).var().unwrap(), 15293);
    }

    #[test]
    fn packet_numbers() {
        // RFC 9000 A.3
        assert_eq!(decode_pn(Some(0xa82f30ea), 0x9b32, 16), 0xa82f9b32);
    }

    #[test]
    fn initial_keys_rfc9001() {
        // RFC 9001 A.1: client initial keys for DCID 8394c8f03e515708
        let dcid = [0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08];
        let k = PKeys::initial(&dcid, false);
        assert_eq!(k.iv, [0xfa, 0x04, 0x4b, 0x2f, 0x42, 0xa3, 0xfd, 0x3b, 0x46, 0xfb, 0x25, 0x5c]);
        // A.2: header protection sample d1b1c98dd7689fb8ec11d242b123dc9b -> mask 437b9aec36
        let sample = [0xd1, 0xb1, 0xc9, 0x8d, 0xd7, 0x68, 0x9f, 0xb8, 0xec, 0x11, 0xd2, 0x42, 0xb1, 0x23, 0xdc, 0x9b];
        assert_eq!(k.mask(&sample), [0x43, 0x7b, 0x9a, 0xec, 0x36]);
        let s = PKeys::initial(&dcid, true);
        assert_eq!(s.iv, [0x0a, 0xc1, 0x49, 0x3c, 0xa1, 0x90, 0x58, 0x53, 0xb0, 0xbb, 0xa0, 0x3e]);
    }

    #[test]
    fn chacha_header_protection_rfc9001() {
        // RFC 9001 A.5
        let secret = [0x9a, 0xc3, 0x12, 0xa7, 0xf8, 0x77, 0x46, 0x8e, 0xbe, 0x69, 0x42, 0x27, 0x48, 0xad, 0x00, 0xa1,
                      0x54, 0x43, 0xf1, 0x82, 0x03, 0xa0, 0x7d, 0x60, 0x60, 0xf6, 0x88, 0xf3, 0x0f, 0x21, 0x63, 0x2b];
        let k = PKeys::new(Suite::Chacha, &secret);
        assert_eq!(k.iv, [0xe0, 0x45, 0x9b, 0x34, 0x74, 0xbd, 0xd0, 0xe4, 0x4a, 0x41, 0xc1, 0x44]);
        let sample = [0x5e, 0x5c, 0xd5, 0x5c, 0x41, 0xf6, 0x90, 0x80, 0x57, 0x5d, 0x79, 0x99, 0xc2, 0x5a, 0x5b, 0xfb];
        assert_eq!(k.mask(&sample), [0xae, 0xfe, 0xfe, 0x7d, 0x03]);
        let sealed = k.seal(654360564, &[0x42, 0x00, 0xbf, 0xf4], &[0x01]);
        assert_eq!(sealed, [0x65, 0x5e, 0x5c, 0xd5, 0x5c, 0x41, 0xf6, 0x90, 0x80, 0x57, 0x5d, 0x79, 0x99, 0xc2, 0x5a, 0x5b, 0xfb]);
        // key update
        let next = k.next();
        assert_eq!(next.secret, vec![0x12, 0x23, 0x50, 0x47, 0x55, 0x03, 0x6d, 0x55, 0x63, 0x42, 0xee, 0x93, 0x61, 0xd2, 0x53, 0x42,
                                     0x1a, 0x82, 0x6c, 0x9e, 0xcd, 0xf3, 0xc7, 0x14, 0x86, 0x84, 0xb3, 0x6b, 0x71, 0x48, 0x81, 0xf9]);
    }

    #[test]
    fn retry_integrity_rfc9001() {
        // RFC 9001 A.4
        let odcid = [0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08];
        let pkt = [0xff, 0x00, 0x00, 0x00, 0x01, 0x00, 0x08, 0xf0, 0x67, 0xa5, 0x50, 0x2a, 0x42, 0x62, 0xb5, 0x74, 0x6f, 0x6b, 0x65, 0x6e];
        assert_eq!(retry_tag(&odcid, &pkt), [0x04, 0xa2, 0x65, 0xba, 0x2e, 0xff, 0x4d, 0x82, 0x90, 0x58, 0xfb, 0x3f, 0x0f, 0x24, 0x96, 0xba]);
    }

    #[test]
    fn ranges_merge() {
        let mut r = Ranges::default();
        r.insert(5, 7);
        r.insert(1, 2);
        r.insert(2, 5);
        assert_eq!(r.0, vec![(1, 7)]);
        r.insert(10, 12);
        assert!(r.contains(11) && !r.contains(8));
        assert_eq!(r.contiguous_from(1), 7);
    }

    #[test]
    fn send_buffer_retransmits() {
        let mut s = SendBuf::default();
        s.write(b"hello world");
        s.fin = true;
        let (o, d, f) = s.next(5, u64::MAX).unwrap();
        assert_eq!((o, &d[..], f), (0, &b"hello"[..], false));
        let (o2, d2, f2) = s.next(100, u64::MAX).unwrap();
        assert_eq!((o2, &d2[..], f2), (5, &b" world"[..], true));
        s.on_lost(0, 5, false);
        let (o3, d3, _) = s.next(100, u64::MAX).unwrap();
        assert_eq!((o3, &d3[..]), (0, &b"hello"[..]));
        s.on_ack(0, 5, false);
        s.on_ack(5, 6, true);
        assert!(s.all_acked());
    }

    fn accept_any(_: &[Vec<u8>], _: &str, _: &ClientOptions) -> Result<(), String> { Ok(()) }

    fn pair(key: &str, cert: &str) -> (Conn, Conn) {
        let id = std::sync::Arc::new(ServerIdentity::from_pem(cert, key).unwrap());
        let opts = ClientOptions { roots_pem: vec![], only_these_roots: false, insecure: false, alpn: vec!["h3".into()], server_name: None, system_tls: false, max_tls12: false };
        let mut c = Conn::client("localhost", opts, accept_any, None);
        let d = c.poll_send().unwrap();
        assert!(d.len() >= MAX_DATAGRAM);
        let (dcid, scid, init) = route(&d).unwrap();
        assert!(init);
        let mut s = Conn::server(&dcid, &scid.unwrap(), id, vec!["h3".into()], None);
        s.recv(&d);
        (c, s)
    }

    /// Move datagrams both ways (dropping some when `drop` says so) until `done` or a time limit.
    fn pump(c: &mut Conn, s: &mut Conn, mut drop: impl FnMut(usize) -> bool, done: impl Fn(&mut Conn, &mut Conn) -> bool) {
        let start = Instant::now();
        let mut n = 0;
        while !done(c, s) {
            if start.elapsed() > Duration::from_secs(5) {
                eprintln!("client: flight {} cwnd {} sent_data {} max_send_data {} streams {:?}", c.in_flight, c.cwnd, c.sent_data, c.max_send_data,
                          c.streams.iter().map(|(id, st)| (*id, st.send.sent, st.send.end(), st.max_send, st.send.fin, st.send.fin_sent)).collect::<Vec<_>>());
                eprintln!("server: flight {} streams {:?} confirmed {} sent {:?}", s.in_flight, s.streams.iter().map(|(id, st)| (*id, st.recv.off, st.recv.fin, st.recv.highest)).collect::<Vec<_>>(), s.confirmed,
                          s.spaces.iter().map(|x| (x.tx.is_some(), x.sent.len(), x.next_pn)).collect::<Vec<_>>());
                eprintln!("client spaces {:?}", c.spaces.iter().map(|x| (x.tx.is_some(), x.sent.len(), x.next_pn, x.rx_pns.0.clone())).collect::<Vec<_>>());
                panic!("timed out: {:?} {:?} {:?} {:?}", c.state, s.state, c.error, s.error);
            }
            let mut moved = false;
            while let Some(d) = c.poll_send() { n += 1; moved = true; if !drop(n) { s.recv(&d); } }
            while let Some(d) = s.poll_send() { n += 1; moved = true; if !drop(n) { c.recv(&d); } }
            if !moved {
                let t = [c.timeout(), s.timeout()].into_iter().flatten().min().unwrap();
                let now = Instant::now();
                if t > now { std::thread::sleep((t - now).min(Duration::from_millis(50))); }
                if c.timeout().map_or(false, |x| x <= Instant::now()) { c.on_timeout(); }
                if s.timeout().map_or(false, |x| x <= Instant::now()) { s.on_timeout(); }
            }
        }
    }

    #[test]
    fn loopback_ec_and_rsa() {
        for (k, c) in [(include_str!("../testdata/quic_ec_key.pem"), include_str!("../testdata/quic_ec_cert.pem")),
                       (include_str!("../testdata/quic_rsa_key.pem"), include_str!("../testdata/quic_rsa_cert.pem"))] {
            let (mut cl, mut sv) = pair(k, c);
            echo(&mut cl, &mut sv, 3000, |_| false);
        }
    }

    #[test]
    fn loopback_with_loss() {
        let (mut cl, mut sv) = pair(include_str!("../testdata/quic_ec_key.pem"), include_str!("../testdata/quic_ec_cert.pem"));
        echo(&mut cl, &mut sv, 300_000, |n| n % 4 == 2);
    }

    /// The client sends `size` bytes; the server sends them back reversed.
    fn echo(c: &mut Conn, s: &mut Conn, size: usize, drop: impl FnMut(usize) -> bool + Clone) {
        pump(c, s, drop.clone(), |c, s| c.is_open() && s.is_open() && c.confirmed);
        assert_eq!(c.alpn.as_deref(), Some("h3"));
        assert_eq!(s.alpn.as_deref(), Some("h3"));
        let id = c.open(false).unwrap();
        let req: Vec<u8> = (0..size).map(|i| (i * 7 % 251) as u8).collect();
        c.write(id, &req, true);
        let got = std::cell::RefCell::new(Vec::new());
        pump(c, s, drop.clone(), |_, s| {
            let (d, f) = s.read(id);
            got.borrow_mut().extend_from_slice(&d);
            f
        });
        assert_eq!(got.borrow().len(), req.len());
        assert!(*got.borrow() == req);
        let mut back = req.clone();
        back.reverse();
        s.write(id, &back, true);
        let got2 = std::cell::RefCell::new(Vec::new());
        pump(c, s, drop.clone(), |c, _| {
            let (d, f) = c.read(id);
            got2.borrow_mut().extend_from_slice(&d);
            f
        });
        assert_eq!(got2.borrow().len(), back.len());
        assert!(*got2.borrow() == back);
        c.close(0x100, "", true);
        pump(c, s, |_| false, |c, s| c.is_closed() || (c.state == State::Closing && s.is_closed()));
        assert!(s.error.is_none(), "{:?}", s.error);
    }

    /// A client that goes on sending, but never the end of the handshake, isn't kept for long.
    #[test]
    fn a_server_waits_for_the_handshake_and_no_longer() {
        let (mut c, mut s) = pair(include_str!("../testdata/quic_ec_key.pem"), include_str!("../testdata/quic_ec_cert.pem"));
        let start = Instant::now();
        while !s.is_closed() {
            assert!(start.elapsed() < Duration::from_secs(15), "still {:?}", s.state);
            std::thread::sleep(Duration::from_millis(100));
            c.pto_count = 0;                                      // the same again, and again
            c.last_rx = Instant::now();
            c.on_timeout();
            while let Some(d) = c.poll_send() { s.recv(&d); }
            if s.timeout().is_some_and(|t| t <= Instant::now()) { s.on_timeout(); }
            while s.poll_send().is_some() {}
        }
        assert!(start.elapsed() > Duration::from_secs(3));
    }

    // ------------------------------------------------ a server's handshake messages in the wrong order

    use crate::stdtls13::fake;

    const PSK: [u8; 32] = [7; 32];

    /// Leaves a ticket for connections with these options. -> their cache key
    fn ticket_for(opts: &ClientOptions) -> String {
        let key = format!("order:{}", u64::from_be_bytes(random_bytes(8).try_into().unwrap()));
        tickets().lock().unwrap().entry((key.clone(), opts.trust_key())).or_default().push(Resume {
            ticket: vec![1; 40], psk: PSK.to_vec(), suite: Suite::Aes128, issued: Instant::now(), lifetime: 3600, age_add: 0,
            alpn: "h3".into(), early: false, params: Params::ours(b"12345678") });
        key
    }

    /// Runs a client against a server that sends `flight` (`ticket`: it accepts the client's). Does
    /// the client take the server for proven?
    fn handshake_with(flight: &str, opts: &ClientOptions, verify: crate::stdtls13::Verifier, ticket: bool) -> R<bool> {
        let opts = ClientOptions { alpn: vec!["h3".into()], ..opts.clone() };
        let key = ticket.then(|| ticket_for(&opts));
        let (mut c, ch, _) = TlsClient::new("localhost", opts, verify, Params::ours(b"abcdefgh").encode(), key);
        assert_eq!(c.resume.is_some(), ticket);
        let early = ticket.then(|| Suite::Aes128.extract(&[], &PSK));
        let (mut s, hello) = fake::Server::new(&ch, early.as_deref(), &Params::ours(b"12345678").encode());
        c.feed(Level::Initial, &hello)?;
        let mut done = false;
        for what in flight.split(", ") {
            done |= c.feed(Level::Handshake, &s.message(what))?.iter().any(|e| matches!(e, TlsEvent::Done));
        }
        Ok(done)
    }

    const GOOD: &str = "extensions, certificate, signature, finished";

    #[test]
    fn a_good_flight_is_taken() {
        let checked = ClientOptions::default();
        assert_eq!(handshake_with(GOOD, &checked, fake::accept, false), Ok(true));
        assert_eq!(handshake_with(GOOD, &checked, fake::refuse, false), Err("the check refused it".into()));
        assert_eq!(handshake_with(GOOD, &ClientOptions { insecure: true, ..Default::default() }, fake::refuse, false), Ok(true));
        assert_eq!(handshake_with("extensions, finished", &checked, fake::refuse, true), Ok(true));       // by the ticket
    }

    #[test]
    fn a_server_has_to_prove_who_it_is() {
        let mut taken = Vec::new();
        for insecure in [false, true] {
            let opts = ClientOptions { insecure, ..Default::default() };
            for (flight, why) in fake::BAD {
                for verify in [fake::refuse as crate::stdtls13::Verifier, fake::accept] {
                    if handshake_with(flight, &opts, verify, false).is_ok() { taken.push(format!("{why} (insecure: {insecure})")); }
                }
            }
        }
        // an accepted ticket takes the place of the certificate: none may come as well
        for flight in [GOOD, "extensions, certificate, finished", "extensions, signature, finished", "finished"] {
            if handshake_with(flight, &ClientOptions::default(), fake::accept, true).is_ok() { taken.push(format!("with a ticket: {flight}")); }
        }
        taken.dedup();
        assert!(taken.is_empty(), "taken: {taken:#?}");
    }

    #[test]
    fn handshake_data_at_the_wrong_time() {
        let hello = |ticket| {
            let (c, ch, _) = TlsClient::new("localhost", ClientOptions { alpn: vec!["h3".into()], ..Default::default() }, fake::accept,
                                            Params::ours(b"abcdefgh").encode(), None);
            let (s, sh) = fake::Server::new(&ch, ticket, &Params::ours(b"12345678").encode());
            (c, s, sh)
        };
        let early = [1u8; 32];
        assert!(hello(Some(&early[..])).0.feed(Level::Initial, &hello(Some(&early[..])).2).is_err());       // a ticket nobody offered
        // a second ServerHello, alone and in one piece with the first
        let (mut c, _, sh) = hello(None);
        c.feed(Level::Initial, &sh).unwrap();
        assert!(c.feed(Level::Initial, &sh).is_err());
        let (mut c, _, sh) = hello(None);
        assert!(c.feed(Level::Initial, &[&sh[..], &sh].concat()).is_err());
        // the start of a message before new keys, with the rest to come after them
        let (mut c, _, sh) = hello(None);
        assert!(c.feed(Level::Initial, &[&sh[..], &[8]].concat()).is_err());
        // the flight at the wrong level, before and after its end
        let (mut c, mut s, sh) = hello(None);
        c.feed(Level::Initial, &sh).unwrap();
        assert!(c.feed(Level::App, &s.message("extensions")).is_err());
        let (mut c, mut s, sh) = hello(None);
        c.feed(Level::Initial, &sh).unwrap();
        for what in GOOD.split(", ") { c.feed(Level::Handshake, &s.message(what)).unwrap(); }
        assert!(c.feed(Level::Handshake, &s.message("finished")).is_err());
    }

    #[test]
    fn a_retry_comes_once_and_changes_something() {
        let retry = |group: u16| {
            let mut b = [&[3u8, 3][..], &crate::stdtls13::HRR_RANDOM, &[0, 0x13, 0x01, 0]].concat();
            let mut e = Vec::new();
            ext(&mut e, 43, &[3, 4]);
            ext(&mut e, 51, &group.to_be_bytes());
            put16(&mut b, e.len());
            b.extend_from_slice(&e);
            handshake(2, &b)
        };
        let new = || TlsClient::new("localhost", ClientOptions::default(), fake::accept, vec![], None).0;
        assert!(new().feed(Level::Initial, &retry(0x001d)).is_err());           // the group it had offered
        let mut c = new();
        c.feed(Level::Initial, &retry(0x0017)).unwrap();
        assert!(c.feed(Level::Initial, &retry(0x001d)).is_err());
    }

    #[test]
    fn a_server_waits_for_the_clients_finished() {
        let (mut c, mut s) = pair(include_str!("../testdata/quic_ec_key.pem"), include_str!("../testdata/quic_ec_cert.pem"));
        while !c.is_open() { while let Some(d) = s.poll_send() { c.recv(&d); } }
        let first: Vec<_> = std::iter::from_fn(|| c.poll_send()).collect();     // its Finished is in here
        let id = c.open(false).unwrap();
        c.write(id, b"before Finished", true);
        let data: Vec<_> = std::iter::from_fn(|| c.poll_send()).collect();
        assert!(!data.is_empty() && data.iter().all(|d| d[0] & 0x80 == 0), "packets of 1-RTT data only");
        for d in &data { s.recv(d); }
        assert!(s.new_streams.is_empty() && !s.is_open());
        for d in &first { s.recv(d); }
        assert!(s.is_open());
        let got = std::cell::RefCell::new(Vec::new());
        pump(&mut c, &mut s, |_| false, |_, s| { let (d, fin) = s.read(id); got.borrow_mut().extend(d); fin });     // it comes again
        assert_eq!(got.borrow()[..], b"before Finished"[..]);
        // and handshake messages can't come as 0-RTT
        let (_, mut s) = pair(include_str!("../testdata/quic_ec_key.pem"), include_str!("../testdata/quic_ec_cert.pem"));
        s.in_early = true;
        assert!(s.frames(Level::App, &[0x06, 0, 1, 20]).is_err());
    }

    // ------------------------------------------------ the same through whole packets

    /// What became of a client: did it open, what stream data did it take, its first and its last
    /// error, and what the server was told.
    #[derive(Debug)]
    struct Fate { opened: bool, data: Vec<u8>, first: Option<String>, last: Option<String>, told: Option<String>, told_again: bool }

    /// Sends a client the ServerHello, `flight` and then stream data in real packets: `together` in
    /// one datagram, or each message in one of its own. "initial extensions" goes out at the Initial
    /// level; "hello" is the ServerHello again.
    fn in_packets(flight: &str, ticket: bool, together: bool, close_first: bool) -> Fate {
        let opts = ClientOptions { alpn: vec!["h3".into()], ..Default::default() };
        let mut c = Conn::client("localhost", opts.clone(), fake::accept, ticket.then(|| ticket_for(&opts)));
        let ch = c.queued_crypto(0);
        let (dcid, scid, _) = route(&c.poll_send().unwrap()).unwrap();
        // a server's connection for its packets, with the fake one's TLS
        let mut s = Conn::server(&dcid, &scid.unwrap(), std::sync::Arc::new(fake::identity()), vec!["h3".into()], None);
        s.validated = true;
        let params = match &s.tls { Tls::Server(t) => t.params.encode(), _ => unreachable!() };
        let early = ticket.then(|| Suite::Aes128.extract(&[], &PSK));
        let (mut tls, hello) = fake::Server::new(&ch, early.as_deref(), &params);
        let (s_hs, c_hs) = tls.handshake_secrets();
        s.spaces[1].tx = Some(PKeys::new(Suite::Aes128, &s_hs));
        s.spaces[1].rx = Some(PKeys::new(Suite::Aes128, &c_hs));
        if close_first { c.close(0x100, "", true); }

        let mut fate = Fate { opened: false, data: vec![], first: None, last: None, told: None, told_again: false };
        let mut deliver = |c: &mut Conn, d: &[u8]| {
            c.recv(d);
            fate.opened |= c.is_open();
            if fate.first.is_none() { fate.first = c.error.clone(); }
            for id in [3, 7] { fate.data.extend(c.read(id).0); }
        };
        let flush = |s: &mut Conn| std::iter::from_fn(|| s.poll_send()).collect::<Vec<_>>().concat();
        s.spaces[0].crypto_tx.write(&hello);
        let mut all = Vec::new();
        for what in flight.split(", ") {
            if !together { let d = flush(&mut s); deliver(&mut c, &d); }
            match what {
                "hello" => s.spaces[0].crypto_tx.write(&hello),
                _ => match what.strip_prefix("initial ") {
                    Some(what) => s.spaces[0].crypto_tx.write(&tls.message(what)),
                    None => s.spaces[1].crypto_tx.write(&tls.message(what)),
                },
            }
        }
        all.extend(flush(&mut s));
        s.spaces[2].tx = Some(PKeys::new(Suite::Aes128, &tls.data_secret()));
        let stream = |s: &mut Conn, id: u8| s.build(Level::App, [&[0x0b, id, 6][..], b"secret"].concat(), vec![], true, usize::MAX, false).unwrap().0;
        if together { all.extend(stream(&mut s, 3)); }
        deliver(&mut c, &all);
        let d = stream(&mut s, 7);
        deliver(&mut c, &d);
        fate.last = c.error.clone();
        if c.state == State::Closing {
            // the first close gets lost; what the server goes on sending makes the client repeat it
            let first = c.poll_send();
            let d = stream(&mut s, 11);
            let again = (0..8).find_map(|_| { c.recv(&d); c.poll_send() });          // (it does so less and less often)
            fate.told_again = first.is_some() && again.is_some();
            if let Some(d) = again { s.recv(&d); }
            fate.told = s.error.clone();
        }
        fate
    }

    /// Each flight, and each again with one of its messages not counted by the server.
    fn variants(flight: &str) -> Vec<String> {
        let parts: Vec<&str> = flight.split(", ").collect();
        let but = |i: usize| parts.iter().enumerate().map(|(k, p)| if k == i { format!("({p})") } else { p.to_string() }).collect::<Vec<_>>().join(", ");
        std::iter::once(flight.to_string()).chain((0..parts.len()).map(but)).collect()
    }

    #[test]
    fn an_error_in_the_handshake_ends_the_connection() {
        for together in [true, false] {
            for (flight, ticket) in [(GOOD, false), ("extensions, finished", true)] {
                let f = in_packets(flight, ticket, together, false);
                assert!(f.opened && !f.data.is_empty() && f.last.is_none(), "{flight}: {f:?}");
            }
        }
        let bad = fake::BAD.iter().map(|(flight, _)| (*flight, false)).chain([
            ("hello, extensions, certificate, signature, finished", false),
            ("initial extensions, certificate, signature, finished", false),
            ("initial (extensions), extensions, certificate, signature, finished", false),
            ("extensions, certificate, signature, finished", true),
            ("extensions, certificate, finished", true),
            ("extensions, signature, finished", true),
        ]);
        let mut wrong = Vec::new();
        for (flight, ticket) in bad {
            for flight in if flight.contains("initial") || flight.contains("hello") { vec![flight.to_string()] } else { variants(flight) } {
                for together in [true, false] {
                    let f = in_packets(&flight, ticket, together, false);
                    let right = !f.opened && f.data.is_empty() && f.first.is_some() && f.first == f.last && f.told.is_some() && f.told_again;
                    if !right { wrong.push(format!("{flight} (ticket: {ticket}, together: {together}): {f:?}")); }
                }
            }
        }
        assert!(wrong.is_empty(), "{} went wrong:\n{}", wrong.len(), wrong.join("\n"));
    }

    #[test]
    fn a_closed_client_stays_closed() {
        for together in [true, false] {
            let f = in_packets(GOOD, false, together, true);
            assert!(!f.opened && f.data.is_empty() && f.last.is_none(), "{f:?}");
        }
        // while it's closing, the other side's close is all that counts
        let (mut c, mut s) = pair(include_str!("../testdata/quic_ec_key.pem"), include_str!("../testdata/quic_ec_cert.pem"));
        pump(&mut c, &mut s, |_| false, |c, s| c.is_open() && s.is_open() && c.confirmed);
        c.close(0x100, "", true);
        s.close(0x100, "", true);
        c.recv(&s.poll_send().unwrap());
        assert!(c.is_closed() && c.error.is_none());
    }

    #[test]
    fn a_wrong_finished_ends_the_server_too() {
        let (mut c, mut s) = pair(include_str!("../testdata/quic_ec_key.pem"), include_str!("../testdata/quic_ec_cert.pem"));
        while !c.is_open() { while let Some(d) = s.poll_send() { c.recv(&d); } }
        let right = c.queued_crypto(1);
        let mut wrong = right.clone();
        *wrong.last_mut().unwrap() ^= 1;
        let mut send = |c: &mut Conn, off: usize, m: &[u8]| {
            let frame = [&[0x06, off as u8, m.len() as u8][..], m].concat();
            let d = c.build(Level::Handshake, frame, vec![], true, usize::MAX, false).unwrap().0;
            s.recv(&d);
            (s.is_open(), s.error.clone())
        };
        let (open, error) = send(&mut c, 0, &wrong);
        assert!(!open && error.as_ref().unwrap().contains("Finished"), "{error:?}");
        assert_eq!(send(&mut c, wrong.len(), &right), (false, error));
        c.recv(&s.poll_send().unwrap());
        assert!(c.is_closed());
    }
}
