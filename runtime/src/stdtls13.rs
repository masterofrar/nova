//! A TLS 1.3 client (RFC 8446) built on Nova's own cryptography: X25519 / P-256 key exchange,
//! AES-128/256-GCM and ChaCha20-Poly1305, server signatures with ECDSA P-256, RSA-PSS and Ed25519.
//! macOS uses it because Apple's SecureTransport stops at TLS 1.2; the certificate chain is still
//! checked by the system (SecTrust). A server that only speaks TLS 1.2 gets SecureTransport instead.

use crate::stdcrypto::{chacha_open, chacha_seal, gcm_open, gcm_seal, random_bytes, Aes, Digest, Hmac, Sha256, Sha384};
use crate::stdtls::{ClientOptions, Engine, Io};
use std::io::{ErrorKind, Read, Write};
use std::net::TcpStream;

/// The error that means: use TLS 1.2 (the server doesn't speak 1.3, or no algorithm fits).
pub const FALLBACK: &str = "\u{1}tls12";

/// Checks the server's certificate chain (leaf first) for a host name.
pub type Verifier = fn(&[Vec<u8>], &str, &ClientOptions) -> Result<(), String>;

#[derive(Clone, Copy, PartialEq)]
pub(crate) enum Suite { Aes128, Aes256, Chacha }

impl Suite {
    pub(crate) fn from(id: u16) -> Option<Suite> { match id { 0x1301 => Some(Suite::Aes128), 0x1302 => Some(Suite::Aes256), 0x1303 => Some(Suite::Chacha), _ => None } }
    pub(crate) fn sha384(self) -> bool { self == Suite::Aes256 }
    pub(crate) fn hash_len(self) -> usize { if self.sha384() { 48 } else { 32 } }
    pub(crate) fn key_len(self) -> usize { if self == Suite::Aes128 { 16 } else { 32 } }
    pub(crate) fn hash(self, data: &[u8]) -> Vec<u8> { if self.sha384() { Sha384::hash(data) } else { Sha256::hash(data) } }
    pub(crate) fn hmac(self, key: &[u8], data: &[u8]) -> Vec<u8> { if self.sha384() { Hmac::<Sha384>::mac(key, data) } else { Hmac::<Sha256>::mac(key, data) } }
    pub(crate) fn extract(self, salt: &[u8], ikm: &[u8]) -> Vec<u8> {
        let zeros = vec![0u8; self.hash_len()];
        self.hmac(if salt.is_empty() { &zeros } else { salt }, ikm)
    }
    pub(crate) fn expand(self, prk: &[u8], info: &[u8], len: usize) -> Vec<u8> {
        let mut out = Vec::new();
        let mut t = Vec::new();
        let mut i = 1u8;
        while out.len() < len {
            let mut m = t.clone();
            m.extend_from_slice(info);
            m.push(i);
            t = self.hmac(prk, &m);
            out.extend_from_slice(&t);
            i += 1;
        }
        out.truncate(len);
        out
    }
    pub(crate) fn expand_label(self, secret: &[u8], label: &str, ctx: &[u8], len: usize) -> Vec<u8> {
        let full = format!("tls13 {}", label);
        let mut info = (len as u16).to_be_bytes().to_vec();
        info.push(full.len() as u8);
        info.extend_from_slice(full.as_bytes());
        info.push(ctx.len() as u8);
        info.extend_from_slice(ctx);
        self.expand(secret, &info, len)
    }
    pub(crate) fn derive(self, secret: &[u8], label: &str, transcript: &[u8]) -> Vec<u8> {
        self.expand_label(secret, label, &self.hash(transcript), self.hash_len())
    }
}

enum Aead { Aes(Aes), Chacha([u8; 32]) }

struct Keys { aead: Aead, iv: [u8; 12], seq: u64, suite: Suite, secret: Vec<u8> }

impl Keys {
    fn new(suite: Suite, secret: &[u8]) -> Keys {
        let key = suite.expand_label(secret, "key", b"", suite.key_len());
        let iv: [u8; 12] = suite.expand_label(secret, "iv", b"", 12).try_into().unwrap();
        let aead = match suite { Suite::Chacha => Aead::Chacha(key.try_into().unwrap()), _ => Aead::Aes(Aes::new(&key).unwrap()) };
        Keys { aead, iv, seq: 0, suite, secret: secret.to_vec() }
    }
    fn next_nonce(&mut self) -> [u8; 12] {
        let mut n = self.iv;
        for (i, b) in self.seq.to_be_bytes().iter().enumerate() { n[4 + i] ^= b; }
        self.seq += 1;
        n
    }
    fn seal(&mut self, kind: u8, data: &[u8]) -> Vec<u8> {
        let mut inner = data.to_vec();
        inner.push(kind);
        let len = inner.len() + 16;
        let header = [23u8, 3, 3, (len >> 8) as u8, len as u8];
        let nonce = self.next_nonce();
        let sealed = match &self.aead { Aead::Aes(a) => gcm_seal(a, &nonce, &inner, &header), Aead::Chacha(k) => chacha_seal(k, &nonce, &inner, &header) };
        let mut rec = header.to_vec();
        rec.extend_from_slice(&sealed);
        rec
    }
    fn open(&mut self, header: &[u8], body: &[u8]) -> Result<(u8, Vec<u8>), String> {
        let nonce = self.next_nonce();
        let mut plain = match &self.aead { Aead::Aes(a) => gcm_open(a, &nonce, body, header), Aead::Chacha(k) => chacha_open(k, &nonce, body, header) }
            .ok_or("a TLS record failed its integrity check")?;
        while plain.last() == Some(&0) { plain.pop(); }
        let kind = plain.pop().ok_or("an empty TLS record")?;
        Ok((kind, plain))
    }
    fn update(&mut self) {
        let next = self.suite.expand_label(&self.secret, "traffic upd", b"", self.suite.hash_len());
        *self = Keys::new(self.suite, &next);
    }
}

// ---------------------------------------------------------------- byte helpers

pub(crate) fn u16be(b: &[u8], p: usize) -> Result<usize, String> { b.get(p..p + 2).map(|x| ((x[0] as usize) << 8) | x[1] as usize).ok_or_else(short) }
pub(crate) fn u24be(b: &[u8], p: usize) -> Result<usize, String> { b.get(p..p + 3).map(|x| ((x[0] as usize) << 16) | ((x[1] as usize) << 8) | x[2] as usize).ok_or_else(short) }
pub(crate) fn short() -> String { "the server sent a truncated TLS message".into() }
pub(crate) fn put16(v: &mut Vec<u8>, x: usize) { v.extend_from_slice(&(x as u16).to_be_bytes()); }
pub(crate) fn put24(v: &mut Vec<u8>, x: usize) { v.extend_from_slice(&(x as u32).to_be_bytes()[1..]); }
pub(crate) fn ext(v: &mut Vec<u8>, id: u16, body: &[u8]) { put16(v, id as usize); put16(v, body.len()); v.extend_from_slice(body); }
pub(crate) fn handshake(kind: u8, body: &[u8]) -> Vec<u8> { let mut m = vec![kind]; put24(&mut m, body.len()); m.extend_from_slice(body); m }

pub(crate) const HRR_RANDOM: [u8; 32] = [0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
                              0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c];

pub(crate) fn alert_text(code: u8) -> String {
    let m = match code {
        40 => "the server couldn't agree on TLS settings (handshake failure)",
        42 | 43 | 44 | 45 | 46 => "a certificate problem was reported by the server",
        48 => "the server doesn't trust this connection (unknown CA)",
        70 => "the server rejected the TLS version",
        80 => "the server had an internal error",
        112 => "the server doesn't know this host name",
        _ => "",
    };
    if m.is_empty() { format!("the server ended the TLS handshake (alert {})", code) } else { m.to_string() }
}

// ---------------------------------------------------------------- the server's flight

/// The order of a server's handshake messages (RFC 8446, 2 and 4.4), for TLS over TCP and in QUIC:
/// each comes once and in its place, and Finished counts only from a server that has proved who it is.
pub(crate) mod order {
    use super::*;

    /// The server has proved who it is. Nothing outside this module can make one: `signature` does,
    /// when all its checks have passed, and `extensions`, when the server took a ticket that an
    /// earlier, checked connection left.
    struct Proven(());

    enum Step {
        Hello,
        Extensions { ticket: bool },
        Certificate { request: bool },          // a CertificateRequest may still come before it
        Signature,
        Finished(Proven),
        Over,
        Failed,
    }

    pub(crate) struct Order { step: Step, retry: Option<Suite>, chain: Vec<Vec<u8>> }

    /// What a server has to prove, and against what.
    pub(crate) struct Check<'a> { pub(crate) name: &'a str, pub(crate) opts: &'a ClientOptions, pub(crate) verify: Verifier }

    fn wrong(what: &str) -> String { format!("the server's TLS messages are out of order ({what})") }

    impl Order {
        pub(crate) fn new() -> Order { Order { step: Step::Hello, retry: None, chain: Vec::new() } }

        /// After any error nothing more is taken from this server.
        pub(crate) fn fail(&mut self) { self.step = Step::Failed; }

        /// The step whose turn it is. It's `Failed` until the message has passed and sets the next one.
        fn take(&mut self) -> Step { std::mem::replace(&mut self.step, Step::Failed) }

        /// Has the server's flight ended, with everything in it right?
        pub(crate) fn is_over(&self) -> bool { matches!(self.step, Step::Over) }

        /// A HelloRetryRequest: at most one, and it has to change something.
        pub(crate) fn retry(&mut self, suite: Suite, offered: u16, group: u16) -> Result<(), String> {
            let Step::Hello = self.take() else { return Err(wrong("HelloRetryRequest")) };
            if self.retry.is_some() { return Err("the server asked twice to retry the TLS handshake".into()); }
            if group == offered { return Err("the server asked to retry the TLS handshake with the same key exchange".into()); }
            self.retry = Some(suite);
            self.step = Step::Hello;
            Ok(())
        }

        /// The ServerHello; `ticket`: it accepts the ticket that the client offered.
        pub(crate) fn hello(&mut self, suite: Suite, ticket: bool) -> Result<(), String> {
            let Step::Hello = self.take() else { return Err(wrong("ServerHello")) };
            if self.retry.is_some_and(|s| s != suite) { return Err("the server changed the TLS cipher suite after a retry".into()); }
            self.step = Step::Extensions { ticket };
            Ok(())
        }

        pub(crate) fn extensions(&mut self) -> Result<(), String> {
            let Step::Extensions { ticket } = self.take() else { return Err(wrong("EncryptedExtensions")) };
            self.step = if ticket { Step::Finished(Proven(())) } else { Step::Certificate { request: true } };
            Ok(())
        }

        pub(crate) fn certificate_request(&mut self) -> Result<(), String> {
            let Step::Certificate { request: true } = self.take() else { return Err(wrong("CertificateRequest")) };
            self.step = Step::Certificate { request: false };
            Ok(())
        }

        pub(crate) fn certificate(&mut self, body: &[u8]) -> Result<(), String> {
            let Step::Certificate { .. } = self.take() else { return Err(wrong("Certificate")) };
            let ctx = *body.first().ok_or_else(short)? as usize;
            let mut p = 1 + ctx;
            let end = p + 3 + u24be(body, p)?;
            p += 3;
            while p + 3 <= end {
                let l = u24be(body, p)?;
                self.chain.push(body.get(p + 3..p + 3 + l).ok_or_else(short)?.to_vec());
                p += 3 + l;
                p += 2 + u16be(body, p)?;                             // per-certificate extensions
            }
            if self.chain.is_empty() { return Err("the server sent no certificate".into()); }
            self.step = Step::Signature;
            Ok(())
        }

        /// CertificateVerify: the server has the certificate's key, and the certificate is good for
        /// this server (`opts.insecure` leaves out only the second).
        pub(crate) fn signature(&mut self, body: &[u8], suite: Suite, transcript: &[u8], check: Check) -> Result<(), String> {
            let Step::Signature = self.take() else { return Err(wrong("CertificateVerify")) };
            let scheme = u16be(body, 0)? as u16;
            let sig = body.get(4..4 + u16be(body, 2)?).ok_or_else(short)?;
            let mut content = vec![0x20u8; 64];
            content.extend_from_slice(b"TLS 1.3, server CertificateVerify\0");
            content.extend_from_slice(&suite.hash(transcript));
            check_signature(self.chain.first().ok_or("the server sent no certificate")?, scheme, sig, &content)?;
            if !check.opts.insecure { (check.verify)(&self.chain, check.name, check.opts)?; }
            self.step = Step::Finished(Proven(()));
            Ok(())
        }

        /// Finished: both sides saw the same messages.
        pub(crate) fn finished(&mut self, body: &[u8], suite: Suite, secret: &[u8], transcript: &[u8]) -> Result<(), String> {
            let Step::Finished(Proven(())) = self.take() else { return Err(wrong("Finished")) };
            let key = suite.expand_label(secret, "finished", b"", suite.hash_len());
            let want = suite.hmac(&key, &suite.hash(transcript));
            if !crate::stdcrypto::ct_eq(&want, body) { return Err("the server's TLS Finished message is wrong".into()); }
            self.step = Step::Over;
            Ok(())
        }
    }
}

/// Handshake bytes that were left when the keys changed: a message can't go on under new ones.
pub(crate) const BEFORE_NEW_KEYS: &str = "the server sent TLS handshake data before new keys that belongs to no message";

// ---------------------------------------------------------------- the handshake

struct Conn<'a> { sock: &'a TcpStream, buf: Vec<u8> }

impl<'a> Conn<'a> {
    /// The next record: (type, header, body).
    fn record(&mut self) -> Result<(u8, Vec<u8>, Vec<u8>), String> {
        loop {
            if self.buf.len() >= 5 {
                let len = ((self.buf[3] as usize) << 8) | self.buf[4] as usize;
                if len > 16384 + 256 { return Err("the server sent an oversized TLS record".into()); }
                if self.buf.len() >= 5 + len {
                    let header = self.buf[..5].to_vec();
                    let body = self.buf[5..5 + len].to_vec();
                    self.buf.drain(..5 + len);
                    return Ok((header[0], header, body));
                }
            }
            let mut tmp = [0u8; 16384];
            match (&*self.sock).read(&mut tmp) {
                Ok(0) => return Err("the connection closed during the TLS handshake".into()),
                Ok(n) => self.buf.extend_from_slice(&tmp[..n]),
                Err(e) if e.kind() == ErrorKind::Interrupted => {}
                Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => return Err("the TLS handshake timed out".into()),
                Err(e) => return Err(format!("the TLS handshake failed: {}", e)),
            }
        }
    }
    fn send(&self, data: &[u8]) -> Result<(), String> { (&*self.sock).write_all(data).map_err(|e| format!("the TLS handshake failed: {}", e)) }
}

pub(crate) enum Share { X25519([u8; 32]), P256(crate::stdpk::EcPriv) }

impl Share {
    pub(crate) fn new(group: u16) -> Share {
        if group == 0x0017 { Share::P256(crate::stdpk::EcPriv::generate(crate::stdpk::CurveId::P256)) }
        else { Share::X25519(random_bytes(32).try_into().unwrap()) }
    }
    pub(crate) fn group(&self) -> u16 { match self { Share::X25519(_) => 0x001d, Share::P256(_) => 0x0017 } }
    pub(crate) fn public(&self) -> Vec<u8> { match self { Share::X25519(k) => crate::stdcurve::x25519_base(k).to_vec(), Share::P256(k) => k.pub_.point() } }
    pub(crate) fn shared(&self, peer: &[u8]) -> Result<Vec<u8>, String> {
        match self {
            Share::X25519(k) => {
                let p: [u8; 32] = peer.try_into().map_err(|_| "bad X25519 key share")?;
                let s = crate::stdcurve::x25519(k, &p);
                if s.iter().all(|&b| b == 0) { return Err("bad X25519 key share".into()); }
                Ok(s.to_vec())
            }
            Share::P256(k) => k.shared_secret(&crate::stdpk::EcPub::from_point(crate::stdpk::CurveId::P256, peer)?),
        }
    }
}

pub(crate) fn client_hello(host: &str, alpn: &[String], share: &Share, session_id: &[u8], cookie: Option<&[u8]>, extra: &[u8]) -> Vec<u8> {
    let mut b = vec![3u8, 3];
    b.extend_from_slice(&random_bytes(32));
    b.push(session_id.len() as u8);
    b.extend_from_slice(session_id);
    b.extend_from_slice(&[0, 6, 0x13, 0x01, 0x13, 0x02, 0x13, 0x03, 1, 0]);
    let mut e = Vec::new();
    if host.parse::<std::net::IpAddr>().is_err() && !host.is_empty() {
        let mut sni = Vec::new();
        put16(&mut sni, host.len() + 3);
        sni.push(0);
        put16(&mut sni, host.len());
        sni.extend_from_slice(host.as_bytes());
        ext(&mut e, 0, &sni);
    }
    ext(&mut e, 10, &[0, 4, 0x00, 0x1d, 0x00, 0x17]);                                     // groups
    ext(&mut e, 13, &[0, 16, 0x04, 0x03, 0x05, 0x03, 0x06, 0x03, 0x08, 0x04, 0x08, 0x05, 0x08, 0x06, 0x08, 0x07, 0x04, 0x01]);  // signatures
    ext(&mut e, 43, &[2, 3, 4]);                                                          // TLS 1.3 only
    ext(&mut e, 45, &[1, 1]);                                                             // psk_dhe_ke
    let pk = share.public();
    let mut ks = Vec::new();
    put16(&mut ks, pk.len() + 4);
    put16(&mut ks, share.group() as usize);
    put16(&mut ks, pk.len());
    ks.extend_from_slice(&pk);
    ext(&mut e, 51, &ks);
    if !alpn.is_empty() {
        let mut list = Vec::new();
        for p in alpn { list.push(p.len() as u8); list.extend_from_slice(p.as_bytes()); }
        let mut a = Vec::new();
        put16(&mut a, list.len());
        a.extend_from_slice(&list);
        ext(&mut e, 16, &a);
    }
    if let Some(c) = cookie { ext(&mut e, 44, c); }
    e.extend_from_slice(extra);
    put16(&mut b, e.len());
    b.extend_from_slice(&e);
    handshake(1, &b)
}

pub(crate) struct ServerHello { pub(crate) suite: u16, pub(crate) version13: bool, pub(crate) share: Option<(u16, Vec<u8>)>, pub(crate) cookie: Option<Vec<u8>>, pub(crate) hrr: bool, pub(crate) quic_params: Option<Vec<u8>>, pub(crate) psk: bool }

pub(crate) fn parse_server_hello(m: &[u8]) -> Result<ServerHello, String> {
    let random = m.get(2..34).ok_or_else(short)?;
    let sid = *m.get(34).ok_or_else(short)? as usize;
    let mut p = 35 + sid;
    let suite = u16be(m, p)? as u16;
    p += 3;
    let mut sh = ServerHello { suite, version13: false, share: None, cookie: None, hrr: random == HRR_RANDOM, quic_params: None, psk: false };
    if p >= m.len() { return Ok(sh); }
    let end = p + 2 + u16be(m, p)?;
    p += 2;
    while p + 4 <= end {
        let (id, len) = (u16be(m, p)?, u16be(m, p + 2)?);
        let body = m.get(p + 4..p + 4 + len).ok_or_else(short)?;
        match id {
            43 => sh.version13 = body == [3, 4],
            51 => {
                let g = u16be(body, 0)? as u16;
                sh.share = Some((g, if body.len() > 2 { body.get(4..4 + u16be(body, 2)?).ok_or_else(short)?.to_vec() } else { vec![] }));
            }
            44 => sh.cookie = Some(body.to_vec()),
            41 => sh.psk = body == [0, 0],
            _ => {}
        }
        p += 4 + len;
    }
    Ok(sh)
}

/// Check the server's CertificateVerify signature over the transcript.
pub(crate) fn check_signature(cert: &[u8], scheme: u16, sig: &[u8], content: &[u8]) -> Result<(), String> {
    use crate::stdpk::{parse_spki, spki_of_cert, AnyPub, OID_ED25519};
    let spki = spki_of_cert(cert)?;
    let ok = match scheme {
        0x0807 => {
            // Ed25519: the SPKI is SEQ { SEQ { OID 1.3.101.112 }, BIT STRING key }
            if !spki.windows(3).any(|w| w == OID_ED25519) { return Err(FALLBACK.into()); }
            let key: [u8; 32] = spki[spki.len() - 32..].try_into().unwrap();
            let s: [u8; 64] = sig.try_into().map_err(|_| "bad Ed25519 signature")?;
            crate::stdcurve::ed25519_verify(&key, content, &s)
        }
        _ => match parse_spki(&spki) {
            // ECDSA: the curve fixes the hash (P-256/SHA-256, P-384/SHA-384, P-521/SHA-512)
            Ok(AnyPub::Ec(k)) if (scheme, k.curve) == (0x0403, crate::stdpk::CurveId::P256)
                || (scheme, k.curve) == (0x0503, crate::stdpk::CurveId::P384)
                || (scheme, k.curve) == (0x0603, crate::stdpk::CurveId::P521) => k.verify_der(content, sig),
            Ok(AnyPub::Rsa(k)) if scheme == 0x0804 => k.verify_pss_salt::<Sha256>(content, sig, Some(32)),
            Ok(AnyPub::Rsa(k)) if scheme == 0x0805 => k.verify_pss_salt::<Sha384>(content, sig, Some(48)),
            Ok(AnyPub::Rsa(k)) if scheme == 0x0806 => k.verify_pss_salt::<crate::stdcrypto::Sha512>(content, sig, Some(64)),
            Ok(_) => return Err("the server signed with an algorithm that doesn't match its certificate".into()),
            Err(_) => return Err(FALLBACK.into()),               // a key type Nova's TLS 1.3 doesn't know: use TLS 1.2
        },
    };
    if ok { Ok(()) } else { Err("the server's TLS signature is wrong".into()) }
}

/// Run a TLS 1.3 client handshake on a connected (blocking, with timeouts) socket.
pub fn client(sock: &TcpStream, host: &str, opts: &ClientOptions, verify: Verifier) -> Result<Box<dyn Engine>, String> {
    let name = opts.server_name.clone().unwrap_or_else(|| host.to_string());
    let mut c = Conn { sock, buf: Vec::new() };
    let session_id = random_bytes(32);
    let mut share = Share::new(0x001d);
    let ch1 = client_hello(&name, &opts.alpn, &share, &session_id, None, &[]);
    c.send(&[&[22u8, 3, 1][..], &(ch1.len() as u16).to_be_bytes(), &ch1].concat())?;
    let mut transcript = ch1.clone();
    let mut hs = Vec::new();             // handshake bytes not yet parsed
    let mut order = order::Order::new();
    // ServerHello (maybe a HelloRetryRequest first)
    let (suite, sh) = loop {
        let (kind, _, body) = c.record()?;
        match kind {
            22 => hs.extend_from_slice(&body),
            20 => continue,                          // ChangeCipherSpec after a HelloRetryRequest
            21 => return Err(if matches!(body.get(1), Some(40) | Some(70)) { FALLBACK.into() } else { alert_text(body.get(1).copied().unwrap_or(0)) }),
            _ => return Err("the server didn't answer like a TLS server".into()),
        }
        if hs.len() < 4 { continue; }
        let len = u24be(&hs, 1)?;
        if hs.len() < 4 + len { continue; }
        let msg: Vec<u8> = hs.drain(..4 + len).collect();
        if msg[0] != 2 { return Err("the server didn't answer like a TLS server".into()); }
        let sh = parse_server_hello(&msg[4..])?;
        if !sh.version13 { return Err(FALLBACK.into()); }
        let suite = Suite::from(sh.suite).ok_or(FALLBACK)?;
        if sh.hrr {
            // HelloRetryRequest: offer the group the server asked for
            let g = sh.share.as_ref().map(|s| s.0).ok_or(FALLBACK)?;
            if g != 0x0017 && g != 0x001d { return Err(FALLBACK.into()); }
            order.retry(suite, share.group(), g)?;
            share = Share::new(g);
            let mut t = vec![254u8, 0, 0, suite.hash_len() as u8];
            t.extend_from_slice(&suite.hash(&transcript));
            t.extend_from_slice(&msg);
            let ch2 = client_hello(&name, &opts.alpn, &share, &session_id, sh.cookie.as_deref(), &[]);
            t.extend_from_slice(&ch2);
            transcript = t;
            c.send(&[&[20u8, 3, 3, 0, 1, 1][..], &[22u8, 3, 3], &(ch2.len() as u16).to_be_bytes(), &ch2].concat())?;
            continue;
        }
        if sh.psk { return Err("the server accepted a ticket Nova didn't offer".into()); }
        order.hello(suite, false)?;
        transcript.extend_from_slice(&msg);
        break (suite, sh);
    };
    if !hs.is_empty() { return Err(BEFORE_NEW_KEYS.into()); }
    let (group, peer) = sh.share.ok_or("the server sent no key share")?;
    if group != share.group() { return Err("the server answered with a key share Nova didn't offer".into()); }
    let ecdhe = share.shared(&peer)?;
    // handshake keys
    let early = suite.extract(&[], &vec![0u8; suite.hash_len()]);
    let derived = suite.derive(&early, "derived", b"");
    let hs_secret = suite.extract(&derived, &ecdhe);
    let c_hs = suite.derive(&hs_secret, "c hs traffic", &transcript);
    let s_hs = suite.derive(&hs_secret, "s hs traffic", &transcript);
    let mut rk = Keys::new(suite, &s_hs);
    let mut wk = Keys::new(suite, &c_hs);
    // the encrypted part: EncryptedExtensions, [CertificateRequest], Certificate, CertificateVerify, Finished
    let mut alpn = None;
    let mut cert_requested = false;
    loop {
        // the next complete handshake message, reading records as needed
        while hs.len() < 4 || hs.len() < 4 + u24be(&hs, 1)? {
            let (kind, header, body) = c.record()?;
            match kind {
                20 => continue,                                       // ChangeCipherSpec (compatibility)
                23 => {
                    let (inner, plain) = rk.open(&header, &body)?;
                    match inner {
                        22 => hs.extend_from_slice(&plain),
                        21 => return Err(alert_text(plain.get(1).copied().unwrap_or(0))),
                        _ => return Err("unexpected data during the TLS handshake".into()),
                    }
                }
                21 => return Err(alert_text(body.get(1).copied().unwrap_or(0))),
                _ => return Err("unexpected data during the TLS handshake".into()),
            }
        }
        let len = u24be(&hs, 1)?;
        let msg: Vec<u8> = hs.drain(..4 + len).collect();
        let body = &msg[4..];
        match msg[0] {
            8 => {                                                    // EncryptedExtensions
                order.extensions()?;
                let end = 2 + u16be(body, 0)?;
                let mut p = 2;
                while p + 4 <= end {
                    let (id, l) = (u16be(body, p)?, u16be(body, p + 2)?);
                    if id == 16 {
                        let n = *body.get(p + 6).ok_or_else(short)? as usize;
                        alpn = Some(String::from_utf8_lossy(body.get(p + 7..p + 7 + n).ok_or_else(short)?).into_owned());
                    }
                    p += 4 + l;
                }
                transcript.extend_from_slice(&msg);
            }
            13 => { order.certificate_request()?; cert_requested = true; transcript.extend_from_slice(&msg); }
            11 => { order.certificate(body)?; transcript.extend_from_slice(&msg); }
            15 => {                                                   // CertificateVerify
                order.signature(body, suite, &transcript, order::Check { name: &name, opts, verify })?;
                transcript.extend_from_slice(&msg);
            }
            20 => {
                order.finished(body, suite, &s_hs, &transcript)?;
                transcript.extend_from_slice(&msg);
                break;
            }
            _ => return Err(format!("unexpected TLS handshake message {}", msg[0])),
        }
    }
    if !order.is_over() || !hs.is_empty() { return Err(BEFORE_NEW_KEYS.into()); }
    // application keys (from the transcript through the server's Finished)
    let derived2 = suite.derive(&hs_secret, "derived", b"");
    let master = suite.extract(&derived2, &vec![0u8; suite.hash_len()]);
    let c_ap = suite.derive(&master, "c ap traffic", &transcript);
    let s_ap = suite.derive(&master, "s ap traffic", &transcript);
    // our flight: (an empty Certificate if asked), Finished
    let mut flight = vec![20u8, 3, 3, 0, 1, 1];          // ChangeCipherSpec, for middleboxes
    if cert_requested {
        let empty = handshake(11, &[0, 0, 0, 0]);
        flight.extend_from_slice(&wk.seal(22, &empty));
        transcript.extend_from_slice(&empty);
    }
    let fk = suite.expand_label(&c_hs, "finished", b"", suite.hash_len());
    let fin = handshake(20, &suite.hmac(&fk, &suite.hash(&transcript)));
    flight.extend_from_slice(&wk.seal(22, &fin));
    c.send(&flight)?;
    if let Some(a) = &alpn {
        if !opts.alpn.contains(a) { return Err("the server chose an ALPN protocol Nova didn't offer".into()); }
    }
    Ok(Box::new(Tls13 {
        sock: sock.try_clone().map_err(|e| e.to_string())?, rbuf: c.buf, plain: Vec::new(), hs: Vec::new(),
        rk: Keys::new(suite, &s_ap), wk: Keys::new(suite, &c_ap), out: Vec::new(), accepted: None, alpn, closed: false,
    }))
}

// ---------------------------------------------------------------- after the handshake

pub struct Tls13 { sock: TcpStream, rbuf: Vec<u8>, plain: Vec<u8>, hs: Vec<u8>, rk: Keys, wk: Keys, out: Vec<u8>,
                   accepted: Option<usize>,          // how much of a `write` is in `out`, until all of it is sent
                   alpn: Option<String>, closed: bool }

impl Tls13 {
    fn flush(&mut self) -> Result<bool, String> {
        while !self.out.is_empty() {
            match (&self.sock).write(&self.out) {
                Ok(0) => return Err("the TLS connection was closed".into()),
                Ok(n) => { self.out.drain(..n); }
                Err(e) if e.kind() == ErrorKind::WouldBlock => return Ok(false),
                Err(e) if e.kind() == ErrorKind::Interrupted => {}
                Err(e) => return Err(e.to_string()),
            }
        }
        Ok(true)
    }

    fn post_handshake(&mut self) -> Result<(), String> {
        while self.hs.len() >= 4 && self.hs.len() >= 4 + u24be(&self.hs, 1)? {
            let len = u24be(&self.hs, 1)?;
            let msg: Vec<u8> = self.hs.drain(..4 + len).collect();
            if msg[0] == 24 {                                         // KeyUpdate
                if !self.hs.is_empty() { return Err(BEFORE_NEW_KEYS.into()); }
                self.rk.update();
                if msg.get(4) == Some(&1) {
                    let rec = self.wk.seal(22, &handshake(24, &[0]));
                    self.out.extend_from_slice(&rec);
                    self.wk.update();
                    let _ = self.flush()?;
                }
            }                                                         // NewSessionTicket: not used
        }
        Ok(())
    }
}

impl Engine for Tls13 {
    fn read(&mut self, buf: &mut [u8]) -> Result<Io<usize>, String> {
        loop {
            if !self.plain.is_empty() {
                let n = buf.len().min(self.plain.len());
                buf[..n].copy_from_slice(&self.plain[..n]);
                self.plain.drain(..n);
                return Ok(Io::Done(n));
            }
            if self.closed { return Ok(Io::Done(0)); }
            if self.rbuf.len() >= 5 {
                let len = ((self.rbuf[3] as usize) << 8) | self.rbuf[4] as usize;
                if self.rbuf.len() >= 5 + len {
                    let header = self.rbuf[..5].to_vec();
                    let body = self.rbuf[5..5 + len].to_vec();
                    self.rbuf.drain(..5 + len);
                    if header[0] == 20 { continue; }
                    if header[0] != 23 { return Err("unexpected TLS record".into()); }
                    let (kind, data) = self.rk.open(&header, &body)?;
                    match kind {
                        23 => self.plain.extend_from_slice(&data),
                        22 => { self.hs.extend_from_slice(&data); self.post_handshake()?; }
                        21 => {
                            if data.get(1) == Some(&0) { self.closed = true; } else { return Err(alert_text(data.get(1).copied().unwrap_or(0))); }
                        }
                        _ => return Err("unexpected TLS record".into()),
                    }
                    continue;
                }
            }
            let mut tmp = [0u8; 16384];
            match (&self.sock).read(&mut tmp) {
                Ok(0) => { self.closed = true; }
                Ok(n) => self.rbuf.extend_from_slice(&tmp[..n]),
                Err(e) if e.kind() == ErrorKind::WouldBlock => return Ok(Io::WantRead),
                Err(e) if e.kind() == ErrorKind::Interrupted => {}
                Err(e) if matches!(e.kind(), ErrorKind::ConnectionReset | ErrorKind::ConnectionAborted) => { self.closed = true; }
                Err(e) => return Err(e.to_string()),
            }
        }
    }

    fn write(&mut self, buf: &[u8]) -> Result<Io<usize>, String> {
        if self.accepted.is_none() {
            if !self.flush()? { return Ok(Io::WantWrite); }                  // an answer to new keys
            let n = buf.len().min(16384);
            let rec = self.wk.seal(23, &buf[..n]);
            self.out.extend_from_slice(&rec);
            self.accepted = Some(n);
        }
        if !self.flush()? { return Ok(Io::WantWrite); }
        Ok(Io::Done(self.accepted.take().unwrap_or(0)))
    }

    fn alpn(&self) -> Option<String> { self.alpn.clone() }

    fn close(&mut self) {
        let rec = self.wk.seal(21, &[1, 0]);                         // close_notify
        self.out.extend_from_slice(&rec);
        let _ = self.flush();
        self.closed = true;
    }
}

// ---------------------------------------------------------------- tests

/// A server that sends the handshake messages a test names, in that order, with the right keys and
/// a right Finished: only what it sends is wrong.
#[cfg(test)]
pub(crate) mod fake {
    use super::*;
    use crate::stdquic::ServerIdentity;

    pub(crate) fn identity() -> ServerIdentity {
        ServerIdentity::from_pem(include_str!("../testdata/quic_ec_cert.pem"), include_str!("../testdata/quic_ec_key.pem")).unwrap()
    }

    /// Any certificate is refused, so a handshake that gets through skipped the check.
    pub(crate) fn refuse(_: &[Vec<u8>], _: &str, _: &ClientOptions) -> Result<(), String> { Err("the check refused it".into()) }
    pub(crate) fn accept(_: &[Vec<u8>], _: &str, _: &ClientOptions) -> Result<(), String> { Ok(()) }

    pub(crate) struct Server { id: ServerIdentity, transcript: Vec<u8>, hs_secret: Vec<u8>, s_hs: Vec<u8>, params: Vec<u8> }

    const SUITE: Suite = Suite::Aes128;

    /// A client's X25519 key share, from its ClientHello.
    fn key_share(ch: &[u8]) -> Vec<u8> {
        let at = ch.windows(4).position(|w| w == [0, 0x1d, 0, 32]).unwrap();
        ch[at + 4..at + 36].to_vec()
    }

    impl Server {
        /// Answers a ClientHello; `ticket` is the early secret of the ticket it accepts. -> (server, ServerHello)
        pub(crate) fn new(ch: &[u8], ticket: Option<&[u8]>, params: &[u8]) -> (Server, Vec<u8>) {
            let share = Share::new(0x001d);
            let mut b = [&[3u8, 3][..], &random_bytes(32), &[0, 0x13, 0x01, 0]].concat();
            let mut e = Vec::new();
            ext(&mut e, 43, &[3, 4]);
            if ticket.is_some() { ext(&mut e, 41, &[0, 0]); }
            ext(&mut e, 51, &[&[0, 0x1d, 0, 32][..], &share.public()].concat());
            put16(&mut b, e.len());
            b.extend_from_slice(&e);
            let sh = handshake(2, &b);
            let early = ticket.map_or_else(|| SUITE.extract(&[], &[0; 32]), |t| t.to_vec());
            let hs_secret = SUITE.extract(&SUITE.derive(&early, "derived", b""), &share.shared(&key_share(ch)).unwrap());
            let transcript = [ch, &sh].concat();
            let s_hs = SUITE.derive(&hs_secret, "s hs traffic", &transcript);
            (Server { id: identity(), transcript, hs_secret, s_hs, params: params.to_vec() }, sh)
        }

        /// One message of the flight: extensions, request, certificate, signature, wrong signature,
        /// finished, short finished, long finished. One in brackets, "(certificate)", is sent but
        /// not counted: the server goes on as if the client had never seen it.
        pub(crate) fn message(&mut self, what: &str) -> Vec<u8> {
            let (what, counted) = (what.trim_matches(['(', ')']), !what.starts_with('('));
            let finished = || {
                let key = SUITE.expand_label(&self.s_hs, "finished", b"", 32);
                SUITE.hmac(&key, &SUITE.hash(&self.transcript))
            };
            let m = match what {
                "extensions" => {
                    let mut e = Vec::new();
                    if !self.params.is_empty() {
                        ext(&mut e, 16, &[0, 3, 2, b'h', b'3']);
                        ext(&mut e, 0x39, &self.params);
                    }
                    let mut b = Vec::new();
                    put16(&mut b, e.len());
                    b.extend_from_slice(&e);
                    handshake(8, &b)
                }
                "request" => handshake(13, &[0, 0, 0]),
                "certificate" => {
                    let mut list = Vec::new();
                    for c in &self.id.chain { put24(&mut list, c.len()); list.extend_from_slice(c); put16(&mut list, 0); }
                    let mut b = vec![0u8];
                    put24(&mut b, list.len());
                    b.extend_from_slice(&list);
                    handshake(11, &b)
                }
                "signature" | "wrong signature" => {
                    let said = if what == "signature" { &self.transcript[..] } else { b"something else" };
                    let content = [&[0x20u8; 64][..], b"TLS 1.3, server CertificateVerify\0", &SUITE.hash(said)].concat();
                    let sig = self.id.key.sign(&content);
                    let mut b = vec![4u8, 3];
                    put16(&mut b, sig.len());
                    b.extend_from_slice(&sig);
                    handshake(15, &b)
                }
                "finished" => handshake(20, &finished()),
                "short finished" => handshake(20, &finished()[..16]),
                "long finished" => handshake(20, &[finished(), vec![0]].concat()),
                _ => panic!("what is {what}?"),
            };
            if counted { self.transcript.extend_from_slice(&m); }
            m
        }

        /// For its packets in QUIC, before and after its Finished: its own handshake secret, the
        /// client's (once the ServerHello is all there is), and its secret for data.
        pub(crate) fn handshake_secrets(&self) -> (Vec<u8>, Vec<u8>) {
            (self.s_hs.clone(), SUITE.derive(&self.hs_secret, "c hs traffic", &self.transcript))
        }
        pub(crate) fn data_secret(&self) -> Vec<u8> {
            let master = SUITE.extract(&SUITE.derive(&self.hs_secret, "derived", b""), &[0; 32]);
            SUITE.derive(&master, "s ap traffic", &self.transcript)
        }

        /// The keys its flight goes out with, in TLS over TCP.
        pub(super) fn keys(&self) -> Keys { Keys::new(SUITE, &self.s_hs) }
    }

    /// Flights that no client may take, whatever its options: the messages, and why.
    pub(crate) const BAD: &[(&str, &str)] = &[
        ("extensions, certificate, finished", "no signature"),
        ("extensions, finished", "no certificate"),
        ("finished", "Finished first"),
        ("certificate, signature, finished", "no EncryptedExtensions"),
        ("extensions, certificate, certificate, signature, finished", "two certificates"),
        ("extensions, signature, certificate, finished", "the signature before the certificate"),
        ("extensions, extensions, certificate, signature, finished", "two EncryptedExtensions"),
        ("extensions, certificate, signature, signature, finished", "two signatures"),
        ("extensions, certificate, wrong signature, finished", "a wrong signature"),
        ("extensions, certificate, signature, short finished", "half a Finished"),
        ("extensions, certificate, signature, long finished", "too long a Finished"),
    ];
}

#[cfg(test)]
mod tests {
    use super::*;
    use super::fake::{accept, refuse, Server, BAD};

    /// Runs the client against a server that sends `flight`, after a ServerHello that `change` can add to.
    fn connect(flight: &str, opts: &ClientOptions, verify: Verifier, change: fn(&mut Vec<u8>)) -> Result<(), String> {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let sock = TcpStream::connect(l.local_addr().unwrap()).unwrap();
        sock.set_read_timeout(Some(std::time::Duration::from_secs(5))).unwrap();
        let (mut s, _) = l.accept().unwrap();
        let flight = flight.to_string();
        let server = std::thread::spawn(move || {
            let mut head = [0u8; 5];
            s.read_exact(&mut head).unwrap();
            let mut ch = vec![0u8; u16be(&head, 3).unwrap()];
            s.read_exact(&mut ch).unwrap();
            let (mut server, sh) = Server::new(&ch, None, &[]);
            let mut first = sh;
            change(&mut first);
            let mut out = [&[22u8, 3, 3][..], &(first.len() as u16).to_be_bytes(), &first].concat();
            let mut keys = server.keys();
            for what in flight.split(", ") { out.extend(keys.seal(22, &server.message(what))); }
            let _ = s.write_all(&out);
            let _ = s.read(&mut [0u8; 1000]);                    // until the client is done with it
        });
        let r = client(&sock, "localhost", opts, verify).map(|_| ());
        drop(sock);
        server.join().unwrap();
        r
    }

    const GOOD: &str = "extensions, certificate, signature, finished";

    #[test] fn a_good_flight_is_taken() {
        let checked = ClientOptions::default();
        connect(GOOD, &checked, accept, |_| {}).unwrap();
        connect("extensions, request, certificate, signature, finished", &checked, accept, |_| {}).unwrap();
        assert_eq!(connect(GOOD, &checked, refuse, |_| {}).unwrap_err(), "the check refused it");
        connect(GOOD, &ClientOptions { insecure: true, ..Default::default() }, refuse, |_| {}).unwrap();
    }

    #[test] fn a_server_has_to_prove_who_it_is() {
        let mut taken = Vec::new();
        for insecure in [false, true] {
            let opts = ClientOptions { insecure, ..Default::default() };
            for (flight, why) in BAD {
                for verify in [refuse as Verifier, accept] {
                    if connect(flight, &opts, verify, |_| {}).is_ok() { taken.push(format!("{why} (insecure: {insecure})")); }
                }
            }
        }
        for flight in ["extensions, request, request, certificate, signature, finished", "extensions, certificate, request, signature, finished"] {
            if connect(flight, &ClientOptions::default(), accept, |_| {}).is_ok() { taken.push(flight.into()); }
        }
        taken.dedup();
        assert!(taken.is_empty(), "taken: {taken:#?}");
    }

    #[test] fn nothing_may_follow_a_change_of_keys() {
        // bytes after the ServerHello in its record, which isn't encrypted
        let error = connect(GOOD, &ClientOptions::default(), accept, |sh| sh.extend_from_slice(&[8, 0])).unwrap_err();
        assert!(error.contains("before new keys"), "{error}");
    }

    /// New keys that arrive while a write waits: the answer goes out behind that write's data, which
    /// is sent once.
    #[test] fn new_keys_during_a_write() { crate::conc::limited::limited(|_| new_keys_during_a_write_on()) }
    fn new_keys_during_a_write_on() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let sock = TcpStream::connect(l.local_addr().unwrap()).unwrap();
        let (mut peer, _) = l.accept().unwrap();
        peer.set_read_timeout(Some(std::time::Duration::from_secs(10))).unwrap();
        sock.set_nonblocking(true).unwrap();
        let keys = |secret: u8| Keys::new(Suite::Aes128, &[secret; 32]);
        let mut client = Tls13 { sock, rbuf: vec![], plain: vec![], hs: vec![], rk: keys(1), wk: keys(2), out: vec![], accepted: None, alpn: None, closed: false };
        // write until the socket is full
        let mut sent = Vec::new();
        let chunk = |i: usize| vec![i as u8; 16384];
        while let Io::Done(n) = client.write(&chunk(sent.len() / 16384)).unwrap() { assert_eq!(n, 16384); sent.extend(chunk(sent.len() / 16384)); }
        let waiting = chunk(sent.len() / 16384);
        // the server asks for new keys, and takes everything that is on its way
        let mut wk = keys(1);
        peer.write_all(&wk.seal(22, &handshake(24, &[1]))).unwrap();
        wk.update();
        peer.write_all(&wk.seal(23, b"hi")).unwrap();
        let want = sent.len() + waiting.len() + 3;
        let server = std::thread::spawn(move || {
            let (mut rk, mut got) = (keys(2), Vec::new());
            while got.len() < want {
                let mut head = [0u8; 5];
                peer.read_exact(&mut head).unwrap();
                let mut body = vec![0u8; u16be(&head, 3).unwrap()];
                peer.read_exact(&mut body).unwrap();
                match rk.open(&head, &body).unwrap() { (22, _) => rk.update(), (_, data) => got.extend(data) }
            }
            got
        });
        std::thread::sleep(std::time::Duration::from_millis(200));
        let mut buf = [0u8; 10];
        loop { match client.read(&mut buf).unwrap() { Io::Done(n) => { assert_eq!(buf[..n], b"hi"[..]); break } _ => std::thread::yield_now() } }
        for data in [&waiting[..], b"end"] {
            let n = loop { match client.write(data).unwrap() { Io::Done(n) => break n, _ => std::thread::yield_now() } };
            assert_eq!(n, data.len());
            sent.extend(data);
        }
        assert!(server.join().unwrap() == sent, "the server got something else");
    }
}
