//! Fuzz tests: every parser that reads outside input (network, files, keys) is fed thousands
//! of damaged and random inputs, built by mutating valid ones. A parser may refuse an input,
//! but it must never panic, hang or use unbounded memory.
//!
//!     cargo test --release --lib fuzz                      (2,000 inputs per parser)
//!     NOVA_FUZZ_ITERS=200000 cargo test --release --lib fuzz
#![cfg(test)]

use crate::Str;
use std::io::Cursor;
use std::panic::{catch_unwind, AssertUnwindSafe};

struct Rng(u64);
impl Rng {
    fn new(seed: u64) -> Rng { Rng(seed ^ 0x9e37_79b9_7f4a_7c15) }
    fn next(&mut self) -> u64 {
        // xorshift64*
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }
    fn below(&mut self, n: usize) -> usize { if n == 0 { 0 } else { (self.next() % n as u64) as usize } }
    fn byte(&mut self) -> u8 { self.next() as u8 }
}

fn iterations() -> usize {
    std::env::var("NOVA_FUZZ_ITERS").ok().and_then(|v| v.parse().ok()).unwrap_or(2000)
}

const INTERESTING: [u8; 10] = [0, 1, 0x7f, 0x80, 0xff, 0xfe, 0x40, 0x3f, 0x20, 0x0a];

/// One damaged copy of `seed`: a few random edits of several kinds.
fn mutate(rng: &mut Rng, seed: &[u8]) -> Vec<u8> {
    let mut v = seed.to_vec();
    let edits = 1 + rng.below(4);
    for _ in 0..edits {
        match rng.below(9) {
            0 if !v.is_empty() => { let i = rng.below(v.len()); v[i] ^= 1 << rng.below(8); }
            1 if !v.is_empty() => { let i = rng.below(v.len()); v[i] = rng.byte(); }
            2 if !v.is_empty() => { let i = rng.below(v.len()); v[i] = INTERESTING[rng.below(INTERESTING.len())]; }
            3 => { let i = rng.below(v.len() + 1); let n = 1 + rng.below(16); for _ in 0..n { v.insert(i, rng.byte()); } }
            4 if !v.is_empty() => { let i = rng.below(v.len()); let n = 1 + rng.below(16.min(v.len() - i)); v.drain(i..i + n); }
            5 if !v.is_empty() => { let n = rng.below(v.len()); v.truncate(n); }
            6 if !v.is_empty() => {
                // copy a chunk somewhere else (repeats structures: lengths, nesting)
                let i = rng.below(v.len());
                let n = 1 + rng.below(32.min(v.len() - i));
                let chunk = v[i..i + n].to_vec();
                let at = rng.below(v.len() + 1);
                for (k, b) in chunk.into_iter().enumerate() { v.insert(at + k, b); }
            }
            7 if v.len() >= 2 => {
                // a big-endian length field set to an extreme value
                let i = rng.below(v.len() - 1);
                let x = [0u16, 1, 0x7fff, 0x8000, 0xffff][rng.below(5)];
                v[i] = (x >> 8) as u8;
                v[i + 1] = x as u8;
            }
            _ => { let n = rng.below(64); v = (0..n).map(|_| rng.byte()).collect(); }
        }
    }
    v
}

/// Run `f` on `iterations()` mutated inputs; report the first input that panics.
fn fuzz(name: &str, seeds: &[Vec<u8>], f: impl Fn(&[u8])) {
    let mut rng = Rng::new(name.bytes().fold(7u64, |h, b| h.wrapping_mul(31).wrapping_add(b as u64)));
    for seed in seeds {
        if catch_unwind(AssertUnwindSafe(|| f(seed))).is_err() {
            panic!("{}: panicked on a seed input", name);
        }
    }
    for i in 0..iterations() {
        let seed = &seeds[i % seeds.len()];
        let input = mutate(&mut rng, seed);
        if catch_unwind(AssertUnwindSafe(|| f(&input))).is_err() {
            let hex: String = input.iter().take(512).map(|b| format!("{:02x}", b)).collect();
            panic!("{}: panicked on input #{} ({} bytes): {}", name, i, input.len(), hex);
        }
    }
}

fn text(b: &[u8]) -> Str { Str::from(String::from_utf8_lossy(b).into_owned()) }

#[test]
fn fuzz_json_toml_csv() {
    let seeds: Vec<Vec<u8>> = [
        r#"{"a": [1, 2.5e10, -3, true, false, null], "b": {"c": "d\u00e9\n\"x\""}}"#,
        r#"[[[[[[[[1]]]]]]]], "\ud83d\ude00", 0.0000001, -0, 1E+2"#,
        "title = \"x\"\n[server]\nport = 8080\nhosts = [\"a\", \"b\"]\n[[items]]\nname = 'q'\nwhen = 2024-01-02T03:04:05Z\n",
        "a,b,c\n1,\"two, three\",\"say \"\"hi\"\"\"\n4,5,6\n",
    ].iter().map(|s| s.as_bytes().to_vec()).collect();
    fuzz("json", &seeds, |b| { let _ = crate::stddata::NJson::parse(text(b)); });
    fuzz("toml", &seeds, |b| { let _ = crate::stddata::NToml::parse(text(b)); });
    fuzz("csv", &seeds, |b| { let _ = crate::stddata::NCsv::parse(text(b), Str::from(",")); });
    // very deep nesting is refused, not a stack overflow (which would abort the program)
    let deep = "[".repeat(200_000);
    assert!(crate::stddata::NJson::parse(Str::from(deep.as_str())).is_err());
    let deep = format!("a = {}", "[".repeat(200_000));
    let _ = crate::stddata::NToml::parse(Str::from(deep.as_str()));
}

#[test]
fn fuzz_regex() {
    let seeds: Vec<Vec<u8>> = ["(a|b)*c+?[x-z]{2,3}$", r"^(?<y>\d{4})-(\d\d)\b(?=x)(?!y)", r"(?i)h(e|a)llo\s+\w*",
                               "[^\\]]+.(?<=a)b", "a{0,1000}"]
        .iter().map(|s| s.as_bytes().to_vec()).collect();
    let texts = ["", "abc", "aaaaaaaaaaaaaaaaaaaa!", "2024-05-06x", "hello   world", "]]]x"];
    // deeply nested patterns are refused or handled, not a stack overflow
    for deep in ["(".repeat(100_000) + "a" + &")".repeat(100_000), "[".repeat(100_000), "a*".repeat(50_000)] {
        if let Ok(re) = crate::stdregex::NRegex::compile(Str::from(deep.as_str()), false, false) {
            let _ = re.find(Str::from("aaaa"));
        }
    }
    fuzz("regex", &seeds, |b| {
        if let Ok(re) = crate::stdregex::NRegex::compile(text(b), false, false) {
            for t in texts { let _ = re.find(Str::from(t)); }
        }
    });
}

#[test]
fn fuzz_compression() {
    let data: Vec<u8> = (0..5000u32).map(|i| (i * 7 % 251) as u8).chain(b"hello hello hello world".iter().copied()).collect();
    let deflated = crate::stdcompress::deflate(&data, 6);
    let gz = crate::stdcompress::NGzip::compress(&data, 6);
    let mut zw = crate::stdcompress::NZipWriter::create(6, false);
    zw.add(Str::from("a.txt"), &data);
    zw.add(Str::from("dir/b.bin"), &vec![1, 2, 3]);
    let zip = zw.finish();
    let mut zw64 = crate::stdcompress::NZipWriter::create(0, true);
    zw64.add(Str::from("c"), &b"zip64".to_vec());
    let zip64 = zw64.finish();
    const LIMIT: usize = 1 << 20;
    fuzz("inflate", &[deflated], |b| { let _ = crate::stdcompress::inflate(b, LIMIT); });
    fuzz("gzip", &[gz.clone()], |b| { let _ = crate::stdcompress::gzip_decompress(b, LIMIT); });
    fuzz("zlib", &[crate::stdcompress::zlib_compress(&data, 9)], |b| { let _ = crate::stdcompress::zlib_decompress(b, LIMIT); });
    fuzz("zip", &[zip, zip64], |b| {
        if let Ok(z) = crate::stdcompress::NZipArchive::parse(b.to_vec()).map(|mut z| { z.set_password("x"); z }) {
            for e in z.names() { let _ = z.read(e); }
        }
    });
    // a decompression bomb stops at the limit
    let bomb = crate::stdcompress::deflate(&vec![0u8; 50 << 20], 9);
    assert!(crate::stdcompress::inflate(&bomb, LIMIT).is_err());
}

#[test]
fn fuzz_http() {
    // HPACK and Huffman (HTTP/2 headers)
    let hpack: Vec<Vec<u8>> = vec![
        vec![0x82, 0x86, 0x84, 0x41, 0x8c, 0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4, 0xff],
        vec![0x48, 0x03, 0x33, 0x30, 0x32, 0x58, 0x07, 0x70, 0x72, 0x69, 0x76, 0x61, 0x74, 0x65, 0x3f, 0xe1, 0x1f],
        vec![0x00, 0x03, b'a', b'b', b'c', 0x03, b'x', b'y', b'z', 0x10, 0x01, b'k', 0x01, b'v'],
    ];
    fuzz("hpack", &hpack, |b| { let _ = crate::stdh2::Decoder::default().decode(b); });
    fuzz("huffman", &[vec![0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4, 0xff]],
         |b| { let _ = crate::stdh2::huff_decode(b); });
    // HTTP/2 frames
    let frames = vec![
        vec![0, 0, 6, 4, 0, 0, 0, 0, 0, 0, 3, 0, 0, 0, 100],
        vec![0, 0, 5, 1, 4, 0, 0, 0, 1, 0x82, 0x86, 0x84, 0x41, 0x80, 0, 0, 0, 0, 1, 0, 0, 0, 1],
        vec![0, 0, 8, 6, 0, 0, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8],
    ];
    fuzz("h2 frames", &frames, |b| {
        let mut c = Cursor::new(b.to_vec());
        while crate::stdh2::read_frame(&mut c, 16384).is_ok() {}
    });
    // HTTP/1.1 headers and URLs
    let heads = vec![b"Host: example.com\r\nContent-Length: 12\r\nX-A: b, c\r\n\r\n".to_vec(),
                     b"Transfer-Encoding: chunked\r\nCookie: a=b; c=d\r\n\r\nbody".to_vec()];
    fuzz("http headers", &heads, |b| { let _ = crate::stdnet::read_headers(&mut Cursor::new(b.to_vec())); });
    let urls: Vec<Vec<u8>> = ["https://user@example.com:8443/a/b?c=d#e", "http://[::1]:80/", "http://x"]
        .iter().map(|s| s.as_bytes().to_vec()).collect();
    fuzz("urls", &urls, |b| { let _ = crate::stdnet::parse_url(&String::from_utf8_lossy(b)); });
}

#[test]
fn fuzz_tls13_server_hello() {
    // a ServerHello body: version, random, session id, suite, compression, extensions
    let mut sh = vec![3, 3];
    sh.extend([0x11u8; 32]);
    sh.push(32);
    sh.extend([0x22u8; 32]);
    sh.extend([0x13, 0x01, 0x00]);
    let mut ext = vec![0x00, 0x2b, 0x00, 0x02, 0x03, 0x04];                  // supported_versions
    ext.extend([0x00, 0x33, 0x00, 0x24, 0x00, 0x1d, 0x00, 0x20]);          // key_share x25519
    ext.extend([0x33u8; 32]);
    sh.extend((ext.len() as u16).to_be_bytes());
    sh.extend(ext);
    fuzz("tls13 server hello", &[sh], |b| { let _ = crate::stdtls13::parse_server_hello(b); });
}

#[test]
fn fuzz_keys_and_signatures() {
    use crate::stdpk::*;
    let ec = EcPriv::generate(CurveId::P256);
    let ec384 = EcPriv::generate(CurveId::P384);
    let ec521 = EcPriv::generate(CurveId::P521);
    let ec_pem = pem_encode("PRIVATE KEY", &ec.to_pkcs8());
    let ec_pub = pem_encode("PUBLIC KEY", &ec.pub_.to_spki());
    let rsa = RsaPriv::generate(2048).unwrap();
    let rsa_pem = pem_encode("RSA PRIVATE KEY", &rsa.to_pkcs1());
    let rsa_pub = pem_encode("PUBLIC KEY", &rsa.public().to_spki());
    let pems: Vec<Vec<u8>> = [&ec_pem, &ec_pub, &rsa_pem, &rsa_pub].iter().map(|s| s.as_bytes().to_vec()).collect();
    fuzz("pem keys", &pems, |b| {
        let t = String::from_utf8_lossy(b);
        let _ = parse_private(&t);
        let _ = parse_public(&t);
    });
    let ders = vec![ec.to_pkcs8(), ec.pub_.to_spki(), rsa.to_pkcs8(), rsa.public().to_spki(), ec.to_sec1(true),
                    ec384.to_pkcs8(), ec521.to_sec1(true), ec521.pub_.to_spki()];
    fuzz("der keys", &ders, |b| {
        let _ = parse_pkcs8(b);
        let _ = parse_spki(b);
        let _ = spki_of_cert(b);
        let _ = EcPriv::from_sec1(b, None);
        let _ = RsaPriv::from_pkcs1(b);
        let _ = RsaPub::from_der(b);
    });
    let msg = b"fuzz me";
    let ec_sig = ec.sign_der(msg);
    let pk = ec.pub_.clone();
    fuzz("ecdsa signatures", &[ec_sig.clone(), ec.sign_raw(msg)], |b| {
        assert!(!pk.verify_der(msg, b) || b == ec_sig.as_slice() || b.len() > ec_sig.len(),
                "a damaged ECDSA signature was accepted");
        let _ = pk.verify_raw(msg, b);
    });
    fuzz("ec points", &[ec.pub_.point(), ec384.pub_.point(), ec521.pub_.point()], |b| { let _ = EcPub::from_point_any(b); });
    let pk521 = ec521.pub_.clone();
    let sig521 = ec521.sign_der(msg);
    fuzz("p-521 signatures", &[sig521.clone(), ec521.sign_raw(msg)], |b| { let _ = pk521.verify_der(msg, b); let _ = pk521.verify_raw(msg, b); });
    let rp = rsa.public();
    let sig1 = rsa.sign_pkcs1(msg);
    let sig2 = rsa.sign_pss(msg);
    let enc = rp.encrypt_oaep(b"secret").unwrap();
    fuzz("rsa signatures", &[sig1.clone(), sig2.clone(), enc], |b| {
        assert!(!rp.verify_pkcs1(msg, b) || b == sig1.as_slice(), "a damaged PKCS#1 signature was accepted");
        let _ = rp.verify_pss(msg, b);
        let _ = rsa.decrypt_oaep(b);
    });
}

#[test]
fn fuzz_text_formats() {
    let seeds: Vec<Vec<u8>> = ["SGVsbG8sIHdvcmxkIQ==", "48656c6c6f", "2024-02-29T23:59:60.123+05:30", "1999-12-31 00:00"]
        .iter().map(|s| s.as_bytes().to_vec()).collect();
    fuzz("base64", &seeds, |b| { let _ = crate::stdcrypto::b64_decode_any(&String::from_utf8_lossy(b)); });
    fuzz("hex", &seeds, |b| { let _ = crate::stdhash::NHex::decode(text(b)); });
    fuzz("datetime", &seeds, |b| { let _ = crate::stdtime::NDateTime::parse(text(b)); });
}

#[test]
fn fuzz_quic_and_http3() {
    use crate::stdquic::{Conn, ServerIdentity, route};
    use crate::stdtls::ClientOptions;
    fn accept_any(_: &[Vec<u8>], _: &str, _: &ClientOptions) -> Result<(), String> { Ok(()) }
    let opts = ClientOptions { roots_pem: vec![], only_these_roots: false, insecure: false, alpn: vec!["h3".into()], server_name: None, system_tls: false, max_tls12: false };
    let id = std::sync::Arc::new(ServerIdentity::from_pem(include_str!("../testdata/quic_ec_cert.pem"), include_str!("../testdata/quic_ec_key.pem")).unwrap());
    // datagrams of a real handshake, and the TLS messages in them
    let mut c = Conn::client("localhost", opts.clone(), accept_any, None);
    let first = c.poll_send().unwrap();
    let hello = c.queued_crypto(0);
    let (dcid, scid, _) = route(&first).unwrap();
    let mut sv = Conn::server(&dcid, &scid.clone().unwrap(), id.clone(), vec!["h3".into()], None);
    sv.recv(&first);
    let reply = sv.poll_send().unwrap();
    let server_hs = sv.queued_crypto(1);
    let server_hello = sv.queued_crypto(0);
    fuzz("quic datagrams", &[first.clone(), reply.clone()], |b| {
        let mut s2 = Conn::server(&dcid, &scid.clone().unwrap(), id.clone(), vec!["h3".into()], None);
        s2.recv(b);
        while s2.poll_send().is_some() {}
        let mut c2 = Conn::client("localhost", opts.clone(), accept_any, None);
        let _ = c2.poll_send();
        c2.recv(b);
        while c2.poll_send().is_some() {}
        let _ = route(b);
        let _ = crate::stdquic::version_negotiation(b);
    });
    // a full handshake that leaves a session ticket, then a resuming ClientHello (PSK and 0-RTT)
    let mut c1 = Conn::client("localhost", opts.clone(), accept_any, Some("fuzz:1".into()));
    let d1 = c1.poll_send().unwrap();
    let (dc, sc, _) = route(&d1).unwrap();
    let mut s1 = Conn::server(&dc, &sc.unwrap(), id.clone(), vec!["h3".into()], None);
    s1.recv(&d1);
    for _ in 0..50 {
        while let Some(d) = s1.poll_send() { c1.recv(&d); }
        while let Some(d) = c1.poll_send() { s1.recv(&d); }
    }
    assert!(c1.is_open() && s1.is_open());
    let c2 = Conn::client("localhost", opts.clone(), accept_any, Some("fuzz:1".into()));
    assert!(c2.can_send_early(), "the second client resumes");
    let resumed_hello = c2.queued_crypto(0);
    fuzz("quic client hello", &[hello, resumed_hello], |b| {
        let mut s2 = Conn::server(&dcid, &scid.clone().unwrap(), id.clone(), vec!["h3".into()], None);
        s2.fuzz_crypto(0, b);
    });
    fuzz("quic server flight", &[server_hello, server_hs], |b| {
        let mut c2 = Conn::client("localhost", opts.clone(), accept_any, None);
        c2.fuzz_crypto(0, b);
        c2.fuzz_crypto(1, b);
    });
    // 1-RTT frames: ACK, STREAM, MAX_*, CONNECTION_CLOSE, NEW_CONNECTION_ID ...
    let frames: Vec<Vec<u8>> = vec![
        vec![0x02, 0x05, 0x00, 0x01, 0x02, 0x00, 0x01],
        vec![0x0e, 0x00, 0x00, 0x05, b'h', b'e', b'l', b'l', b'o', 0x0f, 0x00, 0x05, 0x01, b'!'],
        vec![0x10, 0x44, 0x00, 0x11, 0x00, 0x40, 0x80, 0x12, 0x10, 0x13, 0x05, 0x01, 0x00],
        vec![0x18, 0x01, 0x00, 0x08, 1, 2, 3, 4, 5, 6, 7, 8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x1a, 1, 2, 3, 4, 5, 6, 7, 8],
        vec![0x04, 0x00, 0x01, 0x05, 0x05, 0x04, 0x00, 0x1c, 0x00, 0x00, 0x03, b'b', b'y', b'e'],
    ];
    fuzz("quic frames", &frames, |b| {
        let mut s2 = Conn::server(&dcid, &scid.clone().unwrap(), id.clone(), vec!["h3".into()], None);
        s2.mark_open();
        s2.fuzz_frames(b);
        let _ = s2.read(0);
    });
    // HTTP/3 frames and QPACK
    let mut msg = vec![0x01, 0x0b, 0x00, 0x00, 0xd1, 0xc1, 0x51, 0x02, b'/', b'x', 0x23, b'a', b'b', b'c'];
    msg.extend_from_slice(&[0x00, 0x03, b'b', b'o', b'd', 0x21, 0x00]);
    fuzz("http3 frames", &[msg], |b| {
        crate::stdh3::fuzz_message(b);
        let _ = crate::stdh3::decode_fields(b);
    });
}

#[test]
fn fuzz_pkcs12() {
    let seeds = vec![include_bytes!("../testdata/p12_aes.p12").to_vec(), include_bytes!("../testdata/p12_legacy.p12").to_vec(),
                     include_bytes!("../testdata/p12_3des.p12").to_vec(), include_bytes!("../testdata/p12_nomac.p12").to_vec()];
    fuzz("pkcs12", &seeds, |b| { let _ = crate::stdpkcs12::parse(b, "nova"); });
}

/// Each input is what a made-up database server sends (all at once, then it hangs up);
/// `client(port)` connects to it and runs a few calls. It may fail, but never panic or hang.
fn fuzz_server(name: &str, seeds: &[Vec<u8>], client: impl Fn(u16)) {
    use std::io::{Read, Write};
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let (tx, rx) = std::sync::mpsc::channel::<Vec<u8>>();
    std::thread::spawn(move || {
        for reply in rx {
            let Ok((mut s, _)) = l.accept() else { return };
            let _ = s.set_read_timeout(Some(std::time::Duration::from_millis(20)));
            let mut b = [0u8; 4096];
            let _ = s.read(&mut b);
            let _ = s.write_all(&reply);
            let _ = s.shutdown(std::net::Shutdown::Write);
            while matches!(s.read(&mut b), Ok(n) if n > 0) {}
        }
    });
    let n = (iterations() / 10).max(50);
    let mut rng = Rng::new(name.len() as u64 * 977);
    for i in 0..n + seeds.len() {
        let input = if i < seeds.len() { seeds[i].clone() } else { mutate(&mut rng, &seeds[i % seeds.len()]) };
        tx.send(input.clone()).unwrap();
        if catch_unwind(AssertUnwindSafe(|| client(port))).is_err() {
            let hex: String = input.iter().take(512).map(|b| format!("{:02x}", b)).collect();
            panic!("{}: panicked on input #{} ({} bytes): {}", name, i, input.len(), hex);
        }
    }
}

fn pg_msg(t: u8, body: &[u8]) -> Vec<u8> { let mut m = vec![t]; m.extend_from_slice(&((body.len() + 4) as u32).to_be_bytes()); m.extend_from_slice(body); m }

#[test]
fn fuzz_postgres() {
    let mut start = pg_msg(b'R', &[0, 0, 0, 0]);
    start.extend(pg_msg(b'S', b"server_version\x0016.1\x00"));
    start.extend(pg_msg(b'K', &[0, 0, 0, 1, 0, 0, 0, 2]));
    start.extend(pg_msg(b'Z', b"I"));
    let mut q = start.clone();
    q.extend(pg_msg(b'1', &[]));
    q.extend(pg_msg(b'2', &[]));
    let mut desc = vec![0, 2];
    for (name, oid) in [("id", 23u32), ("name", 25)] {
        desc.extend_from_slice(name.as_bytes()); desc.push(0);
        desc.extend_from_slice(&[0, 0, 0, 0, 0, 0]); desc.extend_from_slice(&oid.to_be_bytes()); desc.extend_from_slice(&[0, 4, 255, 255, 255, 255, 0, 0]);
    }
    q.extend(pg_msg(b'T', &desc));
    q.extend(pg_msg(b'D', &[0, 2, 0, 0, 0, 2, b'4', b'2', 255, 255, 255, 255]));
    q.extend(pg_msg(b'C', b"SELECT 1\x00"));
    q.extend(pg_msg(b'Z', b"I"));
    let mut err = start.clone();
    err.extend(pg_msg(b'E', b"SERROR\x00C42601\x00Msyntax error\x00\x00"));
    err.extend(pg_msg(b'Z', b"I"));
    let mut sasl = pg_msg(b'R', b"\x00\x00\x00\x0aSCRAM-SHA-256\x00\x00");
    sasl.extend(pg_msg(b'R', b"\x00\x00\x00\x0br=abc,s=QSXCR+Q6sek8bf92,i=4096"));
    // the first seed is a whole good conversation
    let ok = std::sync::atomic::AtomicUsize::new(0);
    fuzz_server("postgres", &[q.clone(), q.clone()], |port| {
        let url = format!("postgres://u:p@127.0.0.1:{}/d?sslmode=disable&timeout=1", port);
        let r = crate::stdsql::open_driver(&url).and_then(|mut c| c.query("select ?", &[crate::NJson::ofInt(1)]));
        if ok.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0 {
            assert_eq!(crate::Show::show(&r.unwrap()[0]), r#"{"id":42,"name":null}"#);     // the seed itself works
        }
    });
    fuzz_server("postgres", &[q, err, sasl], |port| {
        let url = format!("postgres://u:p@127.0.0.1:{}/d?sslmode=disable&timeout=1&connectTimeout=1", port);
        if let Ok(mut c) = crate::stdsql::open_driver(&url) {
            let _ = c.query("select ?", &[crate::NJson::ofInt(1)]);
            let _ = c.execute("x", &[]);
        }
    });
    let seeds: Vec<Vec<u8>> = vec![b"SERROR\x00C42601\x00Msyntax\x00\x00".to_vec(), b"r=abc,s=QSXCR+Q6sek8bf92,i=4096".to_vec(), b"2024-01-02 03:04:05+03".to_vec()];
    fuzz("postgres values", &seeds, crate::stdpg::fuzz_messages);
}

fn my_pkt(seq: u8, body: &[u8]) -> Vec<u8> { let mut m = (body.len() as u32).to_le_bytes()[..3].to_vec(); m.push(seq); m.extend_from_slice(body); m }
fn my_col(name: &str, charset: u16, ty: u8, length: u32) -> Vec<u8> {
    let mut c = vec![];
    for s in ["def", "db", "t", "t", name, name] { c.push(s.len() as u8); c.extend_from_slice(s.as_bytes()); }
    c.push(0x0c); c.extend_from_slice(&charset.to_le_bytes()); c.extend_from_slice(&length.to_le_bytes()); c.push(ty); c.extend_from_slice(&[0, 0, 0, 0, 0]);
    c
}

#[test]
fn fuzz_mysql() {
    let mut hs = vec![10];
    hs.extend_from_slice(b"8.4.0\0");
    hs.extend_from_slice(&7u32.to_le_bytes());
    hs.extend_from_slice(b"abcdefgh\0");
    hs.extend_from_slice(&0xf7ffu16.to_le_bytes()); hs.push(45); hs.extend_from_slice(&2u16.to_le_bytes());
    hs.extend_from_slice(&0x81ffu16.to_le_bytes()); hs.push(21); hs.extend_from_slice(&[0; 10]);
    hs.extend_from_slice(b"ijklmnopqrst\0mysql_native_password\0");
    let eof = |seq| my_pkt(seq, &[0xfe, 0, 0, 2, 0]);
    let mut conv = my_pkt(0, &hs);
    conv.extend(my_pkt(2, &[0, 0, 0, 2, 0, 0, 0]));
    // prepare: statement 1, one column, one parameter
    conv.extend(my_pkt(1, &[0, 1, 0, 0, 0, 1, 0, 1, 0, 0, 0, 0]));
    conv.extend(my_pkt(2, &my_col("?", 63, 0x08, 21)));
    conv.extend(eof(3));
    conv.extend(my_pkt(4, &my_col("n", 63, 0x08, 21)));
    conv.extend(eof(5));
    // execute: a result set with one row
    conv.extend(my_pkt(1, &[2]));
    conv.extend(my_pkt(2, &my_col("n", 63, 0x08, 21)));
    conv.extend(my_pkt(3, &my_col("s", 45, 0xfd, 400)));
    conv.extend(eof(4));
    let mut row = vec![0, 0];
    row.extend_from_slice(&42i64.to_le_bytes());
    row.push(2); row.extend_from_slice(b"hi");
    conv.extend(my_pkt(5, &row));
    conv.extend(eof(6));
    let seen = std::sync::atomic::AtomicUsize::new(0);
    let mut switch = my_pkt(0, &hs);
    switch.extend(my_pkt(2, b"\xfecaching_sha2_password\0abcdefghijklmnopqrst\0"));
    switch.extend(my_pkt(4, b"\x01\x04"));
    switch.extend(my_pkt(6, b"\x01-----BEGIN PUBLIC KEY-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA\n-----END PUBLIC KEY-----\n"));
    let mut err = my_pkt(0, &hs);
    err.extend(my_pkt(2, b"\xff\x15\x04#28000Access denied for user"));
    fuzz_server("mysql", &[conv.clone(), conv, switch, err], |port| {
        let url = format!("mysql://u:p@127.0.0.1:{}/d?sslmode=disable&timeout=1", port);
        let r = crate::stdsql::open_driver(&url).and_then(|mut c| c.query("select ?", &[crate::NJson::ofInt(1)]));
        if seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0 {
            assert_eq!(crate::Show::show(&r.unwrap()[0]), r#"{"n":42,"s":"hi"}"#);     // the seed itself works
        }
    });
    let seeds: Vec<Vec<u8>> = vec![my_col("x", 45, 0xfd, 10), vec![11, 0xe8, 7, 5, 6, 7, 8, 9, 0x20, 0xa1, 7, 0], b"\x0512.50".to_vec()];
    fuzz("mysql values", &seeds, crate::stdmysql::fuzz_values);
}

fn tds_pkt(body: &[u8]) -> Vec<u8> { let mut m = vec![0x04, 1]; m.extend_from_slice(&((body.len() + 8) as u16).to_be_bytes()); m.extend_from_slice(&[0, 0, 1, 0]); m.extend_from_slice(body); m }
fn u16s(s: &str) -> Vec<u8> { s.encode_utf16().flat_map(|u| u.to_le_bytes()).collect() }

#[test]
fn fuzz_sqlserver() {
    // PRELOGIN answer: version, then encryption "not supported"
    let pre = tds_pkt(&[0, 0, 11, 0, 6, 1, 0, 17, 0, 1, 0xff, 16, 0, 0, 0, 0, 0, 2]);
    let done = |count: u64| { let mut d = vec![0xfd, 0x10, 0, 0xc1, 0]; d.extend_from_slice(&count.to_le_bytes()); d };
    let mut login = vec![0xad, 4, 0, 1, 2, 3, 4];      // LOGINACK (contents skipped)
    login.extend(done(0));
    let mut rows = vec![0x81, 2, 0];
    rows.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0x26, 8]);
    rows.push(1); rows.extend(u16s("n"));
    rows.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0xe7, 0x40, 0x1f, 0x09, 0x04, 0xd0, 0x00, 0x34]);
    rows.push(1); rows.extend(u16s("s"));
    rows.extend_from_slice(&[0xd1, 8]); rows.extend_from_slice(&42i64.to_le_bytes());
    rows.extend_from_slice(&4u16.to_le_bytes()); rows.extend(u16s("hi"));
    rows.extend(done(1));
    let mut conv = pre.clone();
    conv.extend(tds_pkt(&login));
    conv.extend(tds_pkt(&rows));
    let mut err = vec![0xaa];
    let msg = u16s("Login failed for user 'sa'.");
    let mut e = 18456u32.to_le_bytes().to_vec(); e.extend_from_slice(&[1, 14]); e.extend_from_slice(&((msg.len() / 2) as u16).to_le_bytes()); e.extend(msg);
    e.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
    err.extend_from_slice(&(e.len() as u16).to_le_bytes()); err.extend(e); err.extend(done(0));
    let mut bad = pre.clone();
    bad.extend(tds_pkt(&err));
    let seen = std::sync::atomic::AtomicUsize::new(0);
    fuzz_server("sqlserver", &[conv.clone(), conv, bad], |port| {
        let url = format!("sqlserver://sa:p@127.0.0.1:{}/master?timeout=1", port);
        let r = crate::stdsql::open_driver(&url).and_then(|mut c| c.query("select ?", &[crate::NJson::ofInt(1)]));
        if seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0 {
            assert_eq!(crate::Show::show(&r.unwrap()[0]), r#"{"n":42,"s":"hi"}"#);     // the seed itself works
        }
    });
    fuzz("sqlserver tokens", &[rows, err, login], crate::stdtds::fuzz_reply);
}

#[test]
fn fuzz_redis() {
    let conv = b"+OK\r\n$5\r\nhello\r\n".to_vec();
    let seen = std::sync::atomic::AtomicUsize::new(0);
    fuzz_server("redis", &[conv.clone(), conv, b"-WRONGPASS invalid\r\n".to_vec()], |port| {
        let r = crate::NRedis::connect(Str::from(format!("redis://:pw@127.0.0.1:{}/0?timeout=1", port)))
            .and_then(|c| c.get(Str::from("k")));
        if seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0 {
            assert_eq!(r.unwrap().unwrap().as_str(), "hello");     // the seed itself works
        }
    });
    let seeds: Vec<Vec<u8>> = vec![b"*3\r\n$3\r\nfoo\r\n:42\r\n_\r\n".to_vec(), b"%1\r\n+a\r\n#t\r\n".to_vec(), b"=8\r\ntxt:abcd\r\n".to_vec(), b"|1\r\n+k\r\n+v\r\n,1.5\r\n".to_vec()];
    fuzz("redis replies", &seeds, crate::stdredis::fuzz_reply);
}

fn op_msg(doc: Vec<u8>) -> Vec<u8> {
    let mut m = ((doc.len() + 21) as i32).to_le_bytes().to_vec();
    m.extend_from_slice(&[1, 0, 0, 0, 1, 0, 0, 0]);
    m.extend_from_slice(&2013i32.to_le_bytes());
    m.extend_from_slice(&[0, 0, 0, 0, 0]);
    m.extend(doc);
    m
}

#[test]
fn fuzz_mongo() {
    use crate::stdmongo::Doc;
    let hello = op_msg(Doc::new().bool("isWritablePrimary", true).i32("maxWireVersion", 21).i32("ok", 1).end());
    let row = Doc::new().str("name", "ana").i64("n", 1 << 40).end();
    let cursor = Doc::new().arr("firstBatch", vec![row.clone()]).i64("id", 0).str("ns", "d.c").end();
    let mut conv = hello.clone();
    conv.extend(op_msg(Doc::new().doc("cursor", cursor).i32("ok", 1).end()));
    let mut err = hello.clone();
    err.extend(op_msg(Doc::new().i32("ok", 0).str("errmsg", "unknown operator: $bad").i32("code", 2).end()));
    let seen = std::sync::atomic::AtomicUsize::new(0);
    fuzz_server("mongo", &[conv.clone(), conv, err], |port| {
        let r = crate::NMongo::connect(Str::from(format!("mongodb://127.0.0.1:{}/?timeout=1", port)))
            .and_then(|m| m.collection(Str::from("d"), Str::from("c")).find(crate::NJson::parse(Str::from("{}")).unwrap(), 0));
        if seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0 {
            assert_eq!(crate::Show::show(&r.unwrap()[0]), r#"{"name":"ana","n":1099511627776}"#);     // the seed itself works
        }
    });
    let seeds = vec![row, Doc::new().json("x", &crate::NJson::parse(Str::from(r#"{"a": [1, {"$oid": "65f0c0ffee0123456789abcd"}], "d": {"$date": "2024-01-02T03:04:05Z"}}"#)).unwrap()).end()];
    fuzz("bson", &seeds, crate::stdmongo::fuzz_bson);
}
