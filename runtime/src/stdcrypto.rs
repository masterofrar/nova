//! std.crypto: secure random bytes from the OS, SHA-1/SHA-384/SHA-512, HMAC, HKDF, PBKDF2,
//! ChaCha20-Poly1305 and AES-GCM (RFC 8439, NIST SP 800-38D). Everything is written to run in
//! constant time with respect to secret data; AES uses the CPU's AES instructions when it has them.
use crate::Str;

fn s(x: impl Into<String>) -> Str { Str::from(x.into()) }

// ---------------------------------------------------------------- secure random (the OS's generator)

#[cfg(target_os = "linux")]
fn os_random(buf: &mut [u8]) {
    unsafe extern "C" { fn getrandom(buf: *mut u8, len: usize, flags: u32) -> isize; }
    let mut done = 0;
    while done < buf.len() {
        let n = unsafe { getrandom(buf[done..].as_mut_ptr(), buf.len() - done, 0) };
        if n > 0 { done += n as usize; continue; }
        let e = std::io::Error::last_os_error();
        if e.kind() != std::io::ErrorKind::Interrupted { panic!("the system random number generator failed: {}", e); }
    }
}

#[cfg(any(target_os = "macos", target_os = "ios"))]
fn os_random(buf: &mut [u8]) {
    unsafe extern "C" { fn getentropy(buf: *mut u8, len: usize) -> i32; }
    for chunk in buf.chunks_mut(256) {
        if unsafe { getentropy(chunk.as_mut_ptr(), chunk.len()) } != 0 {
            panic!("the system random number generator failed: {}", std::io::Error::last_os_error());
        }
    }
}

#[cfg(windows)]
fn os_random(buf: &mut [u8]) {
    #[link(name = "bcryptprimitives", kind = "raw-dylib")]
    unsafe extern "system" { fn ProcessPrng(data: *mut u8, len: usize) -> i32; }
    unsafe { ProcessPrng(buf.as_mut_ptr(), buf.len()); }   // documented never to fail
}

// Android too: its C library has getrandom only from Android 9
#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "ios", windows)))]
fn os_random(buf: &mut [u8]) {
    use std::io::Read;
    std::fs::File::open("/dev/urandom").and_then(|mut f| f.read_exact(buf))
        .unwrap_or_else(|e| panic!("the system random number generator failed: {}", e));
}

pub fn random_bytes(n: usize) -> Vec<u8> {
    let mut v = vec![0u8; n];
    os_random(&mut v);
    v
}

fn random_u64() -> u64 { let mut b = [0u8; 8]; os_random(&mut b); u64::from_le_bytes(b) }

pub struct NSecureRandom;
impl NSecureRandom {
    pub fn bytes(count: i64) -> Vec<u8> {
        if count < 0 { panic!("SecureRandom.bytes: count is negative ({})", count); }
        random_bytes(count as usize)
    }
    /// A uniform number in from until `until` (no modulo bias).
    pub fn nextInt(from: i64, until: i64) -> i64 {
        if until <= from { panic!("SecureRandom.nextInt: empty range {}..<{}", from, until); }
        let span = (until as i128 - from as i128) as u128 as u64;
        let zone = u64::MAX - (u64::MAX % span + 1) % span;   // largest multiple of span, minus 1
        loop {
            let r = random_u64();
            if r <= zone { return (from as i128 + (r % span) as i128) as i64; }
        }
    }
    pub fn nextFloat() -> f64 { (random_u64() >> 11) as f64 / (1u64 << 53) as f64 }
    /// A random URL-safe text with `byteCount` random bytes in it (default 32: 256 bits).
    pub fn token(byteCount: i64) -> Str { s(b64url(&random_bytes(byteCount.max(0) as usize))) }
    /// A random (version 4) UUID.
    pub fn uuid() -> Str {
        let mut b = random_bytes(16);
        b[6] = (b[6] & 0x0f) | 0x40;
        b[8] = (b[8] & 0x3f) | 0x80;
        let h: String = b.iter().map(|x| format!("{:02x}", x)).collect();
        s(format!("{}-{}-{}-{}-{}", &h[0..8], &h[8..12], &h[12..16], &h[16..20], &h[20..32]))
    }
}

fn b64url(b: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    for c in b.chunks(3) {
        let n = (c[0] as u32) << 16 | (*c.get(1).unwrap_or(&0) as u32) << 8 | *c.get(2).unwrap_or(&0) as u32;
        for i in 0..c.len() + 1 { out.push(A[(n >> (18 - 6 * i) & 63) as usize] as char); }
    }
    out
}

pub fn b64_std(b: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for c in b.chunks(3) {
        let n = (c[0] as u32) << 16 | (*c.get(1).unwrap_or(&0) as u32) << 8 | *c.get(2).unwrap_or(&0) as u32;
        for i in 0..4 {
            if i <= c.len() { out.push(A[(n >> (18 - 6 * i) & 63) as usize] as char); } else { out.push('='); }
        }
    }
    out
}

pub fn b64_decode_any(t: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let (mut acc, mut bits) = (0u32, 0);
    for ch in t.bytes() {
        let v = match ch {
            b'A'..=b'Z' => ch - b'A', b'a'..=b'z' => ch - b'a' + 26, b'0'..=b'9' => ch - b'0' + 52,
            b'+' | b'-' => 62, b'/' | b'_' => 63, b'=' => continue, _ => return None,
        };
        acc = acc << 6 | v as u32;
        bits += 6;
        if bits >= 8 { bits -= 8; out.push((acc >> bits) as u8); }
    }
    Some(out)
}

pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() { return false; }
    let mut d = 0u8;
    for (x, y) in a.iter().zip(b) { d |= x ^ y; }
    std::hint::black_box(d) == 0
}

// ---------------------------------------------------------------- hashes: one streaming interface

pub trait Digest: Clone {
    const BLOCK: usize;
    const OUT: usize;
    fn new() -> Self;
    fn update(&mut self, data: &[u8]);
    fn finish(self) -> Vec<u8>;
    fn hash(data: &[u8]) -> Vec<u8> { let mut h = Self::new(); h.update(data); h.finish() }
}

// SHA-256 (FIPS 180-4), streaming
const K256: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

#[derive(Clone)]
pub struct Sha256 { h: [u32; 8], buf: [u8; 64], len: usize, total: u64 }

impl Sha256 {
    fn compress(h: &mut [u32; 8], block: &[u8]) {
        let mut w = [0u32; 64];
        for i in 0..16 { w[i] = u32::from_be_bytes(block[4 * i..4 * i + 4].try_into().unwrap()); }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = *h;
        for i in 0..64 {
            let t1 = hh.wrapping_add(e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25))
                .wrapping_add((e & f) ^ (!e & g)).wrapping_add(K256[i]).wrapping_add(w[i]);
            let t2 = (a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22)).wrapping_add((a & b) ^ (a & c) ^ (b & c));
            hh = g; g = f; f = e; e = d.wrapping_add(t1); d = c; c = b; b = a; a = t1.wrapping_add(t2);
        }
        for (x, y) in h.iter_mut().zip([a, b, c, d, e, f, g, hh]) { *x = x.wrapping_add(y); }
    }
}

impl Digest for Sha256 {
    const BLOCK: usize = 64;
    const OUT: usize = 32;
    fn new() -> Self {
        Sha256 { h: [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19],
                 buf: [0; 64], len: 0, total: 0 }
    }
    fn update(&mut self, mut data: &[u8]) {
        self.total += data.len() as u64;
        while !data.is_empty() {
            let n = (64 - self.len).min(data.len());
            self.buf[self.len..self.len + n].copy_from_slice(&data[..n]);
            self.len += n;
            data = &data[n..];
            if self.len == 64 { let b = self.buf; Self::compress(&mut self.h, &b); self.len = 0; }
        }
    }
    fn finish(mut self) -> Vec<u8> {
        let bits = self.total.wrapping_mul(8);
        self.update(&[0x80]);
        while self.len != 56 { self.update(&[0]); }
        self.update(&bits.to_be_bytes());
        self.h.iter().flat_map(|x| x.to_be_bytes()).collect()
    }
}

// SHA-512 and SHA-384 (FIPS 180-4); the constants are generated from the cube and square roots of primes
const K512: [u64; 80] = [
    0x428a2f98d728ae22, 0x7137449123ef65cd, 0xb5c0fbcfec4d3b2f, 0xe9b5dba58189dbbc,
    0x3956c25bf348b538, 0x59f111f1b605d019, 0x923f82a4af194f9b, 0xab1c5ed5da6d8118,
    0xd807aa98a3030242, 0x12835b0145706fbe, 0x243185be4ee4b28c, 0x550c7dc3d5ffb4e2,
    0x72be5d74f27b896f, 0x80deb1fe3b1696b1, 0x9bdc06a725c71235, 0xc19bf174cf692694,
    0xe49b69c19ef14ad2, 0xefbe4786384f25e3, 0x0fc19dc68b8cd5b5, 0x240ca1cc77ac9c65,
    0x2de92c6f592b0275, 0x4a7484aa6ea6e483, 0x5cb0a9dcbd41fbd4, 0x76f988da831153b5,
    0x983e5152ee66dfab, 0xa831c66d2db43210, 0xb00327c898fb213f, 0xbf597fc7beef0ee4,
    0xc6e00bf33da88fc2, 0xd5a79147930aa725, 0x06ca6351e003826f, 0x142929670a0e6e70,
    0x27b70a8546d22ffc, 0x2e1b21385c26c926, 0x4d2c6dfc5ac42aed, 0x53380d139d95b3df,
    0x650a73548baf63de, 0x766a0abb3c77b2a8, 0x81c2c92e47edaee6, 0x92722c851482353b,
    0xa2bfe8a14cf10364, 0xa81a664bbc423001, 0xc24b8b70d0f89791, 0xc76c51a30654be30,
    0xd192e819d6ef5218, 0xd69906245565a910, 0xf40e35855771202a, 0x106aa07032bbd1b8,
    0x19a4c116b8d2d0c8, 0x1e376c085141ab53, 0x2748774cdf8eeb99, 0x34b0bcb5e19b48a8,
    0x391c0cb3c5c95a63, 0x4ed8aa4ae3418acb, 0x5b9cca4f7763e373, 0x682e6ff3d6b2b8a3,
    0x748f82ee5defb2fc, 0x78a5636f43172f60, 0x84c87814a1f0ab72, 0x8cc702081a6439ec,
    0x90befffa23631e28, 0xa4506cebde82bde9, 0xbef9a3f7b2c67915, 0xc67178f2e372532b,
    0xca273eceea26619c, 0xd186b8c721c0c207, 0xeada7dd6cde0eb1e, 0xf57d4f7fee6ed178,
    0x06f067aa72176fba, 0x0a637dc5a2c898a6, 0x113f9804bef90dae, 0x1b710b35131c471b,
    0x28db77f523047d84, 0x32caab7b40c72493, 0x3c9ebe0a15c9bebc, 0x431d67c49c100d4c,
    0x4cc5d4becb3e42b6, 0x597f299cfc657e2a, 0x5fcb6fab3ad6faec, 0x6c44198c4a475817,
];
const H512: [u64; 8] = [
    0x6a09e667f3bcc908, 0xbb67ae8584caa73b, 0x3c6ef372fe94f82b, 0xa54ff53a5f1d36f1,
    0x510e527fade682d1, 0x9b05688c2b3e6c1f, 0x1f83d9abfb41bd6b, 0x5be0cd19137e2179,
];
const H384: [u64; 8] = [
    0xcbbb9d5dc1059ed8, 0x629a292a367cd507, 0x9159015a3070dd17, 0x152fecd8f70e5939,
    0x67332667ffc00b31, 0x8eb44a8768581511, 0xdb0c2e0d64f98fa7, 0x47b5481dbefa4fa4,
];

#[derive(Clone)]
pub struct Sha512 { h: [u64; 8], buf: [u8; 128], len: usize, total: u128, out: usize }

impl Sha512 {
    fn with(iv: [u64; 8], out: usize) -> Self { Sha512 { h: iv, buf: [0; 128], len: 0, total: 0, out } }
    fn compress(h: &mut [u64; 8], block: &[u8]) {
        let mut w = [0u64; 80];
        for i in 0..16 { w[i] = u64::from_be_bytes(block[8 * i..8 * i + 8].try_into().unwrap()); }
        for i in 16..80 {
            let s0 = w[i - 15].rotate_right(1) ^ w[i - 15].rotate_right(8) ^ (w[i - 15] >> 7);
            let s1 = w[i - 2].rotate_right(19) ^ w[i - 2].rotate_right(61) ^ (w[i - 2] >> 6);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = *h;
        for i in 0..80 {
            let t1 = hh.wrapping_add(e.rotate_right(14) ^ e.rotate_right(18) ^ e.rotate_right(41))
                .wrapping_add((e & f) ^ (!e & g)).wrapping_add(K512[i]).wrapping_add(w[i]);
            let t2 = (a.rotate_right(28) ^ a.rotate_right(34) ^ a.rotate_right(39)).wrapping_add((a & b) ^ (a & c) ^ (b & c));
            hh = g; g = f; f = e; e = d.wrapping_add(t1); d = c; c = b; b = a; a = t1.wrapping_add(t2);
        }
        for (x, y) in h.iter_mut().zip([a, b, c, d, e, f, g, hh]) { *x = x.wrapping_add(y); }
    }
    fn upd(&mut self, mut data: &[u8]) {
        self.total += data.len() as u128;
        while !data.is_empty() {
            let n = (128 - self.len).min(data.len());
            self.buf[self.len..self.len + n].copy_from_slice(&data[..n]);
            self.len += n;
            data = &data[n..];
            if self.len == 128 { let b = self.buf; Self::compress(&mut self.h, &b); self.len = 0; }
        }
    }
    fn fin(mut self) -> Vec<u8> {
        let bits = self.total.wrapping_mul(8);
        self.upd(&[0x80]);
        while self.len != 112 { self.upd(&[0]); }
        self.upd(&bits.to_be_bytes());
        let mut v: Vec<u8> = self.h.iter().flat_map(|x| x.to_be_bytes()).collect();
        v.truncate(self.out);
        v
    }
}

impl Digest for Sha512 {
    const BLOCK: usize = 128;
    const OUT: usize = 64;
    fn new() -> Self { Sha512::with(H512, 64) }
    fn update(&mut self, data: &[u8]) { self.upd(data) }
    fn finish(self) -> Vec<u8> { self.fin() }
}

#[derive(Clone)]
pub struct Sha384(Sha512);
impl Digest for Sha384 {
    const BLOCK: usize = 128;
    const OUT: usize = 48;
    fn new() -> Self { Sha384(Sha512::with(H384, 48)) }
    fn update(&mut self, data: &[u8]) { self.0.upd(data) }
    fn finish(self) -> Vec<u8> { self.0.fin() }
}

// SHA-1: broken for signatures; here for protocols that still use it (WebSocket handshakes, Git)
#[derive(Clone)]
/// MD5 (RFC 1321). Broken for security; here only because old OpenSSL key files derive their
/// encryption key with it (EVP_BytesToKey).
pub struct Md5 { h: [u32; 4], buf: [u8; 64], len: usize, total: u64 }
impl Md5 {
    fn compress(h: &mut [u32; 4], block: &[u8]) {
        const S: [u32; 64] = [7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
                              5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20,
                              4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
                              6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21];
        let k: [u32; 64] = std::array::from_fn(|i| ((i as f64 + 1.0).sin().abs() * 4294967296.0) as u32);
        let m: [u32; 16] = std::array::from_fn(|i| u32::from_le_bytes(block[4 * i..4 * i + 4].try_into().unwrap()));
        let (mut a, mut b, mut c, mut d) = (h[0], h[1], h[2], h[3]);
        for i in 0..64 {
            let (f, g) = match i / 16 {
                0 => ((b & c) | (!b & d), i),
                1 => ((d & b) | (!d & c), (5 * i + 1) % 16),
                2 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | !d), (7 * i) % 16),
            };
            let f2 = f.wrapping_add(a).wrapping_add(k[i]).wrapping_add(m[g]);
            a = d;
            d = c;
            c = b;
            b = b.wrapping_add(f2.rotate_left(S[i]));
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
    }
}
impl Digest for Md5 {
    const BLOCK: usize = 64;
    const OUT: usize = 16;
    fn new() -> Self { Md5 { h: [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476], buf: [0; 64], len: 0, total: 0 } }
    fn update(&mut self, mut data: &[u8]) {
        self.total += data.len() as u64;
        while !data.is_empty() {
            let n = (64 - self.len).min(data.len());
            self.buf[self.len..self.len + n].copy_from_slice(&data[..n]);
            self.len += n;
            data = &data[n..];
            if self.len == 64 { let b = self.buf; Self::compress(&mut self.h, &b); self.len = 0; }
        }
    }
    fn finish(mut self) -> Vec<u8> {
        let bits = self.total.wrapping_mul(8);
        self.update(&[0x80]);
        while self.len != 56 { self.update(&[0]); }
        self.update(&bits.to_le_bytes());
        self.h.iter().flat_map(|x| x.to_le_bytes()).collect()
    }
}

#[derive(Clone)]
pub struct Sha1 { h: [u32; 5], buf: [u8; 64], len: usize, total: u64 }
impl Sha1 {
    fn compress(h: &mut [u32; 5], block: &[u8]) {
        let mut w = [0u32; 80];
        for i in 0..16 { w[i] = u32::from_be_bytes(block[4 * i..4 * i + 4].try_into().unwrap()); }
        for i in 16..80 { w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1); }
        let [mut a, mut b, mut c, mut d, mut e] = *h;
        for (i, wi) in w.iter().enumerate() {
            let (f, k) = match i / 20 {
                0 => ((b & c) | (!b & d), 0x5a827999),
                1 => (b ^ c ^ d, 0x6ed9eba1),
                2 => ((b & c) | (b & d) | (c & d), 0x8f1bbcdc),
                _ => (b ^ c ^ d, 0xca62c1d6u32),
            };
            let t = a.rotate_left(5).wrapping_add(f).wrapping_add(e).wrapping_add(k).wrapping_add(*wi);
            e = d; d = c; c = b.rotate_left(30); b = a; a = t;
        }
        for (x, y) in h.iter_mut().zip([a, b, c, d, e]) { *x = x.wrapping_add(y); }
    }
}
impl Digest for Sha1 {
    const BLOCK: usize = 64;
    const OUT: usize = 20;
    fn new() -> Self { Sha1 { h: [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0], buf: [0; 64], len: 0, total: 0 } }
    fn update(&mut self, mut data: &[u8]) {
        self.total += data.len() as u64;
        while !data.is_empty() {
            let n = (64 - self.len).min(data.len());
            self.buf[self.len..self.len + n].copy_from_slice(&data[..n]);
            self.len += n;
            data = &data[n..];
            if self.len == 64 { let b = self.buf; Self::compress(&mut self.h, &b); self.len = 0; }
        }
    }
    fn finish(mut self) -> Vec<u8> {
        let bits = self.total.wrapping_mul(8);
        self.update(&[0x80]);
        while self.len != 56 { self.update(&[0]); }
        self.update(&bits.to_be_bytes());
        self.h.iter().flat_map(|x| x.to_be_bytes()).collect()
    }
}

// ---------------------------------------------------------------- HMAC, HKDF, PBKDF2

#[derive(Clone)]
pub struct Hmac<D: Digest> { inner: D, outer: D }
impl<D: Digest> Hmac<D> {
    pub fn new(key: &[u8]) -> Self {
        let mut k = if key.len() > D::BLOCK { D::hash(key) } else { key.to_vec() };
        k.resize(D::BLOCK, 0);
        let mut inner = D::new();
        inner.update(&k.iter().map(|b| b ^ 0x36).collect::<Vec<_>>());
        let mut outer = D::new();
        outer.update(&k.iter().map(|b| b ^ 0x5c).collect::<Vec<_>>());
        Hmac { inner, outer }
    }
    pub fn update(&mut self, data: &[u8]) { self.inner.update(data) }
    pub fn finish(self) -> Vec<u8> {
        let mut o = self.outer;
        o.update(&self.inner.finish());
        o.finish()
    }
    pub fn mac(key: &[u8], data: &[u8]) -> Vec<u8> { let mut h = Self::new(key); h.update(data); h.finish() }
}

/// HKDF (RFC 5869): extract then expand.
pub fn hkdf<D: Digest>(secret: &[u8], salt: &[u8], info: &[u8], len: usize) -> Vec<u8> {
    if len > 255 * D::OUT { panic!("HKDF can make at most {} bytes with this hash", 255 * D::OUT); }
    let salt = if salt.is_empty() { vec![0u8; D::OUT] } else { salt.to_vec() };
    let prk = Hmac::<D>::mac(&salt, secret);
    let mut out = Vec::new();
    let mut t = Vec::new();
    let mut i = 1u8;
    while out.len() < len {
        let mut h = Hmac::<D>::new(&prk);
        h.update(&t);
        h.update(info);
        h.update(&[i]);
        t = h.finish();
        out.extend_from_slice(&t);
        i = i.wrapping_add(1);
    }
    out.truncate(len);
    out
}

/// PBKDF2 (RFC 8018) with HMAC.
pub fn pbkdf2<D: Digest>(password: &[u8], salt: &[u8], iterations: u32, len: usize) -> Vec<u8> {
    let base = Hmac::<D>::new(password);
    let mut out = Vec::new();
    let mut block = 1u32;
    while out.len() < len {
        let mut h = base.clone();
        h.update(salt);
        h.update(&block.to_be_bytes());
        let mut u = h.finish();
        let mut t = u.clone();
        for _ in 1..iterations {
            let mut h = base.clone();
            h.update(&u);
            u = h.finish();
            for (a, b) in t.iter_mut().zip(&u) { *a ^= b; }
        }
        out.extend_from_slice(&t);
        block += 1;
    }
    out.truncate(len);
    out
}

// ---------------------------------------------------------------- ChaCha20-Poly1305 (RFC 8439)

fn chacha_block(key: &[u8; 32], counter: u32, nonce: &[u8; 12]) -> [u8; 64] {
    let mut st = [0u32; 16];
    st[..4].copy_from_slice(&[0x61707865, 0x3320646e, 0x79622d32, 0x6b206574]);
    for i in 0..8 { st[4 + i] = u32::from_le_bytes(key[4 * i..4 * i + 4].try_into().unwrap()); }
    st[12] = counter;
    for i in 0..3 { st[13 + i] = u32::from_le_bytes(nonce[4 * i..4 * i + 4].try_into().unwrap()); }
    let mut x = st;
    fn qr(x: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
        x[a] = x[a].wrapping_add(x[b]); x[d] = (x[d] ^ x[a]).rotate_left(16);
        x[c] = x[c].wrapping_add(x[d]); x[b] = (x[b] ^ x[c]).rotate_left(12);
        x[a] = x[a].wrapping_add(x[b]); x[d] = (x[d] ^ x[a]).rotate_left(8);
        x[c] = x[c].wrapping_add(x[d]); x[b] = (x[b] ^ x[c]).rotate_left(7);
    }
    for _ in 0..10 {
        qr(&mut x, 0, 4, 8, 12); qr(&mut x, 1, 5, 9, 13); qr(&mut x, 2, 6, 10, 14); qr(&mut x, 3, 7, 11, 15);
        qr(&mut x, 0, 5, 10, 15); qr(&mut x, 1, 6, 11, 12); qr(&mut x, 2, 7, 8, 13); qr(&mut x, 3, 4, 9, 14);
    }
    let mut out = [0u8; 64];
    for i in 0..16 { out[4 * i..4 * i + 4].copy_from_slice(&x[i].wrapping_add(st[i]).to_le_bytes()); }
    out
}

pub fn chacha20_xor(key: &[u8; 32], counter: u32, nonce: &[u8; 12], data: &mut [u8]) {
    for (i, chunk) in data.chunks_mut(64).enumerate() {
        let ks = chacha_block(key, counter.wrapping_add(i as u32), nonce);
        for (a, b) in chunk.iter_mut().zip(ks.iter()) { *a ^= b; }
    }
}

pub fn poly1305(key: &[u8; 32], msg: &[u8]) -> [u8; 16] {
    const M44: u64 = 0xfffffffffff;
    const M42: u64 = 0x3ffffffffff;
    let le = |b: &[u8]| u64::from_le_bytes(b.try_into().unwrap());
    let (t0, t1) = (le(&key[0..8]), le(&key[8..16]));
    let r0 = t0 & 0xffc0fffffff;
    let r1 = ((t0 >> 44) | (t1 << 20)) & 0xfffffc0ffff;
    let r2 = (t1 >> 24) & 0x00ffffffc0f;
    let (s1, s2) = (r1 * 20, r2 * 20);
    let (mut h0, mut h1, mut h2) = (0u64, 0u64, 0u64);
    for chunk in msg.chunks(16) {
        let mut block = [0u8; 16];
        block[..chunk.len()].copy_from_slice(chunk);
        let hibit = if chunk.len() == 16 { 1u64 << 40 } else { block[chunk.len()] = 1; 0 };
        let (t0, t1) = (le(&block[0..8]), le(&block[8..16]));
        h0 += t0 & M44;
        h1 += ((t0 >> 44) | (t1 << 20)) & M44;
        h2 += ((t1 >> 24) & M42) | hibit;
        let d0 = h0 as u128 * r0 as u128 + h1 as u128 * s2 as u128 + h2 as u128 * s1 as u128;
        let mut d1 = h0 as u128 * r1 as u128 + h1 as u128 * r0 as u128 + h2 as u128 * s2 as u128;
        let mut d2 = h0 as u128 * r2 as u128 + h1 as u128 * r1 as u128 + h2 as u128 * r0 as u128;
        let mut c = (d0 >> 44) as u64; h0 = d0 as u64 & M44;
        d1 += c as u128; c = (d1 >> 44) as u64; h1 = d1 as u64 & M44;
        d2 += c as u128; c = (d2 >> 42) as u64; h2 = d2 as u64 & M42;
        h0 += c * 5; c = h0 >> 44; h0 &= M44;
        h1 += c;
    }
    let mut c = h1 >> 44; h1 &= M44;
    h2 += c; c = h2 >> 42; h2 &= M42;
    h0 += c * 5; c = h0 >> 44; h0 &= M44;
    h1 += c; c = h1 >> 44; h1 &= M44;
    h2 += c; c = h2 >> 42; h2 &= M42;
    h0 += c * 5; c = h0 >> 44; h0 &= M44;
    h1 += c;
    let mut g0 = h0 + 5; c = g0 >> 44; g0 &= M44;
    let mut g1 = h1 + c; c = g1 >> 44; g1 &= M44;
    let mut g2 = h2.wrapping_add(c).wrapping_sub(1u64 << 42);
    let mut mask = (g2 >> 63).wrapping_sub(1);
    g0 &= mask; g1 &= mask; g2 &= mask;
    mask = !mask;
    h0 = (h0 & mask) | g0; h1 = (h1 & mask) | g1; h2 = (h2 & mask) | g2;
    let (t0, t1) = (le(&key[16..24]), le(&key[24..32]));
    h0 += t0 & M44; c = h0 >> 44; h0 &= M44;
    h1 += (((t0 >> 44) | (t1 << 20)) & M44) + c; c = h1 >> 44; h1 &= M44;
    h2 += ((t1 >> 24) & M42) + c; h2 &= M42;
    let a = h0 | (h1 << 44);
    let b = (h1 >> 20) | (h2 << 24);
    let mut out = [0u8; 16];
    out[..8].copy_from_slice(&a.to_le_bytes());
    out[8..].copy_from_slice(&b.to_le_bytes());
    out
}

fn aead_mac_data(aad: &[u8], ct: &[u8]) -> Vec<u8> {
    let mut m = aad.to_vec();
    m.resize(aad.len().div_ceil(16) * 16, 0);
    m.extend_from_slice(ct);
    m.resize(m.len().div_ceil(16) * 16, 0);
    m.extend_from_slice(&(aad.len() as u64).to_le_bytes());
    m.extend_from_slice(&(ct.len() as u64).to_le_bytes());
    m
}

pub fn chacha_seal(key: &[u8; 32], nonce: &[u8; 12], plain: &[u8], aad: &[u8]) -> Vec<u8> {
    let otk: [u8; 32] = chacha_block(key, 0, nonce)[..32].try_into().unwrap();
    let mut ct = plain.to_vec();
    chacha20_xor(key, 1, nonce, &mut ct);
    let tag = poly1305(&otk, &aead_mac_data(aad, &ct));
    ct.extend_from_slice(&tag);
    ct
}

pub fn chacha_open(key: &[u8; 32], nonce: &[u8; 12], sealed: &[u8], aad: &[u8]) -> Option<Vec<u8>> {
    if sealed.len() < 16 { return None; }
    let (ct, tag) = sealed.split_at(sealed.len() - 16);
    let otk: [u8; 32] = chacha_block(key, 0, nonce)[..32].try_into().unwrap();
    if !ct_eq(&poly1305(&otk, &aead_mac_data(aad, ct)), tag) { return None; }
    let mut pt = ct.to_vec();
    chacha20_xor(key, 1, nonce, &mut pt);
    Some(pt)
}

// ---------------------------------------------------------------- AES (FIPS 197) and GCM

/// Multiplication in GF(2^8) without branches on the data.
fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut p = 0u8;
    for _ in 0..8 {
        p ^= a & 0u8.wrapping_sub(b & 1);
        let hi = 0u8.wrapping_sub(a >> 7);
        a = (a << 1) ^ (0x1b & hi);
        b >>= 1;
    }
    p
}

/// The AES S-box computed from its definition (inverse, then affine map): no table lookups,
/// so no cache-timing leaks.
/// The inverse S-box: undo the affine map, then invert in GF(2^8) (x^254; 0 stays 0).
fn inv_sbox(x: u8) -> u8 {
    let b = x.rotate_left(1) ^ x.rotate_left(3) ^ x.rotate_left(6) ^ 0x05;
    let b2 = gf_mul(b, b);
    let mut r = b2;                    // b^254 = b^2 * b^4 * ... * b^128
    let mut p = b2;
    for _ in 0..6 { p = gf_mul(p, p); r = gf_mul(r, p); }
    r
}

fn sbox(x: u8) -> u8 {
    // x^254 = x^-1 (and 0 -> 0)
    let x2 = gf_mul(x, x);
    let x3 = gf_mul(x2, x);
    let x6 = gf_mul(x3, x3);
    let x12 = gf_mul(x6, x6);
    let x15 = gf_mul(x12, x3);
    let x30 = gf_mul(x15, x15);
    let x60 = gf_mul(x30, x30);
    let x120 = gf_mul(x60, x60);
    let x126 = gf_mul(x120, x6);
    let x127 = gf_mul(x126, x);
    let inv = gf_mul(x127, x127);
    inv ^ inv.rotate_left(1) ^ inv.rotate_left(2) ^ inv.rotate_left(3) ^ inv.rotate_left(4) ^ 0x63
}

#[derive(Clone)]
pub struct Aes { rk: Vec<[u8; 16]> }

impl Aes {
    pub fn new(key: &[u8]) -> Option<Aes> {
        let nk = key.len() / 4;
        if !matches!(key.len(), 16 | 24 | 32) { return None; }
        let nr = nk + 6;
        let mut w: Vec<[u8; 4]> = key.chunks(4).map(|c| c.try_into().unwrap()).collect();
        let mut rcon = 1u8;
        for i in nk..4 * (nr + 1) {
            let mut t = w[i - 1];
            if i % nk == 0 {
                t = [sbox(t[1]) ^ rcon, sbox(t[2]), sbox(t[3]), sbox(t[0])];
                rcon = gf_mul(rcon, 2);
            } else if nk > 6 && i % nk == 4 {
                t = t.map(sbox);
            }
            let p = w[i - nk];
            w.push([p[0] ^ t[0], p[1] ^ t[1], p[2] ^ t[2], p[3] ^ t[3]]);
        }
        let rk = w.chunks(4).map(|c| { let mut b = [0u8; 16]; for j in 0..4 { b[4 * j..4 * j + 4].copy_from_slice(&c[j]); } b }).collect();
        Some(Aes { rk })
    }

    pub fn encrypt_block(&self, block: &mut [u8; 16]) {
        #[cfg(target_arch = "x86_64")]
        {
            if std::arch::is_x86_feature_detected!("aes") { unsafe { self.encrypt_aesni(block) }; return; }
        }
        #[cfg(target_arch = "aarch64")]
        {
            if std::arch::is_aarch64_feature_detected!("aes") { unsafe { self.encrypt_armv8(block) }; return; }
        }
        self.encrypt_soft(block)
    }

    /// The inverse cipher (only for decrypting key files and zip entries in CBC mode, so it
    /// uses the portable code).
    pub fn decrypt_block(&self, s: &mut [u8; 16]) {
        let nr = self.rk.len() - 1;
        for i in 0..16 { s[i] ^= self.rk[nr][i]; }
        for round in (0..nr).rev() {
            let t = *s;                                   // InvShiftRows
            for c in 0..4 { for r in 0..4 { s[4 * c + r] = t[4 * ((c + 4 - r) % 4) + r]; } }
            for b in s.iter_mut() { *b = inv_sbox(*b); }
            for i in 0..16 { s[i] ^= self.rk[round][i]; }
            if round != 0 {                               // InvMixColumns
                for c in 0..4 {
                    let a = [s[4 * c], s[4 * c + 1], s[4 * c + 2], s[4 * c + 3]];
                    let m = |x: u8, y: u8| gf_mul(x, y);
                    s[4 * c] = m(a[0], 14) ^ m(a[1], 11) ^ m(a[2], 13) ^ m(a[3], 9);
                    s[4 * c + 1] = m(a[0], 9) ^ m(a[1], 14) ^ m(a[2], 11) ^ m(a[3], 13);
                    s[4 * c + 2] = m(a[0], 13) ^ m(a[1], 9) ^ m(a[2], 14) ^ m(a[3], 11);
                    s[4 * c + 3] = m(a[0], 11) ^ m(a[1], 13) ^ m(a[2], 9) ^ m(a[3], 14);
                }
            }
        }
    }

    fn encrypt_soft(&self, s: &mut [u8; 16]) {
        let nr = self.rk.len() - 1;
        for i in 0..16 { s[i] ^= self.rk[0][i]; }
        for round in 1..=nr {
            for b in s.iter_mut() { *b = sbox(*b); }
            // ShiftRows (state is column-major: s[4*c + r])
            let t = *s;
            for c in 0..4 { for r in 0..4 { s[4 * c + r] = t[4 * ((c + r) % 4) + r]; } }
            if round != nr {
                for c in 0..4 {
                    let a = [s[4 * c], s[4 * c + 1], s[4 * c + 2], s[4 * c + 3]];
                    let x2 = a.map(|v| gf_mul(v, 2));
                    s[4 * c] = x2[0] ^ x2[1] ^ a[1] ^ a[2] ^ a[3];
                    s[4 * c + 1] = a[0] ^ x2[1] ^ x2[2] ^ a[2] ^ a[3];
                    s[4 * c + 2] = a[0] ^ a[1] ^ x2[2] ^ x2[3] ^ a[3];
                    s[4 * c + 3] = x2[0] ^ a[0] ^ a[1] ^ a[2] ^ x2[3];
                }
            }
            for i in 0..16 { s[i] ^= self.rk[round][i]; }
        }
    }

    #[cfg(target_arch = "x86_64")]
    #[target_feature(enable = "aes")]
    unsafe fn encrypt_aesni(&self, block: &mut [u8; 16]) {
        use std::arch::x86_64::*;
        let nr = self.rk.len() - 1;
        unsafe {
            let mut s = _mm_loadu_si128(block.as_ptr() as *const __m128i);
            s = _mm_xor_si128(s, _mm_loadu_si128(self.rk[0].as_ptr() as *const __m128i));
            for r in 1..nr { s = _mm_aesenc_si128(s, _mm_loadu_si128(self.rk[r].as_ptr() as *const __m128i)); }
            s = _mm_aesenclast_si128(s, _mm_loadu_si128(self.rk[nr].as_ptr() as *const __m128i));
            _mm_storeu_si128(block.as_mut_ptr() as *mut __m128i, s);
        }
    }

    #[cfg(target_arch = "aarch64")]
    #[target_feature(enable = "aes")]
    unsafe fn encrypt_armv8(&self, block: &mut [u8; 16]) {
        use std::arch::aarch64::*;
        let nr = self.rk.len() - 1;
        unsafe {
            let mut s = vld1q_u8(block.as_ptr());
            for r in 0..nr - 1 { s = vaesmcq_u8(vaeseq_u8(s, vld1q_u8(self.rk[r].as_ptr()))); }
            s = vaeseq_u8(s, vld1q_u8(self.rk[nr - 1].as_ptr()));
            s = veorq_u8(s, vld1q_u8(self.rk[nr].as_ptr()));
            vst1q_u8(block.as_mut_ptr(), s);
        }
    }
}

/// GHASH multiplication in GF(2^128), bit by bit with masks (no data-dependent branches).
fn gmul(x: u128, y: u128) -> u128 {
    let mut z = 0u128;
    let mut v = y;
    for i in 0..128 {
        z ^= v & 0u128.wrapping_sub((x >> (127 - i)) & 1);
        v = (v >> 1) ^ ((0xe1u128 << 120) & 0u128.wrapping_sub(v & 1));
    }
    z
}

fn ghash(h: u128, aad: &[u8], ct: &[u8]) -> u128 {
    let mut y = 0u128;
    for data in [aad, ct] {
        for c in data.chunks(16) {
            let mut b = [0u8; 16];
            b[..c.len()].copy_from_slice(c);
            y = gmul(y ^ u128::from_be_bytes(b), h);
        }
    }
    let lens = ((aad.len() as u128 * 8) << 64) | (ct.len() as u128 * 8);
    gmul(y ^ lens, h)
}

fn gcm_ctr(aes: &Aes, j0: &[u8; 16], data: &mut [u8]) {
    let mut ctr = *j0;
    for chunk in data.chunks_mut(16) {
        let c = u32::from_be_bytes(ctr[12..16].try_into().unwrap()).wrapping_add(1);
        ctr[12..16].copy_from_slice(&c.to_be_bytes());
        let mut ks = ctr;
        aes.encrypt_block(&mut ks);
        for (a, b) in chunk.iter_mut().zip(ks.iter()) { *a ^= b; }
    }
}

fn gcm_parts(aes: &Aes, nonce: &[u8; 12]) -> (u128, [u8; 16], [u8; 16]) {
    let mut h = [0u8; 16];
    aes.encrypt_block(&mut h);
    let mut j0 = [0u8; 16];
    j0[..12].copy_from_slice(nonce);
    j0[15] = 1;
    let mut ej0 = j0;
    aes.encrypt_block(&mut ej0);
    (u128::from_be_bytes(h), j0, ej0)
}

pub fn gcm_seal(aes: &Aes, nonce: &[u8; 12], plain: &[u8], aad: &[u8]) -> Vec<u8> {
    let (h, j0, ej0) = gcm_parts(aes, nonce);
    let mut ct = plain.to_vec();
    gcm_ctr(aes, &j0, &mut ct);
    let tag = ghash(h, aad, &ct) ^ u128::from_be_bytes(ej0);
    ct.extend_from_slice(&tag.to_be_bytes());
    ct
}

pub fn gcm_open(aes: &Aes, nonce: &[u8; 12], sealed: &[u8], aad: &[u8]) -> Option<Vec<u8>> {
    if sealed.len() < 16 { return None; }
    let (ct, tag) = sealed.split_at(sealed.len() - 16);
    let (h, j0, ej0) = gcm_parts(aes, nonce);
    let want = ghash(h, aad, ct) ^ u128::from_be_bytes(ej0);
    if !ct_eq(&want.to_be_bytes(), tag) { return None; }
    let mut pt = ct.to_vec();
    gcm_ctr(aes, &j0, &mut pt);
    Some(pt)
}

// ---------------------------------------------------------------- the Nova API

fn key32(k: &[u8], what: &str) -> Result<[u8; 32], Str> {
    k.try_into().map_err(|_| s(format!("{} needs a 32-byte key, got {} bytes", what, k.len())))
}
fn nonce12(n: &[u8]) -> Result<[u8; 12], Str> {
    n.try_into().map_err(|_| s(format!("the nonce must be 12 bytes, got {}", n.len())))
}

pub struct NUtf8;
impl NUtf8 {
    pub fn encode(text: Str) -> Vec<u8> { text.as_str().as_bytes().to_vec() }
    pub fn decode(bytes: &Vec<u8>) -> Result<Str, Str> {
        std::str::from_utf8(bytes).map(s).map_err(|e| s(format!("not valid UTF-8: {}", e)))
    }
    pub fn decodeLossy(bytes: &Vec<u8>) -> Str { s(String::from_utf8_lossy(bytes).into_owned()) }
}

pub struct NCrypto;
impl NCrypto {
    pub fn sha1(b: &Vec<u8>) -> Vec<u8> { Sha1::hash(b) }
    pub fn sha256(b: &Vec<u8>) -> Vec<u8> { Sha256::hash(b) }
    pub fn sha384(b: &Vec<u8>) -> Vec<u8> { Sha384::hash(b) }
    pub fn sha512(b: &Vec<u8>) -> Vec<u8> { Sha512::hash(b) }
    pub fn hmacSha256(key: &Vec<u8>, message: &Vec<u8>) -> Vec<u8> { Hmac::<Sha256>::mac(key, message) }
    pub fn hmacSha512(key: &Vec<u8>, message: &Vec<u8>) -> Vec<u8> { Hmac::<Sha512>::mac(key, message) }
    pub fn hkdf(secret: &Vec<u8>, salt: &Vec<u8>, info: Str, length: i64) -> Vec<u8> {
        hkdf::<Sha256>(secret, salt, info.as_str().as_bytes(), length.max(0) as usize)
    }
    pub fn pbkdf2(password: Str, salt: &Vec<u8>, iterations: i64, length: i64) -> Vec<u8> {
        if iterations < 1 { panic!("pbkdf2: iterations must be at least 1"); }
        pbkdf2::<Sha256>(password.as_str().as_bytes(), salt, iterations as u32, length.max(0) as usize)
    }
    pub fn constantTimeEquals(a: &Vec<u8>, b: &Vec<u8>) -> bool { ct_eq(a, b) }
    /// 32 random bytes: a key for encrypt/decrypt, ChaCha20Poly1305 or AES-256-GCM.
    pub fn newKey() -> Vec<u8> { random_bytes(32) }
    /// ChaCha20-Poly1305 with a fresh random nonce, stored in front of the result.
    pub fn encrypt(key: &Vec<u8>, plaintext: &Vec<u8>) -> Result<Vec<u8>, Str> {
        let k = key32(key, "encrypt")?;
        let nonce: [u8; 12] = random_bytes(12).try_into().unwrap();
        let mut out = nonce.to_vec();
        out.extend(chacha_seal(&k, &nonce, plaintext, &[]));
        Ok(out)
    }
    pub fn decrypt(key: &Vec<u8>, data: &Vec<u8>) -> Result<Vec<u8>, Str> {
        let k = key32(key, "decrypt")?;
        if data.len() < 28 { return Err(s("the data is too short to be encrypted data")); }
        let nonce: [u8; 12] = data[..12].try_into().unwrap();
        chacha_open(&k, &nonce, &data[12..], &[]).ok_or_else(|| s("decryption failed: wrong key, or the data was changed"))
    }
    pub fn encryptText(key: &Vec<u8>, text: Str) -> Result<Str, Str> {
        Ok(s(b64_std(&Self::encrypt(key, &text.as_str().as_bytes().to_vec())?)))
    }
    pub fn decryptText(key: &Vec<u8>, data: Str) -> Result<Str, Str> {
        let raw = b64_decode_any(data.as_str()).ok_or_else(|| s("decryption failed: the text isn't Base64"))?;
        let plain = Self::decrypt(key, &raw)?;
        String::from_utf8(plain).map(s).map_err(|_| s("decryption gave bytes that aren't UTF-8 text"))
    }
}

/// Password hashing: PBKDF2-HMAC-SHA256 with a random salt, in a self-describing text form.
pub struct NPassword;
const PASSWORD_ITERATIONS: u32 = 600_000;     // OWASP's 2023 recommendation for PBKDF2-SHA256
impl NPassword {
    pub fn hash(password: Str) -> Str {
        let salt = random_bytes(16);
        let dk = pbkdf2::<Sha256>(password.as_str().as_bytes(), &salt, PASSWORD_ITERATIONS, 32);
        s(format!("$pbkdf2-sha256${}${}${}", PASSWORD_ITERATIONS, b64url(&salt), b64url(&dk)))
    }
    pub fn verify(password: Str, hash: Str) -> bool {
        let parts: Vec<&str> = hash.as_str().split('$').collect();
        if parts.len() != 5 || parts[1] != "pbkdf2-sha256" { return false; }
        let (Ok(iters), Some(salt), Some(want)) = (parts[2].parse::<u32>(), b64_decode_any(parts[3]), b64_decode_any(parts[4]))
            else { return false };
        if iters == 0 || iters > 10_000_000 { return false; }
        ct_eq(&pbkdf2::<Sha256>(password.as_str().as_bytes(), &salt, iters, want.len()), &want)
    }
    pub fn needsRehash(hash: Str) -> bool {
        let parts: Vec<&str> = hash.as_str().split('$').collect();
        parts.len() != 5 || parts[1] != "pbkdf2-sha256" || parts[2].parse::<u32>().map_or(true, |i| i < PASSWORD_ITERATIONS)
    }
}

#[derive(Clone)]
pub struct NChaCha20Poly1305([u8; 32]);
impl NChaCha20Poly1305 {
    pub fn create(key: &Vec<u8>) -> Result<NChaCha20Poly1305, Str> { Ok(NChaCha20Poly1305(key32(key, "ChaCha20Poly1305")?)) }
    pub fn seal(&self, nonce: &Vec<u8>, plaintext: &Vec<u8>, aad: &Vec<u8>) -> Vec<u8> {
        chacha_seal(&self.0, &nonce12(nonce).unwrap_or_else(|e| panic!("{}", e)), plaintext, aad)
    }
    pub fn open(&self, nonce: &Vec<u8>, sealed: &Vec<u8>, aad: &Vec<u8>) -> Result<Vec<u8>, Str> {
        chacha_open(&self.0, &nonce12(nonce)?, sealed, aad).ok_or_else(|| s("decryption failed: wrong key or nonce, or the data was changed"))
    }
}
impl crate::Show for NChaCha20Poly1305 { fn show(&self) -> String { "ChaCha20Poly1305(…)".into() } }

#[derive(Clone)]
pub struct NAesGcm(Aes);
impl NAesGcm {
    pub fn create(key: &Vec<u8>) -> Result<NAesGcm, Str> {
        Aes::new(key).map(NAesGcm).ok_or_else(|| s(format!("AES needs a 16, 24 or 32-byte key, got {} bytes", key.len())))
    }
    pub fn seal(&self, nonce: &Vec<u8>, plaintext: &Vec<u8>, aad: &Vec<u8>) -> Vec<u8> {
        gcm_seal(&self.0, &nonce12(nonce).unwrap_or_else(|e| panic!("{}", e)), plaintext, aad)
    }
    pub fn open(&self, nonce: &Vec<u8>, sealed: &Vec<u8>, aad: &Vec<u8>) -> Result<Vec<u8>, Str> {
        gcm_open(&self.0, &nonce12(nonce)?, sealed, aad).ok_or_else(|| s("decryption failed: wrong key or nonce, or the data was changed"))
    }
}
impl crate::Show for NAesGcm { fn show(&self) -> String { "AesGcm(…)".into() } }

#[derive(Clone)]
pub struct NKeyPair { public: Vec<u8>, secret: Vec<u8> }
impl NKeyPair {
    pub fn publicKey(&self) -> Vec<u8> { self.public.clone() }
    pub fn secretKey(&self) -> Vec<u8> { self.secret.clone() }
}
impl crate::Show for NKeyPair { fn show(&self) -> String { format!("KeyPair(public={})", self.public.iter().map(|x| format!("{:02x}", x)).collect::<String>()) } }

pub struct NX25519;
impl NX25519 {
    pub fn generate() -> NKeyPair {
        let sk: [u8; 32] = random_bytes(32).try_into().unwrap();
        NKeyPair { public: crate::stdcurve::x25519_base(&sk).to_vec(), secret: sk.to_vec() }
    }
    pub fn publicKey(secretKey: &Vec<u8>) -> Result<Vec<u8>, Str> {
        Ok(crate::stdcurve::x25519_base(&key32(secretKey, "X25519")?).to_vec())
    }
    pub fn sharedSecret(secretKey: &Vec<u8>, peerPublicKey: &Vec<u8>) -> Result<Vec<u8>, Str> {
        let out = crate::stdcurve::x25519(&key32(secretKey, "X25519")?, &key32(peerPublicKey, "X25519 public key")?);
        if out == [0u8; 32] { return Err(s("the peer's public key is invalid (low-order point)")); }
        Ok(out.to_vec())
    }
}

pub struct NEd25519;
impl NEd25519 {
    pub fn generate() -> NKeyPair {
        let seed: [u8; 32] = random_bytes(32).try_into().unwrap();
        NKeyPair { public: crate::stdcurve::ed25519_public(&seed).to_vec(), secret: seed.to_vec() }
    }
    pub fn fromSeed(seed: &Vec<u8>) -> Result<NKeyPair, Str> {
        let sd = key32(seed, "Ed25519 seed")?;
        Ok(NKeyPair { public: crate::stdcurve::ed25519_public(&sd).to_vec(), secret: sd.to_vec() })
    }
    pub fn sign(secretKey: &Vec<u8>, message: &Vec<u8>) -> Vec<u8> {
        let sd = key32(secretKey, "Ed25519").unwrap_or_else(|e| panic!("{}", e));
        crate::stdcurve::ed25519_sign(&sd, message).to_vec()
    }
    pub fn verify(publicKey: &Vec<u8>, message: &Vec<u8>, signature: &Vec<u8>) -> bool {
        let (Ok(pk), Ok(sig)) = (<[u8; 32]>::try_from(publicKey.as_slice()), <[u8; 64]>::try_from(signature.as_slice())) else { return false };
        crate::stdcurve::ed25519_verify(&pk, message, &sig)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::stdcurve::*;
    fn h(s: &str) -> Vec<u8> { (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect() }
    fn x(b: &[u8]) -> String { b.iter().map(|v| format!("{:02x}", v)).collect() }

    #[test]
    fn hashes() {
        assert_eq!(x(&Sha1::hash(b"abc")), "a9993e364706816aba3e25717850c26c9cd0d89d");
        assert_eq!(x(&Sha256::hash(b"abc")), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
        assert_eq!(x(&Sha256::hash(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq")),
                   "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1");
        assert_eq!(x(&Sha384::hash(b"abc")), "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7");
        assert_eq!(x(&Sha512::hash(b"abc")), "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f");
        assert_eq!(x(&Sha512::hash(b"")), "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e");
        assert_eq!(x(&Sha512::hash(&vec![b'a'; 1_000_000])), "e718483d0ce769644e2e42c7bc15b4638e1f98b13b2044285632a803afa973ebde0ff244877ea60a4cb0432ce577c31beb009c5c2c49aa2e4eadb217ad8cc09b");
        // streaming in odd pieces gives the same answer
        let mut s = Sha512::new();
        for c in b"abc".chunks(1) { s.update(c); }
        assert_eq!(s.finish(), Sha512::hash(b"abc"));
        assert_eq!(Sha256::hash(b"hello"), crate::stdhash::sha256(b"hello").to_vec());
    }

    #[test]
    fn macs_and_kdfs() {
        assert_eq!(x(&Hmac::<Sha256>::mac(b"Jefe", b"what do ya want for nothing?")), "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");
        assert_eq!(x(&Hmac::<Sha512>::mac(b"Jefe", b"what do ya want for nothing?")), "164b7a7bfcf819e2e395fbe73b56e0a387bd64222e831fd610270cd7ea2505549758bf75c05a994a6d034f65f8f0e6fdcaeab1a34d4a6b4b636e070a38bce737");
        assert_eq!(x(&hkdf::<Sha256>(&[0x0b; 22], &h("000102030405060708090a0b0c"), &h("f0f1f2f3f4f5f6f7f8f9"), 42)),
                   "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865");
        assert_eq!(x(&pbkdf2::<Sha256>(b"password", b"salt", 1, 32)), "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b");
        assert_eq!(x(&pbkdf2::<Sha256>(b"password", b"salt", 2, 32)), "ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43");
        assert_eq!(x(&pbkdf2::<Sha256>(b"password", b"salt", 4096, 32)), "c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a");
    }

    #[test]
    fn chacha_poly() {
        let key: [u8; 32] = h("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f").try_into().unwrap();
        let nonce: [u8; 12] = h("000000090000004a00000000").try_into().unwrap();
        assert_eq!(x(&chacha_block(&key, 1, &nonce)[..32]), "10f1e7e4d13b5915500fdd1fa32071c4c7d1f4c733c068030422aa9ac3d46c4e");
        let pk: [u8; 32] = h("85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b").try_into().unwrap();
        assert_eq!(x(&poly1305(&pk, b"Cryptographic Forum Research Group")), "a8061dc1305136c6c22b8baf0c0127a9");
        let key: [u8; 32] = h("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f").try_into().unwrap();
        let nonce: [u8; 12] = h("070000004041424344454647").try_into().unwrap();
        let aad = h("50515253c0c1c2c3c4c5c6c7");
        let pt = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
        let ct = chacha_seal(&key, &nonce, pt, &aad);
        assert_eq!(x(&ct[..16]), "d31a8d34648e60db7b86afbc53ef7ec2");
        assert_eq!(x(&ct[ct.len() - 16..]), "1ae10b594f09e26a7e902ecbd0600691");
        assert_eq!(chacha_open(&key, &nonce, &ct, &aad).unwrap(), pt.to_vec());
        let mut bad = ct.clone();
        bad[3] ^= 1;
        assert!(chacha_open(&key, &nonce, &bad, &aad).is_none());
    }

    #[test]
    fn md5_vectors() {
        assert_eq!(x(&Md5::hash(b"")), "d41d8cd98f00b204e9800998ecf8427e");
        assert_eq!(x(&Md5::hash(b"abc")), "900150983cd24fb0d6963f7d28e17f72");
        assert_eq!(x(&Md5::hash(b"12345678901234567890123456789012345678901234567890123456789012345678901234567890")),
                   "57edf4a22be3c955ac49da2e2107b67a");
    }

    #[test]
    fn aes_decrypt() {
        for x in 0..=255u8 { assert_eq!(inv_sbox(sbox(x)), x); }
        // FIPS-197 appendix C.3: AES-256
        let key: Vec<u8> = (0..32).collect();
        let mut block: [u8; 16] = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff];
        let aes = Aes::new(&key).unwrap();
        let plain = block;
        aes.encrypt_block(&mut block);
        assert_eq!(block.to_vec(), h("8ea2b7ca516745bfeafc49904b496089"));
        aes.decrypt_block(&mut block);
        assert_eq!(block, plain);
        for len in [16, 24] {
            let a = Aes::new(&key[..len]).unwrap();
            let mut b = plain;
            a.encrypt_block(&mut b);
            a.decrypt_block(&mut b);
            assert_eq!(b, plain);
        }
    }

    #[test]
    fn aes_and_gcm() {
        for (k, c) in [("000102030405060708090a0b0c0d0e0f", "69c4e0d86a7b0430d8cdb78070b4c55a"),
                       ("000102030405060708090a0b0c0d0e0f1011121314151617", "dda97ca4864cdfe06eaf70a0ec0d7191"),
                       ("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f", "8ea2b7ca516745bfeafc49904b496089")] {
            let aes = Aes::new(&h(k)).unwrap();
            let pt: [u8; 16] = h("00112233445566778899aabbccddeeff").try_into().unwrap();
            let mut b = pt;
            aes.encrypt_block(&mut b);
            assert_eq!(x(&b), c);
            let mut b = pt;
            aes.encrypt_soft(&mut b);        // the software path agrees with the hardware one
            assert_eq!(x(&b), c);
        }
        let aes = Aes::new(&[0u8; 16]).unwrap();
        assert_eq!(x(&gcm_seal(&aes, &[0u8; 12], &[], &[])), "58e2fccefa7e3061367f1d57a4e7455a");
        assert_eq!(x(&gcm_seal(&aes, &[0u8; 12], &[0u8; 16], &[])), "0388dace60b6a392f328c2b971b2fe78ab6e47d42cec13bdf53a67b21257bddf");
        let aes = Aes::new(&h("feffe9928665731c6d6a8f9467308308")).unwrap();
        let iv: [u8; 12] = h("cafebabefacedbaddecaf888").try_into().unwrap();
        let p = h("d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b391aafd255");
        let ct = gcm_seal(&aes, &iv, &p, &[]);
        assert_eq!(x(&ct), "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091473f59854d5c2af327cd64a62cf35abd2ba6fab4");
        let aad = h("feedfacedeadbeeffeedfacedeadbeefabaddad2");
        let ct = gcm_seal(&aes, &iv, &p[..60], &aad);
        assert_eq!(x(&ct[60..]), "5bc94fbc3221a5db94fae95ae7121a47");
        assert_eq!(gcm_open(&aes, &iv, &ct, &aad).unwrap(), p[..60].to_vec());
        assert!(gcm_open(&aes, &iv, &ct, &[]).is_none());
    }

    #[test]
    fn x25519_vectors() {
        let k: [u8; 32] = h("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4").try_into().unwrap();
        let u: [u8; 32] = h("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c").try_into().unwrap();
        assert_eq!(x(&x25519(&k, &u)), "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552");
        let a: [u8; 32] = h("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a").try_into().unwrap();
        let b: [u8; 32] = h("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb").try_into().unwrap();
        assert_eq!(x(&x25519_base(&a)), "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a");
        assert_eq!(x(&x25519_base(&b)), "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");
        assert_eq!(x(&x25519(&a, &x25519_base(&b))), "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");
    }

    #[test]
    fn ed25519_vectors() {
        for (sk, pk, msg, sig) in [
            ("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60", "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "",
             "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"),
            ("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb", "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c", "72",
             "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"),
        ] {
            let seed: [u8; 32] = h(sk).try_into().unwrap();
            assert_eq!(x(&ed25519_public(&seed)), pk);
            let m = h(msg);
            let s = ed25519_sign(&seed, &m);
            assert_eq!(x(&s), sig);
            let p: [u8; 32] = h(pk).try_into().unwrap();
            assert!(ed25519_verify(&p, &m, &s));
            let mut bad = s;
            bad[10] ^= 4;
            assert!(!ed25519_verify(&p, &m, &bad));
            assert!(!ed25519_verify(&p, b"other message", &s));
        }
    }

    #[test]
    fn random_and_passwords() {
        let a = random_bytes(32);
        assert_ne!(a, random_bytes(32));
        for _ in 0..1000 { let v = NSecureRandom::nextInt(-3, 4); assert!((-3..4).contains(&v)); }
        assert_eq!(NSecureRandom::uuid().as_str().len(), 36);
        let hsh = NPassword::hash(s("hunter2"));
        assert!(NPassword::verify(s("hunter2"), hsh.clone()));
        assert!(!NPassword::verify(s("hunter3"), hsh));
        let key = NCrypto::newKey();
        let enc = NCrypto::encryptText(&key, s("secret note")).unwrap();
        assert_eq!(NCrypto::decryptText(&key, enc).unwrap().as_str(), "secret note");
    }
}
