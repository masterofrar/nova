//! std.hash: SHA-256, HMAC-SHA256, BLAKE3, FNV-1a, CRC-32, and Base64 / Hex encodings.
use crate::Str;

fn s(x: impl Into<String>) -> Str { Str::from(x.into()) }
fn hex(b: &[u8]) -> String { b.iter().map(|x| format!("{:02x}", x)).collect() }

// ---------------------------------------------------------------- SHA-256 (FIPS 180-4)

const K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];
const IV: [u32; 8] = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];

pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h = IV;
    let mut msg = data.to_vec();
    let bits = (data.len() as u64).wrapping_mul(8);
    msg.push(0x80);
    while msg.len() % 64 != 56 { msg.push(0); }
    msg.extend_from_slice(&bits.to_be_bytes());
    for block in msg.chunks(64) {
        let mut w = [0u32; 64];
        for i in 0..16 { w[i] = u32::from_be_bytes([block[4 * i], block[4 * i + 1], block[4 * i + 2], block[4 * i + 3]]); }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let mut v = h;
        for i in 0..64 {
            let s1 = v[4].rotate_right(6) ^ v[4].rotate_right(11) ^ v[4].rotate_right(25);
            let ch = (v[4] & v[5]) ^ (!v[4] & v[6]);
            let t1 = v[7].wrapping_add(s1).wrapping_add(ch).wrapping_add(K[i]).wrapping_add(w[i]);
            let s0 = v[0].rotate_right(2) ^ v[0].rotate_right(13) ^ v[0].rotate_right(22);
            let maj = (v[0] & v[1]) ^ (v[0] & v[2]) ^ (v[1] & v[2]);
            let t2 = s0.wrapping_add(maj);
            v = [t1.wrapping_add(t2), v[0], v[1], v[2], v[3].wrapping_add(t1), v[4], v[5], v[6]];
        }
        for i in 0..8 { h[i] = h[i].wrapping_add(v[i]); }
    }
    let mut out = [0u8; 32];
    for i in 0..8 { out[4 * i..4 * i + 4].copy_from_slice(&h[i].to_be_bytes()); }
    out
}

pub fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut k = if key.len() > 64 { sha256(key).to_vec() } else { key.to_vec() };
    k.resize(64, 0);
    let inner: Vec<u8> = k.iter().map(|b| b ^ 0x36).chain(msg.iter().copied()).collect();
    let outer: Vec<u8> = k.iter().map(|b| b ^ 0x5c).chain(sha256(&inner).iter().copied()).collect();
    sha256(&outer)
}

// ---------------------------------------------------------------- BLAKE3

const PERM: [usize; 16] = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8];
const CHUNK_START: u32 = 1;
const CHUNK_END: u32 = 2;
const PARENT: u32 = 4;
const ROOT: u32 = 8;
const CHUNK_LEN: usize = 1024;

fn g(st: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize, x: u32, y: u32) {
    st[a] = st[a].wrapping_add(st[b]).wrapping_add(x);
    st[d] = (st[d] ^ st[a]).rotate_right(16);
    st[c] = st[c].wrapping_add(st[d]);
    st[b] = (st[b] ^ st[c]).rotate_right(12);
    st[a] = st[a].wrapping_add(st[b]).wrapping_add(y);
    st[d] = (st[d] ^ st[a]).rotate_right(8);
    st[c] = st[c].wrapping_add(st[d]);
    st[b] = (st[b] ^ st[c]).rotate_right(7);
}

fn compress(cv: &[u32; 8], block: &[u32; 16], counter: u64, block_len: u32, flags: u32) -> [u32; 16] {
    let mut st = [cv[0], cv[1], cv[2], cv[3], cv[4], cv[5], cv[6], cv[7],
                  IV[0], IV[1], IV[2], IV[3], counter as u32, (counter >> 32) as u32, block_len, flags];
    let mut m = *block;
    for r in 0..7 {
        g(&mut st, 0, 4, 8, 12, m[0], m[1]);
        g(&mut st, 1, 5, 9, 13, m[2], m[3]);
        g(&mut st, 2, 6, 10, 14, m[4], m[5]);
        g(&mut st, 3, 7, 11, 15, m[6], m[7]);
        g(&mut st, 0, 5, 10, 15, m[8], m[9]);
        g(&mut st, 1, 6, 11, 12, m[10], m[11]);
        g(&mut st, 2, 7, 8, 13, m[12], m[13]);
        g(&mut st, 3, 4, 9, 14, m[14], m[15]);
        if r < 6 { let old = m; for i in 0..16 { m[i] = old[PERM[i]]; } }
    }
    for i in 0..8 { st[i] ^= st[i + 8]; st[i + 8] ^= cv[i]; }
    st
}

fn words(block: &[u8; 64]) -> [u32; 16] {
    let mut w = [0u32; 16];
    for i in 0..16 { w[i] = u32::from_le_bytes([block[4 * i], block[4 * i + 1], block[4 * i + 2], block[4 * i + 3]]); }
    w
}
fn first8(x: [u32; 16]) -> [u32; 8] { [x[0], x[1], x[2], x[3], x[4], x[5], x[6], x[7]] }

struct Output { cv: [u32; 8], block: [u32; 16], counter: u64, len: u32, flags: u32 }
impl Output {
    fn chaining(&self) -> [u32; 8] { first8(compress(&self.cv, &self.block, self.counter, self.len, self.flags)) }
    fn root(&self) -> [u8; 32] {
        let w = compress(&self.cv, &self.block, 0, self.len, self.flags | ROOT);
        let mut out = [0u8; 32];
        for i in 0..8 { out[4 * i..4 * i + 4].copy_from_slice(&w[i].to_le_bytes()); }
        out
    }
}

struct Chunk { cv: [u32; 8], counter: u64, buf: [u8; 64], buf_len: usize, blocks: usize }
impl Chunk {
    fn new(key: [u32; 8], counter: u64) -> Chunk { Chunk { cv: key, counter, buf: [0; 64], buf_len: 0, blocks: 0 } }
    fn len(&self) -> usize { 64 * self.blocks + self.buf_len }
    fn start(&self) -> u32 { if self.blocks == 0 { CHUNK_START } else { 0 } }
    fn update(&mut self, mut input: &[u8]) {
        while !input.is_empty() {
            if self.buf_len == 64 {
                self.cv = first8(compress(&self.cv, &words(&self.buf), self.counter, 64, self.start()));
                self.blocks += 1;
                self.buf = [0; 64];
                self.buf_len = 0;
            }
            let take = (64 - self.buf_len).min(input.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&input[..take]);
            self.buf_len += take;
            input = &input[take..];
        }
    }
    fn output(&self) -> Output {
        Output { cv: self.cv, block: words(&self.buf), counter: self.counter, len: self.buf_len as u32, flags: self.start() | CHUNK_END }
    }
}

fn parent(left: [u32; 8], right: [u32; 8], key: [u32; 8]) -> Output {
    let mut block = [0u32; 16];
    block[..8].copy_from_slice(&left);
    block[8..].copy_from_slice(&right);
    Output { cv: key, block, counter: 0, len: 64, flags: PARENT }
}

pub fn blake3(data: &[u8]) -> [u8; 32] {
    let key = IV;
    let mut chunk = Chunk::new(key, 0);
    let mut stack: Vec<[u32; 8]> = vec![];
    let mut input = data;
    while !input.is_empty() {
        if chunk.len() == CHUNK_LEN {
            let mut cv = chunk.output().chaining();
            let mut total = chunk.counter + 1;
            while total & 1 == 0 { cv = parent(stack.pop().unwrap(), cv, key).chaining(); total >>= 1; }
            stack.push(cv);
            chunk = Chunk::new(key, chunk.counter + 1);
        }
        let take = (CHUNK_LEN - chunk.len()).min(input.len());
        chunk.update(&input[..take]);
        input = &input[take..];
    }
    let mut out = chunk.output();
    while let Some(left) = stack.pop() { out = parent(left, out.chaining(), key); }
    out.root()
}

// ---------------------------------------------------------------- small hashes

pub fn fnv1a64(data: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    for &b in data { h ^= b as u64; h = h.wrapping_mul(0x100000001b3); }
    h
}
pub fn crc32(data: &[u8]) -> u32 { crate::stdcompress::crc32(data) }

pub struct NHash;
impl NHash {
    pub fn sha256(text: Str) -> Str { s(hex(&sha256(text.as_str().as_bytes()))) }
    pub fn sha256Bytes(b: &Vec<u8>) -> Str { s(hex(&sha256(b))) }
    pub fn sha256Raw(b: &Vec<u8>) -> Vec<u8> { sha256(b).to_vec() }
    pub fn hmacSha256(key: Str, message: Str) -> Str { s(hex(&hmac_sha256(key.as_str().as_bytes(), message.as_str().as_bytes()))) }
    pub fn blake3(text: Str) -> Str { s(hex(&blake3(text.as_str().as_bytes()))) }
    pub fn blake3Bytes(b: &Vec<u8>) -> Str { s(hex(&blake3(b))) }
    pub fn fnv1a(text: Str) -> i64 { fnv1a64(text.as_str().as_bytes()) as i64 }
    pub fn fnv1aBytes(b: &Vec<u8>) -> i64 { fnv1a64(b) as i64 }
    pub fn crc32(text: Str) -> i64 { crc32(text.as_str().as_bytes()) as i64 }
    pub fn crc32Bytes(b: &Vec<u8>) -> i64 { crc32(b) as i64 }
    pub fn sha1(text: Str) -> Str { use crate::stdcrypto::Digest; s(hex(&crate::stdcrypto::Sha1::hash(text.as_str().as_bytes()))) }
    pub fn sha384(text: Str) -> Str { use crate::stdcrypto::Digest; s(hex(&crate::stdcrypto::Sha384::hash(text.as_str().as_bytes()))) }
    pub fn sha512(text: Str) -> Str { use crate::stdcrypto::Digest; s(hex(&crate::stdcrypto::Sha512::hash(text.as_str().as_bytes()))) }
    pub fn sha512Bytes(b: &Vec<u8>) -> Str { use crate::stdcrypto::Digest; s(hex(&crate::stdcrypto::Sha512::hash(b))) }
    pub fn hmacSha512(key: Str, message: Str) -> Str {
        s(hex(&crate::stdcrypto::Hmac::<crate::stdcrypto::Sha512>::mac(key.as_str().as_bytes(), message.as_str().as_bytes())))
    }
    /// Compare two strings in time that doesn't depend on where they differ (for secrets and tokens).
    pub fn constantTimeEquals(a: Str, b: Str) -> bool {
        let (a, b) = (a.as_str().as_bytes(), b.as_str().as_bytes());
        if a.len() != b.len() { return false; }
        a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
    }
}

// ---------------------------------------------------------------- Base64 / Hex

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const B64URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

fn b64_encode(data: &[u8], table: &[u8; 64], pad: bool) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for c in data.chunks(3) {
        let n = (c[0] as u32) << 16 | (*c.get(1).unwrap_or(&0) as u32) << 8 | *c.get(2).unwrap_or(&0) as u32;
        for i in 0..4 {
            if i <= c.len() { out.push(table[(n >> (18 - 6 * i) & 63) as usize] as char); }
            else if pad { out.push('='); }
        }
    }
    out
}
fn b64_decode(text: &str) -> Result<Vec<u8>, Str> {
    let mut out = vec![];
    let (mut acc, mut bits) = (0u32, 0);
    for (i, ch) in text.trim_end_matches('=').bytes().enumerate() {
        if ch == b'\n' || ch == b'\r' || ch == b' ' { continue; }
        let v = match ch {
            b'A'..=b'Z' => ch - b'A', b'a'..=b'z' => ch - b'a' + 26, b'0'..=b'9' => ch - b'0' + 52,
            b'+' | b'-' => 62, b'/' | b'_' => 63,
            _ => return Err(s(format!("not Base64: bad character '{}' at position {}", ch as char, i))),
        };
        acc = acc << 6 | v as u32;
        bits += 6;
        if bits >= 8 { bits -= 8; out.push((acc >> bits) as u8); acc &= (1 << bits) - 1; }
    }
    Ok(out)
}

pub struct NBase64;
impl NBase64 {
    pub fn encode(text: Str) -> Str { s(b64_encode(text.as_str().as_bytes(), B64, true)) }
    pub fn encodeBytes(b: &Vec<u8>) -> Str { s(b64_encode(b, B64, true)) }
    pub fn encodeUrl(text: Str) -> Str { s(b64_encode(text.as_str().as_bytes(), B64URL, false)) }
    pub fn decode(text: Str) -> Result<Str, Str> {
        String::from_utf8(b64_decode(text.as_str())?).map(Str::from).map_err(|_| s("the decoded bytes are not UTF-8 text; use decodeBytes"))
    }
    pub fn decodeBytes(text: Str) -> Result<Vec<u8>, Str> { b64_decode(text.as_str()) }
}

pub struct NHex;
impl NHex {
    pub fn encode(b: &Vec<u8>) -> Str { s(hex(b)) }
    pub fn encodeText(text: Str) -> Str { s(hex(text.as_str().as_bytes())) }
    pub fn decode(text: Str) -> Result<Vec<u8>, Str> {
        let t = text.as_str().as_bytes();
        if t.len() % 2 != 0 { return Err(s("hex text must have an even number of digits")); }
        let digit = |c: u8| (c as char).to_digit(16).filter(|_| c.is_ascii());
        t.chunks(2)
            .map(|pair| match (digit(pair[0]), digit(pair[1])) {
                (Some(h), Some(l)) => Ok((h * 16 + l) as u8),
                _ => Err(s(format!("not hex: '{}'", String::from_utf8_lossy(pair)))),
            })
            .collect()
    }
}
