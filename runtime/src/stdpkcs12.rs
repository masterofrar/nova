//! PKCS#12 (.p12 / .pfx) files (RFC 7292): a certificate chain and its private key, protected by
//! a password. Nova reads what OpenSSL, Windows and macOS write: PBES2 with AES (OpenSSL 3's
//! default), and the older 3DES and RC2-40 schemes; the MAC is checked before anything is used.
//! DES and RC2 are here only to read such files: they are weak and Nova never writes with them.

use crate::stdcrypto::{pbkdf2, Digest, Hmac, Sha1, Sha256, Sha384, Sha512};
use crate::stdpk::der::Der;

type R<T> = Result<T, String>;

// ---------------------------------------------------------------- DES and 3DES (FIPS 46-3)

const IP: [u8; 64] = [58, 50, 42, 34, 26, 18, 10, 2, 60, 52, 44, 36, 28, 20, 12, 4, 62, 54, 46, 38, 30, 22, 14, 6, 64, 56, 48, 40, 32, 24, 16, 8,
                      57, 49, 41, 33, 25, 17, 9, 1, 59, 51, 43, 35, 27, 19, 11, 3, 61, 53, 45, 37, 29, 21, 13, 5, 63, 55, 47, 39, 31, 23, 15, 7];
const FP: [u8; 64] = [40, 8, 48, 16, 56, 24, 64, 32, 39, 7, 47, 15, 55, 23, 63, 31, 38, 6, 46, 14, 54, 22, 62, 30, 37, 5, 45, 13, 53, 21, 61, 29,
                      36, 4, 44, 12, 52, 20, 60, 28, 35, 3, 43, 11, 51, 19, 59, 27, 34, 2, 42, 10, 50, 18, 58, 26, 33, 1, 41, 9, 49, 17, 57, 25];
const E: [u8; 48] = [32, 1, 2, 3, 4, 5, 4, 5, 6, 7, 8, 9, 8, 9, 10, 11, 12, 13, 12, 13, 14, 15, 16, 17,
                     16, 17, 18, 19, 20, 21, 20, 21, 22, 23, 24, 25, 24, 25, 26, 27, 28, 29, 28, 29, 30, 31, 32, 1];
const P: [u8; 32] = [16, 7, 20, 21, 29, 12, 28, 17, 1, 15, 23, 26, 5, 18, 31, 10, 2, 8, 24, 14, 32, 27, 3, 9, 19, 13, 30, 6, 22, 11, 4, 25];
const PC1: [u8; 56] = [57, 49, 41, 33, 25, 17, 9, 1, 58, 50, 42, 34, 26, 18, 10, 2, 59, 51, 43, 35, 27, 19, 11, 3, 60, 52, 44, 36,
                       63, 55, 47, 39, 31, 23, 15, 7, 62, 54, 46, 38, 30, 22, 14, 6, 61, 53, 45, 37, 29, 21, 13, 5, 28, 20, 12, 4];
const PC2: [u8; 48] = [14, 17, 11, 24, 1, 5, 3, 28, 15, 6, 21, 10, 23, 19, 12, 4, 26, 8, 16, 7, 27, 20, 13, 2,
                       41, 52, 31, 37, 47, 55, 30, 40, 51, 45, 33, 48, 44, 49, 39, 56, 34, 53, 46, 42, 50, 36, 29, 32];
const SHIFTS: [u32; 16] = [1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1];
const S: [[u8; 64]; 8] = [
    [14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7, 0, 15, 7, 4, 14, 2, 13, 1, 10, 6, 12, 11, 9, 5, 3, 8,
     4, 1, 14, 8, 13, 6, 2, 11, 15, 12, 9, 7, 3, 10, 5, 0, 15, 12, 8, 2, 4, 9, 1, 7, 5, 11, 3, 14, 10, 0, 6, 13],
    [15, 1, 8, 14, 6, 11, 3, 4, 9, 7, 2, 13, 12, 0, 5, 10, 3, 13, 4, 7, 15, 2, 8, 14, 12, 0, 1, 10, 6, 9, 11, 5,
     0, 14, 7, 11, 10, 4, 13, 1, 5, 8, 12, 6, 9, 3, 2, 15, 13, 8, 10, 1, 3, 15, 4, 2, 11, 6, 7, 12, 0, 5, 14, 9],
    [10, 0, 9, 14, 6, 3, 15, 5, 1, 13, 12, 7, 11, 4, 2, 8, 13, 7, 0, 9, 3, 4, 6, 10, 2, 8, 5, 14, 12, 11, 15, 1,
     13, 6, 4, 9, 8, 15, 3, 0, 11, 1, 2, 12, 5, 10, 14, 7, 1, 10, 13, 0, 6, 9, 8, 7, 4, 15, 14, 3, 11, 5, 2, 12],
    [7, 13, 14, 3, 0, 6, 9, 10, 1, 2, 8, 5, 11, 12, 4, 15, 13, 8, 11, 5, 6, 15, 0, 3, 4, 7, 2, 12, 1, 10, 14, 9,
     10, 6, 9, 0, 12, 11, 7, 13, 15, 1, 3, 14, 5, 2, 8, 4, 3, 15, 0, 6, 10, 1, 13, 8, 9, 4, 5, 11, 12, 7, 2, 14],
    [2, 12, 4, 1, 7, 10, 11, 6, 8, 5, 3, 15, 13, 0, 14, 9, 14, 11, 2, 12, 4, 7, 13, 1, 5, 0, 15, 10, 3, 9, 8, 6,
     4, 2, 1, 11, 10, 13, 7, 8, 15, 9, 12, 5, 6, 3, 0, 14, 11, 8, 12, 7, 1, 14, 2, 13, 6, 15, 0, 9, 10, 4, 5, 3],
    [12, 1, 10, 15, 9, 2, 6, 8, 0, 13, 3, 4, 14, 7, 5, 11, 10, 15, 4, 2, 7, 12, 9, 5, 6, 1, 13, 14, 0, 11, 3, 8,
     9, 14, 15, 5, 2, 8, 12, 3, 7, 0, 4, 10, 1, 13, 11, 6, 4, 3, 2, 12, 9, 5, 15, 10, 11, 14, 1, 7, 6, 0, 8, 13],
    [4, 11, 2, 14, 15, 0, 8, 13, 3, 12, 9, 7, 5, 10, 6, 1, 13, 0, 11, 7, 4, 9, 1, 10, 14, 3, 5, 12, 2, 15, 8, 6,
     1, 4, 11, 13, 12, 3, 7, 14, 10, 15, 6, 8, 0, 5, 9, 2, 6, 11, 13, 8, 1, 4, 10, 7, 9, 5, 0, 15, 14, 2, 3, 12],
    [13, 2, 8, 4, 6, 15, 11, 1, 10, 9, 3, 14, 5, 0, 12, 7, 1, 15, 13, 8, 10, 3, 7, 4, 12, 5, 6, 11, 0, 14, 9, 2,
     7, 11, 4, 1, 9, 12, 14, 2, 0, 6, 10, 13, 15, 3, 5, 8, 2, 1, 14, 7, 4, 10, 8, 13, 15, 12, 9, 0, 3, 5, 6, 11],
];

/// Bits of `x` (an `n`-bit number) picked by a 1-based table, most significant first.
fn perm(x: u64, n: u32, table: &[u8]) -> u64 {
    let mut out = 0u64;
    for &t in table { out = (out << 1) | ((x >> (n - t as u32)) & 1); }
    out
}

struct Des { keys: [u64; 16] }

impl Des {
    fn new(key: &[u8]) -> Des {
        let k = u64::from_be_bytes(key[..8].try_into().unwrap());
        let cd = perm(k, 64, &PC1);
        let (mut c, mut d) = ((cd >> 28) & 0x0fff_ffff, cd & 0x0fff_ffff);
        let mut keys = [0u64; 16];
        for (i, s) in SHIFTS.iter().enumerate() {
            c = ((c << s) | (c >> (28 - s))) & 0x0fff_ffff;
            d = ((d << s) | (d >> (28 - s))) & 0x0fff_ffff;
            keys[i] = perm((c << 28) | d, 56, &PC2);
        }
        Des { keys }
    }
    fn f(r: u64, k: u64) -> u64 {
        let x = perm(r, 32, &E) ^ k;
        let mut out = 0u64;
        for (i, sb) in S.iter().enumerate() {
            let b = (x >> (42 - 6 * i)) & 0x3f;
            let row = ((b >> 4) & 2) | (b & 1);
            let col = (b >> 1) & 0xf;
            out = (out << 4) | sb[(row * 16 + col) as usize] as u64;
        }
        perm(out, 32, &P)
    }
    fn crypt(&self, block: u64, decrypt: bool) -> u64 {
        let x = perm(block, 64, &IP);
        let (mut l, mut r) = (x >> 32, x & 0xffff_ffff);
        for i in 0..16 {
            let k = if decrypt { self.keys[15 - i] } else { self.keys[i] };
            let t = r;
            r = l ^ Des::f(r, k);
            l = t;
        }
        perm((r << 32) | l, 64, &FP)
    }
}

/// 3DES (EDE, three keys) in CBC mode, decrypting; the padding is removed.
pub fn des3_cbc_decrypt(key: &[u8], iv: &[u8], data: &[u8]) -> R<Vec<u8>> {
    if key.len() != 24 || iv.len() != 8 || data.is_empty() || data.len() % 8 != 0 { return Err("bad 3DES data".into()); }
    let (k1, k2, k3) = (Des::new(&key[..8]), Des::new(&key[8..16]), Des::new(&key[16..]));
    let mut prev = u64::from_be_bytes(iv.try_into().unwrap());
    let mut out = Vec::with_capacity(data.len());
    for c in data.chunks(8) {
        let cb = u64::from_be_bytes(c.try_into().unwrap());
        let p = k1.crypt(k2.crypt(k3.crypt(cb, true), false), true) ^ prev;
        out.extend_from_slice(&p.to_be_bytes());
        prev = cb;
    }
    unpad(out, 8)
}

// ---------------------------------------------------------------- RC2 (RFC 2268)

const PITABLE: [u8; 256] = [
    0xd9, 0x78, 0xf9, 0xc4, 0x19, 0xdd, 0xb5, 0xed, 0x28, 0xe9, 0xfd, 0x79, 0x4a, 0xa0, 0xd8, 0x9d,
    0xc6, 0x7e, 0x37, 0x83, 0x2b, 0x76, 0x53, 0x8e, 0x62, 0x4c, 0x64, 0x88, 0x44, 0x8b, 0xfb, 0xa2,
    0x17, 0x9a, 0x59, 0xf5, 0x87, 0xb3, 0x4f, 0x13, 0x61, 0x45, 0x6d, 0x8d, 0x09, 0x81, 0x7d, 0x32,
    0xbd, 0x8f, 0x40, 0xeb, 0x86, 0xb7, 0x7b, 0x0b, 0xf0, 0x95, 0x21, 0x22, 0x5c, 0x6b, 0x4e, 0x82,
    0x54, 0xd6, 0x65, 0x93, 0xce, 0x60, 0xb2, 0x1c, 0x73, 0x56, 0xc0, 0x14, 0xa7, 0x8c, 0xf1, 0xdc,
    0x12, 0x75, 0xca, 0x1f, 0x3b, 0xbe, 0xe4, 0xd1, 0x42, 0x3d, 0xd4, 0x30, 0xa3, 0x3c, 0xb6, 0x26,
    0x6f, 0xbf, 0x0e, 0xda, 0x46, 0x69, 0x07, 0x57, 0x27, 0xf2, 0x1d, 0x9b, 0xbc, 0x94, 0x43, 0x03,
    0xf8, 0x11, 0xc7, 0xf6, 0x90, 0xef, 0x3e, 0xe7, 0x06, 0xc3, 0xd5, 0x2f, 0xc8, 0x66, 0x1e, 0xd7,
    0x08, 0xe8, 0xea, 0xde, 0x80, 0x52, 0xee, 0xf7, 0x84, 0xaa, 0x72, 0xac, 0x35, 0x4d, 0x6a, 0x2a,
    0x96, 0x1a, 0xd2, 0x71, 0x5a, 0x15, 0x49, 0x74, 0x4b, 0x9f, 0xd0, 0x5e, 0x04, 0x18, 0xa4, 0xec,
    0xc2, 0xe0, 0x41, 0x6e, 0x0f, 0x51, 0xcb, 0xcc, 0x24, 0x91, 0xaf, 0x50, 0xa1, 0xf4, 0x70, 0x39,
    0x99, 0x7c, 0x3a, 0x85, 0x23, 0xb8, 0xb4, 0x7a, 0xfc, 0x02, 0x36, 0x5b, 0x25, 0x55, 0x97, 0x31,
    0x2d, 0x5d, 0xfa, 0x98, 0xe3, 0x8a, 0x92, 0xae, 0x05, 0xdf, 0x29, 0x10, 0x67, 0x6c, 0xba, 0xc9,
    0xd3, 0x00, 0xe6, 0xcf, 0xe1, 0x9e, 0xa8, 0x2c, 0x63, 0x16, 0x01, 0x3f, 0x58, 0xe2, 0x89, 0xa9,
    0x0d, 0x38, 0x34, 0x1b, 0xab, 0x33, 0xff, 0xb0, 0xbb, 0x48, 0x0c, 0x5f, 0xb9, 0xb1, 0xcd, 0x2e,
    0xc5, 0xf3, 0xdb, 0x47, 0xe5, 0xa5, 0x9c, 0x77, 0x0a, 0xa6, 0x20, 0x68, 0xfe, 0x7f, 0xc1, 0xad,
];

struct Rc2 { k: [u16; 64] }

impl Rc2 {
    fn new(key: &[u8], bits: usize) -> Rc2 {
        let t = key.len();
        let mut l = [0u8; 128];
        l[..t].copy_from_slice(key);
        for i in t..128 { l[i] = PITABLE[(l[i - 1] as usize + l[i - t] as usize) & 255]; }
        let t8 = bits.div_ceil(8);
        let tm = (0xffu32 >> (8 * t8 - bits)) as u8;
        l[128 - t8] = PITABLE[(l[128 - t8] & tm) as usize];
        for i in (0..128 - t8).rev() { l[i] = PITABLE[(l[i + 1] ^ l[i + t8]) as usize]; }
        let mut k = [0u16; 64];
        for i in 0..64 { k[i] = l[2 * i] as u16 | ((l[2 * i + 1] as u16) << 8); }
        Rc2 { k }
    }
    fn words(b: &[u8]) -> [u16; 4] { [0, 1, 2, 3].map(|i| u16::from_le_bytes([b[2 * i], b[2 * i + 1]])) }
    #[cfg(test)]
    fn encrypt(&self, b: &[u8]) -> [u8; 8] {
        let mut r = Rc2::words(b);
        let s = [1u32, 2, 3, 5];
        let mut j = 0;
        let mix = |r: &mut [u16; 4], j: &mut usize| {
            for i in 0..4 {
                r[i] = r[i].wrapping_add(self.k[*j]).wrapping_add(r[(i + 3) % 4] & r[(i + 2) % 4]).wrapping_add(!r[(i + 3) % 4] & r[(i + 1) % 4]);
                *j += 1;
                r[i] = r[i].rotate_left(s[i]);
            }
        };
        let mash = |r: &mut [u16; 4]| { for i in 0..4 { r[i] = r[i].wrapping_add(self.k[(r[(i + 3) % 4] & 63) as usize]); } };
        for _ in 0..5 { mix(&mut r, &mut j); }
        mash(&mut r);
        for _ in 0..6 { mix(&mut r, &mut j); }
        mash(&mut r);
        for _ in 0..5 { mix(&mut r, &mut j); }
        let mut out = [0u8; 8];
        for i in 0..4 { out[2 * i..2 * i + 2].copy_from_slice(&r[i].to_le_bytes()); }
        out
    }
    fn decrypt(&self, b: &[u8]) -> [u8; 8] {
        let mut r = Rc2::words(b);
        let s = [1u32, 2, 3, 5];
        let mut j: isize = 63;
        let mix = |r: &mut [u16; 4], j: &mut isize| {
            for i in (0..4).rev() {
                r[i] = r[i].rotate_right(s[i]);
                r[i] = r[i].wrapping_sub(self.k[*j as usize]).wrapping_sub(r[(i + 3) % 4] & r[(i + 2) % 4]).wrapping_sub(!r[(i + 3) % 4] & r[(i + 1) % 4]);
                *j -= 1;
            }
        };
        let mash = |r: &mut [u16; 4]| { for i in (0..4).rev() { r[i] = r[i].wrapping_sub(self.k[(r[(i + 3) % 4] & 63) as usize]); } };
        for _ in 0..5 { mix(&mut r, &mut j); }
        mash(&mut r);
        for _ in 0..6 { mix(&mut r, &mut j); }
        mash(&mut r);
        for _ in 0..5 { mix(&mut r, &mut j); }
        let mut out = [0u8; 8];
        for i in 0..4 { out[2 * i..2 * i + 2].copy_from_slice(&r[i].to_le_bytes()); }
        out
    }
}

fn rc2_cbc_decrypt(key: &[u8], bits: usize, iv: &[u8], data: &[u8]) -> R<Vec<u8>> {
    if data.is_empty() || data.len() % 8 != 0 || iv.len() != 8 { return Err("bad RC2 data".into()); }
    let c = Rc2::new(key, bits);
    let mut prev: [u8; 8] = iv.try_into().unwrap();
    let mut out = Vec::with_capacity(data.len());
    for blk in data.chunks(8) {
        let p = c.decrypt(blk);
        for i in 0..8 { out.push(p[i] ^ prev[i]); }
        prev.copy_from_slice(blk);
    }
    unpad(out, 8)
}

fn unpad(mut v: Vec<u8>, block: usize) -> R<Vec<u8>> {
    let n = *v.last().ok_or("empty data")? as usize;
    if n == 0 || n > block || n > v.len() || !v[v.len() - n..].iter().all(|&b| b as usize == n) {
        return Err(WRONG.into());
    }
    v.truncate(v.len() - n);
    Ok(v)
}

const WRONG: &str = "the password is wrong (or the .p12 file is damaged)";

// ---------------------------------------------------------------- the PKCS#12 key derivation (RFC 7292 B.2)

fn bmp(password: &str) -> Vec<u8> {
    let mut v: Vec<u8> = password.encode_utf16().flat_map(|c| c.to_be_bytes()).collect();
    v.extend_from_slice(&[0, 0]);
    v
}

#[derive(Clone, Copy)]
enum H { Sha1, Sha256, Sha384, Sha512 }

impl H {
    fn hash(self, d: &[u8]) -> Vec<u8> {
        match self { H::Sha1 => Sha1::hash(d), H::Sha256 => Sha256::hash(d), H::Sha384 => Sha384::hash(d), H::Sha512 => Sha512::hash(d) }
    }
    fn block(self) -> usize { match self { H::Sha1 | H::Sha256 => 64, _ => 128 } }
    fn hmac(self, k: &[u8], d: &[u8]) -> Vec<u8> {
        match self { H::Sha1 => Hmac::<Sha1>::mac(k, d), H::Sha256 => Hmac::<Sha256>::mac(k, d),
                     H::Sha384 => Hmac::<Sha384>::mac(k, d), H::Sha512 => Hmac::<Sha512>::mac(k, d) }
    }
    fn by_oid(oid: &[u8]) -> Option<H> {
        match oid {
            [0x2b, 0x0e, 0x03, 0x02, 0x1a] => Some(H::Sha1),
            [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01] => Some(H::Sha256),
            [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02] => Some(H::Sha384),
            [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03] => Some(H::Sha512),
            _ => None,
        }
    }
}

fn kdf(h: H, password: &[u8], salt: &[u8], id: u8, rounds: u32, n: usize) -> Vec<u8> {
    let v = h.block();
    let fill = |x: &[u8]| -> Vec<u8> { if x.is_empty() { vec![] } else { (0..v * x.len().div_ceil(v)).map(|i| x[i % x.len()]).collect() } };
    let mut i_buf = fill(salt);
    i_buf.extend(fill(password));
    let mut out = Vec::new();
    while out.len() < n {
        let mut a = vec![id; v];
        a.extend_from_slice(&i_buf);
        let mut a = h.hash(&a);
        for _ in 1..rounds { a = h.hash(&a); }
        let b: Vec<u8> = (0..v).map(|i| a[i % a.len()]).collect();
        for chunk in i_buf.chunks_mut(v) {
            let mut carry = 1u16;
            for k in (0..v).rev() {
                let s = chunk[k] as u16 + b[k] as u16 + carry;
                chunk[k] = s as u8;
                carry = s >> 8;
            }
        }
        out.extend_from_slice(&a);
    }
    out.truncate(n);
    out
}

// ---------------------------------------------------------------- the file

const OID_DATA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01];
const OID_ENCRYPTED_DATA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x06];
const OID_KEY_BAG: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x0c, 0x0a, 0x01, 0x01];
const OID_SHROUDED_KEY_BAG: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x0c, 0x0a, 0x01, 0x02];
const OID_CERT_BAG: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x0c, 0x0a, 0x01, 0x03];
const OID_X509: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x16, 0x01];
const OID_PBE_3DES: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x0c, 0x01, 0x03];
const OID_PBE_RC2_40: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x0c, 0x01, 0x06];
const OID_PBE_RC2_128: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x0c, 0x01, 0x05];
const OID_PBES2: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x0d];

fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut v = vec![tag];
    let n = content.len();
    if n < 128 { v.push(n as u8) } else {
        let b: Vec<u8> = n.to_be_bytes().iter().copied().skip_while(|&x| x == 0).collect();
        v.push(0x80 | b.len() as u8);
        v.extend_from_slice(&b);
    }
    v.extend_from_slice(content);
    v
}

/// The bytes of an OCTET STRING, possibly in the constructed (chunked) form BER allows.
fn octets(tag: u8, content: &[u8]) -> R<Vec<u8>> {
    if tag & 0x20 == 0 { return Ok(content.to_vec()); }
    let mut out = Vec::new();
    let mut d = Der::new(content);
    while !d.done() { let (t, c) = d.any()?; out.extend(octets(t, c)?); }
    Ok(out)
}

/// Decrypt data protected with a password-based scheme (an AlgorithmIdentifier's content).
fn decrypt(alg: &[u8], data: &[u8], password: &str) -> R<Vec<u8>> {
    let mut a = Der::new(alg);
    let oid = a.expect(0x06)?;
    if oid == OID_PBES2 {
        let enc = tlv(0x30, &[tlv(0x30, alg), tlv(0x04, data)].concat());
        return crate::stdpk::decrypt_pkcs8(&enc, password).map_err(|e| if e.contains("padding") || e.contains("password") { WRONG.into() } else { e });
    }
    let mut p = a.seq()?;
    let salt = p.expect(0x04)?.to_vec();
    let rounds = p.int()?;
    if rounds.bits() > 24 { return Err("the .p12 file asks for too many key rounds".into()); }
    let rounds = rounds.l.first().copied().unwrap_or(1).max(1) as u32;
    let pw = bmp(password);
    if oid == OID_PBE_3DES {
        let key = kdf(H::Sha1, &pw, &salt, 1, rounds, 24);
        let iv = kdf(H::Sha1, &pw, &salt, 2, rounds, 8);
        return des3_cbc_decrypt(&key, &iv, data);
    }
    if oid == OID_PBE_RC2_40 || oid == OID_PBE_RC2_128 {
        let n = if oid == OID_PBE_RC2_40 { 5 } else { 16 };
        let key = kdf(H::Sha1, &pw, &salt, 1, rounds, n);
        let iv = kdf(H::Sha1, &pw, &salt, 2, rounds, 8);
        return rc2_cbc_decrypt(&key, n * 8, &iv, data);
    }
    Err("this .p12 file uses an encryption scheme Nova doesn't read (it reads AES, 3DES and RC2); convert it with: \
         openssl pkcs12 -in old.p12 -nodes | openssl pkcs12 -export -out new.p12".into())
}

/// A .p12 file's certificates (the one matching the key first) and private key (PKCS#8 DER).
pub fn parse(pfx: &[u8], password: &str) -> R<(Vec<Vec<u8>>, Vec<u8>)> {
    let mut top = Der::new(pfx).seq().map_err(|_| "this isn't a .p12 file".to_string())?;
    let _version = top.int()?;
    let mut auth = top.seq()?;
    if auth.expect(0x06)? != OID_DATA { return Err("this .p12 file uses public-key protection, which Nova doesn't read".into()); }
    let (t, c) = Der::new(auth.expect(0xa0)?).any()?;
    let safe = octets(t, c)?;
    // the MAC over the contents: checked first, so a wrong password gives a clear answer
    if !top.done() {
        let mut mac = top.seq()?;
        let mut di = mac.seq()?;
        let mut alg = di.seq()?;
        let h = H::by_oid(alg.expect(0x06)?).ok_or("this .p12 file's MAC uses a hash Nova doesn't know")?;
        let digest = di.expect(0x04)?.to_vec();
        let salt = mac.expect(0x04)?.to_vec();
        let rounds = if mac.done() { 1 } else { let r = mac.int()?; if r.bits() > 24 { return Err("too many MAC rounds".into()); } r.l.first().copied().unwrap_or(1) as u32 };
        let hl = h.hash(b"").len();
        let key = kdf(h, &bmp(password), &salt, 3, rounds, hl);
        if !crate::stdcrypto::ct_eq(&h.hmac(&key, &safe), &digest) {
            // some tools hash an empty password as no bytes at all
            let alt = kdf(h, &[], &salt, 3, rounds, hl);
            if !(password.is_empty() && crate::stdcrypto::ct_eq(&h.hmac(&alt, &safe), &digest)) { return Err(WRONG.into()); }
        }
    }
    let (mut certs, mut key) = (Vec::new(), None);
    let mut list = Der::new(&safe).seq()?;
    while !list.done() {
        let mut ci = list.seq()?;
        let ty = ci.expect(0x06)?;
        let body = ci.expect(0xa0)?;
        let contents = if ty == OID_DATA {
            let (t, c) = Der::new(body).any()?;
            octets(t, c)?
        } else if ty == OID_ENCRYPTED_DATA {
            let mut ed = Der::new(body).seq()?;
            let _v = ed.int()?;
            let mut eci = ed.seq()?;
            let _ct = eci.expect(0x06)?;
            let alg = eci.expect(0x30)?;
            let (t, c) = eci.any()?;
            if t & 0x1f != 0 { return Err("this .p12 file is damaged".into()); }
            decrypt(alg, &octets(t, c)?, password)?
        } else {
            continue;
        };
        let mut bags = Der::new(&contents).seq()?;
        while !bags.done() {
            let mut bag = bags.seq()?;
            let id = bag.expect(0x06)?;
            let value = bag.expect(0xa0)?;
            if id == OID_CERT_BAG {
                let mut cb = Der::new(value).seq()?;
                if cb.expect(0x06)? == OID_X509 {
                    let (t, c) = Der::new(cb.expect(0xa0)?).any()?;
                    certs.push(octets(t, c)?);
                }
            } else if id == OID_KEY_BAG {
                key = Some(tlv(0x30, Der::new(value).expect(0x30)?));
            } else if id == OID_SHROUDED_KEY_BAG {
                let mut e = Der::new(value).seq()?;
                let alg = e.expect(0x30)?;
                let data = e.expect(0x04)?;
                key = Some(decrypt(alg, data, password)?);
            }
        }
    }
    let key = key.ok_or("this .p12 file has no private key")?;
    if certs.is_empty() { return Err("this .p12 file has no certificate".into()); }
    // the certificate for this key goes first
    if let Ok(k) = crate::stdpk::parse_pkcs8(&key) {
        let pubk = match &k { crate::stdpk::AnyPriv::Rsa(r) => crate::stdpk::AnyPub::Rsa(r.public()), crate::stdpk::AnyPriv::Ec(e) => crate::stdpk::AnyPub::Ec(e.pub_.clone()) };
        if let Some(i) = certs.iter().position(|c| crate::stdpk::spki_of_cert(c).ok()
            .and_then(|s| crate::stdpk::parse_spki(&s).ok()).is_some_and(|p| same_key(&p, &pubk))) {
            let leaf = certs.remove(i);
            certs.insert(0, leaf);
        }
    }
    Ok((certs, key))
}

fn same_key(a: &crate::stdpk::AnyPub, b: &crate::stdpk::AnyPub) -> bool {
    use crate::stdpk::AnyPub::*;
    match (a, b) {
        (Rsa(x), Rsa(y)) => x.n == y.n && x.e == y.e,
        (Ec(x), Ec(y)) => x.curve == y.curve && x.x == y.x && x.y == y.y,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> { (0..s.len() / 2).map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap()).collect() }

    #[test]
    fn des_known_answer() {
        // the classic worked example: key 133457799BBCDFF1, 0123456789ABCDEF -> 85E813540F0AB405
        let d = Des::new(&hex("133457799bbcdff1"));
        assert_eq!(d.crypt(0x0123456789abcdef, false), 0x85e813540f0ab405);
        assert_eq!(d.crypt(0x85e813540f0ab405, true), 0x0123456789abcdef);
        // openssl enc -des-ede3-cbc -K 0001..17 -iv 0001020304050607 of "hello\n"
        let p = des3_cbc_decrypt(&hex("000102030405060708090a0b0c0d0e0f1011121314151617"), &hex("0001020304050607"),
                                 &hex("38a79c9bc9d16769")).unwrap();
        assert_eq!(p, b"hello\n");
    }

    #[test]
    fn rc2_rfc2268() {
        let cases = [("0000000000000000", 63, "0000000000000000", "ebb773f993278eff"),
                     ("ffffffffffffffff", 64, "ffffffffffffffff", "278b27e42e2f0d49"),
                     ("3000000000000000", 64, "1000000000000001", "30649edf9be7d2c2"),
                     ("88", 64, "0000000000000000", "61a8a244adacccf0"),
                     ("88bca90e90875a7f0f79c384627bafb2", 128, "0000000000000000", "2269552ab0f85ca6"),
                     ("88bca90e90875a7f0f79c384627bafb216f80a6f85920584c42fceb0be255daf1e", 129, "0000000000000000", "5b78d3a43dfff1f1")];
        for (k, bits, p, c) in cases {
            let r = Rc2::new(&hex(k), bits);
            assert_eq!(r.encrypt(&hex(p)).to_vec(), hex(c), "RC2 key {}", k);
            assert_eq!(r.decrypt(&hex(c)).to_vec(), hex(p));
        }
        // openssl enc -rc2-40-cbc -K 0102030405 -iv 0001020304050607 of "hello\n"
        assert_eq!(rc2_cbc_decrypt(&hex("0102030405"), 40, &hex("0001020304050607"), &hex("57f0d20315920f9b")).unwrap(), b"hello\n");
    }

    #[test]
    fn pkcs12_files() {
        for (name, file) in [("modern", &include_bytes!("../testdata/p12_aes.p12")[..]), ("legacy", &include_bytes!("../testdata/p12_legacy.p12")[..]),
                             ("3des", &include_bytes!("../testdata/p12_3des.p12")[..])] {
            let (certs, key) = parse(file, "nova").unwrap_or_else(|e| panic!("{}: {}", name, e));
            assert_eq!(certs.len(), 2, "{}", name);
            assert!(crate::stdpk::parse_pkcs8(&key).is_ok(), "{}", name);
            assert_eq!(parse(file, "wrong").err().as_deref(), Some(WRONG), "{}", name);
        }
    }
}
