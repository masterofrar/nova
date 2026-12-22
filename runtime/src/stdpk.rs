//! Public-key cryptography: RSA (PKCS#1 v1.5 and PSS signatures, OAEP encryption) and ECDSA/ECDH on
//! NIST P-256, with PEM/DER keys (PKCS#1, PKCS#8, SEC1, SubjectPublicKeyInfo) that OpenSSL reads.

use crate::stdbig::{random_prime, Big, Mont};
use crate::stdcrypto::{random_bytes, Digest, Hmac, Sha256};
use crate::Str;

fn s(x: impl Into<String>) -> Str { Str::from(x.into()) }
use std::cmp::Ordering;

type R<T> = Result<T, String>;

// ---------------------------------------------------------------- DER

pub mod der {
    use super::{Big, R};

    pub fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        let n = content.len();
        if n < 128 {
            out.push(n as u8);
        } else {
            let lb: Vec<u8> = n.to_be_bytes().iter().copied().skip_while(|&b| b == 0).collect();
            out.push(0x80 | lb.len() as u8);
            out.extend_from_slice(&lb);
        }
        out.extend_from_slice(content);
        out
    }
    pub fn seq(parts: &[Vec<u8>]) -> Vec<u8> { tlv(0x30, &parts.concat()) }
    pub fn int(b: &Big) -> Vec<u8> {
        let mut v = b.to_be(0);
        if v[0] & 0x80 != 0 { v.insert(0, 0); }
        tlv(0x02, &v)
    }
    pub fn small(n: u8) -> Vec<u8> { int(&Big::from_u64(n as u64)) }
    pub fn octets(b: &[u8]) -> Vec<u8> { tlv(0x04, b) }
    pub fn bits(b: &[u8]) -> Vec<u8> { let mut v = vec![0u8]; v.extend_from_slice(b); tlv(0x03, &v) }
    pub fn null() -> Vec<u8> { vec![0x05, 0x00] }

    /// A reader over DER bytes.
    pub struct Der<'a> { pub b: &'a [u8], pub p: usize }
    impl<'a> Der<'a> {
        pub fn new(b: &'a [u8]) -> Der<'a> { Der { b, p: 0 } }
        pub fn done(&self) -> bool { self.p >= self.b.len() }
        pub fn peek_tag(&self) -> Option<u8> { self.b.get(self.p).copied() }
        pub fn any(&mut self) -> R<(u8, &'a [u8])> {
            let bad = || "the key data is damaged (bad DER)".to_string();
            let tag = *self.b.get(self.p).ok_or_else(bad)?;
            let mut len = *self.b.get(self.p + 1).ok_or_else(bad)? as usize;
            let mut q = self.p + 2;
            if len & 0x80 != 0 {
                let k = len & 0x7f;
                if k == 0 || k > 4 { return Err(bad()); }
                len = 0;
                for _ in 0..k {
                    len = len.checked_mul(256).ok_or_else(bad)? | *self.b.get(q).ok_or_else(bad)? as usize;
                    q += 1;
                }
            }
            let end = q.checked_add(len).ok_or_else(bad)?;      // no overflow, even with 32-bit sizes
            let content = self.b.get(q..end).ok_or_else(bad)?;
            self.p = end;
            Ok((tag, content))
        }
        pub fn expect(&mut self, tag: u8) -> R<&'a [u8]> {
            let (t, c) = self.any()?;
            if t != tag { return Err(format!("the key data is damaged (expected DER tag {:#x}, found {:#x})", tag, t)); }
            Ok(c)
        }
        pub fn seq(&mut self) -> R<Der<'a>> { Ok(Der::new(self.expect(0x30)?)) }
        pub fn int(&mut self) -> R<Big> { Ok(Big::from_be(self.expect(0x02)?)) }
        pub fn bits(&mut self) -> R<&'a [u8]> {
            let c = self.expect(0x03)?;
            if c.first() != Some(&0) { return Err("the key data is damaged (bit string)".into()); }
            Ok(&c[1..])
        }
    }
}

use der::Der;

const OID_RSA: &[u8] = &[0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
const OID_EC: &[u8] = &[0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
const OID_P256: &[u8] = &[0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
const SHA256_INFO: &[u8] = &[0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01,
                             0x05, 0x00, 0x04, 0x20];

// ---------------------------------------------------------------- PEM

pub fn pem_decode(text: &str) -> R<(String, Vec<u8>)> {
    let begin = text.find("-----BEGIN ").ok_or("this isn't PEM text (no -----BEGIN line)")?;
    let rest = &text[begin + 11..];
    let label_end = rest.find("-----").ok_or("this isn't PEM text")?;
    let label = rest[..label_end].to_string();
    let body_start = label_end + 5;
    let end_marker = format!("-----END {}-----", label);
    let end = rest[body_start..].find(&end_marker).ok_or_else(|| format!("the PEM text has no {} line", end_marker))?;
    let b64: String = rest[body_start..body_start + end].chars().filter(|c| !c.is_whitespace()).collect();
    if b64.contains(':') { return Err("encrypted PEM keys aren't supported; decrypt it first (openssl pkey -in key.pem)".into()); }
    let bytes = crate::stdcrypto::b64_decode_any(&b64).ok_or("the PEM text is damaged (bad base64)")?;
    Ok((label, bytes))
}

pub fn pem_encode(label: &str, der: &[u8]) -> String {
    let b64 = crate::stdcrypto::b64_std(der);
    let mut out = format!("-----BEGIN {}-----\n", label);
    for chunk in b64.as_bytes().chunks(64) { out.push_str(std::str::from_utf8(chunk).unwrap()); out.push('\n'); }
    out.push_str(&format!("-----END {}-----\n", label));
    out
}

// ---------------------------------------------------------------- RSA

#[derive(Clone)]
pub struct RsaPub { pub n: Big, pub e: Big }
#[derive(Clone)]
pub struct RsaPriv { pub n: Big, pub e: Big, pub d: Big, pub p: Big, pub q: Big, pub dp: Big, pub dq: Big, pub qinv: Big }

fn mgf1(seed: &[u8], len: usize) -> Vec<u8> { mgf1_with::<Sha256>(seed, len) }

fn mgf1_with<D: Digest>(seed: &[u8], len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len + 64);
    let mut c = 0u32;
    while out.len() < len {
        let mut h = D::new();
        h.update(seed);
        h.update(&c.to_be_bytes());
        out.extend_from_slice(&h.finish());
        c += 1;
    }
    out.truncate(len);
    out
}

impl RsaPub {
    pub fn size(&self) -> usize { (self.n.bits() + 7) / 8 }
    fn raw(&self, m: &Big) -> Big { m.mod_pow(&self.e, &self.n) }

    pub fn verify_pkcs1(&self, msg: &[u8], sig: &[u8]) -> bool {
        let k = self.size();
        if sig.len() != k { return false; }
        let sv = Big::from_be(sig);
        if sv.cmp(&self.n) != Ordering::Less { return false; }
        let em = self.raw(&sv).to_be(k);
        em == pkcs1_encode(&Sha256::hash(msg), k).unwrap_or_default()
    }

    pub fn verify_pss(&self, msg: &[u8], sig: &[u8]) -> bool { self.verify_pss_with::<Sha256>(msg, sig) }

    /// RSASSA-PSS with the hash D (TLS 1.3 servers may use SHA-384 or SHA-512); any salt length.
    pub fn verify_pss_with<D: Digest>(&self, msg: &[u8], sig: &[u8]) -> bool { self.verify_pss_salt::<D>(msg, sig, None) }

    /// RSASSA-PSS where the salt must be `salt_len` bytes (TLS 1.3: the hash length).
    pub fn verify_pss_salt<D: Digest>(&self, msg: &[u8], sig: &[u8], salt_len: Option<usize>) -> bool {
        let hl = D::OUT;
        let k = self.size();
        if sig.len() != k { return false; }
        let sv = Big::from_be(sig);
        if sv.cmp(&self.n) != Ordering::Less { return false; }
        let em_bits = self.n.bits() - 1;
        let em_len = (em_bits + 7) / 8;
        let em = self.raw(&sv).to_be(em_len);
        if em.len() != em_len || em[em_len - 1] != 0xbc || em_len < hl + 2 { return false; }
        let (masked, h) = (&em[..em_len - hl - 1], &em[em_len - hl - 1..em_len - 1]);
        let top = 8 * em_len - em_bits;
        if top > 0 && masked[0] >> (8 - top) != 0 { return false; }
        let mut db: Vec<u8> = masked.iter().zip(mgf1_with::<D>(h, masked.len())).map(|(a, b)| a ^ b).collect();
        if top > 0 { db[0] &= 0xff >> top; }
        // any salt length: zeros, then 0x01, then the salt
        let one = match db.iter().position(|&b| b != 0) { Some(i) if db[i] == 1 => i, _ => return false };
        let salt = &db[one + 1..];
        if let Some(want) = salt_len { if salt.len() != want { return false; } }
        let mut m2 = vec![0u8; 8];
        m2.extend_from_slice(&D::hash(msg));
        m2.extend_from_slice(salt);
        crate::stdcrypto::ct_eq(&D::hash(&m2), h)
    }

    pub fn encrypt_oaep(&self, msg: &[u8]) -> R<Vec<u8>> {
        let k = self.size();
        if msg.len() + 2 * 32 + 2 > k { return Err(format!("the message is too long for this key: at most {} bytes", k.saturating_sub(66))); }
        let mut db = Sha256::hash(b"");
        db.resize(k - msg.len() - 34, 0);       // lHash, then zeros, so that DB is k - 33 bytes
        db.push(1);
        db.extend_from_slice(msg);
        let seed = random_bytes(32);
        let masked_db: Vec<u8> = db.iter().zip(mgf1(&seed, db.len())).map(|(a, b)| a ^ b).collect();
        let masked_seed: Vec<u8> = seed.iter().zip(mgf1(&masked_db, 32)).map(|(a, b)| a ^ b).collect();
        let mut em = vec![0u8];
        em.extend_from_slice(&masked_seed);
        em.extend_from_slice(&masked_db);
        Ok(self.raw(&Big::from_be(&em)).to_be(k))
    }

    pub fn to_der(&self) -> Vec<u8> { der::seq(&[der::int(&self.n), der::int(&self.e)]) }          // PKCS#1
    pub fn to_spki(&self) -> Vec<u8> {
        der::seq(&[der::seq(&[OID_RSA.to_vec(), der::null()]), der::bits(&self.to_der())])
    }
    pub fn from_der(b: &[u8]) -> R<RsaPub> {
        let mut d = Der::new(b).seq()?;
        let n = d.int()?;
        let e = d.int()?;
        check_rsa(&n, &e)?;
        Ok(RsaPub { n, e })
    }
}

fn check_rsa(n: &Big, e: &Big) -> R<()> {
    // 1024 bits is accepted for checking old signatures; e is capped so a hostile key can't
    // make verification slow, and n is capped at 16384 bits for the same reason
    if n.bits() < 1024 || n.bits() > 16384 || !n.is_odd() || e.bits() < 2 || e.bits() > 64 || !e.is_odd() {
        return Err("this RSA key isn't usable (too small, too large or malformed)".into());
    }
    Ok(())
}

fn pkcs1_encode(hash: &[u8], k: usize) -> Option<Vec<u8>> {
    let t_len = SHA256_INFO.len() + hash.len();
    if k < t_len + 11 { return None; }
    let mut em = vec![0x00, 0x01];
    em.resize(k - t_len - 1, 0xff);
    em.push(0);
    em.extend_from_slice(SHA256_INFO);
    em.extend_from_slice(hash);
    Some(em)
}

impl RsaPriv {
    pub fn public(&self) -> RsaPub { RsaPub { n: self.n.clone(), e: self.e.clone() } }

    pub fn generate(bits: usize) -> R<RsaPriv> {
        if bits < 2048 || bits > 8192 || bits % 2 != 0 { return Err("RSA keys must be 2048 to 8192 bits (an even number)".into()); }
        let e = Big::from_u64(65537);
        loop {
            let coprime = |p: &Big| p.sub(&Big::one()).rem_u64(65537) != 0;
            let p = random_prime(bits / 2, coprime);
            let q = random_prime(bits / 2, coprime);
            let (p, q) = if p.cmp(&q) == Ordering::Greater { (p, q) } else { (q, p) };
            if p.sub(&q).bits() <= bits / 2 - 100 { continue; }      // |p - q| > 2^(bits/2 - 100)
            let n = p.mul(&q);
            if n.bits() != bits { continue; }
            let p1 = p.sub(&Big::one());
            let q1 = q.sub(&Big::one());
            let phi = p1.mul(&q1);
            let d = match e.mod_inv(&phi) { Some(d) => d, None => continue };
            let qinv = q.mod_inv(&p).ok_or("RSA key generation failed")?;
            return Ok(RsaPriv { dp: d.rem(&p1), dq: d.rem(&q1), n, e: e.clone(), d, p, q, qinv });
        }
    }

    /// m^d mod n with the Chinese remainder theorem, blinded, and checked (guards against faults).
    fn raw(&self, c: &Big) -> Big {
        let r = loop {
            let r = Big::random_below(&self.n);
            if !r.is_zero() && r.mod_inv(&self.n).is_some() { break r; }
        };
        let blinded = c.mod_mul(&r.mod_pow(&self.e, &self.n), &self.n);
        let m1 = blinded.rem(&self.p).mod_pow_secret(&self.dp, &self.p);
        let m2 = blinded.rem(&self.q).mod_pow_secret(&self.dq, &self.q);
        let h = self.qinv.mod_mul(&m1.mod_sub(&m2.rem(&self.p), &self.p), &self.p);
        let m = m2.add(&h.mul(&self.q));
        let out = m.mod_mul(&r.mod_inv(&self.n).unwrap(), &self.n);
        assert!(out.mod_pow(&self.e, &self.n) == c.rem(&self.n), "RSA computation failed its check");
        out
    }

    pub fn sign_pkcs1(&self, msg: &[u8]) -> Vec<u8> {
        let k = self.public().size();
        let em = pkcs1_encode(&Sha256::hash(msg), k).expect("RSA key too small for SHA-256");
        self.raw(&Big::from_be(&em)).to_be(k)
    }

    pub fn sign_pss(&self, msg: &[u8]) -> Vec<u8> {
        let k = self.public().size();
        let em_bits = self.n.bits() - 1;
        let em_len = (em_bits + 7) / 8;
        let salt = random_bytes(32);
        let mut m2 = vec![0u8; 8];
        m2.extend_from_slice(&Sha256::hash(msg));
        m2.extend_from_slice(&salt);
        let h = Sha256::hash(&m2);
        let mut db = vec![0u8; em_len - 32 - 32 - 2];
        db.push(1);
        db.extend_from_slice(&salt);
        let mut masked: Vec<u8> = db.iter().zip(mgf1(&h, db.len())).map(|(a, b)| a ^ b).collect();
        let top = 8 * em_len - em_bits;
        if top > 0 { masked[0] &= 0xff >> top; }
        let mut em = masked;
        em.extend_from_slice(&h);
        em.push(0xbc);
        self.raw(&Big::from_be(&em)).to_be(k)
    }

    pub fn decrypt_oaep(&self, c: &[u8]) -> R<Vec<u8>> {
        let k = self.public().size();
        let bad = || "the message couldn't be decrypted (wrong key, or damaged data)".to_string();
        if c.len() != k || k < 66 { return Err(bad()); }
        let cv = Big::from_be(c);
        if cv.cmp(&self.n) != Ordering::Less { return Err(bad()); }
        let em = self.raw(&cv).to_be(k);
        let (masked_seed, masked_db) = (&em[1..33], &em[33..]);
        let seed: Vec<u8> = masked_seed.iter().zip(mgf1(masked_db, 32)).map(|(a, b)| a ^ b).collect();
        let db: Vec<u8> = masked_db.iter().zip(mgf1(&seed, masked_db.len())).map(|(a, b)| a ^ b).collect();
        // check everything before deciding, so the time taken doesn't say what was wrong
        let mut ok = (em[0] == 0) as u8 & crate::stdcrypto::ct_eq(&db[..32], &Sha256::hash(b"")) as u8;
        let mut found = 0u8;
        let mut start = 0usize;
        for (i, &b) in db[32..].iter().enumerate() {
            let is_one = (b == 1) as u8 & (1 - found);
            let take = (is_one as usize).wrapping_neg();          // all ones at the first 0x01
            start = (start & !take) | ((32 + i + 1) & take);
            ok &= found | (b == 0) as u8 | (b == 1) as u8;
            found |= is_one;
        }
        if ok & found != 1 { return Err(bad()); }
        Ok(db[start..].to_vec())
    }

    pub fn to_pkcs1(&self) -> Vec<u8> {
        der::seq(&[der::small(0), der::int(&self.n), der::int(&self.e), der::int(&self.d), der::int(&self.p),
                   der::int(&self.q), der::int(&self.dp), der::int(&self.dq), der::int(&self.qinv)])
    }
    pub fn to_pkcs8(&self) -> Vec<u8> {
        der::seq(&[der::small(0), der::seq(&[OID_RSA.to_vec(), der::null()]), der::octets(&self.to_pkcs1())])
    }
    pub fn from_pkcs1(b: &[u8]) -> R<RsaPriv> {
        let mut d = Der::new(b).seq()?;
        let _version = d.int()?;
        let (n, e, dd, p, q, dp, dq, qinv) = (d.int()?, d.int()?, d.int()?, d.int()?, d.int()?, d.int()?, d.int()?, d.int()?);
        check_rsa(&n, &e)?;
        let damaged = |what: &str| format!("this RSA private key is damaged ({})", what);
        if p.mul(&q) != n { return Err(damaged("p * q != n")); }
        let (p1, q1) = (p.sub(&Big::one()), q.sub(&Big::one()));
        // the CRT values are what signing uses: check them now rather than fail while signing
        if dp != dd.rem(&p1) || dq != dd.rem(&q1) { return Err(damaged("the exponents don't match")); }
        if e.mod_mul(&dp, &p1) != Big::one() || e.mod_mul(&dq, &q1) != Big::one() { return Err(damaged("e and d don't match")); }
        if qinv.mod_mul(&q, &p) != Big::one() { return Err(damaged("the coefficient is wrong")); }
        Ok(RsaPriv { n, e, d: dd, p, q, dp, dq, qinv })
    }
}

// ---------------------------------------------------------------- P-256

pub struct P256 { pub fp: Mont, pub n: Big, b: Vec<u64>, g: (Vec<u64>, Vec<u64>), one: Vec<u64>, three: Vec<u64> }

pub fn p256() -> &'static P256 {
    static C: std::sync::OnceLock<P256> = std::sync::OnceLock::new();
    C.get_or_init(|| {
        let p = Big::from_hex("ffffffff00000001000000000000000000000000ffffffffffffffffffffffff");
        let fp = Mont::new(&p);
        let b = fp.to_m(&Big::from_hex("5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b"));
        let gx = fp.to_m(&Big::from_hex("6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296"));
        let gy = fp.to_m(&Big::from_hex("4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5"));
        let one = fp.to_m(&Big::one());
        let three = fp.to_m(&Big::from_u64(3));
        P256 { n: Big::from_hex("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551"), fp, b, g: (gx, gy), one, three }
    })
}

/// A point in Jacobian coordinates (Montgomery form); z = 0 is the point at infinity.
#[derive(Clone)]
struct Jac { x: Vec<u64>, y: Vec<u64>, z: Vec<u64> }

impl P256 {
    fn m(&self, a: &[u64], b: &[u64]) -> Vec<u64> { self.fp.mul_l(a, b) }
    fn add_f(&self, a: &[u64], b: &[u64]) -> Vec<u64> {
        let p = &self.fp.m.l;
        let mut r = vec![0u64; 4];
        let mut c = 0u128;
        for i in 0..4 { let s = a[i] as u128 + b[i] as u128 + c; r[i] = s as u64; c = s >> 64; }
        let mut d = vec![0u64; 4];
        let mut borrow = 0u64;
        for i in 0..4 {
            let (x1, b1) = r[i].overflowing_sub(p[i]);
            let (x2, b2) = x1.overflowing_sub(borrow);
            d[i] = x2;
            borrow = (b1 | b2) as u64;
        }
        let keep_r = (((c as u64) ^ 1) & borrow).wrapping_neg();     // r < p and no carry: keep r
        (0..4).map(|i| (r[i] & keep_r) | (d[i] & !keep_r)).collect()
    }
    fn sub_f(&self, a: &[u64], b: &[u64]) -> Vec<u64> {
        let p = &self.fp.m.l;
        let mut r = vec![0u64; 4];
        let mut borrow = 0u64;
        for i in 0..4 {
            let (x1, b1) = a[i].overflowing_sub(b[i]);
            let (x2, b2) = x1.overflowing_sub(borrow);
            r[i] = x2;
            borrow = (b1 | b2) as u64;
        }
        let mask = borrow.wrapping_neg();       // went negative: add p back
        let mut c = 0u128;
        for i in 0..4 { let s = r[i] as u128 + (p[i] & mask) as u128 + c; r[i] = s as u64; c = s >> 64; }
        r
    }
    fn is_zero_f(a: &[u64]) -> bool { a.iter().all(|&w| w == 0) }

    fn double(&self, q: &Jac) -> Jac {
        if Self::is_zero_f(&q.z) { return q.clone(); }
        let delta = self.m(&q.z, &q.z);
        let gamma = self.m(&q.y, &q.y);
        let beta = self.m(&q.x, &gamma);
        let alpha = self.m(&self.three, &self.m(&self.sub_f(&q.x, &delta), &self.add_f(&q.x, &delta)));
        let beta4 = self.add_f(&self.add_f(&beta, &beta), &self.add_f(&beta, &beta));
        let x3 = self.sub_f(&self.m(&alpha, &alpha), &self.add_f(&beta4, &beta4));
        let yz = self.add_f(&q.y, &q.z);
        let z3 = self.sub_f(&self.sub_f(&self.m(&yz, &yz), &gamma), &delta);
        let g2 = self.m(&gamma, &gamma);
        let g8 = { let g2x2 = self.add_f(&g2, &g2); let g4 = self.add_f(&g2x2, &g2x2); self.add_f(&g4, &g4) };
        let y3 = self.sub_f(&self.m(&alpha, &self.sub_f(&beta4, &x3)), &g8);
        Jac { x: x3, y: y3, z: z3 }
    }

    fn add(&self, a: &Jac, b: &Jac) -> Jac {
        if Self::is_zero_f(&a.z) { return b.clone(); }
        if Self::is_zero_f(&b.z) { return a.clone(); }
        let z1z1 = self.m(&a.z, &a.z);
        let z2z2 = self.m(&b.z, &b.z);
        let u1 = self.m(&a.x, &z2z2);
        let u2 = self.m(&b.x, &z1z1);
        let s1 = self.m(&self.m(&a.y, &b.z), &z2z2);
        let s2 = self.m(&self.m(&b.y, &a.z), &z1z1);
        let h = self.sub_f(&u2, &u1);
        let rr = self.sub_f(&s2, &s1);
        if Self::is_zero_f(&h) {
            return if Self::is_zero_f(&rr) { self.double(a) } else { Jac { x: self.one.clone(), y: self.one.clone(), z: vec![0; 4] } };
        }
        let h2 = self.add_f(&h, &h);
        let i = self.m(&h2, &h2);
        let j = self.m(&h, &i);
        let r = self.add_f(&rr, &rr);
        let v = self.m(&u1, &i);
        let x3 = self.sub_f(&self.sub_f(&self.m(&r, &r), &j), &self.add_f(&v, &v));
        let s1j = self.m(&s1, &j);
        let y3 = self.sub_f(&self.m(&r, &self.sub_f(&v, &x3)), &self.add_f(&s1j, &s1j));
        let zz = self.add_f(&a.z, &b.z);
        let z3 = self.m(&self.sub_f(&self.sub_f(&self.m(&zz, &zz), &z1z1), &z2z2), &h);
        Jac { x: x3, y: y3, z: z3 }
    }

    /// k * P with double-and-add-always and branch-free selection.
    ///
    /// The scalar is first made exactly 257 bits long (k + n or k + 2n, which give the same
    /// point because n * P is the point at infinity). Without this, the leading zero bits of k
    /// would take less time, and the time of many signatures can reveal the nonces' sizes,
    /// enough to recover the key (the "Minerva" attack).
    fn mul(&self, k: &Big, px: &[u64], py: &[u64]) -> Jac {
        let k1 = k.rem(&self.n).add(&self.n);
        let k2 = k1.add(&self.n);
        let use1 = (k1.bit(256) as u64).wrapping_neg();
        let mut kl = vec![0u64; 5];
        for j in 0..5 {
            let (a, b) = (k1.l.get(j).copied().unwrap_or(0), k2.l.get(j).copied().unwrap_or(0));
            kl[j] = (a & use1) | (b & !use1);
        }
        let bit = |i: usize| (kl[i / 64] >> (i % 64)) & 1;
        let p = Jac { x: px.to_vec(), y: py.to_vec(), z: self.one.clone() };
        let mut r = p.clone();                       // bit 256 is always set
        for i in (0..256).rev() {
            r = self.double(&r);
            let t = self.add(&r, &p);
            let mask = bit(i).wrapping_neg();
            let sel = |a: &Vec<u64>, b: &Vec<u64>| -> Vec<u64> { (0..4).map(|j| (b[j] & mask) | (a[j] & !mask)).collect() };
            r = Jac { x: sel(&r.x, &t.x), y: sel(&r.y, &t.y), z: sel(&r.z, &t.z) };
        }
        r
    }

    /// Affine coordinates (plain integers), or None at infinity.
    fn affine(&self, q: &Jac) -> Option<(Big, Big)> {
        if Self::is_zero_f(&q.z) { return None; }
        let z = self.fp.from_m(&q.z);
        let zinv = z.mod_pow_secret(&self.fp.m.sub(&Big::from_u64(2)), &self.fp.m);
        let zi = self.fp.to_m(&zinv);
        let zi2 = self.m(&zi, &zi);
        let x = self.fp.from_m(&self.m(&q.x, &zi2));
        let y = self.fp.from_m(&self.m(&q.y, &self.m(&zi2, &zi)));
        Some((x, y))
    }

    pub fn base_mul(&self, k: &Big) -> Option<(Big, Big)> { let (gx, gy) = &self.g; self.affine(&self.mul(k, gx, gy)) }

    pub fn point_mul(&self, k: &Big, x: &Big, y: &Big) -> Option<(Big, Big)> {
        self.affine(&self.mul(k, &self.fp.to_m(x), &self.fp.to_m(y)))
    }

    /// Is (x, y) on the curve? y^2 = x^3 - 3x + b
    pub fn on_curve(&self, x: &Big, y: &Big) -> bool {
        if x.cmp(&self.fp.m) != Ordering::Less || y.cmp(&self.fp.m) != Ordering::Less { return false; }
        let (xm, ym) = (self.fp.to_m(x), self.fp.to_m(y));
        let lhs = self.m(&ym, &ym);
        let x3 = self.m(&self.m(&xm, &xm), &xm);
        let rhs = self.add_f(&self.sub_f(&x3, &self.m(&self.three, &xm)), &self.b);
        lhs == rhs
    }

    /// u1*G + u2*Q (for verification; public values, so no need for constant time)
    fn double_mul(&self, u1: &Big, u2: &Big, qx: &Big, qy: &Big) -> Option<(Big, Big)> {
        let (gx, gy) = &self.g;
        let a = self.mul(u1, gx, gy);
        let b = self.mul(u2, &self.fp.to_m(qx), &self.fp.to_m(qy));
        self.affine(&self.add(&a, &b))
    }
}

/// Montgomery arithmetic modulo the P-256 group order n.
fn n_mont() -> &'static Mont {
    static M: std::sync::OnceLock<Mont> = std::sync::OnceLock::new();
    M.get_or_init(|| Mont::new(&p256().n))
}

#[derive(Clone)]
pub struct EcPub { pub x: Big, pub y: Big }
#[derive(Clone)]
pub struct EcPriv { pub d: Big, pub pub_: EcPub }

impl EcPub {
    pub fn from_point(b: &[u8]) -> R<EcPub> {
        if b.len() != 65 || b[0] != 4 { return Err("a P-256 public key is 65 bytes starting with 04 (uncompressed)".into()); }
        let (x, y) = (Big::from_be(&b[1..33]), Big::from_be(&b[33..]));
        if !p256().on_curve(&x, &y) { return Err("this isn't a point on the P-256 curve".into()); }
        Ok(EcPub { x, y })
    }
    pub fn point(&self) -> Vec<u8> { let mut v = vec![4u8]; v.extend(self.x.to_be(32)); v.extend(self.y.to_be(32)); v }
    pub fn to_spki(&self) -> Vec<u8> {
        der::seq(&[der::seq(&[OID_EC.to_vec(), OID_P256.to_vec()]), der::bits(&self.point())])
    }

    pub fn verify_rs(&self, msg: &[u8], r: &Big, s: &Big) -> bool {
        let c = p256();
        if r.is_zero() || s.is_zero() || r.cmp(&c.n) != Ordering::Less || s.cmp(&c.n) != Ordering::Less { return false; }
        let z = Big::from_be(&Sha256::hash(msg)).rem(&c.n);
        let w = match s.mod_inv(&c.n) { Some(w) => w, None => return false };
        let (u1, u2) = (z.mod_mul(&w, &c.n), r.mod_mul(&w, &c.n));
        match c.double_mul(&u1, &u2, &self.x, &self.y) {
            Some((x, _)) => x.rem(&c.n) == *r,
            None => false,
        }
    }
    pub fn verify_der(&self, msg: &[u8], sig: &[u8]) -> bool {
        let parse = || -> R<(Big, Big)> { let mut d = Der::new(sig).seq()?; Ok((d.int()?, d.int()?)) };
        match parse() { Ok((r, s)) => self.verify_rs(msg, &r, &s), Err(_) => false }
    }
    pub fn verify_raw(&self, msg: &[u8], sig: &[u8]) -> bool {
        sig.len() == 64 && self.verify_rs(msg, &Big::from_be(&sig[..32]), &Big::from_be(&sig[32..]))
    }
}

impl EcPriv {
    pub fn from_scalar(b: &[u8]) -> R<EcPriv> {
        let d = Big::from_be(b);
        let c = p256();
        if b.len() != 32 || d.is_zero() || d.cmp(&c.n) != Ordering::Less { return Err("a P-256 private key is a 32-byte number below the curve order".into()); }
        let (x, y) = c.base_mul(&d).ok_or("bad P-256 private key")?;
        Ok(EcPriv { d, pub_: EcPub { x, y } })
    }
    pub fn generate() -> EcPriv {
        let c = p256();
        loop {
            let d = Big::random_below(&c.n);
            if !d.is_zero() { return EcPriv::from_scalar(&d.to_be(32)).unwrap(); }
        }
    }

    /// RFC 6979: the nonce comes from the key and the message (no random number can leak the key).
    fn nonce(&self, h1: &[u8]) -> Big {
        let c = p256();
        let x = self.d.to_be(32);
        let h = Big::from_be(h1).rem(&c.n).to_be(32);
        let mut v = vec![1u8; 32];
        let mut k = vec![0u8; 32];
        for sep in [0u8, 1u8] {
            let mut m = Hmac::<Sha256>::new(&k);
            m.update(&v);
            m.update(&[sep]);
            m.update(&x);
            m.update(&h);
            k = m.finish();
            v = Hmac::<Sha256>::mac(&k, &v);
        }
        loop {
            v = Hmac::<Sha256>::mac(&k, &v);
            let cand = Big::from_be(&v);
            if !cand.is_zero() && cand.cmp(&c.n) == Ordering::Less { return cand; }
            let mut m = Hmac::<Sha256>::new(&k);
            m.update(&v);
            m.update(&[0]);
            k = m.finish();
            v = Hmac::<Sha256>::mac(&k, &v);
        }
    }

    pub fn sign_rs(&self, msg: &[u8]) -> (Big, Big) {
        let c = p256();
        let h1 = Sha256::hash(msg);
        let z = Big::from_be(&h1).rem(&c.n);
        let k = self.nonce(&h1);
        let (x1, _) = c.base_mul(&k).expect("bad nonce");
        let r = x1.rem(&c.n);
        let kinv = k.mod_pow_secret(&c.n.sub(&Big::from_u64(2)), &c.n);
        // s = k^-1 (z + r d) mod n, with Montgomery arithmetic so the time doesn't depend on d or k
        let mn = n_mont();
        let rd = mn.from_m(&mn.mul_l(&mn.to_m(&r), &mn.to_m(&self.d)));
        let sum = z.mod_add(&rd, &c.n);
        let sm = mn.mul_l(&mn.to_m(&kinv), &mn.to_m(&sum));
        let s = mn.from_m(&sm);
        // a fault during signing could leak the key: check the signature before releasing it
        assert!(self.pub_.verify_rs(msg, &r, &s), "ECDSA signing failed its check");
        (r, s)
    }
    pub fn sign_der(&self, msg: &[u8]) -> Vec<u8> { let (r, s) = self.sign_rs(msg); der::seq(&[der::int(&r), der::int(&s)]) }
    pub fn sign_raw(&self, msg: &[u8]) -> Vec<u8> { let (r, s) = self.sign_rs(msg); let mut v = r.to_be(32); v.extend(s.to_be(32)); v }

    pub fn shared_secret(&self, peer: &EcPub) -> R<Vec<u8>> {
        let (x, _) = p256().point_mul(&self.d, &peer.x, &peer.y).ok_or("ECDH failed")?;
        Ok(x.to_be(32))
    }

    pub fn to_sec1(&self, with_params: bool) -> Vec<u8> {
        let mut parts = vec![der::small(1), der::octets(&self.d.to_be(32))];
        if with_params { parts.push(der::tlv(0xa0, OID_P256)); }
        parts.push(der::tlv(0xa1, &der::bits(&self.pub_.point())));
        der::seq(&parts)
    }
    pub fn to_pkcs8(&self) -> Vec<u8> {
        der::seq(&[der::small(0), der::seq(&[OID_EC.to_vec(), OID_P256.to_vec()]), der::octets(&self.to_sec1(false))])
    }
    pub fn from_sec1(b: &[u8]) -> R<EcPriv> {
        let mut d = Der::new(b).seq()?;
        let _v = d.int()?;
        let scalar = d.expect(0x04)?;
        while !d.done() {
            let (tag, content) = d.any()?;
            if tag == 0xa0 && content != OID_P256 { return Err("this EC key isn't on the P-256 curve (only P-256 is supported)".into()); }
        }
        let mut padded = vec![0u8; 32usize.saturating_sub(scalar.len())];
        padded.extend_from_slice(scalar);
        EcPriv::from_scalar(&padded)
    }
}

/// Any supported private key, from PEM or DER.
pub enum AnyPriv { Rsa(RsaPriv), Ec(EcPriv) }
pub enum AnyPub { Rsa(RsaPub), Ec(EcPub) }

pub fn parse_private(pem: &str) -> R<AnyPriv> {
    let (label, der) = pem_decode(pem)?;
    match label.as_str() {
        "RSA PRIVATE KEY" => Ok(AnyPriv::Rsa(RsaPriv::from_pkcs1(&der)?)),
        "EC PRIVATE KEY" => Ok(AnyPriv::Ec(EcPriv::from_sec1(&der)?)),
        "PRIVATE KEY" => parse_pkcs8(&der),
        "ENCRYPTED PRIVATE KEY" => Err("encrypted private keys aren't supported; decrypt it first (openssl pkey -in key.pem)".into()),
        other => Err(format!("expected a private key, found PEM '{}'", other)),
    }
}

pub fn parse_pkcs8(der: &[u8]) -> R<AnyPriv> {
    let mut d = Der::new(der).seq()?;
    let _v = d.int()?;
    let mut alg = d.seq()?;
    let oid = alg.expect(0x06)?;
    let key = d.expect(0x04)?;
    if oid == &OID_RSA[2..] { return Ok(AnyPriv::Rsa(RsaPriv::from_pkcs1(key)?)); }
    if oid == &OID_EC[2..] {
        let curve = alg.expect(0x06)?;
        if curve != &OID_P256[2..] { return Err("this EC key isn't on the P-256 curve (only P-256 is supported)".into()); }
        return Ok(AnyPriv::Ec(EcPriv::from_sec1(key)?));
    }
    Err("this private key type isn't supported (RSA and P-256 are)".into())
}

pub fn parse_public(pem: &str) -> R<AnyPub> {
    let (label, der) = pem_decode(pem)?;
    match label.as_str() {
        "RSA PUBLIC KEY" => Ok(AnyPub::Rsa(RsaPub::from_der(&der)?)),
        "PUBLIC KEY" => parse_spki(&der),
        "CERTIFICATE" => parse_spki(&spki_of_cert(&der)?),
        "PRIVATE KEY" | "RSA PRIVATE KEY" | "EC PRIVATE KEY" => Ok(match parse_private(pem)? {
            AnyPriv::Rsa(k) => AnyPub::Rsa(k.public()),
            AnyPriv::Ec(k) => AnyPub::Ec(k.pub_),
        }),
        other => Err(format!("expected a public key, found PEM '{}'", other)),
    }
}

/// A certificate's SubjectPublicKeyInfo (tbsCertificate's 7th field, after an optional [0] version).
pub fn spki_of_cert(cert_der: &[u8]) -> R<Vec<u8>> {
    let mut cert = Der::new(cert_der).seq()?;
    let mut tbs = cert.seq()?;
    if tbs.peek_tag() == Some(0xa0) { tbs.any()?; }
    for _ in 0..5 { tbs.any()?; }
    let (tag, content) = tbs.any()?;
    if tag != 0x30 { return Err("the certificate is damaged".into()); }
    Ok(der::tlv(0x30, content))
}

pub const OID_ED25519: &[u8] = &[0x2b, 0x65, 0x70];

pub fn parse_spki(der: &[u8]) -> R<AnyPub> {
    let mut d = Der::new(der).seq()?;
    let mut alg = d.seq()?;
    let oid = alg.expect(0x06)?;
    let key = d.bits()?;
    if oid == &OID_RSA[2..] { return Ok(AnyPub::Rsa(RsaPub::from_der(key)?)); }
    if oid == &OID_EC[2..] {
        let curve = alg.expect(0x06)?;
        if curve != &OID_P256[2..] { return Err("this EC key isn't on the P-256 curve (only P-256 is supported)".into()); }
        return Ok(AnyPub::Ec(EcPub::from_point(key)?));
    }
    Err("this public key type isn't supported (RSA and P-256 are)".into())
}

// ---------------------------------------------------------------- PKCS#12

const OID_DATA: &[u8] = &[0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01];
const OID_CERT_BAG: &[u8] = &[0x06, 0x0b, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x0c, 0x0a, 0x01, 0x03];
const OID_SHROUDED_KEY_BAG: &[u8] = &[0x06, 0x0b, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x0c, 0x0a, 0x01, 0x02];
const OID_X509: &[u8] = &[0x06, 0x0a, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x16, 0x01];
const OID_LOCAL_KEY_ID: &[u8] = &[0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x15];
const OID_PBES2: &[u8] = &[0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x0d];
const OID_PBKDF2: &[u8] = &[0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x0c];
const OID_HMAC_SHA256: &[u8] = &[0x06, 0x08, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x09];
const OID_AES256_CBC: &[u8] = &[0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x2a];
const OID_SHA256: &[u8] = &[0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01];

fn aes256_cbc(key: &[u8], iv: &[u8; 16], plain: &[u8]) -> Vec<u8> {
    let aes = crate::stdcrypto::Aes::new(key).expect("AES-256 key");
    let pad = 16 - plain.len() % 16;
    let mut data = plain.to_vec();
    data.extend(std::iter::repeat(pad as u8).take(pad));
    let mut prev = *iv;
    for chunk in data.chunks_mut(16) {
        let mut block = [0u8; 16];
        for i in 0..16 { block[i] = chunk[i] ^ prev[i]; }
        aes.encrypt_block(&mut block);
        chunk.copy_from_slice(&block);
        prev = block;
    }
    data
}

/// RFC 7292 appendix B: the key-derivation function PKCS#12 uses for its integrity MAC.
fn pkcs12_kdf(password: &str, salt: &[u8], id: u8, iterations: usize, n: usize) -> Vec<u8> {
    let (u, v) = (32usize, 64usize);
    let mut pw: Vec<u8> = password.encode_utf16().flat_map(|c| c.to_be_bytes()).collect();
    pw.extend_from_slice(&[0, 0]);
    let fill = |x: &[u8]| -> Vec<u8> { if x.is_empty() { vec![] } else { (0..v * ((x.len() + v - 1) / v)).map(|i| x[i % x.len()]).collect() } };
    let mut i_buf = fill(salt);
    i_buf.extend(fill(&pw));
    let mut out = Vec::new();
    while out.len() < n {
        let mut h = Sha256::new();
        h.update(&vec![id; v]);
        h.update(&i_buf);
        let mut a = h.finish();
        for _ in 1..iterations { a = Sha256::hash(&a); }
        let b: Vec<u8> = (0..v).map(|k| a[k % u]).collect();
        for block in i_buf.chunks_mut(v) {
            let mut carry = 1u16;
            for k in (0..v).rev() {
                let s = block[k] as u16 + b[k] as u16 + carry;
                block[k] = s as u8;
                carry = s >> 8;
            }
        }
        out.extend_from_slice(&a);
    }
    out.truncate(n);
    out
}

fn content_info_data(content: &[u8]) -> Vec<u8> {
    der::seq(&[OID_DATA.to_vec(), der::tlv(0xa0, &der::octets(content))])
}

/// A PKCS#12 (.pfx/.p12) archive holding a certificate chain and its private key, encrypted with
/// AES-256-CBC (key from PBKDF2-HMAC-SHA256) and protected by an HMAC-SHA256 integrity check.
pub fn pkcs12_from_pem(chain_pem: &str, key_pem: &str, password: &str) -> R<Vec<u8>> {
    let certs = crate::stdtls::pem_blocks(chain_pem, "CERTIFICATE");
    if certs.is_empty() { return Err("the certificate PEM has no -----BEGIN CERTIFICATE----- block".into()); }
    let pkcs8 = match parse_private(key_pem)? { AnyPriv::Rsa(k) => k.to_pkcs8(), AnyPriv::Ec(k) => k.to_pkcs8() };
    let key_id = Sha256::hash(&certs[0])[..20].to_vec();
    let attrs = der::tlv(0x31, &der::seq(&[OID_LOCAL_KEY_ID.to_vec(), der::tlv(0x31, &der::octets(&key_id))]));
    // the certificates, the first one marked as belonging to the key
    let mut bags = Vec::new();
    for (i, c) in certs.iter().enumerate() {
        let cert_bag = der::seq(&[OID_X509.to_vec(), der::tlv(0xa0, &der::octets(c))]);
        let mut bag = vec![OID_CERT_BAG.to_vec(), der::tlv(0xa0, &cert_bag)];
        if i == 0 { bag.push(attrs.clone()); }
        bags.push(der::seq(&bag));
    }
    let cert_contents = der::seq(&bags);
    // the key, encrypted
    let salt = random_bytes(16);
    let iv: [u8; 16] = random_bytes(16).try_into().unwrap();
    let iterations = 2048u32;
    let k = crate::stdcrypto::pbkdf2::<Sha256>(password.as_bytes(), &salt, iterations, 32);
    let params = der::seq(&[
        der::seq(&[OID_PBKDF2.to_vec(), der::seq(&[der::octets(&salt), der::int(&Big::from_u64(iterations as u64)),
                                                    der::seq(&[OID_HMAC_SHA256.to_vec(), der::null()])])]),
        der::seq(&[OID_AES256_CBC.to_vec(), der::octets(&iv)]),
    ]);
    let epki = der::seq(&[der::seq(&[OID_PBES2.to_vec(), params]), der::octets(&aes256_cbc(&k, &iv, &pkcs8))]);
    let key_contents = der::seq(&[der::seq(&[OID_SHROUDED_KEY_BAG.to_vec(), der::tlv(0xa0, &epki), attrs])]);
    let auth_safe = der::seq(&[content_info_data(&cert_contents), content_info_data(&key_contents)]);
    // integrity: HMAC-SHA256 over the contents, keyed by the PKCS#12 KDF
    let mac_salt = random_bytes(16);
    let mac_key = pkcs12_kdf(password, &mac_salt, 3, iterations as usize, 32);
    let mac = Hmac::<Sha256>::mac(&mac_key, &auth_safe);
    let mac_data = der::seq(&[der::seq(&[der::seq(&[OID_SHA256.to_vec(), der::null()]), der::octets(&mac)]),
                              der::octets(&mac_salt), der::int(&Big::from_u64(iterations as u64))]);
    Ok(der::seq(&[der::small(3), content_info_data(&auth_safe), mac_data]))
}

pub struct NPkcs12;
impl NPkcs12 {
    pub fn fromPem(certificates: Str, privateKey: Str, password: Str) -> Result<Vec<u8>, Str> {
        pkcs12_from_pem(certificates.as_str(), privateKey.as_str(), password.as_str()).map_err(s)
    }
}

// ---------------------------------------------------------------- Nova API

#[derive(Clone)]
pub struct NRsaPrivateKey(std::sync::Arc<RsaPriv>);
#[derive(Clone)]
pub struct NRsaPublicKey(RsaPub);
#[derive(Clone)]
pub struct NEcdsaPrivateKey(EcPriv);
#[derive(Clone)]
pub struct NEcdsaPublicKey(EcPub);

impl crate::Show for NRsaPrivateKey { fn show(&self) -> String { format!("RsaPrivateKey({} bits)", self.0.n.bits()) } }
impl crate::Show for NRsaPublicKey { fn show(&self) -> String { format!("RsaPublicKey({} bits)", self.0.n.bits()) } }
impl crate::Show for NEcdsaPrivateKey { fn show(&self) -> String { "EcdsaPrivateKey(P-256)".into() } }
impl crate::Show for NEcdsaPublicKey { fn show(&self) -> String { format!("EcdsaPublicKey(P-256, {})", self.0.point()[1..9].iter().map(|b| format!("{:02x}", b)).collect::<String>()) } }

impl NRsaPrivateKey {
    pub fn generate(bits: i64) -> NRsaPrivateKey {
        NRsaPrivateKey(std::sync::Arc::new(RsaPriv::generate(bits.max(0) as usize).unwrap_or_else(|e| panic!("{}", e))))
    }
    pub fn fromPem(pem: Str) -> Result<NRsaPrivateKey, Str> {
        match parse_private(pem.as_str()).map_err(s)? {
            AnyPriv::Rsa(k) => Ok(NRsaPrivateKey(std::sync::Arc::new(k))),
            AnyPriv::Ec(_) => Err(s("this is an EC (P-256) key; use EcdsaPrivateKey.fromPem")),
        }
    }
    pub fn bits(&self) -> i64 { self.0.n.bits() as i64 }
    pub fn publicKey(&self) -> NRsaPublicKey { NRsaPublicKey(self.0.public()) }
    pub fn signPkcs1(&self, message: &Vec<u8>) -> Vec<u8> { self.0.sign_pkcs1(message) }
    pub fn signPss(&self, message: &Vec<u8>) -> Vec<u8> { self.0.sign_pss(message) }
    pub fn decrypt(&self, encrypted: &Vec<u8>) -> Result<Vec<u8>, Str> { self.0.decrypt_oaep(encrypted).map_err(s) }
    pub fn toPem(&self) -> Str { s(pem_encode("PRIVATE KEY", &self.0.to_pkcs8())) }
}

impl NRsaPublicKey {
    pub fn fromPem(pem: Str) -> Result<NRsaPublicKey, Str> {
        match parse_public(pem.as_str()).map_err(s)? {
            AnyPub::Rsa(k) => Ok(NRsaPublicKey(k)),
            AnyPub::Ec(_) => Err(s("this is an EC (P-256) key; use EcdsaPublicKey.fromPem")),
        }
    }
    pub fn bits(&self) -> i64 { self.0.n.bits() as i64 }
    pub fn verifyPkcs1(&self, message: &Vec<u8>, signature: &Vec<u8>) -> bool { self.0.verify_pkcs1(message, signature) }
    pub fn verifyPss(&self, message: &Vec<u8>, signature: &Vec<u8>) -> bool { self.0.verify_pss(message, signature) }
    pub fn encrypt(&self, plaintext: &Vec<u8>) -> Result<Vec<u8>, Str> { self.0.encrypt_oaep(plaintext).map_err(s) }
    pub fn toPem(&self) -> Str { s(pem_encode("PUBLIC KEY", &self.0.to_spki())) }
}

impl NEcdsaPrivateKey {
    pub fn generate() -> NEcdsaPrivateKey { NEcdsaPrivateKey(EcPriv::generate()) }
    pub fn fromPem(pem: Str) -> Result<NEcdsaPrivateKey, Str> {
        match parse_private(pem.as_str()).map_err(s)? {
            AnyPriv::Ec(k) => Ok(NEcdsaPrivateKey(k)),
            AnyPriv::Rsa(_) => Err(s("this is an RSA key; use RsaPrivateKey.fromPem")),
        }
    }
    pub fn fromBytes(bytes: &Vec<u8>) -> Result<NEcdsaPrivateKey, Str> { EcPriv::from_scalar(bytes).map(NEcdsaPrivateKey).map_err(s) }
    pub fn publicKey(&self) -> NEcdsaPublicKey { NEcdsaPublicKey(self.0.pub_.clone()) }
    pub fn sign(&self, message: &Vec<u8>) -> Vec<u8> { self.0.sign_der(message) }
    pub fn signRaw(&self, message: &Vec<u8>) -> Vec<u8> { self.0.sign_raw(message) }
    pub fn sharedSecret(&self, peer: &NEcdsaPublicKey) -> Vec<u8> { self.0.shared_secret(&peer.0).unwrap_or_else(|e| panic!("{}", e)) }
    pub fn toBytes(&self) -> Vec<u8> { self.0.d.to_be(32) }
    pub fn toPem(&self) -> Str { s(pem_encode("PRIVATE KEY", &self.0.to_pkcs8())) }
}

impl NEcdsaPublicKey {
    pub fn fromPem(pem: Str) -> Result<NEcdsaPublicKey, Str> {
        match parse_public(pem.as_str()).map_err(s)? {
            AnyPub::Ec(k) => Ok(NEcdsaPublicKey(k)),
            AnyPub::Rsa(_) => Err(s("this is an RSA key; use RsaPublicKey.fromPem")),
        }
    }
    pub fn fromBytes(bytes: &Vec<u8>) -> Result<NEcdsaPublicKey, Str> { EcPub::from_point(bytes).map(NEcdsaPublicKey).map_err(s) }
    pub fn verify(&self, message: &Vec<u8>, signature: &Vec<u8>) -> bool { self.0.verify_der(message, signature) }
    pub fn verifyRaw(&self, message: &Vec<u8>, signature: &Vec<u8>) -> bool { self.0.verify_raw(message, signature) }
    pub fn toBytes(&self) -> Vec<u8> { self.0.point() }
    pub fn toPem(&self) -> Str { s(pem_encode("PUBLIC KEY", &self.0.to_spki())) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc6979_p256_sha256() {
        let k = EcPriv::from_scalar(&Big::from_hex("C9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721").to_be(32)).unwrap();
        assert_eq!(k.pub_.x, Big::from_hex("60FED4BA255A9D31C961EB74C6356D68C049B8923B61FA6CE669622E60F29FB6"));
        assert_eq!(k.pub_.y, Big::from_hex("7903FE1008B8BC99A41AE9E95628BC64F2F1B20C2D7E9F5177A3C294D4462299"));
        let (r, s) = k.sign_rs(b"sample");
        assert_eq!(r, Big::from_hex("EFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716"));
        assert_eq!(s, Big::from_hex("F7CB1C942D657C41D436C7A1B6E29F65F3E900DBB9AFF4064DC4AB2F843ACDA8"));
        assert!(k.pub_.verify_rs(b"sample", &r, &s));
        assert!(!k.pub_.verify_rs(b"samplf", &r, &s));
        let (r2, s2) = k.sign_rs(b"test");
        assert_eq!(r2, Big::from_hex("F1ABB023518351CD71D881567B1EA663ED3EFCF6C5132B354F28D3B0B7D38367"));
        assert_eq!(s2, Big::from_hex("019F4113742A2B14BD25926B49C649155F267E60D3814B4C0CC84250E46F0083"));
        // ECDH agrees both ways
        let a = EcPriv::generate();
        let b = EcPriv::generate();
        assert_eq!(a.shared_secret(&b.pub_).unwrap(), b.shared_secret(&a.pub_).unwrap());
        // keys survive PEM
        let back = match parse_private(&pem_encode("PRIVATE KEY", &k.to_pkcs8())).unwrap() { AnyPriv::Ec(e) => e, _ => panic!() };
        assert_eq!(back.d, k.d);
    }

    #[test]
    fn rsa_round_trip() {
        let k = RsaPriv::generate(2048).unwrap();
        assert_eq!(k.n.bits(), 2048);
        let p = k.public();
        let sig = k.sign_pkcs1(b"hello");
        assert!(p.verify_pkcs1(b"hello", &sig));
        assert!(!p.verify_pkcs1(b"hellp", &sig));
        let pss = k.sign_pss(b"hello");
        assert!(p.verify_pss(b"hello", &pss));
        assert!(!p.verify_pss(b"hellp", &pss));
        let c = p.encrypt_oaep(b"secret").unwrap();
        assert_eq!(k.decrypt_oaep(&c).unwrap(), b"secret");
        let back = match parse_private(&pem_encode("PRIVATE KEY", &k.to_pkcs8())).unwrap() { AnyPriv::Rsa(r) => r, _ => panic!() };
        assert!(back.n == k.n && back.d == k.d);
    }
}
