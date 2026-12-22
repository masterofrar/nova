//! Public-key cryptography: RSA (PKCS#1 v1.5 and PSS signatures, OAEP encryption) and ECDSA/ECDH on
//! NIST P-256, P-384 and P-521, with PEM/DER keys (PKCS#1, PKCS#8, SEC1, SubjectPublicKeyInfo) that
//! OpenSSL reads.

use crate::stdbig::{random_prime, Big, Mont};
use crate::stdcrypto::{random_bytes, Digest, Hmac, Sha256, Sha384, Sha512};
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
    let (label, headers, bytes) = pem_decode_full(text)?;
    if headers.iter().any(|(k, _)| k == "Proc-Type") {
        return Err("this PEM key is encrypted: give its password".into());
    }
    Ok((label, bytes))
}

/// PEM with its RFC 1421 headers (`Proc-Type`, `DEK-Info`), which old OpenSSL keys use.
pub fn pem_decode_full(text: &str) -> R<(String, Vec<(String, String)>, Vec<u8>)> {
    let begin = text.find("-----BEGIN ").ok_or("this isn't PEM text (no -----BEGIN line)")?;
    let rest = &text[begin + 11..];
    let label_end = rest.find("-----").ok_or("this isn't PEM text")?;
    let label = rest[..label_end].to_string();
    let body_start = label_end + 5;
    let end_marker = format!("-----END {}-----", label);
    let end = rest[body_start..].find(&end_marker).ok_or_else(|| format!("the PEM text has no {} line", end_marker))?;
    let body = &rest[body_start..body_start + end];
    let mut headers = vec![];
    let mut b64 = String::new();
    for line in body.lines() {
        let line = line.trim();
        match line.split_once(':') {
            Some((k, v)) if b64.is_empty() => headers.push((k.trim().to_string(), v.trim().to_string())),
            _ => b64.push_str(line),
        }
    }
    let bytes = crate::stdcrypto::b64_decode_any(&b64).ok_or("the PEM text is damaged (bad base64)")?;
    Ok((label, headers, bytes))
}

// ---------------------------------------------------------------- password-protected keys

const OID_HMAC_SHA1: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x07];
const OID_HMAC_SHA384: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x0a];
const OID_HMAC_SHA512: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x0b];
const OID_AES128_CBC: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x02];
const OID_AES192_CBC: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x16];
const WRONG_PASSWORD: &str = "the key couldn't be decrypted: wrong password, or a damaged file";
/// PBKDF2 rounds when Nova encrypts a key (OWASP's 2023 advice for HMAC-SHA256 is 600,000).
const KEY_FILE_ROUNDS: u32 = 600_000;

pub fn aes_cbc_decrypt(key: &[u8], iv: &[u8], data: &[u8]) -> R<Vec<u8>> {
    let aes = crate::stdcrypto::Aes::new(key).ok_or("bad AES key size")?;
    if iv.len() != 16 || data.is_empty() || data.len() % 16 != 0 { return Err(WRONG_PASSWORD.into()); }
    let mut prev: [u8; 16] = iv.try_into().unwrap();
    let mut out = Vec::with_capacity(data.len());
    for chunk in data.chunks(16) {
        let mut block: [u8; 16] = chunk.try_into().unwrap();
        aes.decrypt_block(&mut block);
        for i in 0..16 { block[i] ^= prev[i]; }
        prev = chunk.try_into().unwrap();
        out.extend_from_slice(&block);
    }
    // PKCS#7 padding: a wrong password almost always leaves bad padding
    let pad = *out.last().unwrap() as usize;
    if pad == 0 || pad > 16 || !out[out.len() - pad..].iter().all(|&b| b as usize == pad) { return Err(WRONG_PASSWORD.into()); }
    out.truncate(out.len() - pad);
    Ok(out)
}

/// PKCS#8 EncryptedPrivateKeyInfo (PBES2: PBKDF2 + AES-CBC) -> the plain PKCS#8 key.
pub fn decrypt_pkcs8(der: &[u8], password: &str) -> R<Vec<u8>> {
    let unsupported = || "this encrypted key uses a scheme Nova doesn't read (it reads PBES2 with PBKDF2 and AES-CBC, \
                          OpenSSL's default); convert it with: openssl pkcs8 -topk8 -v2 aes-256-cbc -in key.pem".to_string();
    let mut d = Der::new(der).seq()?;
    let mut alg = d.seq()?;
    if alg.expect(0x06)? != &OID_PBES2[2..] { return Err(unsupported()); }
    let mut params = alg.seq()?;
    let mut kdf = params.seq()?;
    if kdf.expect(0x06)? != &OID_PBKDF2[2..] { return Err(unsupported()); }
    let mut kp = kdf.seq()?;
    let salt = kp.expect(0x04)?.to_vec();
    let rounds = kp.int()?;
    if rounds.bits() > 24 { return Err("the encrypted key asks for too many PBKDF2 rounds".into()); }
    let rounds = rounds.l.first().copied().unwrap_or(0) as u32;
    let mut key_len = None;
    let mut prf: &[u8] = OID_HMAC_SHA1;            // the default when absent
    while !kp.done() {
        match kp.peek_tag() {
            Some(0x02) => key_len = Some(kp.int()?.l.first().copied().unwrap_or(0) as usize),
            Some(0x30) => { let mut p = kp.seq()?; prf = p.expect(0x06)?; }
            _ => { kp.any()?; }
        }
    }
    let mut enc = params.seq()?;
    let cipher = enc.expect(0x06)?;
    let iv = enc.expect(0x04)?.to_vec();
    let klen = if cipher == &OID_AES128_CBC[..] { 16 } else if cipher == &OID_AES192_CBC[..] { 24 }
               else if cipher == &OID_AES256_CBC[2..] { 32 } else { return Err(unsupported()) };
    if key_len.is_some_and(|k| k != klen) { return Err(unsupported()); }
    let pw = password.as_bytes();
    use crate::stdcrypto::{pbkdf2, Sha1};
    let key = if prf == OID_HMAC_SHA1 { pbkdf2::<Sha1>(pw, &salt, rounds, klen) }
              else if prf == &OID_HMAC_SHA256[2..] { pbkdf2::<Sha256>(pw, &salt, rounds, klen) }
              else if prf == OID_HMAC_SHA384 { pbkdf2::<Sha384>(pw, &salt, rounds, klen) }
              else if prf == OID_HMAC_SHA512 { pbkdf2::<Sha512>(pw, &salt, rounds, klen) }
              else { return Err(unsupported()) };
    aes_cbc_decrypt(&key, &iv, d.expect(0x04)?)
}

/// A plain PKCS#8 key -> EncryptedPrivateKeyInfo (PBKDF2-HMAC-SHA256, AES-256-CBC), as
/// `openssl pkcs8 -topk8 -v2 aes-256-cbc` writes it.
pub fn encrypt_pkcs8(pkcs8: &[u8], password: &str) -> Vec<u8> {
    let salt = random_bytes(16);
    let iv: [u8; 16] = random_bytes(16).try_into().unwrap();
    let k = crate::stdcrypto::pbkdf2::<Sha256>(password.as_bytes(), &salt, KEY_FILE_ROUNDS, 32);
    let params = der::seq(&[
        der::seq(&[OID_PBKDF2.to_vec(), der::seq(&[der::octets(&salt), der::int(&Big::from_u64(KEY_FILE_ROUNDS as u64)),
                                                    der::seq(&[OID_HMAC_SHA256.to_vec(), der::null()])])]),
        der::seq(&[OID_AES256_CBC.to_vec(), der::octets(&iv)]),
    ]);
    der::seq(&[der::seq(&[OID_PBES2.to_vec(), params]), der::octets(&aes256_cbc(&k, &iv, pkcs8))])
}

/// The older OpenSSL format: "Proc-Type: 4,ENCRYPTED" and "DEK-Info: AES-256-CBC,<iv>", with the
/// key derived by EVP_BytesToKey (MD5, one round, the IV's first 8 bytes as salt).
fn decrypt_legacy_pem(headers: &[(String, String)], body: &[u8], password: &str) -> R<Vec<u8>> {
    let info = headers.iter().find(|(k, _)| k == "DEK-Info").map(|(_, v)| v.as_str()).ok_or("the encrypted PEM key has no DEK-Info line")?;
    let (cipher, iv_hex) = info.split_once(',').ok_or("the PEM key's DEK-Info line is damaged")?;
    let klen = match cipher.trim() {
        "AES-128-CBC" => 16, "AES-192-CBC" => 24, "AES-256-CBC" => 32,
        other => return Err(format!("this PEM key is encrypted with {}, which Nova doesn't read; convert it with: \
                                     openssl pkey -in key.pem -aes256 -out key2.pem", other)),
    };
    let iv: Vec<u8> = (0..iv_hex.trim().len() / 2)
        .map(|i| u8::from_str_radix(iv_hex.trim().get(2 * i..2 * i + 2).unwrap_or("x"), 16))
        .collect::<Result<_, _>>().map_err(|_| "the PEM key's IV is damaged".to_string())?;
    if iv.len() != 16 { return Err("the PEM key's IV is damaged".into()); }
    use crate::stdcrypto::Md5;
    let mut key = Vec::new();
    let mut last: Vec<u8> = Vec::new();
    while key.len() < klen {
        let mut h = Md5::new();
        h.update(&last);
        h.update(password.as_bytes());
        h.update(&iv[..8]);
        last = h.finish();
        key.extend_from_slice(&last);
    }
    key.truncate(klen);
    aes_cbc_decrypt(&key, &iv, body)
}

/// Any private key in PEM, encrypted or not (`password` is needed only for encrypted ones).
pub fn parse_private_with(pem: &str, password: Option<&str>) -> R<AnyPriv> {
    let (label, headers, der) = pem_decode_full(pem)?;
    let encrypted = label == "ENCRYPTED PRIVATE KEY" || headers.iter().any(|(k, _)| k == "Proc-Type");
    if !encrypted { return parse_private(pem); }
    let pw = password.ok_or("this private key is encrypted: give its password")?;
    if label == "ENCRYPTED PRIVATE KEY" { return parse_pkcs8(&decrypt_pkcs8(&der, pw)?); }
    let plain = decrypt_legacy_pem(&headers, &der, pw)?;
    match label.as_str() {
        "RSA PRIVATE KEY" => Ok(AnyPriv::Rsa(RsaPriv::from_pkcs1(&plain).map_err(|_| WRONG_PASSWORD.to_string())?)),
        "EC PRIVATE KEY" => Ok(AnyPriv::Ec(EcPriv::from_sec1(&plain, None).map_err(|_| WRONG_PASSWORD.to_string())?)),
        _ => parse_pkcs8(&plain),
    }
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

    pub fn encrypt_oaep(&self, msg: &[u8]) -> R<Vec<u8>> { self.encrypt_oaep_with::<Sha256>(msg) }

    /// RSA-OAEP with the hash D for both the label hash and MGF1 (MySQL's logins use SHA-1).
    pub fn encrypt_oaep_with<D: Digest>(&self, msg: &[u8]) -> R<Vec<u8>> {
        let k = self.size();
        let h = D::OUT;
        if msg.len() + 2 * h + 2 > k { return Err(format!("the message is too long for this key: at most {} bytes", k.saturating_sub(2 * h + 2))); }
        let mut db = D::hash(b"");
        db.resize(k - msg.len() - h - 2, 0);    // lHash, then zeros, so that DB is k - h - 1 bytes
        db.push(1);
        db.extend_from_slice(msg);
        let seed = random_bytes(h);
        let masked_db: Vec<u8> = db.iter().zip(mgf1_with::<D>(&seed, db.len())).map(|(a, b)| a ^ b).collect();
        let masked_seed: Vec<u8> = seed.iter().zip(mgf1_with::<D>(&masked_db, h)).map(|(a, b)| a ^ b).collect();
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

// ---------------------------------------------------------------- NIST curves: P-256, P-384, P-521

/// The three NIST prime curves (all y^2 = x^3 - 3x + b). Each signs with its matching hash:
/// SHA-256, SHA-384 and SHA-512, as TLS, JWT (ES256/ES384/ES512) and OpenSSL do.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum CurveId { P256, P384, P521 }

impl CurveId {
    pub fn name(self) -> &'static str { match self { CurveId::P256 => "P-256", CurveId::P384 => "P-384", CurveId::P521 => "P-521" } }
    pub fn by_name(name: &str) -> Option<CurveId> {
        match name.to_ascii_uppercase().replace(['-', '_'], "").as_str() {
            "P256" | "SECP256R1" | "PRIME256V1" => Some(CurveId::P256),
            "P384" | "SECP384R1" => Some(CurveId::P384),
            "P521" | "SECP521R1" => Some(CurveId::P521),
            _ => None,
        }
    }
    fn oid(self) -> &'static [u8] { match self { CurveId::P256 => OID_P256, CurveId::P384 => OID_P384, CurveId::P521 => OID_P521 } }
    fn by_oid(content: &[u8]) -> Option<CurveId> {
        [CurveId::P256, CurveId::P384, CurveId::P521].into_iter().find(|c| &c.oid()[2..] == content)
    }
    /// The curve whose private scalar (or uncompressed point) has this many bytes.
    fn by_scalar_len(n: usize) -> Option<CurveId> { match n { 32 => Some(CurveId::P256), 48 => Some(CurveId::P384), 66 => Some(CurveId::P521), _ => None } }
    fn by_point_len(n: usize) -> Option<CurveId> { if n % 2 == 1 { Self::by_scalar_len((n - 1) / 2) } else { None } }
}

const OID_P384: &[u8] = &[0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22];
const OID_P521: &[u8] = &[0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x23];
const UNSUPPORTED_CURVE: &str = "this EC key's curve isn't supported (P-256, P-384 and P-521 are)";

#[derive(Clone, Copy)]
enum HashAlg { S256, S384, S512 }
impl HashAlg {
    fn len(self) -> usize { match self { HashAlg::S256 => 32, HashAlg::S384 => 48, HashAlg::S512 => 64 } }
    fn hash(self, m: &[u8]) -> Vec<u8> {
        match self { HashAlg::S256 => Sha256::hash(m), HashAlg::S384 => Sha384::hash(m), HashAlg::S512 => Sha512::hash(m) }
    }
    fn mac(self, key: &[u8], parts: &[&[u8]]) -> Vec<u8> {
        fn go<D: Digest>(key: &[u8], parts: &[&[u8]]) -> Vec<u8> {
            let mut h = Hmac::<D>::new(key);
            for p in parts { h.update(p); }
            h.finish()
        }
        match self { HashAlg::S256 => go::<Sha256>(key, parts), HashAlg::S384 => go::<Sha384>(key, parts), HashAlg::S512 => go::<Sha512>(key, parts) }
    }
}

pub struct Curve {
    pub id: CurveId,
    pub fp: Mont,
    pub n: Big,
    nm: Mont,                 // arithmetic modulo the group order, for signing
    b: Vec<u64>,
    g: (Vec<u64>, Vec<u64>),
    one: Vec<u64>,
    three: Vec<u64>,
    pub size: usize,          // bytes in a coordinate or a private scalar
    hash: HashAlg,
}

fn make_curve(id: CurveId, p: &str, b: &str, gx: &str, gy: &str, n: &str, hash: HashAlg) -> Curve {
    let p = Big::from_hex(p);
    let fp = Mont::new(&p);
    let n = Big::from_hex(n);
    let size = (p.bits() + 7) / 8;
    Curve {
        id, b: fp.to_m(&Big::from_hex(b)), g: (fp.to_m(&Big::from_hex(gx)), fp.to_m(&Big::from_hex(gy))),
        one: fp.to_m(&Big::one()), three: fp.to_m(&Big::from_u64(3)), nm: Mont::new(&n), n, fp, size, hash,
    }
}

pub fn curve(id: CurveId) -> &'static Curve {
    use std::sync::OnceLock;
    static C256: OnceLock<Curve> = OnceLock::new();
    static C384: OnceLock<Curve> = OnceLock::new();
    static C521: OnceLock<Curve> = OnceLock::new();
    match id {
        CurveId::P256 => C256.get_or_init(|| make_curve(id,
            "ffffffff00000001000000000000000000000000ffffffffffffffffffffffff",
            "5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b",
            "6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296",
            "4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5",
            "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551", HashAlg::S256)),
        CurveId::P384 => C384.get_or_init(|| make_curve(id,
            "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff",
            "b3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aef",
            "aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7",
            "3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f",
            "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973", HashAlg::S384)),
        CurveId::P521 => C521.get_or_init(|| make_curve(id,
            "01ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
            "0051953eb9618e1c9a1f929a21a0b68540eea2da725b99b315f3b8b489918ef109e156193951ec7e937b1652c0bd3bb1bf073573df883d2c34f1ef451fd46b503f00",
            "00c6858e06b70404e9cd9e3ecb662395b4429c648139053fb521f828af606b4d3dbaa14b5e77efe75928fe1dc127a2ffa8de3348b3c1856a429bf97e7e31c2e5bd66",
            "011839296a789a3bc0045c8a5fb42c7d1bd998f54449579b446817afbd17273e662c97ee72995ef42640c550b9013fad0761353c7086a272c24088be94769fd16650",
            "01fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386409", HashAlg::S512)),
    }
}

/// The P-256 curve (TLS key exchange uses it by name).
pub fn p256() -> &'static Curve { curve(CurveId::P256) }

/// A point in Jacobian coordinates (Montgomery form); z = 0 is the point at infinity.
#[derive(Clone)]
struct Jac { x: Vec<u64>, y: Vec<u64>, z: Vec<u64> }

impl Curve {
    fn limbs(&self) -> usize { self.fp.m.l.len() }
    fn m(&self, a: &[u64], b: &[u64]) -> Vec<u64> { self.fp.mul_l(a, b) }
    fn add_f(&self, a: &[u64], b: &[u64]) -> Vec<u64> {
        let p = &self.fp.m.l;
        let k = p.len();
        let mut r = vec![0u64; k];
        let mut c = 0u128;
        for i in 0..k { let s = a[i] as u128 + b[i] as u128 + c; r[i] = s as u64; c = s >> 64; }
        let mut d = vec![0u64; k];
        let mut borrow = 0u64;
        for i in 0..k {
            let (x1, b1) = r[i].overflowing_sub(p[i]);
            let (x2, b2) = x1.overflowing_sub(borrow);
            d[i] = x2;
            borrow = (b1 | b2) as u64;
        }
        let keep_r = (((c as u64) ^ 1) & borrow).wrapping_neg();     // r < p and no carry: keep r
        (0..k).map(|i| (r[i] & keep_r) | (d[i] & !keep_r)).collect()
    }
    fn sub_f(&self, a: &[u64], b: &[u64]) -> Vec<u64> {
        let p = &self.fp.m.l;
        let k = p.len();
        let mut r = vec![0u64; k];
        let mut borrow = 0u64;
        for i in 0..k {
            let (x1, b1) = a[i].overflowing_sub(b[i]);
            let (x2, b2) = x1.overflowing_sub(borrow);
            r[i] = x2;
            borrow = (b1 | b2) as u64;
        }
        let mask = borrow.wrapping_neg();       // went negative: add p back
        let mut c = 0u128;
        for i in 0..k { let s = r[i] as u128 + (p[i] & mask) as u128 + c; r[i] = s as u64; c = s >> 64; }
        r
    }
    fn is_zero_f(a: &[u64]) -> bool { a.iter().all(|&w| w == 0) }
    fn infinity(&self) -> Jac { Jac { x: self.one.clone(), y: self.one.clone(), z: vec![0; self.limbs()] } }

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
            return if Self::is_zero_f(&rr) { self.double(a) } else { self.infinity() };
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
    /// The scalar is first made exactly one bit longer than the group order (k + n or k + 2n,
    /// chosen without branching; both give the same point because n * P is the point at
    /// infinity). Without this, the leading zero bits of k would take less time, and the time
    /// of many signatures can reveal the nonces' sizes, enough to recover the key ("Minerva").
    fn mul(&self, k: &Big, px: &[u64], py: &[u64]) -> Jac {
        let nb = self.n.bits();
        let k1 = k.rem(&self.n).add(&self.n);
        let k2 = k1.add(&self.n);
        let use1 = (k1.bit(nb) as u64).wrapping_neg();
        let words = nb / 64 + 2;
        let kl: Vec<u64> = (0..words).map(|j| {
            let (a, b) = (k1.l.get(j).copied().unwrap_or(0), k2.l.get(j).copied().unwrap_or(0));
            (a & use1) | (b & !use1)
        }).collect();
        let bit = |i: usize| (kl[i / 64] >> (i % 64)) & 1;
        let p = Jac { x: px.to_vec(), y: py.to_vec(), z: self.one.clone() };
        let mut r = p.clone();                       // bit nb is always set
        let lim = self.limbs();
        for i in (0..nb).rev() {
            r = self.double(&r);
            let t = self.add(&r, &p);
            let mask = bit(i).wrapping_neg();
            let sel = |a: &Vec<u64>, b: &Vec<u64>| -> Vec<u64> { (0..lim).map(|j| (b[j] & mask) | (a[j] & !mask)).collect() };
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

    /// u1*G + u2*Q (for verification)
    fn double_mul(&self, u1: &Big, u2: &Big, qx: &Big, qy: &Big) -> Option<(Big, Big)> {
        let (gx, gy) = &self.g;
        let a = self.mul(u1, gx, gy);
        let b = self.mul(u2, &self.fp.to_m(qx), &self.fp.to_m(qy));
        self.affine(&self.add(&a, &b))
    }

    /// The hash as a number of the order's size (bits2int in RFC 6979).
    fn bits2int(&self, h: &[u8]) -> Big {
        let v = Big::from_be(h);
        let (hl, nb) = (h.len() * 8, self.n.bits());
        if hl > nb { v.shr(hl - nb) } else { v }
    }
}

#[derive(Clone)]
pub struct EcPub { pub curve: CurveId, pub x: Big, pub y: Big }
#[derive(Clone)]
pub struct EcPriv { pub d: Big, pub pub_: EcPub }

impl EcPub {
    pub fn from_point(curve_id: CurveId, b: &[u8]) -> R<EcPub> {
        let c = curve(curve_id);
        if b.len() != 1 + 2 * c.size || b[0] != 4 {
            return Err(format!("a {} public key is {} bytes starting with 04 (uncompressed)", curve_id.name(), 1 + 2 * c.size));
        }
        let (x, y) = (Big::from_be(&b[1..1 + c.size]), Big::from_be(&b[1 + c.size..]));
        if !c.on_curve(&x, &y) { return Err(format!("this isn't a point on the {} curve", curve_id.name())); }
        Ok(EcPub { curve: curve_id, x, y })
    }
    /// A point of any supported curve, told apart by its length (65, 97 or 133 bytes).
    pub fn from_point_any(b: &[u8]) -> R<EcPub> {
        let id = CurveId::by_point_len(b.len())
            .ok_or("an EC public key is 65, 97 or 133 bytes starting with 04 (P-256, P-384 or P-521, uncompressed)")?;
        Self::from_point(id, b)
    }
    pub fn point(&self) -> Vec<u8> {
        let size = curve(self.curve).size;
        let mut v = vec![4u8];
        v.extend(self.x.to_be(size));
        v.extend(self.y.to_be(size));
        v
    }
    pub fn to_spki(&self) -> Vec<u8> {
        der::seq(&[der::seq(&[OID_EC.to_vec(), self.curve.oid().to_vec()]), der::bits(&self.point())])
    }

    pub fn verify_rs(&self, msg: &[u8], r: &Big, s: &Big) -> bool {
        let c = curve(self.curve);
        if r.is_zero() || s.is_zero() || r.cmp(&c.n) != Ordering::Less || s.cmp(&c.n) != Ordering::Less { return false; }
        let z = c.bits2int(&c.hash.hash(msg)).rem(&c.n);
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
        let n = curve(self.curve).size;
        sig.len() == 2 * n && self.verify_rs(msg, &Big::from_be(&sig[..n]), &Big::from_be(&sig[n..]))
    }
}

impl EcPriv {
    pub fn from_scalar(curve_id: CurveId, b: &[u8]) -> R<EcPriv> {
        let c = curve(curve_id);
        let d = Big::from_be(b);
        if b.len() != c.size || d.is_zero() || d.cmp(&c.n) != Ordering::Less {
            return Err(format!("a {} private key is a {}-byte number below the curve order", curve_id.name(), c.size));
        }
        let (x, y) = c.base_mul(&d).ok_or("bad EC private key")?;
        Ok(EcPriv { d, pub_: EcPub { curve: curve_id, x, y } })
    }
    /// A private scalar of any supported curve, told apart by its length (32, 48 or 66 bytes).
    pub fn from_scalar_any(b: &[u8]) -> R<EcPriv> {
        let id = CurveId::by_scalar_len(b.len()).ok_or("an EC private key is 32, 48 or 66 bytes (P-256, P-384 or P-521)")?;
        Self::from_scalar(id, b)
    }
    pub fn generate(curve_id: CurveId) -> EcPriv {
        let c = curve(curve_id);
        loop {
            let d = Big::random_below(&c.n);
            if !d.is_zero() { return EcPriv::from_scalar(curve_id, &d.to_be(c.size)).unwrap(); }
        }
    }
    pub fn curve(&self) -> CurveId { self.pub_.curve }

    /// RFC 6979: the nonce comes from the key and the message (no random number can leak the key).
    fn nonce(&self, h1: &[u8]) -> Big {
        let c = curve(self.curve());
        let nb = c.n.bits();
        let rlen = (nb + 7) / 8;
        let x = self.d.to_be(rlen);
        let h = c.bits2int(h1).rem(&c.n).to_be(rlen);
        let hl = c.hash.len();
        let mut v = vec![1u8; hl];
        let mut k = vec![0u8; hl];
        for sep in [0u8, 1u8] {
            k = c.hash.mac(&k, &[&v, &[sep], &x, &h]);
            v = c.hash.mac(&k, &[&v]);
        }
        loop {
            let mut t = Vec::with_capacity(rlen + hl);
            while t.len() * 8 < nb {
                v = c.hash.mac(&k, &[&v]);
                t.extend_from_slice(&v);
            }
            let cand = c.bits2int(&t);
            if !cand.is_zero() && cand.cmp(&c.n) == Ordering::Less { return cand; }
            k = c.hash.mac(&k, &[&v, &[0]]);
            v = c.hash.mac(&k, &[&v]);
        }
    }

    pub fn sign_rs(&self, msg: &[u8]) -> (Big, Big) {
        let c = curve(self.curve());
        let h1 = c.hash.hash(msg);
        let z = c.bits2int(&h1).rem(&c.n);
        let k = self.nonce(&h1);
        let (x1, _) = c.base_mul(&k).expect("bad nonce");
        let r = x1.rem(&c.n);
        let kinv = k.mod_pow_secret(&c.n.sub(&Big::from_u64(2)), &c.n);
        // s = k^-1 (z + r d) mod n, with Montgomery arithmetic so the time doesn't depend on d or k
        let mn = &c.nm;
        let rd = mn.from_m(&mn.mul_l(&mn.to_m(&r), &mn.to_m(&self.d)));
        let sum = z.mod_add(&rd, &c.n);
        let s = mn.from_m(&mn.mul_l(&mn.to_m(&kinv), &mn.to_m(&sum)));
        // a fault during signing could leak the key: check the signature before releasing it
        assert!(self.pub_.verify_rs(msg, &r, &s), "ECDSA signing failed its check");
        (r, s)
    }
    pub fn sign_der(&self, msg: &[u8]) -> Vec<u8> { let (r, s) = self.sign_rs(msg); der::seq(&[der::int(&r), der::int(&s)]) }
    pub fn sign_raw(&self, msg: &[u8]) -> Vec<u8> {
        let n = curve(self.curve()).size;
        let (r, s) = self.sign_rs(msg);
        let mut v = r.to_be(n);
        v.extend(s.to_be(n));
        v
    }

    pub fn shared_secret(&self, peer: &EcPub) -> R<Vec<u8>> {
        if peer.curve != self.curve() {
            return Err(format!("ECDH needs two keys on the same curve ({} and {})", self.curve().name(), peer.curve.name()));
        }
        let c = curve(self.curve());
        let (x, _) = c.point_mul(&self.d, &peer.x, &peer.y).ok_or("ECDH failed")?;
        Ok(x.to_be(c.size))
    }

    pub fn to_sec1(&self, with_params: bool) -> Vec<u8> {
        let mut parts = vec![der::small(1), der::octets(&self.d.to_be(curve(self.curve()).size))];
        if with_params { parts.push(der::tlv(0xa0, self.curve().oid())); }
        parts.push(der::tlv(0xa1, &der::bits(&self.pub_.point())));
        der::seq(&parts)
    }
    pub fn to_pkcs8(&self) -> Vec<u8> {
        der::seq(&[der::small(0), der::seq(&[OID_EC.to_vec(), self.curve().oid().to_vec()]), der::octets(&self.to_sec1(false))])
    }
    /// SEC1 "EC PRIVATE KEY"; the curve comes from its parameters, or `hint` (from PKCS#8).
    pub fn from_sec1(b: &[u8], hint: Option<CurveId>) -> R<EcPriv> {
        let mut d = Der::new(b).seq()?;
        let _v = d.int()?;
        let scalar = d.expect(0x04)?;
        let mut id = hint;
        let mut embedded: Option<&[u8]> = None;
        while !d.done() {
            let (tag, content) = d.any()?;
            if tag == 0xa0 {
                let named = Der::new(content).expect(0x06)?;
                id = Some(CurveId::by_oid(named).ok_or(UNSUPPORTED_CURVE)?);
            } else if tag == 0xa1 {
                embedded = Some(Der::new(content).bits()?);
            }
        }
        let id = match id { Some(i) => i, None => CurveId::by_scalar_len(scalar.len()).ok_or(UNSUPPORTED_CURVE)? };
        let size = curve(id).size;
        if scalar.len() > size { return Err("the EC private key is damaged (too long)".into()); }
        let mut padded = vec![0u8; size - scalar.len()];
        padded.extend_from_slice(scalar);
        let key = EcPriv::from_scalar(id, &padded)?;
        // the file may also hold the public key: it must be the one the private key gives
        if let Some(p) = embedded {
            if p != key.pub_.point().as_slice() { return Err("the EC private key is damaged (its public key doesn't match)".into()); }
        }
        Ok(key)
    }
}

/// Any supported private key, from PEM or DER.
pub enum AnyPriv { Rsa(RsaPriv), Ec(EcPriv) }
pub enum AnyPub { Rsa(RsaPub), Ec(EcPub) }

pub fn parse_private(pem: &str) -> R<AnyPriv> {
    let (label, der) = pem_decode(pem)?;
    match label.as_str() {
        "RSA PRIVATE KEY" => Ok(AnyPriv::Rsa(RsaPriv::from_pkcs1(&der)?)),
        "EC PRIVATE KEY" => Ok(AnyPriv::Ec(EcPriv::from_sec1(&der, None)?)),
        "PRIVATE KEY" => parse_pkcs8(&der),
        "ENCRYPTED PRIVATE KEY" => Err("this private key is encrypted: give its password".into()),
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
        let id = CurveId::by_oid(alg.expect(0x06)?).ok_or(UNSUPPORTED_CURVE)?;
        return Ok(AnyPriv::Ec(EcPriv::from_sec1(key, Some(id))?));
    }
    Err("this private key type isn't supported (RSA and EC keys on P-256, P-384 and P-521 are)".into())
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
        let id = CurveId::by_oid(alg.expect(0x06)?).ok_or(UNSUPPORTED_CURVE)?;
        return Ok(AnyPub::Ec(EcPub::from_point(id, key)?));
    }
    Err("this public key type isn't supported (RSA and EC keys on P-256, P-384 and P-521 are)".into())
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

fn private_pem(pkcs8: &[u8], password: Option<Str>) -> String {
    match password {
        Some(p) => pem_encode("ENCRYPTED PRIVATE KEY", &encrypt_pkcs8(pkcs8, p.as_str())),
        None => pem_encode("PRIVATE KEY", pkcs8),
    }
}
#[derive(Clone)]
pub struct NEcdsaPublicKey(EcPub);

impl crate::Show for NRsaPrivateKey { fn show(&self) -> String { format!("RsaPrivateKey({} bits)", self.0.n.bits()) } }
impl crate::Show for NRsaPublicKey { fn show(&self) -> String { format!("RsaPublicKey({} bits)", self.0.n.bits()) } }
impl crate::Show for NEcdsaPrivateKey { fn show(&self) -> String { format!("EcdsaPrivateKey({})", self.0.curve().name()) } }
impl crate::Show for NEcdsaPublicKey { fn show(&self) -> String { format!("EcdsaPublicKey({}, {})", self.0.curve.name(), self.0.point()[1..9].iter().map(|b| format!("{:02x}", b)).collect::<String>()) } }

impl NRsaPrivateKey {
    pub fn generate(bits: i64) -> NRsaPrivateKey {
        NRsaPrivateKey(std::sync::Arc::new(RsaPriv::generate(bits.max(0) as usize).unwrap_or_else(|e| panic!("{}", e))))
    }
    pub fn fromPem(pem: Str, password: Option<Str>) -> Result<NRsaPrivateKey, Str> {
        match parse_private_with(pem.as_str(), password.as_ref().map(|p| p.as_str())).map_err(s)? {
            AnyPriv::Rsa(k) => Ok(NRsaPrivateKey(std::sync::Arc::new(k))),
            AnyPriv::Ec(_) => Err(s("this is an EC key; use EcdsaPrivateKey.fromPem")),
        }
    }
    pub fn bits(&self) -> i64 { self.0.n.bits() as i64 }
    pub fn publicKey(&self) -> NRsaPublicKey { NRsaPublicKey(self.0.public()) }
    pub fn signPkcs1(&self, message: &Vec<u8>) -> Vec<u8> { self.0.sign_pkcs1(message) }
    pub fn signPss(&self, message: &Vec<u8>) -> Vec<u8> { self.0.sign_pss(message) }
    pub fn decrypt(&self, encrypted: &Vec<u8>) -> Result<Vec<u8>, Str> { self.0.decrypt_oaep(encrypted).map_err(s) }
    /// PKCS#8 PEM; with a password, encrypted (PBKDF2-HMAC-SHA256 and AES-256-CBC).
    pub fn toPem(&self, password: Option<Str>) -> Str { s(private_pem(&self.0.to_pkcs8(), password)) }
}

impl NRsaPublicKey {
    pub fn fromPem(pem: Str) -> Result<NRsaPublicKey, Str> {
        match parse_public(pem.as_str()).map_err(s)? {
            AnyPub::Rsa(k) => Ok(NRsaPublicKey(k)),
            AnyPub::Ec(_) => Err(s("this is an EC key; use EcdsaPublicKey.fromPem")),
        }
    }
    pub fn bits(&self) -> i64 { self.0.n.bits() as i64 }
    pub fn verifyPkcs1(&self, message: &Vec<u8>, signature: &Vec<u8>) -> bool { self.0.verify_pkcs1(message, signature) }
    pub fn verifyPss(&self, message: &Vec<u8>, signature: &Vec<u8>) -> bool { self.0.verify_pss(message, signature) }
    pub fn encrypt(&self, plaintext: &Vec<u8>) -> Result<Vec<u8>, Str> { self.0.encrypt_oaep(plaintext).map_err(s) }
    pub fn toPem(&self) -> Str { s(pem_encode("PUBLIC KEY", &self.0.to_spki())) }
}

impl NEcdsaPrivateKey {
    pub fn generate(curve: Str) -> NEcdsaPrivateKey {
        let id = CurveId::by_name(curve.as_str())
            .unwrap_or_else(|| panic!("unknown curve '{}' (use \"P-256\", \"P-384\" or \"P-521\")", curve.as_str()));
        NEcdsaPrivateKey(EcPriv::generate(id))
    }
    pub fn curve(&self) -> Str { s(self.0.curve().name()) }
    pub fn fromPem(pem: Str, password: Option<Str>) -> Result<NEcdsaPrivateKey, Str> {
        match parse_private_with(pem.as_str(), password.as_ref().map(|p| p.as_str())).map_err(s)? {
            AnyPriv::Ec(k) => Ok(NEcdsaPrivateKey(k)),
            AnyPriv::Rsa(_) => Err(s("this is an RSA key; use RsaPrivateKey.fromPem")),
        }
    }
    pub fn fromBytes(bytes: &Vec<u8>) -> Result<NEcdsaPrivateKey, Str> { EcPriv::from_scalar_any(bytes).map(NEcdsaPrivateKey).map_err(s) }
    pub fn publicKey(&self) -> NEcdsaPublicKey { NEcdsaPublicKey(self.0.pub_.clone()) }
    pub fn sign(&self, message: &Vec<u8>) -> Vec<u8> { self.0.sign_der(message) }
    pub fn signRaw(&self, message: &Vec<u8>) -> Vec<u8> { self.0.sign_raw(message) }
    pub fn sharedSecret(&self, peer: &NEcdsaPublicKey) -> Vec<u8> { self.0.shared_secret(&peer.0).unwrap_or_else(|e| panic!("{}", e)) }
    pub fn toBytes(&self) -> Vec<u8> { self.0.d.to_be(curve(self.0.curve()).size) }
    /// PKCS#8 PEM; with a password, encrypted (PBKDF2-HMAC-SHA256 and AES-256-CBC).
    pub fn toPem(&self, password: Option<Str>) -> Str { s(private_pem(&self.0.to_pkcs8(), password)) }
}

impl NEcdsaPublicKey {
    pub fn fromPem(pem: Str) -> Result<NEcdsaPublicKey, Str> {
        match parse_public(pem.as_str()).map_err(s)? {
            AnyPub::Ec(k) => Ok(NEcdsaPublicKey(k)),
            AnyPub::Rsa(_) => Err(s("this is an RSA key; use RsaPublicKey.fromPem")),
        }
    }
    pub fn fromBytes(bytes: &Vec<u8>) -> Result<NEcdsaPublicKey, Str> { EcPub::from_point_any(bytes).map(NEcdsaPublicKey).map_err(s) }
    pub fn curve(&self) -> Str { s(self.0.curve.name()) }
    pub fn verify(&self, message: &Vec<u8>, signature: &Vec<u8>) -> bool { self.0.verify_der(message, signature) }
    pub fn verifyRaw(&self, message: &Vec<u8>, signature: &Vec<u8>) -> bool { self.0.verify_raw(message, signature) }
    pub fn toBytes(&self) -> Vec<u8> { self.0.point() }
    pub fn toPem(&self) -> Str { s(pem_encode("PUBLIC KEY", &self.0.to_spki())) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn curve_constants() {
        // each base point is on its curve and has the stated order: n * G is the point at infinity
        for id in [CurveId::P256, CurveId::P384, CurveId::P521] {
            let c = curve(id);
            let (gx, gy) = (c.fp.from_m(&c.g.0), c.fp.from_m(&c.g.1));
            assert!(c.on_curve(&gx, &gy), "{:?}: G is not on the curve", id);
            let (gx_m, gy_m) = (c.g.0.clone(), c.g.1.clone());
            let nm1 = c.n.sub(&Big::one());
            // (n - 1) * G = -G: same x, y = p - y
            let (x, y) = c.affine(&c.mul(&nm1, &gx_m, &gy_m)).expect("(n-1)G is infinity");
            assert_eq!(x, gx, "{:?}", id);
            assert_eq!(y, c.fp.m.sub(&gy), "{:?}", id);
            // sign and verify round trip, raw and DER
            let k = EcPriv::generate(id);
            assert!(k.pub_.verify_der(b"msg", &k.sign_der(b"msg")));
            assert!(k.pub_.verify_raw(b"msg", &k.sign_raw(b"msg")));
            assert!(!k.pub_.verify_raw(b"msh", &k.sign_raw(b"msg")));
            let back = EcPriv::from_sec1(&k.to_sec1(true), None).unwrap();
            assert_eq!(back.d, k.d);
        }
    }

    #[test]
    fn rfc6979_p256_sha256() {
        let k = EcPriv::from_scalar(CurveId::P256, &Big::from_hex("C9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721").to_be(32)).unwrap();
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
        let a = EcPriv::generate(CurveId::P256);
        let b = EcPriv::generate(CurveId::P256);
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
