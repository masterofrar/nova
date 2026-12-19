//! Curve25519: X25519 key agreement (RFC 7748) and Ed25519 signatures (RFC 8032).
//! Field arithmetic uses five 51-bit limbs; every operation on secrets runs in constant time
//! (no branches or table lookups that depend on secret data).
use crate::stdcrypto::{Digest, Sha512};

#[derive(Clone, Copy)]
struct Fe([u64; 5]);

const MASK51: u64 = (1 << 51) - 1;

impl Fe {
    const ZERO: Fe = Fe([0; 5]);
    const ONE: Fe = Fe([1, 0, 0, 0, 0]);

    fn from_bytes(b: &[u8; 32]) -> Fe {
        let w = |i: usize| u64::from_le_bytes(b[i..i + 8].try_into().unwrap());
        Fe([
            w(0) & MASK51,
            (w(6) >> 3) & MASK51,
            (w(12) >> 6) & MASK51,
            (w(19) >> 1) & MASK51,
            (w(24) >> 12) & MASK51,
        ])
    }

    fn small(n: u64) -> Fe { Fe([n, 0, 0, 0, 0]) }

    fn carry(mut self) -> Fe {
        let h = &mut self.0;
        let c = h[0] >> 51; h[0] &= MASK51; h[1] += c;
        let c = h[1] >> 51; h[1] &= MASK51; h[2] += c;
        let c = h[2] >> 51; h[2] &= MASK51; h[3] += c;
        let c = h[3] >> 51; h[3] &= MASK51; h[4] += c;
        let c = h[4] >> 51; h[4] &= MASK51; h[0] += c * 19;
        let c = h[0] >> 51; h[0] &= MASK51; h[1] += c;
        self
    }

    fn to_bytes(&self) -> [u8; 32] {
        let mut h = self.carry().0;
        // subtract p if h >= p
        let mut q = (h[0] + 19) >> 51;
        q = (h[1] + q) >> 51;
        q = (h[2] + q) >> 51;
        q = (h[3] + q) >> 51;
        q = (h[4] + q) >> 51;
        h[0] += 19 * q;
        let c = h[0] >> 51; h[0] &= MASK51; h[1] += c;
        let c = h[1] >> 51; h[1] &= MASK51; h[2] += c;
        let c = h[2] >> 51; h[2] &= MASK51; h[3] += c;
        let c = h[3] >> 51; h[3] &= MASK51; h[4] += c;
        h[4] &= MASK51;
        let w0 = h[0] | (h[1] << 51);
        let w1 = (h[1] >> 13) | (h[2] << 38);
        let w2 = (h[2] >> 26) | (h[3] << 25);
        let w3 = (h[3] >> 39) | (h[4] << 12);
        let mut out = [0u8; 32];
        for (i, w) in [w0, w1, w2, w3].iter().enumerate() { out[8 * i..8 * i + 8].copy_from_slice(&w.to_le_bytes()); }
        out
    }

    fn add(&self, b: &Fe) -> Fe {
        let mut r = [0u64; 5];
        for i in 0..5 { r[i] = self.0[i] + b.0[i]; }
        Fe(r).carry()
    }

    fn sub(&self, b: &Fe) -> Fe {
        // add 4p first so nothing underflows (inputs are carried: limbs < 2^52)
        const FOUR_P: [u64; 5] = [0xFFFFFFFFFFFDA * 2, 0xFFFFFFFFFFFFE * 2, 0xFFFFFFFFFFFFE * 2, 0xFFFFFFFFFFFFE * 2, 0xFFFFFFFFFFFFE * 2];
        let mut r = [0u64; 5];
        for i in 0..5 { r[i] = self.0[i] + FOUR_P[i] - b.0[i]; }
        Fe(r).carry()
    }

    fn neg(&self) -> Fe { Fe::ZERO.sub(self) }

    fn mul(&self, b: &Fe) -> Fe {
        let a = self.0.map(|x| x as u128);
        let b = b.0.map(|x| x as u128);
        let (b1, b2, b3, b4) = (b[1] * 19, b[2] * 19, b[3] * 19, b[4] * 19);
        let c0 = a[0] * b[0] + a[1] * b4 + a[2] * b3 + a[3] * b2 + a[4] * b1;
        let mut c1 = a[0] * b[1] + a[1] * b[0] + a[2] * b4 + a[3] * b3 + a[4] * b2;
        let mut c2 = a[0] * b[2] + a[1] * b[1] + a[2] * b[0] + a[3] * b4 + a[4] * b3;
        let mut c3 = a[0] * b[3] + a[1] * b[2] + a[2] * b[1] + a[3] * b[0] + a[4] * b4;
        let mut c4 = a[0] * b[4] + a[1] * b[3] + a[2] * b[2] + a[3] * b[1] + a[4] * b[0];
        let m = MASK51 as u128;
        c1 += c0 >> 51;
        c2 += c1 >> 51;
        c3 += c2 >> 51;
        c4 += c3 >> 51;
        let mut r0 = (c0 & m) as u64 + (c4 >> 51) as u64 * 19;
        let mut r1 = (c1 & m) as u64;
        r1 += r0 >> 51;
        r0 &= MASK51;
        Fe([r0, r1, (c2 & m) as u64, (c3 & m) as u64, (c4 & m) as u64])
    }

    fn sq(&self) -> Fe { self.mul(self) }

    fn sq_n(&self, n: u32) -> Fe { let mut r = *self; for _ in 0..n { r = r.sq(); } r }

    fn mul_small(&self, n: u64) -> Fe {
        let mut r = [0u128; 5];
        for i in 0..5 { r[i] = self.0[i] as u128 * n as u128; }
        let m = MASK51 as u128;
        r[1] += r[0] >> 51; r[0] &= m;
        r[2] += r[1] >> 51; r[1] &= m;
        r[3] += r[2] >> 51; r[2] &= m;
        r[4] += r[3] >> 51; r[3] &= m;
        r[0] += (r[4] >> 51) * 19; r[4] &= m;
        Fe(r.map(|x| x as u64)).carry()
    }

    /// (z^(2^250 - 1), z^11)
    fn pow22501(&self) -> (Fe, Fe) {
        let z2 = self.sq();
        let z9 = self.mul(&z2.sq_n(2));
        let z11 = z9.mul(&z2);
        let z5_0 = z9.mul(&z11.sq());
        let z10_0 = z5_0.sq_n(5).mul(&z5_0);
        let z20_0 = z10_0.sq_n(10).mul(&z10_0);
        let z40_0 = z20_0.sq_n(20).mul(&z20_0);
        let z50_0 = z40_0.sq_n(10).mul(&z10_0);
        let z100_0 = z50_0.sq_n(50).mul(&z50_0);
        let z200_0 = z100_0.sq_n(100).mul(&z100_0);
        let z250_0 = z200_0.sq_n(50).mul(&z50_0);
        (z250_0, z11)
    }

    /// 1/z (z^(p-2))
    fn invert(&self) -> Fe { let (t, z11) = self.pow22501(); t.sq_n(5).mul(&z11) }

    /// z^((p-5)/8)
    fn pow_p58(&self) -> Fe { let (t, _) = self.pow22501(); t.sq_n(2).mul(self) }

    fn is_negative(&self) -> u8 { self.to_bytes()[0] & 1 }
    fn is_zero(&self) -> bool { self.to_bytes() == [0u8; 32] }
    fn eq(&self, o: &Fe) -> bool { self.to_bytes() == o.to_bytes() }

    /// Swap a and b when swap == 1, without branching.
    fn cswap(a: &mut Fe, b: &mut Fe, swap: u64) {
        let m = 0u64.wrapping_sub(swap);
        for i in 0..5 {
            let t = m & (a.0[i] ^ b.0[i]);
            a.0[i] ^= t;
            b.0[i] ^= t;
        }
    }
}

// ---------------------------------------------------------------- X25519

pub fn x25519(scalar: &[u8; 32], point: &[u8; 32]) -> [u8; 32] {
    let mut k = *scalar;
    k[0] &= 248;
    k[31] &= 127;
    k[31] |= 64;
    let x1 = Fe::from_bytes(point);
    let (mut x2, mut z2, mut x3, mut z3) = (Fe::ONE, Fe::ZERO, x1, Fe::ONE);
    let mut swap = 0u64;
    for t in (0..255).rev() {
        let bit = ((k[t >> 3] >> (t & 7)) & 1) as u64;
        swap ^= bit;
        Fe::cswap(&mut x2, &mut x3, swap);
        Fe::cswap(&mut z2, &mut z3, swap);
        swap = bit;
        let a = x2.add(&z2);
        let aa = a.sq();
        let b = x2.sub(&z2);
        let bb = b.sq();
        let e = aa.sub(&bb);
        let c = x3.add(&z3);
        let d = x3.sub(&z3);
        let da = d.mul(&a);
        let cb = c.mul(&b);
        x3 = da.add(&cb).sq();
        z3 = x1.mul(&da.sub(&cb).sq());
        x2 = aa.mul(&bb);
        z2 = e.mul(&aa.add(&e.mul_small(121665)));
    }
    Fe::cswap(&mut x2, &mut x3, swap);
    Fe::cswap(&mut z2, &mut z3, swap);
    x2.mul(&z2.invert()).to_bytes()
}

pub fn x25519_base(scalar: &[u8; 32]) -> [u8; 32] {
    let mut nine = [0u8; 32];
    nine[0] = 9;
    x25519(scalar, &nine)
}

// ---------------------------------------------------------------- Ed25519

#[derive(Clone, Copy)]
struct Point { x: Fe, y: Fe, z: Fe, t: Fe }

struct Consts { d: Fe, d2: Fe, sqrtm1: Fe, base: Point }

fn pow_le(base: &Fe, exp: &[u8; 32]) -> Fe {
    // only used on public constants
    let mut r = Fe::ONE;
    for i in (0..256).rev() {
        r = r.sq();
        if (exp[i >> 3] >> (i & 7)) & 1 == 1 { r = r.mul(base); }
    }
    r
}

fn consts() -> &'static Consts {
    static C: std::sync::OnceLock<Consts> = std::sync::OnceLock::new();
    C.get_or_init(|| {
        let d = Fe::small(121665).neg().mul(&Fe::small(121666).invert());
        // sqrt(-1) = 2^((p-1)/4), (p-1)/4 = 2^253 - 5
        let mut e = [0xffu8; 32];
        e[0] = 0xfb;
        e[31] = 0x1f;
        let sqrtm1 = pow_le(&Fe::small(2), &e);
        let partial = Consts { d, d2: d.add(&d), sqrtm1, base: Point::identity() };
        // the base point: y = 4/5, x positive
        let y = Fe::small(4).mul(&Fe::small(5).invert());
        let base = decompress_with(&partial, &y.to_bytes()).expect("Ed25519 base point");
        Consts { base, ..partial }
    })
}

fn decompress_with(c: &Consts, b: &[u8; 32]) -> Option<Point> {
    let sign = b[31] >> 7;
    let mut yb = *b;
    yb[31] &= 0x7f;
    let y = Fe::from_bytes(&yb);
    if y.to_bytes() != yb { return None; }     // y >= p isn't a valid encoding
    let yy = y.sq();
    let u = yy.sub(&Fe::ONE);
    let v = c.d.mul(&yy).add(&Fe::ONE);
    let v3 = v.sq().mul(&v);
    let v7 = v3.sq().mul(&v);
    let mut x = u.mul(&v3).mul(&u.mul(&v7).pow_p58());
    let vxx = v.mul(&x.sq());
    if !vxx.eq(&u) {
        if vxx.eq(&u.neg()) { x = x.mul(&c.sqrtm1); } else { return None; }
    }
    if x.is_zero() && sign == 1 { return None; }
    if x.is_negative() != sign { x = x.neg(); }
    Some(Point { x, y, z: Fe::ONE, t: x.mul(&y) })
}

impl Point {
    fn identity() -> Point { Point { x: Fe::ZERO, y: Fe::ONE, z: Fe::ONE, t: Fe::ZERO } }

    fn add(&self, q: &Point) -> Point {
        let c = consts();
        let a = self.y.sub(&self.x).mul(&q.y.sub(&q.x));
        let b = self.y.add(&self.x).mul(&q.y.add(&q.x));
        let cc = self.t.mul(&c.d2).mul(&q.t);
        let d = self.z.add(&self.z).mul(&q.z);
        let (e, f, g, h) = (b.sub(&a), d.sub(&cc), d.add(&cc), b.add(&a));
        Point { x: e.mul(&f), y: g.mul(&h), z: f.mul(&g), t: e.mul(&h) }
    }

    fn cswap(p: &mut Point, q: &mut Point, swap: u64) {
        Fe::cswap(&mut p.x, &mut q.x, swap);
        Fe::cswap(&mut p.y, &mut q.y, swap);
        Fe::cswap(&mut p.z, &mut q.z, swap);
        Fe::cswap(&mut p.t, &mut q.t, swap);
    }

    /// [k]P with a ladder: the same operations whatever the bits of k are.
    fn mul(&self, k: &[u8; 32]) -> Point {
        let (mut r0, mut r1) = (Point::identity(), *self);
        for i in (0..256).rev() {
            let bit = ((k[i >> 3] >> (i & 7)) & 1) as u64;
            Point::cswap(&mut r0, &mut r1, bit);
            r1 = r0.add(&r1);
            r0 = r0.add(&r0);
            Point::cswap(&mut r0, &mut r1, bit);
        }
        r0
    }

    fn encode(&self) -> [u8; 32] {
        let zi = self.z.invert();
        let x = self.x.mul(&zi);
        let mut out = self.y.mul(&zi).to_bytes();
        out[31] ^= x.is_negative() << 7;
        out
    }
}

// ---- scalars mod L = 2^252 + 27742317777372353535851937790883648493

const L: [u64; 4] = [0x5812631a5cf5d3ed, 0x14def9dea2f79cd6, 0, 0x1000000000000000];

/// A little-endian number of any length, reduced mod L (bit by bit, constant time).
fn reduce(bytes: &[u8]) -> [u8; 32] {
    let mut acc = [0u64; 4];
    for i in (0..bytes.len() * 8).rev() {
        let bit = ((bytes[i >> 3] >> (i & 7)) & 1) as u64;
        // acc = 2*acc + bit  (acc < L < 2^253, so this fits)
        let mut carry = bit;
        for limb in acc.iter_mut() {
            let n = (*limb << 1) | carry;
            carry = *limb >> 63;
            *limb = n;
        }
        // subtract L if acc >= L
        let mut t = [0u64; 4];
        let mut borrow = 0u64;
        for j in 0..4 {
            let (d1, b1) = acc[j].overflowing_sub(L[j]);
            let (d2, b2) = d1.overflowing_sub(borrow);
            t[j] = d2;
            borrow = (b1 | b2) as u64;
        }
        let keep = 0u64.wrapping_sub(borrow);     // borrow: acc < L, keep acc
        for j in 0..4 { acc[j] = (acc[j] & keep) | (t[j] & !keep); }
    }
    let mut out = [0u8; 32];
    for j in 0..4 { out[8 * j..8 * j + 8].copy_from_slice(&acc[j].to_le_bytes()); }
    out
}

fn mul_add_mod_l(a: &[u8; 32], b: &[u8; 32], c: &[u8; 32]) -> [u8; 32] {
    let la = |x: &[u8; 32]| -> [u64; 4] { std::array::from_fn(|i| u64::from_le_bytes(x[8 * i..8 * i + 8].try_into().unwrap())) };
    let (a, b, c) = (la(a), la(b), la(c));
    let mut p = [0u128; 9];
    for i in 0..4 {
        let mut carry = 0u128;
        for j in 0..4 {
            let v = p[i + j] + a[i] as u128 * b[j] as u128 + carry;
            p[i + j] = v & 0xffff_ffff_ffff_ffff;
            carry = v >> 64;
        }
        p[i + 4] += carry;
    }
    let mut carry = 0u128;
    for i in 0..9 {
        let v = p[i] + if i < 4 { c[i] as u128 } else { 0 } + carry;
        p[i] = v & 0xffff_ffff_ffff_ffff;
        carry = v >> 64;
    }
    let bytes: Vec<u8> = p.iter().flat_map(|x| (*x as u64).to_le_bytes()).collect();
    reduce(&bytes)
}

fn less_than_l(s: &[u8; 32]) -> bool {
    for j in (0..4).rev() {
        let v = u64::from_le_bytes(s[8 * j..8 * j + 8].try_into().unwrap());
        if v != L[j] { return v < L[j]; }
    }
    false
}

/// (secret scalar a, prefix, public key) from a 32-byte seed
fn expand(seed: &[u8; 32]) -> ([u8; 32], [u8; 32], [u8; 32]) {
    let h = Sha512::hash(seed);
    let mut a: [u8; 32] = h[..32].try_into().unwrap();
    a[0] &= 248;
    a[31] &= 127;
    a[31] |= 64;
    let prefix: [u8; 32] = h[32..].try_into().unwrap();
    let public = consts().base.mul(&a).encode();
    (a, prefix, public)
}

pub fn ed25519_public(seed: &[u8; 32]) -> [u8; 32] { expand(seed).2 }

pub fn ed25519_sign(seed: &[u8; 32], msg: &[u8]) -> [u8; 64] {
    let (a, prefix, public) = expand(seed);
    let mut h = Sha512::new();
    h.update(&prefix);
    h.update(msg);
    let r = reduce(&h.finish());
    let big_r = consts().base.mul(&r).encode();
    let mut h = Sha512::new();
    h.update(&big_r);
    h.update(&public);
    h.update(msg);
    let k = reduce(&h.finish());
    let s = mul_add_mod_l(&k, &a, &r);
    let mut sig = [0u8; 64];
    sig[..32].copy_from_slice(&big_r);
    sig[32..].copy_from_slice(&s);
    sig
}

pub fn ed25519_verify(public: &[u8; 32], msg: &[u8], sig: &[u8; 64]) -> bool {
    let c = consts();
    let Some(a) = decompress_with(c, public) else { return false };
    let r_bytes: [u8; 32] = sig[..32].try_into().unwrap();
    let s: [u8; 32] = sig[32..].try_into().unwrap();
    if !less_than_l(&s) { return false; }
    let Some(r) = decompress_with(c, &r_bytes) else { return false };
    let mut h = Sha512::new();
    h.update(&r_bytes);
    h.update(public);
    h.update(msg);
    let k = reduce(&h.finish());
    c.base.mul(&s).encode() == r.add(&a.mul(&k)).encode()
}
