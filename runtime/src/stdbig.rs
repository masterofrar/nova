//! Big unsigned integers for public-key cryptography (RSA, ECDSA): 64-bit limbs, Knuth division,
//! Montgomery multiplication and exponentiation. Exponentiation with a secret exponent uses a fixed
//! window and constant-time table selection.

use std::cmp::Ordering;

#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct Big { pub l: Vec<u64> }       // little-endian limbs, no high zero limbs

impl Big {
    pub fn zero() -> Big { Big { l: Vec::new() } }
    pub fn from_u64(x: u64) -> Big { let mut b = Big { l: vec![x] }; b.norm(); b }
    pub fn one() -> Big { Big::from_u64(1) }

    fn norm(&mut self) { while self.l.last() == Some(&0) { self.l.pop(); } }

    pub fn from_be(bytes: &[u8]) -> Big {
        let mut l = Vec::with_capacity(bytes.len() / 8 + 1);
        let mut i = bytes.len();
        while i > 0 {
            let lo = i.saturating_sub(8);
            let mut w = 0u64;
            for &b in &bytes[lo..i] { w = (w << 8) | b as u64; }
            l.push(w);
            i = lo;
        }
        let mut b = Big { l };
        b.norm();
        b
    }

    /// Big-endian bytes, left-padded to `len` (or as many as needed when len is 0).
    pub fn to_be(&self, len: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.l.len() * 8);
        for w in self.l.iter().rev() { out.extend_from_slice(&w.to_be_bytes()); }
        let first = out.iter().position(|&b| b != 0).unwrap_or(out.len());
        let out = out[first..].to_vec();
        if len == 0 { return if out.is_empty() { vec![0] } else { out }; }
        if out.len() >= len { return out[out.len() - len..].to_vec(); }
        let mut p = vec![0u8; len - out.len()];
        p.extend_from_slice(&out);
        p
    }

    pub fn from_hex(h: &str) -> Big {
        let h: String = h.chars().filter(|c| !c.is_whitespace()).collect();
        let h = if h.len() % 2 == 1 { format!("0{}", h) } else { h };
        Big::from_be(&(0..h.len()).step_by(2).map(|i| u8::from_str_radix(&h[i..i + 2], 16).unwrap()).collect::<Vec<_>>())
    }

    pub fn is_zero(&self) -> bool { self.l.is_empty() }
    pub fn is_odd(&self) -> bool { self.l.first().map_or(false, |w| w & 1 == 1) }
    pub fn bits(&self) -> usize { self.l.last().map_or(0, |w| self.l.len() * 64 - w.leading_zeros() as usize) }
    pub fn bit(&self, i: usize) -> bool { self.l.get(i / 64).map_or(false, |w| (w >> (i % 64)) & 1 == 1) }
    pub fn set_bit(&mut self, i: usize) {
        if self.l.len() <= i / 64 { self.l.resize(i / 64 + 1, 0); }
        self.l[i / 64] |= 1 << (i % 64);
    }

    pub fn cmp(&self, o: &Big) -> Ordering {
        if self.l.len() != o.l.len() { return self.l.len().cmp(&o.l.len()); }
        for i in (0..self.l.len()).rev() {
            if self.l[i] != o.l[i] { return self.l[i].cmp(&o.l[i]); }
        }
        Ordering::Equal
    }

    pub fn add(&self, o: &Big) -> Big {
        let n = self.l.len().max(o.l.len());
        let mut out = Vec::with_capacity(n + 1);
        let mut carry = 0u128;
        for i in 0..n {
            let s = *self.l.get(i).unwrap_or(&0) as u128 + *o.l.get(i).unwrap_or(&0) as u128 + carry;
            out.push(s as u64);
            carry = s >> 64;
        }
        if carry > 0 { out.push(carry as u64); }
        let mut b = Big { l: out };
        b.norm();
        b
    }

    /// self - o (self must be >= o)
    pub fn sub(&self, o: &Big) -> Big {
        let mut out = Vec::with_capacity(self.l.len());
        let mut borrow = 0i128;
        for i in 0..self.l.len() {
            let d = self.l[i] as i128 - *o.l.get(i).unwrap_or(&0) as i128 - borrow;
            if d < 0 { out.push((d + (1i128 << 64)) as u64); borrow = 1; } else { out.push(d as u64); borrow = 0; }
        }
        debug_assert!(borrow == 0, "Big::sub underflow");
        let mut b = Big { l: out };
        b.norm();
        b
    }

    pub fn mul(&self, o: &Big) -> Big {
        if self.is_zero() || o.is_zero() { return Big::zero(); }
        let mut out = vec![0u64; self.l.len() + o.l.len()];
        for (i, &a) in self.l.iter().enumerate() {
            let mut carry = 0u128;
            for (j, &b) in o.l.iter().enumerate() {
                let t = out[i + j] as u128 + a as u128 * b as u128 + carry;
                out[i + j] = t as u64;
                carry = t >> 64;
            }
            out[i + o.l.len()] = carry as u64;
        }
        let mut b = Big { l: out };
        b.norm();
        b
    }

    pub fn shl(&self, n: usize) -> Big {
        if self.is_zero() { return Big::zero(); }
        let (w, s) = (n / 64, n % 64);
        let mut out = vec![0u64; w];
        let mut carry = 0u64;
        for &x in &self.l {
            out.push(if s == 0 { x } else { (x << s) | carry });
            carry = if s == 0 { 0 } else { x >> (64 - s) };
        }
        if carry > 0 { out.push(carry); }
        let mut b = Big { l: out };
        b.norm();
        b
    }

    pub fn shr(&self, n: usize) -> Big {
        let (w, s) = (n / 64, n % 64);
        if w >= self.l.len() { return Big::zero(); }
        let mut out = Vec::with_capacity(self.l.len() - w);
        for i in w..self.l.len() {
            let lo = self.l[i] >> s;
            let hi = if s == 0 { 0 } else { self.l.get(i + 1).map_or(0, |x| x << (64 - s)) };
            out.push(lo | hi);
        }
        let mut b = Big { l: out };
        b.norm();
        b
    }

    pub fn rem_u64(&self, d: u64) -> u64 {
        let mut r = 0u128;
        for &w in self.l.iter().rev() { r = ((r << 64) | w as u128) % d as u128; }
        r as u64
    }

    /// (quotient, remainder): Knuth's algorithm D.
    pub fn divrem(&self, d: &Big) -> (Big, Big) {
        assert!(!d.is_zero(), "division by zero");
        if self.cmp(d) == Ordering::Less { return (Big::zero(), self.clone()); }
        if d.l.len() == 1 {
            let dv = d.l[0] as u128;
            let mut q = vec![0u64; self.l.len()];
            let mut r = 0u128;
            for i in (0..self.l.len()).rev() {
                let cur = (r << 64) | self.l[i] as u128;
                q[i] = (cur / dv) as u64;
                r = cur % dv;
            }
            let mut qb = Big { l: q };
            qb.norm();
            return (qb, Big::from_u64(r as u64));
        }
        let s = d.l.last().unwrap().leading_zeros() as usize;
        let v = d.shl(s);
        let mut u = self.shl(s).l;
        u.push(0);
        let n = v.l.len();
        let m = u.len() - n - 1;
        let mut q = vec![0u64; m + 1];
        let (vh, vl) = (v.l[n - 1] as u128, v.l[n - 2] as u128);
        for j in (0..=m).rev() {
            let num = ((u[j + n] as u128) << 64) | u[j + n - 1] as u128;
            let mut qhat = num / vh;
            let mut rhat = num % vh;
            while qhat >= (1u128 << 64) || qhat * vl > ((rhat << 64) | u[j + n - 2] as u128) {
                qhat -= 1;
                rhat += vh;
                if rhat >= (1u128 << 64) { break; }
            }
            // u[j..j+n+1] -= qhat * v
            let mut borrow = 0i128;
            let mut carry = 0u128;
            for i in 0..n {
                let p = qhat * v.l[i] as u128 + carry;
                carry = p >> 64;
                let t = u[i + j] as i128 - (p as u64) as i128 - borrow;
                u[i + j] = t as u64;
                borrow = if t < 0 { 1 } else { 0 };
            }
            let t = u[j + n] as i128 - carry as i128 - borrow;
            u[j + n] = t as u64;
            if t < 0 {
                // qhat was one too big: add v back
                qhat -= 1;
                let mut c = 0u128;
                for i in 0..n {
                    let s2 = u[i + j] as u128 + v.l[i] as u128 + c;
                    u[i + j] = s2 as u64;
                    c = s2 >> 64;
                }
                u[j + n] = u[j + n].wrapping_add(c as u64);
            }
            q[j] = qhat as u64;
        }
        let mut qb = Big { l: q };
        qb.norm();
        let mut rb = Big { l: u[..n].to_vec() };
        rb.norm();
        (qb, rb.shr(s))
    }

    pub fn rem(&self, d: &Big) -> Big { self.divrem(d).1 }

    pub fn mod_mul(&self, o: &Big, m: &Big) -> Big { self.mul(o).rem(m) }
    pub fn mod_add(&self, o: &Big, m: &Big) -> Big { let s = self.add(o); if s.cmp(m) != Ordering::Less { s.sub(m) } else { s } }
    pub fn mod_sub(&self, o: &Big, m: &Big) -> Big { if self.cmp(o) != Ordering::Less { self.sub(o) } else { self.add(m).sub(o) } }

    /// a^-1 mod m (extended Euclid), or None when they share a factor.
    pub fn mod_inv(&self, m: &Big) -> Option<Big> {
        let (mut r0, mut r1) = (m.clone(), self.rem(m));
        let (mut s0, mut s1) = ((Big::zero(), false), (Big::one(), false));     // (magnitude, negative)
        while !r1.is_zero() {
            let (q, r2) = r0.divrem(&r1);
            let qs = (q.mul(&s1.0), s1.1);
            let s2 = signed_sub(&s0, &qs);
            r0 = r1;
            r1 = r2;
            s0 = s1;
            s1 = s2;
        }
        if r0 != Big::one() { return None; }
        Some(if s0.1 { m.sub(&s0.0.rem(m)).rem(m) } else { s0.0.rem(m) })
    }

    pub fn mod_pow(&self, e: &Big, m: &Big) -> Big {
        if m.is_odd() { return Mont::new(m).pow(&self.rem(m), e, false); }
        // even modulus (not used by RSA/ECDSA): square and multiply
        let mut r = Big::one().rem(m);
        let base = self.rem(m);
        for i in (0..e.bits()).rev() {
            r = r.mod_mul(&r, m);
            if e.bit(i) { r = r.mod_mul(&base, m); }
        }
        r
    }

    /// The same with a secret exponent: fixed window, constant-time table reads.
    pub fn mod_pow_secret(&self, e: &Big, m: &Big) -> Big { Mont::new(m).pow(&self.rem(m), e, true) }

    pub fn random_below(m: &Big) -> Big {
        let bytes = (m.bits() + 7) / 8 + 8;          // extra bytes make the bias negligible
        Big::from_be(&crate::stdcrypto::random_bytes(bytes)).rem(m)
    }
}

fn signed_sub(a: &(Big, bool), b: &(Big, bool)) -> (Big, bool) {
    // a - b with signs
    match (a.1, b.1) {
        (false, true) => (a.0.add(&b.0), false),
        (true, false) => (a.0.add(&b.0), true),
        (neg, _) => {
            if a.0.cmp(&b.0) != Ordering::Less { (a.0.sub(&b.0), neg && !a.0.sub(&b.0).is_zero()) }
            else { (b.0.sub(&a.0), !neg) }
        }
    }
}

/// Montgomery arithmetic modulo an odd m.
pub struct Mont { pub m: Big, n: usize, inv: u64, r2: Big }

impl Mont {
    pub fn new(m: &Big) -> Mont {
        assert!(m.is_odd());
        let n = m.l.len();
        let mut inv = 1u64;                       // -m^-1 mod 2^64 (Newton)
        for _ in 0..6 { inv = inv.wrapping_mul(2u64.wrapping_sub(m.l[0].wrapping_mul(inv))); }
        let inv = inv.wrapping_neg();
        let r2 = Big::one().shl(128 * n).rem(m);
        Mont { m: m.clone(), n, inv, r2 }
    }

    fn limbs(&self, a: &Big) -> Vec<u64> { let mut v = a.l.clone(); v.resize(self.n, 0); v }

    /// a * b * R^-1 mod m, on n-limb vectors (CIOS); the final subtraction is branch-free.
    pub fn mul_l(&self, a: &[u64], b: &[u64]) -> Vec<u64> {
        let n = self.n;
        let m = &self.m.l;
        let mut t = vec![0u64; n + 2];
        for i in 0..n {
            let mut c = 0u128;
            for j in 0..n {
                let s = t[j] as u128 + a[j] as u128 * b[i] as u128 + c;
                t[j] = s as u64;
                c = s >> 64;
            }
            let s = t[n] as u128 + c;
            t[n] = s as u64;
            t[n + 1] = (s >> 64) as u64;
            let q = t[0].wrapping_mul(self.inv);
            let s = t[0] as u128 + q as u128 * m[0] as u128;
            let mut c = s >> 64;
            for j in 1..n {
                let s = t[j] as u128 + q as u128 * m[j] as u128 + c;
                t[j - 1] = s as u64;
                c = s >> 64;
            }
            let s = t[n] as u128 + c;
            t[n - 1] = s as u64;
            t[n] = t[n + 1] + (s >> 64) as u64;
        }
        // subtract m if t >= m, without branching on the value
        let mut r = vec![0u64; n];
        let mut borrow = 0u64;
        for j in 0..n {
            let (d1, b1) = t[j].overflowing_sub(m[j]);
            let (d2, b2) = d1.overflowing_sub(borrow);
            r[j] = d2;
            borrow = (b1 | b2) as u64;
        }
        let (_, b3) = t[n].overflowing_sub(borrow);
        let keep_t = (b3 as u64).wrapping_neg();      // all ones when t < m
        (0..n).map(|j| (t[j] & keep_t) | (r[j] & !keep_t)).collect()
    }

    pub fn to_m(&self, a: &Big) -> Vec<u64> { self.mul_l(&self.limbs(&a.rem(&self.m)), &self.limbs(&self.r2)) }
    pub fn from_m(&self, a: &[u64]) -> Big {
        let mut one = vec![0u64; self.n];
        one[0] = 1;
        let mut b = Big { l: self.mul_l(a, &one) };
        b.norm();
        b
    }

    pub fn pow(&self, base: &Big, e: &Big, secret: bool) -> Big {
        let one = self.to_m(&Big::one());
        let b = self.to_m(base);
        if !secret {
            let mut r = one;
            for i in (0..e.bits()).rev() {
                r = self.mul_l(&r, &r);
                if e.bit(i) { r = self.mul_l(&r, &b); }
            }
            return self.from_m(&r);
        }
        let mut table = vec![one.clone()];
        for i in 1..16 { let next = self.mul_l(&table[i - 1], &b); table.push(next); }
        let windows = (e.bits().max(1) + 3) / 4;
        let mut r = one;
        for w in (0..windows).rev() {
            for _ in 0..4 { r = self.mul_l(&r, &r); }
            let idx = (0..4).fold(0usize, |acc, k| acc | ((e.bit(w * 4 + k) as usize) << k));
            // read table[idx] touching every entry
            let mut pick = vec![0u64; self.n];
            for (i, t) in table.iter().enumerate() {
                let mask = (((i ^ idx) as u64).wrapping_sub(1) >> 63).wrapping_neg();   // all ones when i == idx
                for j in 0..self.n { pick[j] |= t[j] & mask; }
            }
            r = self.mul_l(&r, &pick);
        }
        self.from_m(&r)
    }
}

const SMALL_PRIMES: usize = 1024;

fn small_primes() -> &'static Vec<u64> {
    static P: std::sync::OnceLock<Vec<u64>> = std::sync::OnceLock::new();
    P.get_or_init(|| {
        let mut out = Vec::new();
        let mut n = 3u64;
        while out.len() < SMALL_PRIMES {
            if out.iter().take_while(|&&p| p * p <= n).all(|&p| n % p != 0) { out.push(n); }
            n += 2;
        }
        out
    })
}

/// Miller-Rabin with `rounds` random bases (after trial division).
pub fn is_probable_prime(n: &Big, rounds: usize) -> bool {
    if n.bits() < 2 { return false; }
    if !n.is_odd() { return *n == Big::from_u64(2); }
    for &p in small_primes() {
        if n.l.len() == 1 && n.l[0] == p { return true; }
        if n.rem_u64(p) == 0 { return false; }
    }
    let n1 = n.sub(&Big::one());
    let mut d = n1.clone();
    let mut s = 0;
    while !d.is_odd() { d = d.shr(1); s += 1; }
    let mont = Mont::new(n);
    let two = Big::from_u64(2);
    'outer: for _ in 0..rounds {
        let a = Big::random_below(&n.sub(&Big::from_u64(3))).add(&two);
        let mut x = mont.pow(&a, &d, false);
        if x == Big::one() || x == n1 { continue; }
        for _ in 1..s {
            x = x.mod_mul(&x, n);
            if x == n1 { continue 'outer; }
            if x == Big::one() { return false; }
        }
        return false;
    }
    true
}

/// A random prime of exactly `bits` bits whose top two bits are set (so p*q has 2*bits bits).
pub fn random_prime(bits: usize, ok: impl Fn(&Big) -> bool) -> Big {
    loop {
        let mut c = Big::from_be(&crate::stdcrypto::random_bytes((bits + 7) / 8));
        c = c.rem(&Big::one().shl(bits));
        c.set_bit(bits - 1);
        c.set_bit(bits - 2);
        c.set_bit(0);
        // walk to the next candidate that no small prime divides
        let rems: Vec<u64> = small_primes().iter().map(|&p| c.rem_u64(p)).collect();
        let mut delta = 0u64;
        'scan: while delta < 1 << 20 {
            for (i, &p) in small_primes().iter().enumerate() {
                if (rems[i] + delta) % p == 0 { delta += 2; continue 'scan; }
            }
            let cand = c.add(&Big::from_u64(delta));
            if cand.bits() != bits { break; }
            if ok(&cand) && is_probable_prime(&cand, 24) { return cand; }
            delta += 2;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn arithmetic() {
        let a = Big::from_hex("123456789abcdef0fedcba9876543210ffeeddccbbaa99887766554433221100");
        let b = Big::from_hex("fedcba98765432100123456789abcdef");
        let (q, r) = a.divrem(&b);
        assert_eq!(q.mul(&b).add(&r), a);
        assert!(r.cmp(&b) == Ordering::Less);
        let m = Big::from_hex("ffffffff00000001000000000000000000000000ffffffffffffffffffffffff");
        let x = Big::from_hex("6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296");
        let inv = x.mod_inv(&m).unwrap();
        assert_eq!(x.mod_mul(&inv, &m), Big::one());
        // Fermat: x^(m-1) = 1 for prime m, both exponentiation paths
        let e = m.sub(&Big::one());
        assert_eq!(x.mod_pow(&e, &m), Big::one());
        assert_eq!(x.mod_pow_secret(&e, &m), Big::one());
        assert_eq!(Big::from_hex("00ff").to_be(0), vec![0xff]);
        assert_eq!(Big::from_u64(5).to_be(4), vec![0, 0, 0, 5]);
    }

    #[test]
    fn primes() {
        assert!(is_probable_prime(&Big::from_hex("ffffffff00000001000000000000000000000000ffffffffffffffffffffffff"), 16));
        assert!(!is_probable_prime(&Big::from_hex("ffffffff00000001000000000000000000000000fffffffffffffffffffffffd"), 16));
        let p = random_prime(256, |_| true);
        assert_eq!(p.bits(), 256);
        assert!(is_probable_prime(&p, 16));
    }
}
