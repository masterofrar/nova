//! std.math: math functions, a seeded random generator, BigInt, Decimal and basic statistics.
use crate::{Show, Str};
use std::cmp::Ordering;
use std::sync::{Arc, Mutex};

// ---------------------------------------------------------------- Math

pub struct NMath;
impl NMath {
    pub fn sin(x: f64) -> f64 { x.sin() }
    pub fn cos(x: f64) -> f64 { x.cos() }
    pub fn tan(x: f64) -> f64 { x.tan() }
    pub fn asin(x: f64) -> f64 { x.asin() }
    pub fn acos(x: f64) -> f64 { x.acos() }
    pub fn atan(x: f64) -> f64 { x.atan() }
    pub fn atan2(y: f64, x: f64) -> f64 { y.atan2(x) }
    pub fn sinh(x: f64) -> f64 { x.sinh() }
    pub fn cosh(x: f64) -> f64 { x.cosh() }
    pub fn tanh(x: f64) -> f64 { x.tanh() }
    pub fn exp(x: f64) -> f64 { x.exp() }
    pub fn ln(x: f64) -> f64 { x.ln() }
    pub fn log10(x: f64) -> f64 { x.log10() }
    pub fn log2(x: f64) -> f64 { x.log2() }
    pub fn log(x: f64, base: f64) -> f64 { x.log(base) }
    pub fn pow(x: f64, y: f64) -> f64 { x.powf(y) }
    pub fn powInt(x: i64, y: i64) -> i64 {
        if y < 0 { panic!("Math.powInt: negative exponent {}", y); }
        match x.checked_pow(y as u32) { Some(v) if y <= u32::MAX as i64 => v, _ => panic!("Math.powInt({}, {}) is too large for an Int", x, y) }
    }
    pub fn sqrt(x: f64) -> f64 { x.sqrt() }
    pub fn cbrt(x: f64) -> f64 { x.cbrt() }
    pub fn hypot(x: f64, y: f64) -> f64 { x.hypot(y) }
    pub fn floor(x: f64) -> f64 { x.floor() }
    pub fn ceil(x: f64) -> f64 { x.ceil() }
    pub fn round(x: f64) -> f64 { x.round() }
    pub fn roundTo(x: f64, digits: i64) -> f64 { let f = 10f64.powi(digits as i32); (x * f).round() / f }
    pub fn trunc(x: f64) -> f64 { x.trunc() }
    pub fn sign(x: f64) -> f64 { if x == 0.0 || x.is_nan() { x } else { x.signum() } }
    pub fn isNaN(x: f64) -> bool { x.is_nan() }
    pub fn isInfinite(x: f64) -> bool { x.is_infinite() }
    pub fn isFinite(x: f64) -> bool { x.is_finite() }
    pub fn toRadians(x: f64) -> f64 { x.to_radians() }
    pub fn toDegrees(x: f64) -> f64 { x.to_degrees() }
    pub fn clamp(x: f64, lo: f64, hi: f64) -> f64 { x.max(lo).min(hi) }
    pub fn clampInt(x: i64, lo: i64, hi: i64) -> i64 { x.max(lo).min(hi) }
    pub fn lerp(a: f64, b: f64, t: f64) -> f64 { a + (b - a) * t }
    pub fn gcd(a: i64, b: i64) -> i64 { let (mut a, mut b) = (a.unsigned_abs(), b.unsigned_abs()); while b != 0 { let t = a % b; a = b; b = t; } a as i64 }
    pub fn lcm(a: i64, b: i64) -> i64 { if a == 0 || b == 0 { 0 } else { (a / Self::gcd(a, b) * b).abs() } }
    pub fn floorDiv(a: i64, b: i64) -> i64 { a.div_euclid(b) - if b < 0 && a.rem_euclid(b) != 0 { 1 } else { 0 } }
    pub fn floorMod(a: i64, b: i64) -> i64 { a - Self::floorDiv(a, b) * b }
    pub fn isPrime(n: i64) -> bool {
        if n < 2 { return false; }
        if n % 2 == 0 { return n == 2; }
        let mut i = 3i64;
        while i.saturating_mul(i) <= n { if n % i == 0 { return false; } i += 2; }
        true
    }
    pub fn factorial(n: i64) -> NBigInt {
        let mut r = NBigInt::of(1);
        for i in 2..=n.max(1) { r = r.times(NBigInt::of(i)); }
        r
    }
}

// ---------------------------------------------------------------- Random (xoshiro256**)

#[derive(Clone)]
pub struct NRandom(Arc<Mutex<[u64; 4]>>);
impl PartialEq for NRandom { fn eq(&self, o: &Self) -> bool { Arc::ptr_eq(&self.0, &o.0) } }
impl Show for NRandom { fn show(&self) -> String { "Random".into() } }

fn splitmix(x: &mut u64) -> u64 {
    *x = x.wrapping_add(0x9E3779B97F4A7C15);
    let mut z = *x;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58476D1CE4E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D049BB133111EB);
    z ^ (z >> 31)
}

impl NRandom {
    pub fn new(seed: Option<i64>) -> Self {
        let mut s = match seed {
            Some(v) => v as u64,
            None => {
                let t = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos() as u64).unwrap_or(0);
                let local = 0u8;
                t ^ (&local as *const u8 as u64).rotate_left(32) ^ (std::process::id() as u64).rotate_left(17)
            }
        };
        NRandom(Arc::new(Mutex::new([splitmix(&mut s), splitmix(&mut s), splitmix(&mut s), splitmix(&mut s)])))
    }
    fn next(&self) -> u64 {
        let mut s = self.0.lock().unwrap();
        let r = s[1].wrapping_mul(5).rotate_left(7).wrapping_mul(9);
        let t = s[1] << 17;
        s[2] ^= s[0]; s[3] ^= s[1]; s[1] ^= s[2]; s[0] ^= s[3];
        s[2] ^= t; s[3] = s[3].rotate_left(45);
        r
    }
    fn below(&self, n: u64) -> u64 {
        // unbiased: reject the top partial range
        let zone = u64::MAX - (u64::MAX % n);
        loop { let v = self.next(); if v < zone { return v % n; } }
    }
    pub fn nextLong(&self) -> i64 { self.next() as i64 }
    pub fn nextBelow(&self, until: i64) -> i64 {
        if until <= 0 { panic!("Random.nextInt: the bound must be positive, got {}", until); }
        self.below(until as u64) as i64
    }
    pub fn nextInt(&self, from: i64, until: i64) -> i64 {
        if until <= from { panic!("Random.nextInt: empty range {}..<{}", from, until); }
        from.wrapping_add(self.below(until.wrapping_sub(from) as u64) as i64)
    }
    pub fn nextFloat(&self) -> f64 { (self.next() >> 11) as f64 / (1u64 << 53) as f64 }
    pub fn nextFloatIn(&self, from: f64, until: f64) -> f64 { from + (until - from) * self.nextFloat() }
    pub fn nextBool(&self) -> bool { self.next() >> 63 == 1 }
    pub fn nextGaussian(&self, mean: f64, stdDev: f64) -> f64 {
        let u1 = 1.0 - self.nextFloat();
        let u2 = self.nextFloat();
        mean + stdDev * (-2.0 * u1.ln()).sqrt() * (2.0 * std::f64::consts::PI * u2).cos()
    }
    pub fn shuffle<T>(&self, items: &mut Vec<T>) {
        for i in (1..items.len()).rev() { let j = self.below(i as u64 + 1) as usize; items.swap(i, j); }
    }
    pub fn pick<T: Clone>(&self, items: &Vec<T>) -> Option<T> {
        if items.is_empty() { None } else { Some(items[self.below(items.len() as u64) as usize].clone()) }
    }
    pub fn sample<T: Clone>(&self, items: &Vec<T>, count: i64) -> Vec<T> {
        let mut idx: Vec<usize> = (0..items.len()).collect();
        let k = (count.max(0) as usize).min(idx.len());
        for i in 0..k { let j = i + self.below((idx.len() - i) as u64) as usize; idx.swap(i, j); }
        idx[..k].iter().map(|&i| items[i].clone()).collect()
    }
    pub fn bytes(&self, count: i64) -> Vec<u8> { (0..count.max(0)).map(|_| (self.next() >> 56) as u8).collect() }
}

// ---------------------------------------------------------------- BigInt

const BASE: u64 = 1_000_000_000;

#[derive(Clone, PartialEq, Eq, Default)]
struct Big { neg: bool, mag: Vec<u32> } // little-endian base-1e9 digits, no trailing zeros

fn trim(v: &mut Vec<u32>) { while v.last() == Some(&0) { v.pop(); } }
fn cmp_mag(a: &[u32], b: &[u32]) -> Ordering {
    if a.len() != b.len() { return a.len().cmp(&b.len()); }
    for i in (0..a.len()).rev() { if a[i] != b[i] { return a[i].cmp(&b[i]); } }
    Ordering::Equal
}
fn add_mag(a: &[u32], b: &[u32]) -> Vec<u32> {
    let mut r = Vec::with_capacity(a.len().max(b.len()) + 1);
    let mut carry = 0u64;
    for i in 0..a.len().max(b.len()) {
        let s = carry + *a.get(i).unwrap_or(&0) as u64 + *b.get(i).unwrap_or(&0) as u64;
        r.push((s % BASE) as u32); carry = s / BASE;
    }
    if carry > 0 { r.push(carry as u32); }
    r
}
fn sub_mag(a: &[u32], b: &[u32]) -> Vec<u32> { // |a| >= |b|
    let mut r = Vec::with_capacity(a.len());
    let mut borrow = 0i64;
    for i in 0..a.len() {
        let mut d = a[i] as i64 - borrow - *b.get(i).unwrap_or(&0) as i64;
        if d < 0 { d += BASE as i64; borrow = 1; } else { borrow = 0; }
        r.push(d as u32);
    }
    trim(&mut r);
    r
}
fn mul_mag(a: &[u32], b: &[u32]) -> Vec<u32> {
    if a.is_empty() || b.is_empty() { return vec![]; }
    let mut r = vec![0u64; a.len() + b.len()];
    for (i, &x) in a.iter().enumerate() {
        let mut carry = 0u64;
        for (j, &y) in b.iter().enumerate() {
            let cur = r[i + j] + x as u64 * y as u64 + carry;
            r[i + j] = cur % BASE; carry = cur / BASE;
        }
        let mut k = i + b.len();
        while carry > 0 { let cur = r[k] + carry; r[k] = cur % BASE; carry = cur / BASE; k += 1; }
    }
    let mut v: Vec<u32> = r.into_iter().map(|x| x as u32).collect();
    trim(&mut v);
    v
}
fn mul_small(a: &[u32], m: u64) -> Vec<u32> { mul_mag(a, &Big::from_u128(m as u128).mag) }
fn divmod_mag(a: &[u32], b: &[u32]) -> (Vec<u32>, Vec<u32>) {
    if cmp_mag(a, b) == Ordering::Less { return (vec![], a.to_vec()); }
    let mut q = vec![0u32; a.len()];
    let mut rem: Vec<u32> = vec![];
    for i in (0..a.len()).rev() {
        rem.insert(0, a[i]);
        trim(&mut rem);
        // binary search the next quotient digit
        let (mut lo, mut hi) = (0u64, BASE - 1);
        while lo < hi {
            let mid = (lo + hi + 1) / 2;
            if cmp_mag(&mul_small(b, mid), &rem) != Ordering::Greater { lo = mid; } else { hi = mid - 1; }
        }
        if lo > 0 { rem = sub_mag(&rem, &mul_small(b, lo)); }
        q[i] = lo as u32;
    }
    trim(&mut q);
    (q, rem)
}

impl Big {
    fn from_u128(mut v: u128) -> Big {
        let mut mag = vec![];
        while v > 0 { mag.push((v % BASE as u128) as u32); v /= BASE as u128; }
        Big { neg: false, mag }
    }
    fn norm(mut self) -> Big { trim(&mut self.mag); if self.mag.is_empty() { self.neg = false; } self }
}

/// Arbitrary-precision integer. Immutable; cheap to copy.
#[derive(Clone, PartialEq, Eq)]
pub struct NBigInt(Arc<Big>);
fn big(b: Big) -> NBigInt { NBigInt(Arc::new(b.norm())) }

impl NBigInt {
    pub fn of(v: i64) -> NBigInt { let mut b = Big::from_u128(v.unsigned_abs() as u128); b.neg = v < 0; big(b) }
    pub fn zero() -> NBigInt { Self::of(0) }
    pub fn one() -> NBigInt { Self::of(1) }
    pub fn parse(text: Str) -> Result<NBigInt, Str> {
        let t = text.as_str().trim().replace('_', "");
        let (neg, digits) = match t.strip_prefix('-') { Some(d) => (true, d.to_string()), None => (false, t.trim_start_matches('+').to_string()) };
        if digits.is_empty() || !digits.bytes().all(|c| c.is_ascii_digit()) {
            return Err(Str::from(format!("not a whole number: '{}'", text.as_str())));
        }
        let bytes = digits.as_bytes();
        let mut mag = vec![];
        let mut end = bytes.len();
        while end > 0 {
            let start = end.saturating_sub(9);
            mag.push(std::str::from_utf8(&bytes[start..end]).unwrap().parse::<u32>().unwrap());
            end = start;
        }
        Ok(big(Big { neg, mag }))
    }
    pub fn plus(&self, o: NBigInt) -> NBigInt {
        let (a, b) = (&*self.0, &*o.0);
        if a.neg == b.neg { return big(Big { neg: a.neg, mag: add_mag(&a.mag, &b.mag) }); }
        match cmp_mag(&a.mag, &b.mag) {
            Ordering::Less => big(Big { neg: b.neg, mag: sub_mag(&b.mag, &a.mag) }),
            _ => big(Big { neg: a.neg, mag: sub_mag(&a.mag, &b.mag) }),
        }
    }
    pub fn unaryMinus(&self) -> NBigInt { let mut b = (*self.0).clone(); b.neg = !b.neg; big(b) }
    pub fn minus(&self, o: NBigInt) -> NBigInt { self.plus(o.unaryMinus()) }
    pub fn times(&self, o: NBigInt) -> NBigInt { big(Big { neg: self.0.neg != o.0.neg, mag: mul_mag(&self.0.mag, &o.0.mag) }) }
    pub fn divRem(&self, o: &NBigInt) -> (NBigInt, NBigInt) {
        if o.0.mag.is_empty() { panic!("BigInt division by zero"); }
        let (q, r) = divmod_mag(&self.0.mag, &o.0.mag);
        (big(Big { neg: self.0.neg != o.0.neg, mag: q }), big(Big { neg: self.0.neg, mag: r }))
    }
    /// Truncating division, like Int.
    pub fn div(&self, o: NBigInt) -> NBigInt { self.divRem(&o).0 }
    pub fn rem(&self, o: NBigInt) -> NBigInt { self.divRem(&o).1 }
    pub fn pow(&self, e: i64) -> NBigInt {
        if e < 0 { panic!("BigInt.pow: negative exponent {}", e); }
        let (mut base, mut e, mut r) = (self.clone(), e as u64, NBigInt::one());
        while e > 0 { if e & 1 == 1 { r = r.times(base.clone()); } base = base.times(base.clone()); e >>= 1; }
        r
    }
    pub fn abs(&self) -> NBigInt { let mut b = (*self.0).clone(); b.neg = false; big(b) }
    pub fn sign(&self) -> i64 { if self.0.mag.is_empty() { 0 } else if self.0.neg { -1 } else { 1 } }
    pub fn isZero(&self) -> bool { self.0.mag.is_empty() }
    pub fn gcd(&self, o: NBigInt) -> NBigInt {
        let (mut a, mut b) = (self.abs(), o.abs());
        while !b.isZero() { let t = a.rem(b.clone()); a = b; b = t; }
        a
    }
    pub fn compareTo(&self, o: NBigInt) -> i64 {
        let (a, b) = (&*self.0, &*o.0);
        let ord = match (a.neg, b.neg) {
            (false, true) => Ordering::Greater,
            (true, false) => Ordering::Less,
            (false, false) => cmp_mag(&a.mag, &b.mag),
            (true, true) => cmp_mag(&b.mag, &a.mag),
        };
        ord as i64
    }
    pub fn toInt(&self) -> Option<i64> {
        let mut v: i128 = 0;
        for &d in self.0.mag.iter().rev() { v = v.checked_mul(BASE as i128)?.checked_add(d as i128)?; if v > i64::MAX as i128 + 1 { return None; } }
        let v = if self.0.neg { -v } else { v };
        i64::try_from(v).ok()
    }
    pub fn toFloat(&self) -> f64 { self.to_string_plain().parse().unwrap_or(f64::NAN) }
    pub fn digitCount(&self) -> i64 { self.abs().to_string_plain().len() as i64 }
    fn to_string_plain(&self) -> String {
        if self.0.mag.is_empty() { return "0".into(); }
        let mut s = String::new();
        if self.0.neg { s.push('-'); }
        s += &self.0.mag.last().unwrap().to_string();
        for d in self.0.mag.iter().rev().skip(1) { s += &format!("{:09}", d); }
        s
    }
}
impl Show for NBigInt { fn show(&self) -> String { self.to_string_plain() } }

// ---------------------------------------------------------------- Decimal

/// Exact decimal number: an unscaled BigInt and a count of digits after the point.
#[derive(Clone)]
pub struct NDecimal { unscaled: NBigInt, scale: u32 }

fn ten_pow(n: u32) -> NBigInt { NBigInt::of(10).pow(n as i64) }

/// Divide and round half-up (away from zero on a tie).
fn div_round(a: &NBigInt, b: &NBigInt) -> NBigInt {
    let (q, r) = a.divRem(b);
    if r.isZero() { return q; }
    let twice = r.abs().times(NBigInt::of(2));
    if twice.compareTo(b.abs()) >= 0 {
        let neg = a.sign() * b.sign() < 0;
        q.plus(NBigInt::of(if neg { -1 } else { 1 }))
    } else { q }
}

impl NDecimal {
    fn mk(unscaled: NBigInt, scale: u32) -> NDecimal { NDecimal { unscaled, scale } }
    fn rescale(&self, scale: u32) -> NBigInt {
        if scale >= self.scale { self.unscaled.times(ten_pow(scale - self.scale)) }
        else { div_round(&self.unscaled, &ten_pow(self.scale - scale)) }
    }
    pub fn of(v: i64) -> NDecimal { Self::mk(NBigInt::of(v), 0) }
    pub fn ofFloat(v: f64) -> Result<NDecimal, Str> {
        if !v.is_finite() { return Err(Str::from(format!("{} has no decimal value", v))); }
        Self::parse(Str::from(format!("{}", v)))
    }
    pub fn parse(text: Str) -> Result<NDecimal, Str> {
        let t = text.as_str().trim().replace('_', "");
        let bad = || Str::from(format!("not a decimal number: '{}'", text.as_str()));
        let (int, frac) = match t.split_once('.') { Some((a, b)) => (a.to_string(), b.to_string()), None => (t.clone(), String::new()) };
        if !frac.bytes().all(|c| c.is_ascii_digit()) { return Err(bad()); }
        let digits = format!("{}{}", if int == "-" || int == "+" || int.is_empty() { format!("{}0", int) } else { int }, frac);
        let u = NBigInt::parse(Str::from(digits)).map_err(|_| bad())?;
        Ok(Self::mk(u, frac.len() as u32))
    }
    pub fn scale(&self) -> i64 { self.scale as i64 }
    pub fn setScale(&self, scale: i64) -> NDecimal { let s = scale.max(0) as u32; Self::mk(self.rescale(s), s) }
    pub fn plus(&self, o: NDecimal) -> NDecimal { let s = self.scale.max(o.scale); Self::mk(self.rescale(s).plus(o.rescale(s)), s) }
    pub fn minus(&self, o: NDecimal) -> NDecimal { let s = self.scale.max(o.scale); Self::mk(self.rescale(s).minus(o.rescale(s)), s) }
    pub fn times(&self, o: NDecimal) -> NDecimal { Self::mk(self.unscaled.times(o.unscaled.clone()), self.scale + o.scale) }
    pub fn unaryMinus(&self) -> NDecimal { Self::mk(self.unscaled.unaryMinus(), self.scale) }
    /// Division to `scale` digits (default: at least 10), rounding half-up.
    pub fn divTo(&self, o: NDecimal, scale: i64) -> NDecimal {
        if o.unscaled.isZero() { panic!("Decimal division by zero"); }
        let s = scale.max(0) as u32;
        // self/o = (a / 10^sa) / (b / 10^sb); result unscaled = a * 10^(s + sb - sa) / b
        let shift = s as i64 + o.scale as i64 - self.scale as i64;
        let (num, den) = if shift >= 0 { (self.unscaled.times(ten_pow(shift as u32)), o.unscaled.clone()) }
                         else { (self.unscaled.clone(), o.unscaled.times(ten_pow((-shift) as u32))) };
        Self::mk(div_round(&num, &den), s)
    }
    pub fn div(&self, o: NDecimal) -> NDecimal { let s = self.scale.max(o.scale).max(10); self.divTo(o, s as i64).stripZeros() }
    pub fn stripZeros(&self) -> NDecimal {
        let mut d = self.clone();
        while d.scale > 0 && d.unscaled.rem(NBigInt::of(10)).isZero() {
            d = Self::mk(d.unscaled.div(NBigInt::of(10)), d.scale - 1);
        }
        d
    }
    pub fn compareTo(&self, o: NDecimal) -> i64 { let s = self.scale.max(o.scale); self.rescale(s).compareTo(o.rescale(s)) }
    pub fn abs(&self) -> NDecimal { Self::mk(self.unscaled.abs(), self.scale) }
    pub fn sign(&self) -> i64 { self.unscaled.sign() }
    pub fn isZero(&self) -> bool { self.unscaled.isZero() }
    pub fn toFloat(&self) -> f64 { self.show().parse().unwrap_or(f64::NAN) }
    pub fn toBigInt(&self) -> NBigInt { self.unscaled.div(ten_pow(self.scale)) }
}
impl PartialEq for NDecimal { fn eq(&self, o: &Self) -> bool { self.compareTo(o.clone()) == 0 } }
impl Show for NDecimal {
    fn show(&self) -> String {
        let s = self.unscaled.abs().show();
        let neg = self.unscaled.sign() < 0;
        let sc = self.scale as usize;
        let body = if sc == 0 { s } else {
            let padded = if s.len() <= sc { format!("{}{}", "0".repeat(sc - s.len() + 1), s) } else { s };
            let (a, b) = padded.split_at(padded.len() - sc);
            format!("{}.{}", a, b)
        };
        if neg { format!("-{}", body) } else { body }
    }
}

// ---------------------------------------------------------------- Stats

pub struct NStats;
fn need(v: &Vec<f64>, what: &str) { if v.is_empty() { panic!("Stats.{} of an empty list", what); } }
impl NStats {
    pub fn sum(v: &Vec<f64>) -> f64 { v.iter().sum() }
    pub fn mean(v: &Vec<f64>) -> f64 { need(v, "mean"); v.iter().sum::<f64>() / v.len() as f64 }
    pub fn min(v: &Vec<f64>) -> f64 { need(v, "min"); v.iter().cloned().fold(f64::INFINITY, f64::min) }
    pub fn max(v: &Vec<f64>) -> f64 { need(v, "max"); v.iter().cloned().fold(f64::NEG_INFINITY, f64::max) }
    pub fn median(v: &Vec<f64>) -> f64 { Self::percentile(v, 50.0) }
    pub fn percentile(v: &Vec<f64>, p: f64) -> f64 {
        need(v, "percentile");
        let mut s = v.clone();
        s.sort_by(|a, b| a.partial_cmp(b).unwrap_or(Ordering::Equal));
        let rank = (p.clamp(0.0, 100.0) / 100.0) * (s.len() - 1) as f64;
        let (lo, hi) = (rank.floor() as usize, rank.ceil() as usize);
        s[lo] + (s[hi] - s[lo]) * (rank - lo as f64)
    }
    /// Sample variance (divides by n - 1).
    pub fn variance(v: &Vec<f64>) -> f64 {
        if v.len() < 2 { return 0.0; }
        let m = Self::mean(v);
        v.iter().map(|x| (x - m) * (x - m)).sum::<f64>() / (v.len() - 1) as f64
    }
    pub fn stdDev(v: &Vec<f64>) -> f64 { Self::variance(v).sqrt() }
    pub fn correlation(a: &Vec<f64>, b: &Vec<f64>) -> f64 {
        if a.len() != b.len() || a.len() < 2 { panic!("Stats.correlation needs two lists of the same length (at least 2)"); }
        let (ma, mb) = (Self::mean(a), Self::mean(b));
        let cov: f64 = a.iter().zip(b).map(|(x, y)| (x - ma) * (y - mb)).sum();
        let va: f64 = a.iter().map(|x| (x - ma) * (x - ma)).sum();
        let vb: f64 = b.iter().map(|y| (y - mb) * (y - mb)).sum();
        cov / (va * vb).sqrt()
    }
}
