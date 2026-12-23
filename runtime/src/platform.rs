//! Platform facts, CPU feature detection, explicit byte order, and SIMD vector types.
//!
//! The SIMD types are plain fixed-size arrays with element-wise loops marked #[inline]; LLVM turns them
//! into SSE/AVX instructions on x86-64 and NEON instructions on ARM64 (and keeps scalar code elsewhere),
//! so the same Nova program is fast on both without architecture-specific code.
use crate::{Show, Str};

fn s(x: impl Into<String>) -> Str { Str::from(x.into()) }

// ---------------------------------------------------------------- Platform

pub struct NPlatform;
impl NPlatform {
    pub fn os() -> Str { s(if cfg!(target_os = "windows") { "windows" } else if cfg!(target_os = "macos") { "macos" } else if cfg!(target_os = "linux") { "linux" } else { std::env::consts::OS }) }
    pub fn arch() -> Str { s(std::env::consts::ARCH) }
    pub fn osName() -> Str { s(if cfg!(target_os = "windows") { "Windows" } else if cfg!(target_os = "macos") { "MacOS" } else if cfg!(target_os = "android") { "Android" } else { "Linux" }) }
    pub fn archName() -> Str {
        s(if cfg!(target_arch = "x86_64") { "X86_64" } else if cfg!(target_arch = "aarch64") { "Arm64" }
          else if cfg!(target_arch = "riscv64") { "RiscV64" } else if cfg!(target_arch = "arm") { "Arm32" } else { "X86" })
    }
    /// The --target name this program was built for, e.g. linux-arm64.
    pub fn target() -> Str {
        let os = Self::os();
        let a = match std::env::consts::ARCH { "x86_64" => "x64", "aarch64" => "arm64", "riscv64" => "riscv64", "arm" => "armv7", "x86" => "x86", o => o };
        s(format!("{}-{}", os.as_str(), a))
    }
    pub fn family() -> Str { s(std::env::consts::FAMILY) }
    pub fn pointerBits() -> i64 { (std::mem::size_of::<usize>() * 8) as i64 }
    pub fn isLittleEndian() -> bool { cfg!(target_endian = "little") }
    pub fn lineSeparator() -> Str { s(if cfg!(windows) { "\r\n" } else { "\n" }) }
    pub fn exeSuffix() -> Str { s(std::env::consts::EXE_SUFFIX) }
}

// ---------------------------------------------------------------- Cpu

pub struct NCpu;

#[cfg(target_arch = "x86_64")]
const KNOWN: &[&str] = &["sse2", "sse3", "ssse3", "sse4.1", "sse4.2", "popcnt", "avx", "avx2", "fma", "bmi1", "bmi2",
                          "lzcnt", "f16c", "aes", "pclmulqdq", "sha", "avx512f", "avx512bw", "avx512vl"];
#[cfg(target_arch = "aarch64")]
const KNOWN: &[&str] = &["neon", "aes", "sha2", "sha3", "crc", "lse", "rdm", "dotprod", "fp16", "fhm", "sve", "sve2", "bf16", "i8mm"];
#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
const KNOWN: &[&str] = &[];

#[cfg(target_arch = "x86_64")]
fn detect(f: &str) -> bool {
    match f {
        "sse2" => std::arch::is_x86_feature_detected!("sse2"),
        "sse3" => std::arch::is_x86_feature_detected!("sse3"),
        "ssse3" => std::arch::is_x86_feature_detected!("ssse3"),
        "sse4.1" => std::arch::is_x86_feature_detected!("sse4.1"),
        "sse4.2" => std::arch::is_x86_feature_detected!("sse4.2"),
        "popcnt" => std::arch::is_x86_feature_detected!("popcnt"),
        "avx" => std::arch::is_x86_feature_detected!("avx"),
        "avx2" => std::arch::is_x86_feature_detected!("avx2"),
        "fma" => std::arch::is_x86_feature_detected!("fma"),
        "bmi1" => std::arch::is_x86_feature_detected!("bmi1"),
        "bmi2" => std::arch::is_x86_feature_detected!("bmi2"),
        "lzcnt" => std::arch::is_x86_feature_detected!("lzcnt"),
        "f16c" => std::arch::is_x86_feature_detected!("f16c"),
        "aes" => std::arch::is_x86_feature_detected!("aes"),
        "pclmulqdq" => std::arch::is_x86_feature_detected!("pclmulqdq"),
        "sha" => std::arch::is_x86_feature_detected!("sha"),
        "avx512f" => std::arch::is_x86_feature_detected!("avx512f"),
        "avx512bw" => std::arch::is_x86_feature_detected!("avx512bw"),
        "avx512vl" => std::arch::is_x86_feature_detected!("avx512vl"),
        _ => false,
    }
}
#[cfg(target_arch = "aarch64")]
fn detect(f: &str) -> bool {
    match f {
        "neon" => std::arch::is_aarch64_feature_detected!("neon"),
        "aes" => std::arch::is_aarch64_feature_detected!("aes"),
        "sha2" => std::arch::is_aarch64_feature_detected!("sha2"),
        "sha3" => std::arch::is_aarch64_feature_detected!("sha3"),
        "crc" => std::arch::is_aarch64_feature_detected!("crc"),
        "lse" => std::arch::is_aarch64_feature_detected!("lse"),
        "rdm" => std::arch::is_aarch64_feature_detected!("rdm"),
        "dotprod" => std::arch::is_aarch64_feature_detected!("dotprod"),
        "fp16" => std::arch::is_aarch64_feature_detected!("fp16"),
        "fhm" => std::arch::is_aarch64_feature_detected!("fhm"),
        "sve" => std::arch::is_aarch64_feature_detected!("sve"),
        "sve2" => std::arch::is_aarch64_feature_detected!("sve2"),
        "bf16" => std::arch::is_aarch64_feature_detected!("bf16"),
        "i8mm" => std::arch::is_aarch64_feature_detected!("i8mm"),
        _ => false,
    }
}
#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
fn detect(_: &str) -> bool { false }

impl NCpu {
    /// Is the feature available on the CPU running the program? Features of other CPU families are false.
    pub fn has(feature: Str) -> bool { detect(feature.as_str()) }
    pub fn features() -> Vec<Str> { KNOWN.iter().filter(|f| detect(f)).map(|f| s(*f)).collect() }
    pub fn knownFeatures() -> Vec<Str> { KNOWN.iter().map(|f| s(*f)).collect() }
    pub fn count() -> i64 { std::thread::available_parallelism().map(|n| n.get() as i64).unwrap_or(1) }
    pub fn simdWidthBits() -> i64 {
        if cfg!(target_arch = "x86_64") {
            if detect("avx512f") { 512 } else if detect("avx2") { 256 } else { 128 }
        } else if cfg!(target_arch = "aarch64") { 128 } else { 0 }
    }
}

// ---------------------------------------------------------------- byte order

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct NByteOrder(bool);   // true = big-endian
impl Show for NByteOrder { fn show(&self) -> String { if self.0 { "BigEndian".into() } else { "LittleEndian".into() } } }
impl NByteOrder {
    pub fn big() -> NByteOrder { NByteOrder(true) }
    pub fn little() -> NByteOrder { NByteOrder(false) }
    pub fn native() -> NByteOrder { NByteOrder(cfg!(target_endian = "big")) }
    pub fn isBig(&self) -> bool { self.0 }
}

fn take<const N: usize>(b: &Vec<u8>, off: i64, what: &str) -> [u8; N] {
    let o = usize::try_from(off).ok().filter(|o| o.checked_add(N).map_or(false, |e| e <= b.len()));
    match o {
        Some(o) => b[o..o + N].try_into().unwrap(),
        None => panic!("{}: reading {} bytes at offset {} goes past the end ({} bytes)", what, N, off, b.len()),
    }
}

pub struct NBytes;
macro_rules! rw {
    ($read:ident, $write:ident, $t:ty, $n:expr, $nova:ty, $to:expr, $from:expr) => {
        pub fn $read(b: &Vec<u8>, offset: i64, order: NByteOrder) -> $nova {
            let a: [u8; $n] = take(b, offset, stringify!($read));
            let v = if order.0 { <$t>::from_be_bytes(a) } else { <$t>::from_le_bytes(a) };
            $to(v)
        }
        pub fn $write(b: &mut Vec<u8>, value: $nova, order: NByteOrder) {
            let v: $t = $from(value, stringify!($write));
            b.extend_from_slice(&if order.0 { v.to_be_bytes() } else { v.to_le_bytes() });
        }
    };
}
fn narrow<T: TryFrom<i64>>(v: i64, what: &str) -> T {
    T::try_from(v).unwrap_or_else(|_| panic!("{}: {} doesn't fit in {}", what, v, std::any::type_name::<T>()))
}
impl NBytes {
    rw!(readInt16, writeInt16, i16, 2, i64, |v: i16| v as i64, |v: i64, w| narrow::<i16>(v, w));
    rw!(readUInt16, writeUInt16, u16, 2, i64, |v: u16| v as i64, |v: i64, w| narrow::<u16>(v, w));
    rw!(readInt32, writeInt32, i32, 4, i64, |v: i32| v as i64, |v: i64, w| narrow::<i32>(v, w));
    rw!(readUInt32, writeUInt32, u32, 4, i64, |v: u32| v as i64, |v: i64, w| narrow::<u32>(v, w));
    rw!(readInt64, writeInt64, i64, 8, i64, |v: i64| v, |v: i64, _| v);
    rw!(readFloat32, writeFloat32, f32, 4, f64, |v: f32| v as f64, |v: f64, _| v as f32);
    rw!(readFloat64, writeFloat64, f64, 8, f64, |v: f64| v, |v: f64, _| v);
}

// ---------------------------------------------------------------- SIMD vectors

macro_rules! simd {
    ($name:ident, $t:ty, $n:expr, $nova:literal, float) => {
        simd!($name, $t, $n, $nova, common);
        impl $name {
            #[inline] pub fn sqrt(&self) -> Self { let mut r = self.0; for x in r.iter_mut() { *x = x.sqrt(); } $name(r) }
            #[inline] pub fn div(&self, o: Self) -> Self { let mut r = self.0; for i in 0..$n { r[i] /= o.0[i]; } $name(r) }
            /// a * b + c for every lane (one fused instruction where the CPU has FMA)
            #[inline] pub fn mulAdd(&self, b: Self, c: Self) -> Self { let mut r = self.0; for i in 0..$n { r[i] = r[i].mul_add(b.0[i], c.0[i]); } $name(r) }
        }
    };
    ($name:ident, $t:ty, $n:expr, $nova:literal, int) => {
        simd!($name, $t, $n, $nova, common);
        impl $name {
            #[inline] pub fn div(&self, o: Self) -> Self {
                let mut r = self.0;
                for i in 0..$n { if o.0[i] == 0 { panic!("division by zero in lane {}", i) } r[i] = r[i].wrapping_div(o.0[i]); }
                $name(r)
            }
        }
    };
    ($name:ident, $t:ty, $n:expr, $nova:literal, common) => {
        #[derive(Clone, Copy, PartialEq, Debug)]
        #[repr(C, align(32))]
        pub struct $name(pub [$t; $n]);
        impl Show for $name {
            fn show(&self) -> String { format!("{}({})", $nova, self.0.iter().map(|x| x.show()).collect::<Vec<_>>().join(", ")) }
        }
        impl $name {
            pub const LANES: usize = $n;
            pub fn lanes() -> i64 { $n }
            #[inline] pub fn splat(v: $t) -> Self { $name([v; $n]) }
            pub fn of(v: Vec<$t>) -> Self {
                if v.len() != $n { panic!("{} needs exactly {} values, got {}", $nova, $n, v.len()) }
                let mut a = [<$t>::default(); $n];
                a.copy_from_slice(&v);
                $name(a)
            }
            /// Lanes taken from `list` starting at `offset`.
            #[inline] pub fn load(list: &Vec<$t>, offset: i64) -> Self {
                let o = offset as usize;
                if offset < 0 || o + $n > list.len() { panic!("{}.load: {} lanes at offset {} go past the end ({} items)", $nova, $n, offset, list.len()) }
                let mut a = [<$t>::default(); $n];
                a.copy_from_slice(&list[o..o + $n]);
                $name(a)
            }
            /// Write the lanes into `list` starting at `offset`.
            #[inline] pub fn store(&self, list: &mut Vec<$t>, offset: i64) {
                let o = offset as usize;
                if offset < 0 || o + $n > list.len() { panic!("{}.store: {} lanes at offset {} go past the end ({} items)", $nova, $n, offset, list.len()) }
                list[o..o + $n].copy_from_slice(&self.0);
            }
            #[inline] pub fn get(&self, i: i64) -> $t {
                if i < 0 || i as usize >= $n { panic!("lane {} is out of range for {} (0..{})", i, $nova, $n - 1) }
                self.0[i as usize]
            }
            #[inline] pub fn with(&self, i: i64, v: $t) -> Self {
                if i < 0 || i as usize >= $n { panic!("lane {} is out of range for {} (0..{})", i, $nova, $n - 1) }
                let mut r = self.0; r[i as usize] = v; $name(r)
            }
            #[inline] pub fn plus(&self, o: Self) -> Self { let mut r = self.0; for i in 0..$n { r[i] = r[i] + o.0[i]; } $name(r) }
            #[inline] pub fn minus(&self, o: Self) -> Self { let mut r = self.0; for i in 0..$n { r[i] = r[i] - o.0[i]; } $name(r) }
            #[inline] pub fn times(&self, o: Self) -> Self { let mut r = self.0; for i in 0..$n { r[i] = r[i] * o.0[i]; } $name(r) }
            #[inline] pub fn unaryMinus(&self) -> Self { let mut r = self.0; for x in r.iter_mut() { *x = -*x; } $name(r) }
            #[inline] pub fn min(&self, o: Self) -> Self { let mut r = self.0; for i in 0..$n { if o.0[i] < r[i] { r[i] = o.0[i]; } } $name(r) }
            #[inline] pub fn max(&self, o: Self) -> Self { let mut r = self.0; for i in 0..$n { if o.0[i] > r[i] { r[i] = o.0[i]; } } $name(r) }
            #[inline] pub fn abs(&self) -> Self { let mut r = self.0; for x in r.iter_mut() { if *x < <$t>::default() { *x = -*x; } } $name(r) }
            #[inline] pub fn sum(&self) -> $t { let mut t = <$t>::default(); for x in self.0 { t = t + x; } t }
            #[inline] pub fn dot(&self, o: Self) -> $t { self.times(o).sum() }
            #[inline] pub fn minLane(&self) -> $t { let mut m = self.0[0]; for x in self.0 { if x < m { m = x; } } m }
            #[inline] pub fn maxLane(&self) -> $t { let mut m = self.0[0]; for x in self.0 { if x > m { m = x; } } m }
            pub fn toList(&self) -> Vec<$t> { self.0.to_vec() }
        }
    };
}
simd!(NF32x4, f32, 4, "Float32x4", float);
simd!(NF32x8, f32, 8, "Float32x8", float);
simd!(NF64x2, f64, 2, "Float64x2", float);
simd!(NF64x4, f64, 4, "Float64x4", float);
simd!(NI32x4, i32, 4, "Int32x4", int);
simd!(NI32x8, i32, 8, "Int32x8", int);

/// Bulk helpers that walk lists in SIMD-sized steps (the loops vectorize on x86-64 and ARM64).
pub struct NSimd;
impl NSimd {
    pub fn dot(a: &Vec<f64>, b: &Vec<f64>) -> f64 {
        if a.len() != b.len() { panic!("Simd.dot: lists have different lengths ({} and {})", a.len(), b.len()) }
        let mut acc = [0.0f64; 4];
        let chunks = a.len() / 4;
        for c in 0..chunks { for l in 0..4 { acc[l] += a[c * 4 + l] * b[c * 4 + l]; } }
        let mut t = acc[0] + acc[1] + acc[2] + acc[3];
        for i in chunks * 4..a.len() { t += a[i] * b[i]; }
        t
    }
    pub fn sum(a: &Vec<f64>) -> f64 {
        let mut acc = [0.0f64; 4];
        let chunks = a.len() / 4;
        for c in 0..chunks { for l in 0..4 { acc[l] += a[c * 4 + l]; } }
        let mut t = acc[0] + acc[1] + acc[2] + acc[3];
        for x in &a[chunks * 4..] { t += x; }
        t
    }
    /// out[i] = a[i] * scale + b[i]
    pub fn axpy(scale: f64, a: &Vec<f64>, b: &Vec<f64>) -> Vec<f64> {
        if a.len() != b.len() { panic!("Simd.axpy: lists have different lengths ({} and {})", a.len(), b.len()) }
        a.iter().zip(b).map(|(x, y)| x * scale + y).collect()
    }
}
