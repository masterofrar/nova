//! std.time: Instant, Duration and UTC DateTime with ISO 8601.
use crate::{Show, Str};
use std::time::{SystemTime, UNIX_EPOCH};

/// A span of time, stored in nanoseconds.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug, Default)]
pub struct NDuration(pub i128);

impl NDuration {
    pub fn ofNanos(n: i64) -> Self { NDuration(n as i128) }
    pub fn ofMicros(n: i64) -> Self { NDuration(n as i128 * 1_000) }
    pub fn ofMillis(n: i64) -> Self { NDuration(n as i128 * 1_000_000) }
    pub fn ofSeconds(n: i64) -> Self { NDuration(n as i128 * 1_000_000_000) }
    pub fn ofSecondsF(s: f64) -> Self { NDuration((s * 1e9).round() as i128) }
    pub fn ofMinutes(n: i64) -> Self { NDuration(n as i128 * 60_000_000_000) }
    pub fn ofHours(n: i64) -> Self { NDuration(n as i128 * 3_600_000_000_000) }
    pub fn ofDays(n: i64) -> Self { NDuration(n as i128 * 86_400_000_000_000) }
    pub fn zero() -> Self { NDuration(0) }
    pub fn nanos(&self) -> i64 { self.0 as i64 }
    pub fn micros(&self) -> i64 { (self.0 / 1_000) as i64 }
    pub fn millis(&self) -> i64 { (self.0 / 1_000_000) as i64 }
    pub fn seconds(&self) -> i64 { (self.0 / 1_000_000_000) as i64 }
    pub fn minutes(&self) -> i64 { (self.0 / 60_000_000_000) as i64 }
    pub fn hours(&self) -> i64 { (self.0 / 3_600_000_000_000) as i64 }
    pub fn inSeconds(&self) -> f64 { self.0 as f64 / 1e9 }
    pub fn inMillis(&self) -> f64 { self.0 as f64 / 1e6 }
    pub fn plus(&self, o: NDuration) -> NDuration { NDuration(self.0 + o.0) }
    pub fn minus(&self, o: NDuration) -> NDuration { NDuration(self.0 - o.0) }
    pub fn times(&self, n: i64) -> NDuration { NDuration(self.0 * n as i128) }
    pub fn div(&self, n: i64) -> NDuration { NDuration(self.0 / (n.max(1) as i128)) }
    pub fn compareTo(&self, o: NDuration) -> i64 { (self.0 > o.0) as i64 - (self.0 < o.0) as i64 }
    pub fn isNegative(&self) -> bool { self.0 < 0 }
    pub fn isZero(&self) -> bool { self.0 == 0 }
    pub fn abs(&self) -> NDuration { NDuration(self.0.abs()) }
    pub fn std(&self) -> std::time::Duration { std::time::Duration::from_nanos(self.0.max(0) as u64) }
}

impl Show for NDuration {
    fn show(&self) -> String {
        let n = self.0;
        let sign = if n < 0 { "-" } else { "" };
        let a = n.unsigned_abs();
        let s = if a == 0 { "0s".to_string() }
        else if a < 1_000 { format!("{}ns", a) }
        else if a < 1_000_000 { trim(a as f64 / 1e3, "µs") }
        else if a < 1_000_000_000 { trim(a as f64 / 1e6, "ms") }
        else if a < 60_000_000_000 { trim(a as f64 / 1e9, "s") }
        else {
            let total = (a / 1_000_000_000) as u64;
            let (h, m, s) = (total / 3600, (total % 3600) / 60, total % 60);
            let mut out = String::new();
            if h > 0 { out += &format!("{}h", h); }
            if m > 0 { if !out.is_empty() { out.push(' '); } out += &format!("{}m", m); }
            if s > 0 { if !out.is_empty() { out.push(' '); } out += &format!("{}s", s); }
            out
        };
        format!("{}{}", sign, s)
    }
}

fn trim(v: f64, unit: &str) -> String {
    let s = format!("{:.3}", v);
    let s = s.trim_end_matches('0').trim_end_matches('.');
    format!("{}{}", s, unit)
}

/// A point in time for measuring (monotonic clock).
#[derive(Clone, Copy, PartialEq, Debug)]
pub struct NInstant(pub std::time::Instant);

impl NInstant {
    pub fn now() -> Self { NInstant(std::time::Instant::now()) }
    pub fn elapsed(&self) -> NDuration { NDuration(self.0.elapsed().as_nanos() as i128) }
    pub fn durationSince(&self, earlier: NInstant) -> NDuration {
        if self.0 >= earlier.0 { NDuration((self.0 - earlier.0).as_nanos() as i128) }
        else { NDuration(-((earlier.0 - self.0).as_nanos() as i128)) }
    }
    pub fn plus(&self, d: NDuration) -> NInstant { NInstant(self.0 + d.std()) }
}
impl Show for NInstant { fn show(&self) -> String { format!("Instant({:?} ago)", self.0.elapsed()) } }

// ---------------------------------------------------------------- calendar math (proleptic Gregorian, UTC)

pub fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

pub fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m, d)
}

fn is_leap(y: i64) -> bool { (y % 4 == 0 && y % 100 != 0) || y % 400 == 0 }
fn days_in_month(y: i64, m: i64) -> i64 {
    match m { 1 | 3 | 5 | 7 | 8 | 10 | 12 => 31, 4 | 6 | 9 | 11 => 30, _ => if is_leap(y) { 29 } else { 28 } }
}

const MONTHS: [&str; 12] = ["January", "February", "March", "April", "May", "June", "July", "August",
    "September", "October", "November", "December"];
const DAYS: [&str; 7] = ["Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"];

/// A UTC date and time with millisecond precision.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct NDateTime(pub i64);   // milliseconds since 1970-01-01T00:00:00Z

impl NDateTime {
    pub fn now() -> Self {
        let d = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
        NDateTime(d.as_millis() as i64)
    }
    pub fn fromEpochMillis(ms: i64) -> Self { NDateTime(ms) }
    pub fn fromEpochSeconds(s: i64) -> Self { NDateTime(s * 1000) }
    pub fn of(year: i64, month: i64, day: i64, hour: i64, minute: i64, second: i64, millis: i64) -> Self {
        let days = days_from_civil(year, month, day);
        NDateTime(((days * 24 + hour) * 60 + minute) * 60_000 + second * 1000 + millis)
    }
    pub fn tryOf(year: i64, month: i64, day: i64, hour: i64, minute: i64, second: i64, millis: i64) -> Result<Self, Str> {
        if !(1..=12).contains(&month) { return Err(Str::from(format!("month {} is not 1..12", month))); }
        if day < 1 || day > days_in_month(year, month) { return Err(Str::from(format!("day {} doesn't exist in {}-{:02}", day, year, month))); }
        if !(0..24).contains(&hour) || !(0..60).contains(&minute) || !(0..61).contains(&second) || !(0..1000).contains(&millis) {
            return Err(Str::from("time out of range"));
        }
        Ok(Self::of(year, month, day, hour, minute, second, millis))
    }
    fn parts(&self) -> (i64, i64, i64, i64, i64, i64, i64) {
        let days = self.0.div_euclid(86_400_000);
        let rem = self.0.rem_euclid(86_400_000);
        let (y, m, d) = civil_from_days(days);
        (y, m, d, rem / 3_600_000, (rem / 60_000) % 60, (rem / 1000) % 60, rem % 1000)
    }
    pub fn year(&self) -> i64 { self.parts().0 }
    pub fn month(&self) -> i64 { self.parts().1 }
    pub fn day(&self) -> i64 { self.parts().2 }
    pub fn hour(&self) -> i64 { self.parts().3 }
    pub fn minute(&self) -> i64 { self.parts().4 }
    pub fn second(&self) -> i64 { self.parts().5 }
    pub fn millis(&self) -> i64 { self.parts().6 }
    pub fn epochMillis(&self) -> i64 { self.0 }
    pub fn epochSeconds(&self) -> i64 { self.0.div_euclid(1000) }
    /// 1 = Monday ... 7 = Sunday
    pub fn dayOfWeek(&self) -> i64 { (self.0.div_euclid(86_400_000) + 3).rem_euclid(7) + 1 }
    pub fn dayOfYear(&self) -> i64 { let (y, _, _, ..) = self.parts(); self.0.div_euclid(86_400_000) - days_from_civil(y, 1, 1) + 1 }
    pub fn plus(&self, d: crate::stdtime::NDuration) -> Self { NDateTime(self.0 + (d.0 / 1_000_000) as i64) }
    pub fn minus(&self, d: NDuration) -> Self { NDateTime(self.0 - (d.0 / 1_000_000) as i64) }
    pub fn plusDays(&self, n: i64) -> Self { NDateTime(self.0 + n * 86_400_000) }
    pub fn plusMonths(&self, n: i64) -> Self {
        let (y, m, d, h, mi, s, ms) = self.parts();
        let total = y * 12 + (m - 1) + n;
        let (ny, nm) = (total.div_euclid(12), total.rem_euclid(12) + 1);
        Self::of(ny, nm, d.min(days_in_month(ny, nm)), h, mi, s, ms)
    }
    pub fn plusYears(&self, n: i64) -> Self { self.plusMonths(n * 12) }
    pub fn durationSince(&self, o: NDateTime) -> NDuration { NDuration((self.0 - o.0) as i128 * 1_000_000) }
    pub fn isBefore(&self, o: NDateTime) -> bool { self.0 < o.0 }
    pub fn isAfter(&self, o: NDateTime) -> bool { self.0 > o.0 }
    pub fn compareTo(&self, o: NDateTime) -> i64 { (self.0 > o.0) as i64 - (self.0 < o.0) as i64 }
    pub fn startOfDay(&self) -> Self { NDateTime(self.0 - self.0.rem_euclid(86_400_000)) }
    pub fn date(&self) -> Str { let (y, m, d, ..) = self.parts(); Str::from(format!("{:04}-{:02}-{:02}", y, m, d)) }
    pub fn time(&self) -> Str { let (_, _, _, h, mi, s, _) = self.parts(); Str::from(format!("{:02}:{:02}:{:02}", h, mi, s)) }
    pub fn toIso(&self) -> Str {
        let (y, m, d, h, mi, s, ms) = self.parts();
        Str::from(format!("{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}Z", y, m, d, h, mi, s, ms))
    }
    /// Patterns: yyyy yy MMMM MMM MM M dd d EEEE EEE HH H hh mm ss SSS a, 'quoted text'
    pub fn format(&self, pattern: Str) -> Str {
        let (y, m, d, h, mi, s, ms) = self.parts();
        let p: Vec<char> = pattern.as_str().chars().collect();
        let mut out = String::new();
        let mut i = 0;
        while i < p.len() {
            let c = p[i];
            if c == '\'' {
                i += 1;
                while i < p.len() && p[i] != '\'' { out.push(p[i]); i += 1; }
                i += 1;
                continue;
            }
            let mut n = 1;
            while i + n < p.len() && p[i + n] == c { n += 1; }
            let piece = match (c, n) {
                ('y', 2) => format!("{:02}", y.rem_euclid(100)),
                ('y', _) => format!("{:04}", y),
                ('M', 1) => format!("{}", m),
                ('M', 2) => format!("{:02}", m),
                ('M', 3) => MONTHS[(m - 1) as usize][..3].to_string(),
                ('M', _) => MONTHS[(m - 1) as usize].to_string(),
                ('d', 1) => format!("{}", d),
                ('d', _) => format!("{:02}", d),
                ('E', 1..=3) => DAYS[(self.dayOfWeek() - 1) as usize][..3].to_string(),
                ('E', _) => DAYS[(self.dayOfWeek() - 1) as usize].to_string(),
                ('H', 1) => format!("{}", h),
                ('H', _) => format!("{:02}", h),
                ('h', k) => { let hh = if h % 12 == 0 { 12 } else { h % 12 }; if k == 1 { format!("{}", hh) } else { format!("{:02}", hh) } }
                ('a', _) => (if h < 12 { "AM" } else { "PM" }).to_string(),
                ('m', 1) => format!("{}", mi),
                ('m', _) => format!("{:02}", mi),
                ('s', 1) => format!("{}", s),
                ('s', _) => format!("{:02}", s),
                ('S', _) => format!("{:03}", ms)[..n.min(3)].to_string(),
                _ => std::iter::repeat(c).take(n).collect(),
            };
            out += &piece;
            i += n;
        }
        Str::from(out)
    }
    /// ISO 8601: 2026-12-11, 2026-12-11T14:05, 2026-12-11T14:05:09.250Z, 2026-12-11T17:05:09+03:00
    pub fn parse(text: Str) -> Result<NDateTime, Str> {
        let t = text.as_str().trim();
        let bad = || Str::from(format!("'{}' is not an ISO 8601 date-time (like 2026-12-11T14:05:00Z)", t));
        let b = t.as_bytes();
        let num = |s: &str| -> Result<i64, Str> { s.parse::<i64>().map_err(|_| bad()) };
        if !t.is_ascii() || b.len() < 10 || b[4] != b'-' || b[7] != b'-' { return Err(bad()); }
        let (y, m, d) = (num(&t[0..4])?, num(&t[5..7])?, num(&t[8..10])?);
        let (mut h, mut mi, mut s, mut ms, mut off) = (0, 0, 0, 0, 0i64);
        let rest = &t[10..];
        if !rest.is_empty() {
            if !(rest.starts_with('T') || rest.starts_with(' ')) { return Err(bad()); }
            let r = &rest[1..];
            if r.len() < 5 || r.as_bytes()[2] != b':' { return Err(bad()); }
            h = num(&r[0..2])?; mi = num(&r[3..5])?;
            let mut k = 5;
            let rb = r.as_bytes();
            if k < r.len() && rb[k] == b':' {
                s = num(r.get(k + 1..k + 3).ok_or_else(bad)?)?; k += 3;
                if k < r.len() && (rb[k] == b'.' || rb[k] == b',') {
                    let st = k + 1;
                    let mut e = st;
                    while e < r.len() && rb[e].is_ascii_digit() { e += 1; }
                    let frac = &r[st..e];
                    let f3: String = frac.chars().chain("000".chars()).take(3).collect();
                    ms = num(&f3)?;
                    k = e;
                }
            }
            let z = r.get(k..).ok_or_else(bad)?;
            if z == "Z" || z.is_empty() {
            } else if (z.starts_with('+') || z.starts_with('-')) && z.len() >= 3 {
                let sign = if z.starts_with('-') { -1 } else { 1 };
                let digits: String = z[1..].chars().filter(|c| c.is_ascii_digit()).collect();
                if digits.len() != 2 && digits.len() != 4 { return Err(bad()); }
                let oh = num(&digits[0..2])?;
                let om = if digits.len() == 4 { num(&digits[2..4])? } else { 0 };
                off = sign * (oh * 60 + om);
            } else { return Err(bad()); }
        }
        let dt = Self::tryOf(y, m, d, h, mi, s, ms).map_err(|_| bad())?;
        Ok(NDateTime(dt.0 - off * 60_000))
    }
}
impl Show for NDateTime { fn show(&self) -> String { self.toIso().as_str().to_string() } }
