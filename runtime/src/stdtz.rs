//! Time zones from the operating system's database: TZif files on Linux and macOS
//! (/usr/share/zoneinfo), one tzdata file on Android, ICU on Windows (built in since Windows 10
//! version 1903).
use crate::stdtime::{civil_from_days, days_from_civil, NDateTime};
use crate::{Show, Str};
use std::sync::Arc;

fn s(x: impl Into<String>) -> Str { Str::from(x.into()) }

/// What applies at one instant: offset from UTC in seconds, abbreviation, daylight saving or not.
#[derive(Clone, Debug, PartialEq)]
pub struct Local { pub offset: i64, pub abbr: String, pub dst: bool }

trait Rules: Send + Sync {
    fn at(&self, utc_secs: i64) -> Local;
}

// ---------------------------------------------------------------- fixed offsets

struct Fixed(i64, String);
impl Rules for Fixed { fn at(&self, _: i64) -> Local { Local { offset: self.0, abbr: self.1.clone(), dst: false } } }

// ---------------------------------------------------------------- POSIX TZ strings ("CET-1CEST,M3.5.0,M10.5.0/3")

#[derive(Clone, Debug)]
enum DayRule { Julian1(i64), Julian0(i64), Mwd(i64, i64, i64) }

#[derive(Clone, Debug)]
struct Posix { std: String, std_off: i64, dst: Option<(String, i64, DayRule, i64, DayRule, i64)> }

fn parse_name(t: &[u8], p: &mut usize) -> Option<String> {
    if t.get(*p) == Some(&b'<') {
        let start = *p + 1;
        let end = start + t[start..].iter().position(|&c| c == b'>')?;
        *p = end + 1;
        return Some(String::from_utf8_lossy(&t[start..end]).into_owned());
    }
    let start = *p;
    while *p < t.len() && t[*p].is_ascii_alphabetic() { *p += 1; }
    if *p - start < 3 { return None; }
    Some(String::from_utf8_lossy(&t[start..*p]).into_owned())
}

/// [+-]hh[:mm[:ss]] in seconds
fn parse_hms(t: &[u8], p: &mut usize) -> Option<i64> {
    let mut sign = 1;
    if t.get(*p) == Some(&b'-') { sign = -1; *p += 1; } else if t.get(*p) == Some(&b'+') { *p += 1; }
    let mut parts = [0i64; 3];
    for (k, part) in parts.iter_mut().enumerate() {
        if k > 0 { if t.get(*p) != Some(&b':') { break; } *p += 1; }
        let start = *p;
        while *p < t.len() && t[*p].is_ascii_digit() { *p += 1; }
        if *p == start { return None; }
        *part = std::str::from_utf8(&t[start..*p]).ok()?.parse().ok()?;
    }
    Some(sign * (parts[0] * 3600 + parts[1] * 60 + parts[2]))
}

fn parse_rule(t: &[u8], p: &mut usize) -> Option<(DayRule, i64)> {
    let num = |t: &[u8], p: &mut usize| -> Option<i64> {
        let start = *p;
        while *p < t.len() && t[*p].is_ascii_digit() { *p += 1; }
        std::str::from_utf8(&t[start..*p]).ok()?.parse().ok()
    };
    let r = match t.get(*p)? {
        b'J' => { *p += 1; DayRule::Julian1(num(t, p)?) }
        b'M' => {
            *p += 1;
            let m = num(t, p)?;
            if t.get(*p) != Some(&b'.') { return None; }
            *p += 1;
            let w = num(t, p)?;
            if t.get(*p) != Some(&b'.') { return None; }
            *p += 1;
            DayRule::Mwd(m, w, num(t, p)?)
        }
        _ => DayRule::Julian0(num(t, p)?),
    };
    let time = if t.get(*p) == Some(&b'/') { *p += 1; parse_hms(t, p)? } else { 7200 };
    Some((r, time))
}

fn parse_posix(tz: &str) -> Option<Posix> {
    let t = tz.as_bytes();
    let mut p = 0;
    let std = parse_name(t, &mut p)?;
    let std_off = -parse_hms(t, &mut p)?;                 // POSIX offsets are west-positive
    if p >= t.len() { return Some(Posix { std, std_off, dst: None }); }
    let dst = parse_name(t, &mut p)?;
    let dst_off = if p < t.len() && t[p] != b',' { -parse_hms(t, &mut p)? } else { std_off + 3600 };
    if t.get(p) != Some(&b',') { return None; }
    p += 1;
    let (r1, t1) = parse_rule(t, &mut p)?;
    if t.get(p) != Some(&b',') { return None; }
    p += 1;
    let (r2, t2) = parse_rule(t, &mut p)?;
    Some(Posix { std, std_off, dst: Some((dst, dst_off, r1, t1, r2, t2)) })
}

fn is_leap(y: i64) -> bool { (y % 4 == 0 && y % 100 != 0) || y % 400 == 0 }

/// The day (days since 1970) a rule picks in year y.
fn rule_day(r: &DayRule, y: i64) -> i64 {
    let jan1 = days_from_civil(y, 1, 1);
    match *r {
        DayRule::Julian1(n) => jan1 + n - 1 + if is_leap(y) && n >= 60 { 1 } else { 0 },
        DayRule::Julian0(n) => jan1 + n,
        DayRule::Mwd(m, w, d) => {
            let first = days_from_civil(y, m, 1);
            let wday_first = (first + 4).rem_euclid(7);           // 0 = Sunday
            let mut day = first + (d - wday_first).rem_euclid(7) + (w - 1) * 7;
            let next_month = if m == 12 { days_from_civil(y + 1, 1, 1) } else { days_from_civil(y, m + 1, 1) };
            while day >= next_month { day -= 7; }
            day
        }
    }
}

impl Rules for Posix {
    fn at(&self, t: i64) -> Local {
        let Some((dname, doff, r1, t1, r2, t2)) = &self.dst else {
            return Local { offset: self.std_off, abbr: self.std.clone(), dst: false };
        };
        let y = civil_from_days((t + self.std_off).div_euclid(86400)).0;
        let start = rule_day(r1, y) * 86400 + t1 - self.std_off;
        let end = rule_day(r2, y) * 86400 + t2 - doff;
        let in_dst = if start < end { t >= start && t < end } else { t >= start || t < end };
        if in_dst { Local { offset: *doff, abbr: dname.clone(), dst: true } } else { Local { offset: self.std_off, abbr: self.std.clone(), dst: false } }
    }
}

// ---------------------------------------------------------------- TZif files (RFC 8536)

struct Tzif { trans: Vec<i64>, idx: Vec<u8>, types: Vec<Local>, footer: Option<Posix> }

/// The zone from the first of these that has it whole.
#[cfg(not(windows))]
fn first_good(all: impl IntoIterator<Item = Option<Vec<u8>>>, id: &str) -> Result<Tzif, String> {
    let mut why = format!("unknown time zone '{id}'");
    for data in all.into_iter().flatten() {
        match parse_tzif(&data) {
            Some(z) => return Ok(z),
            None => why = format!("the time zone file for '{id}' is damaged"),
        }
    }
    Err(why)
}

fn parse_tzif(d: &[u8]) -> Option<Tzif> {
    if d.len() < 44 || &d[..4] != b"TZif" { return None; }
    let be32 = |p: usize| -> Option<usize> { Some(u32::from_be_bytes(d.get(p..p + 4)?.try_into().ok()?) as usize) };
    // (none can be larger than the file)
    let count = |p: usize| be32(p).filter(|n| *n <= d.len());
    let counts = |h: usize| -> Option<[usize; 6]> { Some([count(h + 20)?, count(h + 24)?, count(h + 28)?, count(h + 32)?, count(h + 36)?, count(h + 40)?]) };
    let version = d[4];
    let [isut, isstd, leap, timecnt, typecnt, charcnt] = counts(0)?;
    let v1_len = timecnt * 4 + timecnt + typecnt * 6 + charcnt + leap * 8 + isstd + isut;
    let (h, tsize) = if version >= b'2' { (44 + v1_len, 8) } else { (0, 4) };
    let [isut, isstd, leap, timecnt, typecnt, charcnt] = if version >= b'2' { counts(h)? } else { [isut, isstd, leap, timecnt, typecnt, charcnt] };
    if version >= b'2' && d.get(h..h + 4)? != b"TZif" { return None; }
    let mut p = h + 44;
    let mut trans = Vec::with_capacity(timecnt);
    for i in 0..timecnt {
        let at = p + i * tsize;
        trans.push(if tsize == 8 { i64::from_be_bytes(d.get(at..at + 8)?.try_into().ok()?) } else { i32::from_be_bytes(d.get(at..at + 4)?.try_into().ok()?) as i64 });
    }
    p += timecnt * tsize;
    let idx = d.get(p..p + timecnt)?.to_vec();
    p += timecnt;
    let tt = p;
    p += typecnt * 6;
    let chars = d.get(p..p + charcnt)?;
    let mut types = Vec::with_capacity(typecnt);
    for i in 0..typecnt {
        let e = d.get(tt + i * 6..tt + i * 6 + 6)?;
        let off = i32::from_be_bytes(e[..4].try_into().ok()?) as i64;
        let ai = e[5] as usize;
        let end = chars.get(ai..)?.iter().position(|&c| c == 0).map(|n| ai + n).unwrap_or(chars.len());
        types.push(Local { offset: off, abbr: String::from_utf8_lossy(&chars[ai..end]).into_owned(), dst: e[4] != 0 });
    }
    p += charcnt + leap * (tsize + 4) + isstd + isut;
    let footer = if version >= b'2' {
        d.get(p..).and_then(|f| {
            let f = std::str::from_utf8(f).ok()?;
            let line = f.trim_start_matches('\n').split('\n').next()?;
            if line.is_empty() { None } else { parse_posix(line) }
        })
    } else { None };
    if types.is_empty() { return None; }
    if idx.iter().any(|&i| i as usize >= types.len()) { return None; }
    Some(Tzif { trans, idx, types, footer })
}

impl Rules for Tzif {
    fn at(&self, t: i64) -> Local {
        if self.trans.is_empty() || t < self.trans[0] {
            if self.trans.is_empty() { if let Some(f) = &self.footer { return f.at(t); } }
            return self.types.iter().find(|x| !x.dst).unwrap_or(&self.types[0]).clone();
        }
        let i = self.trans.partition_point(|&x| x <= t) - 1;
        if i + 1 == self.trans.len() { if let Some(f) = &self.footer { return f.at(t); } }
        self.types[self.idx[i] as usize].clone()
    }
}

// ---------------------------------------------------------------- Windows: ICU

#[cfg(windows)]
mod icu {
    use super::*;
    use std::ffi::c_void;
    type P = *mut c_void;
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn LoadLibraryW(name: *const u16) -> P;
        fn GetProcAddress(m: P, name: *const u8) -> P;
    }
    pub struct Icu {
        open: unsafe extern "C" fn(*const u16, i32, *const u8, i32, *mut i32) -> P,
        close: unsafe extern "C" fn(P),
        set_millis: unsafe extern "C" fn(P, f64, *mut i32),
        get: unsafe extern "C" fn(P, i32, *mut i32) -> i32,
        in_dst: unsafe extern "C" fn(P, *mut i32) -> i8,
        default_zone: unsafe extern "C" fn(*mut u16, i32, *mut i32) -> i32,
        canonical: unsafe extern "C" fn(*const u16, i32, *mut u16, i32, *mut i8, *mut i32) -> i32,
        open_zones: unsafe extern "C" fn(*mut i32) -> P,
        uenum_next: unsafe extern "C" fn(P, *mut i32, *mut i32) -> *const u8,
        uenum_close: unsafe extern "C" fn(P),
        display: unsafe extern "C" fn(P, i32, *const u8, *mut u16, i32, *mut i32) -> i32,
    }
    unsafe impl Send for Icu {}
    unsafe impl Sync for Icu {}
    pub fn api() -> Result<&'static Icu, String> {
        static A: std::sync::OnceLock<Result<Icu, String>> = std::sync::OnceLock::new();
        A.get_or_init(|| unsafe {
            let name: Vec<u16> = "icu.dll".encode_utf16().chain([0]).collect();
            let h = LoadLibraryW(name.as_ptr());
            if h.is_null() { return Err("time zones need Windows 10 version 1903 or newer (icu.dll)".into()); }
            macro_rules! f { ($n:expr) => {{
                let p = GetProcAddress(h, concat!($n, "\0").as_ptr());
                if p.is_null() { return Err(format!("icu.dll has no {}", $n)); }
                std::mem::transmute(p)
            }}; }
            Ok(Icu { open: f!("ucal_open"), close: f!("ucal_close"), set_millis: f!("ucal_setMillis"), get: f!("ucal_get"),
                     in_dst: f!("ucal_inDaylightTime"), default_zone: f!("ucal_getDefaultTimeZone"),
                     canonical: f!("ucal_getCanonicalTimeZoneID"), open_zones: f!("ucal_openTimeZones"),
                     uenum_next: f!("uenum_next"), uenum_close: f!("uenum_close"), display: f!("ucal_getTimeZoneDisplayName") })
        }).as_ref().map_err(|e| e.clone())
    }
    pub struct IcuZone(pub Vec<u16>);
    impl Rules for IcuZone {
        fn at(&self, t: i64) -> Local {
            let Ok(a) = api() else { return Local { offset: 0, abbr: "UTC".into(), dst: false } };
            unsafe {
                let mut st = 0i32;
                let cal = (a.open)(self.0.as_ptr(), self.0.len() as i32, b"en_US\0".as_ptr(), 1, &mut st);
                if cal.is_null() || st > 0 { return Local { offset: 0, abbr: "UTC".into(), dst: false }; }
                (a.set_millis)(cal, (t * 1000) as f64, &mut st);
                let off = (a.get)(cal, 15, &mut st) as i64 + (a.get)(cal, 16, &mut st) as i64;
                let dst = (a.in_dst)(cal, &mut st) != 0;
                let mut buf = [0u16; 64];
                let n = (a.display)(cal, if dst { 3 } else { 1 }, b"en_US\0".as_ptr(), buf.as_mut_ptr(), 64, &mut st);
                (a.close)(cal);
                let abbr = String::from_utf16_lossy(&buf[..n.clamp(0, 64) as usize]);
                Local { offset: off / 1000, abbr, dst }
            }
        }
    }
    pub fn exists(id: &str) -> bool {
        let Ok(a) = api() else { return false };
        let w: Vec<u16> = id.encode_utf16().collect();
        let mut out = [0u16; 128];
        let mut sys = 0i8;
        let mut st = 0i32;
        unsafe { (a.canonical)(w.as_ptr(), w.len() as i32, out.as_mut_ptr(), 128, &mut sys, &mut st) };
        st <= 0 && sys != 0
    }
    pub fn local_id() -> Option<String> {
        let a = api().ok()?;
        let mut buf = [0u16; 128];
        let mut st = 0i32;
        let n = unsafe { (a.default_zone)(buf.as_mut_ptr(), 128, &mut st) };
        if st > 0 || n <= 0 { return None; }
        Some(String::from_utf16_lossy(&buf[..n as usize]))
    }
    pub fn all() -> Vec<String> {
        let Ok(a) = api() else { return vec![] };
        let mut out = Vec::new();
        unsafe {
            let mut st = 0i32;
            let e = (a.open_zones)(&mut st);
            if e.is_null() { return out; }
            loop {
                let mut len = 0i32;
                let p = (a.uenum_next)(e, &mut len, &mut st);
                if p.is_null() { break; }
                out.push(String::from_utf8_lossy(std::slice::from_raw_parts(p, len as usize)).into_owned());
            }
            (a.uenum_close)(e);
        }
        out
    }
}

// ---------------------------------------------------------------- loading zones

#[cfg(not(any(windows, target_os = "android")))]
fn zoneinfo_dir() -> String {
    std::env::var("TZDIR").unwrap_or_else(|_| {
        for d in ["/usr/share/zoneinfo", "/var/db/timezone/zoneinfo", "/usr/lib/zoneinfo", "/usr/share/lib/zoneinfo"] {
            if std::path::Path::new(d).is_dir() { return d.into(); }
        }
        "/usr/share/zoneinfo".into()
    })
}

fn valid_id(id: &str) -> bool {
    !id.is_empty() && !id.starts_with('/') && !id.split('/').any(|p| p == ".." || p.is_empty())
        && id.chars().all(|c| c.is_ascii_alphanumeric() || "/_+-".contains(c))
}

/// "+03:00", "-0530", "UTC+3": fixed offsets
fn parse_fixed(id: &str) -> Option<i64> {
    let t = id.strip_prefix("UTC").or_else(|| id.strip_prefix("GMT")).unwrap_or(id);
    if t.is_empty() { return Some(0); }
    let sign = match t.as_bytes()[0] { b'+' => 1, b'-' => -1, _ => return None };
    let digits: String = t[1..].chars().filter(|c| c.is_ascii_digit()).collect();
    let (h, m) = match digits.len() {
        1 | 2 => (digits.parse::<i64>().ok()?, 0),
        3 | 4 => (digits[..digits.len() - 2].parse::<i64>().ok()?, digits[digits.len() - 2..].parse::<i64>().ok()?),
        _ => return None,
    };
    if h > 18 || m > 59 { return None; }
    Some(sign * (h * 3600 + m * 60))
}

fn load(id: &str) -> Result<Arc<dyn Rules>, String> {
    if id == "UTC" || id == "Z" || id == "Etc/UTC" || id == "GMT" { return Ok(Arc::new(Fixed(0, "UTC".into()))); }
    if let Some(off) = parse_fixed(id) {
        let h = off / 3600;
        let m = (off.abs() % 3600) / 60;
        let abbr = if m == 0 { format!("UTC{:+}", h) } else { format!("UTC{:+}:{:02}", h, m) };
        return Ok(Arc::new(Fixed(off, abbr)));
    }
    if !valid_id(id) { return Err(format!("'{}' isn't a time zone name (like Asia/Baghdad or Europe/Paris)", id)); }
    #[cfg(windows)]
    {
        if icu::exists(id) { return Ok(Arc::new(icu::IcuZone(id.encode_utf16().collect()))); }
        icu::api()?;
        return Err(format!("unknown time zone '{}'", id));
    }
    #[cfg(not(windows))]
    {
        #[cfg(not(target_os = "android"))]
        let all = [std::fs::read(format!("{}/{}", zoneinfo_dir(), id)).ok()];
        #[cfg(target_os = "android")]
        let all = crate::android::tzdata().map(|file| crate::android::tzdata_entry(file(), id));
        first_good(all, id).map(|z| Arc::new(z) as Arc<dyn Rules>)
    }
}

fn local_id() -> String {
    if let Ok(tz) = std::env::var("TZ") {
        let t = tz.trim_start_matches(':');
        if !t.is_empty() && load(t).is_ok() { return t.into(); }
    }
    #[cfg(windows)]
    { if let Some(id) = icu::local_id() { return id; } }
    #[cfg(target_os = "android")]
    { if let Some(id) = crate::android::local_zone() { return id; } }
    #[cfg(not(any(windows, target_os = "android")))]
    {
        if let Ok(target) = std::fs::read_link("/etc/localtime") {
            let t = target.to_string_lossy().into_owned();
            if let Some(i) = t.find("zoneinfo/") { return t[i + 9..].to_string(); }
        }
        if let Ok(tz) = std::fs::read_to_string("/etc/timezone") { let t = tz.trim(); if !t.is_empty() { return t.into(); } }
    }
    "UTC".into()
}

/// Whether TimeZone.available() lists this name from the database: the Area/City ones.
#[cfg(not(windows))]
fn listed(id: &str) -> bool {
    id.contains('/') && !id.starts_with("posix/") && !id.starts_with("right/") && !id.starts_with("Etc/")
        && id.starts_with(|c: char| c.is_ascii_uppercase())
}

// ---------------------------------------------------------------- Nova API

#[derive(Clone)]
pub struct NTimeZone { id: Arc<str>, rules: Arc<dyn Rules> }
impl PartialEq for NTimeZone { fn eq(&self, o: &Self) -> bool { self.id == o.id } }
impl Show for NTimeZone { fn show(&self) -> String { format!("TimeZone({})", self.id) } }

impl NTimeZone {
    pub fn of(id: Str) -> Result<NTimeZone, Str> {
        let rules = load(id.as_str()).map_err(s)?;
        Ok(NTimeZone { id: Arc::from(id.as_str()), rules })
    }
    pub fn utc() -> NTimeZone { NTimeZone { id: Arc::from("UTC"), rules: Arc::new(Fixed(0, "UTC".into())) } }
    /// This machine's zone, as it was when the program first asked.
    #[cfg(not(target_os = "android"))]
    pub fn local() -> NTimeZone {
        static L: std::sync::OnceLock<NTimeZone> = std::sync::OnceLock::new();
        L.get_or_init(|| Self::of(s(local_id())).unwrap_or_else(|_| Self::utc())).clone()
    }
    /// The phone's zone now: phones travel while apps run.
    #[cfg(target_os = "android")]
    pub fn local() -> NTimeZone {
        static LAST: std::sync::Mutex<Option<NTimeZone>> = std::sync::Mutex::new(None);
        Self::same_or_new(&LAST, local_id())
    }
    /// The zone `id`; `last` keeps it, as reading one takes a while.
    #[cfg(any(target_os = "android", test))]
    fn same_or_new(last: &std::sync::Mutex<Option<NTimeZone>>, id: String) -> NTimeZone {
        let mut last = last.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(zone) = last.as_ref().filter(|z| *z.id == *id) { return zone.clone(); }
        let zone = Self::of(s(id)).unwrap_or_else(|_| Self::utc());
        *last = Some(zone.clone());
        zone
    }
    pub fn fixed(offsetMinutes: i64) -> NTimeZone {
        let off = offsetMinutes * 60;
        let id = if offsetMinutes % 60 == 0 { format!("UTC{:+}", offsetMinutes / 60) } else { format!("UTC{:+}:{:02}", offsetMinutes / 60, offsetMinutes.abs() % 60) };
        NTimeZone { id: Arc::from(id.as_str()), rules: Arc::new(Fixed(off, id)) }
    }
    pub fn available() -> Vec<Str> {
        #[cfg(windows)]
        { let mut v: Vec<Str> = icu::all().into_iter().filter(|z| z.contains('/')).map(s).collect(); v.sort(); v }
        #[cfg(target_os = "android")]
        {
            let ids = crate::android::tzdata().map(|file| crate::android::tzdata_ids(file())).find(|ids| !ids.is_empty()).unwrap_or_default();
            let mut v: Vec<Str> = ids.into_iter().filter(|z| listed(z)).map(s).collect();
            v.sort();
            v
        }
        #[cfg(not(any(windows, target_os = "android")))]
        {
            let root = zoneinfo_dir();
            let mut out = Vec::new();
            fn walk(dir: &std::path::Path, root: &str, out: &mut Vec<Str>) {
                let Ok(rd) = std::fs::read_dir(dir) else { return };
                for e in rd.flatten() {
                    let p = e.path();
                    if p.is_dir() { walk(&p, root, out); continue; }
                    let rel = p.to_string_lossy()[root.len() + 1..].to_string();
                    if !listed(&rel) { continue; }
                    if std::fs::read(&p).ok().is_some_and(|d| d.starts_with(b"TZif")) { out.push(s(rel)); }
                }
            }
            walk(std::path::Path::new(&root), &root, &mut out);
            out.sort();
            out
        }
    }
    pub fn id(&self) -> Str { s(self.id.to_string()) }
    pub fn offsetSeconds(&self, at: NDateTime) -> i64 { self.rules.at(at.0.div_euclid(1000)).offset }
    pub fn abbreviation(&self, at: NDateTime) -> Str { s(self.rules.at(at.0.div_euclid(1000)).abbr) }
    pub fn isDaylightTime(&self, at: NDateTime) -> bool { self.rules.at(at.0.div_euclid(1000)).dst }

    /// The UTC instant for a wall-clock time here. In a gap (clocks jump forward) the time is moved
    /// forward by the gap; in an overlap (clocks go back) the earlier instant is used.
    fn utc_of_local(&self, local_ms: i64) -> i64 {
        let ls = local_ms.div_euclid(1000);
        let o1 = self.rules.at(ls - 86400).offset;
        let o2 = self.rules.at(ls + 86400).offset;
        let mut best: Option<i64> = None;
        for o in [o1.max(o2), o1.min(o2)] {
            let cand = ls - o;
            if self.rules.at(cand).offset == o { best = Some(best.map_or(cand, |b: i64| b.min(cand))); }
        }
        let secs = best.unwrap_or_else(|| ls - o1.min(o2));     // in a gap: use the offset from before it
        secs * 1000 + local_ms.rem_euclid(1000)
    }
}

/// A date and time in a time zone.
#[derive(Clone)]
pub struct NZonedDateTime { utc: i64, tz: NTimeZone }
impl PartialEq for NZonedDateTime { fn eq(&self, o: &Self) -> bool { self.utc == o.utc && self.tz == o.tz } }
impl Show for NZonedDateTime { fn show(&self) -> String { self.toIso().as_str().to_string() } }

impl NZonedDateTime {
    fn local(&self) -> (Local, NDateTime) {
        let l = self.tz.rules.at(self.utc.div_euclid(1000));
        let wall = NDateTime(self.utc + l.offset * 1000);
        (l, wall)
    }
    pub fn now(zone: NTimeZone) -> NZonedDateTime { NZonedDateTime { utc: NDateTime::now().0, tz: zone } }
    pub fn of(year: i64, month: i64, day: i64, hour: i64, minute: i64, second: i64, millis: i64, zone: NTimeZone) -> NZonedDateTime {
        let wall = NDateTime::of(year, month, day, hour, minute, second, millis);
        NZonedDateTime { utc: zone.utc_of_local(wall.0), tz: zone }
    }
    pub fn at(instant: NDateTime, zone: NTimeZone) -> NZonedDateTime { NZonedDateTime { utc: instant.0, tz: zone } }
    pub fn parse(text: Str, zone: NTimeZone) -> Result<NZonedDateTime, Str> {
        let t = text.as_str().trim();
        let has_zone = t.len() > 10 && (t.ends_with('Z') || t[10..].contains('+') || t[11..].contains('-'));
        let dt = NDateTime::parse(text.clone())?;
        if has_zone { return Ok(NZonedDateTime { utc: dt.0, tz: zone }); }
        Ok(NZonedDateTime { utc: zone.utc_of_local(dt.0), tz: zone })
    }
    pub fn zone(&self) -> NTimeZone { self.tz.clone() }
    pub fn year(&self) -> i64 { self.local().1.year() }
    pub fn month(&self) -> i64 { self.local().1.month() }
    pub fn day(&self) -> i64 { self.local().1.day() }
    pub fn hour(&self) -> i64 { self.local().1.hour() }
    pub fn minute(&self) -> i64 { self.local().1.minute() }
    pub fn second(&self) -> i64 { self.local().1.second() }
    pub fn millis(&self) -> i64 { self.local().1.millis() }
    pub fn dayOfWeek(&self) -> i64 { self.local().1.dayOfWeek() }
    pub fn dayOfYear(&self) -> i64 { self.local().1.dayOfYear() }
    pub fn offsetSeconds(&self) -> i64 { self.local().0.offset }
    pub fn abbreviation(&self) -> Str { s(self.local().0.abbr) }
    pub fn isDaylightTime(&self) -> bool { self.local().0.dst }
    pub fn toUtc(&self) -> NDateTime { NDateTime(self.utc) }
    pub fn epochMillis(&self) -> i64 { self.utc }
    pub fn withZone(&self, zone: NTimeZone) -> NZonedDateTime { NZonedDateTime { utc: self.utc, tz: zone } }
    pub fn plus(&self, d: crate::NDuration) -> NZonedDateTime { NZonedDateTime { utc: self.utc + (d.0 / 1_000_000) as i64, tz: self.tz.clone() } }
    pub fn minus(&self, d: crate::NDuration) -> NZonedDateTime { NZonedDateTime { utc: self.utc - (d.0 / 1_000_000) as i64, tz: self.tz.clone() } }
    /// Calendar days: the same wall-clock time n days later (23 or 25 hours across a DST change).
    pub fn plusDays(&self, n: i64) -> NZonedDateTime { self.shift_wall(|w| w.plusDays(n)) }
    pub fn plusMonths(&self, n: i64) -> NZonedDateTime { self.shift_wall(|w| w.plusMonths(n)) }
    pub fn plusYears(&self, n: i64) -> NZonedDateTime { self.shift_wall(|w| w.plusYears(n)) }
    fn shift_wall(&self, f: impl Fn(NDateTime) -> NDateTime) -> NZonedDateTime {
        let wall = f(self.local().1);
        NZonedDateTime { utc: self.tz.utc_of_local(wall.0), tz: self.tz.clone() }
    }
    pub fn startOfDay(&self) -> NZonedDateTime { self.shift_wall(|w| w.startOfDay()) }
    pub fn compareTo(&self, o: NZonedDateTime) -> i64 { (self.utc > o.utc) as i64 - (self.utc < o.utc) as i64 }
    pub fn isBefore(&self, o: NZonedDateTime) -> bool { self.utc < o.utc }
    pub fn isAfter(&self, o: NZonedDateTime) -> bool { self.utc > o.utc }

    fn offset_text(off: i64, colon: bool) -> String {
        let sign = if off < 0 { '-' } else { '+' };
        let a = off.abs();
        if colon { format!("{}{:02}:{:02}", sign, a / 3600, a % 3600 / 60) } else { format!("{}{:02}{:02}", sign, a / 3600, a % 3600 / 60) }
    }
    pub fn toIso(&self) -> Str {
        let (l, w) = self.local();
        let base = w.toIso();
        let b = base.as_str();
        s(format!("{}{}", &b[..b.len() - 1], Self::offset_text(l.offset, true)))
    }
    pub fn date(&self) -> Str { self.local().1.date() }
    pub fn time(&self) -> Str { self.local().1.time() }
    /// DateTime's patterns, plus: z (abbreviation), XXX (+03:00), Z (+0300), VV (zone name)
    pub fn format(&self, pattern: Str) -> Str {
        let (l, w) = self.local();
        // replace the zone letters with quoted text, then let DateTime format the rest
        let p: Vec<char> = pattern.as_str().chars().collect();
        let mut q = String::new();
        let mut i = 0;
        while i < p.len() {
            let c = p[i];
            if c == '\'' {
                let start = i;
                i += 1;
                while i < p.len() && p[i] != '\'' { i += 1; }
                i += 1;
                q.extend(&p[start..i.min(p.len())]);
                continue;
            }
            let mut n = 1;
            while i + n < p.len() && p[i + n] == c { n += 1; }
            let rep = match c {
                'z' => Some(l.abbr.clone()),
                'X' => Some(if l.offset == 0 && n < 4 { "Z".into() } else { Self::offset_text(l.offset, n >= 3) }),
                'Z' => Some(Self::offset_text(l.offset, false)),
                'V' => Some(self.tz.id.to_string()),
                _ => None,
            };
            match rep {
                Some(r) => { q.push('\''); q.push_str(&r.replace('\'', "")); q.push('\''); }
                None => q.extend(std::iter::repeat(c).take(n)),
            }
            i += n;
        }
        w.format(s(q))
    }
}

impl NDateTime {
    pub fn inZone(&self, zone: NTimeZone) -> NZonedDateTime { NZonedDateTime { utc: self.0, tz: zone } }
    pub fn toLocal(&self) -> NZonedDateTime { NZonedDateTime { utc: self.0, tz: NTimeZone::local() } }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn posix_rules() {
        let ny = parse_posix("EST5EDT,M3.2.0,M11.1.0").unwrap();
        // 2026-03-08 06:59:59 UTC is 01:59:59 EST; one second later it's 03:00 EDT
        let t = NDateTime::of(2026, 3, 8, 6, 59, 59, 0).0 / 1000;
        assert_eq!(ny.at(t).offset, -5 * 3600);
        assert_eq!(ny.at(t + 1).offset, -4 * 3600);
        assert_eq!(ny.at(t + 1).abbr, "EDT");
        // back to standard time on 2026-11-01 at 06:00 UTC (02:00 EDT -> 01:00 EST)
        let t = NDateTime::of(2026, 11, 1, 6, 0, 0, 0).0 / 1000;
        assert_eq!(ny.at(t - 1).offset, -4 * 3600);
        assert_eq!(ny.at(t).offset, -5 * 3600);
        let syd = parse_posix("AEST-10AEDT,M10.1.0,M4.1.0/3").unwrap();     // southern hemisphere
        assert_eq!(syd.at(NDateTime::of(2026, 1, 15, 0, 0, 0, 0).0 / 1000).offset, 11 * 3600);
        assert_eq!(syd.at(NDateTime::of(2026, 7, 15, 0, 0, 0, 0).0 / 1000).offset, 10 * 3600);
        let bgw = parse_posix("<+03>-3").unwrap();
        assert_eq!(bgw.at(0).offset, 3 * 3600);
        assert_eq!(bgw.at(0).abbr, "+03");
    }

    /// A whole TZif file with no changes: always `hours` from UTC.
    #[cfg(not(windows))]
    fn tzif(hours: i32) -> Vec<u8> {
        let mut f = b"TZif1".to_vec();
        f.extend([0; 15]);
        for n in [0u32, 0, 0, 0, 1, 4] { f.extend(n.to_be_bytes()); }        // isut, isstd, leap, timecnt, typecnt, charcnt
        f.extend((hours * 3600).to_be_bytes());
        f.extend([0, 0]);
        f.extend(b"ABC\0");
        f
    }

    #[test]
    #[cfg(not(windows))]
    fn damaged_time_zone_files() {
        assert_eq!(parse_tzif(&tzif(3)).unwrap().at(0).offset, 3 * 3600);
        for n in 0..tzif(3).len() { assert!(parse_tzif(&tzif(3)[..n]).is_none(), "cut to {n}"); }
        for at in (20..44).step_by(4) {                              // each count far larger than the file
            for version in [b'1', b'2'] {
                let mut bad = tzif(3);
                bad[4] = version;
                bad[at..at + 4].fill(0xff);
                assert!(parse_tzif(&bad).is_none(), "count at {at}");
            }
        }
        // the next file helps out
        let mut bad = tzif(3);
        bad[32..36].fill(0xff);
        let first = |all: &[Option<&Vec<u8>>]| first_good(all.iter().map(|x| x.cloned()), "A/B").map(|z| z.at(0).offset / 3600);
        assert_eq!(first(&[Some(&bad), Some(&tzif(2))]), Ok(2));
        assert_eq!(first(&[None, Some(&tzif(2))]), Ok(2));
        assert_eq!(first(&[Some(&tzif(1)), Some(&tzif(2))]), Ok(1));
        assert_eq!(first(&[Some(&bad), None]), Err("the time zone file for 'A/B' is damaged".into()));
        assert_eq!(first(&[None, None]), Err("unknown time zone 'A/B'".into()));
    }

    #[test]
    fn the_local_zone_can_change() {
        let last = std::sync::Mutex::new(None);
        for id in ["UTC+3", "UTC+3", "UTC-5", "UTC+3"] { assert_eq!(&*NTimeZone::same_or_new(&last, id.into()).id, id); }
        assert_eq!(&*NTimeZone::same_or_new(&last, "No/Where".into()).id, "UTC");
        assert_eq!(&*NTimeZone::same_or_new(&last, "UTC-5".into()).id, "UTC-5");
    }
}
