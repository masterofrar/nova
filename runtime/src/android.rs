//! What differs on Android: the one file that holds every time zone, the phone's own zone, and
//! Logcat output. The parts that only read bytes are built everywhere, so they're tested here.

// ---------------------------------------------------------------- the time zone file

fn be32(d: &[u8], at: usize) -> Option<usize> {
    Some(u32::from_be_bytes(d.get(at..at.checked_add(4)?)?.try_into().ok()?) as usize)
}

/// Android keeps every zone in one file: a 24-byte header ("tzdata2026b\0", then where the index,
/// the data and the end are, big-endian), then 52-byte index entries (name[40], start, length,
/// unused). A start counts from the data. Gives each zone that is whole in the file, with its TZif data.
fn tzdata_zones(file: &[u8]) -> impl Iterator<Item = (&str, &[u8])> {
    let header = || {
        if !file.starts_with(b"tzdata") { return None; }
        let data = be32(file, 16)?;
        Some((data, file.get(be32(file, 12)?..data)?))
    };
    let (data, index) = header().unwrap_or((0, &[]));
    index.chunks_exact(52).filter_map(move |e| {
        let name = std::str::from_utf8(e[..40].split(|&c| c == 0).next()?).ok()?;
        let start = data.checked_add(be32(e, 40)?)?;
        Some((name, file.get(start..start.checked_add(be32(e, 44)?)?)?))
    })
}

/// The TZif data of one zone in Android's tzdata file.
pub fn tzdata_entry(file: &[u8], id: &str) -> Option<Vec<u8>> {
    tzdata_zones(file).find(|z| z.0 == id).map(|z| z.1.to_vec())
}

/// The names of the zones in Android's tzdata file.
pub fn tzdata_ids(file: &[u8]) -> Vec<String> {
    tzdata_zones(file).map(|z| z.0.to_string()).collect()
}

/// The phone's tzdata files, each read when it's first needed (empty if it can't be): the one that
/// system updates keep current (Android 10 and newer), and the one that the phone came with.
#[cfg(target_os = "android")]
pub(crate) fn tzdata() -> impl Iterator<Item = fn() -> &'static [u8]> {
    use std::sync::OnceLock;
    fn updated() -> &'static [u8] {
        static FILE: OnceLock<Vec<u8>> = OnceLock::new();
        FILE.get_or_init(|| std::fs::read("/apex/com.android.tzdata/etc/tz/tzdata").unwrap_or_default())
    }
    fn first() -> &'static [u8] {
        static FILE: OnceLock<Vec<u8>> = OnceLock::new();
        FILE.get_or_init(|| std::fs::read("/system/usr/share/zoneinfo/tzdata").unwrap_or_default())
    }
    [updated as fn() -> &'static [u8], first].into_iter()
}

// ---------------------------------------------------------------- C functions of Android

#[cfg(target_os = "android")]
mod sys {
    use std::ffi::{c_char, c_int, c_short, c_uint};
    #[repr(C)]
    pub struct PollFd { pub fd: c_int, pub events: c_short, pub revents: c_short }
    pub const POLLIN: c_short = 1;
    pub const O_CLOEXEC: c_int = 0o2000000;
    unsafe extern "C" {
        pub fn pipe2(fds: *mut c_int, flags: c_int) -> c_int;
        pub fn dup2(from: c_int, to: c_int) -> c_int;
        pub fn poll(fds: *mut PollFd, count: c_uint, timeout_ms: c_int) -> c_int;
        pub fn __system_property_get(name: *const c_char, value: *mut c_char) -> c_int;
    }
    #[link(name = "log")]
    unsafe extern "C" {
        pub fn __android_log_write(priority: c_int, tag: *const c_char, text: *const c_char) -> c_int;
    }
    pub const INFO: c_int = 4;
    pub const ERROR: c_int = 6;
}

// ---------------------------------------------------------------- the phone's time zone

/// The zone chosen in the phone's settings, like "Asia/Baghdad".
#[cfg(target_os = "android")]
pub(crate) fn local_zone() -> Option<String> {
    let mut value = [0u8; 92];                                // PROP_VALUE_MAX
    let n = unsafe { sys::__system_property_get(c"persist.sys.timezone".as_ptr(), value.as_mut_ptr().cast()) };
    if n <= 0 { return None; }
    Some(String::from_utf8_lossy(value.get(..n as usize)?).into_owned())
}

// ---------------------------------------------------------------- Logcat

/// Logcat cuts a message off at about 4,000 bytes.
#[cfg(target_os = "android")]
const LOG_LINE_MAX: usize = 4000;

/// Takes from `pending` what is ready to be logged: every whole line, and from a line longer than
/// `max` bytes, pieces cut between characters. With `all`, the unfinished last line too.
#[cfg_attr(not(target_os = "android"), allow(dead_code))]
fn take_log_lines(pending: &mut Vec<u8>, max: usize, all: bool) -> Vec<String> {
    let mut lines = Vec::new();
    let mut done = 0;
    loop {
        let rest = &pending[done..];
        let newline = rest.iter().take(max + 1).position(|&c| c == b'\n');
        let (len, skip) = match newline {
            Some(n) => (n, n + 1),
            None if rest.len() > max => {
                let mut n = max;
                while n > 0 && rest[n] & 0xC0 == 0x80 { n -= 1; }       // a continuation byte of UTF-8
                if n == 0 { n = max; }
                (n, n)
            }
            None if all && !rest.is_empty() => (rest.len(), rest.len()),
            None => break,
        };
        lines.push(String::from_utf8_lossy(&rest[..len]).into_owned());
        done += skip;
    }
    pending.drain(..done);
    lines
}

/// Sends stdout and stderr to Logcat under `tag`, as info and error messages. Only for Nova loaded
/// as a library inside an app, where both go nowhere; a program run through adb keeps its output.
/// Calls after the first do nothing.
#[cfg(target_os = "android")]
pub fn logcat_start(tag: &str) {
    static STARTED: std::sync::Once = std::sync::Once::new();
    STARTED.call_once(|| {
        // if this fails, the output stays lost, as it was; the app carries on
        let _ = redirect_to_logcat(std::ffi::CString::new(tag).unwrap_or_default());
    });
}

#[cfg(target_os = "android")]
fn redirect_to_logcat(tag: std::ffi::CString) -> std::io::Result<()> {
    use std::fs::File;
    use std::io::{Error, ErrorKind, Read};
    use std::os::fd::{AsRawFd, FromRawFd};

    fn pipe() -> std::io::Result<(File, File)> {
        let mut fds = [0; 2];
        // (programs that the app starts have no use for these; 1 and 2 themselves do go along)
        if unsafe { sys::pipe2(fds.as_mut_ptr(), sys::O_CLOEXEC) } != 0 { return Err(Error::last_os_error()); }
        Ok(unsafe { (File::from_raw_fd(fds[0]), File::from_raw_fd(fds[1])) })
    }
    let (out_read, out_write) = pipe()?;
    let (err_read, err_write) = pipe()?;

    // one thread reads both pipes
    std::thread::Builder::new().name("nova-logcat".into()).spawn(move || {
        let mut streams = [(Some(out_read), sys::INFO, Vec::new()), (Some(err_read), sys::ERROR, Vec::new())];
        let mut chunk = [0u8; 4096];
        while streams.iter().any(|s| s.0.is_some()) {
            let mut fds = [0, 1].map(|i| sys::PollFd {
                fd: streams[i].0.as_ref().map_or(-1, |f| f.as_raw_fd()),      // poll skips -1
                events: sys::POLLIN,
                revents: 0,
            });
            // an unfinished line is logged once nothing more has come for a moment
            let wait = if streams.iter().any(|s| !s.2.is_empty()) { 500 } else { -1 };
            let ready = unsafe { sys::poll(fds.as_mut_ptr(), 2, wait) };
            if ready < 0 {
                // Ending here would close the pipes, and the next println with nobody to read it would be an error.
                if Error::last_os_error().kind() != ErrorKind::Interrupted { std::thread::sleep(std::time::Duration::from_millis(100)); }
                continue;
            }
            for ((file, priority, pending), fd) in streams.iter_mut().zip(&fds) {
                let mut all = ready == 0;
                if fd.revents != 0 {                          // never set for a closed stream
                    match file.as_mut().map(|f| f.read(&mut chunk)) {
                        Some(Ok(n)) if n > 0 => pending.extend_from_slice(&chunk[..n]),
                        Some(Err(e)) if e.kind() == ErrorKind::Interrupted => {}
                        _ => { *file = None; all = true; }
                    }
                }
                for line in take_log_lines(pending, LOG_LINE_MAX, all) {
                    let text = std::ffi::CString::new(line.replace('\0', " ")).unwrap_or_default();
                    unsafe { sys::__android_log_write(*priority, tag.as_ptr(), text.as_ptr()) };
                }
            }
        }
    })?;

    // 1 and 2 now write into the pipes (the original write ends close when this returns)
    for (write, fd) in [(&out_write, 1), (&err_write, 2)] {
        if unsafe { sys::dup2(write.as_raw_fd(), fd) } < 0 { return Err(Error::last_os_error()); }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A tzdata file as Android lays it out, with these zones.
    fn bundle(zones: &[(&str, &[u8])]) -> Vec<u8> {
        let (index, data) = (24, 24 + zones.len() * 52);
        let end = data + zones.iter().map(|z| z.1.len()).sum::<usize>();
        let mut f = b"tzdata2026b\0".to_vec();
        for n in [index, data, end] { f.extend((n as u32).to_be_bytes()); }
        let mut start = 0;
        for (name, d) in zones {
            let mut field = [0u8; 40];
            field[..name.len()].copy_from_slice(name.as_bytes());
            f.extend(field);
            for n in [start, d.len(), 0] { f.extend((n as u32).to_be_bytes()); }
            start += d.len();
        }
        for (_, d) in zones { f.extend(*d); }
        f
    }

    #[test]
    fn android_tzdata() {
        let f = bundle(&[("Asia/Baghdad", b"TZif-one"), ("Europe/Paris", b"TZif-two!")]);
        assert_eq!(tzdata_entry(&f, "Europe/Paris").unwrap(), b"TZif-two!");
        assert_eq!(tzdata_entry(&f, "Asia/Baghdad").unwrap(), b"TZif-one");
        assert_eq!(tzdata_ids(&f), vec!["Asia/Baghdad", "Europe/Paris"]);
        assert!(tzdata_entry(&f, "Mars/Base").is_none());
        for n in 0..f.len() {                                  // cut short: None, never a panic
            assert!(tzdata_entry(&f[..n], "Europe/Paris").is_none());
            assert!(tzdata_ids(&f[..n]).len() < 2);
        }
        let mut bad = f.clone();
        bad[12..24].fill(0xff);                                // offsets far outside the file
        assert!(tzdata_entry(&bad, "Europe/Paris").is_none() && tzdata_ids(&bad).is_empty());
    }

    #[test]
    fn android_log_lines() {
        let take = |text: &str, all| {
            let mut pending = text.as_bytes().to_vec();
            let lines = take_log_lines(&mut pending, 8, all);
            (lines, String::from_utf8(pending).unwrap())
        };
        let v = |l: &[&str]| l.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(take("one\n\ntwo\nrest", false), (v(&["one", "", "two"]), "rest".into()));
        assert_eq!(take("one\nrest", true), (v(&["one", "rest"]), "".into()));      // no newline at the end
        assert_eq!(take("12345678\n", false), (v(&["12345678"]), "".into()));       // exactly the limit
        assert_eq!(take("12345678", false), (v(&[]), "12345678".into()));
        assert_eq!(take("abcdefghij\n", false), (v(&["abcdefgh", "ij"]), "".into()));
        assert_eq!(take("abcdefghij", false), (v(&["abcdefgh"]), "ij".into()));     // no newline, but too long
        assert_eq!(take("abcdef\u{1F600}g\n", false), (v(&["abcdef", "\u{1F600}g"]), "".into()));  // never inside a character
    }
}
