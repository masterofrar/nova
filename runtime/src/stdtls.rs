//! TLS on each operating system's own TLS stack: OpenSSL on Linux (loaded when first used, so
//! programs without TLS don't need it), SChannel on Windows and the Security framework on macOS.
//!
//! Each backend is an `Engine` that does one non-blocking step at a time and says whether it
//! needs the socket to become readable or writable. `TlsStream` does the waiting outside its
//! lock, so one thread can read while another writes, and async code can wait without a thread.
use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use crate::conc::reactor::{self, Raw};

pub enum Io<T> { Done(T), WantRead, WantWrite }

pub trait Engine: Send {
    fn read(&mut self, buf: &mut [u8]) -> Result<Io<usize>, String>;   // Done(0): the peer closed
    fn write(&mut self, buf: &[u8]) -> Result<Io<usize>, String>;
    fn alpn(&self) -> Option<String>;
    fn close(&mut self);
}

/// What a client checks and asks for.
#[derive(Clone, Default)]
pub struct ClientOptions {
    pub roots_pem: Vec<String>,          // extra trusted certificates (PEM); the system's stay trusted
    pub only_these_roots: bool,          // trust only roots_pem
    pub insecure: bool,                  // don't check the certificate at all (testing only)
    pub alpn: Vec<String>,
    pub server_name: Option<String>,     // check the certificate against this name instead of the host
}

/// A server's certificate chain and private key.
#[derive(Clone)]
pub enum ServerCert {
    Pem { chain: String, key: String },
    Pkcs12 { data: Vec<u8>, password: String },
}

pub struct TlsStream {
    engine: Mutex<Box<dyn Engine>>,
    sock: TcpStream,
    raw: Raw,
    timeout: Mutex<Option<Duration>>,
    pub peer: String,
    alpn: Option<String>,
}

#[cfg(unix)]
pub(crate) fn raw_of(s: &TcpStream) -> Raw { use std::os::fd::AsRawFd; s.as_raw_fd() }
#[cfg(windows)]
pub(crate) fn raw_of(s: &TcpStream) -> Raw { use std::os::windows::io::AsRawSocket; s.as_raw_socket() as usize }

fn io_err(m: String) -> std::io::Error { std::io::Error::other(m) }

impl TlsStream {
    fn finish(sock: TcpStream, engine: Box<dyn Engine>) -> Result<TlsStream, String> {
        sock.set_nonblocking(true).map_err(|e| e.to_string())?;
        let peer = sock.peer_addr().map(|a| a.to_string()).unwrap_or_default();
        let alpn = engine.alpn();
        Ok(TlsStream { raw: raw_of(&sock), engine: Mutex::new(engine), sock, timeout: Mutex::new(None), peer, alpn })
    }

    /// Run the client handshake on a connected socket. `host` is checked against the certificate.
    pub fn connect(sock: TcpStream, host: &str, opts: &ClientOptions, timeout: Duration) -> Result<TlsStream, String> {
        let _ = sock.set_read_timeout(Some(timeout));
        let _ = sock.set_write_timeout(Some(timeout));
        let engine = backend::client(&sock, host, opts)?;
        let _ = sock.set_read_timeout(None);
        let _ = sock.set_write_timeout(None);
        Self::finish(sock, engine)
    }

    /// Run the server handshake on an accepted socket.
    pub fn accept(sock: TcpStream, cfg: &Arc<backend::ServerCtx>, timeout: Duration) -> Result<TlsStream, String> {
        let _ = sock.set_read_timeout(Some(timeout));
        let _ = sock.set_write_timeout(Some(timeout));
        let engine = backend::server(&sock, cfg)?;
        let _ = sock.set_read_timeout(None);
        let _ = sock.set_write_timeout(None);
        Self::finish(sock, engine)
    }

    pub fn alpn(&self) -> Option<String> { self.alpn.clone() }
    pub fn set_timeout(&self, t: Option<Duration>) { *self.timeout.lock().unwrap() = t; }
    pub fn raw(&self) -> Raw { self.raw }

    fn drive<T>(&self, mut step: impl FnMut(&mut dyn Engine) -> Result<Io<T>, String>) -> std::io::Result<T> {
        let timeout = *self.timeout.lock().unwrap();
        loop {
            let r = { let mut e = self.engine.lock().unwrap(); step(&mut **e) };
            let ev = match r.map_err(io_err)? {
                Io::Done(v) => return Ok(v),
                Io::WantRead => reactor::READ,
                Io::WantWrite => reactor::WRITE,
            };
            if !reactor::wait_ready(self.raw, ev, timeout) {
                return Err(std::io::Error::new(std::io::ErrorKind::TimedOut, "the TLS connection timed out"));
            }
        }
    }

    pub fn read_some(&self, buf: &mut [u8]) -> std::io::Result<usize> { self.drive(|e| e.read(buf)) }

    pub fn write_all_bytes(&self, mut buf: &[u8]) -> std::io::Result<()> {
        while !buf.is_empty() {
            let n = self.drive(|e| e.write(buf))?;
            buf = &buf[n..];
        }
        Ok(())
    }

    /// The same, for async code: waiting for the socket gives the thread back.
    pub async fn read_async(&self, buf: &mut [u8]) -> std::io::Result<usize> {
        loop {
            let r = { let mut e = self.engine.lock().unwrap(); e.read(buf) };
            match r.map_err(io_err)? {
                Io::Done(v) => return Ok(v),
                Io::WantRead => reactor::ready(self.raw, reactor::READ).await,
                Io::WantWrite => reactor::ready(self.raw, reactor::WRITE).await,
            }
        }
    }

    pub async fn write_async(&self, mut buf: &[u8]) -> std::io::Result<()> {
        while !buf.is_empty() {
            let r = { let mut e = self.engine.lock().unwrap(); e.write(buf) };
            match r.map_err(io_err)? {
                Io::Done(n) => buf = &buf[n..],
                Io::WantRead => reactor::ready(self.raw, reactor::READ).await,
                Io::WantWrite => reactor::ready(self.raw, reactor::WRITE).await,
            }
        }
        Ok(())
    }

    pub fn close(&self) {
        self.engine.lock().unwrap().close();
        let _ = self.sock.shutdown(std::net::Shutdown::Both);
    }
}

impl Read for &TlsStream {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> { self.read_some(buf) }
}
impl Write for &TlsStream {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> { self.write_all_bytes(buf)?; Ok(buf.len()) }
    fn flush(&mut self) -> std::io::Result<()> { Ok(()) }
}
impl Read for TlsStream {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> { self.read_some(buf) }
}
impl Write for TlsStream {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> { self.write_all_bytes(buf)?; Ok(buf.len()) }
    fn flush(&mut self) -> std::io::Result<()> { Ok(()) }
}
impl Drop for TlsStream {
    fn drop(&mut self) { if let Ok(mut e) = self.engine.lock() { e.close(); } }
}

/// PEM blocks of one kind ("CERTIFICATE", "PRIVATE KEY"...) as DER bytes.
pub fn pem_blocks(pem: &str, kind_suffix: &str) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let mut cur: Option<String> = None;
    for line in pem.lines() {
        let line = line.trim();
        if line.starts_with("-----BEGIN ") && line.ends_with(&format!("{}-----", kind_suffix)) { cur = Some(String::new()); }
        else if line.starts_with("-----END ") { if let Some(b) = cur.take() { if let Some(d) = b64(&b) { out.push(d); } } }
        else if let Some(b) = cur.as_mut() { b.push_str(line); }
    }
    out
}

fn b64(t: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let (mut acc, mut bits) = (0u32, 0);
    for ch in t.bytes() {
        let v = match ch {
            b'A'..=b'Z' => ch - b'A', b'a'..=b'z' => ch - b'a' + 26, b'0'..=b'9' => ch - b'0' + 52,
            b'+' => 62, b'/' => 63, b'=' => continue, b' ' | b'\t' => continue, _ => return None,
        };
        acc = acc << 6 | v as u32;
        bits += 6;
        if bits >= 8 { bits -= 8; out.push((acc >> bits) as u8); }
    }
    Some(out)
}

fn alpn_wire(protos: &[String]) -> Vec<u8> {
    let mut w = Vec::new();
    for p in protos { if !p.is_empty() && p.len() < 256 { w.push(p.len() as u8); w.extend_from_slice(p.as_bytes()); } }
    w
}

// ================================================================ OpenSSL (Linux; servers on macOS)

#[cfg(unix)]
#[allow(non_snake_case)]
pub mod openssl {
    use super::*;
    use std::ffi::{c_char, c_int, c_long, c_uint, c_ulong, c_void, CString};

    type P = *mut c_void;

    #[cfg_attr(target_os = "linux", link(name = "dl"))]
    unsafe extern "C" {
        fn dlopen(name: *const c_char, flags: c_int) -> P;
        fn dlsym(h: P, name: *const c_char) -> P;
    }

    macro_rules! api {
        ($($name:ident : fn($($a:ty),*) -> $r:ty;)*) => {
            #[allow(non_snake_case)]
            pub struct Api { $(pub $name: unsafe extern "C" fn($($a),*) -> $r,)* }
            impl Api {
                unsafe fn load(h: P) -> Result<Api, String> {
                    Ok(Api { $($name: {
                        let n = CString::new(stringify!($name)).unwrap();
                        let f = unsafe { dlsym(h, n.as_ptr()) };
                        if f.is_null() { return Err(format!("the OpenSSL library has no {}", stringify!($name))); }
                        unsafe { std::mem::transmute::<P, unsafe extern "C" fn($($a),*) -> $r>(f) }
                    },)* })
                }
            }
        };
    }

    api! {
        TLS_client_method: fn() -> P;
        TLS_server_method: fn() -> P;
        SSL_CTX_new: fn(P) -> P;
        SSL_CTX_free: fn(P) -> ();
        SSL_CTX_set_default_verify_paths: fn(P) -> c_int;
        SSL_CTX_set_verify: fn(P, c_int, P) -> ();
        SSL_CTX_ctrl: fn(P, c_int, c_long, P) -> c_long;
        SSL_CTX_set_options: fn(P, u64) -> u64;
        SSL_CTX_get_cert_store: fn(P) -> P;
        SSL_CTX_use_certificate: fn(P, P) -> c_int;
        SSL_CTX_use_PrivateKey: fn(P, P) -> c_int;
        SSL_CTX_check_private_key: fn(P) -> c_int;
        SSL_CTX_set_alpn_protos: fn(P, *const u8, c_uint) -> c_int;
        SSL_CTX_set_alpn_select_cb: fn(P, P, P) -> ();
        SSL_select_next_proto: fn(*mut *mut u8, *mut u8, *const u8, c_uint, *const u8, c_uint) -> c_int;
        X509_STORE_add_cert: fn(P, P) -> c_int;
        BIO_new_mem_buf: fn(*const c_void, c_int) -> P;
        BIO_free: fn(P) -> c_int;
        PEM_read_bio_X509: fn(P, P, P, P) -> P;
        PEM_read_bio_PrivateKey: fn(P, P, P, P) -> P;
        X509_free: fn(P) -> ();
        EVP_PKEY_free: fn(P) -> ();
        d2i_PKCS12: fn(P, *mut *const u8, c_long) -> P;
        PKCS12_parse: fn(P, *const c_char, *mut P, *mut P, *mut P) -> c_int;
        PKCS12_free: fn(P) -> ();
        OPENSSL_sk_num: fn(P) -> c_int;
        OPENSSL_sk_value: fn(P, c_int) -> P;
        OPENSSL_sk_free: fn(P) -> ();
        SSL_new: fn(P) -> P;
        SSL_free: fn(P) -> ();
        SSL_set_fd: fn(P, c_int) -> c_int;
        SSL_ctrl: fn(P, c_int, c_long, P) -> c_long;
        SSL_set1_host: fn(P, *const c_char) -> c_int;
        SSL_get0_param: fn(P) -> P;
        X509_VERIFY_PARAM_set1_ip_asc: fn(P, *const c_char) -> c_int;
        SSL_connect: fn(P) -> c_int;
        SSL_accept: fn(P) -> c_int;
        SSL_read: fn(P, *mut c_void, c_int) -> c_int;
        SSL_write: fn(P, *const c_void, c_int) -> c_int;
        SSL_get_error: fn(P, c_int) -> c_int;
        SSL_shutdown: fn(P) -> c_int;
        SSL_get_verify_result: fn(P) -> c_long;
        SSL_get0_alpn_selected: fn(P, *mut *const u8, *mut c_uint) -> ();
        X509_verify_cert_error_string: fn(c_long) -> *const c_char;
        ERR_get_error: fn() -> c_ulong;
        ERR_error_string_n: fn(c_ulong, *mut c_char, usize) -> ();
        ERR_clear_error: fn() -> ();
    }

    const RTLD_NOW: c_int = 2;
    #[cfg(target_os = "linux")]
    const RTLD_GLOBAL: c_int = 0x100;
    #[cfg(not(target_os = "linux"))]
    const RTLD_GLOBAL: c_int = 0x8;

    pub fn api() -> Result<&'static Api, String> {
        static A: std::sync::OnceLock<Result<Api, String>> = std::sync::OnceLock::new();
        A.get_or_init(|| {
            #[cfg(target_os = "linux")]
            let names: &[(&str, &str)] = &[("libssl.so.3", "libcrypto.so.3"), ("libssl.so.1.1", "libcrypto.so.1.1"), ("libssl.so", "libcrypto.so")];
            #[cfg(not(target_os = "linux"))]
            let names: &[(&str, &str)] = &[
                ("/opt/homebrew/opt/openssl@3/lib/libssl.3.dylib", "/opt/homebrew/opt/openssl@3/lib/libcrypto.3.dylib"),
                ("/usr/local/opt/openssl@3/lib/libssl.3.dylib", "/usr/local/opt/openssl@3/lib/libcrypto.3.dylib"),
            ];
            for (ssl, crypto) in names {
                let c = CString::new(*crypto).unwrap();
                let hc = unsafe { dlopen(c.as_ptr(), RTLD_NOW | RTLD_GLOBAL) };
                let n = CString::new(*ssl).unwrap();
                let h = unsafe { dlopen(n.as_ptr(), RTLD_NOW | RTLD_GLOBAL) };
                if h.is_null() || hc.is_null() { continue; }
                // both libraries were opened RTLD_GLOBAL, so RTLD_DEFAULT finds names in either
                return unsafe { Api::load(RTLD_DEFAULT) };
            }
            Err(if cfg!(target_os = "linux") {
                "TLS needs OpenSSL, which isn't installed (Debian/Ubuntu: sudo apt install libssl3; Fedora: sudo dnf install openssl-libs)".into()
            } else {
                "TLS servers on macOS need OpenSSL 3 from Homebrew (brew install openssl@3)".into()
            })
        }).as_ref().map_err(|e| e.clone())
    }

    #[cfg(target_os = "linux")]
    const RTLD_DEFAULT: P = std::ptr::null_mut();
    #[cfg(not(target_os = "linux"))]
    const RTLD_DEFAULT: P = -2isize as P;

    pub fn errors(a: &Api) -> String {
        let mut msgs = Vec::new();
        loop {
            let e = unsafe { (a.ERR_get_error)() };
            if e == 0 { break; }
            let mut buf = [0 as c_char; 256];
            unsafe { (a.ERR_error_string_n)(e, buf.as_mut_ptr(), buf.len()) };
            let m = unsafe { std::ffi::CStr::from_ptr(buf.as_ptr()) }.to_string_lossy().into_owned();
            msgs.push(m.rsplit(':').next().unwrap_or(&m).trim().to_string());
        }
        if msgs.is_empty() { "TLS error".into() } else { msgs.join("; ") }
    }

    fn fd_of(s: &TcpStream) -> c_int { use std::os::fd::AsRawFd; s.as_raw_fd() }

    pub struct Ctx(pub P);
    unsafe impl Send for Ctx {}
    unsafe impl Sync for Ctx {}
    impl Drop for Ctx { fn drop(&mut self) { if let Ok(a) = api() { unsafe { (a.SSL_CTX_free)(self.0) } } } }

    fn add_pem_roots(a: &Api, ctx: P, pems: &[String]) -> Result<(), String> {
        let store = unsafe { (a.SSL_CTX_get_cert_store)(ctx) };
        for pem in pems {
            let n = pem_blocks(pem, "CERTIFICATE").len();
            if n == 0 { return Err("the trusted certificate text has no PEM certificate in it".into()); }
            let bio = unsafe { (a.BIO_new_mem_buf)(pem.as_ptr() as *const c_void, pem.len() as c_int) };
            for _ in 0..n {
                let x = unsafe { (a.PEM_read_bio_X509)(bio, std::ptr::null_mut(), std::ptr::null_mut(), std::ptr::null_mut()) };
                if x.is_null() { break; }
                unsafe { (a.X509_STORE_add_cert)(store, x); (a.X509_free)(x); }
            }
            unsafe { (a.BIO_free)(bio); (a.ERR_clear_error)(); }
        }
        Ok(())
    }

    fn client_ctx(opts: &ClientOptions) -> Result<Arc<Ctx>, String> {
        let a = api()?;
        let make = |opts: &ClientOptions| -> Result<Ctx, String> {
            let ctx = unsafe { (a.SSL_CTX_new)((a.TLS_client_method)()) };
            if ctx.is_null() { return Err(errors(a)); }
            let ctx = Ctx(ctx);
            unsafe {
                (a.SSL_CTX_ctrl)(ctx.0, 123, 0x0303, std::ptr::null_mut());     // at least TLS 1.2
                (a.SSL_CTX_set_options)(ctx.0, 1 << 7);                         // a missing close_notify is EOF
                if !opts.only_these_roots { (a.SSL_CTX_set_default_verify_paths)(ctx.0); }
                (a.SSL_CTX_set_verify)(ctx.0, if opts.insecure { 0 } else { 1 }, std::ptr::null_mut());
            }
            add_pem_roots(a, ctx.0, &opts.roots_pem)?;
            if !opts.alpn.is_empty() {
                let w = alpn_wire(&opts.alpn);
                unsafe { (a.SSL_CTX_set_alpn_protos)(ctx.0, w.as_ptr(), w.len() as c_uint) };
            }
            Ok(ctx)
        };
        if opts.roots_pem.is_empty() && !opts.insecure && opts.alpn.is_empty() && !opts.only_these_roots {
            static DEFAULT: std::sync::OnceLock<Result<Arc<Ctx>, String>> = std::sync::OnceLock::new();
            return DEFAULT.get_or_init(|| make(opts).map(Arc::new)).clone();
        }
        make(opts).map(Arc::new)
    }

    pub struct Ssl { ssl: P, _ctx: Option<Arc<Ctx>>, _sctx: Option<Arc<ServerCtx>>, _sock: TcpStream, closed: bool }
    unsafe impl Send for Ssl {}

    impl Drop for Ssl { fn drop(&mut self) { if let Ok(a) = api() { unsafe { (a.SSL_free)(self.ssl) } } } }

    fn step(a: &Api, ssl: P, r: c_int, what: &str) -> Result<Io<usize>, String> {
        if r > 0 { return Ok(Io::Done(r as usize)); }
        match unsafe { (a.SSL_get_error)(ssl, r) } {
            2 => Ok(Io::WantRead),
            3 => Ok(Io::WantWrite),
            6 => Ok(Io::Done(0)),
            5 => {
                let e = errors(a);
                if e == "TLS error" { Ok(Io::Done(0)) } else { Err(format!("TLS {} failed: {}", what, e)) }
            }
            _ => Err(format!("TLS {} failed: {}", what, errors(a))),
        }
    }

    impl Engine for Ssl {
        fn read(&mut self, buf: &mut [u8]) -> Result<Io<usize>, String> {
            let a = api()?;
            unsafe { (a.ERR_clear_error)() };
            let r = unsafe { (a.SSL_read)(self.ssl, buf.as_mut_ptr() as *mut c_void, buf.len().min(i32::MAX as usize) as c_int) };
            step(a, self.ssl, r, "read")
        }
        fn write(&mut self, buf: &[u8]) -> Result<Io<usize>, String> {
            let a = api()?;
            unsafe { (a.ERR_clear_error)() };
            let r = unsafe { (a.SSL_write)(self.ssl, buf.as_ptr() as *const c_void, buf.len().min(i32::MAX as usize) as c_int) };
            match step(a, self.ssl, r, "write")? {
                Io::Done(0) => Err("the TLS connection was closed".into()),
                x => Ok(x),
            }
        }
        fn alpn(&self) -> Option<String> {
            let a = api().ok()?;
            let (mut p, mut n): (*const u8, c_uint) = (std::ptr::null(), 0);
            unsafe { (a.SSL_get0_alpn_selected)(self.ssl, &mut p, &mut n) };
            if p.is_null() || n == 0 { return None; }
            Some(String::from_utf8_lossy(unsafe { std::slice::from_raw_parts(p, n as usize) }).into_owned())
        }
        fn close(&mut self) {
            if self.closed { return; }
            self.closed = true;
            if let Ok(a) = api() { unsafe { (a.SSL_shutdown)(self.ssl); (a.ERR_clear_error)(); } }
        }
    }

    fn handshake(a: &Api, ssl: P, server: bool) -> Result<(), String> {
        loop {
            unsafe { (a.ERR_clear_error)() };
            let r = unsafe { if server { (a.SSL_accept)(ssl) } else { (a.SSL_connect)(ssl) } };
            if r == 1 { return Ok(()); }
            let code = unsafe { (a.SSL_get_error)(ssl, r) };
            if code == 2 || code == 3 { continue; }       // blocking socket: only after a signal
            let v = unsafe { (a.SSL_get_verify_result)(ssl) };
            if v != 0 {
                let m = unsafe { std::ffi::CStr::from_ptr((a.X509_verify_cert_error_string)(v)) }.to_string_lossy().into_owned();
                return Err(format!("the server's certificate isn't trusted: {}", m));
            }
            let e = errors(a);
            return Err(if e == "TLS error" { "the TLS handshake failed: the connection was closed".into() } else { format!("the TLS handshake failed: {}", e) });
        }
    }

    pub fn client(sock: &TcpStream, host: &str, opts: &ClientOptions) -> Result<Box<dyn Engine>, String> {
        let a = api()?;
        let ctx = client_ctx(opts)?;
        let ssl = unsafe { (a.SSL_new)(ctx.0) };
        if ssl.is_null() { return Err(errors(a)); }
        let own = sock.try_clone().map_err(|e| e.to_string())?;
        let eng = Ssl { ssl, _ctx: Some(ctx), _sctx: None, _sock: own, closed: false };
        let host = opts.server_name.as_deref().unwrap_or(host);
        let chost = CString::new(host).map_err(|_| "bad host name".to_string())?;
        unsafe {
            (a.SSL_set_fd)(ssl, fd_of(sock));
            if host.parse::<std::net::IpAddr>().is_ok() {
                if !opts.insecure { (a.X509_VERIFY_PARAM_set1_ip_asc)((a.SSL_get0_param)(ssl), chost.as_ptr()); }
            } else {
                (a.SSL_ctrl)(ssl, 55, 0, chost.as_ptr() as P);                 // SNI
                if !opts.insecure { (a.SSL_set1_host)(ssl, chost.as_ptr()); }
            }
        }
        handshake(a, ssl, false)?;
        Ok(Box::new(eng))
    }

    pub struct ServerCtx { pub ctx: Ctx, alpn: Box<Vec<u8>> }

    unsafe extern "C" fn select_alpn(_ssl: P, out: *mut *const u8, outlen: *mut u8, inp: *const u8, inlen: c_uint, arg: *mut c_void) -> c_int {
        let ours = unsafe { &*(arg as *const Vec<u8>) };
        let Ok(a) = api() else { return 3 };
        let mut o: *mut u8 = std::ptr::null_mut();
        let mut ol: u8 = 0;
        let r = unsafe { (a.SSL_select_next_proto)(&mut o, &mut ol, ours.as_ptr(), ours.len() as c_uint, inp, inlen) };
        if r != 1 { return 3; }       // SSL_TLSEXT_ERR_NOACK: no protocol in common, carry on without ALPN
        unsafe { *out = o; *outlen = ol; }
        0
    }

    pub fn server_ctx(cert: &ServerCert, alpn: &[String]) -> Result<ServerCtx, String> {
        let a = api()?;
        let ctx = unsafe { (a.SSL_CTX_new)((a.TLS_server_method)()) };
        if ctx.is_null() { return Err(errors(a)); }
        let ctx = Ctx(ctx);
        unsafe {
            (a.SSL_CTX_ctrl)(ctx.0, 123, 0x0303, std::ptr::null_mut());
            (a.SSL_CTX_set_options)(ctx.0, 1 << 7);
        }
        match cert {
            ServerCert::Pem { chain, key } => {
                let bio = unsafe { (a.BIO_new_mem_buf)(chain.as_ptr() as *const c_void, chain.len() as c_int) };
                let leaf = unsafe { (a.PEM_read_bio_X509)(bio, std::ptr::null_mut(), std::ptr::null_mut(), std::ptr::null_mut()) };
                if leaf.is_null() { unsafe { (a.BIO_free)(bio) }; return Err(format!("the certificate isn't valid PEM: {}", errors(a))); }
                unsafe { (a.SSL_CTX_use_certificate)(ctx.0, leaf); (a.X509_free)(leaf); }
                loop {
                    let x = unsafe { (a.PEM_read_bio_X509)(bio, std::ptr::null_mut(), std::ptr::null_mut(), std::ptr::null_mut()) };
                    if x.is_null() { break; }
                    unsafe { (a.SSL_CTX_ctrl)(ctx.0, 14, 0, x) };          // add to the chain (takes ownership)
                }
                unsafe { (a.BIO_free)(bio); (a.ERR_clear_error)(); }
                let kb = unsafe { (a.BIO_new_mem_buf)(key.as_ptr() as *const c_void, key.len() as c_int) };
                let pk = unsafe { (a.PEM_read_bio_PrivateKey)(kb, std::ptr::null_mut(), std::ptr::null_mut(), std::ptr::null_mut()) };
                unsafe { (a.BIO_free)(kb) };
                if pk.is_null() { return Err(format!("the private key isn't valid PEM (an encrypted key isn't supported): {}", errors(a))); }
                unsafe { (a.SSL_CTX_use_PrivateKey)(ctx.0, pk); (a.EVP_PKEY_free)(pk); }
            }
            ServerCert::Pkcs12 { data, password } => {
                let mut p = data.as_ptr();
                let p12 = unsafe { (a.d2i_PKCS12)(std::ptr::null_mut(), &mut p, data.len() as c_long) };
                if p12.is_null() { return Err(format!("the PKCS#12 data isn't valid: {}", errors(a))); }
                let (mut pk, mut x, mut ca): (P, P, P) = (std::ptr::null_mut(), std::ptr::null_mut(), std::ptr::null_mut());
                let pw = CString::new(password.as_str()).unwrap_or_default();
                let ok = unsafe { (a.PKCS12_parse)(p12, pw.as_ptr(), &mut pk, &mut x, &mut ca) };
                unsafe { (a.PKCS12_free)(p12) };
                if ok != 1 || pk.is_null() || x.is_null() { return Err(format!("can't read the PKCS#12 data (wrong password?): {}", errors(a))); }
                unsafe {
                    (a.SSL_CTX_use_certificate)(ctx.0, x);
                    (a.SSL_CTX_use_PrivateKey)(ctx.0, pk);
                    (a.X509_free)(x);
                    (a.EVP_PKEY_free)(pk);
                    if !ca.is_null() {
                        for i in 0..(a.OPENSSL_sk_num)(ca) { (a.SSL_CTX_ctrl)(ctx.0, 14, 0, (a.OPENSSL_sk_value)(ca, i)); }
                        (a.OPENSSL_sk_free)(ca);
                    }
                }
            }
        }
        if unsafe { (a.SSL_CTX_check_private_key)(ctx.0) } != 1 { return Err(format!("the private key doesn't match the certificate: {}", errors(a))); }
        let sc = ServerCtx { ctx, alpn: Box::new(alpn_wire(alpn)) };
        if !alpn.is_empty() {
            unsafe { (a.SSL_CTX_set_alpn_select_cb)(sc.ctx.0, select_alpn as P, &*sc.alpn as *const Vec<u8> as P) };
        }
        Ok(sc)
    }

    pub fn server(sock: &TcpStream, sc: &Arc<ServerCtx>) -> Result<Box<dyn Engine>, String> {
        let a = api()?;
        let ssl = unsafe { (a.SSL_new)(sc.ctx.0) };
        if ssl.is_null() { return Err(errors(a)); }
        let own = sock.try_clone().map_err(|e| e.to_string())?;
        let eng = Ssl { ssl, _ctx: None, _sctx: Some(sc.clone()), _sock: own, closed: false };
        unsafe { (a.SSL_set_fd)(ssl, fd_of(sock)) };
        handshake(a, ssl, true)?;
        Ok(Box::new(eng))
    }

}

// ================================================================ which backend each OS uses

#[cfg(all(unix, not(target_os = "macos")))]
pub mod backend {
    pub use super::openssl::{client, server, ServerCtx};
    pub fn server_ctx(cert: &super::ServerCert, alpn: &[String]) -> Result<ServerCtx, String> { super::openssl::server_ctx(cert, alpn) }
}

#[cfg(target_os = "macos")]
pub mod backend {
    pub use super::openssl::{server, ServerCtx};
    pub use super::apple::client;
    pub fn server_ctx(cert: &super::ServerCert, alpn: &[String]) -> Result<ServerCtx, String> { super::openssl::server_ctx(cert, alpn) }
}

#[cfg(windows)]
pub mod backend {
    pub use super::schannel::{client, server, server_ctx, ServerCtx};
}
