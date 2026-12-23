//! TLS inside Android apps: Android's own TLS (`javax.net.ssl.SSLEngine`), called through JNI. The
//! system checks the certificates, by its own list and the app's network security settings. The
//! cargo feature `jvm` runs this on desktop Java too, which is how it is tested.
//!
//! Whatever goes wrong on the way to a certificate check is an error, never a pass. The host name is
//! checked here once more (`host_matches`): Android 7's engine leaves it out without saying so, and
//! later ones ask a verifier that any code in the app can replace.

use std::io::{ErrorKind, Read, Write};
use std::net::{IpAddr, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::Instant;
use crate::jni::{self, Env, Global, Obj, Value};
use crate::stdtls::{ClientOptions, Engine, Io, ServerCert, pem_blocks};

const RECORD: usize = 5 + 16384 + 2048;           // the longest TLS record there may be
const TEXT: usize = 16384;                        // and the most data one may carry

/// Calls Java. Java running out of memory, which is a panic elsewhere, is an error here.
fn java<T>(f: impl FnOnce(&Env) -> Result<T, String>) -> Result<T, String> {
    if !jni::loaded() {
        return Err("TLS that checks certificates works only inside an Android app (a program that adb runs has no Java)".into());
    }
    crate::catch_panic(|| jni::with_env(f)).unwrap_or_else(|e| Err(e.to_string()))
}

// ---------------------------------------------------------------- which certificates to trust

/// Java's objects for one choice of trusted certificates.
struct Trust { context: Global, manager: Global }

/// The trust for these options. It's kept, as reading the system's certificates takes a while, and
/// connections that share it can resume each other's sessions. The system's certificates are read
/// once when there are extra ones; without them Android itself follows changes.
fn trust(e: &Env, opts: &ClientOptions) -> Result<Arc<Trust>, String> {
    type Kept = (Vec<String>, bool, Arc<Trust>);
    static KEPT: Mutex<Vec<Kept>> = Mutex::new(Vec::new());
    let mut roots = opts.roots_pem.clone();             // an app may call Http.trust with the same one again and again
    roots.sort();
    roots.dedup();
    let kept = |k: &Kept| k.0 == roots && k.1 == opts.only_these_roots;
    if let Some(k) = KEPT.lock().unwrap().iter().find(|k| kept(k)) { return Ok(k.2.clone()); }

    let new = e.scope(|| {
        let store = if roots.is_empty() && !opts.only_these_roots { Obj::NULL } else { key_store(e, &roots, opts.only_these_roots)? };
        let managers = trust_managers(e, store)?;
        let context = e.call_static_object(c"javax/net/ssl/SSLContext", c"getInstance", c"(Ljava/lang/String;)Ljavax/net/ssl/SSLContext;",
                                           &[text(e, "TLS")])?;
        e.call_void(context, c"init", c"([Ljavax/net/ssl/KeyManager;[Ljavax/net/ssl/TrustManager;Ljava/security/SecureRandom;)V",
                    &[Value { l: Obj::NULL }, Value { l: managers }, Value { l: Obj::NULL }])?;
        Ok(Arc::new(Trust { context: e.keep(context)?, manager: e.keep(e.array_item(managers, 0)?)? }))
    })?;
    let mut all = KEPT.lock().unwrap();
    if !all.iter().any(kept) {
        if all.len() == 8 { all.remove(0); }
        all.push((roots, opts.only_these_roots, new.clone()));
    }
    Ok(new)
}

fn text(e: &Env, s: &str) -> Value { Value { l: e.nova_to_string(s) } }

/// The system's checks of certificates, with the ones in `store` trusted (null: the system's own).
fn trust_managers(e: &Env, store: Obj) -> Result<Obj, String> {
    const FACTORY: &std::ffi::CStr = c"javax/net/ssl/TrustManagerFactory";
    let kind = e.call_static_object(FACTORY, c"getDefaultAlgorithm", c"()Ljava/lang/String;", &[])?;
    let factory = e.call_static_object(FACTORY, c"getInstance", c"(Ljava/lang/String;)Ljavax/net/ssl/TrustManagerFactory;",
                                       &[Value { l: kind }])?;
    e.call_void(factory, c"init", c"(Ljava/security/KeyStore;)V", &[Value { l: store }])?;
    e.call_object(factory, c"getTrustManagers", c"()[Ljavax/net/ssl/TrustManager;", &[])
}

fn empty_store(e: &Env, kind: Value) -> Result<Obj, String> {
    let store = e.call_static_object(c"java/security/KeyStore", c"getInstance", c"(Ljava/lang/String;)Ljava/security/KeyStore;", &[kind])?;
    e.call_void(store, c"load", c"(Ljava/io/InputStream;[C)V", &[Value { l: Obj::NULL }, Value { l: Obj::NULL }])?;
    Ok(store)
}

/// The extra certificates, and the system's unless only the extra ones count.
fn key_store(e: &Env, roots: &[String], only_these: bool) -> Result<Obj, String> {
    let kind = e.call_static_object(c"java/security/KeyStore", c"getDefaultType", c"()Ljava/lang/String;", &[])?;
    let store = empty_store(e, Value { l: kind })?;
    let add = |name: &str, certificate: Obj| {
        e.call_void(store, c"setCertificateEntry", c"(Ljava/lang/String;Ljava/security/cert/Certificate;)V",
                    &[text(e, name), Value { l: certificate }])
    };
    let mut n = 0;
    for pem in roots {
        let certificates = pem_blocks(pem, "CERTIFICATE");
        if certificates.is_empty() { return Err("the trusted certificate text has no PEM certificate in it".into()); }
        for der in certificates {
            e.scope(|| add(&format!("extra-{n}"), certificate(e, &der).map_err(|m| format!("a trusted certificate is damaged: {m}"))?))?;
            n += 1;
        }
    }
    if only_these {
        if n == 0 { return Err("only the given certificates are to be trusted, and there are none".into()); }
        return Ok(store);
    }
    #[cfg(target_os = "android")]
    {
        // Entries are named system:... and user:... The user's own don't count: apps don't trust
        // them unless they ask for it, and adding a certificate isn't asking for that.
        let system = empty_store(e, text(e, "AndroidCAStore"))?;
        let names = e.call_object(system, c"aliases", c"()Ljava/util/Enumeration;", &[])?;
        while e.call_bool(names, c"hasMoreElements", c"()Z", &[])? {
            e.scope(|| {
                let name = e.call_object(names, c"nextElement", c"()Ljava/lang/Object;", &[])?;
                let alias = e.string_to_nova(name);
                if !alias.as_str().starts_with("system:") { return Ok(()); }
                let found = e.call_object(system, c"getCertificate", c"(Ljava/lang/String;)Ljava/security/cert/Certificate;", &[Value { l: name }])?;
                if found.is_null() { Ok(()) } else { add(alias.as_str(), found) }
            })?;
        }
    }
    #[cfg(not(target_os = "android"))]
    {
        let manager = e.array_item(trust_managers(e, Obj::NULL)?, 0)?;
        let issuers = e.call_object(manager, c"getAcceptedIssuers", c"()[Ljava/security/cert/X509Certificate;", &[])?;
        for i in 0..e.array_length(issuers)? {
            e.scope(|| add(&format!("system-{i}"), e.array_item(issuers, i)?))?;
        }
    }
    Ok(store)
}

fn certificate(e: &Env, der: &[u8]) -> Result<Obj, String> {
    e.making(|| {
        let factory = e.call_static_object(c"java/security/cert/CertificateFactory", c"getInstance",
                                           c"(Ljava/lang/String;)Ljava/security/cert/CertificateFactory;", &[text(e, "X.509")])?;
        let input = e.new_object(c"java/io/ByteArrayInputStream", c"([B)V", &[Value { l: e.vec_to_bytes(der) }])?;
        let made = e.call_object(factory, c"generateCertificate", c"(Ljava/io/InputStream;)Ljava/security/cert/Certificate;", &[Value { l: input }])?;
        if made.is_null() { Err("it isn't a certificate".into()) } else { Ok(made) }
    })
}

// ---------------------------------------------------------------- checking a certificate

const UNTRUSTED: &str = "the server's certificate isn't trusted";

/// The longest chain that is checked. The server chooses the length, before it's trusted, and each
/// certificate is a Java object: Android 7 ends the app when there are more than 512.
const LONGEST_CHAIN: usize = 16;

/// Check a server's certificate chain (leaf first) for a host name. HTTP/3 uses this.
pub fn verify_chain(chain: &[Vec<u8>], host: &str, opts: &ClientOptions) -> Result<(), String> {
    if chain.is_empty() { return Err("the server sent no certificate".into()); }
    if chain.len() > LONGEST_CHAIN {
        return Err(format!("{UNTRUSTED}: the server sent a chain of {} certificates, more than {LONGEST_CHAIN}", chain.len()));
    }
    let host = host.trim_start_matches('[').trim_end_matches(']');
    java(|e| {
        let trust = trust(e, opts)?;
        let certificates = chain.iter().map(|der| certificate(e, der)).collect::<Result<Vec<Obj>, String>>()
            .map_err(|m| format!("the server's certificate is damaged: {m}"))?;
        let array = e.new_array(c"java/security/cert/X509Certificate", &certificates)?;
        let (chain, kind) = (Value { l: array }, text(e, "UNKNOWN"));           // the kind of key exchange: TLS 1.3 has none
        #[cfg(target_os = "android")]
        // With the host: the app's settings can differ from host to host, and Android then refuses
        // to check a chain without one. It doesn't compare the host with the certificate.
        let checked = e.new_object(c"android/net/http/X509TrustManagerExtensions", c"(Ljavax/net/ssl/X509TrustManager;)V", &[Value { l: trust.manager.get() }])
            .and_then(|m| e.call_object(m, c"checkServerTrusted",
                                        c"([Ljava/security/cert/X509Certificate;Ljava/lang/String;Ljava/lang/String;)Ljava/util/List;",
                                        &[chain, kind, text(e, host)])).map(|_| ());
        #[cfg(not(target_os = "android"))]
        let checked = e.call_void(trust.manager.get(), c"checkServerTrusted", c"([Ljava/security/cert/X509Certificate;Ljava/lang/String;)V", &[chain, kind]);
        checked.map_err(|m| explain(&m, host).unwrap_or_else(|| format!("{UNTRUSTED}: {m}")))?;
        check_host(e, certificates[0], host)
    })
}

/// Says in plain words why Java refused a certificate, from the names of its exceptions and, where
/// they are the same, their texts. None: the certificate isn't what went wrong.
fn explain(error: &str, host: &str) -> Option<String> {
    let has = |parts: &[&str]| parts.iter().any(|p| error.contains(p));
    let why = if has(&["CertificateExpiredException"]) { "it has expired".into() }
        else if has(&["CertificateNotYetValidException"]) { "it isn't valid yet (is this device's clock right?)".into() }
        else if has(&["Trust anchor for certification path not found",                                           // Android
                      "unable to find valid certification path", "SunCertPathBuilderException"]) {               // OpenJDK
            "its issuer isn't known (a private CA has to be added as a trusted certificate)".into()
        }
        else if has(&["No subjectAltNames on the certificate match",                                             // Android
                      "No subject alternative", "No name matching"]) { wrong_name(host) }                        // OpenJDK
        else if has(&["java.security.cert."]) { error.to_string() }
        else { return None };
    Some(format!("{UNTRUSTED}: {why}"))
}

fn wrong_name(host: &str) -> String { format!("it isn't for the name {host}") }

/// Is the certificate for this host?
fn check_host(e: &Env, certificate: Obj, host: &str) -> Result<(), String> {
    let (mut dns, mut ips) = (Vec::new(), Vec::new());
    let names = e.call_object(certificate, c"getSubjectAlternativeNames", c"()Ljava/util/Collection;", &[])
        .map_err(|m| format!("the server's certificate is damaged: {m}"))?;
    if !names.is_null() {
        let each = e.call_object(names, c"iterator", c"()Ljava/util/Iterator;", &[])?;
        while e.call_bool(each, c"hasNext", c"()Z", &[])? {
            e.scope(|| {
                let name = e.call_object(each, c"next", c"()Ljava/lang/Object;", &[])?;          // a List: its kind and its value
                let item = |i| e.call_object(name, c"get", c"(I)Ljava/lang/Object;", &[Value { i }]);
                match e.call_int(item(0)?, c"intValue", c"()I", &[])? {
                    2 => dns.push(e.string_to_nova(item(1)?).to_string()),
                    7 => ips.extend(e.string_to_nova(item(1)?).as_str().parse::<IpAddr>()),
                    _ => {}
                }
                Ok(())
            })?;
        }
    }
    if host_matches(host, &dns, &ips) { Ok(()) } else { Err(format!("{UNTRUSTED}: {}", wrong_name(host))) }
}

/// Do a certificate's DNS names or IP addresses cover this host? `*` stands for the whole first
/// part of a name and nothing else, and an address has to be among the addresses.
pub fn host_matches(host: &str, dns: &[String], ips: &[IpAddr]) -> bool {
    let host = host.trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = host.parse::<IpAddr>() { return ips.contains(&ip); }
    if host.is_empty() { return false; }
    dns.iter().any(|name| match name.strip_prefix("*.") {
        None => name.eq_ignore_ascii_case(host),
        Some(rest) => rest.contains('.')
            && host.split_once('.').is_some_and(|(first, parent)| !first.is_empty() && parent.eq_ignore_ascii_case(rest)),
    })
}

// ---------------------------------------------------------------- a connection

/// A `ByteBuffer` and the `byte[]` under it, for the engine to read from or write to.
struct Buffer { array: Global, buffer: Global, size: usize }

impl Buffer {
    fn new(e: &Env, size: usize) -> Result<Buffer, String> {
        e.scope(|| {
            let array = e.vec_to_bytes(&vec![0; size]);
            let buffer = e.call_static_object(c"java/nio/ByteBuffer", c"wrap", c"([B)Ljava/nio/ByteBuffer;", &[Value { l: array }])?;
            Ok(Buffer { array: e.keep(array)?, buffer: e.keep(buffer)?, size })
        })
    }
    /// Empty, with room for all it can hold.
    fn clear(&self, e: &Env) -> Result<(), String> {
        e.call_object(self.buffer.get(), c"clear", c"()Ljava/nio/Buffer;", &[]).map(|_| ())
    }
    fn fill(&self, e: &Env, bytes: &[u8]) -> Result<(), String> {
        e.set_bytes(self.array.get(), bytes)?;
        self.clear(e)?;
        e.call_object(self.buffer.get(), c"limit", c"(I)Ljava/nio/Buffer;", &[Value { i: bytes.len() as i32 }]).map(|_| ())
    }
    /// How many bytes were read from it, or written to it.
    fn position(&self, e: &Env) -> Result<usize, String> {
        e.call_int(self.buffer.get(), c"position", c"()I", &[]).map(|n| n as usize)
    }
}

/// What the engine wants next (`HandshakeStatus`).
#[derive(Clone, Copy, PartialEq)]
enum Next { Nothing, Task, Wrap, Unwrap }

/// What one call of the engine did.
struct Turn { closed: bool, next: Next, progress: bool, full: bool }

struct Java {
    engine: Global,
    sock: TcpStream,
    plain_in: Buffer,               // what the engine encrypts ...
    sealed_out: Buffer,             // ... to this
    sealed_in: Buffer,              // what it decrypts ...
    plain_out: Buffer,              // ... to this
    received: Vec<u8>,              // from the server, not yet decrypted
    plain: Vec<u8>,                 // decrypted, not yet read
    out: Vec<u8>,                   // encrypted, not yet sent
    accepted: Option<usize>,        // how much of a `write` is in `out`, until all of it is sent
    alert: Option<u8>,              // why the server ended the handshake, if it said so openly
    alpn: Option<String>,
    ended: bool,                    // nothing more comes from the server
    closed: bool,                   // we closed the connection
}

fn name_of(e: &Env, constant: Obj) -> Result<String, String> {
    let name = e.call_object(constant, c"toString", c"()Ljava/lang/String;", &[])?;
    Ok(e.string_to_nova(name).to_string())
}

fn next(e: &Env, status: Obj) -> Result<Next, String> {
    Ok(match name_of(e, status)?.as_str() {
        "NOT_HANDSHAKING" | "FINISHED" => Next::Nothing,
        "NEED_TASK" => Next::Task,
        "NEED_WRAP" => Next::Wrap,
        "NEED_UNWRAP" | "NEED_UNWRAP_AGAIN" => Next::Unwrap,
        other => return Err(format!("Java's TLS is in an unknown state, {other}")),
    })
}

impl Java {
    fn next(&self, e: &Env) -> Result<Next, String> {
        e.scope(|| next(e, e.call_object(self.engine.get(), c"getHandshakeStatus", c"()Ljavax/net/ssl/SSLEngineResult$HandshakeStatus;", &[])?))
    }

    /// Calls `wrap` (encrypt) or `unwrap` (decrypt) once and takes what it made.
    fn turn(&mut self, e: &Env, wrap: bool) -> Result<Turn, String> {
        let (method, from, to, made) = if wrap { (c"wrap", &self.plain_in, &self.sealed_out, &mut self.out) }
            else { (c"unwrap", &self.sealed_in, &self.plain_out, &mut self.plain) };
        e.scope(|| {
            to.clear(e)?;
            let before = from.position(e)?;
            let r = e.call_object(self.engine.get(), method, c"(Ljava/nio/ByteBuffer;Ljava/nio/ByteBuffer;)Ljavax/net/ssl/SSLEngineResult;",
                                  &[Value { l: from.buffer.get() }, Value { l: to.buffer.get() }])?;
            // (not the result's own counts: Android 7's are wrong during the handshake)
            let (used, n) = (from.position(e)? - before, to.position(e)?);
            e.get_bytes(to.array.get(), n, made)?;
            let status = name_of(e, e.call_object(r, c"getStatus", c"()Ljavax/net/ssl/SSLEngineResult$Status;", &[])?)?;
            let next = next(e, e.call_object(r, c"getHandshakeStatus", c"()Ljavax/net/ssl/SSLEngineResult$HandshakeStatus;", &[])?)?;
            Ok(Turn { closed: status == "CLOSED", next, progress: used > 0 || n > 0, full: status == "BUFFER_OVERFLOW" })
        })
    }

    /// After a turn: gives the engine a larger buffer, or runs the work it left to do. Did either
    /// help it on?
    fn follow_up(&mut self, e: &Env, turn: &Turn, wrap: bool) -> Result<bool, String> {
        if turn.full && !turn.progress {
            let buffer = if wrap { &mut self.sealed_out } else { &mut self.plain_out };
            if buffer.size > 1 << 20 { return Err("Java's TLS wants a buffer of more than 1 MB".into()); }
            *buffer = Buffer::new(e, buffer.size * 2)?;
            return Ok(true);
        }
        if turn.next == Next::Task { self.run_tasks(e)?; return Ok(true); }
        Ok(turn.progress)
    }

    fn run_tasks(&self, e: &Env) -> Result<(), String> {
        loop {
            let more = e.scope(|| {
                let task = e.call_object(self.engine.get(), c"getDelegatedTask", c"()Ljava/lang/Runnable;", &[])?;
                if !task.is_null() { e.call_void(task, c"run", c"()V", &[])?; }
                Ok(!task.is_null())
            })?;
            if !more { return Ok(()); }
        }
    }

    /// Encrypts `data` (or, when it's empty, whatever the engine has to say) into `out`.
    fn wrap(&mut self, e: &Env, data: &[u8]) -> Result<(), String> {
        self.plain_in.fill(e, data)?;
        loop {
            let turn = self.turn(e, true)?;
            let rest = data.len() - self.plain_in.position(e)?;
            if turn.closed { return if rest == 0 { Ok(()) } else { Err("the TLS connection was closed".into()) }; }
            let helped = self.follow_up(e, &turn, true)?;
            if rest == 0 && !turn.full && turn.next != Next::Wrap { return Ok(()); }
            if !helped { return Err("Java's TLS doesn't take data now (the server started a new handshake?)".into()); }
        }
    }

    /// Decrypts the next record, which `has_record` found, into `plain`.
    fn unwrap(&mut self, e: &Env) -> Result<(), String> {
        let size = 5 + self.record_length();
        if self.received[0] == 21 && size == 7 && self.received[5] == 2 { self.alert = Some(self.received[6]); }
        self.sealed_in.fill(e, &self.received[..size])?;
        self.received.drain(..size);
        let mut tasks = false;
        loop {
            let turn = self.turn(e, false)?;
            tasks |= turn.next == Next::Task;
            if turn.closed { self.ended = true; return Ok(()); }
            let mut helped = self.follow_up(e, &turn, false)?;
            if turn.next == Next::Wrap { self.wrap(e, &[])?; helped = true; }
            if self.sealed_in.position(e)? == size && !turn.full { break; }
            if !helped { return Err("Java's TLS didn't take a whole record".into()); }
        }
        // Android 7 doesn't say CLOSED when the server says goodbye
        if self.plain.is_empty() && e.call_bool(self.engine.get(), c"isInboundDone", c"()Z", &[])? {
            self.ended = true;
            if tasks { self.wrap(e, &[])?; }            // a task that failed says so only in the next call
        }
        Ok(())
    }

    fn record_length(&self) -> usize { u16::from_be_bytes([self.received[3], self.received[4]]) as usize }

    /// Is there a whole TLS record in `received`?
    fn has_record(&self) -> Result<bool, String> {
        let r = &self.received;
        if r.first().is_some_and(|kind| !(20..=24).contains(kind)) || r.get(1).is_some_and(|major| *major != 3) {
            return Err("the server didn't answer like a TLS server".into());
        }
        if r.len() < 5 { return Ok(false); }
        if 5 + self.record_length() > RECORD { return Err("the server sent an oversized TLS record".into()); }
        Ok(r.len() >= 5 + self.record_length())
    }

    // ------------------------------------------------ the handshake, on a socket that blocks

    fn handshake(&mut self) -> Result<(), String> {
        // the socket's timeout is for one read; a server that sends a byte now and then has to end too
        let until = self.sock.read_timeout().ok().flatten().map(|t| Instant::now() + t);
        java(|e| e.call_void(self.engine.get(), c"beginHandshake", c"()V", &[]))?;
        loop {
            match java(|e| self.next(e))? {
                Next::Nothing => return Ok(()),
                Next::Task => java(|e| self.run_tasks(e))?,
                Next::Wrap => java(|e| self.wrap(e, &[]))?,
                Next::Unwrap => {
                    while !self.has_record()? { self.receive(until)?; }
                    java(|e| self.unwrap(e))?;
                }
            }
            if self.ended { return Err("the connection closed during the TLS handshake".into()); }
            self.sock.write_all(&self.out).map_err(handshake_error)?;
            self.out.clear();
        }
    }

    fn receive(&mut self, until: Option<Instant>) -> Result<(), String> {
        let mut some = [0u8; 16384];
        loop {
            if until.is_some_and(|t| Instant::now() >= t) { return Err(TIMED_OUT.into()); }
            match self.sock.read(&mut some) {
                Ok(0) => return Err("the connection closed during the TLS handshake".into()),
                Ok(n) => { self.received.extend_from_slice(&some[..n]); return Ok(()); }
                Err(e) if e.kind() == ErrorKind::Interrupted => {}
                Err(e) => return Err(handshake_error(e)),
            }
        }
    }

    /// Sends what's in `out`; false if the socket can't take all of it now.
    fn flush(&mut self) -> Result<bool, String> {
        while !self.out.is_empty() {
            match self.sock.write(&self.out) {
                Ok(0) => return Err("the TLS connection was closed".into()),
                Ok(n) => { self.out.drain(..n); }
                Err(e) if e.kind() == ErrorKind::WouldBlock => return Ok(false),
                Err(e) if e.kind() == ErrorKind::Interrupted => {}
                Err(e) => return Err(e.to_string()),
            }
        }
        Ok(true)
    }
}

const TIMED_OUT: &str = "the TLS handshake timed out";

fn handshake_error(e: std::io::Error) -> String {
    if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) { return TIMED_OUT.into(); }
    format!("the TLS handshake failed: {e}")
}

impl Engine for Java {
    fn read(&mut self, buf: &mut [u8]) -> Result<Io<usize>, String> {
        loop {
            if !self.plain.is_empty() {
                let n = buf.len().min(self.plain.len());
                buf[..n].copy_from_slice(&self.plain[..n]);
                self.plain.drain(..n);
                return Ok(Io::Done(n));
            }
            if self.ended || self.closed { return Ok(Io::Done(0)); }
            if self.has_record()? {
                java(|e| self.unwrap(e)).map_err(|m| format!("TLS read failed: {m}"))?;
                let _ = self.flush();                   // an answer to new keys; if it fails, so does the next write
                continue;
            }
            let mut some = [0u8; 16384];
            match self.sock.read(&mut some) {
                Ok(0) => self.ended = true,
                Ok(n) => self.received.extend_from_slice(&some[..n]),
                Err(e) if e.kind() == ErrorKind::WouldBlock => return Ok(Io::WantRead),
                Err(e) if e.kind() == ErrorKind::Interrupted => {}
                Err(e) if matches!(e.kind(), ErrorKind::ConnectionReset | ErrorKind::ConnectionAborted) => self.ended = true,
                Err(e) => return Err(e.to_string()),
            }
        }
    }

    fn write(&mut self, buf: &[u8]) -> Result<Io<usize>, String> {
        if self.closed { return Err("the TLS connection was closed".into()); }
        if self.accepted.is_none() {
            if !self.flush()? { return Ok(Io::WantWrite); }
            let n = buf.len().min(TEXT);
            java(|e| self.wrap(e, &buf[..n])).map_err(|m| format!("TLS write failed: {m}"))?;
            self.accepted = Some(n);
        }
        if !self.flush()? { return Ok(Io::WantWrite); }
        Ok(Io::Done(self.accepted.take().unwrap_or(0)))
    }

    fn alpn(&self) -> Option<String> { self.alpn.clone() }

    fn close(&mut self) {
        if self.closed { return; }
        self.closed = true;
        // This can run while another error travels out, so nothing may go wrong here. Android 7
        // forgets the goodbye (close_notify) when it closes; the server then sees the socket close.
        crate::run_deinit(|| {
            let _ = java(|e| {
                e.call_void(self.engine.get(), c"closeOutbound", c"()V", &[])?;
                self.wrap(e, &[])
            });
            let _ = self.flush();
            let _ = java(|e| e.call_void(self.engine.get(), c"closeInbound", c"()V", &[]));       // frees Android's side now
        });
    }
}

impl Drop for Java { fn drop(&mut self) { self.close(); } }

/// Run the client handshake on a connected socket (blocking, with timeouts).
pub fn client(sock: &TcpStream, host: &str, opts: &ClientOptions) -> Result<Box<dyn Engine>, String> {
    if opts.insecure { return unchecked(sock, host, opts); }
    let name = opts.server_name.as_deref().unwrap_or(host);
    let port = sock.peer_addr().map_or(0, |a| a.port());
    let own = sock.try_clone().map_err(|e| e.to_string())?;
    let (mut tls, has13) = java(|e| {
        let trust = trust(e, opts)?;
        // the name and the port also tell the engine which earlier session it can resume
        let engine = e.call_object(trust.context.get(), c"createSSLEngine", c"(Ljava/lang/String;I)Ljavax/net/ssl/SSLEngine;",
                                   &[text(e, name), Value { i: port as i32 }])?;
        e.call_void(engine, c"setUseClientMode", c"(Z)V", &[Value { z: 1 }])?;
        let has13 = set_up(e, engine, name, opts)?;
        let tls = Java {
            engine: e.keep(engine)?, sock: own,
            plain_in: Buffer::new(e, TEXT)?, sealed_out: Buffer::new(e, 2 * TEXT)?,
            sealed_in: Buffer::new(e, RECORD)?, plain_out: Buffer::new(e, 2 * TEXT)?,
            received: Vec::new(), plain: Vec::new(), out: Vec::new(), accepted: None, alert: None, alpn: None,
            ended: false, closed: false,
        };
        Ok((tls, has13))
    })?;
    if let Err(m) = tls.handshake() {
        let _ = java(|e| if tls.next(e)? == Next::Wrap { tls.wrap(e, &[]) } else { Ok(()) });       // tells the server why
        return Err(explain(&m, name).unwrap_or_else(|| match tls.alert {
            Some(70) if !has13 && !opts.max_tls12 =>
                "this server speaks only TLS 1.3, which needs Android 10 or newer".into(),
            Some(code) => format!("the TLS handshake failed: {}", crate::stdtls13::alert_text(code)),
            None if m.starts_with("java") => format!("the TLS handshake failed: {m}"),          // an exception
            None => m,
        }));
    }
    tls.alpn = java(|e| {
        let session = e.call_object(tls.engine.get(), c"getSession", c"()Ljavax/net/ssl/SSLSession;", &[])?;
        // Java gives no certificates for a handshake that didn't finish, and that's an error too
        let certificates = e.call_object(session, c"getPeerCertificates", c"()[Ljava/security/cert/Certificate;", &[])?;
        check_host(e, e.array_item(certificates, 0)?, name)?;
        if !e.has_method(tls.engine.get(), c"getApplicationProtocol", c"()Ljava/lang/String;")? { return Ok(None); }
        let chosen = e.call_object(tls.engine.get(), c"getApplicationProtocol", c"()Ljava/lang/String;", &[])?;
        Ok(Some(e.string_to_nova(chosen).to_string()).filter(|p| !p.is_empty()))
    })?;
    Ok(Box::new(tls))
}

/// Sets what the engine offers and checks. -> does this system have TLS 1.3?
fn set_up(e: &Env, engine: Obj, name: &str, opts: &ClientOptions) -> Result<bool, String> {
    let strings = |items: &[&str]| e.new_array(c"java/lang/String", &items.iter().map(|s| e.nova_to_string(s)).collect::<Vec<_>>());
    let supported = e.call_object(engine, c"getSupportedProtocols", c"()[Ljava/lang/String;", &[])?;
    let mut has13 = false;
    for i in 0..e.array_length(supported)? {
        e.scope(|| { has13 |= e.string_to_nova(e.array_item(supported, i)?).as_str() == "TLSv1.3"; Ok(()) })?;
    }
    let versions = strings(if has13 && !opts.max_tls12 { &["TLSv1.3", "TLSv1.2"] } else { &["TLSv1.2"] })?;

    let p = e.call_object(engine, c"getSSLParameters", c"()Ljavax/net/ssl/SSLParameters;", &[])?;
    e.call_void(p, c"setProtocols", c"([Ljava/lang/String;)V", &[Value { l: versions }])?;
    e.call_void(p, c"setEndpointIdentificationAlgorithm", c"(Ljava/lang/String;)V", &[text(e, "HTTPS")])?;
    // the name the server is told (SNI): only host names, an address isn't one
    let names = e.new_object(c"java/util/ArrayList", c"()V", &[])?;
    if name.parse::<IpAddr>().is_err() {
        let sni = e.new_object(c"javax/net/ssl/SNIHostName", c"([B)V", &[Value { l: e.vec_to_bytes(name.as_bytes()) }])
            .map_err(|m| format!("'{name}' isn't a host name that TLS can use: {m}"))?;
        e.call_bool(names, c"add", c"(Ljava/lang/Object;)Z", &[Value { l: sni }])?;
    }
    e.call_void(p, c"setServerNames", c"(Ljava/util/List;)V", &[Value { l: names }])?;
    // ALPN is there from Android 10 on; without it servers speak HTTP/1.1
    const ALPN: (&std::ffi::CStr, &std::ffi::CStr) = (c"setApplicationProtocols", c"([Ljava/lang/String;)V");
    if !opts.alpn.is_empty() && e.has_method(p, ALPN.0, ALPN.1)? {
        let protocols = strings(&opts.alpn.iter().map(|p| p.as_str()).collect::<Vec<_>>())?;
        e.call_void(p, ALPN.0, ALPN.1, &[Value { l: protocols }])?;
    }
    e.call_void(engine, c"setSSLParameters", c"(Ljavax/net/ssl/SSLParameters;)V", &[Value { l: p }])?;
    Ok(has13)
}

/// TLS without any check of the certificate. Java can do that only with a class that trusts
/// everyone, and Google Play refuses apps that have one, so Nova's own TLS 1.3 does it.
fn unchecked(sock: &TcpStream, host: &str, opts: &ClientOptions) -> Result<Box<dyn Engine>, String> {
    let only12 = || Err("without a certificate check, TLS on Android works only with servers that speak TLS 1.3, and this one speaks \
                         TLS 1.2: check its certificate (for a database: sslmode=verify-full, and sslrootcert= for a private CA)".into());
    if opts.max_tls12 { return only12(); }
    match crate::stdtls13::client(sock, host, opts, verify_chain) {
        Err(e) if e == crate::stdtls13::FALLBACK => only12(),
        r => r,
    }
}

// ---------------------------------------------------------------- servers

pub struct ServerCtx(());

const NO_SERVERS: &str = "HTTPS servers aren't supported on Android yet";
pub fn server_ctx(_: &ServerCert, _: &[String]) -> Result<ServerCtx, String> { Err(NO_SERVERS.into()) }
pub fn server(_: &TcpStream, _: &Arc<ServerCtx>) -> Result<Box<dyn Engine>, String> { Err(NO_SERVERS.into()) }

#[cfg(test)]
mod tests {
    use super::*;

    #[test] fn host_names() {
        let d = |xs: &[&str]| xs.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        assert!(host_matches("Shop.Example.com", &d(&["shop.example.com"]), &[]));
        assert!(host_matches("a.example.com", &d(&["*.example.com"]), &[]));
        assert!(!host_matches("a.b.example.com", &d(&["*.example.com"]), &[]));     // * is one label
        assert!(!host_matches("example.com", &d(&["*.example.com"]), &[]));
        assert!(!host_matches("a.example.com", &d(&["a*.example.com", "*"]), &[])); // only a whole first label
        assert!(host_matches("10.0.0.1", &[], &["10.0.0.1".parse().unwrap()]));
        assert!(!host_matches("10.0.0.1", &d(&["10.0.0.1"]), &[]));                 // an IP needs an IP entry
        assert!(!host_matches("10.0.0.1", &d(&["*.0.0.1"]), &[]));
        assert!(host_matches("[::1]", &[], &["::1".parse().unwrap()]));             // as in a URL
        assert!(!host_matches("shop.com", &d(&["*.com", "*."]), &[]));              // nobody owns every .com
        assert!(!host_matches(".example.com", &d(&["*.example.com"]), &[]));
        assert!(!host_matches("", &d(&["", "*"]), &[]));
        assert!(!host_matches("example.com", &[], &[]));
    }

    #[test] fn without_java() {
        let opts = ClientOptions::default();
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let sock = TcpStream::connect(l.local_addr().unwrap()).unwrap();
        let error = client(&sock, "example.com", &opts).err().unwrap();
        assert!(error.contains("only inside an Android app"), "{error}");
        let error = verify_chain(&[vec![0x30, 0]], "example.com", &opts).unwrap_err();
        assert!(error.contains("only inside an Android app"), "{error}");
    }
}
