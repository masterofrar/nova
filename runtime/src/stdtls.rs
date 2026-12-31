//! TLS on each operating system's own TLS stack: OpenSSL on Linux (loaded when first used, so
//! programs without TLS don't need it), SChannel on Windows, the Security framework on macOS and
//! Java's SSLEngine inside Android apps (tls_java.rs).
//!
//! Each backend is an `Engine` that does one non-blocking step at a time and says whether it
//! needs the socket to become readable or writable. `TlsStream` does the waiting outside its
//! lock, so one thread can read while another writes, and async code can wait without a thread.
use std::collections::VecDeque;
use std::future::Future;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::{Arc, Mutex};
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Poll, Waker};
use std::time::{Duration, Instant};
use crate::conc::reactor::{self, Raw};

pub enum Io<T> { Done(T), WantRead, WantWrite }

/// Use Nova's TLS 1.3 client? On macOS yes (NOVA_TLS13=0 turns it off); elsewhere only when
/// NOVA_TLS13=1 asks for it (for testing the engine).
fn use_tls13() -> bool {
    match std::env::var("NOVA_TLS13").as_deref() {
        Ok("0") => false,
        Ok("1") => true,
        _ => cfg!(target_os = "macos"),
    }
}

/// Check a server's certificate chain (leaf first) for a host name with the system's trust store
/// (plus any extra roots): SecTrust on macOS, CertGetCertificateChain on Windows, the trust manager
/// on Android, OpenSSL elsewhere.
/// Nova's own TLS 1.3 (macOS, HTTP/3) uses it.
pub fn verify_chain(chain: &[Vec<u8>], host: &str, opts: &ClientOptions) -> Result<(), String> {
    if chain.is_empty() { return Err("the server sent no certificate".into()); }
    checkable(host)?;
    #[cfg(any(target_os = "android", feature = "jvm"))]
    { crate::tls_java::verify_chain(chain, host, opts) }
    #[cfg(all(target_os = "macos", not(feature = "jvm")))]
    { apple::verify_chain(chain, host, opts) }
    #[cfg(all(windows, not(feature = "jvm")))]
    { schannel::verify_chain(chain, host, opts) }
    #[cfg(not(any(target_os = "macos", windows, target_os = "android", feature = "jvm")))]
    { openssl::verify_chain(chain, host, opts) }
}

fn verify13(chain: &[Vec<u8>], host: &str, opts: &ClientOptions) -> Result<(), String> { verify_chain(chain, host, opts) }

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
    pub system_tls: bool,                // always the system's TLS (never Nova's own TLS 1.3 client)
    pub max_tls12: bool,                 // TLS 1.2 at most (SQL Server's TLS inside TDS 7.4)
}

/// Everything in the options that decides which servers are accepted. A connection or a session
/// that is kept for later is only for connections with an equal key: it was checked by these
/// rules and no others.
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
pub struct TrustKey { pub roots: Vec<String>, pub only_these_roots: bool, pub insecure: bool, pub server_name: Option<String> }

impl TrustKey {
    /// For keeping what only has to do with the certificates, where each connection checks the name itself.
    #[cfg_attr(not(any(target_os = "android", feature = "jvm")), allow(dead_code))]
    pub fn whatever_the_name(self) -> TrustKey { TrustKey { server_name: None, ..self } }
}

/// A name to check a certificate against. The systems read some that aren't one in their own way:
/// for OpenSSL an empty name means no check, and one that starts with a dot any host below it.
fn checkable(name: &str) -> Result<(), String> {
    let bare = name.trim_start_matches('[').trim_end_matches(']');
    if bare.is_empty() { return Err("the server name to check the certificate against is empty".into()); }
    if bare.starts_with('.') || bare.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(format!("'{}' isn't a server name that a certificate can be checked against", name.escape_debug()));
    }
    Ok(())
}

impl ClientOptions {
    /// The name that the server's certificate has to be for.
    pub fn name_of<'a>(&'a self, host: &'a str) -> Result<&'a str, String> {
        let name = self.server_name.as_deref().unwrap_or(host);
        checkable(name).map(|_| name)
    }
    pub fn trust_key(&self) -> TrustKey {
        // (all fields by name, so that nobody adds one without thinking of this)
        let ClientOptions { roots_pem, only_these_roots, insecure, server_name, alpn: _, system_tls: _, max_tls12: _ } = self;
        let mut roots = roots_pem.clone();                // `Http.trust` may be called with the same one again
        roots.sort();
        roots.dedup();
        TrustKey { roots, only_these_roots: *only_these_roots, insecure: *insecure, server_name: server_name.clone() }
    }
}

/// A server's certificate chain and private key.
#[derive(Clone)]
pub enum ServerCert {
    Pem { chain: String, key: String },
    Pkcs12 { data: Vec<u8>, password: String },
}

/// Notices whether what is written to a socket moves: the system takes more of it, or the other side
/// takes some of what the system holds.
pub(crate) struct Moving { raw: Raw, first: u64, last: Option<((u64, i32), Instant)>, begun: Instant, log: Vec<String> }
/// How often to look.
pub(crate) const LOOK: Duration = Duration::from_millis(100);
impl Moving {
    /// `written`: how much the system had taken before.
    pub(crate) fn new(raw: Raw, written: u64) -> Moving { Moving { raw, first: written, last: None, begun: Instant::now(), log: vec![] } }
    /// For how long nothing has moved, `written` bytes having been taken by the system. (The first
    /// call starts the clock.)
    pub(crate) fn still_for(&mut self, written: u64) -> Duration {
        let (now, seen) = (Instant::now(), (written, reactor::unsent(self.raw)));
        match self.last {
            Some((last, since)) if last == seen => now - since,
            _ => {
                self.last = Some((seen, now));
                let line = format!("{:.1}s:{}+{}", (now - self.begun).as_secs_f64(), self.taken() / 1000, seen.1 / 1000);
                if self.log.len() < 200 { self.log.push(line); }
                Duration::ZERO
            }
        }
    }
    pub(crate) fn gave_up(&self) { eprintln!("GAVE UP after {:.1} s; moves (at s: KB taken + KB unsent): {}", self.begun.elapsed().as_secs_f64(), self.log[self.log.len().saturating_sub(14)..].join(" ")); }
    /// How much the other side's system had taken when something last moved.
    pub(crate) fn taken(&self) -> u64 {
        self.last.map_or(0, |((written, unsent), _)| (written - self.first).saturating_sub(unsent.max(0) as u64))
    }
}

/// Whose turn it is to write on a connection (another one says who reads). A write is many engine steps with waits between
/// them, and the bytes of two writes mustn't mix, so one goes on at a time, from start to end.
/// Writers stand in one line, threads and async code alike, and are served as they came.
pub(crate) struct Turns { state: Mutex<TurnState>, says: &'static Says, pass: Duration }

#[derive(Default)]
struct TurnState {
    taken: bool,
    ended: Option<&'static str>,             // why nothing more can be written
    line: VecDeque<(u64, Waker)>,            // who waits, the next one first
    places: u64,                             // places given out so far
    passed: Option<Instant>,                 // when a turn was first taken past the one that is now first in line
}

/// For how long readers may go past a waiting one. Lines often lie ready, and handing each over to
/// the thread that waits longest takes far more time than reading it.
const READERS_PASS: Duration = Duration::from_millis(1);

/// What a connection says when something ends it.
struct Says { cut_off: &'static str, closed: &'static str, timed_out: &'static str }
static TLS: Says = Says {
    cut_off: "an earlier write on this TLS connection stopped part-way, so nothing more can be sent on it",
    closed: "the TLS connection was closed", timed_out: "the TLS connection timed out",
};
static TCP: Says = Says {
    cut_off: "an earlier write on this connection stopped part-way, so nothing more can be sent on it",
    closed: "the connection was closed", timed_out: "the connection timed out",
};
impl Says { fn late(&self) -> std::io::Error { std::io::Error::new(std::io::ErrorKind::TimedOut, self.timed_out) } }

/// One write's turn. Dropping it after the write has `started` and before `done` means that the write
/// stopped part-way.
pub(crate) struct Turn<'a> { turns: &'a Turns, started: bool }

/// A writer's place in the line. It leaves the line when this is dropped, for whatever reason: it
/// got its turn, ran out of time, or was cancelled, even with the turn free and itself the next.
struct Place<'a> { turns: &'a Turns, number: u64 }

impl Turns {
    fn new(says: &'static Says, pass: Duration) -> Turns { Turns { state: Default::default(), says, pass } }
    fn state(&self) -> std::sync::MutexGuard<'_, TurnState> { self.state.lock().unwrap_or_else(|e| e.into_inner()) }

    /// Has writing ended for good?
    fn check(&self) -> std::io::Result<()> { self.state().ended.map_or(Ok(()), |why| Err(io_err(why.into()))) }

    /// Changes the state and wakes whoever can go on now: the next in line if the turn is free, or
    /// everyone if writing has ended. A free turn belongs to the first in line but isn't handed to
    /// it, so it can't get lost with a writer that never comes to take it.
    fn change(&self, f: impl FnOnce(&mut TurnState)) {
        let mut state = self.state();
        f(&mut state);
        let n = if state.ended.is_some() { state.line.len() } else if state.taken { 0 } else { 1 };
        let wake: Vec<Waker> = state.line.iter().take(n).map(|(_, w)| w.clone()).collect();
        drop(state);
        for w in wake { w.wake(); }
    }

    /// The turn at once, if it's free and nobody waits for it, or not yet for long.
    fn take_free(&self) -> std::io::Result<Option<Turn<'_>>> {
        let mut state = self.state();
        if let Some(why) = state.ended { return Err(io_err(why.into())); }
        if state.taken { return Ok(None); }
        if !state.line.is_empty() && (self.pass.is_zero() || state.passed.get_or_insert_with(Instant::now).elapsed() > self.pass) { return Ok(None); }
        state.taken = true;
        Ok(Some(Turn { turns: self, started: false }))
    }

    /// Joins the line, at its end.
    fn line_up(&self, waker: Waker) -> Place<'_> {
        let mut state = self.state();
        state.places += 1;
        let number = state.places;
        state.line.push_back((number, waker));
        Place { turns: self, number }
    }

    /// Waits for a turn, on this thread, for as long as `timeout` says.
    pub(crate) fn take(&self, timeout: Option<Duration>) -> std::io::Result<Turn<'_>> {
        let until = timeout.map(|t| Instant::now() + t);
        // (it looks around once a second, to notice that the task was cancelled)
        self.take_while(Duration::from_secs(1), || until.map(|t| t.saturating_duration_since(Instant::now())))
    }

    /// Waits for a turn for as long as `left` gives time (None: for ever), and asks it again after `every`.
    fn take_while(&self, every: Duration, mut left: impl FnMut() -> Option<Duration>) -> std::io::Result<Turn<'_>> {
        if let Some(turn) = self.take_free()? { return Ok(turn); }
        struct Unpark(std::thread::Thread);
        impl std::task::Wake for Unpark { fn wake(self: Arc<Self>) { self.0.unpark() } }
        let place = self.line_up(Waker::from(Arc::new(Unpark(std::thread::current()))));
        loop {
            if let Some(turn) = place.take()? { return Ok(turn); }
            let left = left();
            if left.is_some_and(|l| l.is_zero()) { return Err(self.says.late()); }
            let wait = left.unwrap_or(Duration::MAX).min(every);
            crate::conc::blocking(|| std::thread::park_timeout(wait));
            crate::conc::check_cancelled();
        }
    }

    /// The same in async code: waiting gives the thread back.
    pub(crate) async fn take_async(&self, timeout: Option<Duration>) -> std::io::Result<Turn<'_>> {
        if let Some(turn) = self.take_free()? { return Ok(turn); }
        let mut late = timeout.map(|t| crate::conc::delay_async(t.as_millis().min(i64::MAX as u128) as i64));
        let mut place = None;
        std::future::poll_fn(|cx| {
            crate::conc::check_cancelled();
            let place = place.get_or_insert_with(|| self.line_up(cx.waker().clone()));
            place.wake_with(cx.waker());
            if let Some(turn) = place.take()? { return Poll::Ready(Ok(turn)); }
            match &mut late {
                Some(late) => std::pin::Pin::new(late).poll(cx).map(|_| Err(self.says.late())),
                None => Poll::Pending,
            }
        }).await
    }
}

impl<'a> Place<'a> {
    /// The turn, if it's free and this is the first in line.
    fn take(&self) -> std::io::Result<Option<Turn<'a>>> {
        let mut state = self.turns.state();
        if let Some(why) = state.ended { return Err(io_err(why.into())); }
        if state.taken || state.line.front().is_none_or(|(n, _)| *n != self.number) { return Ok(None); }
        state.taken = true;
        state.passed = None;
        state.line.pop_front();
        Ok(Some(Turn { turns: self.turns, started: false }))
    }

    /// An async task can be polled with another waker than last time.
    fn wake_with(&self, waker: &Waker) {
        if let Some((_, w)) = self.turns.state().line.iter_mut().find(|(n, _)| *n == self.number) { w.clone_from(waker); }
    }
}
impl Drop for Place<'_> {
    fn drop(&mut self) {
        let waits = self.turns.state().line.iter().any(|(n, _)| *n == self.number);
        if waits { self.turns.change(|s| s.line.retain(|(n, _)| *n != self.number)); }
    }
}

impl Turn<'_> {
    fn done(mut self) { self.started = false; }
}
impl Drop for Turn<'_> {
    fn drop(&mut self) {
        let cut_off = self.started;
        self.turns.change(|s| {
            s.taken = false;
            if cut_off && s.ended.is_none() { s.ended = Some(self.turns.says.cut_off); }
        });
    }
}

/// A TCP connection without TLS, as an engine: every step is one call that doesn't wait.
struct Plain(TcpStream);
impl Plain {
    fn step(mut f: impl FnMut() -> std::io::Result<usize>, wait: Io<usize>) -> Result<Io<usize>, String> {
        loop {
            return match f() {
                Ok(n) => Ok(Io::Done(n)),
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => Ok(wait),
                Err(e) => Err(e.to_string()),
            };
        }
    }
}
impl Engine for Plain {
    fn read(&mut self, buf: &mut [u8]) -> Result<Io<usize>, String> { Self::step(|| self.0.read(buf), Io::WantRead) }
    fn write(&mut self, buf: &[u8]) -> Result<Io<usize>, String> {
        let part = if cfg!(windows) { &buf[..buf.len().min(1 << 16)] } else { buf };       // (it would take all of it into memory)
        Self::step(|| self.0.write(part), Io::WantWrite)
    }
    fn alpn(&self) -> Option<String> { None }
    fn close(&mut self) {}
}

/// A connection with TLS, or with `plain` one over TCP alone. Both wait, take turns to write, and
/// are closed in the same way.
pub struct TlsStream {
    engine: Mutex<Box<dyn Engine>>,
    turns: Turns,
    /// Who reads: one at a time, for whoever keeps what was read and not asked for yet.
    pub(crate) readers: Turns,
    written: AtomicU64,
    closed: reactor::Closed,
    sock: TcpStream,
    raw: Raw,
    timeout: Mutex<Option<Duration>>,
    pub peer: String,
    alpn: Option<String>,
    says: &'static Says,
}

#[cfg(unix)]
pub(crate) fn raw_of(s: &TcpStream) -> Raw { use std::os::fd::AsRawFd; s.as_raw_fd() }
#[cfg(windows)]
pub(crate) fn raw_of(s: &TcpStream) -> Raw { use std::os::windows::io::AsRawSocket; s.as_raw_socket() as usize }

fn io_err(m: String) -> std::io::Error { std::io::Error::other(m) }

impl TlsStream {
    fn finish(sock: TcpStream, engine: Box<dyn Engine>) -> Result<TlsStream, String> { Self::with(sock, engine, &TLS) }

    /// A connected socket as it is, without TLS.
    pub fn plain(sock: TcpStream) -> Result<TlsStream, String> {
        let engine = Plain(sock.try_clone().map_err(|e| e.to_string())?);
        engine.0.set_nonblocking(true).map_err(|e| e.to_string())?;      // (on Windows a clone has its own setting)
        Self::with(sock, Box::new(engine), &TCP)
    }

    fn with(sock: TcpStream, engine: Box<dyn Engine>, says: &'static Says) -> Result<TlsStream, String> {
        sock.set_nonblocking(true).map_err(|e| e.to_string())?;
        let peer = sock.peer_addr().map(|a| a.to_string()).unwrap_or_default();
        let alpn = engine.alpn();
        Ok(TlsStream { raw: raw_of(&sock), engine: Mutex::new(engine), turns: Turns::new(says, Duration::ZERO), readers: Turns::new(says, READERS_PASS), written: AtomicU64::new(0), closed: Default::default(), sock, timeout: Mutex::new(None), peer, alpn, says })
    }

    /// Run the client handshake on a connected socket, for as long as `timeout` says at most. `host`
    /// is checked against the certificate.
    pub fn connect(mut sock: TcpStream, host: &str, opts: &ClientOptions, timeout: Duration) -> Result<TlsStream, String> {
        let until = later(timeout);
        opts.name_of(host)?;
        if use_tls13() && !opts.system_tls {
            // Nova's own TLS 1.3 client (macOS: Apple's SecureTransport has no TLS 1.3)
            match crate::stdtls13::client(&Shaking::until(&sock, until)?, host, opts, verify13) {
                Ok(engine) => return Self::finish(sock, engine),
                Err(e) if e == crate::stdtls13::FALLBACK => {
                    // the server speaks only TLS 1.2 (or no algorithm fits): reconnect and use the system's TLS
                    let addr = sock.peer_addr().map_err(|e| e.to_string())?;
                    let left = until.saturating_duration_since(Instant::now());
                    if left.is_zero() { return Err(HANDSHAKE_LATE.into()); }
                    sock = TcpStream::connect_timeout(&addr, left).map_err(|e| format!("can't reconnect to {}: {}", addr, e))?;
                    let _ = sock.set_nodelay(true);
                }
                Err(e) => return Err(e),
            }
        }
        let engine = backend::client(&Shaking::until(&sock, until)?, host, opts)?;
        Self::finish(sock, engine)
    }

    /// Run the server handshake on an accepted socket, for as long as `timeout` says at most.
    pub fn accept(sock: TcpStream, cfg: &Arc<backend::ServerCtx>, timeout: Duration) -> Result<TlsStream, String> {
        let engine = backend::server(&Shaking::new(&sock, timeout)?, cfg)?;
        Self::finish(sock, engine)
    }

    /// The same, but a handshake that fails gives a connection that has ended: reading finds its end
    /// and writing says why.
    pub fn accept_or_ended(sock: TcpStream, cfg: &Arc<backend::ServerCtx>, timeout: Duration) -> Result<TlsStream, String> {
        match Shaking::new(&sock, timeout).and_then(|s| backend::server(&s, cfg)) {
            Ok(engine) => Self::finish(sock, engine),
            Err(why) => {
                let ended = Self::finish(sock, Box::new(Failed(why)))?;
                let _ = ended.sock.shutdown(std::net::Shutdown::Both);
                Ok(ended)
            }
        }
    }

    pub fn alpn(&self) -> Option<String> { self.alpn.clone() }
    pub fn set_timeout(&self, t: Option<Duration>) {
        if std::ptr::eq(self.says, &TCP) && t.is_some_and(|t| t.is_zero()) { return; }       // a socket takes no such timeout, and keeps its own
        *self.timeout.lock().unwrap() = t;
    }
    pub(crate) fn timeout(&self) -> Option<Duration> { *self.timeout.lock().unwrap() }
    pub fn raw(&self) -> Raw { self.raw }
    /// How much of what was written the system (or the TLS engine) has taken so far.
    pub(crate) fn written(&self) -> u64 { self.written.load(Ordering::Relaxed) }

    /// Runs a step until it's done; each wait for the socket may take as long as `timeout` says.
    pub(crate) fn drive<T>(&self, timeout: Option<Duration>, mut step: impl FnMut(&mut dyn Engine) -> Result<Io<T>, String>) -> std::io::Result<T> {
        loop {
            match self.step(&mut step)? {
                Ok(v) => return Ok(v),
                Err(ev) => if !reactor::wait_ready(self.raw, ev, timeout, &self.closed) { return Err(self.says.late()); },
            }
        }
    }

    /// One step: its result, or what the socket has to be ready for before the next one.
    fn step<T>(&self, step: &mut impl FnMut(&mut dyn Engine) -> Result<Io<T>, String>) -> std::io::Result<Result<T, i16>> {
        let closed = self.closed.is_set();
        let r = { let mut e = self.engine.lock().unwrap(); step(&mut **e) };
        let ev = match r.map_err(io_err)? {
            Io::Done(v) => return Ok(Ok(v)),
            Io::WantRead => reactor::READ,
            Io::WantWrite => reactor::WRITE,
        };
        if closed { return Err(io_err(self.says.closed.into())); }       // nothing will ever make it ready
        Ok(Err(ev))
    }

    /// `drive` for async code: waiting for the socket gives the thread back, and so do many steps
    /// without a wait.
    pub(crate) async fn drive_async(&self, timeout: Option<Duration>, mut step: impl FnMut(&mut dyn Engine) -> Result<Io<usize>, String>) -> std::io::Result<usize> {
        loop {
            std::future::poll_fn(|cx| crate::conc::poll_turn(cx, crate::conc::SOCKET_CALL)).await;
            match self.step(&mut step)? {
                Ok(n) => { crate::conc::moved(n); return Ok(n); }
                Err(ev) => if !reactor::ready_within(self.raw, ev, timeout, &self.closed).await { return Err(self.says.late()); },
            }
        }
    }

    pub fn read_some(&self, buf: &mut [u8]) -> std::io::Result<usize> {
        let timeout = *self.timeout.lock().unwrap();
        self.drive(timeout, |e| e.read(buf))
    }

    /// Writes all of `buf`, after any write that another thread has begun, with the timeout that is
    /// set now, whatever is set while it runs. If this stops part-way (a timeout), nothing more can
    /// be written on a TLS connection; reading goes on.
    pub fn write_all_bytes(&self, mut buf: &[u8]) -> std::io::Result<()> {
        let timeout = *self.timeout.lock().unwrap();
        let mut turn = self.turns.take(timeout)?;
        while !buf.is_empty() {
            match self.drive(timeout, |e| self.write_step(&mut turn, e, buf)) {
                Ok(n) => buf = &buf[n..],
                Err(e) => { self.stopped(turn, &e); return Err(e); }
            }
        }
        turn.done();
        Ok(())
    }

    /// Writes something last, before `close`, behind the writes that are under way. It gives up when
    /// nothing has moved for a second, as the other side may have stopped reading, and after ten in all.
    /// A cancelled task says goodbye too.
    pub fn write_last(&self, buf: &[u8]) -> std::io::Result<()> {
        crate::conc::uncancelled(|| self.write_while_it_moves(buf, |_| Duration::from_secs(1), Some(Duration::from_secs(10))))
    }

    /// Writes all of `buf`, however long that takes (or as long as `all` says), and gives up when the
    /// other side has taken nothing for the time that `patience` gives, knowing how much it had taken.
    pub fn write_while_it_moves(&self, mut buf: &[u8], patience: impl Fn(u64) -> Duration, all: Option<Duration>) -> std::io::Result<()> {
        let start = Instant::now();
        let mut moving = Moving::new(self.raw, self.written());
        let mut left = || {
            let still = moving.still_for(self.written());
            let left = patience(moving.taken()).saturating_sub(still);
            if left.is_zero() && still > Duration::from_secs(2) { moving.gave_up(); }
            all.map_or(left, |all| left.min(all.saturating_sub(start.elapsed())))
        };
        let mut turn = self.turns.take_while(LOOK, || Some(left()))?;
        while !buf.is_empty() {
            match self.step(&mut |e: &mut dyn Engine| self.write_step(&mut turn, e, buf))? {
                Ok(n) => buf = &buf[n..],
                Err(ev) => {
                    let left = left();
                    if left.is_zero() { return Err(self.says.late()); }
                    reactor::wait_ready(self.raw, ev, Some(left.min(LOOK)), &self.closed);
                }
            }
        }
        turn.done();
        Ok(())
    }

    /// A write has stopped part-way. Over TCP alone, a program may go on after a timeout, as with any
    /// socket; TLS can't, and nobody can after a write that was cancelled.
    fn stopped(&self, turn: Turn, why: &std::io::Error) {
        if std::ptr::eq(self.says, &TCP) && why.kind() == std::io::ErrorKind::TimedOut { turn.done(); }
    }

    /// One step of a write; `close` may have come between two of them. It takes a block at most: the
    /// system may have room for ever more, as the other side reads.
    ///
    /// Only here does a write begin: one that ends before does no harm to the connection. Over TCP
    /// it has begun when the system has taken bytes. Over TLS it has with its first step, whatever
    /// that says: a record may be ready in the engine, or half sent, and only this write can go on.
    fn write_step(&self, turn: &mut Turn, e: &mut dyn Engine, buf: &[u8]) -> Result<Io<usize>, String> {
        self.turns.check().map_err(|e| e.to_string())?;
        turn.started |= std::ptr::eq(self.says, &TLS);
        let r = e.write(&buf[..buf.len().min(1 << 18)])?;
        turn.started |= matches!(r, Io::Done(n) if n > 0);
        if let Io::Done(n) = r { self.written.fetch_add(n as u64, Ordering::Relaxed); }
        Ok(r)
    }

    /// The same, for async code: waiting for the socket gives the thread back.
    pub async fn read_async(&self, buf: &mut [u8]) -> std::io::Result<usize> { self.drive_async(None, |e| e.read(buf)).await }

    pub async fn write_async(&self, mut buf: &[u8]) -> std::io::Result<()> {
        let timeout = *self.timeout.lock().unwrap();
        std::future::poll_fn(|cx| crate::conc::poll_turn(cx, 1)).await;      // (an empty write does nothing else)
        let mut turn = self.turns.take_async(timeout).await?;
        while !buf.is_empty() {
            match self.drive_async(timeout, |e| self.write_step(&mut turn, e, buf)).await {
                Ok(n) => buf = &buf[n..],
                Err(e) => { self.stopped(turn, &e); return Err(e); }
            }
        }
        turn.done();
        Ok(())
    }

    /// Closes the connection at once. A write that is still going on, or waits for its turn, fails,
    /// and a read ends.
    pub fn close(&self) {
        self.turns.change(|s| s.ended = Some(self.says.closed));
        self.engine.lock().unwrap_or_else(|e| e.into_inner()).close();
        let _ = self.sock.shutdown(std::net::Shutdown::Both);
        self.closed.set(self.raw);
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

// ---------------------------------------------------------------- handshakes

/// How long a server gives a client for the whole handshake.
pub const SERVER_HANDSHAKE: Duration = Duration::from_secs(if cfg!(test) { 4 } else { 10 });

const HANDSHAKE_LATE: &str = "the TLS handshake timed out";

/// A connected socket during a handshake. Reading and writing wait for the other side, but all waits
/// together end at one point in time, so a side that sends a byte now and then can't go on for ever.
pub struct Shaking<'a> { pub sock: &'a TcpStream, until: Instant }

impl<'a> Shaking<'a> {
    /// The socket doesn't block from here on.
    pub fn new(sock: &'a TcpStream, timeout: Duration) -> Result<Shaking<'a>, String> { Self::until(sock, later(timeout)) }
    fn until(sock: &'a TcpStream, until: Instant) -> Result<Shaking<'a>, String> {
        sock.set_nonblocking(true).map_err(|e| e.to_string())?;
        Ok(Shaking { sock, until })
    }

    /// Waits until the socket is ready (READ or WRITE). It's an error when the time is up, also with
    /// the socket ready. A cancelled task finishes its handshake or runs out of time.
    pub(crate) fn wait(&self, ev: i16) -> Result<(), String> {
        let left = self.until.saturating_duration_since(Instant::now());
        let ready = !left.is_zero() && crate::conc::uncancelled(|| reactor::wait_ready(raw_of(self.sock), ev, Some(left), &Default::default()));
        if ready { Ok(()) } else { Err(HANDSHAKE_LATE.into()) }
    }

    fn step(&self, ev: i16, mut f: impl FnMut() -> std::io::Result<usize>) -> Result<usize, String> {
        loop {
            match f() {
                Ok(n) => return Ok(n),
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => self.wait(ev)?,
                Err(e) => return Err(format!("the TLS handshake failed: {e}")),
            }
        }
    }

    /// Adds what comes next to `into`; the end of the connection is an error.
    pub(crate) fn read_more(&self, into: &mut Vec<u8>) -> Result<(), String> {
        if Instant::now() >= self.until { return Err(HANDSHAKE_LATE.into()); }       // however fast it talks
        let mut some = [0u8; 16384];
        match self.step(reactor::READ, || { let mut sock = self.sock; sock.read(&mut some) })? {
            0 => Err("the connection closed during the TLS handshake".into()),
            n => { into.extend_from_slice(&some[..n]); Ok(()) }
        }
    }

    pub(crate) fn send_all(&self, mut data: &[u8]) -> Result<(), String> {
        while !data.is_empty() {
            match self.step(reactor::WRITE, || { let mut sock = self.sock; sock.write(data) })? {
                0 => return Err("the connection closed during the TLS handshake".into()),
                n => data = &data[n..],
            }
        }
        Ok(())
    }
}

/// The point in time after `timeout`, or in a year when that is further than a clock goes.
fn later(timeout: Duration) -> Instant {
    let now = Instant::now();
    now.checked_add(timeout).unwrap_or(now + Duration::from_secs(365 * 86400))
}

/// Stands for a connection whose handshake failed: nothing comes from it, and a write says why.
struct Failed(String);
impl Engine for Failed {
    fn read(&mut self, _: &mut [u8]) -> Result<Io<usize>, String> { Ok(Io::Done(0)) }
    fn write(&mut self, _: &[u8]) -> Result<Io<usize>, String> { Err(self.0.clone()) }
    fn alpn(&self) -> Option<String> { None }
    fn close(&mut self) {}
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

#[cfg_attr(any(target_os = "android", feature = "jvm"), allow(dead_code))]
fn alpn_wire(protos: &[String]) -> Vec<u8> {
    let mut w = Vec::new();
    for p in protos { if !p.is_empty() && p.len() < 256 { w.push(p.len() as u8); w.extend_from_slice(p.as_bytes()); } }
    w
}

// ================================================================ OpenSSL (Linux; servers on macOS)

#[cfg(all(unix, not(any(target_os = "android", feature = "jvm"))))]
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
                /// Look each name up in exactly these libraries (never the whole process: macOS also
                /// has Apple's private BoringSSL loaded, with the same function names).
                unsafe fn load(hs: &[P]) -> Result<Api, String> {
                    Ok(Api { $($name: {
                        let n = CString::new(stringify!($name)).unwrap();
                        let f = hs.iter().map(|h| unsafe { dlsym(*h, n.as_ptr()) }).find(|f| !f.is_null()).unwrap_or(std::ptr::null_mut());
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
        d2i_X509: fn(P, *mut *const u8, c_long) -> P;
        X509_STORE_new: fn() -> P;
        X509_STORE_free: fn(P) -> ();
        X509_STORE_set_default_paths: fn(P) -> c_int;
        X509_STORE_CTX_new: fn() -> P;
        X509_STORE_CTX_free: fn(P) -> ();
        X509_STORE_CTX_init: fn(P, P, P, P) -> c_int;
        X509_STORE_CTX_get0_param: fn(P) -> P;
        X509_STORE_CTX_set_purpose: fn(P, c_int) -> c_int;
        X509_STORE_CTX_get_error: fn(P) -> c_int;
        X509_VERIFY_PARAM_set1_host: fn(P, *const c_char, usize) -> c_int;
        X509_verify_cert: fn(P) -> c_int;
        OPENSSL_sk_new_null: fn() -> P;
        OPENSSL_sk_push: fn(P, P) -> c_int;
    }

    fn d2i(a: &Api, der: &[u8]) -> P {
        let mut p = der.as_ptr();
        unsafe { (a.d2i_X509)(std::ptr::null_mut(), &mut p, der.len() as c_long) }
    }

    /// Check a certificate chain (leaf first, DER) for a host with OpenSSL's verifier.
    #[allow(dead_code)]
    pub fn verify_chain(chain: &[Vec<u8>], host: &str, opts: &ClientOptions) -> Result<(), String> {
        let a = api()?;
        unsafe {
            let store = (a.X509_STORE_new)();
            if !opts.only_these_roots { (a.X509_STORE_set_default_paths)(store); }
            for pem in &opts.roots_pem {
                for der in pem_blocks(pem, "CERTIFICATE") {
                    let x = d2i(a, &der);
                    if !x.is_null() { (a.X509_STORE_add_cert)(store, x); (a.X509_free)(x); }
                }
            }
            let certs: Vec<P> = chain.iter().map(|d| d2i(a, d)).collect();
            let free_all = |certs: &[P]| { for &c in certs { if !c.is_null() { (a.X509_free)(c) } } (a.X509_STORE_free)(store); };
            if certs.iter().any(|c| c.is_null()) { free_all(&certs); return Err("the server's certificate is damaged".into()); }
            let untrusted = (a.OPENSSL_sk_new_null)();
            for &c in &certs[1..] { (a.OPENSSL_sk_push)(untrusted, c); }
            let ctx = (a.X509_STORE_CTX_new)();
            (a.X509_STORE_CTX_init)(ctx, store, certs[0], untrusted);
            (a.X509_STORE_CTX_set_purpose)(ctx, 2);                      // X509_PURPOSE_SSL_SERVER
            let param = (a.X509_STORE_CTX_get0_param)(ctx);
            let name = CString::new(host.trim_start_matches('[').trim_end_matches(']')).unwrap_or_default();
            if host.trim_start_matches('[').trim_end_matches(']').parse::<std::net::IpAddr>().is_ok() {
                (a.X509_VERIFY_PARAM_set1_ip_asc)(param, name.as_ptr());
            } else {
                (a.X509_VERIFY_PARAM_set1_host)(param, name.as_ptr(), 0);
            }
            let ok = (a.X509_verify_cert)(ctx);
            let err = (a.X509_STORE_CTX_get_error)(ctx);
            (a.X509_STORE_CTX_free)(ctx);
            (a.OPENSSL_sk_free)(untrusted);
            free_all(&certs);
            if ok == 1 { return Ok(()); }
            let why = std::ffi::CStr::from_ptr((a.X509_verify_cert_error_string)(err as c_long)).to_string_lossy().into_owned();
            Err(format!("the server's certificate isn't trusted: {}", why))
        }
    }

    const RTLD_NOW: c_int = 2;
    #[cfg(target_os = "linux")]
    const RTLD_LOCAL: c_int = 0;
    #[cfg(not(target_os = "linux"))]
    const RTLD_LOCAL: c_int = 0x4;

    /// Tells OpenSSL to leave its memory alone when the program ends: a thread that is in the middle of
    /// a handshake then would crash. Only its first call of all counts, so this comes before any other.
    /// Libraries from before this option (1.1.1b) ignore it, and one without the function is left as it is.
    unsafe fn stay_at_exit(crypto: P) {
        const NO_ATEXIT: u64 = 0x0008_0000;
        let f = unsafe { dlsym(crypto, c"OPENSSL_init_crypto".as_ptr()) };
        if f.is_null() { return; }
        let init = unsafe { std::mem::transmute::<P, unsafe extern "C" fn(u64, P) -> c_int>(f) };
        unsafe { init(NO_ATEXIT, std::ptr::null_mut()) };
    }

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
                let hc = unsafe { dlopen(c.as_ptr(), RTLD_NOW | RTLD_LOCAL) };
                let n = CString::new(*ssl).unwrap();
                let h = unsafe { dlopen(n.as_ptr(), RTLD_NOW | RTLD_LOCAL) };
                if h.is_null() || hc.is_null() { continue; }
                unsafe { stay_at_exit(hc) };
                return unsafe { Api::load(&[h, hc]) };
            }
            Err(if cfg!(target_os = "linux") {
                "TLS needs OpenSSL, which isn't installed (Debian/Ubuntu: sudo apt install libssl3; Fedora: sudo dnf install openssl-libs)".into()
            } else {
                "TLS servers on macOS need OpenSSL 3 from Homebrew (brew install openssl@3)".into()
            })
        }).as_ref().map_err(|e| e.clone())
    }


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
                if opts.max_tls12 { (a.SSL_CTX_ctrl)(ctx.0, 124, 0x0303, std::ptr::null_mut()); }   // and at most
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
        if opts.roots_pem.is_empty() && !opts.insecure && opts.alpn.is_empty() && !opts.only_these_roots && !opts.max_tls12 {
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

    fn handshake(a: &Api, ssl: P, server: bool, sock: &Shaking) -> Result<(), String> {
        loop {
            unsafe { (a.ERR_clear_error)() };
            let r = unsafe { if server { (a.SSL_accept)(ssl) } else { (a.SSL_connect)(ssl) } };
            if r == 1 { return Ok(()); }
            let code = unsafe { (a.SSL_get_error)(ssl, r) };
            if code == 2 { sock.wait(reactor::READ)?; continue; }
            if code == 3 { sock.wait(reactor::WRITE)?; continue; }
            let v = unsafe { (a.SSL_get_verify_result)(ssl) };
            if v != 0 {
                let m = unsafe { std::ffi::CStr::from_ptr((a.X509_verify_cert_error_string)(v)) }.to_string_lossy().into_owned();
                return Err(format!("the server's certificate isn't trusted: {}", m));
            }
            let e = errors(a);
            return Err(if e == "TLS error" { "the TLS handshake failed: the connection was closed".into() } else { format!("the TLS handshake failed: {}", e) });
        }
    }

    pub fn client(shaking: &Shaking, host: &str, opts: &ClientOptions) -> Result<Box<dyn Engine>, String> {
        let sock = shaking.sock;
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
        handshake(a, ssl, false, shaking)?;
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

    pub fn server(shaking: &Shaking, sc: &Arc<ServerCtx>) -> Result<Box<dyn Engine>, String> {
        let sock = shaking.sock;
        let a = api()?;
        let ssl = unsafe { (a.SSL_new)(sc.ctx.0) };
        if ssl.is_null() { return Err(errors(a)); }
        let own = sock.try_clone().map_err(|e| e.to_string())?;
        let eng = Ssl { ssl, _ctx: None, _sctx: Some(sc.clone()), _sock: own, closed: false };
        unsafe { (a.SSL_set_fd)(ssl, fd_of(sock)) };
        handshake(a, ssl, true, shaking)?;
        Ok(Box::new(eng))
    }

}

// ================================================================ which backend each OS uses

#[cfg(any(target_os = "android", feature = "jvm"))]
pub mod backend {
    pub use crate::tls_java::{client, server, server_ctx, ServerCtx};
}

#[cfg(all(unix, not(any(target_os = "macos", target_os = "android", feature = "jvm"))))]
pub mod backend {
    pub use super::openssl::{client, server, ServerCtx};
    pub fn server_ctx(cert: &super::ServerCert, alpn: &[String]) -> Result<ServerCtx, String> { super::openssl::server_ctx(cert, alpn) }
}

#[cfg(all(target_os = "macos", not(feature = "jvm")))]
pub mod backend {
    pub use super::openssl::{server, ServerCtx};
    pub use super::apple::client;
    pub fn server_ctx(cert: &super::ServerCert, alpn: &[String]) -> Result<ServerCtx, String> { super::openssl::server_ctx(cert, alpn) }
}

#[cfg(all(windows, not(feature = "jvm")))]
pub mod backend {
    pub use super::schannel::{client, server, server_ctx, ServerCtx};
}

// ================================================================ SChannel (Windows)

#[cfg(windows)]
#[allow(non_snake_case, non_camel_case_types, clippy::upper_case_acronyms)]
pub mod schannel {
    use super::*;
    use std::ffi::c_void;
    use std::io::ErrorKind;

    type P = *mut c_void;
    #[repr(C)] #[derive(Clone, Copy)]
    pub struct SecHandle { lower: usize, upper: usize }
    #[repr(C)]
    struct SecBuffer { cb: u32, kind: u32, pv: P }
    #[repr(C)]
    struct SecBufferDesc { version: u32, count: u32, buffers: *mut SecBuffer }
    #[repr(C)]
    struct SchannelCred {
        dwVersion: u32, cCreds: u32, paCred: *const P, hRootStore: P, cMappers: u32, aphMappers: P,
        cSupportedAlgs: u32, palgSupportedAlgs: P, grbitEnabledProtocols: u32, dwMinimumCipherStrength: u32,
        dwMaximumCipherStrength: u32, dwSessionLifespan: u32, dwFlags: u32, dwCredFormat: u32,
    }
    #[repr(C)] #[derive(Default)]
    struct StreamSizes { header: u32, trailer: u32, max_message: u32, buffers: u32, block: u32 }
    #[repr(C)]
    struct AppProtocol { status: u32, ext: u32, size: u8, id: [u8; 255] }
    #[repr(C)]
    struct CertContext { enc_type: u32, encoded: *const u8, cb_encoded: u32, info: P, store: P }
    #[repr(C)]
    struct CryptBlob { cb: u32, pb: *const u8 }
    #[repr(C)]
    struct ChainEngineConfig {
        cbSize: u32, hRestrictedRoot: P, hRestrictedTrust: P, hRestrictedOther: P, cAdditionalStore: u32,
        rghAdditionalStore: P, dwFlags: u32, dwUrlRetrievalTimeout: u32, MaximumCachedCertificates: u32,
        CycleDetectionModulus: u32, hExclusiveRoot: P, hExclusiveTrustedPeople: P, dwExclusiveFlags: u32,
    }
    #[repr(C)]
    struct ChainPara { cbSize: u32, usage_type: u32, usage_count: u32, usage_ids: P }
    #[repr(C)]
    struct SslPolicyPara { cbSize: u32, dwAuthType: u32, fdwChecks: u32, pwszServerName: *const u16 }
    #[repr(C)]
    struct PolicyPara { cbSize: u32, dwFlags: u32, pvExtra: P }
    #[repr(C)]
    struct PolicyStatus { cbSize: u32, dwError: u32, lChainIndex: i32, lElementIndex: i32, pvExtra: P }

    #[link(name = "secur32")]
    unsafe extern "system" {
        fn AcquireCredentialsHandleW(principal: *const u16, package: *const u16, usage: u32, logon: P, auth: P,
                                     get_key: P, arg: P, cred: *mut SecHandle, expiry: *mut i64) -> i32;
        fn FreeCredentialsHandle(cred: *mut SecHandle) -> i32;
        fn InitializeSecurityContextW(cred: *mut SecHandle, ctx: *mut SecHandle, target: *const u16, req: u32, r1: u32,
                                      drep: u32, input: *mut SecBufferDesc, r2: u32, new_ctx: *mut SecHandle,
                                      output: *mut SecBufferDesc, attrs: *mut u32, expiry: *mut i64) -> i32;
        fn AcceptSecurityContext(cred: *mut SecHandle, ctx: *mut SecHandle, input: *mut SecBufferDesc, req: u32, drep: u32,
                                 new_ctx: *mut SecHandle, output: *mut SecBufferDesc, attrs: *mut u32, expiry: *mut i64) -> i32;
        fn DeleteSecurityContext(ctx: *mut SecHandle) -> i32;
        fn FreeContextBuffer(p: P) -> i32;
        fn QueryContextAttributesW(ctx: *mut SecHandle, attr: u32, buf: P) -> i32;
        fn EncryptMessage(ctx: *mut SecHandle, qop: u32, msg: *mut SecBufferDesc, seq: u32) -> i32;
        fn DecryptMessage(ctx: *mut SecHandle, msg: *mut SecBufferDesc, seq: u32, qop: *mut u32) -> i32;
        fn ApplyControlToken(ctx: *mut SecHandle, input: *mut SecBufferDesc) -> i32;
    }

    #[link(name = "crypt32")]
    unsafe extern "system" {
        fn CertOpenStore(provider: usize, enc: u32, prov: usize, flags: u32, para: P) -> P;
        fn CertCloseStore(store: P, flags: u32) -> i32;
        fn CertAddEncodedCertificateToStore(store: P, enc: u32, data: *const u8, len: u32, disp: u32, out: *mut P) -> i32;
        fn CertFreeCertificateContext(c: P) -> i32;
        fn CertCreateCertificateContext(enc: u32, data: *const u8, len: u32) -> P;
        fn CertFindCertificateInStore(store: P, enc: u32, flags: u32, find: u32, para: P, prev: P) -> P;
        fn PFXImportCertStore(pfx: *const CryptBlob, password: *const u16, flags: u32) -> P;
        fn CertCreateCertificateChainEngine(config: *const ChainEngineConfig, engine: *mut P) -> i32;
        fn CertFreeCertificateChainEngine(engine: P);
        fn CertGetCertificateChain(engine: P, cert: P, time: P, extra: P, para: *const ChainPara, flags: u32, r: P, chain: *mut P) -> i32;
        fn CertFreeCertificateChain(chain: P);
        fn CertVerifyCertificateChainPolicy(policy: usize, chain: P, para: *const PolicyPara, status: *mut PolicyStatus) -> i32;
    }

    const SEC_E_OK: i32 = 0;
    const SEC_I_CONTINUE_NEEDED: i32 = 0x0009_0312;
    const SEC_I_CONTEXT_EXPIRED: i32 = 0x0009_0317;
    const SEC_I_INCOMPLETE_CREDENTIALS: i32 = 0x0009_0320;
    const SEC_I_RENEGOTIATE: i32 = 0x0009_0321;
    const SEC_E_INCOMPLETE_MESSAGE: i32 = 0x8009_0318u32 as i32;
    const B_EMPTY: u32 = 0;
    const B_DATA: u32 = 1;
    const B_TOKEN: u32 = 2;
    const B_EXTRA: u32 = 5;
    const B_TRAILER: u32 = 6;
    const B_HEADER: u32 = 7;
    const B_ALPN: u32 = 18;
    const ISC_FLAGS: u32 = 0x8 | 0x4 | 0x10 | 0x4000 | 0x100 | 0x8000 | 0x80;   // sequence, replay, confidentiality, extended error, allocate, stream, supplied creds
    const ASC_FLAGS: u32 = 0x8 | 0x4 | 0x10 | 0x8000 | 0x100 | 0x10000;
    const ENC: u32 = 0x0001_0001;              // X509_ASN_ENCODING | PKCS_7_ASN_ENCODING

    fn wide(s: &str) -> Vec<u16> { s.encode_utf16().chain(std::iter::once(0)).collect() }

    fn status_text(st: i32) -> String {
        let m = match st as u32 {
            0x8009_0325 => "the server's certificate isn't trusted (unknown or self-signed issuer)",
            0x8009_0322 => "the server's certificate is for a different name",
            0x8009_0328 => "the server's certificate has expired or isn't valid yet",
            0x8009_0349 => "the server's certificate isn't valid for this use",
            0x8009_030d => "the certificate or its private key couldn't be used",
            0x8009_0331 => "the client and server have no TLS version or cipher in common",
            0x8009_0326 => "the TLS message was damaged",
            0x8009_0304 => "the TLS handshake failed (internal error; is the certificate's key usable by this account?)",
            0x8009_0302 => "a required TLS function isn't supported",
            0x8009_0308 => "the TLS token is invalid",
            _ => "",
        };
        if m.is_empty() { format!("SChannel error 0x{:08x}", st as u32) } else { format!("{} (0x{:08x})", m, st as u32) }
    }

    pub struct Cred(SecHandle);
    unsafe impl Send for Cred {}
    unsafe impl Sync for Cred {}
    impl Drop for Cred { fn drop(&mut self) { unsafe { FreeCredentialsHandle(&mut self.0) }; } }

    fn acquire(outbound: bool, certs: &[P], flags: u32) -> Result<Cred, String> { acquire_with(outbound, certs, flags, 0) }

    /// `protocols`: SP_PROT_* bits to allow (0: the system's choice).
    fn acquire_with(outbound: bool, certs: &[P], flags: u32, protocols: u32) -> Result<Cred, String> {
        let package = wide("Microsoft Unified Security Protocol Provider");
        let cred = SchannelCred {
            dwVersion: 4, cCreds: certs.len() as u32, paCred: if certs.is_empty() { std::ptr::null() } else { certs.as_ptr() },
            hRootStore: std::ptr::null_mut(), cMappers: 0, aphMappers: std::ptr::null_mut(), cSupportedAlgs: 0,
            palgSupportedAlgs: std::ptr::null_mut(), grbitEnabledProtocols: protocols, dwMinimumCipherStrength: 0,
            dwMaximumCipherStrength: 0, dwSessionLifespan: 0, dwFlags: flags, dwCredFormat: 0,
        };
        let mut h = SecHandle { lower: 0, upper: 0 };
        let mut expiry = 0i64;
        let st = unsafe {
            AcquireCredentialsHandleW(std::ptr::null(), package.as_ptr(), if outbound { 2 } else { 1 }, std::ptr::null_mut(),
                                      &cred as *const SchannelCred as P, std::ptr::null_mut(), std::ptr::null_mut(), &mut h, &mut expiry)
        };
        if st != SEC_E_OK { return Err(format!("can't set up TLS: {}", status_text(st))); }
        Ok(Cred(h))
    }

    fn alpn_buffer(protos: &[String]) -> Vec<u8> {
        let wire = alpn_wire(protos);
        let mut b = Vec::new();
        b.extend_from_slice(&((4 + 2 + wire.len()) as u32).to_le_bytes());   // ProtocolListsSize
        b.extend_from_slice(&2u32.to_le_bytes());                            // SecApplicationProtocolNegotiationExt_ALPN
        b.extend_from_slice(&(wire.len() as u16).to_le_bytes());
        b.extend_from_slice(&wire);
        b
    }

    pub struct Sch {
        _cred: Arc<Cred>,
        ctx: SecHandle,
        sock: TcpStream,
        sizes: StreamSizes,
        enc: Vec<u8>,          // received, not yet decrypted
        plain: Vec<u8>,        // decrypted, not yet read
        out: Vec<u8>,          // encrypted, not yet sent
        out_for: usize,
        alpn: Option<String>,
        closed: bool,
        server: bool,
    }
    unsafe impl Send for Sch {}

    impl Drop for Sch { fn drop(&mut self) { unsafe { DeleteSecurityContext(&mut self.ctx) }; } }

    /// Run handshake steps until done. `enc` holds bytes already received.
    fn handshake(cred: &Cred, ctx: &mut SecHandle, have_ctx: bool, sock: &Shaking, target: Option<&[u16]>,
                 alpn: &[String], server: bool, enc: &mut Vec<u8>, manual: bool) -> Result<(), String> {
        let mut first = !have_ctx;
        let alpn_buf = alpn_buffer(alpn);
        loop {
            if server && enc.is_empty() { sock.read_more(enc)?; }
            let mut inb = [
                SecBuffer { cb: enc.len() as u32, kind: B_TOKEN, pv: enc.as_mut_ptr() as P },
                SecBuffer { cb: 0, kind: B_EMPTY, pv: std::ptr::null_mut() },
                SecBuffer { cb: alpn_buf.len() as u32, kind: B_ALPN, pv: alpn_buf.as_ptr() as P },
            ];
            let n_in = if alpn.is_empty() || !first { 2 } else { 3 };
            let mut in_desc = SecBufferDesc { version: 0, count: n_in, buffers: inb.as_mut_ptr() };
            let mut outb = [
                SecBuffer { cb: 0, kind: B_TOKEN, pv: std::ptr::null_mut() },
                SecBuffer { cb: 0, kind: 17, pv: std::ptr::null_mut() },        // alert
                SecBuffer { cb: 0, kind: B_EMPTY, pv: std::ptr::null_mut() },
            ];
            let mut out_desc = SecBufferDesc { version: 0, count: 3, buffers: outb.as_mut_ptr() };
            let mut attrs = 0u32;
            let mut expiry = 0i64;
            let mut cred_h = cred.0;
            let st = unsafe {
                if server {
                    AcceptSecurityContext(&mut cred_h, if first { std::ptr::null_mut() } else { ctx }, &mut in_desc, ASC_FLAGS, 0x10,
                                          ctx, &mut out_desc, &mut attrs, &mut expiry)
                } else {
                    // the first call has no input, except the ALPN list when there is one
                    let mut alpn_only = [SecBuffer { cb: alpn_buf.len() as u32, kind: B_ALPN, pv: alpn_buf.as_ptr() as P }];
                    let mut alpn_desc = SecBufferDesc { version: 0, count: 1, buffers: alpn_only.as_mut_ptr() };
                    let input: *mut SecBufferDesc = if !first { &mut in_desc }
                        else if !alpn.is_empty() { &mut alpn_desc } else { std::ptr::null_mut() };
                    InitializeSecurityContextW(&mut cred_h, if first { std::ptr::null_mut() } else { ctx },
                                               target.map_or(std::ptr::null(), |t| t.as_ptr()),
                                               ISC_FLAGS | if manual { 0x80000 } else { 0 }, 0, 0, input, 0, ctx, &mut out_desc, &mut attrs, &mut expiry)
                }
            };
            let first_call = first;
            first = false;
            for b in outb.iter() {
                if b.kind == B_TOKEN && b.cb > 0 && !b.pv.is_null() {
                    let data = unsafe { std::slice::from_raw_parts(b.pv as *const u8, b.cb as usize) };
                    let r = sock.send_all(data);
                    unsafe { FreeContextBuffer(b.pv) };
                    r?;
                } else if !b.pv.is_null() {
                    unsafe { FreeContextBuffer(b.pv) };
                }
            }
            if st == SEC_E_INCOMPLETE_MESSAGE { sock.read_more(enc)?; continue; }
            // keep any bytes after this handshake message
            let used_input = server || !first_call;
            if !used_input {
                // nothing was read yet
            } else if inb[1].kind == B_EXTRA && inb[1].cb > 0 {
                let keep = inb[1].cb as usize;
                let start = enc.len() - keep;
                enc.drain(..start);
            } else if n_in >= 2 && !enc.is_empty() {
                enc.clear();
            }
            match st {
                SEC_E_OK => return Ok(()),
                SEC_I_CONTINUE_NEEDED | SEC_I_INCOMPLETE_CREDENTIALS => {
                    if enc.is_empty() { sock.read_more(enc)?; }
                }
                _ => return Err(format!("the TLS handshake failed: {}", status_text(st))),
            }
        }
    }

    fn query_alpn(ctx: &mut SecHandle) -> Option<String> {
        let mut ap = AppProtocol { status: 0, ext: 0, size: 0, id: [0; 255] };
        let st = unsafe { QueryContextAttributesW(ctx, 35, &mut ap as *mut AppProtocol as P) };
        if st != SEC_E_OK || ap.status != 1 || ap.size == 0 { return None; }
        Some(String::from_utf8_lossy(&ap.id[..ap.size as usize]).into_owned())
    }

    /// Check a certificate chain (leaf first, DER) for a host: the system's roots and the extra ones.
    pub fn verify_chain(chain: &[Vec<u8>], host: &str, opts: &ClientOptions) -> Result<(), String> {
        let leaf = unsafe { CertCreateCertificateContext(ENC, chain[0].as_ptr(), chain[0].len() as u32) };
        if leaf.is_null() { return Err("the server's certificate is damaged".into()); }
        let extra = unsafe { CertOpenStore(2, 0, 0, 0, std::ptr::null_mut()) };
        for der in &chain[1..] {
            unsafe { CertAddEncodedCertificateToStore(extra, ENC, der.as_ptr(), der.len() as u32, 4, std::ptr::null_mut()) };
        }
        let r = check_cert(leaf, extra, host, opts);
        unsafe { CertCloseStore(extra, 0) };
        r
    }

    /// Check the server's certificate against extra roots (CertGetCertificateChain + the SSL policy).
    fn verify_with_roots(ctx: &mut SecHandle, host: &str, opts: &ClientOptions) -> Result<(), String> {
        let mut cert: P = std::ptr::null_mut();
        let st = unsafe { QueryContextAttributesW(ctx, 0x53, &mut cert as *mut P as P) };
        if st != SEC_E_OK || cert.is_null() { return Err("the server sent no certificate".into()); }
        let extra = unsafe { (*(cert as *const CertContext)).store };
        check_cert(cert, extra, host, opts)
    }

    /// Takes over `cert` (freed here).
    fn check_cert(cert: P, extra: P, host: &str, opts: &ClientOptions) -> Result<(), String> {
        let roots = unsafe { CertOpenStore(2, 0, 0, 0, std::ptr::null_mut()) };          // in-memory store
        for pem in &opts.roots_pem {
            for der in pem_blocks(pem, "CERTIFICATE") {
                unsafe { CertAddEncodedCertificateToStore(roots, ENC, der.as_ptr(), der.len() as u32, 4, std::ptr::null_mut()) };
            }
        }
        let name = wide(host);
        let check = |engine: P| -> u32 {
            let para = ChainPara { cbSize: std::mem::size_of::<ChainPara>() as u32, usage_type: 0, usage_count: 0, usage_ids: std::ptr::null_mut() };
            let mut chain: P = std::ptr::null_mut();
            if unsafe { CertGetCertificateChain(engine, cert, std::ptr::null_mut(), extra, &para, 0, std::ptr::null_mut(), &mut chain) } == 0 {
                return 1;
            }
            let ssl = SslPolicyPara { cbSize: std::mem::size_of::<SslPolicyPara>() as u32, dwAuthType: 2, fdwChecks: 0, pwszServerName: name.as_ptr() };
            let pp = PolicyPara { cbSize: std::mem::size_of::<PolicyPara>() as u32, dwFlags: 0, pvExtra: &ssl as *const SslPolicyPara as P };
            let mut ps = PolicyStatus { cbSize: std::mem::size_of::<PolicyStatus>() as u32, dwError: 0, lChainIndex: 0, lElementIndex: 0, pvExtra: std::ptr::null_mut() };
            let ok = unsafe { CertVerifyCertificateChainPolicy(4, chain, &pp, &mut ps) };
            unsafe { CertFreeCertificateChain(chain) };
            if ok == 0 { 1 } else { ps.dwError }
        };
        let mut err = 1u32;
        if !opts.only_these_roots { err = check(std::ptr::null_mut()); }          // the system's roots
        if err != 0 {
            let cfg = ChainEngineConfig {
                cbSize: std::mem::size_of::<ChainEngineConfig>() as u32, hRestrictedRoot: std::ptr::null_mut(),
                hRestrictedTrust: std::ptr::null_mut(), hRestrictedOther: std::ptr::null_mut(), cAdditionalStore: 0,
                rghAdditionalStore: std::ptr::null_mut(), dwFlags: 0, dwUrlRetrievalTimeout: 0, MaximumCachedCertificates: 0,
                CycleDetectionModulus: 0, hExclusiveRoot: roots, hExclusiveTrustedPeople: std::ptr::null_mut(), dwExclusiveFlags: 0,
            };
            let mut engine: P = std::ptr::null_mut();
            if unsafe { CertCreateCertificateChainEngine(&cfg, &mut engine) } != 0 {
                err = check(engine);
                unsafe { CertFreeCertificateChainEngine(engine) };
            }
        }
        unsafe { CertFreeCertificateContext(cert); CertCloseStore(roots, 0); }
        if err == 0 { Ok(()) } else { Err(format!("the server's certificate isn't trusted: {}", status_text(err as i32))) }
    }

    pub fn client(shaking: &Shaking, host: &str, opts: &ClientOptions) -> Result<Box<dyn Engine>, String> {
        let sock = shaking.sock;
        let manual = opts.insecure || !opts.roots_pem.is_empty();
        // SCH_CRED_NO_DEFAULT_CREDS | (manual: SCH_CRED_MANUAL_CRED_VALIDATION | SCH_CRED_NO_SERVERNAME_CHECK)
        let flags = 0x10 | if manual { 0x8 | 0x4 } else { 0 };
        // SP_PROT_TLS1_2_CLIENT when the caller wants TLS 1.2 at most
        let cred = Arc::new(acquire_with(true, &[], flags, if opts.max_tls12 { 0x800 } else { 0 })?);
        let name = opts.server_name.as_deref().unwrap_or(host).to_string();
        let target = wide(&name);
        let mut ctx = SecHandle { lower: 0, upper: 0 };
        let mut enc = Vec::new();
        handshake(&cred, &mut ctx, false, shaking, Some(&target), &opts.alpn, false, &mut enc, manual)
            .inspect_err(|_| unsafe { if ctx.lower != 0 || ctx.upper != 0 { DeleteSecurityContext(&mut ctx); } })?;
        if manual && !opts.insecure {
            if let Err(e) = verify_with_roots(&mut ctx, &name, opts) { unsafe { DeleteSecurityContext(&mut ctx) }; return Err(e); }
        }
        finish_engine(cred, ctx, sock, enc, false)
    }

    fn finish_engine(cred: Arc<Cred>, mut ctx: SecHandle, sock: &TcpStream, enc: Vec<u8>, server: bool) -> Result<Box<dyn Engine>, String> {
        let mut sizes = StreamSizes::default();
        let st = unsafe { QueryContextAttributesW(&mut ctx, 4, &mut sizes as *mut StreamSizes as P) };
        if st != SEC_E_OK { unsafe { DeleteSecurityContext(&mut ctx) }; return Err(status_text(st)); }
        let alpn = query_alpn(&mut ctx);
        Ok(Box::new(Sch { _cred: cred, ctx, sock: sock.try_clone().map_err(|e| e.to_string())?, sizes, enc,
                          plain: Vec::new(), out: Vec::new(), out_for: 0, alpn, closed: false, server }))
    }

    pub struct ServerCtx { cred: Arc<Cred>, alpn: Vec<String> }

    pub fn server_ctx(cert: &ServerCert, alpn: &[String]) -> Result<ServerCtx, String> {
        let (data, password) = match cert {
            ServerCert::Pkcs12 { data, password } => (data.clone(), password.clone()),
            ServerCert::Pem { chain, key } => {
                // SChannel imports PKCS#12: wrap the PEM certificate and key in one, in memory
                let pw = crate::stdcrypto::random_bytes(16).iter().map(|b| format!("{:02x}", b)).collect::<String>();
                (crate::stdpk::pkcs12_from_pem(chain, key, &pw)?, pw)
            }
        };
        let blob = CryptBlob { cb: data.len() as u32, pb: data.as_ptr() };
        let pw = wide(&password);
        let store = unsafe { PFXImportCertStore(&blob, pw.as_ptr(), 0) };
        if store.is_null() { return Err(format!("can't read the PKCS#12 data (wrong password?): {}", std::io::Error::last_os_error())); }
        // CERT_FIND_HAS_PRIVATE_KEY
        let c = unsafe { CertFindCertificateInStore(store, ENC, 0, 21 << 16, std::ptr::null_mut(), std::ptr::null_mut()) };
        if c.is_null() { unsafe { CertCloseStore(store, 0) }; return Err("the PKCS#12 data has no certificate with a private key".into()); }
        let r = acquire(false, &[c], 0);
        unsafe { CertFreeCertificateContext(c); CertCloseStore(store, 0); }
        Ok(ServerCtx { cred: Arc::new(r?), alpn: alpn.to_vec() })
    }

    pub fn server(shaking: &Shaking, sc: &Arc<ServerCtx>) -> Result<Box<dyn Engine>, String> {
        let sock = shaking.sock;
        let mut ctx = SecHandle { lower: 0, upper: 0 };
        let mut enc = Vec::new();
        handshake(&sc.cred, &mut ctx, false, shaking, None, &sc.alpn, true, &mut enc, false)
            .inspect_err(|_| unsafe { if ctx.lower != 0 || ctx.upper != 0 { DeleteSecurityContext(&mut ctx); } })?;
        finish_engine(sc.cred.clone(), ctx, sock, enc, true)
    }

    impl Sch {
        /// Send what's queued; false if the socket would block.
        fn flush(&mut self) -> Result<bool, String> {
            while !self.out.is_empty() {
                match (&self.sock).write(&self.out) {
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

    impl Engine for Sch {
        fn read(&mut self, buf: &mut [u8]) -> Result<Io<usize>, String> {
            loop {
                if !self.plain.is_empty() {
                    let n = buf.len().min(self.plain.len());
                    buf[..n].copy_from_slice(&self.plain[..n]);
                    self.plain.drain(..n);
                    return Ok(Io::Done(n));
                }
                if self.closed { return Ok(Io::Done(0)); }
                if !self.enc.is_empty() {
                    let mut b = [
                        SecBuffer { cb: self.enc.len() as u32, kind: B_DATA, pv: self.enc.as_mut_ptr() as P },
                        SecBuffer { cb: 0, kind: B_EMPTY, pv: std::ptr::null_mut() },
                        SecBuffer { cb: 0, kind: B_EMPTY, pv: std::ptr::null_mut() },
                        SecBuffer { cb: 0, kind: B_EMPTY, pv: std::ptr::null_mut() },
                    ];
                    let mut desc = SecBufferDesc { version: 0, count: 4, buffers: b.as_mut_ptr() };
                    let st = unsafe { DecryptMessage(&mut self.ctx, &mut desc, 0, std::ptr::null_mut()) };
                    if st == SEC_E_INCOMPLETE_MESSAGE {
                        // fall through: read more from the socket
                    } else if st == SEC_E_OK || st == SEC_I_RENEGOTIATE || st == SEC_I_CONTEXT_EXPIRED {
                        let mut extra: Option<Vec<u8>> = None;
                        for x in b.iter() {
                            // a close_notify alert (SEC_I_CONTEXT_EXPIRED) carries no application data
                            if x.kind == B_DATA && x.cb > 0 && st != SEC_I_CONTEXT_EXPIRED {
                                self.plain.extend_from_slice(unsafe { std::slice::from_raw_parts(x.pv as *const u8, x.cb as usize) });
                            } else if x.kind == B_EXTRA && x.cb > 0 {
                                extra = Some(unsafe { std::slice::from_raw_parts(x.pv as *const u8, x.cb as usize) }.to_vec());
                            }
                        }
                        self.enc = extra.unwrap_or_default();
                        if st == SEC_I_CONTEXT_EXPIRED { self.closed = true; continue; }
                        if st == SEC_I_RENEGOTIATE {
                            // post-handshake messages (TLS 1.3 tickets, renegotiation): let SChannel process them
                            let mut enc = std::mem::take(&mut self.enc);
                            let cred = self._cred.clone();
                            handshake(&cred, &mut self.ctx, true, &Shaking::new(&self.sock, SERVER_HANDSHAKE)?, None, &[], self.server, &mut enc, false)?;
                            self.enc = enc;
                        }
                        continue;
                    } else {
                        return Err(format!("TLS read failed: {}", status_text(st)));
                    }
                }
                let mut tmp = [0u8; 16384];
                match (&self.sock).read(&mut tmp) {
                    Ok(0) => { self.closed = true; if self.plain.is_empty() { return Ok(Io::Done(0)); } }
                    Ok(n) => self.enc.extend_from_slice(&tmp[..n]),
                    Err(e) if e.kind() == ErrorKind::WouldBlock => return Ok(Io::WantRead),
                    Err(e) if e.kind() == ErrorKind::Interrupted => {}
                    Err(e) if e.kind() == ErrorKind::ConnectionReset || e.kind() == ErrorKind::ConnectionAborted => { self.closed = true; }
                    Err(e) => return Err(e.to_string()),
                }
            }
        }

        fn write(&mut self, buf: &[u8]) -> Result<Io<usize>, String> {
            if !self.out.is_empty() {
                if !self.flush()? { return Ok(Io::WantWrite); }
                return Ok(Io::Done(self.out_for));
            }
            let n = buf.len().min(self.sizes.max_message as usize);
            let (h, t) = (self.sizes.header as usize, self.sizes.trailer as usize);
            let mut msg = vec![0u8; h + n + t];
            msg[h..h + n].copy_from_slice(&buf[..n]);
            let base = msg.as_mut_ptr();
            let mut b = [
                SecBuffer { cb: h as u32, kind: B_HEADER, pv: base as P },
                SecBuffer { cb: n as u32, kind: B_DATA, pv: unsafe { base.add(h) } as P },
                SecBuffer { cb: t as u32, kind: B_TRAILER, pv: unsafe { base.add(h + n) } as P },
                SecBuffer { cb: 0, kind: B_EMPTY, pv: std::ptr::null_mut() },
            ];
            let mut desc = SecBufferDesc { version: 0, count: 4, buffers: b.as_mut_ptr() };
            let st = unsafe { EncryptMessage(&mut self.ctx, 0, &mut desc, 0) };
            if st != SEC_E_OK { return Err(format!("TLS write failed: {}", status_text(st))); }
            msg.truncate((b[0].cb + b[1].cb + b[2].cb) as usize);
            self.out = msg;
            self.out_for = n;
            if !self.flush()? { return Ok(Io::WantWrite); }
            Ok(Io::Done(n))
        }

        fn alpn(&self) -> Option<String> { self.alpn.clone() }

        fn close(&mut self) {
            if self.closed { return; }
            self.closed = true;
            // send close_notify
            let mut token = 1u32.to_le_bytes();     // SCHANNEL_SHUTDOWN
            let mut b = [SecBuffer { cb: 4, kind: B_TOKEN, pv: token.as_mut_ptr() as P }];
            let mut desc = SecBufferDesc { version: 0, count: 1, buffers: b.as_mut_ptr() };
            if unsafe { ApplyControlToken(&mut self.ctx, &mut desc) } != SEC_E_OK { return; }
            let mut outb = [SecBuffer { cb: 0, kind: B_TOKEN, pv: std::ptr::null_mut() }];
            let mut out_desc = SecBufferDesc { version: 0, count: 1, buffers: outb.as_mut_ptr() };
            let (mut attrs, mut expiry) = (0u32, 0i64);
            let mut cred = self._cred.0;
            unsafe {
                if self.server {
                    AcceptSecurityContext(&mut cred, &mut self.ctx, std::ptr::null_mut(), ASC_FLAGS, 0x10, &mut self.ctx, &mut out_desc, &mut attrs, &mut expiry);
                } else {
                    InitializeSecurityContextW(&mut cred, &mut self.ctx, std::ptr::null(), ISC_FLAGS, 0, 0, std::ptr::null_mut(), 0,
                                               &mut self.ctx, &mut out_desc, &mut attrs, &mut expiry);
                }
            }
            if outb[0].cb > 0 && !outb[0].pv.is_null() {
                let data = unsafe { std::slice::from_raw_parts(outb[0].pv as *const u8, outb[0].cb as usize) }.to_vec();
                unsafe { FreeContextBuffer(outb[0].pv) };
                let _ = (&self.sock).write(&data);
            }
        }
    }
}

// ================================================================ Security framework (macOS clients)

#[cfg(target_os = "macos")]
#[allow(non_snake_case, non_upper_case_globals, deprecated)]
pub mod apple {
    use super::*;
    use std::ffi::c_void;
    use std::io::ErrorKind;

    type P = *mut c_void;
    type CP = *const c_void;
    #[repr(C)]
    pub struct CFArrayCallBacks { _v: [usize; 5] }

    #[link(name = "CoreFoundation", kind = "framework")]
    unsafe extern "C" {
        static kCFTypeArrayCallBacks: CFArrayCallBacks;
        fn CFRelease(x: CP);
        fn CFDataCreate(a: P, bytes: *const u8, len: isize) -> P;
        fn CFArrayCreate(a: P, values: *const CP, n: isize, cb: *const CFArrayCallBacks) -> P;
        fn CFArrayGetCount(a: CP) -> isize;
        fn CFArrayGetValueAtIndex(a: CP, i: isize) -> CP;
        fn CFStringCreateWithBytes(a: P, bytes: *const u8, len: isize, enc: u32, ext: u8) -> P;
        fn CFStringGetCString(s: CP, buf: *mut u8, size: isize, enc: u32) -> u8;
        fn CFErrorCopyDescription(e: CP) -> P;
    }

    #[link(name = "Security", kind = "framework")]
    unsafe extern "C" {
        fn SSLCreateContext(a: P, side: i32, kind: i32) -> P;
        fn SSLSetIOFuncs(ctx: P, r: unsafe extern "C" fn(CP, P, *mut usize) -> i32, w: unsafe extern "C" fn(CP, CP, *mut usize) -> i32) -> i32;
        fn SSLSetConnection(ctx: P, conn: CP) -> i32;
        fn SSLSetPeerDomainName(ctx: P, name: *const u8, len: usize) -> i32;
        fn SSLSetProtocolVersionMin(ctx: P, v: i32) -> i32;
        fn SSLSetProtocolVersionMax(ctx: P, v: i32) -> i32;
        fn SSLSetSessionOption(ctx: P, opt: i32, v: u8) -> i32;
        fn SSLHandshake(ctx: P) -> i32;
        fn SSLRead(ctx: P, data: P, len: usize, done: *mut usize) -> i32;
        fn SSLWrite(ctx: P, data: CP, len: usize, done: *mut usize) -> i32;
        fn SSLClose(ctx: P) -> i32;
        fn SSLCopyPeerTrust(ctx: P, trust: *mut P) -> i32;
        fn SSLSetALPNProtocols(ctx: P, protos: CP) -> i32;
        fn SSLCopyALPNProtocols(ctx: P, protos: *mut P) -> i32;
        fn SecCertificateCreateWithData(a: P, data: CP) -> P;
        fn SecTrustSetAnchorCertificates(t: P, certs: CP) -> i32;
        fn SecTrustSetAnchorCertificatesOnly(t: P, only: u8) -> i32;
        fn SecTrustSetPolicies(t: P, policy: CP) -> i32;
        fn SecPolicyCreateSSL(server: u8, host: CP) -> P;
        fn SecTrustEvaluateWithError(t: P, err: *mut P) -> u8;
        fn SecTrustCreateWithCertificates(certs: CP, policies: CP, trust: *mut P) -> i32;
    }

    const UTF8: u32 = 0x0800_0100;
    const WOULD_BLOCK: i32 = -9803;
    const CLOSED_GRACEFUL: i32 = -9805;
    const CLOSED_ABORT: i32 = -9806;
    const CLOSED_NO_NOTIFY: i32 = -9816;
    const SERVER_AUTH_COMPLETED: i32 = -9841;

    fn status_text(st: i32) -> String {
        let m = match st {
            -9807 => "the server's certificate chain isn't valid",
            -9808 => "the server's certificate is bad",
            -9812 => "the server's certificate isn't trusted (unknown root)",
            -9813 => "the server sent no certificate",
            -9814 => "the server's certificate has expired",
            -9843 => "the server's certificate is for a different name",
            -9824 => "the server rejected the TLS version",
            -9806 => "the connection closed during the TLS handshake",
            _ => "",
        };
        if m.is_empty() { format!("Security framework error {}", st) } else { format!("{} ({})", m, st) }
    }

    fn cfstr(s: &str) -> P { unsafe { CFStringCreateWithBytes(std::ptr::null_mut(), s.as_ptr(), s.len() as isize, UTF8, 0) } }
    fn cfstring_to(s: CP) -> String {
        let mut buf = [0u8; 512];
        if unsafe { CFStringGetCString(s, buf.as_mut_ptr(), buf.len() as isize, UTF8) } == 0 { return String::new(); }
        let n = buf.iter().position(|&b| b == 0).unwrap_or(0);
        String::from_utf8_lossy(&buf[..n]).into_owned()
    }

    struct IoState { sock: TcpStream, blocked_on_write: bool }

    unsafe extern "C" fn read_cb(conn: CP, data: P, len: *mut usize) -> i32 {
        let st = unsafe { &mut *(conn as *mut IoState) };
        let want = unsafe { *len };
        let buf = unsafe { std::slice::from_raw_parts_mut(data as *mut u8, want) };
        let mut done = 0;
        while done < want {
            match (&st.sock).read(&mut buf[done..]) {
                Ok(0) => { unsafe { *len = done }; return CLOSED_GRACEFUL; }
                Ok(n) => done += n,
                Err(e) if e.kind() == ErrorKind::Interrupted => {}
                Err(e) if e.kind() == ErrorKind::WouldBlock => { st.blocked_on_write = false; unsafe { *len = done }; return WOULD_BLOCK; }
                Err(_) => { unsafe { *len = done }; return CLOSED_ABORT; }
            }
        }
        unsafe { *len = done };
        0
    }

    unsafe extern "C" fn write_cb(conn: CP, data: CP, len: *mut usize) -> i32 {
        let st = unsafe { &mut *(conn as *mut IoState) };
        let want = unsafe { *len };
        let buf = unsafe { std::slice::from_raw_parts(data as *const u8, want) };
        let mut done = 0;
        while done < want {
            match (&st.sock).write(&buf[done..]) {
                Ok(0) => { unsafe { *len = done }; return CLOSED_ABORT; }
                Ok(n) => done += n,
                Err(e) if e.kind() == ErrorKind::Interrupted => {}
                Err(e) if e.kind() == ErrorKind::WouldBlock => { st.blocked_on_write = true; unsafe { *len = done }; return WOULD_BLOCK; }
                Err(_) => { unsafe { *len = done }; return CLOSED_ABORT; }
            }
        }
        unsafe { *len = done };
        0
    }

    pub struct St { ctx: P, io: Box<IoState>, alpn: Option<String>, flushing: Option<usize>, closed: bool }
    unsafe impl Send for St {}
    impl Drop for St { fn drop(&mut self) { unsafe { CFRelease(self.ctx) } } }

    fn cf_array(items: &[P]) -> P {
        unsafe { CFArrayCreate(std::ptr::null_mut(), items.as_ptr() as *const CP, items.len() as isize, &kCFTypeArrayCallBacks) }
    }

    /// Check a certificate chain (leaf first) for a host name with the system's trust settings.
    pub fn verify_chain(chain: &[Vec<u8>], host: &str, opts: &ClientOptions) -> Result<(), String> {
        let mut certs: Vec<P> = Vec::new();
        for der in chain {
            let d = unsafe { CFDataCreate(std::ptr::null_mut(), der.as_ptr(), der.len() as isize) };
            let c = unsafe { SecCertificateCreateWithData(std::ptr::null_mut(), d) };
            unsafe { CFRelease(d) };
            if c.is_null() { for c in certs { unsafe { CFRelease(c) } } return Err("the server's certificate is damaged".into()); }
            certs.push(c);
        }
        let arr = cf_array(&certs);
        let h = cfstr(host);
        let policy = unsafe { SecPolicyCreateSSL(1, h) };
        let mut trust: P = std::ptr::null_mut();
        let st = unsafe { SecTrustCreateWithCertificates(arr, policy, &mut trust) };
        unsafe { CFRelease(arr); CFRelease(h); CFRelease(policy); for c in certs { CFRelease(c) } }
        if st != 0 || trust.is_null() { return Err(format!("can't check the server's certificate ({})", st)); }
        let r = evaluate(trust, opts);
        unsafe { CFRelease(trust) };
        r
    }

    fn evaluate(trust: P, opts: &ClientOptions) -> Result<(), String> {
        let mut anchors: Vec<P> = Vec::new();
        for pem in &opts.roots_pem {
            for der in pem_blocks(pem, "CERTIFICATE") {
                let d = unsafe { CFDataCreate(std::ptr::null_mut(), der.as_ptr(), der.len() as isize) };
                let c = unsafe { SecCertificateCreateWithData(std::ptr::null_mut(), d) };
                unsafe { CFRelease(d) };
                if !c.is_null() { anchors.push(c); }
            }
        }
        let mut err: P = std::ptr::null_mut();
        let ok = unsafe {
            if !anchors.is_empty() || opts.only_these_roots {
                let arr = cf_array(&anchors);
                SecTrustSetAnchorCertificates(trust, arr);
                SecTrustSetAnchorCertificatesOnly(trust, opts.only_these_roots as u8);
                CFRelease(arr);
            }
            SecTrustEvaluateWithError(trust, &mut err)
        };
        for c in anchors { unsafe { CFRelease(c) } }
        if ok != 0 { return Ok(()); }
        let msg = if !err.is_null() {
            let d = unsafe { CFErrorCopyDescription(err) };
            let m = cfstring_to(d);
            unsafe { CFRelease(d); CFRelease(err) };
            m
        } else { String::new() };
        Err(format!("the server's certificate isn't trusted: {}", msg))
    }

    fn check_trust(ctx: P, host: &str, opts: &ClientOptions) -> Result<(), String> {
        let mut trust: P = std::ptr::null_mut();
        if unsafe { SSLCopyPeerTrust(ctx, &mut trust) } != 0 || trust.is_null() { return Err("the server sent no certificate".into()); }
        let mut certs = Vec::new();
        for pem in &opts.roots_pem {
            for der in pem_blocks(pem, "CERTIFICATE") {
                let d = unsafe { CFDataCreate(std::ptr::null_mut(), der.as_ptr(), der.len() as isize) };
                let c = unsafe { SecCertificateCreateWithData(std::ptr::null_mut(), d) };
                unsafe { CFRelease(d) };
                if !c.is_null() { certs.push(c); }
            }
        }
        let arr = cf_array(&certs);
        let h = cfstr(host);
        let policy = unsafe { SecPolicyCreateSSL(1, h) };
        let mut err: P = std::ptr::null_mut();
        let ok = unsafe {
            SecTrustSetPolicies(trust, policy);
            SecTrustSetAnchorCertificates(trust, arr);
            SecTrustSetAnchorCertificatesOnly(trust, opts.only_these_roots as u8);
            SecTrustEvaluateWithError(trust, &mut err)
        };
        let msg = if ok == 0 && !err.is_null() {
            let d = unsafe { CFErrorCopyDescription(err) };
            let m = cfstring_to(d);
            unsafe { CFRelease(d); CFRelease(err) };
            m
        } else { String::new() };
        unsafe {
            CFRelease(policy); CFRelease(h); CFRelease(arr); CFRelease(trust);
            for c in certs { CFRelease(c); }
        }
        if ok != 0 { Ok(()) } else { Err(format!("the server's certificate isn't trusted: {}", msg)) }
    }

    pub fn client(shaking: &Shaking, host: &str, opts: &ClientOptions) -> Result<Box<dyn Engine>, String> {
        let sock = shaking.sock;
        let ctx = unsafe { SSLCreateContext(std::ptr::null_mut(), 1, 0) };
        if ctx.is_null() { return Err("can't set up TLS".into()); }
        let io = Box::new(IoState { sock: sock.try_clone().map_err(|e| e.to_string())?, blocked_on_write: false });
        let mut st = St { ctx, io, alpn: None, flushing: None, closed: false };
        let name = opts.server_name.as_deref().unwrap_or(host);
        let manual = opts.insecure || !opts.roots_pem.is_empty();
        unsafe {
            SSLSetIOFuncs(ctx, read_cb, write_cb);
            SSLSetConnection(ctx, &*st.io as *const IoState as CP);
            if name.parse::<std::net::IpAddr>().is_err() || !manual { SSLSetPeerDomainName(ctx, name.as_ptr(), name.len()); }
            SSLSetProtocolVersionMin(ctx, 8);                    // TLS 1.2
            if opts.max_tls12 { SSLSetProtocolVersionMax(ctx, 8); }
            if manual { SSLSetSessionOption(ctx, 0, 1); }        // stop after the server's certificate: we check it
            if !opts.alpn.is_empty() {
                let strs: Vec<P> = opts.alpn.iter().map(|p| cfstr(p)).collect();
                let arr = cf_array(&strs);
                SSLSetALPNProtocols(ctx, arr);
                CFRelease(arr);
                for x in strs { CFRelease(x); }
            }
        }
        loop {
            let r = unsafe { SSLHandshake(ctx) };
            match r {
                0 => break,
                SERVER_AUTH_COMPLETED => {
                    if !opts.insecure { check_trust(ctx, name, opts)?; }
                }
                WOULD_BLOCK => shaking.wait(if st.io.blocked_on_write { reactor::WRITE } else { reactor::READ })?,
                _ => return Err(format!("the TLS handshake failed: {}", status_text(r))),
            }
        }
        let mut arr: P = std::ptr::null_mut();
        if unsafe { SSLCopyALPNProtocols(ctx, &mut arr) } == 0 && !arr.is_null() {
            if unsafe { CFArrayGetCount(arr) } > 0 { st.alpn = Some(cfstring_to(unsafe { CFArrayGetValueAtIndex(arr, 0) })); }
            unsafe { CFRelease(arr) };
        }
        Ok(Box::new(st))
    }

    impl Engine for St {
        fn read(&mut self, buf: &mut [u8]) -> Result<Io<usize>, String> {
            if self.closed { return Ok(Io::Done(0)); }
            let mut n = 0usize;
            let r = unsafe { SSLRead(self.ctx, buf.as_mut_ptr() as P, buf.len(), &mut n) };
            if n > 0 { return Ok(Io::Done(n)); }
            match r {
                0 => Ok(Io::WantRead),
                WOULD_BLOCK => Ok(if self.io.blocked_on_write { Io::WantWrite } else { Io::WantRead }),
                CLOSED_GRACEFUL | CLOSED_NO_NOTIFY | CLOSED_ABORT => { self.closed = true; Ok(Io::Done(0)) }
                _ => Err(format!("TLS read failed: {}", status_text(r))),
            }
        }
        fn write(&mut self, buf: &[u8]) -> Result<Io<usize>, String> {
            if let Some(done) = self.flushing {
                let mut n = 0usize;
                let r = unsafe { SSLWrite(self.ctx, std::ptr::null(), 0, &mut n) };
                return match r {
                    0 => { self.flushing = None; Ok(Io::Done(done)) }
                    WOULD_BLOCK => Ok(Io::WantWrite),
                    _ => Err(format!("TLS write failed: {}", status_text(r))),
                };
            }
            let mut n = 0usize;
            let r = unsafe { SSLWrite(self.ctx, buf.as_ptr() as CP, buf.len(), &mut n) };
            match r {
                0 => Ok(Io::Done(n)),
                WOULD_BLOCK => { if n > 0 { self.flushing = Some(n); } Ok(Io::WantWrite) }
                _ => Err(format!("TLS write failed: {}", status_text(r))),
            }
        }
        fn alpn(&self) -> Option<String> { self.alpn.clone() }
        fn close(&mut self) {
            if self.closed { return; }
            self.closed = true;
            unsafe { SSLClose(self.ctx) };
        }
    }
}

#[cfg(all(test, not(feature = "jvm")))]
mod tests {
    use super::*;
    use crate::conc::limited::{limited, wait, Parts};
    use std::future::Future;
    use std::task::Context;

    const SECOND: Duration = Duration::from_secs(1);

    /// Two ends of a connection on this machine: (client, server). The client uses this system's
    /// TLS, or Nova's own, which takes one record of a write at a time as most systems' do.
    fn pair(own: bool) -> (Arc<TlsStream>, Arc<TlsStream>) {
        let cert = ServerCert::Pem { chain: include_str!("../testdata/quic_rsa_cert.pem").into(), key: include_str!("../testdata/quic_rsa_key.pem").into() };
        let ctx = Arc::new(backend::server_ctx(&cert, &[]).unwrap());
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let sock = TcpStream::connect(l.local_addr().unwrap()).unwrap();
        let server = std::thread::spawn(move || TlsStream::accept(l.accept().unwrap().0, &ctx, 10 * SECOND).unwrap());
        let opts = ClientOptions { insecure: true, ..Default::default() };
        let client = if own { Shaking::new(&sock, 10 * SECOND).and_then(|s| crate::stdtls13::client(&s, "localhost", &opts, verify13)).and_then(|engine| TlsStream::finish(sock, engine)) }
            else { TlsStream::connect(sock, "localhost", &opts, 10 * SECOND) }.unwrap();
        (Arc::new(client), Arc::new(server.join().unwrap()))
    }

    /// Reads `n` bytes and counts each value.
    fn count(t: &TlsStream, n: usize) -> [usize; 256] {
        let (mut counts, mut left, mut buf) = ([0; 256], n, vec![0u8; 65536]);
        while left > 0 {
            let k = t.read_some(&mut buf[..left.min(65536)]).unwrap();
            assert!(k > 0, "it ended {left} bytes early");
            for b in &buf[..k] { counts[*b as usize] += 1; }
            left -= k;
        }
        counts
    }

    const BIG: usize = 12_000_000;
    /// (Windows Server's SChannel may speak only TLS 1.2, which Nova's own doesn't.)
    const OWN: &[bool] = if cfg!(windows) { &[false] } else { &[false, true] };

    /// An empty name was no check at all with OpenSSL.
    #[test] fn a_name_that_is_none_is_refused() {
        let chain = pem_blocks(include_str!("../testdata/quic_rsa_cert.pem"), "CERTIFICATE");
        let opts = |name: &str| ClientOptions { roots_pem: vec![include_str!("../testdata/quic_rsa_cert.pem").into()], only_these_roots: true, server_name: Some(name.into()), ..Default::default() };
        for name in ["", "[]", ".localhost", "local host", "localhost\0", "\n"] {
            for insecure in [false, true] {
                let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
                let sock = TcpStream::connect(l.local_addr().unwrap()).unwrap();
                let error = TlsStream::connect(sock, "localhost", &ClientOptions { insecure, ..opts(name) }, SECOND).err().unwrap();
                assert!(error.contains("server name"), "{name:?}: {error}");
            }
            let error = verify_chain(&chain, name, &opts(name)).unwrap_err();
            assert!(error.contains("server name"), "{name:?}: {error}");
        }
        for name in ["localhost", "127.0.0.1", "::1", "[::1]", "a_b.example"] { assert_eq!(opts(name).name_of("x"), Ok(name)); }
        assert_eq!(ClientOptions::default().name_of("x"), Ok("x"));
        assert!(ClientOptions::default().name_of("").is_err());
    }

    #[test] fn writers_take_turns() { for own in OWN { limited(move |parts| writers_take_turns_on(*own, parts)) } }
    fn writers_take_turns_on(own: bool, parts: &Parts) {
        let (c, s) = pair(own);
        s.set_timeout(Some(20 * SECOND));
        let writers = [(b'a', false), (b'b', false), (b'c', true), (b'd', true)].map(|(byte, later)| {
            let c = c.clone();
            parts.spawn(&format!("writer {}", byte as char), move || {
                let data = vec![byte; BIG];
                if later { wait(c.write_async(&data)) } else { c.write_all_bytes(&data) }
            })
        });
        // whole writes, one after the other
        for _ in 0..4 {
            let got = count(&s, BIG);
            assert_eq!(got.iter().max(), Some(&BIG), "mixed: {:?}", &got[b'a' as usize..=b'd' as usize]);
        }
        for w in writers { w.join().unwrap().unwrap(); }
    }

    #[test] fn nothing_is_sent_after_half_a_write() { for own in OWN { limited(move |parts| nothing_is_sent_after_half_a_write_on(*own, parts)) } }
    fn nothing_is_sent_after_half_a_write_on(own: bool, _: &Parts) {
        for later in [false, true] {
            let (c, s) = pair(own);
            c.set_timeout(Some(SECOND / 5));
            if later {
                let data = vec![1; 3 * BIG];
                let mut writing = Box::pin(c.write_async(&data));
                assert!(writing.as_mut().poll(&mut Context::from_waker(Waker::noop())).is_pending());
                drop(writing);                                     // cancelled
            } else {
                assert_eq!(c.write_all_bytes(&vec![1; 3 * BIG]).unwrap_err().kind(), std::io::ErrorKind::TimedOut);
            }
            for error in [c.write_all_bytes(b"after!").unwrap_err(), wait(c.write_async(b"after!")).unwrap_err()] {
                assert!(error.to_string().contains("stopped part-way"), "{error}");
            }
            s.write_all_bytes(b"still here").unwrap();             // and reading goes on
            assert_eq!(count(&c, 10)[b'e' as usize], 2);
        }
        // a write that never started leaves the connection as it was
        let (c, s) = pair(own);
        let mut writing = Box::pin(c.write_async(b"never"));
        drop(writing.as_mut());
        drop(writing);
        c.write_all_bytes(b"fine").unwrap();
        assert_eq!(count(&s, 4)[b'f' as usize], 1);
    }

    #[test] fn waiting_writers_give_up_by_themselves_and_close_waits_for_none() { for own in OWN { limited(move |parts| waiting_writers_give_up_by_themselves_and_close_waits_for_none_on(*own, parts)) } }
    fn waiting_writers_give_up_by_themselves_and_close_waits_for_none_on(own: bool, parts: &Parts) {
        let (c, _s) = pair(own);
        let stuck = { let c = c.clone(); parts.spawn("the stuck writer", move || (c.write_all_bytes(&vec![1; 3 * BIG]), Instant::now())) };
        std::thread::sleep(SECOND / 5);
        c.set_timeout(Some(SECOND));                                 // for the next ones
        let start = Instant::now();
        // an async one gives its thread back while it waits
        let mut writing = Box::pin(c.write_async(b"x"));
        assert!(writing.as_mut().poll(&mut Context::from_waker(Waker::noop())).is_pending());
        assert!(start.elapsed() < SECOND / 2);
        assert_eq!(wait(writing).unwrap_err().kind(), std::io::ErrorKind::TimedOut);
        assert_eq!(c.write_all_bytes(b"x").unwrap_err().kind(), std::io::ErrorKind::TimedOut);
        assert!(start.elapsed() < 5 * SECOND);
        assert!(!stuck.is_finished());
        c.set_timeout(None);
        let last = { let c = c.clone(); parts.spawn("the writer waiting for its turn", move || (c.write_all_bytes(b"x"), Instant::now())) };
        std::thread::sleep(SECOND / 10);
        let start = Instant::now();
        c.close();
        assert!(start.elapsed() < SECOND / 2);
        for w in [stuck, last] {
            let (result, end) = w.join().unwrap();
            assert!(result.is_err() && end - start < SECOND);
        }
        assert!(c.write_all_bytes(b"x").unwrap_err().to_string().contains("closed"));
    }

    #[test] fn a_write_keeps_the_timeout_it_started_with() { for own in OWN { limited(move |parts| a_write_keeps_the_timeout_it_started_with_on(*own, parts)) } }
    fn a_write_keeps_the_timeout_it_started_with_on(own: bool, parts: &Parts) {
        let (c, s) = pair(own);
        s.set_timeout(Some(20 * SECOND));
        let writer = { let c = c.clone(); parts.spawn("the writer", move || c.write_all_bytes(&vec![1; 3 * BIG])) };
        std::thread::sleep(SECOND / 5);
        c.set_timeout(Some(SECOND / 5));                             // for a read, say, on another thread
        count(&s, BIG);                                              // the write goes on a little, then waits again
        std::thread::sleep(SECOND);
        assert!(!writer.is_finished());
        count(&s, 2 * BIG);
        writer.join().unwrap().unwrap();
    }

    #[test] fn reading_goes_on_during_a_long_write() { for own in OWN { limited(move |parts| reading_goes_on_during_a_long_write_on(*own, parts)) } }
    fn reading_goes_on_during_a_long_write_on(own: bool, parts: &Parts) {
        let (c, s) = pair(own);
        for t in [&c, &s] { t.set_timeout(Some(20 * SECOND)); }
        let writer = { let c = c.clone(); parts.spawn("the writer", move || c.write_all_bytes(&vec![7; BIG])) };
        // the server sends back what it gets, and gets no more until that has gone out
        let echo = parts.spawn("the echo", move || {
            let (mut left, mut buf) = (BIG, vec![0u8; 65536]);
            while left > 0 { let n = s.read_some(&mut buf).unwrap(); s.write_all_bytes(&buf[..n]).unwrap(); left -= n; }
        });
        assert_eq!(count(&c, BIG)[7], BIG);
        writer.join().unwrap().unwrap();
        echo.join().unwrap();
    }


    /// Whatever waits on a connection without a timeout ends when this side closes it, though the
    /// other side stays and does nothing.
    #[test] fn close_ends_every_wait() { for own in OWN { limited(move |parts| close_ends_every_wait_on(*own, parts)) } }
    fn close_ends_every_wait_on(own: bool, parts: &Parts) {
        type Wait = fn(&TlsStream) -> std::io::Result<usize>;
        let waits: [(&str, bool, Wait); 4] = [
            ("a read", false, |c| c.read_some(&mut [0; 10])),
            ("an async read", false, |c| wait(c.read_async(&mut [0; 10]))),
            ("a write", true, |c| c.write_all_bytes(&vec![1; 3 * BIG]).map(|_| 1)),
            ("an async write", true, |c| wait(c.write_async(&vec![1; 3 * BIG])).map(|_| 1)),
        ];
        let all = waits.map(|(name, writes, f)| {
            let (c, s) = pair(own);
            let (c1, c2) = (c.clone(), c.clone());
            (name, writes, f, c, s, parts.spawn(name, move || (f(&c1), Instant::now())), c2)
        });
        std::thread::sleep(SECOND / 2);
        for (name, writes, f, c, _s, waiting, c2) in all {
            assert!(!waiting.is_finished(), "{name}");
            let start = Instant::now();
            c.close();
            let (result, end) = waiting.join().unwrap();
            assert!(end - start < SECOND, "{name} ended after {:?}", end - start);
            // one that begins after the close ends too
            for result in [result, parts.spawn(&format!("{name} after the close"), move || f(&c2)).join().unwrap()] {
                assert!(if writes { result.is_err() } else { result.is_err() || matches!(result, Ok(0)) }, "{name}: {result:?}");
            }
        }
    }

    /// A thread that writes block after block lets another writer in after the block that's going
    /// out, not when it happens to lose a race.
    #[test] fn a_busy_writer_lets_others_in() { for own in OWN { limited(|parts| a_busy_writer_lets_others_in_on(*own, parts)) } }
    fn a_busy_writer_lets_others_in_on(own: bool, parts: &Parts) {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst};
        for (size, blocks) in [(1 << 20, 6), (1 << 16, 100)] {
            let (c, s) = pair(own);
            let (stop, written) = (Arc::new(AtomicBool::new(false)), Arc::new(AtomicUsize::new(0)));
            let busy = { let (c, stop, written) = (c.clone(), stop.clone(), written.clone()); parts.spawn("the busy writer", move || {
                let block = vec![b'a'; size];
                while !stop.load(SeqCst) { c.write_all_bytes(&block).unwrap(); written.fetch_add(1, SeqCst); }
            }) };
            // about 60 MB/s, so that the busy one always has to wait for the reader. -> how much came
            // from the busy one before each byte of the others
            let reader = parts.spawn("the slow reader", move || {
                let (mut buf, mut busy, mut others) = (vec![0u8; 65536], 0, vec![]);
                while let Ok(n @ 1..) = s.read_some(&mut buf) {
                    for b in &buf[..n] { if *b == b'a' { busy += 1 } else { others.push(busy) } }
                    std::thread::sleep(Duration::from_millis(1));
                }
                others
            });
            while written.load(SeqCst) < blocks { std::thread::sleep(Duration::from_millis(1)); }
            c.set_timeout(Some(5 * SECOND));
            let limits = [false, true, false, true, false, true].map(|later| {
                let c2 = c.clone();
                let other = parts.spawn("the other writer", move || if later { wait(c2.write_async(b"b")) } else { c2.write_all_bytes(b"b") });
                // one of the two writes and one waits: it's there
                while !{ let t = c.turns.state(); t.taken && !t.line.is_empty() } && !other.is_finished() { std::thread::yield_now(); }
                let limit = (written.load(SeqCst) + 1) * size;              // and the block that's going out
                other.join().unwrap().unwrap();
                limit
            });
            stop.store(true, SeqCst);
            busy.join().unwrap();
            wait(c.write_async(b"!")).unwrap();                             // (so that all six have been read)
            while c.turns.state().taken { std::thread::yield_now(); }
            std::thread::sleep(SECOND / 5);
            c.close();
            let came = reader.join().unwrap();
            assert!(came.len() >= 6);
            for (before, limit) in came.iter().zip(limits) {
                assert!(*before <= limit, "{} blocks of {size} bytes went out before the other writer's turn", (before - limit) / size + 1);
            }
        }
    }

    /// Waits until `n` writers stand in line.
    fn in_line(c: &TlsStream, n: usize) { while c.turns.state().line.len() != n { std::thread::sleep(Duration::from_millis(1)); } }

    #[test] fn writers_are_served_in_order_of_arrival() { for own in OWN { limited(|parts| writers_are_served_in_order_of_arrival_on(*own, parts)) } }
    fn writers_are_served_in_order_of_arrival_on(own: bool, parts: &Parts) {
        let (c, s) = pair(own);
        let turn = c.turns.take(None).unwrap();
        let writers: Vec<_> = (0..8).map(|i: u8| {
            let c2 = c.clone();
            let writer = parts.spawn(&format!("writer {i}"), move || if i % 2 == 0 { c2.write_all_bytes(&[i]) } else { wait(c2.write_async(&[i])) });
            in_line(&c, i as usize + 1);
            writer
        }).collect();
        drop(turn);
        let mut got: Vec<u8> = Vec::new();
        while got.len() < 8 { let mut b = [0; 8]; let n = s.read_some(&mut b).unwrap(); got.extend(&b[..n]); }
        assert_eq!(got, [0, 1, 2, 3, 4, 5, 6, 7]);
        for w in writers { w.join().unwrap().unwrap(); }
        in_line(&c, 0);
    }

    /// Writers that give up, wherever they stand in line, hold up nobody behind them.
    #[test] fn a_writer_that_gives_up_leaves_the_line() { for own in OWN { limited(|parts| a_writer_that_gives_up_leaves_the_line_on(*own, parts)) } }
    fn a_writer_that_gives_up_leaves_the_line_on(own: bool, parts: &Parts) {
        let (c, s) = pair(own);
        let poll_once = |f: &mut std::pin::Pin<Box<dyn Future<Output = std::io::Result<()>> + '_>>| f.as_mut().poll(&mut Context::from_waker(Waker::noop()));
        let writer = |byte: u8| { let c = c.clone(); parts.spawn(&format!("writer {byte}"), move || c.write_all_bytes(&[byte])) };
        let next = || { let mut b = [0]; s.read_some(&mut b).unwrap(); b[0] };

        // in the middle: one that is dropped, and a sync and an async one that time out
        let turn = c.turns.take(None).unwrap();
        let first = writer(1);
        in_line(&c, 1);
        let mut dropped: std::pin::Pin<Box<dyn Future<Output = _>>> = Box::pin(c.write_async(b"no"));
        assert!(poll_once(&mut dropped).is_pending());
        in_line(&c, 2);
        c.set_timeout(Some(SECOND / 5));
        let late = [false, true].map(|later| { let c = c.clone(); parts.spawn("a writer with a timeout", move || if later { wait(c.write_async(b"no")) } else { c.write_all_bytes(b"no") }) });
        in_line(&c, 4);
        c.set_timeout(None);
        let last = writer(2);
        in_line(&c, 5);
        drop(dropped);
        for w in late { assert_eq!(w.join().unwrap().unwrap_err().kind(), std::io::ErrorKind::TimedOut); }
        in_line(&c, 2);
        drop(turn);
        assert_eq!((next(), next()), (1, 2));
        for w in [first, last] { w.join().unwrap().unwrap(); }

        // at the front, with the turn free and the news on its way: the next one gets it at once
        for later in [false, true] {
            let turn = c.turns.take(None).unwrap();
            let mut dropped: std::pin::Pin<Box<dyn Future<Output = _>>> = Box::pin(c.write_async(b"no"));
            assert!(poll_once(&mut dropped).is_pending());
            let behind = { let c = c.clone(); parts.spawn("the writer behind", move || if later { wait(c.write_async(&[3])) } else { c.write_all_bytes(&[3]) }) };
            in_line(&c, 2);
            drop(turn);
            std::thread::sleep(SECOND / 10);
            assert!(!behind.is_finished(), "it went out of turn");
            let start = Instant::now();
            drop(dropped);
            assert_eq!(next(), 3);
            assert!(start.elapsed() < SECOND / 2, "nobody told it: {:?}", start.elapsed());
            behind.join().unwrap().unwrap();
        }
    }
}
