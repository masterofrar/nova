//! Concurrency runtime: threads, tasks, structured scopes, Shared, Channel, atomics, parallel helpers.
//! `async` tasks run on a pool of worker threads (one per CPU). A thread that waits for a task runs
//! other queued tasks meanwhile, and a worker that blocks (sleep, channel, join) lets the pool add a
//! thread, so tasks can wait for each other without deadlock. `spawn { }` is still a real thread.

use crate::Show;
use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::panic::{catch_unwind, resume_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::Duration;

thread_local! {
    pub(crate) static IN_TASK: Cell<bool> = const { Cell::new(false) };
    static SCOPES: RefCell<Vec<Arc<ScopeInner>>> = const { RefCell::new(Vec::new()) };
}

pub(crate) fn panic_message(e: &(dyn std::any::Any + Send)) -> String {
    if let Some(s) = e.downcast_ref::<&str>() { s.to_string() }
    else if let Some(s) = e.downcast_ref::<String>() { s.clone() }
    else { "unknown error".to_string() }
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> { m.lock().unwrap_or_else(|p| p.into_inner()) }

// ---------------------------------------------------------------- scopes

pub struct ScopeInner {
    tasks: Mutex<Vec<Arc<dyn Waitable>>>,
    cancelled: AtomicBool,
    error: Mutex<Option<String>>,
}

impl ScopeInner {
    fn fail(&self, msg: &str) {
        let mut e = lock(&self.error);
        if e.is_none() { *e = Some(msg.to_string()); }
        self.cancelled.store(true, Ordering::SeqCst);
    }
}

fn current_scope() -> Option<Arc<ScopeInner>> { SCOPES.with(|s| s.borrow().last().cloned()) }

/// Panics with "cancelled" if the surrounding taskScope has been cancelled.
/// True while panics on this thread are reported later (inside a task or a taskScope body).
pub(crate) fn panics_deferred() -> bool {
    IN_TASK.with(|c| c.get()) || SCOPES.with(|s| !s.borrow().is_empty())
}

pub(crate) fn defer_panics(on: bool) { IN_TASK.with(|c| c.set(on)) }

pub fn check_cancelled() {
    if let Some(s) = current_scope() {
        if s.cancelled.load(Ordering::SeqCst) { panic!("cancelled"); }
    }
}

/// Runs `f` as if nothing had been cancelled: for what has to happen at the end in any case, such as
/// closing a connection. It mustn't wait for long.
pub(crate) fn uncancelled<R>(f: impl FnOnce() -> R) -> R {
    struct Back(Vec<Arc<ScopeInner>>);
    impl Drop for Back { fn drop(&mut self) { SCOPES.with(|s| *s.borrow_mut() = std::mem::take(&mut self.0)); } }
    let _back = Back(SCOPES.with(|s| std::mem::take(&mut *s.borrow_mut())));
    f()
}

/// Run `body`; every task started inside (directly or by its tasks) must finish before this returns.
/// If any task fails, the others are cancelled and the first error is raised here.
pub fn task_scope<T>(body: impl FnOnce() -> T) -> T {
    let scope = Arc::new(ScopeInner { tasks: Mutex::new(Vec::new()), cancelled: AtomicBool::new(false), error: Mutex::new(None) });
    SCOPES.with(|s| s.borrow_mut().push(scope.clone()));
    let r = catch_unwind(AssertUnwindSafe(body));
    SCOPES.with(|s| { s.borrow_mut().pop(); });
    if let Err(e) = &r { scope.fail(&panic_message(&**e)); }
    loop {
        let pending: Vec<Arc<dyn Waitable>> = lock(&scope.tasks).drain(..).collect();
        if pending.is_empty() { break; }
        for t in pending { t.wait_done(); }
    }
    // the first real failure wins over the "cancelled" errors it caused
    let err = lock(&scope.error).clone();
    match (r, err) {
        (_, Some(m)) => panic!("{}", m),
        (Ok(v), None) => v,
        (Err(e), None) => resume_unwind(e),
    }
}

// ---------------------------------------------------------------- the task pool

type Job = Box<dyn FnOnce() + Send>;

struct Pool {
    queue: Mutex<VecDeque<Job>>,
    cv: Condvar,
    workers: AtomicI64,     // worker threads alive
    blocked: AtomicI64,     // workers inside a blocking call
    target: i64,            // workers kept when idle (one per CPU)
}

thread_local! {
    static IS_WORKER: Cell<bool> = const { Cell::new(false) };
    /// Whether this thread only helps out: it waits for something itself, and has to look for it after each job.
    static HELPS: Cell<bool> = const { Cell::new(false) };
}

fn pool() -> &'static Pool {
    static POOL: std::sync::OnceLock<Pool> = std::sync::OnceLock::new();
    POOL.get_or_init(|| {
        let n = cpu_count().max(2);
        Pool { queue: Mutex::new(VecDeque::new()), cv: Condvar::new(), workers: AtomicI64::new(0),
               blocked: AtomicI64::new(0), target: n }
    })
}

fn add_worker() {
    let p = pool();
    p.workers.fetch_add(1, Ordering::SeqCst);
    std::thread::spawn(move || {
        IS_WORKER.with(|w| w.set(true));
        let p = pool();
        loop {
            let job = {
                let mut q = lock(&p.queue);
                loop {
                    if let Some(j) = q.pop_front() { break Some(j); }
                    let (g, t) = p.cv.wait_timeout(q, Duration::from_millis(2000)).unwrap_or_else(|e| e.into_inner());
                    q = g;
                    if t.timed_out() && q.is_empty() && p.workers.load(Ordering::SeqCst) > p.target { break None; }
                }
            };
            match job { Some(j) => j(), None => break }
        }
        p.workers.fetch_sub(1, Ordering::SeqCst);
    });
}

fn submit(job: Job) {
    let p = pool();
    lock(&p.queue).push_back(job);
    p.cv.notify_one();
    let w = p.workers.load(Ordering::SeqCst);
    if w < p.target || w - p.blocked.load(Ordering::SeqCst) <= 0 { add_worker(); }
}

/// Run one queued task on this thread, if there is one (used while waiting).
fn help_one() -> bool {
    let job = lock(&pool().queue).pop_front();
    let Some(job) = job else { return false };
    let helped = HELPS.with(|h| h.replace(true));
    job();                                    // (never panics: each job catches what its task throws)
    HELPS.with(|h| h.set(helped));
    true
}

/// Mark a blocking wait (sleep, channel, join): the pool may add a worker meanwhile.
pub fn blocking<R>(f: impl FnOnce() -> R) -> R {
    if !IS_WORKER.with(|w| w.get()) { return f(); }
    let p = pool();
    p.blocked.fetch_add(1, Ordering::SeqCst);
    if p.workers.load(Ordering::SeqCst) - p.blocked.load(Ordering::SeqCst) <= 0 && !lock(&p.queue).is_empty() {
        add_worker();
    }
    struct Unblock;
    impl Drop for Unblock { fn drop(&mut self) { pool().blocked.fetch_sub(1, Ordering::SeqCst); } }
    let _u = Unblock;
    f()
}

/// How many worker threads the task pool has right now (for tests and tuning).
pub fn pool_threads() -> i64 { pool().workers.load(Ordering::SeqCst) }

// ---------------------------------------------------------------- futures on the pool

use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::AtomicU8;
use std::task::{ready, Context, Poll, Wake, Waker};

thread_local! { static FAILED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) }; }

const IDLE: u8 = 0;
const SCHEDULED: u8 = 1;
const RUNNING: u8 = 2;
const NOTIFIED: u8 = 3;
const DONE: u8 = 4;

struct FutTask {
    fut: Mutex<Option<Pin<Box<dyn Future<Output = ()> + Send>>>>,
    state: AtomicU8,
    scope: Option<Arc<ScopeInner>>,
    on_panic: Box<dyn Fn(String) + Send + Sync>,
}

impl Wake for FutTask {
    fn wake(self: Arc<Self>) { schedule(self); }
    fn wake_by_ref(self: &Arc<Self>) { schedule(self.clone()); }
}

fn schedule(t: Arc<FutTask>) {
    loop {
        match t.state.load(Ordering::SeqCst) {
            IDLE => {
                if t.state.compare_exchange(IDLE, SCHEDULED, Ordering::SeqCst, Ordering::SeqCst).is_ok() {
                    let t2 = t.clone();
                    submit(Box::new(move || run_fut(t2)));
                    return;
                }
            }
            RUNNING => {
                if t.state.compare_exchange(RUNNING, NOTIFIED, Ordering::SeqCst, Ordering::SeqCst).is_ok() { return; }
            }
            _ => return,      // already queued, already notified, or finished
        }
    }
}

/// What an async task may do before it lets others have its thread: so many small things. A call to
/// the system for a socket counts as several, and the bytes that it moves count too (`moved`).
const TURN: u32 = 128;
pub(crate) const SOCKET_CALL: u32 = TURN / 8;
thread_local! { static TURN_LEFT: Cell<u32> = const { Cell::new(TURN) }; }

/// Every async operation goes through here before it does something, also when it needn't wait. It
/// notices a cancelled task, and ends the task's turn when that has done enough. Without it, a task
/// that always finds something to do would keep its thread for ever. Nothing gets lost: a task whose
/// turn ends is woken at once, to go on where it is with a new turn.
pub(crate) fn poll_turn(cx: &mut Context<'_>, cost: u32) -> Poll<()> {
    check_cancelled();
    let left = TURN_LEFT.with(|t| t.get());
    TURN_LEFT.with(|t| t.set(if left < cost { TURN } else { left - cost }));
    if left >= cost { return Poll::Ready(()); }
    cx.waker().wake_by_ref();
    Poll::Pending
}

/// So many bytes went through a socket: half a megabyte is a turn.
pub(crate) fn moved(bytes: usize) { TURN_LEFT.with(|t| t.set(t.get().saturating_sub((bytes >> 12).min(TURN as usize) as u32))); }

fn run_fut(t: Arc<FutTask>) {
    while run_turn(&t) {
        // It goes on at once, but behind all that waits for a thread.
        if !IS_WORKER.with(|w| w.get()) || HELPS.with(|h| h.get()) || !lock(&pool().queue).is_empty() {
            return submit(Box::new(move || run_fut(t)));
        }
    }
}

/// One turn of a task. -> does it want to go on already?
fn run_turn(t: &Arc<FutTask>) -> bool {
    t.state.store(RUNNING, Ordering::SeqCst);
    TURN_LEFT.with(|left| left.set(TURN));
    let was_task = IN_TASK.with(|c| c.replace(true));
    let saved = SCOPES.with(|v| std::mem::take(&mut *v.borrow_mut()));
    if let Some(s) = &t.scope { SCOPES.with(|v| v.borrow_mut().push(s.clone())); }
    let waker = Waker::from(t.clone());
    let mut cx = Context::from_waker(&waker);
    let mut slot = lock(&t.fut);
    let done = match slot.as_mut() {
        None => true,
        Some(f) => match catch_unwind(AssertUnwindSafe(|| f.as_mut().poll(&mut cx))) {
            Ok(Poll::Ready(())) => true,
            Ok(Poll::Pending) => false,
            Err(e) => { FAILED.with(|c| c.set(true)); (t.on_panic)(panic_message(&*e)); true }
        },
    };
    if done {
        // a task that panicked: drop its future with the flag set so its pending defer blocks run
        let failed = matches!(t.state.load(Ordering::SeqCst), RUNNING | NOTIFIED) && slot.is_some() && FAILED.with(|c| c.get());
        if failed { crate::DROPPING_FAILED.with(|c| c.set(true)); }
        let f = slot.take();
        drop(slot);
        drop(f);
        if failed { crate::DROPPING_FAILED.with(|c| c.set(false)); }
        FAILED.with(|c| c.set(false));
    } else {
        drop(slot);
    }
    SCOPES.with(|v| *v.borrow_mut() = saved);
    IN_TASK.with(|c| c.set(was_task));
    if done {
        t.state.store(DONE, Ordering::SeqCst);
        return false;
    }
    let woken = t.state.compare_exchange(RUNNING, IDLE, Ordering::SeqCst, Ordering::SeqCst).is_err();
    if woken { t.state.store(SCHEDULED, Ordering::SeqCst); }
    woken
}

/// The future behind `.await` in async code.
pub struct TaskWait<T>(Arc<TaskState<T>>);
impl<T: Clone> Future for TaskWait<T> {
    type Output = T;
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<T> {
        ready!(poll_turn(cx, 1));
        let st = &self.0;
        let take = |g: &(bool, Option<Result<T, String>>)| -> T {
            match g.1.as_ref().expect("task has no result") {
                Ok(v) => v.clone(),
                Err(m) => panic!("{}", m),
            }
        };
        {
            let g = lock(&st.slot);
            if g.0 { return Poll::Ready(take(&g)); }
        }
        lock(&st.wakers).push(cx.waker().clone());
        let g = lock(&st.slot);
        if g.0 { return Poll::Ready(take(&g)); }
        Poll::Pending
    }
}

// ---- timers: `delay(ms)` in async code

struct Timers { heap: Mutex<std::collections::BinaryHeap<std::cmp::Reverse<(std::time::Instant, u64)>>>,
                wakers: Mutex<std::collections::HashMap<u64, Waker>>, cv: Condvar, next: AtomicI64 }

fn timers() -> &'static Timers {
    static T: std::sync::OnceLock<Timers> = std::sync::OnceLock::new();
    T.get_or_init(|| {
        std::thread::spawn(|| {
            let t = timers();
            let mut heap = lock(&t.heap);
            loop {
                let now = std::time::Instant::now();
                match heap.peek().map(|r| r.0) {
                    None => { heap = t.cv.wait(heap).unwrap_or_else(|e| e.into_inner()); }
                    Some((at, id)) if at <= now => {
                        heap.pop();
                        if let Some(w) = lock(&t.wakers).remove(&id) { w.wake(); }
                    }
                    Some((at, _)) => { heap = t.cv.wait_timeout(heap, at - now).unwrap_or_else(|e| e.into_inner()).0; }
                }
            }
        });
        Timers { heap: Mutex::new(Default::default()), wakers: Mutex::new(Default::default()), cv: Condvar::new(),
                 next: AtomicI64::new(1) }
    })
}

pub struct Delay { at: std::time::Instant, id: u64 }
impl Future for Delay {
    type Output = ();
    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        check_cancelled();
        if std::time::Instant::now() >= self.at { return poll_turn(cx, 1); }
        let t = timers();
        if self.id == 0 { self.id = t.next.fetch_add(1, Ordering::SeqCst) as u64; }
        lock(&t.wakers).insert(self.id, cx.waker().clone());
        lock(&t.heap).push(std::cmp::Reverse((self.at, self.id)));
        t.cv.notify_one();
        Poll::Pending
    }
}
/// `delay(ms)` / `sleep(ms)` inside async code: waits without holding a thread.
pub fn delay_async(ms: i64) -> Delay {
    Delay { at: std::time::Instant::now() + Duration::from_millis(ms.max(0) as u64), id: 0 }
}

// ---- I/O readiness: a reactor thread watching sockets with poll()/WSAPoll

pub mod reactor {
    use super::*;
    pub const READ: i16 = 1;
    pub const WRITE: i16 = 2;

    #[cfg(unix)]
    mod sys {
        #[repr(C)] pub struct PollFd { pub fd: i32, pub events: i16, pub revents: i16 }
        #[cfg(target_os = "linux")] type NFds = std::ffi::c_ulong;
        #[cfg(not(target_os = "linux"))] type NFds = std::ffi::c_uint;
        unsafe extern "C" { fn poll(fds: *mut PollFd, n: NFds, timeout: i32) -> i32; }
        pub type Raw = i32;
        pub fn new(fd: Raw, ev: i16) -> PollFd {
            PollFd { fd, events: (if ev & super::READ != 0 { 0x1 } else { 0 }) | (if ev & super::WRITE != 0 { 0x4 } else { 0 }), revents: 0 }
        }
        pub fn fired(p: &PollFd) -> bool { p.revents != 0 }
        pub fn wait(fds: &mut [PollFd], ms: i32) { unsafe { poll(fds.as_mut_ptr(), fds.len() as NFds, ms); } }
        pub fn raw_udp(s: &std::net::UdpSocket) -> Raw { use std::os::fd::AsRawFd; s.as_raw_fd() }
        #[cfg(any(target_os = "linux", target_os = "android"))]
        pub fn unsent(fd: Raw) -> i32 {
            #[cfg(target_os = "linux")] type Request = std::ffi::c_ulong;
            #[cfg(target_os = "android")] type Request = std::ffi::c_int;
            unsafe extern "C" { fn ioctl(fd: i32, request: Request, ...) -> i32; }
            let mut n = 0i32;
            unsafe { ioctl(fd, 0x5411, &mut n as *mut i32); }            // SIOCOUTQ
            n
        }
        #[cfg(target_os = "macos")]
        pub fn unsent(fd: Raw) -> i32 {
            unsafe extern "C" { fn getsockopt(fd: i32, level: i32, name: i32, value: *mut i32, len: *mut u32) -> i32; }
            let (mut n, mut len) = (0i32, 4u32);
            unsafe { getsockopt(fd, 0xffff, 0x1024, &mut n, &mut len); }  // SO_NWRITE
            n
        }
    }
    #[cfg(windows)]
    mod sys {
        #[repr(C)] pub struct PollFd { pub fd: usize, pub events: i16, pub revents: i16 }
        #[link(name = "ws2_32")]
        unsafe extern "system" { fn WSAPoll(fds: *mut PollFd, n: u32, timeout: i32) -> i32; }
        pub type Raw = usize;
        pub fn new(fd: Raw, ev: i16) -> PollFd {
            PollFd { fd, events: (if ev & super::READ != 0 { 0x0100 } else { 0 }) | (if ev & super::WRITE != 0 { 0x0010 } else { 0 }), revents: 0 }
        }
        pub fn fired(p: &PollFd) -> bool { p.revents != 0 }
        pub fn wait(fds: &mut [PollFd], ms: i32) { unsafe { WSAPoll(fds.as_mut_ptr(), fds.len() as u32, ms); } }
        pub fn raw_udp(s: &std::net::UdpSocket) -> Raw { use std::os::windows::io::AsRawSocket; s.as_raw_socket() as usize }
        pub fn unsent(_: Raw) -> i32 { 0 }                                // Windows doesn't say
    }
    pub use sys::Raw;
    /// How much of what was written to a TCP connection the other side hasn't taken yet.
    pub fn unsent(fd: Raw) -> i32 { sys::unsent(fd) }

    /// Whether this side has closed a socket. Those who wait for the socket have to be told: Unix's
    /// `poll` notices a `shutdown`, but Windows' WSAPoll says nothing of it, neither to a call that
    /// waits already nor to a new one, though reading and writing would both return at once.
    #[derive(Default)]
    pub struct Closed(AtomicBool);
    impl Closed {
        pub fn is_set(&self) -> bool { self.0.load(Ordering::SeqCst) }
        /// Ends every wait on the socket. Call it after `shutdown`, so that whoever wakes finds it closed.
        pub fn set(&self, fd: Raw) {
            self.0.store(true, Ordering::SeqCst);
            let Some(r) = REACTOR.get() else { return };
            let mut regs = lock(&r.regs);
            let (mine, others): (Vec<Reg>, Vec<Reg>) = std::mem::take(&mut *regs).into_iter().partition(|reg| reg.0 == fd);
            *regs = others;
            drop(regs);
            for reg in mine { reg.3.store(true, Ordering::SeqCst); reg.2.wake(); }
        }
    }

    /// How long a thread waits before it looks around: for a cancelled task, and on Windows also
    /// whether the socket was closed, which nothing else would tell it.
    const LOOK_AROUND: i32 = if cfg!(windows) { 100 } else { 1000 };

    /// Block this thread until the socket is ready (READ or WRITE), or closed by this side, or the
    /// timeout passes. Returns false on timeout.
    pub fn wait_ready(fd: Raw, ev: i16, timeout: Option<std::time::Duration>, closed: &Closed) -> bool {
        let deadline = timeout.map(|t| std::time::Instant::now() + t);
        loop {
            let ms = match deadline {
                None => LOOK_AROUND,
                Some(d) => {
                    let left = d.saturating_duration_since(std::time::Instant::now());
                    if left.is_zero() { return false; }
                    left.as_millis().min(LOOK_AROUND as u128).max(1) as i32
                }
            };
            let mut fds = [sys::new(fd, ev)];
            super::blocking(|| sys::wait(&mut fds, ms));
            if sys::fired(&fds[0]) || closed.is_set() { return true; }
            super::check_cancelled();
        }
    }

    /// Block this thread until one of these can be read, or for a while.
    pub(crate) fn wait_for_any(all: [Raw; 2], ms: i32) -> [bool; 2] {
        let mut fds = all.map(|fd| sys::new(fd, READ));
        super::blocking(|| sys::wait(&mut fds, ms));
        [sys::fired(&fds[0]), sys::fired(&fds[1])]
    }
    pub(crate) fn raw_udp(s: &std::net::UdpSocket) -> Raw { sys::raw_udp(s) }

    type Reg = (Raw, i16, Waker, Arc<AtomicBool>);
    static REACTOR: std::sync::OnceLock<Reactor> = std::sync::OnceLock::new();
    struct Reactor { regs: Mutex<Vec<Reg>>, wake: std::net::UdpSocket, wake_to: std::net::SocketAddr }

    fn reactor() -> &'static Reactor {
        REACTOR.get_or_init(|| {
            let rx = std::net::UdpSocket::bind("127.0.0.1:0").expect("can't start the I/O reactor");
            let addr = rx.local_addr().expect("reactor address");
            let _ = rx.set_nonblocking(true);
            let tx = std::net::UdpSocket::bind("127.0.0.1:0").expect("can't start the I/O reactor");
            std::thread::spawn(move || {
                let r = reactor();
                let mut buf = [0u8; 64];
                loop {
                    let snapshot: Vec<(Raw, i16)> = lock(&r.regs).iter().map(|x| (x.0, x.1)).collect();
                    let mut fds: Vec<sys::PollFd> = snapshot.iter().map(|(fd, ev)| sys::new(*fd, *ev)).collect();
                    fds.push(sys::new(sys::raw_udp(&rx), READ));
                    sys::wait(&mut fds, 1000);
                    while rx.recv(&mut buf).is_ok() {}
                    let ready: Vec<(Raw, i16)> = fds[..snapshot.len()].iter().zip(&snapshot)
                        .filter(|(p, _)| sys::fired(p)).map(|(_, x)| *x).collect();
                    if ready.is_empty() { continue; }
                    let mut regs = lock(&r.regs);
                    let mut keep = Vec::new();
                    for reg in regs.drain(..) {
                        if ready.iter().any(|(fd, ev)| *fd == reg.0 && *ev == reg.1) {
                            reg.3.store(true, Ordering::SeqCst);
                            reg.2.wake();
                        } else { keep.push(reg); }
                    }
                    *regs = keep;
                }
            });
            Reactor { regs: Mutex::new(Vec::new()), wake: tx, wake_to: addr }
        })
    }

    /// Resolves when the socket can be read (READ) or written (WRITE) without blocking.
    pub struct Ready<'a> { fd: Raw, ev: i16, fired: Option<Arc<AtomicBool>>, closed: Option<&'a Closed> }
    pub fn ready(fd: Raw, ev: i16) -> Ready<'static> { Ready { fd, ev, fired: None, closed: None } }
    /// The same for a socket that this side can close meanwhile, which ends the wait too.
    pub fn ready_or_closed(fd: Raw, ev: i16, closed: &Closed) -> Ready<'_> { Ready { fd, ev, fired: None, closed: Some(closed) } }
    /// The same, for as long as `timeout` says. -> false when it passed first
    pub async fn ready_within(fd: Raw, ev: i16, timeout: Option<std::time::Duration>, closed: &Closed) -> bool {
        let mut ready = ready_or_closed(fd, ev, closed);
        let Some(timeout) = timeout else { ready.await; return true };
        let mut late = super::delay_async(timeout.as_millis().clamp(1, i64::MAX as u128) as i64);
        std::future::poll_fn(|cx| {
            if Pin::new(&mut ready).poll(cx).is_ready() { return Poll::Ready(true); }
            Pin::new(&mut late).poll(cx).map(|_| false)
        }).await
    }
    impl Future for Ready<'_> {
        type Output = ();
        fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
            check_cancelled();
            if let Some(f) = &self.fired { if f.load(Ordering::SeqCst) { return Poll::Ready(()); } }
            let flag = Arc::new(AtomicBool::new(false));
            let r = reactor();
            lock(&r.regs).push((self.fd, self.ev, cx.waker().clone(), flag.clone()));
            let _ = r.wake.send_to(&[1], r.wake_to);
            self.fired = Some(flag);
            // closed before that was on the list: `set` has missed it
            if self.closed.is_some_and(|c| c.is_set()) { return Poll::Ready(()); }
            Poll::Pending
        }
    }
}

trait Waitable: Send + Sync { fn wait_done(&self); }

struct TaskState<T> { slot: Mutex<(bool, Option<Result<T, String>>)>, cv: Condvar, wakers: Mutex<Vec<Waker>> }

impl<T> TaskState<T> {
    fn new() -> Self { TaskState { slot: Mutex::new((false, None)), cv: Condvar::new(), wakers: Mutex::new(Vec::new()) } }
    fn finish(&self, r: Result<T, String>) {
        let mut g = lock(&self.slot);
        *g = (true, Some(r));
        self.cv.notify_all();
        drop(g);
        for w in std::mem::take(&mut *lock(&self.wakers)) { w.wake(); }
    }
}

impl<T: Send> Waitable for TaskState<T> {
    fn wait_done(&self) {
        loop {
            if lock(&self.slot).0 { return; }
            if help_one() { continue; }
            let g = lock(&self.slot);
            if g.0 { return; }
            let _ = blocking(|| self.cv.wait_timeout(g, Duration::from_millis(5)));
        }
    }
}

/// A running computation: `async { }` / `spawn { }`. `.await` / `.join()` waits for its value.
pub struct Task<T> { st: Arc<TaskState<T>> }

impl<T: Send + 'static> Task<T> {
    fn start(f: impl FnOnce() -> T + Send + 'static, structured: bool) -> Task<T> {
        let st = Arc::new(TaskState::new());
        let scope = if structured { current_scope() } else { None };
        if let Some(s) = &scope { lock(&s.tasks).push(st.clone() as Arc<dyn Waitable>); }
        let st2 = st.clone();
        let job = move || {
            // the job may run on a thread that is waiting for another task: keep its state apart
            let was_task = IN_TASK.with(|c| c.replace(true));
            let saved = SCOPES.with(|v| std::mem::take(&mut *v.borrow_mut()));
            if let Some(s) = &scope { SCOPES.with(|v| v.borrow_mut().push(s.clone())); }
            let r = catch_unwind(AssertUnwindSafe(f)).map_err(|e| panic_message(&*e));
            SCOPES.with(|v| *v.borrow_mut() = saved);
            IN_TASK.with(|c| c.set(was_task));
            if let (Err(m), Some(s)) = (&r, &scope) { s.fail(m); }
            st2.finish(r);
        };
        if structured {
            submit(Box::new(job));
        } else {
            std::thread::spawn(job);
        }
        Task { st }
    }
    /// `async { }`: joins the surrounding taskScope, if any.
    pub fn spawn_async(f: impl FnOnce() -> T + Send + 'static) -> Task<T> { Task::start(f, true) }
    /// `spawn { }`: a plain thread.
    pub fn spawn_thread(f: impl FnOnce() -> T + Send + 'static) -> Task<T> { Task::start(f, false) }

    /// `async fun` / `async { }` compiled to a Rust future: it runs on the pool and gives its
    /// thread back whenever it waits (await, delay, channels, sockets).
    pub fn spawn_future(fut: impl Future<Output = T> + Send + 'static) -> Task<T> {
        let st = Arc::new(TaskState::new());
        let scope = current_scope();
        if let Some(s) = &scope { lock(&s.tasks).push(st.clone() as Arc<dyn Waitable>); }
        let st_ok = st.clone();
        let st_err = st.clone();
        let scope2 = scope.clone();
        let body = async move { let v = fut.await; st_ok.finish(Ok(v)); };
        let t = Arc::new(FutTask {
            fut: Mutex::new(Some(Box::pin(body))),
            state: AtomicU8::new(IDLE),
            scope,
            on_panic: Box::new(move |m: String| {
                if let Some(s) = &scope2 { s.fail(&m); }
                st_err.finish(Err(m));
            }),
        });
        schedule(t);
        Task { st }
    }

    /// `.await` inside async code: resolves without holding a thread.
    pub fn wait(&self) -> TaskWait<T> { TaskWait(self.st.clone()) }

    /// Wait for the result. A failure inside the task is raised again here. While waiting, this
    /// thread runs other queued tasks, so thousands of tasks share a few threads.
    pub fn await_(&self) -> T where T: Clone {
        loop {
            if lock(&self.st.slot).0 { break; }
            if help_one() { continue; }
            let g = lock(&self.st.slot);
            if g.0 { break; }
            let _ = blocking(|| self.st.cv.wait_timeout(g, Duration::from_millis(5)));
        }
        let g = lock(&self.st.slot);
        match g.1.as_ref().expect("task has no result") {
            Ok(v) => v.clone(),           // a task can be awaited more than once (and while borrowed)
            Err(m) => { let m = m.clone(); drop(g); panic!("{}", m) }
        }
    }
    pub fn is_done(&self) -> bool { lock(&self.st.slot).0 }
}

impl<T> Show for Task<T> { fn show(&self) -> String { "Task".to_string() } }

pub fn await_all<T: Send + Clone + 'static>(v: Vec<Task<T>>) -> Vec<T> { v.into_iter().map(|t| t.await_()).collect() }

/// Sleep, waking early (with "cancelled") if the surrounding taskScope is cancelled.
pub fn sleep_ms(ms: i64) {
    let mut left = ms.max(0) as u64;
    loop {
        check_cancelled();
        if left == 0 { break; }
        let step = left.min(10);
        blocking(|| std::thread::sleep(Duration::from_millis(step)));
        left -= step;
    }
}

pub fn cpu_count() -> i64 { std::thread::available_parallelism().map(|n| n.get() as i64).unwrap_or(1) }

// ---------------------------------------------------------------- Shared

/// Nova `Shared<T>`: a value shared between threads, changed only while locked.
pub struct Shared<T>(Arc<Mutex<T>>);

impl<T> Clone for Shared<T> { fn clone(&self) -> Self { Shared(self.0.clone()) } }

impl<T> Shared<T> {
    pub fn new(v: T) -> Shared<T> { Shared(Arc::new(Mutex::new(v))) }
    pub fn lock(&self) -> MutexGuard<'_, T> { lock(&self.0) }
    pub fn with_lock<R>(&self, f: impl FnOnce(&mut T) -> R) -> R { let mut g = lock(&self.0); f(&mut g) }
}
impl<T: Clone> Shared<T> {
    pub fn get(&self) -> T { lock(&self.0).clone() }
}
impl<T> Shared<T> {
    pub fn set(&self, v: T) { *lock(&self.0) = v; }
}
impl<T: Show> Show for Shared<T> { fn show(&self) -> String { format!("Shared({})", lock(&self.0).show()) } }
impl<T: PartialEq> PartialEq for Shared<T> { fn eq(&self, o: &Self) -> bool { Arc::ptr_eq(&self.0, &o.0) } }

// ---------------------------------------------------------------- AtomicInt

#[derive(Clone)]
pub struct AtomicInt(Arc<AtomicI64>);

impl AtomicInt {
    pub fn new(v: i64) -> AtomicInt { AtomicInt(Arc::new(AtomicI64::new(v))) }
    pub fn get(&self) -> i64 { self.0.load(Ordering::SeqCst) }
    pub fn set(&self, v: i64) { self.0.store(v, Ordering::SeqCst) }
    pub fn add(&self, n: i64) -> i64 { self.0.fetch_add(n, Ordering::SeqCst) + n }
    pub fn increment_and_get(&self) -> i64 { self.add(1) }
    pub fn decrement_and_get(&self) -> i64 { self.add(-1) }
    pub fn compare_and_set(&self, expect: i64, new: i64) -> bool {
        self.0.compare_exchange(expect, new, Ordering::SeqCst, Ordering::SeqCst).is_ok()
    }
}
impl Show for AtomicInt { fn show(&self) -> String { self.get().to_string() } }
impl PartialEq for AtomicInt { fn eq(&self, o: &Self) -> bool { Arc::ptr_eq(&self.0, &o.0) } }

// ---------------------------------------------------------------- Channel

struct ChanState<T> { queue: VecDeque<T>, closed: bool, cap: usize, rx_wakers: Vec<Waker>, tx_wakers: Vec<Waker> }
impl<T> ChanState<T> {
    fn wake_rx(&mut self) { for w in self.rx_wakers.drain(..) { w.wake(); } }
    fn wake_tx(&mut self) { for w in self.tx_wakers.drain(..) { w.wake(); } }
}
struct ChanInner<T> { st: Mutex<ChanState<T>>, not_empty: Condvar, not_full: Condvar }

/// Nova `Channel<T>`: a queue for passing values between threads. Clones share the same channel.
pub struct Channel<T>(Arc<ChanInner<T>>);

impl<T> Clone for Channel<T> { fn clone(&self) -> Self { Channel(self.0.clone()) } }
impl<T> PartialEq for Channel<T> { fn eq(&self, o: &Self) -> bool { Arc::ptr_eq(&self.0, &o.0) } }

impl<T> Channel<T> {
    pub fn new(capacity: i64) -> Channel<T> {
        let cap = if capacity <= 0 { usize::MAX } else { capacity as usize };
        Channel(Arc::new(ChanInner { st: Mutex::new(ChanState { queue: VecDeque::new(), closed: false, cap, rx_wakers: Vec::new(), tx_wakers: Vec::new() }), not_empty: Condvar::new(), not_full: Condvar::new() }))
    }
    /// Blocks while the channel is full.
    pub fn send(&self, v: T) {
        let mut g = lock(&self.0.st);
        while g.queue.len() >= g.cap && !g.closed {
            g = blocking(|| self.0.not_full.wait_timeout(g, Duration::from_millis(20))).unwrap_or_else(|p| p.into_inner()).0;
            drop(g); check_cancelled(); g = lock(&self.0.st);
        }
        if g.closed { panic!("send on a closed channel"); }
        g.queue.push_back(v);
        g.wake_rx();
        self.0.not_empty.notify_one();
    }
    /// `ch.send(v)` in async code: waits for room without holding a thread.
    pub fn send_async(&self, v: T) -> ChanSend<T> { ChanSend(self.clone(), Some(v)) }
    /// `ch.receive()` in async code.
    pub fn recv_async(&self) -> ChanRecv<T> { ChanRecv(self.clone()) }
    /// Blocks until a value arrives; null once the channel is closed and empty.
    pub fn receive(&self) -> Option<T> {
        let mut g = lock(&self.0.st);
        loop {
            if let Some(v) = g.queue.pop_front() { g.wake_tx(); self.0.not_full.notify_one(); return Some(v); }
            if g.closed { return None; }
            g = blocking(|| self.0.not_empty.wait_timeout(g, Duration::from_millis(20))).unwrap_or_else(|p| p.into_inner()).0;
            drop(g); check_cancelled(); g = lock(&self.0.st);
        }
    }
    pub fn try_receive(&self) -> Option<T> {
        let mut g = lock(&self.0.st);
        let v = g.queue.pop_front();
        if v.is_some() { g.wake_tx(); self.0.not_full.notify_one(); }
        v
    }
    pub fn close(&self) {
        let mut g = lock(&self.0.st);
        g.closed = true;
        g.wake_rx();
        g.wake_tx();
        self.0.not_empty.notify_all();
        self.0.not_full.notify_all();
    }
    pub fn is_closed(&self) -> bool { lock(&self.0.st).closed }
    pub fn iter(&self) -> ChannelIter<T> { ChannelIter(self.clone()) }
}
pub struct ChanSend<T>(Channel<T>, Option<T>);
impl<T> Unpin for ChanSend<T> {}
impl<T> Future for ChanSend<T> {
    type Output = ();
    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        ready!(poll_turn(cx, 1));
        let ch = self.0.clone();
        let mut g = lock(&ch.0.st);
        if g.closed { drop(g); panic!("send on a closed channel"); }
        if g.queue.len() < g.cap {
            let v = self.1.take().expect("sent twice");
            g.queue.push_back(v);
            g.wake_rx();
            ch.0.not_empty.notify_one();
            return Poll::Ready(());
        }
        g.tx_wakers.push(cx.waker().clone());
        Poll::Pending
    }
}
pub struct ChanRecv<T>(Channel<T>);
impl<T> Future for ChanRecv<T> {
    type Output = Option<T>;
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<T>> {
        ready!(poll_turn(cx, 1));
        let mut g = lock(&self.0.0.st);
        if let Some(v) = g.queue.pop_front() { g.wake_tx(); self.0.0.not_full.notify_one(); return Poll::Ready(Some(v)); }
        if g.closed { return Poll::Ready(None); }
        g.rx_wakers.push(cx.waker().clone());
        Poll::Pending
    }
}

pub struct ChannelIter<T>(Channel<T>);
impl<T> Iterator for ChannelIter<T> { type Item = T; fn next(&mut self) -> Option<T> { self.0.receive() } }
impl<T> Show for Channel<T> { fn show(&self) -> String { "Channel".to_string() } }

/// Wait on several channels; returns (index, value) of the first that delivers.
/// Index is -1 if `timeout_ms` (>= 0) passes first, or if all channels are closed.
pub fn select_any<T>(chans: &[Channel<T>], timeout_ms: i64) -> (i64, Option<T>) {
    let start = std::time::Instant::now();
    loop {
        let mut all_closed = true;
        for (i, c) in chans.iter().enumerate() {
            if let Some(v) = c.try_receive() { return (i as i64, Some(v)); }
            if !c.is_closed() { all_closed = false; }
        }
        if all_closed { return (-1, None); }
        if timeout_ms >= 0 && start.elapsed().as_millis() as i64 >= timeout_ms { return (-1, None); }
        check_cancelled();
        std::thread::sleep(Duration::from_millis(1));
    }
}

// ---------------------------------------------------------------- data parallelism

fn chunks(n: usize) -> usize { let w = cpu_count().max(1) as usize; ((n + w - 1) / w).max(1) }

/// `list.parMap { }`: runs the lambda on all CPU cores, keeps the order.
pub fn lpar_map<T: Sync, U: Send>(v: &[T], f: impl Fn(&T) -> U + Sync) -> Vec<U> {
    if v.len() < 2 { return v.iter().map(|x| f(x)).collect(); }
    let size = chunks(v.len());
    let f = &f;
    let parts: Vec<Vec<U>> = std::thread::scope(|s| {
        let hs: Vec<_> = v.chunks(size).map(|c| s.spawn(move || c.iter().map(|x| f(x)).collect::<Vec<U>>())).collect();
        hs.into_iter().map(|h| h.join().unwrap_or_else(|e| resume_unwind(e))).collect()
    });
    parts.into_iter().flatten().collect()
}

pub fn lpar_foreach<T: Sync>(v: &[T], f: impl Fn(&T) + Sync) { lpar_map(v, |x| f(x)); }

pub fn lpar_filter<T: Sync + Clone + Send>(v: &[T], f: impl Fn(&T) -> bool + Sync) -> Vec<T> {
    let keep = lpar_map(v, |x| f(x));
    v.iter().zip(keep).filter(|(_, k)| *k).map(|(x, _)| x.clone()).collect()
}

/// `parFor(0 until n) { i -> }`
pub fn par_for(r: crate::IntRange, f: impl Fn(i64) + Sync) {
    let idx: Vec<i64> = r.to_list();
    lpar_map(&idx, |i| f(*i));
}


// ---------------------------------------------------------------- Rc / Weak / SharedRw / AtomicBool

/// A cell with RefCell rules (many readers or one writer, checked at run time) whose flag is
/// atomic, so a conflicting access panics instead of racing. Nova keeps Rc on one thread.
pub struct NCell<T> { state: std::sync::atomic::AtomicIsize, value: std::cell::UnsafeCell<T> }
unsafe impl<T: Send> Send for NCell<T> {}
unsafe impl<T: Send + Sync> Sync for NCell<T> {}

struct ReadGuard<'a>(&'a std::sync::atomic::AtomicIsize);
impl Drop for ReadGuard<'_> { fn drop(&mut self) { self.0.fetch_sub(1, Ordering::SeqCst); } }
struct WriteGuard<'a>(&'a std::sync::atomic::AtomicIsize);
impl Drop for WriteGuard<'_> { fn drop(&mut self) { self.0.store(0, Ordering::SeqCst); } }

impl<T> NCell<T> {
    pub fn new(v: T) -> Self { NCell { state: std::sync::atomic::AtomicIsize::new(0), value: std::cell::UnsafeCell::new(v) } }
    pub fn read<R>(&self, f: impl FnOnce(&T) -> R) -> R {
        loop {
            let s = self.state.load(Ordering::SeqCst);
            if s < 0 { panic!("this Rc value is being changed (update {{ }}) and can't be read at the same time"); }
            if self.state.compare_exchange(s, s + 1, Ordering::SeqCst, Ordering::SeqCst).is_ok() { break; }
        }
        let _g = ReadGuard(&self.state);
        f(unsafe { &*self.value.get() })
    }
    pub fn write<R>(&self, f: impl FnOnce(&mut T) -> R) -> R {
        if self.state.compare_exchange(0, -1, Ordering::SeqCst, Ordering::SeqCst).is_err() {
            panic!("this Rc value is already in use (read or update) and can't be changed at the same time");
        }
        let _g = WriteGuard(&self.state);
        f(unsafe { &mut *self.value.get() })
    }
}

// ---------------------------------------------------------------- variables shared with closures

/// A local variable that a stored lambda or a local function shares with its function
/// (`var count = 0; val inc = { count += 1 }`). Everyone sees the same value. Reading while
/// the same variable is being changed (say, changing a list inside a loop over it) stops the
/// program with a clear message instead of corrupting memory.
pub struct NVar<T>(Arc<NCell<T>>);
impl<T> Clone for NVar<T> { fn clone(&self) -> Self { NVar(self.0.clone()) } }

pub struct NVarRead<'a, T>(&'a NCell<T>);
impl<T> ::std::ops::Deref for NVarRead<'_, T> { type Target = T; fn deref(&self) -> &T { unsafe { &*self.0.value.get() } } }
impl<T> Drop for NVarRead<'_, T> { fn drop(&mut self) { self.0.state.fetch_sub(1, Ordering::SeqCst); } }
pub struct NVarWrite<'a, T>(&'a NCell<T>);
impl<T> ::std::ops::Deref for NVarWrite<'_, T> { type Target = T; fn deref(&self) -> &T { unsafe { &*self.0.value.get() } } }
impl<T> ::std::ops::DerefMut for NVarWrite<'_, T> { fn deref_mut(&mut self) -> &mut T { unsafe { &mut *self.0.value.get() } } }
impl<T> Drop for NVarWrite<'_, T> { fn drop(&mut self) { self.0.state.store(0, Ordering::SeqCst); } }

impl<T> NVar<T> {
    pub fn new(v: T) -> Self { NVar(Arc::new(NCell::new(v))) }
    /// Borrow for reading (many at once).
    pub fn br(&self) -> NVarRead<'_, T> {
        let c = &*self.0;
        loop {
            let s = c.state.load(Ordering::SeqCst);
            if s < 0 { panic!("a variable shared with a function is read while it is being changed"); }
            if c.state.compare_exchange(s, s + 1, Ordering::SeqCst, Ordering::SeqCst).is_ok() { break; }
        }
        NVarRead(c)
    }
    /// Borrow for changing (one at a time, nobody reading).
    pub fn bw(&self) -> NVarWrite<'_, T> {
        let c = &*self.0;
        if c.state.compare_exchange(0, -1, Ordering::SeqCst, Ordering::SeqCst).is_err() {
            panic!("a variable shared with a function is changed while it is being used \
                    (for example, a list changed inside a loop over it)");
        }
        NVarWrite(c)
    }
    pub fn set(&self, v: T) { *self.bw() = v; }
}
impl<T: Clone> NVar<T> { pub fn get(&self) -> T { self.br().clone() } }
impl<T: Show> Show for NVar<T> { fn show(&self) -> String { self.br().show() } }

/// Nova `Rc<T>`: several owners on one thread. The value is destroyed with its last owner.
pub struct NRc<T>(Arc<NCell<T>>);
impl<T> Clone for NRc<T> { fn clone(&self) -> Self { NRc(self.0.clone()) } }
impl<T> NRc<T> {
    pub fn new(v: T) -> Self { NRc(Arc::new(NCell::new(v))) }
    pub fn read<R>(&self, f: impl FnOnce(&T) -> R) -> R { self.0.read(f) }
    pub fn write<R>(&self, f: impl FnOnce(&mut T) -> R) -> R { self.0.write(f) }
    pub fn set(&self, v: T) { self.0.write(|x| *x = v) }
    pub fn downgrade(&self) -> NWeak<T> { NWeak(Some(Arc::downgrade(&self.0))) }
    pub fn count(&self) -> i64 { Arc::strong_count(&self.0) as i64 }
    pub fn same_as(&self, o: &NRc<T>) -> bool { Arc::ptr_eq(&self.0, &o.0) }
}
impl<T: Clone> NRc<T> { pub fn get(&self) -> T { self.0.read(|x| x.clone()) } }
impl<T: Show> Show for NRc<T> { fn show(&self) -> String { self.0.read(|x| x.show()) } }
impl<T> PartialEq for NRc<T> { fn eq(&self, o: &Self) -> bool { Arc::ptr_eq(&self.0, &o.0) } }

/// Nova `Weak<T>`: a reference that doesn't keep the value alive (breaks cycles).
pub struct NWeak<T>(Option<std::sync::Weak<NCell<T>>>);
impl<T> Clone for NWeak<T> { fn clone(&self) -> Self { NWeak(self.0.clone()) } }
impl<T> NWeak<T> {
    pub fn new() -> Self { NWeak(None) }
    pub fn upgrade(&self) -> Option<NRc<T>> { self.0.as_ref().and_then(|w| w.upgrade()).map(NRc) }
    pub fn is_alive(&self) -> bool { self.0.as_ref().map_or(false, |w| w.strong_count() > 0) }
}
impl<T> Show for NWeak<T> { fn show(&self) -> String { if self.is_alive() { "Weak(alive)".into() } else { "Weak(gone)".into() } } }
impl<T> PartialEq for NWeak<T> {
    fn eq(&self, o: &Self) -> bool {
        match (&self.0, &o.0) { (Some(a), Some(b)) => std::sync::Weak::ptr_eq(a, b), (None, None) => true, _ => false }
    }
}

/// Nova `SharedRw<T>`: many readers or one writer, across threads.
pub struct SharedRw<T>(Arc<std::sync::RwLock<T>>);
impl<T> Clone for SharedRw<T> { fn clone(&self) -> Self { SharedRw(self.0.clone()) } }
impl<T> SharedRw<T> {
    pub fn new(v: T) -> Self { SharedRw(Arc::new(std::sync::RwLock::new(v))) }
    pub fn read<R>(&self, f: impl FnOnce(&T) -> R) -> R { let g = self.0.read().unwrap_or_else(|e| e.into_inner()); f(&g) }
    pub fn write<R>(&self, f: impl FnOnce(&mut T) -> R) -> R { let mut g = self.0.write().unwrap_or_else(|e| e.into_inner()); f(&mut g) }
    pub fn set(&self, v: T) { self.write(|x| *x = v) }
}
impl<T: Clone> SharedRw<T> { pub fn get(&self) -> T { self.read(|x| x.clone()) } }
impl<T: Show> Show for SharedRw<T> { fn show(&self) -> String { format!("SharedRw({})", self.read(|x| x.show())) } }
impl<T> PartialEq for SharedRw<T> { fn eq(&self, o: &Self) -> bool { Arc::ptr_eq(&self.0, &o.0) } }

/// Nova `AtomicBool`.
#[derive(Clone)]
pub struct NAtomicBool(Arc<AtomicBool>);
impl NAtomicBool {
    pub fn new(v: bool) -> Self { NAtomicBool(Arc::new(AtomicBool::new(v))) }
    pub fn get(&self) -> bool { self.0.load(Ordering::SeqCst) }
    pub fn set(&self, v: bool) { self.0.store(v, Ordering::SeqCst) }
    pub fn get_and_set(&self, v: bool) -> bool { self.0.swap(v, Ordering::SeqCst) }
    pub fn compare_and_set(&self, e: bool, n: bool) -> bool {
        self.0.compare_exchange(e, n, Ordering::SeqCst, Ordering::SeqCst).is_ok()
    }
}
impl Show for NAtomicBool { fn show(&self) -> String { self.get().to_string() } }
impl PartialEq for NAtomicBool { fn eq(&self, o: &Self) -> bool { Arc::ptr_eq(&self.0, &o.0) } }

// ---------------------------------------------------------------- `ref class` / `shared class`

/// One property of a `ref class` / `shared class` object. Reads and writes are short and
/// checked: changing a property while the same property is in use (say, adding to a list
/// property inside a loop over it) stops the program with a clear message.
pub struct NField<T> { state: std::sync::atomic::AtomicIsize, value: std::cell::UnsafeCell<T> }
unsafe impl<T: Send> Send for NField<T> {}
unsafe impl<T: Send + Sync> Sync for NField<T> {}

pub struct NFieldRead<'a, T>(&'a NField<T>);
impl<T> ::std::ops::Deref for NFieldRead<'_, T> { type Target = T; fn deref(&self) -> &T { unsafe { &*self.0.value.get() } } }
impl<T> Drop for NFieldRead<'_, T> { fn drop(&mut self) { self.0.state.fetch_sub(1, Ordering::SeqCst); } }
pub struct NFieldWrite<'a, T>(&'a NField<T>);
impl<T> ::std::ops::Deref for NFieldWrite<'_, T> { type Target = T; fn deref(&self) -> &T { unsafe { &*self.0.value.get() } } }
impl<T> ::std::ops::DerefMut for NFieldWrite<'_, T> { fn deref_mut(&mut self) -> &mut T { unsafe { &mut *self.0.value.get() } } }
impl<T> Drop for NFieldWrite<'_, T> { fn drop(&mut self) { self.0.state.store(0, Ordering::SeqCst); } }

impl<T> NField<T> {
    pub fn new(v: T) -> Self { NField { state: std::sync::atomic::AtomicIsize::new(0), value: std::cell::UnsafeCell::new(v) } }
    #[track_caller]
    pub fn r(&self) -> NFieldRead<'_, T> {
        loop {
            let s = self.state.load(Ordering::SeqCst);
            if s < 0 { panic!("an object's property is read while the same property is being changed"); }
            if self.state.compare_exchange(s, s + 1, Ordering::SeqCst, Ordering::SeqCst).is_ok() { break; }
        }
        NFieldRead(self)
    }
    #[track_caller]
    pub fn w(&self) -> NFieldWrite<'_, T> {
        if self.state.compare_exchange(0, -1, Ordering::SeqCst, Ordering::SeqCst).is_err() {
            panic!("an object's property is changed while the same property is in use \
                    (for example, a list property changed inside a loop over it)");
        }
        NFieldWrite(self)
    }
}
impl<T: Clone> NField<T> { pub fn get(&self) -> T { self.r().clone() } }

/// The lock of a `shared class` object. A method holds it while it runs, so methods run one
/// at a time; the same thread may take it again (a method calling another method).
pub struct NShared<T: ?Sized> { st: std::sync::Mutex<(usize, usize)>, cv: std::sync::Condvar, data: T }

fn nshared_tid() -> usize {
    thread_local!(static T: u8 = const { 0 });
    T.with(|t| t as *const u8 as usize)
}

pub struct NSharedLock<'a, T: ?Sized>(&'a NShared<T>, ::std::marker::PhantomData<*const ()>);
impl<T: ?Sized> ::std::ops::Deref for NSharedLock<'_, T> { type Target = T; fn deref(&self) -> &T { &self.0.data } }
impl<T: ?Sized> Drop for NSharedLock<'_, T> {
    fn drop(&mut self) {
        let mut s = self.0.st.lock().unwrap_or_else(|e| e.into_inner());
        s.1 -= 1;
        if s.1 == 0 { s.0 = 0; drop(s); self.0.cv.notify_one(); }
    }
}

impl<T> NShared<T> {
    pub fn new(v: T) -> Self { NShared { st: std::sync::Mutex::new((0, 0)), cv: std::sync::Condvar::new(), data: v } }
}

impl<T: ?Sized> NShared<T> {
    pub fn lock(&self) -> NSharedLock<'_, T> {
        let me = nshared_tid();
        let mut s = self.st.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            if s.1 == 0 { *s = (me, 1); break; }
            if s.0 == me { s.1 += 1; break; }
            s = self.cv.wait(s).unwrap_or_else(|e| e.into_inner());
        }
        NSharedLock(self, ::std::marker::PhantomData)
    }
    /// The object without its lock: only for asking what type it is (nothing reads its properties).
    pub fn peek(&self) -> &T { &self.data }
}

thread_local!(static SHOWING: std::cell::RefCell<Vec<usize>> = const { std::cell::RefCell::new(Vec::new()) });

/// Shows a ref/shared object once: an object that contains itself (a cycle) prints `Name(...)`.
pub fn show_object(id: usize, name: &str, body: impl FnOnce() -> String) -> String {
    if SHOWING.with(|s| s.borrow().contains(&id)) { return format!("{}(...)", name); }
    SHOWING.with(|s| s.borrow_mut().push(id));
    struct Pop;
    impl Drop for Pop { fn drop(&mut self) { SHOWING.with(|s| { s.borrow_mut().pop(); }); } }
    let _p = Pop;
    body()
}

/// A limit for tests whose threads wait for each other: one that hangs fails, and says what hung,
/// instead of holding up everything after it.
#[cfg(test)]
pub(crate) mod limited {
    use super::*;
    use std::thread::JoinHandle;

    const LIMIT: Duration = Duration::from_secs(30);

    /// The named parts of a test that are running.
    #[derive(Clone, Default)]
    pub(crate) struct Parts(Arc<Mutex<Vec<String>>>);
    struct Running(Parts, String);
    impl Drop for Running {
        fn drop(&mut self) { let mut parts = lock(&self.0.0); if let Some(i) = parts.iter().position(|p| *p == self.1) { parts.remove(i); } }
    }
    impl Parts {
        pub(crate) fn spawn<T: Send + 'static>(&self, name: &str, f: impl FnOnce() -> T + Send + 'static) -> JoinHandle<T> {
            lock(&self.0).push(name.to_string());
            let running = Running(self.clone(), name.to_string());
            std::thread::spawn(move || { let _running = running; f() })
        }
    }

    /// Tests with a limit run beside each other, but none beside one that keeps every core busy: many
    /// of them measure how long something takes.
    static ALONE: std::sync::RwLock<()> = std::sync::RwLock::new(());

    pub(crate) fn limited(test: impl FnOnce(&Parts) + Send + 'static) {
        let _beside = ALONE.read().unwrap_or_else(|e| e.into_inner());
        run(test)
    }
    /// For a test that keeps every core busy.
    pub(crate) fn limited_alone(test: impl FnOnce(&Parts) + Send + 'static) {
        let _alone = ALONE.write().unwrap_or_else(|e| e.into_inner());
        run(test)
    }
    fn run(test: impl FnOnce(&Parts) + Send + 'static) {
        let parts = Parts::default();
        let (inner, (done, ended)) = (parts.clone(), std::sync::mpsc::channel::<()>());
        let thread = std::thread::spawn(move || { let _done = done; test(&inner) });
        match ended.recv_timeout(LIMIT) {
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => if let Err(e) = thread.join() { resume_unwind(e) },
            _ => panic!("the test hangs: it hasn't ended after {LIMIT:?}, nor have its threads {:?}", lock(&parts.0)),
        }
    }

    /// Waits for a future on this thread.
    pub(crate) fn wait<T>(f: impl Future<Output = T>) -> T {
        struct Unpark(std::thread::Thread);
        impl Wake for Unpark { fn wake(self: Arc<Self>) { self.0.unpark() } }
        let waker = Waker::from(Arc::new(Unpark(std::thread::current())));
        let mut f = std::pin::pin!(f);
        loop {
            if let Poll::Ready(v) = f.as_mut().poll(&mut Context::from_waker(&waker)) { return v; }
            std::thread::park();
        }
    }
}
