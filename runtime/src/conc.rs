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

thread_local! { static IS_WORKER: Cell<bool> = const { Cell::new(false) }; }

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
    match job { Some(j) => { j(); true } None => false }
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

// ---------------------------------------------------------------- tasks and threads

trait Waitable: Send + Sync { fn wait_done(&self); }

struct TaskState<T> { slot: Mutex<(bool, Option<Result<T, String>>)>, cv: Condvar }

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
        let st = Arc::new(TaskState { slot: Mutex::new((false, None)), cv: Condvar::new() });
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
            let mut g = lock(&st2.slot);
            *g = (true, Some(r));
            st2.cv.notify_all();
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

struct ChanState<T> { queue: VecDeque<T>, closed: bool, cap: usize }
struct ChanInner<T> { st: Mutex<ChanState<T>>, not_empty: Condvar, not_full: Condvar }

/// Nova `Channel<T>`: a queue for passing values between threads. Clones share the same channel.
pub struct Channel<T>(Arc<ChanInner<T>>);

impl<T> Clone for Channel<T> { fn clone(&self) -> Self { Channel(self.0.clone()) } }
impl<T> PartialEq for Channel<T> { fn eq(&self, o: &Self) -> bool { Arc::ptr_eq(&self.0, &o.0) } }

impl<T> Channel<T> {
    pub fn new(capacity: i64) -> Channel<T> {
        let cap = if capacity <= 0 { usize::MAX } else { capacity as usize };
        Channel(Arc::new(ChanInner { st: Mutex::new(ChanState { queue: VecDeque::new(), closed: false, cap }), not_empty: Condvar::new(), not_full: Condvar::new() }))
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
        self.0.not_empty.notify_one();
    }
    /// Blocks until a value arrives; null once the channel is closed and empty.
    pub fn receive(&self) -> Option<T> {
        let mut g = lock(&self.0.st);
        loop {
            if let Some(v) = g.queue.pop_front() { self.0.not_full.notify_one(); return Some(v); }
            if g.closed { return None; }
            g = blocking(|| self.0.not_empty.wait_timeout(g, Duration::from_millis(20))).unwrap_or_else(|p| p.into_inner()).0;
            drop(g); check_cancelled(); g = lock(&self.0.st);
        }
    }
    pub fn try_receive(&self) -> Option<T> {
        let mut g = lock(&self.0.st);
        let v = g.queue.pop_front();
        if v.is_some() { self.0.not_full.notify_one(); }
        v
    }
    pub fn close(&self) {
        let mut g = lock(&self.0.st);
        g.closed = true;
        self.0.not_empty.notify_all();
        self.0.not_full.notify_all();
    }
    pub fn is_closed(&self) -> bool { lock(&self.0.st).closed }
    pub fn iter(&self) -> ChannelIter<T> { ChannelIter(self.clone()) }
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
