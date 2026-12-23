//! std.log, std.sync (ThreadPool, Once) and std.test (assertions, test and benchmark runners).
use crate::{NDateTime, NFn, NMap, Show, Str};
use std::cell::RefCell;
use std::io::Write;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock};

fn s(x: impl Into<String>) -> Str { Str::from(x.into()) }

// ---------------------------------------------------------------- Log

const LEVELS: [&str; 6] = ["trace", "debug", "info", "warn", "error", "off"];
static LEVEL: OnceLock<AtomicU8> = OnceLock::new();
static JSON: AtomicBool = AtomicBool::new(false);
static TIMES: AtomicBool = AtomicBool::new(true);
static STDOUT: AtomicBool = AtomicBool::new(false);
static OUT_LOCK: Mutex<()> = Mutex::new(());

fn level() -> &'static AtomicU8 {
    LEVEL.get_or_init(|| {
        let l = std::env::var("NOVA_LOG").ok().and_then(|v| LEVELS.iter().position(|x| *x == v.to_lowercase())).unwrap_or(2);
        AtomicU8::new(l as u8)
    })
}
fn json_str(t: &str) -> String { crate::NJson::ofStr(s(t)).show() }

fn emit(lvl: usize, logger: &str, msg: &str, fields: &[(String, String)]) {
    if lvl < level().load(Ordering::Relaxed) as usize { return; }
    let time = if TIMES.load(Ordering::Relaxed) { Some(NDateTime::now().show()) } else { None };
    let line = if JSON.load(Ordering::Relaxed) {
        let mut parts = vec![];
        if let Some(t) = &time { parts.push(format!("\"time\":{}", json_str(t))); }
        parts.push(format!("\"level\":\"{}\"", LEVELS[lvl]));
        if !logger.is_empty() { parts.push(format!("\"logger\":{}", json_str(logger))); }
        parts.push(format!("\"msg\":{}", json_str(msg)));
        for (k, v) in fields { parts.push(format!("{}:{}", json_str(k), json_str(v))); }
        format!("{{{}}}", parts.join(","))
    } else {
        let mut l = String::new();
        if let Some(t) = &time { l += t; l.push(' '); }
        l += &format!("{:<5}", LEVELS[lvl].to_uppercase());
        if !logger.is_empty() { l += &format!(" [{}]", logger); }
        l.push(' ');
        l += msg;
        for (k, v) in fields {
            let v = if v.contains(' ') || v.contains('"') || v.is_empty() { format!("{:?}", v) } else { v.clone() };
            l += &format!(" {}={}", k, v);
        }
        l
    };
    let _g = OUT_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    if STDOUT.load(Ordering::Relaxed) { println!("{}", line); } else { eprintln!("{}", line); }
}

/// A named logger with structured context fields.
#[derive(Clone, PartialEq)]
pub struct NLogger { name: Str, fields: Arc<Vec<(String, String)>> }
impl Show for NLogger { fn show(&self) -> String { format!("Logger({})", self.name.as_str()) } }

impl NLogger {
    pub fn new(name: Str) -> NLogger { NLogger { name, fields: Arc::new(vec![]) } }
    pub fn with(&self, key: Str, value: Str) -> NLogger {
        let mut f = (*self.fields).clone();
        f.retain(|(k, _)| k != key.as_str());
        f.push((key.as_str().into(), value.as_str().into()));
        NLogger { name: self.name.clone(), fields: Arc::new(f) }
    }
    fn log(&self, lvl: usize, msg: Str, extra: Option<&NMap<Str, Str>>) {
        let mut f = (*self.fields).clone();
        if let Some(m) = extra { for (k, v) in m.keys.iter().zip(m.vals.iter()) { f.push((k.as_str().into(), v.as_str().into())); } }
        emit(lvl, self.name.as_str(), msg.as_str(), &f);
    }
    pub fn trace(&self, m: Str) { self.log(0, m, None) }
    pub fn debug(&self, m: Str) { self.log(1, m, None) }
    pub fn info(&self, m: Str) { self.log(2, m, None) }
    pub fn warn(&self, m: Str) { self.log(3, m, None) }
    pub fn error(&self, m: Str) { self.log(4, m, None) }
    pub fn debugWith(&self, m: Str, f: &NMap<Str, Str>) { self.log(1, m, Some(f)) }
    pub fn infoWith(&self, m: Str, f: &NMap<Str, Str>) { self.log(2, m, Some(f)) }
    pub fn warnWith(&self, m: Str, f: &NMap<Str, Str>) { self.log(3, m, Some(f)) }
    pub fn errorWith(&self, m: Str, f: &NMap<Str, Str>) { self.log(4, m, Some(f)) }
}

pub struct NLog;
impl NLog {
    pub fn setLevel(name: Str) -> Result<(), Str> {
        match LEVELS.iter().position(|x| *x == name.as_str().to_lowercase()) {
            Some(i) => { level().store(i as u8, Ordering::Relaxed); Ok(()) }
            None => Err(s(format!("unknown log level '{}' (use trace, debug, info, warn, error or off)", name.as_str()))),
        }
    }
    pub fn level() -> Str { s(LEVELS[level().load(Ordering::Relaxed) as usize]) }
    pub fn setJson(on: bool) { JSON.store(on, Ordering::Relaxed) }
    pub fn setTimestamps(on: bool) { TIMES.store(on, Ordering::Relaxed) }
    pub fn setStdout(on: bool) { STDOUT.store(on, Ordering::Relaxed) }
    pub fn trace(m: Str) { emit(0, "", m.as_str(), &[]) }
    pub fn debug(m: Str) { emit(1, "", m.as_str(), &[]) }
    pub fn info(m: Str) { emit(2, "", m.as_str(), &[]) }
    pub fn warn(m: Str) { emit(3, "", m.as_str(), &[]) }
    pub fn error(m: Str) { emit(4, "", m.as_str(), &[]) }
    pub fn infoWith(m: Str, f: &NMap<Str, Str>) { NLogger::new(s("")).infoWith(m, f) }
    pub fn warnWith(m: Str, f: &NMap<Str, Str>) { NLogger::new(s("")).warnWith(m, f) }
    pub fn errorWith(m: Str, f: &NMap<Str, Str>) { NLogger::new(s("")).errorWith(m, f) }
    pub fn logger(name: Str) -> NLogger { NLogger::new(name) }
}

// ---------------------------------------------------------------- ThreadPool

type Job = Box<dyn FnOnce() + Send>;
struct PoolState { queue: std::collections::VecDeque<Job>, running: usize, closed: bool, failures: Vec<String> }
struct PoolInner { st: Mutex<PoolState>, work: Condvar, idle: Condvar, threads: Mutex<Vec<std::thread::JoinHandle<()>>>, size: usize }

/// A fixed set of worker threads that run submitted jobs.
#[derive(Clone)]
pub struct NThreadPool(Arc<PoolInner>);
impl PartialEq for NThreadPool { fn eq(&self, o: &Self) -> bool { Arc::ptr_eq(&self.0, &o.0) } }
impl Show for NThreadPool { fn show(&self) -> String { format!("ThreadPool(size={})", self.0.size) } }

impl NThreadPool {
    pub fn new(size: Option<i64>) -> NThreadPool {
        let n = size.unwrap_or_else(|| std::thread::available_parallelism().map(|n| n.get() as i64).unwrap_or(4)).max(1) as usize;
        let inner = Arc::new(PoolInner {
            st: Mutex::new(PoolState { queue: Default::default(), running: 0, closed: false, failures: vec![] }),
            work: Condvar::new(), idle: Condvar::new(), threads: Mutex::new(vec![]), size: n,
        });
        for i in 0..n {
            let me = inner.clone();
            let h = std::thread::Builder::new().name(format!("nova-pool-{}", i)).spawn(move || loop {
                let job = {
                    let mut st = me.st.lock().unwrap();
                    loop {
                        if let Some(j) = st.queue.pop_front() { st.running += 1; break j; }
                        if st.closed { return; }
                        st = me.work.wait(st).unwrap();
                    }
                };
                crate::conc::defer_panics(true);
                let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(job));
                crate::conc::defer_panics(false);
                let mut st = me.st.lock().unwrap();
                st.running -= 1;
                if let Err(e) = r {
                    let m = e.downcast_ref::<String>().cloned().or_else(|| e.downcast_ref::<&str>().map(|x| x.to_string())).unwrap_or_default();
                    st.failures.push(m);
                }
                if st.queue.is_empty() && st.running == 0 { me.idle.notify_all(); }
            }).expect("can't start a pool thread");
            inner.threads.lock().unwrap().push(h);
        }
        NThreadPool(inner)
    }
    pub fn size(&self) -> i64 { self.0.size as i64 }
    pub fn execute(&self, job: NFn<dyn Fn() + Send + Sync>) {
        let mut st = self.0.st.lock().unwrap();
        if st.closed { panic!("this ThreadPool is shut down"); }
        st.queue.push_back(Box::new(move || job()));
        self.0.work.notify_one();
    }
    /// Wait until every submitted job has finished. Panics if a job failed.
    pub fn waitAll(&self) {
        let mut st = self.0.st.lock().unwrap();
        while !(st.queue.is_empty() && st.running == 0) { st = self.0.idle.wait(st).unwrap(); }
        if !st.failures.is_empty() {
            let f = std::mem::take(&mut st.failures);
            drop(st);
            panic!("{} pool job(s) failed; first: {}", f.len(), f[0]);
        }
    }
    pub fn pending(&self) -> i64 { let st = self.0.st.lock().unwrap(); (st.queue.len() + st.running) as i64 }
    /// Finish the queued jobs and stop the threads.
    pub fn shutdown(&self) {
        self.waitAll();
        self.0.st.lock().unwrap().closed = true;
        self.0.work.notify_all();
        for h in self.0.threads.lock().unwrap().drain(..) { let _ = h.join(); }
    }
}

// ---------------------------------------------------------------- Once

/// Runs its action at most once, even when called from many threads at the same time.
#[derive(Clone)]
pub struct NOnce(Arc<std::sync::Once>);
impl PartialEq for NOnce { fn eq(&self, o: &Self) -> bool { Arc::ptr_eq(&self.0, &o.0) } }
impl Show for NOnce { fn show(&self) -> String { format!("Once(done={})", self.0.is_completed()) } }
impl NOnce {
    pub fn new() -> NOnce { NOnce(Arc::new(std::sync::Once::new())) }
    pub fn call(&self, f: NFn<dyn Fn() + Send + Sync>) { self.0.call_once(|| f()) }
    pub fn isDone(&self) -> bool { self.0.is_completed() }
}

// ---------------------------------------------------------------- test support

thread_local! { static CAPTURE: RefCell<Option<String>> = const { RefCell::new(None) }; }
static TESTING: AtomicBool = AtomicBool::new(false);

/// Called from the panic hook: while a test runs, keep the message for the runner instead of printing it.
pub fn capture_panic(msg: String) -> bool {
    if !TESTING.load(Ordering::Relaxed) { return false; }
    CAPTURE.with(|c| *c.borrow_mut() = Some(msg));
    true
}

/// Puts another message in place of the kept one, and gives that back.
pub(crate) fn swap_captured(msg: Option<String>) -> Option<String> { CAPTURE.with(|c| c.replace(msg)) }

pub fn assertEq<T: PartialEq + Show + ?Sized>(actual: &T, expected: &T) {
    if actual != expected { panic!("assertEq failed\n      expected: {}\n      actual:   {}", expected.show(), actual.show()); }
}
pub fn assertNotEq<T: PartialEq + Show + ?Sized>(actual: &T, other: &T) {
    if actual == other { panic!("assertNotEq failed: both are {}", actual.show()); }
}
pub fn assertTrue(cond: bool, message: Str) { if !cond { panic!("assertTrue failed: {}", message.as_str()); } }
pub fn assertFalse(cond: bool, message: Str) { if cond { panic!("assertFalse failed: {}", message.as_str()); } }
pub fn assertClose(actual: f64, expected: f64, tolerance: f64) {
    if !((actual - expected).abs() <= tolerance) {
        panic!("assertClose failed: expected {} ± {} but was {}", expected.show(), tolerance.show(), actual.show());
    }
}
/// Passes if the action panics; returns the panic message.
pub fn assertFails(f: NFn<dyn Fn() + Send + Sync>) -> Str {
    let was = TESTING.swap(true, Ordering::Relaxed);
    let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| f()));
    TESTING.store(was, Ordering::Relaxed);
    match r {
        Ok(()) => panic!("assertFails failed: the code finished without an error"),
        Err(_) => s(CAPTURE.with(|c| c.borrow_mut().take()).unwrap_or_default()),
    }
}
pub fn fail(message: Str) -> ! { panic!("{}", message.as_str()) }

fn fmt_dur(ns: f64) -> String {
    if ns < 1e3 { format!("{:.1} ns", ns) } else if ns < 1e6 { format!("{:.2} µs", ns / 1e3) }
    else if ns < 1e9 { format!("{:.2} ms", ns / 1e6) } else { format!("{:.2} s", ns / 1e9) }
}

/// The `nova test` runner: runs each test, catching failures, and prints a summary.
pub fn run_tests(file: &str, tests: &[(&str, fn())]) -> i32 {
    let filter: Vec<String> = std::env::args().skip(1).collect();
    let chosen: Vec<_> = tests.iter().filter(|(n, _)| filter.is_empty() || filter.iter().any(|f| n.contains(f.as_str()))).collect();
    println!("running {} test{} in {}", chosen.len(), if chosen.len() == 1 { "" } else { "s" }, file);
    TESTING.store(true, Ordering::Relaxed);
    let (mut passed, mut failed) = (0, vec![]);
    let all = std::time::Instant::now();
    for (name, f) in chosen {
        let t = std::time::Instant::now();
        let r = std::panic::catch_unwind(*f);
        let took = fmt_dur(t.elapsed().as_nanos() as f64);
        match r {
            Ok(()) => { passed += 1; println!("  ok    {} ({})", name, took); }
            Err(_) => {
                let msg = CAPTURE.with(|c| c.borrow_mut().take()).unwrap_or_else(|| "failed".into());
                println!("  FAIL  {} ({})\n      {}", name, took, msg);
                failed.push(name.to_string());
            }
        }
        let _ = std::io::stdout().flush();
    }
    TESTING.store(false, Ordering::Relaxed);
    println!();
    if failed.is_empty() {
        println!("{} passed in {}", passed, fmt_dur(all.elapsed().as_nanos() as f64));
        0
    } else {
        println!("{} passed, {} failed: {}", passed, failed.len(), failed.join(", "));
        1
    }
}

/// The `nova bench` runner: times each benchmark function and prints the time per call.
pub fn run_benches(file: &str, benches: &[(&str, fn())]) -> i32 {
    let filter: Vec<String> = std::env::args().skip(1).collect();
    println!("benchmarks in {} (release build)", file);
    for (name, f) in benches.iter().filter(|(n, _)| filter.is_empty() || filter.iter().any(|x| n.contains(x.as_str()))) {
        // warm up and find a batch size that takes about 10 ms
        let mut batch: u64 = 1;
        loop {
            let t = std::time::Instant::now();
            for _ in 0..batch { f(); }
            if t.elapsed().as_millis() >= 10 || batch >= 1 << 30 { break; }
            batch *= 2;
        }
        let mut samples = vec![];
        let deadline = std::time::Instant::now() + std::time::Duration::from_millis(600);
        while samples.len() < 5 || (std::time::Instant::now() < deadline && samples.len() < 100) {
            let t = std::time::Instant::now();
            for _ in 0..batch { std::hint::black_box(f()); }
            samples.push(t.elapsed().as_nanos() as f64 / batch as f64);
        }
        samples.sort_by(|a, b| a.partial_cmp(b).unwrap());
        let median = samples[samples.len() / 2];
        let (lo, hi) = (samples[samples.len() / 10], samples[samples.len() * 9 / 10]);
        println!("  {:<28} {:>12}/call   (p10 {}, p90 {}, {} runs × {})", name, fmt_dur(median), fmt_dur(lo), fmt_dur(hi), samples.len(), batch);
        let _ = std::io::stdout().flush();
    }
    0
}
