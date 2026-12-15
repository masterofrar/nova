//! Flow<T>: a cold stream of values (Kotlin's Flow). `flow { emit(x) }` runs its block each time the
//! flow is collected, handing every value straight to the collector on the collecting thread.
#![allow(non_snake_case)]
use crate::*;
use std::sync::Arc;

type Emit<'a, T> = &'a mut dyn FnMut(T);
pub struct NFlow<T>(Arc<dyn Fn(Emit<'_, T>) + Send + Sync>);
impl<T> Clone for NFlow<T> { fn clone(&self) -> Self { NFlow(self.0.clone()) } }
impl<T> PartialEq for NFlow<T> { fn eq(&self, o: &Self) -> bool { Arc::ptr_eq(&self.0, &o.0) } }
impl<T> Show for NFlow<T> { fn show(&self) -> String { "Flow(…)".to_string() } }

/// Thrown (as a panic payload) to stop a producer early, e.g. by take(n) or first().
pub struct FlowStop;

pub(crate) fn is_flow_stop(p: &(dyn std::any::Any + Send)) -> bool { p.is::<FlowStop>() }

impl<T: Clone + Send + Sync + 'static> NFlow<T> {
    pub fn new(f: impl Fn(Emit<'_, T>) + Send + Sync + 'static) -> Self { NFlow(Arc::new(f)) }

    /// Run the flow, calling `action` for every value.
    pub fn collect(&self, action: NFn<dyn Fn(T) + Send + Sync>) { (self.0)(&mut |x| action(x)) }

    fn run(&self, mut f: impl FnMut(T)) { (self.0)(&mut f) }

    /// Run until `f` says stop (returns false).
    fn run_until(&self, mut f: impl FnMut(T) -> bool) {
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.run(|x| { if !f(x) { std::panic::panic_any(FlowStop); } })
        }));
        if let Err(p) = r { if !is_flow_stop(&*p) { std::panic::resume_unwind(p); } }
    }

    pub fn map<R: Clone + Send + Sync + 'static>(&self, f: NFn<dyn Fn(T) -> R + Send + Sync>) -> NFlow<R> {
        let src = self.clone();
        NFlow::new(move |emit| src.run(|x| emit(f(x))))
    }
    pub fn filter(&self, f: NFn<dyn Fn(T) -> bool + Send + Sync>) -> NFlow<T> {
        let src = self.clone();
        NFlow::new(move |emit| src.run(|x| if f(x.clone()) { emit(x) }))
    }
    pub fn onEach(&self, f: NFn<dyn Fn(T) + Send + Sync>) -> NFlow<T> {
        let src = self.clone();
        NFlow::new(move |emit| src.run(|x| { f(x.clone()); emit(x) }))
    }
    pub fn take(&self, n: i64) -> NFlow<T> {
        let src = self.clone();
        NFlow::new(move |emit| {
            if n <= 0 { return; }
            let mut left = n;
            src.run_until(|x| { emit(x); left -= 1; left > 0 })
        })
    }
    pub fn toList(&self) -> Vec<T> { let mut v = Vec::new(); self.run(|x| v.push(x)); v }
    pub fn count(&self) -> i64 { let mut n = 0; self.run(|_| n += 1); n }
    pub fn first(&self) -> T {
        let mut out = None;
        self.run_until(|x| { out = Some(x); false });
        out.unwrap_or_else(|| panic!("first() on an empty flow"))
    }
    pub fn firstOrNull(&self) -> Option<T> {
        let mut out = None;
        self.run_until(|x| { out = Some(x); false });
        out
    }
    pub fn fold<R: Clone>(&self, initial: R, f: NFn<dyn Fn(R, T) -> R + Send + Sync>) -> R {
        let mut acc = Some(initial);
        self.run(|x| { let a = acc.take().unwrap(); acc = Some(f(a, x)); });
        acc.unwrap()
    }
}

pub fn flow_of<T: Clone + Send + Sync + 'static>(items: Vec<T>) -> NFlow<T> {
    NFlow::new(move |emit| for x in items.iter() { emit(x.clone()) })
}
