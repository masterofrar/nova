//! Property delegates: `val x by lazy { }`, `var y by Delegates.observable(0) { old, new -> }`.
#![allow(non_snake_case)]
use crate::*;
use std::sync::{Arc, Mutex, OnceLock};

/// `lazy { ... }`: computed the first time it's read, then remembered (thread-safe).
pub struct NLazy<T>(Arc<(OnceLock<T>, Mutex<Option<NFn<dyn Fn() -> T + Send + Sync>>>)>);
impl<T> Clone for NLazy<T> { fn clone(&self) -> Self { NLazy(self.0.clone()) } }
impl<T: Clone + Send + Sync + 'static> NLazy<T> {
    pub fn getValue(&self) -> T {
        self.0 .0.get_or_init(|| {
            let f = self.0 .1.lock().unwrap_or_else(|e| e.into_inner()).take().expect("lazy value failed earlier");
            f()
        }).clone()
    }
    pub fn isInitialized(&self) -> bool { self.0 .0.get().is_some() }
}
impl<T: Show> Show for NLazy<T> {
    fn show(&self) -> String { match self.0 .0.get() { Some(v) => v.show(), None => "Lazy value not initialized yet.".to_string() } }
}
pub fn nlazy<T: Clone + Send + Sync + 'static>(init: NFn<dyn Fn() -> T + Send + Sync>) -> NLazy<T> {
    NLazy(Arc::new((OnceLock::new(), Mutex::new(Some(init)))))
}

/// `Delegates.observable(initial) { old, new -> }`: calls the function after every change.
pub struct NObservable<T> { value: T, on_change: NFn<dyn Fn(T, T) + Send + Sync> }
impl<T: Clone> Clone for NObservable<T> { fn clone(&self) -> Self { NObservable { value: self.value.clone(), on_change: self.on_change.clone() } } }
impl<T: Clone> NObservable<T> {
    pub fn getValue(&self) -> T { self.value.clone() }
    pub fn setValue(&mut self, v: T) {
        let old = std::mem::replace(&mut self.value, v.clone());
        (self.on_change)(old, v);
    }
}
impl<T: Show> Show for NObservable<T> { fn show(&self) -> String { self.value.show() } }

/// `Delegates.vetoable(initial) { old, new -> Bool }`: a change happens only if the function says yes.
pub struct NVetoable<T> { value: T, check: NFn<dyn Fn(T, T) -> bool + Send + Sync> }
impl<T: Clone> Clone for NVetoable<T> { fn clone(&self) -> Self { NVetoable { value: self.value.clone(), check: self.check.clone() } } }
impl<T: Clone> NVetoable<T> {
    pub fn getValue(&self) -> T { self.value.clone() }
    pub fn setValue(&mut self, v: T) {
        if (self.check)(self.value.clone(), v.clone()) { self.value = v; }
    }
}
impl<T: Show> Show for NVetoable<T> { fn show(&self) -> String { self.value.show() } }

pub struct NDelegates;
impl NDelegates {
    pub fn observable<T: Clone>(initial: T, on_change: NFn<dyn Fn(T, T) + Send + Sync>) -> NObservable<T> {
        NObservable { value: initial, on_change }
    }
    pub fn vetoable<T: Clone>(initial: T, check: NFn<dyn Fn(T, T) -> bool + Send + Sync>) -> NVetoable<T> {
        NVetoable { value: initial, check }
    }
}
