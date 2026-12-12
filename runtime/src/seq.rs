//! Lazy sequences (`Sequence<T>`, `asSequence()`, `generateSequence`) and generators (`seq { yield x }`).
//!
//! A sequence is a recipe: each time it is iterated it starts again from the beginning, and each step
//! runs only when the next element is asked for. A generator body runs on its own thread, one step per
//! request, so it can be infinite and is stopped as soon as the consumer stops asking.
use crate::{IntRange, NFn, NSet, Show, Str};
use std::any::Any;
use std::cell::RefCell;
use std::sync::mpsc::{sync_channel, Receiver, SyncSender};
use std::sync::Arc;

type It<T> = Box<dyn Iterator<Item = T> + Send>;
type Factory<T> = Arc<dyn Fn() -> It<T> + Send + Sync>;

/// Nova `Sequence<T>`.
pub struct NSeq<T>(Factory<T>);
impl<T> Clone for NSeq<T> { fn clone(&self) -> Self { NSeq(self.0.clone()) } }
impl<T> PartialEq for NSeq<T> { fn eq(&self, o: &Self) -> bool { Arc::ptr_eq(&self.0, &o.0) } }
impl<T> Show for NSeq<T> { fn show(&self) -> String { "Sequence(…)".to_string() } }

fn mk<T: 'static, F: Fn() -> It<T> + Send + Sync + 'static>(f: F) -> NSeq<T> { NSeq(Arc::new(f)) }

// ---------------------------------------------------------------- generators

enum Msg<T> { Item(T), Done, Panic(String) }
struct GenStop;

/// The channels a running generator body uses to hand over values.
struct Yielder<T> { out: SyncSender<Msg<T>>, asks: Receiver<()> }

thread_local! { static YIELDER: RefCell<Option<Box<dyn Any>>> = const { RefCell::new(None) }; }

/// `yield value` inside `seq { }`: hand the value over, then wait until the next one is asked for.
pub fn seq_yield<T: 'static>(v: T) {
    let stop = YIELDER.with(|y| {
        let y = y.borrow();
        let y = y.as_ref().and_then(|b| b.downcast_ref::<Yielder<T>>()).expect("yield used outside seq { }");
        if y.out.send(Msg::Item(v)).is_err() { return true; }
        y.asks.recv().is_err()
    });
    if stop { std::panic::resume_unwind(Box::new(GenStop)); }   // the consumer is gone: stop this generator
}

struct GenIter<T> {
    body: NFn<dyn Fn() + Send + Sync>,
    chan: Option<(SyncSender<()>, Receiver<Msg<T>>)>,
    done: bool,
}

impl<T: Send + 'static> Iterator for GenIter<T> {
    type Item = T;
    fn next(&mut self) -> Option<T> {
        if self.done { return None; }
        if self.chan.is_none() {
            // start the body on its own thread at the first request
            let (ask_tx, ask_rx) = sync_channel::<()>(1);
            let (out_tx, out_rx) = sync_channel::<Msg<T>>(1);
            let body = self.body.clone();
            let spawned = std::thread::Builder::new().name("nova-seq".into()).spawn(move || {
                if ask_rx.recv().is_err() { return; }
                let done_tx = out_tx.clone();
                YIELDER.with(|y| *y.borrow_mut() = Some(Box::new(Yielder { out: out_tx, asks: ask_rx })));
                crate::conc::defer_panics(true);
                let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| body()));
                crate::conc::defer_panics(false);
                YIELDER.with(|y| *y.borrow_mut() = None);
                match r {
                    Ok(()) => { let _ = done_tx.send(Msg::Done); }
                    Err(e) if e.is::<GenStop>() => {}
                    Err(e) => {
                        let m = e.downcast_ref::<String>().cloned()
                            .or_else(|| e.downcast_ref::<&str>().map(|s| s.to_string())).unwrap_or_else(|| "generator failed".into());
                        let _ = done_tx.send(Msg::Panic(m));
                    }
                }
            });
            if spawned.is_err() { panic!("can't start a thread for a seq {{ }} generator"); }
            self.chan = Some((ask_tx, out_rx));
        }
        let (ask, out) = self.chan.as_ref().unwrap();
        if ask.send(()).is_err() { self.done = true; return None; }
        match out.recv() {
            Ok(Msg::Item(v)) => Some(v),
            Ok(Msg::Panic(m)) => { self.done = true; panic!("{}", m) }
            _ => { self.done = true; None }
        }
    }
}

// ---------------------------------------------------------------- constructors

impl<T: Clone + Send + Sync + Show + 'static> NSeq<T> {
    pub fn generate(body: NFn<dyn Fn() + Send + Sync>) -> NSeq<T> {
        mk(move || Box::new(GenIter::<T> { body: body.clone(), chan: None, done: false }) as It<T>)
    }
    pub fn from_vec(v: Vec<T>) -> NSeq<T> {
        let v = Arc::new(v);
        mk(move || { let v = v.clone(); Box::new((0..v.len()).map(move |i| v[i].clone())) as It<T> })
    }
    pub fn empty() -> NSeq<T> { mk(|| Box::new(std::iter::empty()) as It<T>) }
    pub fn iter(&self) -> It<T> { (self.0)() }

    // ---- lazy steps
    pub fn map<R: Clone + Send + Sync + Show + 'static>(&self, f: NFn<dyn Fn(T) -> R + Send + Sync>) -> NSeq<R> {
        let src = self.0.clone();
        mk(move || { let f = f.clone(); Box::new(src().map(move |x| f(x))) as It<R> })
    }
    pub fn mapIndexed<R: Clone + Send + Sync + Show + 'static>(&self, f: NFn<dyn Fn(i64, T) -> R + Send + Sync>) -> NSeq<R> {
        let src = self.0.clone();
        mk(move || { let f = f.clone(); Box::new(src().enumerate().map(move |(i, x)| f(i as i64, x))) as It<R> })
    }
    pub fn mapNotNull<R: Clone + Send + Sync + Show + 'static>(&self, f: NFn<dyn Fn(T) -> Option<R> + Send + Sync>) -> NSeq<R> {
        let src = self.0.clone();
        mk(move || { let f = f.clone(); Box::new(src().filter_map(move |x| f(x))) as It<R> })
    }
    pub fn flatMap<R: Clone + Send + Sync + Show + 'static>(&self, f: NFn<dyn Fn(T) -> NSeq<R> + Send + Sync>) -> NSeq<R> {
        let src = self.0.clone();
        mk(move || { let f = f.clone(); Box::new(src().flat_map(move |x| f(x).iter())) as It<R> })
    }
    pub fn filter(&self, f: NFn<dyn Fn(T) -> bool + Send + Sync>) -> NSeq<T> {
        let src = self.0.clone();
        mk(move || { let f = f.clone(); Box::new(src().filter(move |x| f(x.clone()))) as It<T> })
    }
    pub fn filterNot(&self, f: NFn<dyn Fn(T) -> bool + Send + Sync>) -> NSeq<T> {
        let src = self.0.clone();
        mk(move || { let f = f.clone(); Box::new(src().filter(move |x| !f(x.clone()))) as It<T> })
    }
    pub fn take(&self, n: i64) -> NSeq<T> {
        let src = self.0.clone();
        let n = n.max(0) as usize;
        mk(move || Box::new(src().take(n)) as It<T>)
    }
    pub fn drop(&self, n: i64) -> NSeq<T> {
        let src = self.0.clone();
        let n = n.max(0) as usize;
        mk(move || Box::new(src().skip(n)) as It<T>)
    }
    pub fn takeWhile(&self, f: NFn<dyn Fn(T) -> bool + Send + Sync>) -> NSeq<T> {
        let src = self.0.clone();
        mk(move || { let f = f.clone(); Box::new(src().take_while(move |x| f(x.clone()))) as It<T> })
    }
    pub fn dropWhile(&self, f: NFn<dyn Fn(T) -> bool + Send + Sync>) -> NSeq<T> {
        let src = self.0.clone();
        mk(move || { let f = f.clone(); Box::new(src().skip_while(move |x| f(x.clone()))) as It<T> })
    }
    pub fn onEach(&self, f: NFn<dyn Fn(T) + Send + Sync>) -> NSeq<T> {
        let src = self.0.clone();
        mk(move || { let f = f.clone(); Box::new(src().inspect(move |x| f(x.clone()))) as It<T> })
    }
    pub fn plus(&self, other: NSeq<T>) -> NSeq<T> {
        let (a, b) = (self.0.clone(), other.0.clone());
        mk(move || Box::new(a().chain(b())) as It<T>)
    }
    pub fn chunked(&self, size: i64) -> NSeq<Vec<T>> {
        if size <= 0 { panic!("chunked: size must be positive, was {}", size); }
        let src = self.0.clone();
        let n = size as usize;
        mk(move || {
            let mut it = src();
            Box::new(std::iter::from_fn(move || {
                let chunk: Vec<T> = it.by_ref().take(n).collect();
                if chunk.is_empty() { None } else { Some(chunk) }
            })) as It<Vec<T>>
        })
    }

    // ---- terminal steps (run the sequence)
    pub fn toList(&self) -> Vec<T> { self.iter().collect() }
    pub fn forEach(&self, f: NFn<dyn Fn(T) + Send + Sync>) { for x in self.iter() { f(x) } }
    pub fn count(&self) -> i64 { self.iter().count() as i64 }
    pub fn first(&self) -> T { self.iter().next().unwrap_or_else(|| panic!("first() of an empty sequence")) }
    pub fn firstOrNull(&self) -> Option<T> { self.iter().next() }
    pub fn firstMatching(&self, f: NFn<dyn Fn(T) -> bool + Send + Sync>) -> T {
        self.iter().find(|x| f(x.clone())).unwrap_or_else(|| panic!("no element of the sequence matches"))
    }
    pub fn last(&self) -> T { self.iter().last().unwrap_or_else(|| panic!("last() of an empty sequence")) }
    pub fn lastOrNull(&self) -> Option<T> { self.iter().last() }
    pub fn elementAtOrNull(&self, i: i64) -> Option<T> { if i < 0 { None } else { self.iter().nth(i as usize) } }
    pub fn find(&self, f: NFn<dyn Fn(T) -> bool + Send + Sync>) -> Option<T> { self.iter().find(|x| f(x.clone())) }
    pub fn any(&self, f: NFn<dyn Fn(T) -> bool + Send + Sync>) -> bool { self.iter().any(|x| f(x)) }
    pub fn all(&self, f: NFn<dyn Fn(T) -> bool + Send + Sync>) -> bool { self.iter().all(|x| f(x)) }
    pub fn none(&self, f: NFn<dyn Fn(T) -> bool + Send + Sync>) -> bool { !self.iter().any(|x| f(x)) }
    pub fn countWhere(&self, f: NFn<dyn Fn(T) -> bool + Send + Sync>) -> i64 { self.iter().filter(|x| f(x.clone())).count() as i64 }
    pub fn sumOf(&self, f: NFn<dyn Fn(T) -> i64 + Send + Sync>) -> i64 {
        self.iter().fold(0i64, |a, x| a.checked_add(f(x)).unwrap_or_else(|| panic!("Int overflow in sumOf")))
    }
    pub fn sumOfFloat(&self, f: NFn<dyn Fn(T) -> f64 + Send + Sync>) -> f64 { self.iter().map(|x| f(x)).sum() }
    pub fn fold<R>(&self, initial: R, f: NFn<dyn Fn(R, T) -> R + Send + Sync>) -> R { self.iter().fold(initial, |a, x| f(a, x)) }
    pub fn joinToString(&self, sep: Str) -> Str {
        Str::from(self.iter().map(|x| x.show()).collect::<Vec<_>>().join(sep.as_str()))
    }
}
impl<T: Clone + Send + Sync + Show + Eq + std::hash::Hash + 'static> NSeq<T> {
    pub fn distinct(&self) -> NSeq<T> {
        let src = self.0.clone();
        mk(move || {
            let mut seen = std::collections::HashSet::new();
            Box::new(src().filter(move |x| seen.insert(x.clone()))) as It<T>
        })
    }
    pub fn toSet(&self) -> NSet<T> { NSet::from_vec(self.toList()) }
}

// ---------------------------------------------------------------- free functions

pub fn seq_from_range(r: IntRange) -> NSeq<i64> { mk(move || Box::new(r.into_iter()) as It<i64>) }
pub fn seq_from_str(s: Str) -> NSeq<char> {
    mk(move || { let v: Vec<char> = s.as_str().chars().collect(); Box::new(v.into_iter()) as It<char> })
}
pub fn seq_of<T: Clone + Send + Sync + Show + 'static>(items: Vec<T>) -> NSeq<T> { NSeq::from_vec(items) }
pub fn seq_empty<T: Clone + Send + Sync + Show + 'static>() -> NSeq<T> { NSeq::empty() }
/// generateSequence(seed) { next }: seed, next(seed), ... until next returns null.
pub fn seq_generate<T: Clone + Send + Sync + 'static>(seed: T, next: NFn<dyn Fn(T) -> Option<T> + Send + Sync>) -> NSeq<T> {
    mk(move || {
        let next = next.clone();
        let mut cur = Some(seed.clone());
        Box::new(std::iter::from_fn(move || {
            let v = cur.take()?;
            cur = next(v.clone());
            Some(v)
        })) as It<T>
    })
}
/// generateSequence { next }: values until the function returns null.
pub fn seq_generate_fn<T: Clone + Send + Sync + 'static>(next: NFn<dyn Fn() -> Option<T> + Send + Sync>) -> NSeq<T> {
    mk(move || { let next = next.clone(); Box::new(std::iter::from_fn(move || next())) as It<T> })
}
