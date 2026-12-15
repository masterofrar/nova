//! Arena<T>: many objects in one block of memory, named by typed handles. Freeing the arena frees
//! them all at once; a removed slot is reused, and a handle to it is detected as stale.
#![allow(non_snake_case)]
use crate::*;
use std::marker::PhantomData;

pub struct NHandle<T> { index: u32, generation: u32, _t: PhantomData<fn() -> T> }
impl<T> Clone for NHandle<T> { fn clone(&self) -> Self { *self } }
impl<T> Copy for NHandle<T> {}
impl<T> PartialEq for NHandle<T> { fn eq(&self, o: &Self) -> bool { self.index == o.index && self.generation == o.generation } }
impl<T> Eq for NHandle<T> {}
impl<T> std::hash::Hash for NHandle<T> { fn hash<H: std::hash::Hasher>(&self, h: &mut H) { self.index.hash(h); self.generation.hash(h); } }
impl<T> Show for NHandle<T> { fn show(&self) -> String { format!("ArenaId({})", self.index) } }
impl<T> NHandle<T> {
    pub fn index(&self) -> i64 { self.index as i64 }
}

pub struct NArena<T> { slots: Vec<(u32, Option<T>)>, free: Vec<u32>, len: usize }
impl<T: Clone> Clone for NArena<T> { fn clone(&self) -> Self { NArena { slots: self.slots.clone(), free: self.free.clone(), len: self.len } } }
impl<T: Show> Show for NArena<T> {
    fn show(&self) -> String {
        let items: Vec<String> = self.slots.iter().filter_map(|(_, v)| v.as_ref().map(|x| x.show())).collect();
        format!("Arena[{}]", items.join(", "))
    }
}
impl<T> PartialEq for NArena<T> { fn eq(&self, o: &Self) -> bool { std::ptr::eq(self, o) } }

impl<T: Clone> NArena<T> {
    pub fn new() -> Self { NArena { slots: Vec::new(), free: Vec::new(), len: 0 } }
    pub fn withCapacity(n: i64) -> Self { NArena { slots: Vec::with_capacity(n.max(0) as usize), free: Vec::new(), len: 0 } }
    /// Store a value; the handle names it from now on.
    pub fn add(&mut self, v: T) -> NHandle<T> {
        self.len += 1;
        if let Some(i) = self.free.pop() {
            let slot = &mut self.slots[i as usize];
            slot.1 = Some(v);
            return NHandle { index: i, generation: slot.0, _t: PhantomData };
        }
        self.slots.push((0, Some(v)));
        NHandle { index: (self.slots.len() - 1) as u32, generation: 0, _t: PhantomData }
    }
    fn slot(&self, h: &NHandle<T>) -> Option<&T> {
        match self.slots.get(h.index as usize) { Some((g, Some(v))) if *g == h.generation => Some(v), _ => None }
    }
    pub fn get(&self, h: NHandle<T>) -> &T {
        self.slot(&h).unwrap_or_else(|| panic!("ArenaId({}) refers to an object that was removed from its arena", h.index))
    }
    pub fn getOrNull(&self, h: NHandle<T>) -> Option<&T> { self.slot(&h) }
    pub fn contains(&self, h: NHandle<T>) -> bool { self.slot(&h).is_some() }
    pub fn set(&mut self, h: NHandle<T>, v: T) {
        match self.slots.get_mut(h.index as usize) {
            Some((g, slot @ Some(_))) if *g == h.generation => *slot = Some(v),
            _ => panic!("ArenaId({}) refers to an object that was removed from its arena", h.index),
        }
    }
    pub fn update(&mut self, h: NHandle<T>, f: NFn<dyn Fn(T) -> T + Send + Sync>) {
        let v = self.get(h).clone();
        self.set(h, f(v));
    }
    /// Take a value out; its handle (and any copy of it) stops working.
    pub fn remove(&mut self, h: NHandle<T>) -> T {
        match self.slots.get_mut(h.index as usize) {
            Some((g, slot)) if *g == h.generation && slot.is_some() => {
                let v = slot.take().unwrap();
                *g = g.wrapping_add(1);
                self.free.push(h.index);
                self.len -= 1;
                v
            }
            _ => panic!("ArenaId({}) refers to an object that was removed from its arena", h.index),
        }
    }
    pub fn size(&self) -> i64 { self.len as i64 }
    pub fn isEmpty(&self) -> bool { self.len == 0 }
    pub fn clear(&mut self) {
        for (g, v) in self.slots.iter_mut() { if v.take().is_some() { *g = g.wrapping_add(1); } }
        self.free = (0..self.slots.len() as u32).rev().collect();
        self.len = 0;
    }
    pub fn handles(&self) -> Vec<NHandle<T>> {
        self.slots.iter().enumerate().filter(|(_, (_, v))| v.is_some())
            .map(|(i, (g, _))| NHandle { index: i as u32, generation: *g, _t: PhantomData }).collect()
    }
    pub fn values(&self) -> Vec<T> { self.slots.iter().filter_map(|(_, v)| v.clone()).collect() }
}
