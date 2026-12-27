//! Measurement-only allocator for the staged profiling executable.
#![allow(unsafe_code)]
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

struct Counter;
#[global_allocator]
static ALLOCATOR: Counter = Counter;
static LIVE: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);
fn add(bytes: usize) {
    let current = LIVE.fetch_add(bytes, Relaxed) + bytes;
    PEAK.fetch_max(current, Relaxed);
}
pub fn bytes() -> [usize; 2] { [LIVE.load(Relaxed), PEAK.load(Relaxed)] }

// All operations delegate the original pointer and layout to the same allocator.
// Counters change only after successful allocation or resize.
unsafe impl GlobalAlloc for Counter {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let p = unsafe { System.alloc(layout) };
        if !p.is_null() { add(layout.size()); }
        p
    }
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        let p = unsafe { System.alloc_zeroed(layout) };
        if !p.is_null() { add(layout.size()); }
        p
    }
    unsafe fn dealloc(&self, p: *mut u8, layout: Layout) {
        LIVE.fetch_sub(layout.size(), Relaxed);
        unsafe { System.dealloc(p, layout) };
    }
    unsafe fn realloc(&self, p: *mut u8, old: Layout, size: usize) -> *mut u8 {
        let new = unsafe { System.realloc(p, old, size) };
        if !new.is_null() {
            if size >= old.size() { add(size-old.size()); }
            else { LIVE.fetch_sub(old.size()-size, Relaxed); }
        }
        new
    }
}

