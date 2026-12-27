//! Dedicated, aligned allocations for long-lived cryptographic state.
//! OS locking is best effort; stack temporaries and TLS library allocations are
//! outside this coverage. No API can promise protection against crash dumps.
#![allow(unsafe_code)]
use std::{
    alloc::{Layout, dealloc},
    mem::ManuallyDrop,
    ops::{Deref, DerefMut},
    sync::atomic::{AtomicU64, Ordering},
};

static ACTIVE: AtomicU64 = AtomicU64::new(0);
static FAILURES: AtomicU64 = AtomicU64::new(0);
#[derive(serde::Serialize)]
pub struct LockStatus {
    pub mode: &'static str,
    pub locked_bytes: u64,
    pub failed_attempts: u64,
    pub coverage: &'static str,
}
pub fn status() -> LockStatus {
    LockStatus {
        mode: "best_effort",
        locked_bytes: ACTIVE.load(Ordering::Relaxed),
        failed_attempts: FAILURES.load(Ordering::Relaxed),
        coverage: "ntor private keys and per-hop AES/SHA1 state; excludes stack and TLS",
    }
}

// Separate allocation units avoid unlocking pages that contain another secret.
// Covers common Windows/Linux/macOS page sizes (4, 16 and 64 KiB).
// Windows x86/x64 uses 4 KiB ordinary protection pages. The 64 KiB
// allocation granularity applies to virtual address reservations, not locks.
#[repr(C)]
#[cfg_attr(
    all(windows, any(target_arch = "x86", target_arch = "x86_64")),
    repr(align(4096))
)]
#[cfg_attr(
    not(all(windows, any(target_arch = "x86", target_arch = "x86_64"))),
    repr(align(65536))
)]
struct Aligned<T>(T);
pub struct Locked<T> {
    allocation: ManuallyDrop<Box<Aligned<T>>>,
    locked: bool,
}
impl<T> Locked<T> {
    pub fn new(value: T) -> Self {
        // Initialize directly on the heap: an over-aligned stack temporary can
        // cross a Windows stack guard page before the compiler probes it.
        let mut allocation = Box::<Aligned<T>>::new_uninit();
        // SAFETY: repr(C) places T at offset zero. The allocation has its required
        // alignment and size; padding need not be initialized for Aligned<T>.
        let mut allocation = unsafe {
            allocation.as_mut_ptr().cast::<T>().write(value);
            allocation.assume_init()
        };
        let locked = size_of::<Aligned<T>>() != 0
            && os_lock(
                (&mut *allocation as *mut Aligned<T>).cast(),
                size_of::<Aligned<T>>(),
            );
        if locked {
            ACTIVE.fetch_add(size_of::<Aligned<T>>() as u64, Ordering::Relaxed);
        } else if size_of::<Aligned<T>>() != 0 {
            FAILURES.fetch_add(1, Ordering::Relaxed);
        }
        Self {
            allocation: ManuallyDrop::new(allocation),
            locked,
        }
    }
}
impl<T> Deref for Locked<T> {
    type Target = T;
    fn deref(&self) -> &T {
        &self.allocation.0
    }
}
impl<T> DerefMut for Locked<T> {
    fn deref_mut(&mut self) -> &mut T {
        &mut self.allocation.0
    }
}
impl<T> Drop for Locked<T> {
    fn drop(&mut self) {
        // SAFETY: the unique Box is suppressed with ManuallyDrop. Its allocation
        // stays valid through value destruction, volatile byte erasure, unlocking
        // and deallocation with the original layout, exactly once. No reference
        // to T is used after drop_in_place. Raw volatile stores never read or
        // create initialized-byte references to possibly uninitialized padding.
        unsafe {
            let pointer = (&mut **self.allocation) as *mut Aligned<T>;
            std::ptr::drop_in_place(pointer);
            for offset in 0..size_of::<Aligned<T>>() {
                std::ptr::write_volatile(pointer.cast::<u8>().add(offset), 0);
            }
            std::sync::atomic::compiler_fence(Ordering::SeqCst);
            if self.locked {
                os_unlock(pointer.cast(), size_of::<Aligned<T>>());
                ACTIVE.fetch_sub(size_of::<Aligned<T>>() as u64, Ordering::Relaxed);
            }
            // A Box for a zero-sized T only carries an aligned dangling pointer.
            if size_of::<Aligned<T>>() != 0 {
                dealloc(pointer.cast(), Layout::new::<Aligned<T>>());
            }
        }
    }
}

#[cfg(windows)]
#[link(name = "kernel32")]
unsafe extern "system" {
    fn VirtualLock(address: *const std::ffi::c_void, size: usize) -> i32;
    fn VirtualUnlock(address: *const std::ffi::c_void, size: usize) -> i32;
}
#[cfg(unix)]
unsafe extern "C" {
    fn mlock(address: *const std::ffi::c_void, size: usize) -> i32;
    fn munlock(address: *const std::ffi::c_void, size: usize) -> i32;
}
fn os_lock(pointer: *const std::ffi::c_void, size: usize) -> bool {
    // SAFETY: callers supply a live allocation for this entire byte range.
    #[cfg(windows)]
    unsafe {
        VirtualLock(pointer, size) != 0
    }
    #[cfg(unix)]
    unsafe {
        mlock(pointer, size) == 0
    }
    #[cfg(not(any(windows, unix)))]
    {
        let _ = (pointer, size);
        false
    }
}
fn os_unlock(pointer: *const std::ffi::c_void, size: usize) {
    // SAFETY: called only for a successfully locked, still allocated region.
    #[cfg(windows)]
    unsafe {
        VirtualUnlock(pointer, size);
    }
    #[cfg(unix)]
    unsafe {
        munlock(pointer, size);
    }
    #[cfg(not(any(windows, unix)))]
    {
        let _ = (pointer, size);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn zero_sized_value_has_no_pages_to_unlock_or_free() {
        let value = Locked::new(());
        assert!(!value.locked);
        drop(value);
    }
    #[test]
    fn aligned_stable_allocation_runs_inner_destructor_once() {
        use std::sync::Arc;
        struct Count(Arc<AtomicU64>);
        impl Drop for Count {
            fn drop(&mut self) {
                self.0.fetch_add(1, Ordering::Relaxed);
            }
        }
        eprintln!(
            "protected allocation: ntor {} bytes; HopCrypto {} bytes; allocation {} bytes",
            size_of::<Aligned<x25519_dalek::StaticSecret>>(),
            size_of::<crate::crypto::HopCrypto>(),
            size_of::<Aligned<crate::crypto::HopCrypto>>()
        );
        let count = Arc::new(AtomicU64::new(0));
        let value = Locked::new(Count(count.clone()));
        assert_eq!(
            (&*value as *const Count as usize) % align_of::<Aligned<Count>>(),
            0
        );
        drop(value);
        assert_eq!(count.load(Ordering::Relaxed), 1);
    }
}
