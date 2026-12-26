//! Per-thread counts for tests that run on a single runtime thread.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

thread_local! {
    #[cfg(feature = "encryption")]
    pub(crate) static LARGEST: Cell<usize> = const { Cell::new(0) };
    pub(crate) static MIB_ALLOCATIONS: Cell<usize> = const { Cell::new(0) };
}

struct Tracking;

fn note(size: usize) {
    #[cfg(feature = "encryption")]
    LARGEST.with(|largest| largest.set(largest.get().max(size)));
    if size >= 1024 * 1024 {
        MIB_ALLOCATIONS.set(MIB_ALLOCATIONS.get().wrapping_add(1));
    }
}

// SAFETY: Every operation forwards its arguments unchanged to System.
// Both counters use constant-initialized thread-local storage.
unsafe impl GlobalAlloc for Tracking {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        note(layout.size());
        unsafe { System.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        note(layout.size());
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        note(new_size);
        unsafe { System.realloc(ptr, layout, new_size) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: Tracking = Tracking;
