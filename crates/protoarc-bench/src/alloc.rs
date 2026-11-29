use std::alloc::{GlobalAlloc, Layout, System};
use std::hint::black_box;
use std::sync::atomic::{AtomicIsize, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

/// Global allocator tracking allocation counts, allocated bytes, and peak live heap delta.
pub struct PeakCountingAlloc;

static ALLOC_COUNT: AtomicUsize = AtomicUsize::new(0);
static ALLOC_BYTES: AtomicUsize = AtomicUsize::new(0);
static LIVE_BYTES: AtomicIsize = AtomicIsize::new(0);
static PEAK_LIVE_BYTES: AtomicIsize = AtomicIsize::new(0);

#[inline]
fn update_peak(live: isize) {
    let mut cur = PEAK_LIVE_BYTES.load(Ordering::Relaxed);
    while live > cur {
        match PEAK_LIVE_BYTES.compare_exchange_weak(cur, live, Ordering::Relaxed, Ordering::Relaxed)
        {
            Ok(_) => break,
            Err(actual) => cur = actual,
        }
    }
}

unsafe impl GlobalAlloc for PeakCountingAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        ALLOC_COUNT.fetch_add(1, Ordering::Relaxed);
        ALLOC_BYTES.fetch_add(layout.size(), Ordering::Relaxed);
        let live = LIVE_BYTES.fetch_add(layout.size() as isize, Ordering::Relaxed)
            + layout.size() as isize;
        update_peak(live);
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        LIVE_BYTES.fetch_sub(layout.size() as isize, Ordering::Relaxed);
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        ALLOC_COUNT.fetch_add(1, Ordering::Relaxed);
        if new_size > layout.size() {
            ALLOC_BYTES.fetch_add(new_size - layout.size(), Ordering::Relaxed);
        }
        let delta = new_size as isize - layout.size() as isize;
        let live = LIVE_BYTES.fetch_add(delta, Ordering::Relaxed) + delta;
        update_peak(live);
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Metrics {
    pub ns_per_op: f64,
    pub allocs_per_op: f64,
    pub bytes_per_op: f64,
    pub peak_live_delta: usize,
}

pub fn measure_with_result<R>(
    warmup: usize,
    iters: usize,
    mut f: impl FnMut() -> R,
) -> (Metrics, R) {
    assert!(iters > 0, "measure_with_result requires iters > 0");
    for _ in 0..warmup {
        black_box(f());
    }
    let live_base = LIVE_BYTES.load(Ordering::Relaxed);
    PEAK_LIVE_BYTES.store(live_base, Ordering::Relaxed);
    let a0 = ALLOC_COUNT.load(Ordering::Relaxed);
    let b0 = ALLOC_BYTES.load(Ordering::Relaxed);
    let t0 = Instant::now();
    let mut last = None;
    for _ in 0..iters {
        last = Some(black_box(f()));
    }
    let elapsed: Duration = t0.elapsed();
    let a1 = ALLOC_COUNT.load(Ordering::Relaxed);
    let b1 = ALLOC_BYTES.load(Ordering::Relaxed);
    let peak = PEAK_LIVE_BYTES.load(Ordering::Relaxed);
    let metrics = Metrics {
        ns_per_op: elapsed.as_nanos() as f64 / iters as f64,
        allocs_per_op: (a1 - a0) as f64 / iters as f64,
        bytes_per_op: (b1 - b0) as f64 / iters as f64,
        peak_live_delta: (peak - live_base).max(0) as usize,
    };
    (metrics, last.expect("iters > 0"))
}

pub fn measure<R>(warmup: usize, iters: usize, f: impl FnMut() -> R) -> Metrics {
    measure_with_result(warmup, iters, f).0
}
