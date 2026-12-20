// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

struct CountedAlloc;

static LIVE_BYTES: AtomicUsize = AtomicUsize::new(0);
static TOTAL_ALLOC_BYTES: AtomicUsize = AtomicUsize::new(0);
static TEST_LOCK: Mutex<()> = Mutex::new(());

unsafe impl GlobalAlloc for CountedAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let ptr = unsafe { System.alloc(layout) };
        if !ptr.is_null() {
            LIVE_BYTES.fetch_add(layout.size(), Ordering::Relaxed);
            TOTAL_ALLOC_BYTES.fetch_add(layout.size(), Ordering::Relaxed);
        }
        ptr
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) };
        LIVE_BYTES.fetch_sub(layout.size(), Ordering::Relaxed);
    }
}

#[global_allocator]
static ALLOC: CountedAlloc = CountedAlloc;

#[test]
fn sim_200_seeds_and_all_11_canaries() {
    let _guard = TEST_LOCK.lock().unwrap();
    let t0 = Instant::now();
    protoarc_sim::run_seeds(0, 200)
        .unwrap_or_else(|(seed, err)| panic!("seed {seed} failed: {err}"));
    let seed_elapsed = t0.elapsed();

    let t1 = Instant::now();
    protoarc_sim::run_all_canaries(0, 200).unwrap();
    let canary_elapsed = t1.elapsed();

    eprintln!(
        "protoarc-sim: 200 seeds={seed_elapsed:.2?}, 11 canaries x 200 seeds={canary_elapsed:.2?}"
    );
}

#[test]
fn cold_reopen_and_verify_heap_stays_flat() {
    let _guard = TEST_LOCK.lock().unwrap();
    // Warm up caches/allocators once.
    for s in 0..5 {
        protoarc_sim::cold_open_and_verify_once(s).unwrap();
    }
    let before_live = LIVE_BYTES.load(Ordering::SeqCst);
    let before_total = TOTAL_ALLOC_BYTES.load(Ordering::SeqCst);

    for s in 0..50 {
        protoarc_sim::cold_open_and_verify_once(s).unwrap();
    }

    let after_live = LIVE_BYTES.load(Ordering::SeqCst);
    let after_total = TOTAL_ALLOC_BYTES.load(Ordering::SeqCst);
    let retained_delta = after_live as isize - before_live as isize;
    let per_iter_total = (after_total - before_total) / 50;

    eprintln!(
        "protoarc-sim memory: retained_delta={retained_delta} B, avg_churn_per_open={per_iter_total} B"
    );
    // Repeated independent cold opens + verifications must release all tree memory cleanly.
    assert!(
        retained_delta <= 4096,
        "retained heap grew across 50 cold opens: before={before_live}, after={after_live} (delta={retained_delta})"
    );
    assert!(
        per_iter_total < 512 * 1024,
        "excessive allocation churn per cold open/verify: {per_iter_total} B"
    );
}

#[test]
fn beam_search_high_fork_churn_heap_and_cache_determinism() {
    let _guard = TEST_LOCK.lock().unwrap();
    // Warm up once.
    let (w0, s0) = protoarc_sim::beam_search_fork_churn_once(7, 10, 8, 4).unwrap();
    let (w1, s1) = protoarc_sim::beam_search_fork_churn_once(7, 10, 8, 4).unwrap();
    assert_eq!(w0, w1, "beam search winner must be 100% deterministic");
    assert_eq!(
        s0, s1,
        "ShardedLru CacheStats must be 100% deterministic across identical beam runs"
    );
    assert!(
        s0.evictions > 0,
        "expected bounded cache evictions under churn"
    );

    let before_live = LIVE_BYTES.load(Ordering::SeqCst);
    let before_total = TOTAL_ALLOC_BYTES.load(Ordering::SeqCst);

    // 20 seeds x (16 rounds x 8 beam x 4 branches = 512 CoW forks/seed) = 10,240 forks/drops.
    for seed in 0..20 {
        let (a, sa) = protoarc_sim::beam_search_fork_churn_once(seed, 16, 8, 4).unwrap();
        let (b, sb) = protoarc_sim::beam_search_fork_churn_once(seed, 16, 8, 4).unwrap();
        assert_eq!(a, b, "seed {seed}: winner diverged");
        assert_eq!(sa, sb, "seed {seed}: cache stats diverged");
    }

    let after_live = LIVE_BYTES.load(Ordering::SeqCst);
    let after_total = TOTAL_ALLOC_BYTES.load(Ordering::SeqCst);
    let retained_delta = after_live as isize - before_live as isize;
    let total_churn = after_total - before_total;

    eprintln!(
        "protoarc-sim beam churn (20 seeds x 2 runs x 512 forks): retained_delta={retained_delta} B, total_churn={total_churn} B"
    );
    assert!(
        retained_delta <= 8192,
        "retained heap grew under 20,480 CoW fork/drop cycles: before={before_live}, after={after_live} (delta={retained_delta})"
    );
}
