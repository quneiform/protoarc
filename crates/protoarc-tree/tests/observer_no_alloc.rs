// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::alloc::{GlobalAlloc, Layout, System};
use std::collections::BTreeMap;
use std::hint::black_box;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use protoarc_tree::{
    FieldPath, FieldValue, NodeRef, NoopObserver, PathStep, ProtoArc, ProtoNode, RedactionMode,
    Scalar,
};

struct CountingAlloc;

static ALLOCS: AtomicUsize = AtomicUsize::new(0);

unsafe impl GlobalAlloc for CountingAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        ALLOCS.fetch_add(1, Ordering::Relaxed);
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        ALLOCS.fetch_add(1, Ordering::Relaxed);
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static ALLOC: CountingAlloc = CountingAlloc;

#[test]
fn noop_observer_get_performs_zero_heap_allocations() {
    let mut child_fields = BTreeMap::new();
    child_fields.insert(1, FieldValue::Scalar(Scalar::Uint64(99)));
    let child = Arc::new(ProtoNode::new(
        RedactionMode::None,
        child_fields,
        Vec::new(),
    ));

    let mut root_fields = BTreeMap::new();
    root_fields.insert(1, FieldValue::Message(NodeRef::Hot(child)));
    let arc = ProtoArc::from_node(Arc::new(ProtoNode::new(
        RedactionMode::None,
        root_fields,
        Vec::new(),
    )));
    let path = FieldPath::new(vec![PathStep::field(1), PathStep::field(1)]);

    // Warm up once before counting.
    assert!(arc.get_observed(&path, &NoopObserver).unwrap().is_some());

    let before = ALLOCS.load(Ordering::Relaxed);
    for _ in 0..1_000 {
        let v = arc.get_observed(black_box(&path), &NoopObserver).unwrap();
        black_box(v);
    }
    let after = ALLOCS.load(Ordering::Relaxed);
    assert_eq!(after - before, 0, "NoopObserver get must allocate 0 times");
}
