// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! `schema_root` runs on schemas nobody vouches for, so the memory it takes has to follow the size
//! of the input and not that times its depth.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

use buffa_descriptor::generated::descriptor::{
    DescriptorProto, FileDescriptorProto, FileDescriptorSet,
};
use protoarc_arcstar::schema_root;
use protoarc_tree::Sha256Alg;

thread_local! {
    /// Bytes this thread asked for, whether or not it gave them back.
    static ALLOCATED: Cell<usize> = const { Cell::new(0) };
}

struct Counting;

// SAFETY: every call goes to the system allocator with the arguments it came with. The counter
// is a `Cell` without a destructor, so using it does not allocate.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        ALLOCATED.set(ALLOCATED.get() + layout.size());
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, at: *mut u8, layout: Layout) {
        unsafe { System.dealloc(at, layout) }
    }

    unsafe fn realloc(&self, at: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        ALLOCATED.set(ALLOCATED.get() + size);
        unsafe { System.realloc(at, layout, size) }
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

#[test]
fn memory_does_not_grow_with_depth_times_size() {
    const SIZE: usize = 4 << 20;
    let mut message = DescriptorProto {
        name: Some("m".repeat(SIZE)),
        ..Default::default()
    };
    for _ in 1..90 {
        message = DescriptorProto {
            nested_type: vec![message],
            ..Default::default()
        };
    }
    let set = FileDescriptorSet {
        file: vec![FileDescriptorProto {
            name: Some("deep.proto".into()),
            message_type: vec![message],
            ..Default::default()
        }],
        ..Default::default()
    };
    let alg = Sha256Alg::new();
    // The descriptors are linked on first use.
    schema_root(&alg, &set).expect("root");
    let before = ALLOCATED.get();
    schema_root(&alg, &set).expect("root");
    let taken = ALLOCATED.get() - before;
    // The clone and the encoding.
    assert!(taken < 3 * SIZE, "{taken} bytes for a name of {SIZE}");
}
