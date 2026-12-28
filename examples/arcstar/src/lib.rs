// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Generated Rust structs, `ProtoArc[compiled, persistent/merkle]` wrappers, and the
//! build-time compiled `DescriptorPool` for the external ArcStar example `.proto` schemas.

use std::sync::OnceLock;

use buffa_descriptor::DescriptorPool;

#[allow(clippy::all, dead_code, unused_imports)]
pub mod generated {
    include!(concat!(env!("OUT_DIR"), "/buffa_mod.rs"));
}

include!(concat!(env!("OUT_DIR"), "/protoarc_compiled_all.rs"));

/// Build-time compiled `FileDescriptorSet` bytes for `examples/arcstar/proto/*.proto`.
pub const FDS_BYTES: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/arcstar_examples.fds"));

/// Linked `DescriptorPool` decoded once from the build-time compiled descriptor set.
pub fn pool() -> &'static DescriptorPool {
    static POOL: OnceLock<DescriptorPool> = OnceLock::new();
    POOL.get_or_init(|| DescriptorPool::decode(FDS_BYTES).expect("valid compiled FDS"))
}
