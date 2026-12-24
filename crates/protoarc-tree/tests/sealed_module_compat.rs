// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

#![cfg(feature = "mmap-sealed")]
#![allow(deprecated)]

use protoarc_tree::sealed::{
    ChunkLocation, MmapSealedOptions, MmapSealedStore, SealedBlockGuard, SealedStoreError,
    SlabBacking, SlabCompactionReport, page_size,
};
use protoarc_tree::sealed_provider::{SealedProvider, SealedSnapshot, SealedWriteTx};

#[test]
fn deprecated_sealed_module_paths_remain_compatible() {
    assert!(page_size() >= 4096);
    let _opts = MmapSealedOptions::default();
    let _ = std::any::TypeId::of::<MmapSealedStore>();
    let _ = std::any::TypeId::of::<SealedStoreError>();
    let _ = std::any::TypeId::of::<SealedBlockGuard>();
    let _ = std::any::TypeId::of::<ChunkLocation>();
    let _ = std::any::TypeId::of::<SlabBacking>();
    let _ = std::any::TypeId::of::<SlabCompactionReport>();
    let _ = std::any::TypeId::of::<SealedProvider>();
    let _ = std::any::TypeId::of::<SealedSnapshot>();
    fn _assert_write_tx_type<'a>(_: Option<SealedWriteTx<'a>>) {}
    _assert_write_tx_type(None);
}
