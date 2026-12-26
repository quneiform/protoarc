// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! ProtoArc 0.8 cold `ColdInTree` view decoding and `put_patch_hydrating` tests.

use std::collections::BTreeMap;

use protoarc_tree::{
    CountingBlockStore, DecodeOptions, FieldPath, FieldValue, MemStore, ProtoArc, ProtoNode,
    RedactionMode,
};
use protoarc_view::{ByteRegion, Bytes, Part, Read, View, put_patch, put_patch_hydrating};

/// Minimal fixed-header frame decoder:
/// - bytes `0..8`: 8-byte ASCII tag (field 1)
/// - bytes `8..16`: big-endian u64 payload length `L` (field 2, carrier `8..16`)
/// - touches ONLY the first 16 bytes (chunk 0) regardless of how large the trailing payload is!
fn decode_frame_header(src: &dyn Bytes) -> Read<View> {
    let mut read = ByteRegion::new();
    let hdr = match src.read(0..16) {
        Ok(b) => {
            read.add_all(&src.read_region(0..128));
            b
        }
        Err(e) => {
            return Read {
                outcome: Err(e),
                read,
            };
        }
    };
    let tag_bytes = hdr[0..8].to_vec();
    let version_bytes = hdr[8..16].to_vec();

    let mut fields = BTreeMap::new();
    fields.insert(1, FieldValue::bytes(tag_bytes));
    fields.insert(2, FieldValue::bytes(version_bytes));
    let node = ProtoNode::new(RedactionMode::None, fields, Vec::new());

    let mut parts = BTreeMap::new();
    parts.insert(
        FieldPath::fields(&[1]),
        Part {
            carrier: src.carrier(0..64),
            read: src.read_region(0..64),
        },
    );
    parts.insert(
        FieldPath::fields(&[2]),
        Part {
            carrier: src.carrier(64..128),
            read: src.read_region(0..128),
        },
    );

    Read {
        outcome: Ok(View {
            node,
            parts,
            shape: src.read_region(0..128),
            rest: ByteRegion::new(),
        }),
        read,
    }
}

#[test]
fn put_patch_hydrating_updates_64k_cold_frame_header_without_loading_payload_chunks() {
    let mut raw = vec![0xAAu8; 65_536];
    raw[0..8].copy_from_slice(b"FRAMEv07");
    raw[8..16].copy_from_slice(b"00000001");

    let blob_path = FieldPath::fields(&[1]);
    let mut root_fields = BTreeMap::new();
    root_fields.insert(1, FieldValue::bytes(raw));
    let hot = ProtoArc::new(RedactionMode::None, root_fields, Vec::new());

    let store = CountingBlockStore::new(MemStore::new());
    let root_hash = hot.dehydrate(&store).expect("dehydrate");
    let cold = ProtoArc::from_cold_with(
        root_hash,
        &store,
        &DecodeOptions::untrusted(),
        RedactionMode::None,
    )
    .expect("from_cold");

    let tag_field = FieldPath::fields(&[1]);
    let (hot_patched, hot_patch) = put_patch(
        &hot,
        &blob_path,
        |b| decode_frame_header(b),
        &tag_field,
        b"FRAMEv08",
    )
    .expect("hot put_patch");

    store.reset_counters();
    let (cold_patched, cold_patch) = put_patch_hydrating(
        &cold,
        &store,
        &blob_path,
        |b| decode_frame_header(b),
        &tag_field,
        b"FRAMEv08",
    )
    .expect("cold put_patch_hydrating");

    assert_eq!(cold_patch, hot_patch);
    assert_eq!(cold_patched.tree_hash(), hot_patched.tree_hash());
    assert!(
        store.counters().bytes_read < 16_000,
        "put_patch_hydrating should only read chunk 0 + spine (< 16 KiB across before/patch/after), read {}",
        store.counters().bytes_read
    );
}
