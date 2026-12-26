// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! End-to-end test of unified `protoarc_layout::view` over 64-page `Radix16V1` `Pages`
//! (QOS guest-RAM model): reads a C struct at an arbitrary guest address, proves a single
//! field against the enclosing `ProtoArc` root via `FieldByteRangeProof`, and audits
//! three-region disclosure (`Carrier` / `Read` / `Opened`).

mod common;

use std::collections::BTreeMap;
use std::sync::Arc;

use protoarc_tree::{
    ByteRange, Bytes, ExposureTracker, FieldPath, FieldValue, MAP_COLLECTION_THRESHOLD, MapKey,
    MapScheme, MerkleMap, PathStep, ProtoArc, ProtoNode, RedactionMode, RegionMask, Scalar,
    Sha256Alg, verify_field_byte_range_proof,
};
use protoarc_view::Pages;

#[test]
fn c_struct_view_over_radix16_pages_proves_single_field_with_zero_secret_leakage() {
    let pool = common::pool();
    let desc = common::message(&pool, "Inner");
    let scheme = common::named("x86_64-unknown-linux-gnu").scheme();

    // `Inner` on x86_64: uint16 tag at +0, 6 bytes zero padding at +2..+8, uint64 wide at +8..+16.
    let page_size = 4096usize;
    let struct_page = 17u64;
    let struct_offset_in_page = 256usize;
    let guest_addr = struct_page * page_size as u64 + struct_offset_in_page as u64;

    let mut entries = Vec::new();
    for pid in 0..64u64 {
        let mut page = vec![0u8; page_size];
        if pid == 0 {
            // Plant a guest kernel secret on page 0.
            page[64..96].fill(0xFE);
        } else if pid == struct_page {
            let base = struct_offset_in_page;
            page[base..base + 2].copy_from_slice(&0x1234u16.to_le_bytes());
            // bytes base+2..base+8 remain zero padding
            page[base + 8..base + 16].copy_from_slice(&0xCAFE_BABE_DEAD_BEEFu64.to_le_bytes());
        }
        entries.push((MapKey::Uint(pid), FieldValue::Bytes(Bytes::from(page))));
    }
    let mm = MerkleMap::from_entries(entries).unwrap();
    let arc = ProtoArc::from_node(Arc::new(ProtoNode::new_with_map_scheme(
        RedactionMode::None,
        MapScheme::Radix16V1 {
            threshold: MAP_COLLECTION_THRESHOLD,
        },
        BTreeMap::from([(1u32, FieldValue::MerkleMap(Arc::new(mm)))]),
        Vec::new(),
    )));

    let pages = Pages::new(&arc, 1, page_size as u64, (64 * page_size) as u64);
    let read =
        protoarc_layout::view(&scheme, &pool, desc, &pages, guest_addr).expect("lowering valid");
    let view = read.outcome.expect("valid C struct");
    let decoded_arc = ProtoArc::from_node(Arc::new(view.node));
    assert_eq!(
        decoded_arc.get(&FieldPath::fields(&[1])).unwrap().unwrap(),
        &FieldValue::Scalar(Scalar::Uint64(0x1234))
    );
    assert_eq!(
        decoded_arc.get(&FieldPath::fields(&[2])).unwrap().unwrap(),
        &FieldValue::Scalar(Scalar::Uint64(0xCAFE_BABE_DEAD_BEEF))
    );

    // Prove ONLY `Inner.wide` (field 2, 8 bytes) directly against the guest RAM ProtoArc root!
    let wide_part = &view.parts[&FieldPath::fields(&[2])];
    assert_eq!(wide_part.carrier.bits(), 64);

    let sha = Sha256Alg::new();
    let root = arc.root_hash(&sha).unwrap();
    let proofs = wide_part.carrier.prove_in(&arc, &sha).unwrap();
    assert_eq!(proofs.len(), 1);
    assert_eq!(
        proofs[0].field_proof.path,
        FieldPath::new(vec![PathStep::key(1, struct_page)])
    );
    assert!(verify_field_byte_range_proof(
        root,
        &proofs[0],
        RedactionMode::None
    ));
    assert_eq!(
        proofs[0].range_proof.extract_bytes().unwrap(),
        0xCAFE_BABE_DEAD_BEEFu64.to_le_bytes()
    );

    // Audit three-region disclosure: secret on page 0 has ZERO exposure in the proof!
    let secret_mask = RegionMask::from_path(&FieldPath::new(vec![
        PathStep::key(1, 0u64).with_byte_range(ByteRange::bounded(64, 96)),
    ]));
    let tracker = ExposureTracker::new();
    let audit = tracker.audit_byte_range_proofs(
        "verifier_plane",
        &wide_part.carrier.to_region_mask(),
        &wide_part.read.to_region_mask(),
        &proofs,
        &secret_mask,
        None,
    );
    assert_eq!(audit.carrier_bytes, 8);
    assert_eq!(audit.opened_bytes, 4096);
    assert_eq!(audit.collateral_sensitive_bytes, 0);
    assert!(!audit.has_collateral_sensitive_leak());
}
