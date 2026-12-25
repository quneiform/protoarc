// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Tests for `PatchTree` (`PFD2`), byte overwrites/splices, composition, exact inverses,
//! `SpanBoundDerived` carry-forward / incremental field planning, and quantitative
//! three-region (`Carrier` / `Read` / `Opened`) + collateral-sensitive disclosure accounting.

use std::collections::BTreeMap;
use std::sync::Arc;

use protoarc_tree::{
    BytePatchOp, ByteRange, Bytes, BytesChunkLevels, DerivationId, DerivedCache, DerivedUpdatePlan,
    ExposureTracker, FieldDiff, FieldEdit, FieldPath, FieldValue, MAP_COLLECTION_THRESHOLD, MapKey,
    MapScheme, MerkleMap, PatchError, PatchTree, PathStep, ProtoArc, ProtoNode, RedactionMode,
    RegionMask, Sha256Alg, SpanBoundDerived, provisional_chunk_config,
    verify_field_byte_range_proof,
};

fn build_paged_arc(pages: u64, page_size: usize) -> ProtoArc {
    let entries: Vec<(MapKey, FieldValue)> = (0..pages)
        .map(|pid| {
            let mut buf = vec![0u8; page_size];
            for (i, b) in buf.iter_mut().enumerate() {
                *b = ((pid as usize * 31 + i) & 0xff) as u8;
            }
            (MapKey::Uint(pid), FieldValue::Bytes(Bytes::from(buf)))
        })
        .collect();
    let mm = MerkleMap::from_entries(entries).unwrap();
    ProtoArc::from_node(Arc::new(ProtoNode::new_with_map_scheme(
        RedactionMode::None,
        MapScheme::Radix16V1 {
            threshold: MAP_COLLECTION_THRESHOLD,
        },
        BTreeMap::from([(1u32, FieldValue::MerkleMap(Arc::new(mm)))]),
        Vec::new(),
    )))
}

#[test]
fn patch_tree_pfd2_roundtrip_overlap_rejection_write_mask_and_exact_inverse() {
    let arc0 = build_paged_arc(64, 4096);
    let root0 = arc0.tree_hash();
    let p5 = FieldPath::new(vec![PathStep::key(1, 5u64)]);
    let p9 = FieldPath::new(vec![PathStep::key(1, 9u64)]);

    // Build a PatchTree with two disjoint byte overwrites on page 5 and a splice on page 9.
    let mut patch = PatchTree::new();
    patch
        .insert_byte_overwrite(p5.clone(), 64, Bytes::from_static(b"NEW_HDR!"))
        .unwrap();
    patch
        .insert_byte_overwrite(p5.clone(), 2048, Bytes::from_static(&[0xEE; 16]))
        .unwrap();
    // Overlapping byte range on page 5 MUST be rejected at insert time.
    assert_eq!(
        patch.insert_byte_overwrite(p5.clone(), 68, Bytes::from_static(b"BOOM")),
        Err(PatchError::OverlappingEdit)
    );
    // Whole-field Set colliding with existing byte patch MUST be rejected.
    assert_eq!(
        patch.insert_set(p5.clone(), FieldValue::Bytes(Bytes::from_static(b"x"))),
        Err(PatchError::OverlappingEdit)
    );
    // Length-changing splice on page 9 (replaces 4 bytes [10..14) with 7 bytes -> effect mask [10..∞)).
    patch
        .insert_byte_splice(p9.clone(), 10, 14, Bytes::from_static(b"SPLICED"))
        .unwrap();

    // Verify exact write_mask:
    // - Page 5: ONLY [64..72) and [2048..2064) — NOT [0..64) or [72..2048)!
    // - Page 9: [10..∞) — NOT [0..10)!
    let wm = patch.write_mask();
    assert!(wm.contains(&FieldPath::new(vec![
        PathStep::key(1, 5u64).with_byte_range(ByteRange::bounded(64, 72))
    ])));
    assert!(!wm.contains(&FieldPath::new(vec![
        PathStep::key(1, 5u64).with_byte_range(ByteRange::bounded(0, 64))
    ])));
    assert!(wm.contains(&FieldPath::new(vec![
        PathStep::key(1, 9u64).with_byte_range(ByteRange::bounded(4000, 4096))
    ])));
    assert!(!wm.contains(&FieldPath::new(vec![
        PathStep::key(1, 9u64).with_byte_range(ByteRange::bounded(0, 10))
    ])));

    // Canonical PFD2 wire encoding is dramatically smaller than whole-blob PFD1!
    let pfd2_bytes = patch.encode_pfd2().unwrap();
    assert!(
        pfd2_bytes.len() < 128,
        "PFD2 should carry only patched bytes (got {} B)",
        pfd2_bytes.len()
    );
    let decoded =
        PatchTree::decode_pfd2(&pfd2_bytes, provisional_chunk_config(), RedactionMode::None)
            .unwrap();
    assert_eq!(decoded, patch);

    // Apply with inverse and verify exact restoration of root0!
    let (arc1, inverse) = arc0.fork_patch_with_inverse(&patch).unwrap();
    assert_ne!(arc1.tree_hash(), root0);
    let Some(FieldValue::Bytes(p5_new)) = arc1.get(&p5).unwrap() else {
        panic!("expected bytes on page 5");
    };
    assert_eq!(&p5_new[64..72], b"NEW_HDR!");
    assert_eq!(&p5_new[2048..2064], &[0xEE; 16]);
    assert_eq!(p5_new.len(), 4096);

    let Some(FieldValue::Bytes(p9_new)) = arc1.get(&p9).unwrap() else {
        panic!("expected bytes on page 9");
    };
    assert_eq!(p9_new.len(), 4099);
    assert_eq!(&p9_new[10..17], b"SPLICED");

    let arc_restored = arc1.fork_patch(&inverse).unwrap();
    assert_eq!(
        arc_restored.tree_hash(),
        root0,
        "applying inverse PatchTree MUST restore exact original TreeHash"
    );

    // Also verify BytesChunkLevels in-place update on page 5 matches fresh tree hash!
    let sha = Sha256Alg::new();
    let Some(FieldValue::Bytes(p5_old)) = arc0.get(&p5).unwrap() else {
        panic!("expected old page 5");
    };
    let mut p5_buf = p5_old.to_vec();
    let mut levels =
        BytesChunkLevels::build(&p5_buf, false, provisional_chunk_config(), &sha).unwrap();
    let mut p5_only = PatchTree::new();
    p5_only
        .insert_byte_overwrite(p5.clone(), 64, Bytes::from_static(b"NEW_HDR!"))
        .unwrap();
    assert!(
        p5_only
            .update_chunk_levels_in_place(&p5, &mut p5_buf, &mut levels, &sha)
            .unwrap()
    );
    let arc_p5 = arc0.fork_patch(&p5_only).unwrap();
    let Some(FieldValue::Bytes(p5_after)) = arc_p5.get(&p5).unwrap() else {
        panic!("expected bytes");
    };
    let fresh = BytesChunkLevels::build(p5_after, false, provisional_chunk_config(), &sha).unwrap();
    assert_eq!(levels.root_hash(), fresh.root_hash());
}

#[test]
fn patch_tree_compose_randomized_overwrites_and_splices_matches_sequential_apply() {
    let base = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz".to_vec();
    let leaf = FieldPath::fields(&[1]);
    let arc0 = ProtoArc::empty(RedactionMode::None)
        .fork(&FieldDiff::new(vec![FieldEdit::set(
            leaf.clone(),
            FieldValue::Bytes(Bytes::from(base.clone())),
        )]))
        .unwrap();

    // Deterministic randomized composition tests: `apply(a.compose(b)) == apply(b)(apply(a))`.
    let mut seed = 0xC0DE_5EED_1234_5678u64;
    let mut next_u64 = || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };

    for trial in 0..200 {
        let mut build_rand_patch = |len: usize| -> PatchTree {
            let mut p = PatchTree::new();
            let ops = 1 + (next_u64() as usize % 3);
            let mut cursor = 0usize;
            for _ in 0..ops {
                if cursor >= len {
                    break;
                }
                let gap = (next_u64() as usize) % ((len - cursor).min(8) + 1);
                let start = cursor + gap;
                if start > len {
                    break;
                }
                let span = (next_u64() as usize) % ((len - start).min(6) + 1);
                let end = start + span;
                let new_len = (next_u64() as usize) % 6;
                if span == 0 && new_len == 0 {
                    cursor = end.saturating_add(1);
                    continue;
                }
                let payload: Vec<u8> = (0..new_len)
                    .map(|k| b'a' + (((next_u64() as usize) + k) % 26) as u8)
                    .collect();
                let op = BytePatchOp::splice(start as u64, end as u64, payload).unwrap();
                p.insert_byte_patch(leaf.clone(), op).unwrap();
                cursor = end + 1;
            }
            p
        };

        let pa = build_rand_patch(base.len());
        let arc1 = arc0.fork_patch(&pa).unwrap();
        let len1 = match arc1.get(&leaf).unwrap() {
            Some(FieldValue::Bytes(b)) => b.len(),
            _ => unreachable!(),
        };
        let pb = build_rand_patch(len1);
        let arc2_seq = arc1.fork_patch(&pb).unwrap();

        let composed = pa.compose(&pb).unwrap();
        let arc2_comp = arc0.fork_patch(&composed).unwrap();
        assert_eq!(
            arc2_comp.tree_hash(),
            arc2_seq.tree_hash(),
            "trial {trial}: composed PatchTree diverged from sequential apply!\npa={pa:?}\npb={pb:?}\ncomposed={composed:?}"
        );
    }
}

#[test]
fn span_bound_derived_cache_carry_forward_and_quantitative_three_region_disclosure() {
    // 1. SpanBoundDerived: 3-tier incremental maintenance across PatchTree edits.
    let arc0 = build_paged_arc(64, 4096);
    let root0 = arc0.tree_hash();
    let d_id = DerivationId::from_name("header_and_body_view");

    let f_header = FieldPath::fields(&[10]);
    let f_body = FieldPath::fields(&[11]);
    let r_shape = RegionMask::from_path(&FieldPath::new(vec![
        PathStep::key(1, 1u64).with_byte_range(ByteRange::bounded(0, 16)),
    ]));
    let r_hdr = RegionMask::from_path(&FieldPath::new(vec![
        PathStep::key(1, 1u64).with_byte_range(ByteRange::bounded(16, 48)),
    ]));
    let r_body = RegionMask::from_path(&FieldPath::new(vec![
        PathStep::key(1, 1u64).with_byte_range(ByteRange::bounded(48, 128)),
    ]));
    let r_all = r_shape.union(&r_hdr).union(&r_body);

    let mut cache: DerivedCache<SpanBoundDerived<String>> = DerivedCache::new();
    cache.insert(
        root0,
        d_id,
        SpanBoundDerived {
            value: Arc::new("parsed_v0".to_string()),
            read_mask: r_all,
            shape_mask: r_shape,
            field_read_masks: BTreeMap::from([(f_header.clone(), r_hdr), (f_body.clone(), r_body)]),
        },
    );

    // Edit A: touches page 7 (disjoint from page 1) -> zero-copy CarriedForward!
    let mut patch_disjoint = PatchTree::new();
    patch_disjoint
        .insert_byte_overwrite(
            FieldPath::new(vec![PathStep::key(1, 7u64)]),
            0,
            Bytes::from_static(b"UNRELATED"),
        )
        .unwrap();
    let arc1 = arc0.fork_patch(&patch_disjoint).unwrap();
    assert_eq!(
        cache.plan_or_carry_forward(root0, arc1.tree_hash(), d_id, &patch_disjoint.write_mask()),
        DerivedUpdatePlan::CarriedForward
    );
    assert_eq!(
        cache.peek(arc1.tree_hash(), d_id).unwrap().value.as_str(),
        "parsed_v0"
    );

    // Edit B: overwrites bytes [20..28) inside header on page 1 (disjoint from shape [0..16)) ->
    // IncrementalFields([f_header]) ONLY!
    let mut patch_hdr = PatchTree::new();
    patch_hdr
        .insert_byte_overwrite(
            FieldPath::new(vec![PathStep::key(1, 1u64)]),
            20,
            Bytes::from_static(b"HDR_EDIT"),
        )
        .unwrap();
    let arc2 = arc1.fork_patch(&patch_hdr).unwrap();
    assert_eq!(
        cache.plan_or_carry_forward(
            arc1.tree_hash(),
            arc2.tree_hash(),
            d_id,
            &patch_hdr.write_mask()
        ),
        DerivedUpdatePlan::IncrementalFields(vec![f_header])
    );

    // Edit C: overwrites shape bytes [0..8) on page 1 -> FullRecompute!
    let mut patch_shape = PatchTree::new();
    patch_shape
        .insert_byte_overwrite(
            FieldPath::new(vec![PathStep::key(1, 1u64)]),
            0,
            Bytes::from_static(b"SHAPECHG"),
        )
        .unwrap();
    let arc3 = arc2.fork_patch(&patch_shape).unwrap();
    assert_eq!(
        cache.plan_or_carry_forward(
            arc1.tree_hash(),
            arc3.tree_hash(),
            d_id,
            &patch_shape.write_mask()
        ),
        DerivedUpdatePlan::FullRecompute
    );

    // 2. Quantitative Three-Region Disclosure Accounting (Carrier vs Read vs Opened + Collateral Leak):
    let sha = Sha256Alg::new();
    let root = arc0.root_hash(&sha).unwrap();
    let proof_p1 = arc0
        .prove_byte_range_with(
            &FieldPath::new(vec![PathStep::key(1, 1u64)]),
            ByteRange::bounded(200, 210),
            &sha,
        )
        .unwrap();
    assert!(verify_field_byte_range_proof(
        root,
        &proof_p1,
        RedactionMode::None
    ));

    let carrier = RegionMask::from_path(&FieldPath::new(vec![
        PathStep::key(1, 1u64).with_byte_range(ByteRange::bounded(200, 210)),
    ]));
    let read = RegionMask::from_path(&FieldPath::new(vec![
        PathStep::key(1, 1u64).with_byte_range(ByteRange::bounded(180, 220)),
    ]));

    // Case 2a: Secret sits inside the SAME 4 KiB page (page 1, bytes [40..72)) ->
    // auditor MUST detect 32 bytes of collateral sensitive leakage!
    let secret_same_page = RegionMask::from_path(&FieldPath::new(vec![
        PathStep::key(1, 1u64).with_byte_range(ByteRange::bounded(40, 72)),
    ]));
    let mut tracker = ExposureTracker::new();
    let leak_audit = tracker.audit_byte_range_proofs(
        "external_plane",
        &carrier,
        &read,
        std::slice::from_ref(&proof_p1),
        &secret_same_page,
        None,
    );
    assert_eq!(leak_audit.carrier_bytes, 10);
    assert_eq!(leak_audit.framing_bytes, 30);
    assert_eq!(leak_audit.read_bytes, 40);
    assert_eq!(leak_audit.opened_bytes, 4096);
    assert_eq!(leak_audit.collateral_bytes, 4056);
    assert_eq!(leak_audit.collateral_sensitive_bytes, 32);
    assert!(leak_audit.has_collateral_sensitive_leak());
    assert!((leak_audit.overhead_ratio - 409.6).abs() < 0.01);

    // Case 2b: Secret is isolated on page 0 -> ZERO collateral sensitive leakage!
    let secret_other_page = RegionMask::from_path(&FieldPath::new(vec![
        PathStep::key(1, 0u64).with_byte_range(ByteRange::bounded(40, 72)),
    ]));
    let clean_audit = tracker.audit_byte_range_proofs(
        "external_plane",
        &carrier,
        &read,
        std::slice::from_ref(&proof_p1),
        &secret_other_page,
        None,
    );
    assert_eq!(clean_audit.collateral_sensitive_bytes, 0);
    assert!(!clean_audit.has_collateral_sensitive_leak());
    assert_eq!(clean_audit.novel_bytes, 4096);
    assert_eq!(clean_audit.max_novel_entropy_bits(), 4096 * 8);

    // Record release, then re-audit after an 8-byte PatchTree overwrite on page 1 ->
    // exact novel disclosure drops from 4,096 B to ONLY 8 B (64 novel entropy bits)!
    tracker.record_byte_range_proof_audit("external_plane", &clean_audit, 1, 10);
    let mut small_patch = PatchTree::new();
    small_patch
        .insert_byte_overwrite(
            FieldPath::new(vec![PathStep::key(1, 1u64)]),
            200,
            Bytes::from_static(b"12345678"),
        )
        .unwrap();
    let cut2_audit = tracker.audit_byte_range_proofs(
        "external_plane",
        &carrier,
        &read,
        std::slice::from_ref(&proof_p1),
        &secret_other_page,
        Some(&small_patch.write_mask()),
    );
    assert_eq!(cut2_audit.opened_bytes, 4096);
    assert_eq!(
        cut2_audit.novel_bytes, 8,
        "only the 8 mutated bytes in the already-opened chunk are novel!"
    );
    assert_eq!(cut2_audit.max_novel_entropy_bits(), 64);
}
