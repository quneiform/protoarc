// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! ProtoArc 0.8 `Radix16V1` `MerkleMap` parity across `select`, `drop`, `apply`, and
//! `select_hydrating` (`O(k log_16 N)` selective key-path hydration).

use std::collections::BTreeMap;
use std::sync::Arc;

use protoarc_tree::{
    CountingBlockStore, DecodeOptions, FieldKind, FieldKindTable, FieldPath, FieldValue, MapKey,
    MapScheme, Mask, MemStore, NodeRef, PathStep, ProtoArc, ProtoNode, RedactionMode, ScalarKind,
    ValueKind,
};

fn build_radix_map_tree_and_kinds() -> (ProtoArc, FieldKindTable) {
    let mut kinds = FieldKindTable::new();
    let root_id = kinds.root();
    let entry_id = kinds.message();
    kinds
        .field(root_id, 1, FieldKind::Singular(ValueKind::String))
        .unwrap();
    kinds
        .field(root_id, 2, FieldKind::Map(ValueKind::Message(entry_id)))
        .unwrap();
    kinds
        .field(
            entry_id,
            1,
            FieldKind::Singular(ValueKind::Scalar(ScalarKind::Uint64)),
        )
        .unwrap();
    kinds
        .field(entry_id, 2, FieldKind::Singular(ValueKind::Bytes))
        .unwrap();

    let mut entries = BTreeMap::new();
    for i in 0..48u64 {
        let mut child_fields = BTreeMap::new();
        child_fields.insert(1, FieldValue::Scalar(protoarc_tree::Scalar::Uint64(i * 10)));
        child_fields.insert(2, FieldValue::bytes(vec![(i & 0xFF) as u8; 2_048]));
        let child = ProtoNode::new(RedactionMode::None, child_fields, Vec::new());
        entries.insert(
            MapKey::String(format!("entry-{i:03}")),
            FieldValue::Message(NodeRef::hot(child)),
        );
    }

    let mut root_fields = BTreeMap::new();
    root_fields.insert(1, FieldValue::string("cohort-08"));
    root_fields.insert(2, FieldValue::map(entries));
    let arc = ProtoArc::new(RedactionMode::None, root_fields, Vec::new())
        .with_map_scheme(MapScheme::Radix16V1 { threshold: 8 })
        .expect("promote to Radix16V1");
    (arc, kinds)
}

#[test]
fn select_and_drop_preserve_radix16_scheme_and_promote_or_demote_by_threshold() {
    let (arc, kinds) = build_radix_map_tree_and_kinds();
    let orig_mm = match arc.root().get_field(2).unwrap() {
        FieldValue::MerkleMap(mm) => Arc::clone(mm),
        other => panic!("expected MerkleMap, got {other:?}"),
    };

    // 1. Empty mask keeps the exact `Arc<MerkleMap>` pointer and `Radix16V1` scheme.
    let whole = arc.apply(&Mask::default(), &kinds).expect("whole apply");
    assert_eq!(whole.map_scheme(), MapScheme::Radix16V1 { threshold: 8 });
    match whole.root().get_field(2).unwrap() {
        FieldValue::MerkleMap(mm) => assert!(Arc::ptr_eq(&orig_mm, mm)),
        other => panic!("expected shared MerkleMap, got {other:?}"),
    }

    // 2. Dropping 2 keys leaves 46 > 8 entries -> stays `FieldValue::MerkleMap` under `Radix16V1`.
    let drop_two = arc
        .drop(
            &[
                FieldPath::new(vec![PathStep::key(2, MapKey::String("entry-001".into()))]),
                FieldPath::new(vec![PathStep::key(2, MapKey::String("entry-002".into()))]),
            ],
            &kinds,
        )
        .expect("drop two keys");
    assert_eq!(drop_two.map_scheme(), MapScheme::Radix16V1 { threshold: 8 });
    match drop_two.root().get_field(2).unwrap() {
        FieldValue::MerkleMap(mm) => assert_eq!(mm.len(), 46),
        other => panic!("expected promoted MerkleMap of len 46, got {other:?}"),
    }

    // 3. Wildcard sub-field projection (`map[*].field_1`, dropping `field_2`) keeps all 48 keys as MerkleMap!
    let proj_counters = arc
        .select(
            &[FieldPath::new(vec![
                PathStep::wildcard(2),
                PathStep::field(1),
            ])],
            &kinds,
        )
        .expect("wildcard map projection");
    match proj_counters.root().get_field(2).unwrap() {
        FieldValue::MerkleMap(mm) => assert_eq!(mm.len(), 48),
        other => panic!("expected MerkleMap after wildcard projection, got {other:?}"),
    }
    assert_eq!(
        proj_counters
            .get(&FieldPath::new(vec![
                PathStep::key(2, MapKey::String("entry-010".into())),
                PathStep::field(2),
            ]))
            .unwrap(),
        None
    );

    // 4. Selecting 2 specific keys (2 <= threshold 8) demotes cleanly to inline `FieldValue::Map`
    //    while preserving `MapScheme::Radix16V1` on the enclosing node.
    let sel_two = arc
        .select(
            &[
                FieldPath::new(vec![PathStep::key(2, MapKey::String("entry-007".into()))]),
                FieldPath::new(vec![PathStep::key(2, MapKey::String("entry-042".into()))]),
            ],
            &kinds,
        )
        .expect("select two keys");
    assert_eq!(sel_two.map_scheme(), MapScheme::Radix16V1 { threshold: 8 });
    match sel_two.root().get_field(2).unwrap() {
        FieldValue::Map(m) => assert_eq!(m.len(), 2),
        other => panic!("expected demoted inline Map of len 2, got {other:?}"),
    }
}

#[test]
fn select_hydrating_single_key_from_cold_radix16_map_reads_sublinear_blocks() {
    let (hot, kinds) = build_radix_map_tree_and_kinds();
    let store = CountingBlockStore::new(MemStore::new());
    let root_hash = hot.dehydrate(&store).expect("dehydrate");

    let opts = DecodeOptions::untrusted().with_map_scheme(hot.map_scheme());
    let cold = ProtoArc::from_cold_with(root_hash, &store, &opts, RedactionMode::None)
        .expect("from_cold_with");

    let target = FieldPath::new(vec![
        PathStep::key(2, MapKey::String("entry-019".into())),
        PathStep::field(1),
    ]);

    // Non-hydrating select on cold MerkleMap fails closed with ColdNode.
    assert!(cold.select(std::slice::from_ref(&target), &kinds).is_err());

    // Hydrating select for one key reads ONLY its O(log_16 N) radix spine + entry node
    // (nowhere near the 48 x 2 KiB = 96 KiB across all 48 entries!).
    store.reset_counters();
    let hydrated_sel = cold
        .select_hydrating(std::slice::from_ref(&target), &kinds, &store, &opts)
        .expect("select_hydrating single key");
    let hot_sel = hot
        .select(std::slice::from_ref(&target), &kinds)
        .expect("hot select single key");

    assert_eq!(hydrated_sel.tree_hash(), hot_sel.tree_hash());
    assert!(
        store.counters().bytes_read < 8_000,
        "expected selective O(log_16 N) hydration (< 8 KiB out of ~100 KiB map), read {} bytes",
        store.counters().bytes_read
    );
}
