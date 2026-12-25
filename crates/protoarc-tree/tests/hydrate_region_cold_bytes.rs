// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Regression tests verifying `hydrate_region` hydrates `FieldValue::ColdBytes` and
//! `FieldValue::ColdString` at top level, inside `Repeated`, inside inline `Map`, and inside
//! `Radix16V1` `MerkleMap` (e.g., QOS `Machine.pages[k]`) — including via `ByteRange` masks —
//! while leaving disjoint cold siblings untouched.

use std::collections::BTreeMap;
use std::sync::Arc;

use bytes::Bytes;
use protoarc_rule::ByteRange;
use protoarc_tree::{
    DecodeOptions, FieldPath, FieldValue, MAP_COLLECTION_THRESHOLD, MapKey, MapScheme, MemStore,
    MerkleMap, PathStep, ProtoArc, ProtoNode, RedactionMode, RegionMask, hydrate_region,
};

fn big_bytes(tag: u8, len: usize) -> Bytes {
    let mut v = vec![tag; len];
    v[0] = tag.wrapping_add(1);
    v[len - 1] = tag.wrapping_add(2);
    Bytes::from(v)
}

fn big_string(tag: char, len: usize) -> Arc<str> {
    let s: String = std::iter::repeat_n(tag, len).collect();
    Arc::from(s)
}

#[test]
fn hydrate_region_hydrates_top_level_and_collection_cold_bytes_and_strings() {
    // Payloads > 64 KiB (default inline_bytes_threshold) dehydrate to ColdBytes / ColdString.
    let len = 80 * 1024;
    let b1 = big_bytes(0x11, len);
    let b2 = big_bytes(0x22, len);
    let s1 = big_string('A', len);
    let rep0 = big_bytes(0x33, len);
    let rep1 = big_bytes(0x44, len);
    let map_a = big_bytes(0x55, len);
    let map_b = big_bytes(0x66, len);

    let arc = ProtoArc::from_node(Arc::new(ProtoNode::new(
        RedactionMode::None,
        BTreeMap::from([
            (1, FieldValue::Bytes(b1.clone())),
            (2, FieldValue::Bytes(b2.clone())),
            (3, FieldValue::String(Arc::clone(&s1))),
            (
                4,
                FieldValue::Repeated(Arc::from(vec![
                    FieldValue::Bytes(rep0.clone()),
                    FieldValue::Bytes(rep1.clone()),
                ])),
            ),
            (
                5,
                FieldValue::Map(Arc::new(BTreeMap::from([
                    (MapKey::String("a".into()), FieldValue::Bytes(map_a.clone())),
                    (MapKey::String("b".into()), FieldValue::Bytes(map_b.clone())),
                ]))),
            ),
        ]),
        Vec::new(),
    )));

    let store = MemStore::new();
    let root = arc.dehydrate(&store).unwrap();
    let cold = ProtoArc::from_cold(root, &store, RedactionMode::None).unwrap();

    // Confirm leaves are cold after from_cold.
    assert!(matches!(
        cold.root().get_field(1),
        Some(FieldValue::ColdBytes(_))
    ));
    assert!(matches!(
        cold.root().get_field(2),
        Some(FieldValue::ColdBytes(_))
    ));
    assert!(matches!(
        cold.root().get_field(3),
        Some(FieldValue::ColdString(_))
    ));

    // Hydrate #1, #3, #4[1], and #5["a"] — leaving #2, #4[0], and #5["b"] cold.
    let mask = RegionMask::from_path(&FieldPath::fields(&[1]))
        .union(&RegionMask::from_path(&FieldPath::fields(&[3])))
        .union(&RegionMask::from_path(&FieldPath::new(vec![
            PathStep::index(4, 1),
        ])))
        .union(&RegionMask::from_path(&FieldPath::new(vec![
            PathStep::key(5, MapKey::String("a".into())),
        ])));

    let hyd = hydrate_region(&cold, &mask, &store).unwrap();
    assert_eq!(hyd.tree_hash(), root);

    // Selected fields are hot with exact bytes/string.
    assert_eq!(hyd.root().get_field(1), Some(&FieldValue::Bytes(b1)));
    assert_eq!(hyd.root().get_field(3), Some(&FieldValue::String(s1)));
    // Disjoint #2 stays cold!
    assert!(matches!(
        hyd.root().get_field(2),
        Some(FieldValue::ColdBytes(_))
    ));

    // Repeated #4[0] stays cold, #4[1] is hot.
    let Some(FieldValue::Repeated(items)) = hyd.root().get_field(4) else {
        panic!("expected repeated");
    };
    assert!(matches!(items[0], FieldValue::ColdBytes(_)));
    assert_eq!(items[1], FieldValue::Bytes(rep1));

    // Inline Map #5["a"] is hot, #5["b"] stays cold.
    let Some(FieldValue::Map(m)) = hyd.root().get_field(5) else {
        panic!("expected map");
    };
    assert_eq!(
        m.get(&MapKey::String("a".into())),
        Some(&FieldValue::Bytes(map_a))
    );
    assert!(matches!(
        m.get(&MapKey::String("b".into())),
        Some(FieldValue::ColdBytes(_))
    ));
}

#[test]
fn hydrate_region_hydrates_radix16_merkle_map_cold_bytes_and_byte_range() {
    // Simulate a Radix16V1 page map (`map<uint64, bytes>`) whose entries exceed
    // inline_bytes_threshold so each page dehydrates to `FieldValue::ColdBytes`.
    let page_len = 80 * 1024;
    let mut entries = Vec::new();
    let mut expected_pages = BTreeMap::new();
    for pid in 0u64..32 {
        let data = big_bytes(pid as u8, page_len);
        expected_pages.insert(pid, data.clone());
        entries.push((MapKey::Uint(pid), FieldValue::Bytes(data)));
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

    let store = MemStore::new();
    let root = arc.dehydrate(&store).unwrap();
    let opts = DecodeOptions::default().with_map_scheme(MapScheme::Radix16V1 {
        threshold: MAP_COLLECTION_THRESHOLD,
    });
    let cold = ProtoArc::from_cold_with(root, &store, &opts, RedactionMode::None).unwrap();

    // Hydrate page 5 (whole key) and page 19 (via a ByteRange mask `[0..8)`).
    let mut step19 = PathStep::key(1, MapKey::Uint(19));
    step19.byte_range = Some(ByteRange::new(0, Some(8)));
    let mask = RegionMask::from_path(&FieldPath::new(vec![PathStep::key(1, MapKey::Uint(5))]))
        .union(&RegionMask::from_path(&FieldPath::new(vec![step19])));

    let hyd = hydrate_region(&cold, &mask, &store).unwrap();
    assert_eq!(hyd.tree_hash(), root);

    let Some(FieldValue::MerkleMap(hyd_mm)) = hyd.root().get_field(1) else {
        panic!("expected MerkleMap");
    };
    assert_eq!(
        hyd_mm.get(&MapKey::Uint(5)),
        Some(&FieldValue::Bytes(expected_pages[&5].clone()))
    );
    assert_eq!(
        hyd_mm.get(&MapKey::Uint(19)),
        Some(&FieldValue::Bytes(expected_pages[&19].clone()))
    );
    // Untouched pages were never hydrated to hot Bytes.
    assert!(
        !matches!(hyd_mm.get(&MapKey::Uint(0)), Some(FieldValue::Bytes(_))),
        "untouched page 0 should remain cold"
    );
}
