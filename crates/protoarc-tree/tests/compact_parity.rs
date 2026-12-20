// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

use protoarc_rule::RuleError;
use protoarc_tree::{ArcError, FieldValue, MapKey, MerkleMap, Scalar, Sha256Alg};

#[test]
fn nested_collection_is_a_typed_error() {
    let nested = FieldValue::repeated(vec![FieldValue::Scalar(Scalar::Uint64(1))]);
    let map = MerkleMap::from_entries([(MapKey::Uint(7), nested)]).unwrap();
    assert!(matches!(
        map.root_hash(&Sha256Alg::new()),
        Err(ArcError::Rule(RuleError::NestedCollection))
    ));
}

#[test]
fn batch_order_and_collapse_match_bulk_construction() {
    let val = |i| FieldValue::Scalar(Scalar::Uint64(i));
    let base = MerkleMap::from_entries((0..257).rev().map(|i| (MapKey::Uint(i), val(i)))).unwrap();
    let before = base.tree_hash();
    let mut changes: Vec<_> = (0..257).map(|i| (MapKey::Uint(i), None)).collect();
    changes.extend([
        (MapKey::Uint(11), Some(val(3))),
        (MapKey::Uint(11), None),
        (MapKey::Uint(11), Some(val(4))),
    ]);
    let next = base.fork_batch(&changes).unwrap();
    let expected = MerkleMap::from_entries([(MapKey::Uint(11), val(4))]).unwrap();
    assert_eq!(next.len(), 1);
    assert_eq!(next.tree_hash(), expected.tree_hash());
    assert_eq!(base.tree_hash(), before);
    assert_eq!(
        next.remove(&MapKey::Uint(11)).tree_hash(),
        MerkleMap::empty().tree_hash()
    );
}
