// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The size of a field proof, counted by hand.

use std::collections::BTreeMap;
use std::sync::Arc;

use protoarc_arcstar::field_proof_size;
use protoarc_tree::{
    FieldPath, FieldValue, MapKey, NodeRef, PathStep, ProtoArc, ProtoNode, RedactionMode, Scalar,
    UnknownField, WireType,
};

fn number(value: u64) -> FieldValue {
    FieldValue::Scalar(Scalar::Uint64(value))
}

fn arc(fields: Vec<(u32, FieldValue)>, unknown: Vec<UnknownField>) -> ProtoArc {
    let fields = fields.into_iter().collect::<BTreeMap<_, _>>();
    let node = ProtoNode::new(RedactionMode::None, fields, unknown);
    ProtoArc::from_node(Arc::new(node))
}

#[track_caller]
fn size(arc: &ProtoArc, path: Vec<PathStep>) -> usize {
    let proof = arc.prove(&FieldPath::new(path)).expect("proof");
    field_proof_size(&proof).expect("a form this version knows")
}

#[test]
fn values_digests_and_steps_are_counted() {
    let inner = || FieldValue::Message(NodeRef::hot(ProtoNode::empty(RedactionMode::None)));
    let map = BTreeMap::from([
        (MapKey::String("abc".into()), number(1)),
        (MapKey::String("de".into()), FieldValue::bytes([0; 6])),
    ]);
    let arc = arc(
        vec![
            (1, FieldValue::bytes([7; 20])),
            (2, number(1)),
            (3, FieldValue::string("hello")),
            (4, inner()),
            // Over the inline threshold, so its digest is carried.
            (5, FieldValue::bytes(vec![7; 100_000])),
            (6, FieldValue::repeated(vec![number(1), number(2), inner()])),
            (7, FieldValue::map(map)),
            // A collection, by its digest.
            (8, FieldValue::repeated((0..1000).map(number).collect())),
        ],
        vec![UnknownField::new(99, WireType::Varint, vec![1, 2])],
    );
    let [bytes, scalar, string, message, large, list] = [20, 8, 5, 32, 32, 8 + 8 + 32];
    let map = (3 + 8) + (2 + 6);
    let (collection, unknown) = (32, 2);
    let all = bytes + scalar + string + message + large + list + map + collection + unknown;
    // The value proven is one of them.
    assert_eq!(size(&arc, vec![PathStep::field(1)]), all + 4);
    assert_eq!(size(&arc, vec![PathStep::field(4)]), all + 4);
    assert_eq!(size(&arc, vec![PathStep::index(6, 1)]), all + 4);
    // The key of the entry proven is in the path, so it is not carried beside it.
    assert_eq!(
        size(&arc, vec![PathStep::key(7, MapKey::String("abc".into()))]),
        all - 3 + 4
    );
    // The large value itself is proven, not its digest.
    assert_eq!(size(&arc, vec![PathStep::field(5)]), all - 32 + 100_000 + 4);
}

#[test]
fn a_collection_path_is_counted() {
    let digest = FieldValue::Message(NodeRef::hot(ProtoNode::empty(RedactionMode::None)));
    // 256 messages are four levels of groups of four, so three siblings on each.
    let arc = arc(vec![(1, FieldValue::repeated(vec![digest; 256]))], vec![]);
    let expected = 32 + 4 * 3 * 32 + 4;
    assert_eq!(size(&arc, vec![PathStep::index(1, 77)]), expected);
}
