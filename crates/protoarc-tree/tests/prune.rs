// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Root-preserving prune built on `drop`.
//!
//! `project` kept the root only when every hidden field was a message, and refused
//! subscripts. Its counterpart is a mode `PLAIN_HASH` `drop`: the root is unchanged for every
//! field kind, and subscripts hide exactly what they name. Under `NONE` the same `drop` omits
//! the value and the root changes.

use std::collections::BTreeMap;

use protoarc_tree::{
    Blake3Alg, FieldKind, FieldKindTable, FieldKindTag, FieldPath, FieldValue, HasherAlg, MapKey,
    Mask, NodeRef, PathStep, ProtoArc, ProtoNode, RedactionMode, Scalar, ScalarKind, Sha256Alg,
    StubKind, ValueKind,
};

const PH: RedactionMode = RedactionMode::PlainHash;

fn order(mode: RedactionMode) -> ProtoArc {
    let line = |sku: &str| {
        let mut f = BTreeMap::new();
        f.insert(1, FieldValue::string(sku));
        FieldValue::Message(NodeRef::hot(ProtoNode::new(mode, f, vec![])))
    };
    let mut ship = BTreeMap::new();
    ship.insert(1, FieldValue::string("1 Quay Street"));
    let mut tags = BTreeMap::new();
    tags.insert(MapKey::from("k"), FieldValue::string("v"));
    tags.insert(MapKey::from("j"), FieldValue::string("w"));

    let mut root = BTreeMap::new();
    root.insert(1, FieldValue::Scalar(Scalar::Int32(7)));
    root.insert(
        2,
        FieldValue::repeated(vec![line("L0"), line("L1"), line("L2")]),
    );
    root.insert(
        3,
        FieldValue::Message(NodeRef::hot(ProtoNode::new(mode, ship, vec![]))),
    );
    root.insert(4, FieldValue::map(tags));
    root.insert(5, FieldValue::bytes(vec![0xAB; 1000]));
    root.insert(
        6,
        FieldValue::repeated(
            (0..40)
                .map(|i| FieldValue::string(format!("s{i}")))
                .collect(),
        ),
    );
    root.insert(7, FieldValue::string("short"));
    ProtoArc::new(mode, root, vec![])
}

fn kinds() -> FieldKindTable {
    let mut t = FieldKindTable::new();
    let root = t.root();
    let line = t.message();
    let ship = t.message();
    use FieldKind::*;
    t.field(root, 1, Singular(ValueKind::Scalar(ScalarKind::Int32)))
        .unwrap()
        .field(root, 2, List(ValueKind::Message(line)))
        .unwrap()
        .field(root, 3, Singular(ValueKind::Message(ship)))
        .unwrap()
        .field(root, 4, Map(ValueKind::String))
        .unwrap()
        .field(root, 5, Singular(ValueKind::Bytes))
        .unwrap()
        .field(root, 6, List(ValueKind::String))
        .unwrap()
        .field(root, 7, Singular(ValueKind::String))
        .unwrap()
        // Declared and never set, for a `drop` that reaches nothing; a `drop` path must name
        // a declared field.
        .field(root, 9, Singular(ValueKind::Message(ship)))
        .unwrap()
        .field(line, 1, Singular(ValueKind::String))
        .unwrap()
        .field(ship, 1, Singular(ValueKind::String))
        .unwrap();
    t
}

/// `true` when a stub sits anywhere in `node`. `ProtoArc`'s `==` compares roots, which a
/// `PLAIN_HASH` stub keeps, so the tests look for the stubs themselves.
fn hidden_below(node: &ProtoNode) -> bool {
    fn value(v: &FieldValue) -> bool {
        match v {
            FieldValue::Stub(_) => true,
            FieldValue::Message(NodeRef::Hot(n)) => hidden_below(n),
            FieldValue::Repeated(items) => items.iter().any(value),
            FieldValue::Map(m) => m.values().any(value),
            _ => false,
        }
    }
    node.fields().values().any(value)
}

/// Every field kind: scalar, list of messages, message, map, chunked bytes, list collection
/// of strings, inline string; and inside them an element, a map entry and a message field.
fn every_kind() -> Vec<Vec<PathStep>> {
    vec![
        vec![PathStep::field(1)],
        vec![PathStep::field(2)],
        vec![PathStep::field(3)],
        vec![PathStep::field(4)],
        vec![PathStep::field(5)],
        vec![PathStep::field(6)],
        vec![PathStep::field(7)],
        vec![PathStep::index(2, 2)],
        vec![PathStep::index(2, 2), PathStep::field(1)],
        vec![PathStep::key(4, "k")],
        vec![PathStep::index(6, 30)],
        vec![PathStep::field(3), PathStep::field(1)],
    ]
}

/// Was `project_root_hash_kept_when_only_messages_hidden_and_changed_when_a_scalar_is_hidden`:
/// a `PLAIN_HASH` `drop` keeps the root for every field kind, where `project` kept it
/// only for messages; under `NONE` the value is omitted and the root changes.
#[test]
fn plain_hash_drop_keeps_the_root_for_every_field_kind() {
    let k = kinds();
    let ph = order(PH);
    let none = order(RedactionMode::None);
    for steps in every_kind() {
        let p = FieldPath::new(steps.clone());
        let hidden = ph.drop(std::slice::from_ref(&p), &k).unwrap();
        assert_eq!(hidden.tree_hash(), ph.tree_hash(), "{steps:?}");
        assert!(
            hidden_below(hidden.root()),
            "{steps:?}: something was hidden"
        );

        let omitted = none.drop(std::slice::from_ref(&p), &k).unwrap();
        assert_ne!(omitted.tree_hash(), none.tree_hash(), "{steps:?}");
    }
    // All at once, under SHA-256 and BLAKE3.
    let sha = Sha256Alg::new();
    let blake = Blake3Alg::new();
    let algs: [&dyn HasherAlg; 2] = [&sha, &blake];
    let all: Vec<FieldPath> = every_kind().into_iter().map(FieldPath::new).collect();
    let hidden = ph.apply_with(&Mask::dropping(all), &k, &algs).unwrap();
    assert_eq!(hidden.roots(&algs).unwrap(), ph.roots(&algs).unwrap());
}

/// Was `project_refuses_subscripts_on_repeated_and_map_fields`: `drop` takes subscripts and
/// hides exactly the element or entry named, and a path the walk does not reach (field 9 is
/// absent) has no effect.
#[test]
fn drop_takes_subscripts_on_repeated_and_map_fields() {
    let k = kinds();
    let ph = order(PH);
    let element = ph
        .drop(&[FieldPath::new(vec![PathStep::index(2, 2)])], &k)
        .unwrap();
    let Some(FieldValue::Repeated(items)) = element.root().get_field(2) else {
        panic!("lines")
    };
    assert_eq!(items.len(), 3);
    assert!(matches!(items[2], FieldValue::Stub(_)));
    assert!(matches!(items[0], FieldValue::Message(_)));

    let inside = ph
        .drop(
            &[FieldPath::new(vec![
                PathStep::index(2, 2),
                PathStep::field(1),
            ])],
            &k,
        )
        .unwrap();
    let Some(FieldValue::Repeated(items)) = inside.root().get_field(2) else {
        panic!("lines")
    };
    let FieldValue::Message(NodeRef::Hot(l2)) = &items[2] else {
        panic!("L2 stays a message")
    };
    assert!(matches!(l2.get_field(1), Some(FieldValue::Stub(_))));

    let entry = ph
        .drop(&[FieldPath::new(vec![PathStep::key(4, "k")])], &k)
        .unwrap();
    let Some(FieldValue::Map(m)) = entry.root().get_field(4) else {
        panic!("tags")
    };
    assert!(matches!(m[&MapKey::from("k")], FieldValue::Stub(_)));
    assert_eq!(m[&MapKey::from("j")], FieldValue::string("w"));

    let unreached = ph
        .drop(
            &[FieldPath::new(vec![
                PathStep::field(9),
                PathStep::index(1, 0),
            ])],
            &k,
        )
        .unwrap();
    assert!(!hidden_below(unreached.root()), "nothing was hidden");
}

/// Was `project_returns_the_subscript_error`: the same `drop` of `lines[0]` now gives an
/// element stub of kind message, and the root is unchanged.
#[test]
fn drop_of_an_element_is_an_element_stub() {
    let k = kinds();
    let ph = order(PH);
    let out = ph
        .drop(&[FieldPath::new(vec![PathStep::index(2, 0)])], &k)
        .unwrap();
    assert_eq!(out.tree_hash(), ph.tree_hash());
    let Some(FieldValue::Repeated(items)) = out.root().get_field(2) else {
        panic!("lines")
    };
    let FieldValue::Stub(stub) = &items[0] else {
        panic!("an element stub")
    };
    assert_eq!(stub.kind(), StubKind::Value(FieldKindTag::Message));
}
