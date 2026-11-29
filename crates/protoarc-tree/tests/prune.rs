//! `ProtoArc::project` / `project_with` as a structural prune (E4.A2).

use std::collections::BTreeMap;

use protoarc_tree::{
    ArcError, FieldMask, FieldPath, FieldValue, MapKey, NodeRef, PathStep, ProtoArc, ProtoNode,
    RedactionMode, Scalar, Sha256Alg,
};

fn order() -> ProtoArc {
    let line = |sku: &str| {
        let mut f = BTreeMap::new();
        f.insert(1, FieldValue::string(sku));
        FieldValue::Message(NodeRef::hot(ProtoNode::new(RedactionMode::None, f, vec![])))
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
        FieldValue::Message(NodeRef::hot(ProtoNode::new(
            RedactionMode::None,
            ship,
            vec![],
        ))),
    );
    root.insert(4, FieldValue::map(tags));
    ProtoArc::new(RedactionMode::None, root, vec![])
}

#[test]
fn project_root_hash_kept_when_only_messages_hidden_and_changed_when_a_scalar_is_hidden() {
    let arc = order();

    // Hiding only `shipping` (a message): it becomes a Cold hash and the root hash survives.
    let messages_hidden = arc
        .project(&FieldMask::new(vec![
            FieldPath::fields(&[1]),
            FieldPath::fields(&[2]),
            FieldPath::fields(&[4]),
        ]))
        .unwrap();
    assert_eq!(messages_hidden.tree_hash(), arc.tree_hash());
    assert!(matches!(
        messages_hidden.get(&FieldPath::fields(&[3])).unwrap(),
        Some(FieldValue::Message(NodeRef::Cold(_)))
    ));

    // Hiding the scalar `1` drops it, so the root hash changes.
    let scalar_hidden = arc
        .project(&FieldMask::new(vec![
            FieldPath::fields(&[2]),
            FieldPath::fields(&[3]),
            FieldPath::fields(&[4]),
        ]))
        .unwrap();
    assert!(
        scalar_hidden
            .get(&FieldPath::fields(&[1]))
            .unwrap()
            .is_none()
    );
    assert_ne!(scalar_hidden.tree_hash(), arc.tree_hash());
}

#[test]
fn project_refuses_subscripts_on_repeated_and_map_fields() {
    let arc = order();
    let sha = Sha256Alg::new();
    for (path, field_number) in [
        (vec![PathStep::index(2, 2)], 2),
        (vec![PathStep::index(2, 2), PathStep::field(1)], 2),
        (vec![PathStep::key(4, "k")], 4),
        // A subscript deeper in the path is refused even where the walk would not reach it.
        (vec![PathStep::field(9), PathStep::index(1, 0)], 1),
    ] {
        let err = arc
            .project_with(&FieldMask::new(vec![FieldPath::new(path.clone())]), &[&sha])
            .unwrap_err();
        assert_eq!(err, ArcError::SubscriptInPrune { field_number }, "{path:?}");
    }
}

#[test]
fn project_returns_the_subscript_error() {
    let err = order()
        .project(&FieldMask::new(vec![FieldPath::new(vec![
            PathStep::index(2, 0),
        ])]))
        .unwrap_err();
    assert_eq!(err, ArcError::SubscriptInPrune { field_number: 2 });
}
