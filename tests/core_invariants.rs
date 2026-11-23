use std::collections::BTreeMap;

use protoarc::{
    ArcError, FieldDiff, FieldEdit, FieldMask, FieldPath, FieldValue, MapKey, NodeRef, PathStep,
    ProtoArc, ProtoNode, Scalar, from_wire_raw, to_wire,
};

fn build_order() -> ProtoArc {
    let mut line0 = BTreeMap::new();
    line0.insert(1, FieldValue::string("SKU-A"));
    line0.insert(2, FieldValue::Scalar(Scalar::Uint32(3)));

    let mut line1 = BTreeMap::new();
    line1.insert(1, FieldValue::string("SKU-B"));
    line1.insert(2, FieldValue::Scalar(Scalar::Uint32(1)));

    let mut shipping = BTreeMap::new();
    shipping.insert(1, FieldValue::string("123 Main St"));
    shipping.insert(2, FieldValue::Scalar(Scalar::Int64(500)));

    let mut meta = BTreeMap::new();
    meta.insert(MapKey::from("env"), FieldValue::string("prod"));
    meta.insert(MapKey::from("region"), FieldValue::string("us-west"));

    let mut root = BTreeMap::new();
    root.insert(1, FieldValue::string("ORD-100"));
    root.insert(
        2,
        FieldValue::repeated(vec![
            FieldValue::Message(NodeRef::hot(ProtoNode::new(line0, vec![]))),
            FieldValue::Message(NodeRef::hot(ProtoNode::new(line1, vec![]))),
        ]),
    );
    root.insert(
        3,
        FieldValue::Message(NodeRef::hot(ProtoNode::new(shipping, vec![]))),
    );
    root.insert(4, FieldValue::Map(meta));

    ProtoArc::new(root, vec![])
}

#[test]
fn fork_shares_untouched_siblings_by_arc_ptr() {
    let base = build_order();

    // Edit only lines[0].qty (field 2, index 0, field 2) -> shipping (field 3) and lines[1] must be untouched.
    let edit_path = FieldPath::new(vec![PathStep::index(2, 0), PathStep::field(2)]);
    let diff = FieldDiff::new(vec![FieldEdit::set(
        edit_path.clone(),
        FieldValue::Scalar(Scalar::Uint32(10)),
    )]);

    let forked = base.fork(&diff).expect("fork succeeds");
    assert_ne!(base.digest(), forked.digest());

    // Updated leaf reflects new value; base is unchanged.
    assert_eq!(
        base.get(&edit_path).unwrap(),
        Some(&FieldValue::Scalar(Scalar::Uint32(3)))
    );
    assert_eq!(
        forked.get(&edit_path).unwrap(),
        Some(&FieldValue::Scalar(Scalar::Uint32(10)))
    );

    // Untouched sibling sub-message `shipping` (field 3) is literally the exact same Arc pointer.
    let FieldValue::Message(base_ship) = base.get(&FieldPath::fields(&[3])).unwrap().unwrap() else {
        panic!("expected shipping message");
    };
    let FieldValue::Message(fork_ship) = forked.get(&FieldPath::fields(&[3])).unwrap().unwrap()
    else {
        panic!("expected shipping message");
    };
    assert!(base_ship.ptr_eq(fork_ship));

    // Untouched sibling list element `lines[1]` is also the exact same Arc pointer.
    let line1_path = FieldPath::new(vec![PathStep::index(2, 1)]);
    let FieldValue::Message(base_l1) = base.get(&line1_path).unwrap().unwrap() else {
        panic!("expected line1");
    };
    let FieldValue::Message(fork_l1) = forked.get(&line1_path).unwrap().unwrap() else {
        panic!("expected line1");
    };
    assert!(base_l1.ptr_eq(fork_l1));
}

#[test]
fn canonical_hash_invariant_under_default_omission_and_insertion_order() {
    let mut a = BTreeMap::new();
    a.insert(1, FieldValue::Scalar(Scalar::Int32(42)));
    a.insert(2, FieldValue::string("hi"));

    // Same fields inserted in reverse order + extra proto3 default fields (0, false, "", empty bytes).
    let mut b = BTreeMap::new();
    b.insert(99, FieldValue::Scalar(Scalar::Int32(0)));
    b.insert(98, FieldValue::Scalar(Scalar::Bool(false)));
    b.insert(97, FieldValue::string(""));
    b.insert(96, FieldValue::bytes([]));
    b.insert(2, FieldValue::string("hi"));
    b.insert(1, FieldValue::Scalar(Scalar::Int32(42)));

    let arc_a = ProtoArc::new(a, vec![]);
    let arc_b = ProtoArc::new(b, vec![]);
    assert_eq!(arc_a.digest(), arc_b.digest());
    assert_eq!(arc_a, arc_b);
}

#[test]
fn hot_and_cold_child_produce_identical_parent_digest() {
    let mut child_fields = BTreeMap::new();
    child_fields.insert(1, FieldValue::string("leaf"));
    let child_hot = NodeRef::hot(ProtoNode::new(child_fields, vec![]));
    let child_cold = child_hot.dehydrate();

    let mut parent_hot = BTreeMap::new();
    parent_hot.insert(1, FieldValue::Message(child_hot));

    let mut parent_cold = BTreeMap::new();
    parent_cold.insert(1, FieldValue::Message(child_cold));

    let hot_arc = ProtoArc::new(parent_hot, vec![]);
    let cold_arc = ProtoArc::new(parent_cold, vec![]);
    assert_eq!(hot_arc.digest(), cold_arc.digest());

    // Descending into the cold child fails explicitly with ColdNode.
    let err = cold_arc.get(&FieldPath::fields(&[1, 1])).unwrap_err();
    assert!(matches!(err, ArcError::ColdNode(_)));
}

#[test]
fn field_mask_intersection_and_projection() {
    let base = build_order();

    let shipping_mask = FieldMask::new(vec![FieldPath::fields(&[3])]);
    let line0_diff = FieldDiff::new(vec![FieldEdit::set(
        FieldPath::new(vec![PathStep::index(2, 0), PathStep::field(2)]),
        FieldValue::Scalar(Scalar::Uint32(9)),
    )]);
    let ship_diff = FieldDiff::new(vec![FieldEdit::set(
        FieldPath::fields(&[3, 2]),
        FieldValue::Scalar(Scalar::Int64(999)),
    )]);

    assert!(!line0_diff.intersects(&shipping_mask));
    assert!(ship_diff.intersects(&shipping_mask));

    // Projecting only field 1 keeps field 1 and collapses shipping (field 3) to Cold(Digest).
    let mask = FieldMask::new(vec![FieldPath::fields(&[1])]);
    let projected = base.project(&mask);
    assert_eq!(
        projected.get(&FieldPath::fields(&[1])).unwrap(),
        Some(&FieldValue::string("ORD-100"))
    );
    let FieldValue::Message(ship_ref) = projected.get(&FieldPath::fields(&[3])).unwrap().unwrap()
    else {
        panic!("expected cold shipping ref");
    };
    assert!(ship_ref.as_hot().is_none());
}

#[test]
fn map_key_edit_and_removal() {
    let base = build_order();
    let key_path = FieldPath::new(vec![PathStep::key(4, "env")]);
    assert_eq!(
        base.get(&key_path).unwrap(),
        Some(&FieldValue::string("prod"))
    );

    let diff = FieldDiff::new(vec![
        FieldEdit::set(key_path.clone(), FieldValue::string("staging")),
        FieldEdit::remove(FieldPath::new(vec![PathStep::key(4, "region")])),
    ]);
    let forked = base.fork(&diff).unwrap();
    assert_eq!(
        forked.get(&key_path).unwrap(),
        Some(&FieldValue::string("staging"))
    );
    assert_eq!(
        forked
            .get(&FieldPath::new(vec![PathStep::key(4, "region")]))
            .unwrap(),
        None
    );
}

#[test]
fn wire_roundtrip_preserves_exact_bytes() {
    let base = build_order();
    let wire_bytes = to_wire(&base).expect("encode succeeds");
    assert!(!wire_bytes.is_empty());

    let raw = from_wire_raw(&wire_bytes).expect("decode raw succeeds");
    let re_encoded = to_wire(&raw).expect("re-encode succeeds");
    assert_eq!(wire_bytes, re_encoded);
}
