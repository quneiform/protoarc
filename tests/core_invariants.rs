// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::collections::BTreeMap;

use buffa::Message as _;
use buffa_descriptor::DescriptorPool;
use buffa_descriptor::generated::descriptor::{
    DescriptorProto, FieldDescriptorProto, FileDescriptorProto, FileDescriptorSet,
    field_descriptor_proto,
};
use protoarc::{
    ArcError, EditOp, FieldDiff, FieldEdit, FieldKind, FieldKindTable, FieldPath, FieldValue,
    HashAlgorithm, MapKey, NodeRef, PathStep, ProofValue, ProtoArc, ProtoArcWireExt, ProtoNode,
    RedactionMode, Scalar, ValueKind, build_4ary_merkle_tree, from_wire_raw, merkle_4ary_path,
    to_wire_raw, verify_collection_proof, verify_proof,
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
            FieldValue::Message(NodeRef::hot(ProtoNode::new(
                RedactionMode::None,
                line0,
                vec![],
            ))),
            FieldValue::Message(NodeRef::hot(ProtoNode::new(
                RedactionMode::None,
                line1,
                vec![],
            ))),
        ]),
    );
    root.insert(
        3,
        FieldValue::Message(NodeRef::hot(ProtoNode::new(
            RedactionMode::None,
            shipping,
            vec![],
        ))),
    );
    root.insert(4, FieldValue::map(meta));

    ProtoArc::new(RedactionMode::None, root, vec![])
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
    assert_ne!(base.tree_hash(), forked.tree_hash());
    assert_eq!(base.tree_hash().algorithm(), HashAlgorithm::Sha256);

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
    let FieldValue::Message(base_ship) = base.get(&FieldPath::fields(&[3])).unwrap().unwrap()
    else {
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
fn explicit_default_presence_is_preserved_and_distinct_from_remove() {
    let mut base_fields = BTreeMap::new();
    base_fields.insert(1, FieldValue::Scalar(Scalar::Int32(42)));
    let base = ProtoArc::new(RedactionMode::None, base_fields, vec![]);

    let p1 = FieldPath::fields(&[1]);
    let p2 = FieldPath::fields(&[2]);
    let p3 = FieldPath::fields(&[3]);
    let p4 = FieldPath::fields(&[4]);

    // Setting field 1 to Int32(0) must keep it explicitly present, distinct from Remove.
    let set_zero = base
        .fork(&FieldDiff::new(vec![FieldEdit::set(
            p1.clone(),
            FieldValue::Scalar(Scalar::Int32(0)),
        )]))
        .unwrap();
    let removed = base
        .fork(&FieldDiff::new(vec![FieldEdit::remove(p1.clone())]))
        .unwrap();

    assert_eq!(
        set_zero.get(&p1).unwrap(),
        Some(&FieldValue::Scalar(Scalar::Int32(0)))
    );
    assert_eq!(removed.get(&p1).unwrap(), None);
    assert_ne!(set_zero.tree_hash(), removed.tree_hash());
    assert_ne!(set_zero, removed);

    // Explicitly setting Bool(false), "", and b"" also preserves presence.
    let with_defaults = set_zero
        .fork(&FieldDiff::new(vec![
            FieldEdit::set(p2.clone(), FieldValue::Scalar(Scalar::Bool(false))),
            FieldEdit::set(p3.clone(), FieldValue::string("")),
            FieldEdit::set(p4.clone(), FieldValue::bytes([])),
        ]))
        .unwrap();
    assert_eq!(
        with_defaults.get(&p2).unwrap(),
        Some(&FieldValue::Scalar(Scalar::Bool(false)))
    );
    assert_eq!(
        with_defaults.get(&p3).unwrap(),
        Some(&FieldValue::string(""))
    );
    assert_eq!(
        with_defaults.get(&p4).unwrap(),
        Some(&FieldValue::bytes([]))
    );
    assert_ne!(with_defaults.tree_hash(), set_zero.tree_hash());

    // Merkle proofs verify for explicitly-present default values.
    let proof = with_defaults.prove(&p1).expect("prove zero scalar");
    assert_eq!(proof.value, ProofValue::Scalar(Scalar::Int32(0)));
    assert!(verify_proof(
        with_defaults.tree_hash(),
        &proof,
        RedactionMode::None
    ));
}

#[test]
fn hot_and_cold_child_produce_identical_parent_tree_hash() {
    let mut child_fields = BTreeMap::new();
    child_fields.insert(1, FieldValue::string("leaf"));
    let child_hot = NodeRef::hot(ProtoNode::new(RedactionMode::None, child_fields, vec![]));
    let child_cold = child_hot.dehydrate();

    let mut parent_hot = BTreeMap::new();
    parent_hot.insert(1, FieldValue::Message(child_hot));

    let mut parent_cold = BTreeMap::new();
    parent_cold.insert(1, FieldValue::Message(child_cold));

    let hot_arc = ProtoArc::new(RedactionMode::None, parent_hot, vec![]);
    let cold_arc = ProtoArc::new(RedactionMode::None, parent_cold, vec![]);
    assert_eq!(hot_arc.tree_hash(), cold_arc.tree_hash());

    // Descending into the cold child fails explicitly with ColdNode.
    let err = cold_arc.get(&FieldPath::fields(&[1, 1])).unwrap_err();
    assert!(matches!(err, ArcError::ColdNode(_)));
}

#[test]
fn path_intersection_and_select() {
    let base = build_order();

    let shipping_mask = vec![FieldPath::fields(&[3])];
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

    // Was `project`, collapsing shipping (field 3) to Cold(TreeHash): selecting
    // only field 1 keeps field 1; under NONE shipping is absent, and under PLAIN_HASH it is a
    // stub holding shipping's digest, with the root unchanged.
    let mut kinds = FieldKindTable::new();
    let root_kind = kinds.root();
    kinds
        .field(root_kind, 1, FieldKind::Singular(ValueKind::String))
        .unwrap();
    let only_id = [FieldPath::fields(&[1])];
    let selected = base.select(&only_id, &kinds).unwrap();
    assert_eq!(
        selected.get(&FieldPath::fields(&[1])).unwrap(),
        Some(&FieldValue::string("ORD-100"))
    );
    assert!(selected.get(&FieldPath::fields(&[3])).unwrap().is_none());

    let ph = base.rebuilt_in(RedactionMode::PlainHash).unwrap();
    let stubbed = ph.select(&only_id, &kinds).unwrap();
    assert_eq!(stubbed.tree_hash(), ph.tree_hash());
    let Some(FieldValue::Stub(ship_stub)) = stubbed.get(&FieldPath::fields(&[3])).unwrap() else {
        panic!("expected a shipping stub");
    };
    let Some(FieldValue::Message(ship_ref)) = ph.get(&FieldPath::fields(&[3])).unwrap() else {
        panic!("expected shipping");
    };
    assert_eq!(
        ship_stub.get(protoarc::AlgorithmId::SHA256),
        Some(ship_ref.tree_hash())
    );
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
    // Raw unknown-only wire bytes round-trip cleanly through from_wire_raw / to_wire_raw.
    let wire_bytes = vec![
        0x08, 0x2a, // field 1 varint 42
        0x12, 0x05, b'h', b'e', b'l', b'l', b'o', // field 2 string "hello"
        0x1d, 0x01, 0x02, 0x03, 0x04, // field 3 fixed32
        0x21, 1, 2, 3, 4, 5, 6, 7, 8, // field 4 fixed64
    ];

    let raw = from_wire_raw(&wire_bytes, RedactionMode::None).expect("decode raw succeeds");
    let re_encoded = to_wire_raw(&raw).expect("re-encode succeeds");
    assert_eq!(wire_bytes, re_encoded);

    // Calling to_wire_raw on a schema-decoded node with known fields is rejected.
    let base = build_order();
    assert!(to_wire_raw(&base).is_err());
}

fn build_sample_descriptor_pool() -> DescriptorPool {
    let inner_msg = DescriptorProto {
        name: Some("Inner".to_owned()),
        field: vec![
            FieldDescriptorProto {
                name: Some("label".to_owned()),
                number: Some(1),
                label: Some(field_descriptor_proto::Label::LABEL_OPTIONAL),
                r#type: Some(field_descriptor_proto::Type::TYPE_STRING),
                ..Default::default()
            },
            FieldDescriptorProto {
                name: Some("weight".to_owned()),
                number: Some(2),
                label: Some(field_descriptor_proto::Label::LABEL_OPTIONAL),
                r#type: Some(field_descriptor_proto::Type::TYPE_INT64),
                ..Default::default()
            },
        ],
        ..Default::default()
    };

    let sample_msg = DescriptorProto {
        name: Some("Sample".to_owned()),
        field: vec![
            FieldDescriptorProto {
                name: Some("id".to_owned()),
                number: Some(1),
                label: Some(field_descriptor_proto::Label::LABEL_OPTIONAL),
                r#type: Some(field_descriptor_proto::Type::TYPE_INT32),
                ..Default::default()
            },
            FieldDescriptorProto {
                name: Some("title".to_owned()),
                number: Some(2),
                label: Some(field_descriptor_proto::Label::LABEL_OPTIONAL),
                r#type: Some(field_descriptor_proto::Type::TYPE_STRING),
                ..Default::default()
            },
            FieldDescriptorProto {
                name: Some("active".to_owned()),
                number: Some(3),
                label: Some(field_descriptor_proto::Label::LABEL_OPTIONAL),
                r#type: Some(field_descriptor_proto::Type::TYPE_BOOL),
                ..Default::default()
            },
            FieldDescriptorProto {
                name: Some("inner".to_owned()),
                number: Some(4),
                label: Some(field_descriptor_proto::Label::LABEL_OPTIONAL),
                r#type: Some(field_descriptor_proto::Type::TYPE_MESSAGE),
                type_name: Some(".test.Inner".to_owned()),
                ..Default::default()
            },
        ],
        ..Default::default()
    };

    let file = FileDescriptorProto {
        name: Some("sample.proto".to_owned()),
        package: Some("test".to_owned()),
        syntax: Some("proto3".to_owned()),
        message_type: vec![inner_msg, sample_msg],
        ..Default::default()
    };

    let fds = FileDescriptorSet {
        file: vec![file],
        ..Default::default()
    };
    let bytes = fds.encode_to_vec();
    DescriptorPool::decode(bytes.as_slice()).expect("valid DescriptorPool")
}

#[test]
fn descriptor_guided_from_wire_canonicalizes_reordered_wire_bytes() {
    let pool = build_sample_descriptor_pool();
    let desc = pool
        .message_by_name("test.Sample")
        .expect("test.Sample descriptor");

    // Encode Inner with fields in order [1, 2] vs [2, 1].
    let mut inner_fwd = Vec::new();
    // field 1 (string "alpha"): tag = (1<<3)|2 = 0x0a, len 5, "alpha"
    inner_fwd.extend_from_slice(&[0x0a, 5]);
    inner_fwd.extend_from_slice(b"alpha");
    // field 2 (int64 99): tag = (2<<3)|0 = 0x10, varint 99
    inner_fwd.extend_from_slice(&[0x10, 99]);

    let mut inner_rev = Vec::new();
    inner_rev.extend_from_slice(&[0x10, 99]);
    inner_rev.extend_from_slice(&[0x0a, 5]);
    inner_rev.extend_from_slice(b"alpha");

    // Wire encoding A: fields in ascending order [1, 2, 3, 4] with inner_fwd.
    let mut wire_a = Vec::new();
    wire_a.extend_from_slice(&[0x08, 7]); // field 1: int32 = 7
    wire_a.extend_from_slice(&[0x12, 5]);
    wire_a.extend_from_slice(b"hello"); // field 2: string = "hello"
    wire_a.extend_from_slice(&[0x18, 1]); // field 3: bool = true
    wire_a.push((4 << 3) | 2);
    wire_a.push(inner_fwd.len() as u8);
    wire_a.extend_from_slice(&inner_fwd);

    // Wire encoding B: fields in reverse order [4, 3, 2, 1] with inner_rev.
    let mut wire_b = Vec::new();
    wire_b.push((4 << 3) | 2);
    wire_b.push(inner_rev.len() as u8);
    wire_b.extend_from_slice(&inner_rev);
    wire_b.extend_from_slice(&[0x18, 1]);
    wire_b.extend_from_slice(&[0x12, 5]);
    wire_b.extend_from_slice(b"hello");
    wire_b.extend_from_slice(&[0x08, 7]);

    assert_ne!(wire_a, wire_b);

    // Descriptor-guided decoding produces identical ProtoNodes and identical TreeHashes.
    let arc_a =
        ProtoArc::from_wire(&pool, desc, &wire_a, RedactionMode::None).expect("from_wire A");
    let arc_b =
        ProtoArc::from_wire(&pool, desc, &wire_b, RedactionMode::None).expect("from_wire B");
    assert_eq!(arc_a.tree_hash(), arc_b.tree_hash());
    assert_eq!(arc_a, arc_b);

    assert_eq!(
        arc_a.get(&FieldPath::fields(&[1])).unwrap(),
        Some(&FieldValue::Scalar(Scalar::Int32(7)))
    );
    assert_eq!(
        arc_a.get(&FieldPath::fields(&[2])).unwrap(),
        Some(&FieldValue::string("hello"))
    );
    assert_eq!(
        arc_a.get(&FieldPath::fields(&[3])).unwrap(),
        Some(&FieldValue::Scalar(Scalar::Bool(true)))
    );
    assert_eq!(
        arc_a.get(&FieldPath::fields(&[4, 1])).unwrap(),
        Some(&FieldValue::string("alpha"))
    );
    assert_eq!(
        arc_a.get(&FieldPath::fields(&[4, 2])).unwrap(),
        Some(&FieldValue::Scalar(Scalar::Int64(99)))
    );

    // Schemaless from_wire_raw preserves wire order and therefore hashes differently.
    let raw_a = from_wire_raw(&wire_a, RedactionMode::None).unwrap();
    let raw_b = from_wire_raw(&wire_b, RedactionMode::None).unwrap();
    assert_ne!(raw_a.tree_hash(), raw_b.tree_hash());
}

#[test]
fn merkle_4ary_tree_256_leaves_forks_in_o_log4_n_and_verifies_proofs() {
    const N: usize = 256;
    let leaves: Vec<ProtoNode> = (0..N)
        .map(|i| {
            let mut f = BTreeMap::new();
            f.insert(1, FieldValue::Scalar(Scalar::Uint64(i as u64)));
            f.insert(2, FieldValue::string(format!("leaf-{i}")));
            ProtoNode::new(RedactionMode::None, f, vec![])
        })
        .collect();

    let tree = build_4ary_merkle_tree(leaves).unwrap();
    assert_eq!(tree.len(), N);

    // Verify random access across all 256 leaves.
    for i in [0, 1, 3, 4, 63, 64, 137, 255] {
        let p = merkle_4ary_path(N, i, &[PathStep::field(1)]).unwrap();
        assert_eq!(
            p.steps().len(),
            5,
            "log_4(256) = 4 bucket steps + 1 leaf step"
        );
        assert_eq!(
            tree.get(i, &[PathStep::field(1)]).unwrap(),
            Some(&FieldValue::Scalar(Scalar::Uint64(i as u64)))
        );
    }

    // Fork only leaf 137 (in top-level bucket 3, since 137 / 64 == 2 -> field 3).
    let target_idx = 137;
    let forked = tree
        .fork_leaf(
            target_idx,
            &[PathStep::field(1)],
            EditOp::Set(FieldValue::Scalar(Scalar::Uint64(999_999))),
        )
        .expect("fork succeeds");

    assert_ne!(tree.tree_hash(), forked.tree_hash());
    assert_eq!(
        forked.get(target_idx, &[PathStep::field(1)]).unwrap(),
        Some(&FieldValue::Scalar(Scalar::Uint64(999_999)))
    );
    assert_eq!(
        tree.get(target_idx, &[PathStep::field(1)]).unwrap(),
        Some(&FieldValue::Scalar(Scalar::Uint64(target_idx as u64)))
    );

    let base_root = tree.root().unwrap();
    let fork_root = forked.root().unwrap();

    // Untouched top-level sibling buckets (fields 1, 2, 4) share exact Arc pointers!
    for untouched_top in [1u32, 2, 4] {
        let p = FieldPath::fields(&[untouched_top]);
        let FieldValue::Message(base_b) = base_root.get(&p).unwrap().unwrap() else {
            panic!("expected bucket node");
        };
        let FieldValue::Message(fork_b) = fork_root.get(&p).unwrap().unwrap() else {
            panic!("expected bucket node");
        };
        assert!(
            base_b.ptr_eq(fork_b),
            "top-level sibling bucket {untouched_top} must be shared by Arc::ptr_eq"
        );
    }

    // The edited top-level bucket (field 3) is cloned, while its untouched child buckets are shared.
    let edited_top = FieldPath::fields(&[3]);
    let FieldValue::Message(base_top3) = base_root.get(&edited_top).unwrap().unwrap() else {
        panic!("expected bucket 3");
    };
    let FieldValue::Message(fork_top3) = fork_root.get(&edited_top).unwrap().unwrap() else {
        panic!("expected bucket 3");
    };
    assert!(!base_top3.ptr_eq(fork_top3));

    // At level 2 under bucket 3, leaf 137 has ((137 >> 4) & 3) + 1 = (8 & 3) + 1 = 1,
    // so children 2, 3, 4 of bucket 3 must be shared by Arc::ptr_eq.
    for untouched_lvl2 in [2u32, 3, 4] {
        let p = FieldPath::fields(&[3, untouched_lvl2]);
        let FieldValue::Message(base_c) = base_root.get(&p).unwrap().unwrap() else {
            panic!("expected lvl2 bucket");
        };
        let FieldValue::Message(fork_c) = fork_root.get(&p).unwrap().unwrap() else {
            panic!("expected lvl2 bucket");
        };
        assert!(base_c.ptr_eq(fork_c));
    }

    // Merkle inclusion proof for the forked leaf has O(log_4 N) = 5 steps and verifies cleanly.
    let cproof = forked
        .prove(target_idx, &[PathStep::field(1)])
        .expect("prove succeeds");
    assert_eq!(cproof.proof.steps.len(), 5);
    assert_eq!(
        cproof.proof.value,
        ProofValue::Scalar(Scalar::Uint64(999_999))
    );
    assert!(verify_collection_proof(forked.tree_hash(), &cproof));
    assert!(!verify_collection_proof(tree.tree_hash(), &cproof));

    // Also verify non-power-of-4 size (17 leaves).
    let odd_leaves: Vec<ProtoNode> = (0..17)
        .map(|i| {
            let mut f = BTreeMap::new();
            f.insert(1, FieldValue::Scalar(Scalar::Int32(i)));
            ProtoNode::new(RedactionMode::None, f, vec![])
        })
        .collect();
    let odd_tree = build_4ary_merkle_tree(odd_leaves).unwrap();
    for i in 0..17 {
        assert_eq!(
            odd_tree.get(i, &[PathStep::field(1)]).unwrap(),
            Some(&FieldValue::Scalar(Scalar::Int32(i as i32)))
        );
        let cproof = odd_tree.prove(i, &[PathStep::field(1)]).unwrap();
        assert!(verify_collection_proof(odd_tree.tree_hash(), &cproof));
    }
}

#[test]
fn facade_profile_reexports_work() {
    use protoarc::profile::{ProfiledRoots, ProtoArcProfile};
    let profile = ProtoArcProfile::sha256_blake3(
        protoarc::RedactionMode::None,
        protoarc::provisional_chunk_config(),
    )
    .unwrap();
    let mut fields = BTreeMap::new();
    fields.insert(1, FieldValue::Scalar(Scalar::Int32(42)));
    let arc = ProtoArc::new(protoarc::RedactionMode::None, fields, Vec::new());
    let profiled = ProfiledRoots::from_proto_arc(&arc, profile).unwrap();
    assert_eq!(ProfiledRoots::decode(&profiled.encode()).unwrap(), profiled);
}
