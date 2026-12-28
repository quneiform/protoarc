// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::collections::BTreeMap;

use protoarc::{
    ArcError, BlockStore, CollectionSiblings, FieldPath, FieldValue, MapKey, MemStore, NodeRef,
    PathStep, ProofValue, ProtoArc, ProtoNode, RedactionMode, Scalar, TreeHash, UnknownField,
    WireType, verify_proof,
};

fn build_deep_tree() -> ProtoArc {
    let mut address = BTreeMap::new();
    address.insert(1, FieldValue::string("123 Main St"));
    address.insert(2, FieldValue::Scalar(Scalar::Uint32(94107)));

    let mut shipping = BTreeMap::new();
    shipping.insert(
        1,
        FieldValue::Message(NodeRef::hot(ProtoNode::new(
            RedactionMode::None,
            address,
            vec![],
        ))),
    );
    shipping.insert(2, FieldValue::Scalar(Scalar::Int64(500)));

    let mut billing = BTreeMap::new();
    billing.insert(1, FieldValue::string("456 Market St"));
    billing.insert(2, FieldValue::Scalar(Scalar::Bool(true)));

    let mut line0 = BTreeMap::new();
    line0.insert(1, FieldValue::string("SKU-A"));
    line0.insert(2, FieldValue::Scalar(Scalar::Uint32(3)));

    let mut line1 = BTreeMap::new();
    line1.insert(1, FieldValue::string("SKU-B"));
    line1.insert(2, FieldValue::Scalar(Scalar::Uint32(7)));

    let mut acct_primary = BTreeMap::new();
    acct_primary.insert(1, FieldValue::Scalar(Scalar::Int64(10_000)));

    let mut acct_backup = BTreeMap::new();
    acct_backup.insert(1, FieldValue::Scalar(Scalar::Int64(250)));

    let mut accounts = BTreeMap::new();
    accounts.insert(
        MapKey::from("primary"),
        FieldValue::Message(NodeRef::hot(ProtoNode::new(
            RedactionMode::None,
            acct_primary,
            vec![],
        ))),
    );
    accounts.insert(
        MapKey::from("backup"),
        FieldValue::Message(NodeRef::hot(ProtoNode::new(
            RedactionMode::None,
            acct_backup,
            vec![],
        ))),
    );

    let mut root = BTreeMap::new();
    root.insert(1, FieldValue::string("ORD-200"));
    root.insert(
        2,
        FieldValue::Message(NodeRef::hot(ProtoNode::new(
            RedactionMode::None,
            shipping,
            vec![],
        ))),
    );
    root.insert(
        3,
        FieldValue::Message(NodeRef::hot(ProtoNode::new(
            RedactionMode::None,
            billing,
            vec![],
        ))),
    );
    root.insert(
        4,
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
    root.insert(5, FieldValue::map(accounts));

    let unknown = vec![UnknownField {
        field_number: 999,
        wire_type: WireType::Varint,
        raw_bytes: vec![0x2a_u8],
    }];

    ProtoArc::new(RedactionMode::None, root, unknown)
}

#[test]
fn dehydrate_from_cold_and_hydrate_path_preserves_tree_hash_and_keeps_siblings_cold() {
    let original = build_deep_tree();
    let store = MemStore::new();

    let root_hash = original.dehydrate(&store).unwrap();
    assert_eq!(root_hash, original.tree_hash());
    // Root + shipping + address + billing + line0 + line1 + acct_primary + acct_backup = 8 nodes.
    assert_eq!(store.len(), 8);

    // Load only the root node from cold storage.
    let cold_root =
        ProtoArc::from_cold(root_hash, &store, RedactionMode::None).expect("from_cold succeeds");
    assert_eq!(cold_root.tree_hash(), original.tree_hash());

    // Direct scalar/string on root is immediately readable.
    assert_eq!(
        cold_root.get(&FieldPath::fields(&[1])).unwrap(),
        Some(&FieldValue::string("ORD-200"))
    );

    // Descending into any child message fails with ColdNode before hydration.
    let zip_path = FieldPath::fields(&[2, 1, 2]);
    assert!(matches!(
        cold_root.get(&zip_path),
        Err(ArcError::ColdNode(_))
    ));

    // Hydrate only shipping -> address -> zip.
    let hydrated = cold_root
        .hydrate_path(&zip_path, &store)
        .expect("hydrate_path succeeds");
    assert_eq!(hydrated.tree_hash(), original.tree_hash());
    assert_eq!(
        hydrated.get(&zip_path).unwrap(),
        Some(&FieldValue::Scalar(Scalar::Uint32(94107)))
    );

    // Untouched sibling `billing` (field 3) must remain Cold.
    let FieldValue::Message(billing_ref) = hydrated.get(&FieldPath::fields(&[3])).unwrap().unwrap()
    else {
        panic!("expected billing message");
    };
    assert!(billing_ref.as_hot().is_none());

    // Hydrate only lines[0].sku (field 4[0].1); lines[1] must stay Cold.
    let line0_sku = FieldPath::new(vec![PathStep::index(4, 0), PathStep::field(1)]);
    let hydrated = hydrated
        .hydrate_path(&line0_sku, &store)
        .expect("hydrate repeated path");
    assert_eq!(hydrated.tree_hash(), original.tree_hash());
    assert_eq!(
        hydrated.get(&line0_sku).unwrap(),
        Some(&FieldValue::string("SKU-A"))
    );
    let FieldValue::Message(line1_ref) = hydrated
        .get(&FieldPath::new(vec![PathStep::index(4, 1)]))
        .unwrap()
        .unwrap()
    else {
        panic!("expected line1 message");
    };
    assert!(line1_ref.as_hot().is_none());

    // Hydrate only accounts["primary"].balance (field 5["primary"].1); accounts["backup"] stays Cold.
    let primary_bal = FieldPath::new(vec![PathStep::key(5, "primary"), PathStep::field(1)]);
    let hydrated = hydrated
        .hydrate_path(&primary_bal, &store)
        .expect("hydrate map path");
    assert_eq!(hydrated.tree_hash(), original.tree_hash());
    assert_eq!(
        hydrated.get(&primary_bal).unwrap(),
        Some(&FieldValue::Scalar(Scalar::Int64(10_000)))
    );
    let FieldValue::Message(backup_ref) = hydrated
        .get(&FieldPath::new(vec![PathStep::key(5, "backup")]))
        .unwrap()
        .unwrap()
    else {
        panic!("expected backup account message");
    };
    assert!(backup_ref.as_hot().is_none());
}

#[test]
fn from_cold_and_hydrate_path_detect_missing_and_corrupt_blocks() {
    let store = MemStore::new();
    let missing = TreeHash::sha256([0xaa; 32]);
    assert_eq!(
        ProtoArc::from_cold(missing, &store, RedactionMode::None).unwrap_err(),
        ArcError::MissingBlock(missing)
    );

    // Store a valid node under the wrong tree hash key -> CorruptBlock.
    let tree = build_deep_tree();
    let real_root = tree.dehydrate(&store).unwrap();
    let real_bytes = store.get(&real_root).unwrap().unwrap();
    store.put(missing, real_bytes).unwrap();
    assert!(matches!(
        ProtoArc::from_cold(missing, &store, RedactionMode::None),
        Err(ArcError::CorruptBlock { expected, actual })
            if expected == missing && actual == real_root
    ));
}

#[test]
fn field_proof_verifies_scalar_nested_message_repeated_and_map() {
    let tree = build_deep_tree();
    let root = tree.tree_hash();

    let paths = [
        // Top-level string.
        FieldPath::fields(&[1]),
        // Deeply nested scalar (root -> shipping -> address -> zip).
        FieldPath::fields(&[2, 1, 2]),
        // Message node itself (root -> billing).
        FieldPath::fields(&[3]),
        // Nested field inside a repeated message (root -> lines[1] -> qty).
        FieldPath::new(vec![PathStep::index(4, 1), PathStep::field(2)]),
        // Nested field inside a map message (root -> accounts["primary"] -> balance).
        FieldPath::new(vec![PathStep::key(5, "primary"), PathStep::field(1)]),
    ];

    for path in &paths {
        let proof = tree.prove(path).expect("prove succeeds");
        assert!(
            verify_proof(root, &proof, RedactionMode::None),
            "proof failed for {path:?}"
        );
    }

    // Verify exact proven value for nested zip.
    let zip_proof = tree.prove(&FieldPath::fields(&[2, 1, 2])).unwrap();
    assert_eq!(zip_proof.value, ProofValue::Scalar(Scalar::Uint32(94107)));
    assert_eq!(zip_proof.steps.len(), 3);
}

#[test]
fn field_proof_rejects_tampering_and_wrong_root() {
    let tree = build_deep_tree();
    let root = tree.tree_hash();

    let zip_path = FieldPath::fields(&[2, 1, 2]);
    let valid = tree.prove(&zip_path).unwrap();
    assert!(verify_proof(root, &valid, RedactionMode::None));

    // Wrong root tree hash.
    let wrong_root = TreeHash::sha256([0x11; 32]);
    assert!(!verify_proof(wrong_root, &valid, RedactionMode::None));

    // Tampered leaf value.
    let mut bad_val = valid.clone();
    bad_val.value = ProofValue::Scalar(Scalar::Uint32(99999));
    assert!(!verify_proof(root, &bad_val, RedactionMode::None));

    // Tampered path step field number.
    let mut bad_path = valid.clone();
    bad_path.path = FieldPath::fields(&[2, 1, 9]);
    assert!(!verify_proof(root, &bad_path, RedactionMode::None));

    // Tampered sibling field.
    let mut bad_sibling = valid.clone();
    bad_sibling.steps[0]
        .sibling_fields
        .insert(1, ProofValue::StringInline("ORD-TAMPERED".into()));
    assert!(!verify_proof(root, &bad_sibling, RedactionMode::None));

    // Tampered repeated index in collection_siblings.
    let line_path = FieldPath::new(vec![PathStep::index(4, 1), PathStep::field(2)]);
    let line_proof = tree.prove(&line_path).unwrap();
    assert!(verify_proof(root, &line_proof, RedactionMode::None));

    let mut bad_idx = line_proof.clone();
    if let CollectionSiblings::Repeated { prefix, suffix } =
        &mut bad_idx.steps[0].collection_siblings
    {
        std::mem::swap(prefix, suffix);
    }
    assert!(!verify_proof(root, &bad_idx, RedactionMode::None));

    // Empty steps must fail.
    let mut empty = valid;
    empty.steps.clear();
    assert!(!verify_proof(root, &empty, RedactionMode::None));
}

#[test]
fn prove_requires_hydrated_path_and_succeeds_after_hydrate_path() {
    let tree = build_deep_tree();
    let store = MemStore::new();
    let root = tree.dehydrate(&store).unwrap();

    let cold = ProtoArc::from_cold(root, &store, RedactionMode::None).unwrap();
    let zip_path = FieldPath::fields(&[2, 1, 2]);

    // Proving through a cold intermediate node fails with ColdNode.
    assert!(matches!(cold.prove(&zip_path), Err(ArcError::ColdNode(_))));

    // Missing field fails with FieldNotFound.
    assert_eq!(
        cold.prove(&FieldPath::fields(&[77])).unwrap_err(),
        ArcError::FieldNotFound { field_number: 77 }
    );

    // Hydrating only the target path allows proving it while siblings stay Cold.
    let hydrated = cold.hydrate_path(&zip_path, &store).unwrap();
    let proof = hydrated.prove(&zip_path).unwrap();
    assert!(verify_proof(root, &proof, RedactionMode::None));
}

#[test]
fn decode_node_block_rejects_huge_lengths_and_nested_collections() {
    use protoarc::store::decode_node_block;

    // 1. Huge field_count without backing bytes must return DecodeBlock, not panic/OOM.
    let mut bad_fields = Vec::new();
    bad_fields.extend_from_slice(b"PA3M");
    bad_fields.extend_from_slice(&[0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01]);
    let err = decode_node_block(&bad_fields).unwrap_err();
    assert!(matches!(err, ArcError::DecodeBlock(msg) if msg.contains("exceeds remaining bytes")));

    // 2. Huge unknown_count must return DecodeBlock, not panic/OOM.
    let mut bad_unknown = Vec::new();
    bad_unknown.extend_from_slice(b"PA3M");
    bad_unknown.push(0x00); // c = 0
    bad_unknown.extend_from_slice(&[0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01]);
    let err = decode_node_block(&bad_unknown).unwrap_err();
    assert!(matches!(err, ArcError::DecodeBlock(msg) if msg.contains("exceeds remaining bytes")));

    // 3. Nested Repeated values (lists inside lists) are invalid protobuf shapes and rejected.
    let mut nested_list = Vec::new();
    nested_list.extend_from_slice(b"PA3M");
    nested_list.push(0x01); // c = 1
    nested_list.push(0x01); // field_number = 1
    nested_list.push(0x0E); // FieldKindTag::Repeated
    nested_list.push(0x01); // count = 1
    nested_list.push(0x0E); // nested FieldKindTag::Repeated
    nested_list.push(0x01); // count = 1
    nested_list.push(0x09); // FieldKindTag::BytesInline
    nested_list.push(0x00); // len = 0
    nested_list.push(0x00); // u = 0
    let err = decode_node_block(&nested_list).unwrap_err();
    assert!(matches!(err, ArcError::DecodeBlock(msg) if msg.contains("nested collections")));
}

#[test]
fn decode_options_controls_max_depth_and_trusted_vs_untrusted_while_always_checking_lengths() {
    use protoarc::{DecodeOptions, decode_node_block_with};

    // Build a valid compact block with a repeated field (depth 0 = repeated, depth 1 = element).
    let mut rep_block = Vec::new();
    rep_block.extend_from_slice(b"PA3M");
    rep_block.push(0x01); // c = 1
    rep_block.push(0x01); // field_number = 1
    rep_block.push(0x0E); // FieldKindTag::Repeated
    rep_block.push(0x01); // count = 1
    rep_block.push(0x09); // FieldKindTag::BytesInline
    rep_block.push(0x00); // len = 0
    rep_block.push(0x00); // u = 0

    // Fails when max_depth is tightened to 1, succeeds at 2.
    assert!(matches!(
        decode_node_block_with(&rep_block, &DecodeOptions::untrusted().with_max_depth(Some(1))),
        Err(ArcError::DecodeBlock(msg)) if msg.contains("nesting depth")
    ));
    assert!(
        decode_node_block_with(
            &rep_block,
            &DecodeOptions::untrusted().with_max_depth(Some(2))
        )
        .is_ok()
    );

    // Even in trusted mode, length-vs-buffer validation is ALWAYS enforced.
    let mut bad_len = Vec::new();
    bad_len.extend_from_slice(b"PA3M");
    bad_len.extend_from_slice(&[0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01]);
    assert!(matches!(
        decode_node_block_with(&bad_len, &DecodeOptions::trusted()),
        Err(ArcError::DecodeBlock(msg)) if msg.contains("exceeds remaining bytes")
    ));

    // Trusted vs untrusted BlockStore verification check.
    let store = MemStore::new();
    let empty_bytes = protoarc::encode_node_block(&ProtoNode::empty(RedactionMode::None));
    let wrong_key = TreeHash::sha256([0xAB; 32]);
    store
        .put(wrong_key, protoarc::Bytes::from(empty_bytes))
        .unwrap();

    assert!(matches!(
        ProtoArc::from_cold_with(
            wrong_key,
            &store,
            &DecodeOptions::untrusted(),
            RedactionMode::None
        ),
        Err(ArcError::CorruptBlock { .. })
    ));
    let trusted_arc = ProtoArc::from_cold_with(
        wrong_key,
        &store,
        &DecodeOptions::trusted(),
        RedactionMode::None,
    )
    .unwrap();
    // Trusted mode skips hashing and preserves the requested hash.
    assert_eq!(trusted_arc.tree_hash(), wrong_key);
}
