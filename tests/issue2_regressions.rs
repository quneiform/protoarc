// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

use protoarc::{FieldKindTag, RedactionMode};
use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use buffa::Message as _;
use buffa_descriptor::generated::descriptor::{
    DescriptorProto, FieldDescriptorProto, FileDescriptorProto, FileDescriptorSet, MessageOptions,
    OneofDescriptorProto, field_descriptor_proto,
};
use buffa_descriptor::{DescriptorPool, DynamicMessage, MessageIndex};
use protoarc::{
    ArcError, BlockStore, CanonicalScheme, CosmosAdr027Scheme, DecodeOptions, EditOp,
    EncodingScheme, ExactScheme, FieldDiff, FieldEdit, FieldPath, FieldValue, MapKey, MemStore,
    NodeRef, PathStep, ProofValue, ProtoArc, ProtoArcWireExt, ProtoNode, Scalar, SchemeError,
    StoreError, TreeHash, WireError, build_4ary_merkle_tree, decode_node_block, encode_node_block,
    from_wire, hash_bytes_leaf, hash_string_leaf, merkle_4ary_path, verify_collection_proof,
    verify_proof,
};

fn field(
    name: &str,
    number: i32,
    label: field_descriptor_proto::Label,
    ty: field_descriptor_proto::Type,
    type_name: Option<&str>,
) -> FieldDescriptorProto {
    FieldDescriptorProto {
        name: Some(name.into()),
        number: Some(number),
        label: Some(label),
        r#type: Some(ty),
        type_name: type_name.map(Into::into),
        ..Default::default()
    }
}

fn map_entry_desc(
    name: &str,
    key_ty: field_descriptor_proto::Type,
    val_ty: field_descriptor_proto::Type,
    val_type_name: Option<&str>,
) -> DescriptorProto {
    DescriptorProto {
        name: Some(name.into()),
        field: vec![
            field(
                "key",
                1,
                field_descriptor_proto::Label::LABEL_OPTIONAL,
                key_ty,
                None,
            ),
            field(
                "value",
                2,
                field_descriptor_proto::Label::LABEL_OPTIONAL,
                val_ty,
                val_type_name,
            ),
        ],
        options: buffa::MessageField::some(MessageOptions {
            map_entry: Some(true),
            ..Default::default()
        }),
        ..Default::default()
    }
}

/// Descriptor exercising all scalar kinds (`sint32`, `sint64`, `fixed32`, `fixed64`,
/// `sfixed32`, `sfixed64`, `float`, `double`), repeated packed fields, nested messages,
/// oneofs, and maps with all key types.
fn build_full_types_pool() -> Arc<DescriptorPool> {
    use field_descriptor_proto::{Label, Type};

    let sub = DescriptorProto {
        name: Some("Sub".into()),
        field: vec![
            field("x", 1, Label::LABEL_OPTIONAL, Type::TYPE_INT32, None),
            field("y", 2, Label::LABEL_OPTIONAL, Type::TYPE_STRING, None),
        ],
        ..Default::default()
    };

    let mut oneof_a = field("oa", 20, Label::LABEL_OPTIONAL, Type::TYPE_INT32, None);
    oneof_a.oneof_index = Some(0);
    let mut oneof_b = field("ob", 21, Label::LABEL_OPTIONAL, Type::TYPE_STRING, None);
    oneof_b.oneof_index = Some(0);

    let full = DescriptorProto {
        name: Some("Full".into()),
        field: vec![
            field("i32", 1, Label::LABEL_OPTIONAL, Type::TYPE_INT32, None),
            field("s32", 2, Label::LABEL_OPTIONAL, Type::TYPE_SINT32, None),
            field("s64", 3, Label::LABEL_OPTIONAL, Type::TYPE_SINT64, None),
            field(
                "f32_fix",
                4,
                Label::LABEL_OPTIONAL,
                Type::TYPE_FIXED32,
                None,
            ),
            field(
                "f64_fix",
                5,
                Label::LABEL_OPTIONAL,
                Type::TYPE_FIXED64,
                None,
            ),
            field("sf32", 6, Label::LABEL_OPTIONAL, Type::TYPE_SFIXED32, None),
            field("sf64", 7, Label::LABEL_OPTIONAL, Type::TYPE_SFIXED64, None),
            field("flt", 8, Label::LABEL_OPTIONAL, Type::TYPE_FLOAT, None),
            field("dbl", 9, Label::LABEL_OPTIONAL, Type::TYPE_DOUBLE, None),
            field("nums", 10, Label::LABEL_REPEATED, Type::TYPE_SINT32, None),
            field("flts", 11, Label::LABEL_REPEATED, Type::TYPE_FLOAT, None),
            field(
                "sub",
                12,
                Label::LABEL_OPTIONAL,
                Type::TYPE_MESSAGE,
                Some(".full.Sub"),
            ),
            field(
                "s32_map",
                13,
                Label::LABEL_REPEATED,
                Type::TYPE_MESSAGE,
                Some(".full.Full.S32MapEntry"),
            ),
            field(
                "s64_map",
                14,
                Label::LABEL_REPEATED,
                Type::TYPE_MESSAGE,
                Some(".full.Full.S64MapEntry"),
            ),
            field(
                "f32_map",
                15,
                Label::LABEL_REPEATED,
                Type::TYPE_MESSAGE,
                Some(".full.Full.F32MapEntry"),
            ),
            field(
                "f64_map",
                16,
                Label::LABEL_REPEATED,
                Type::TYPE_MESSAGE,
                Some(".full.Full.F64MapEntry"),
            ),
            field(
                "sf32_map",
                17,
                Label::LABEL_REPEATED,
                Type::TYPE_MESSAGE,
                Some(".full.Full.Sf32MapEntry"),
            ),
            field(
                "sf64_map",
                18,
                Label::LABEL_REPEATED,
                Type::TYPE_MESSAGE,
                Some(".full.Full.Sf64MapEntry"),
            ),
            oneof_a,
            oneof_b,
        ],
        nested_type: vec![
            map_entry_desc("S32MapEntry", Type::TYPE_SINT32, Type::TYPE_SINT32, None),
            map_entry_desc("S64MapEntry", Type::TYPE_SINT64, Type::TYPE_SINT64, None),
            map_entry_desc("F32MapEntry", Type::TYPE_FIXED32, Type::TYPE_FIXED32, None),
            map_entry_desc("F64MapEntry", Type::TYPE_FIXED64, Type::TYPE_FIXED64, None),
            map_entry_desc("Sf32MapEntry", Type::TYPE_SFIXED32, Type::TYPE_FLOAT, None),
            map_entry_desc("Sf64MapEntry", Type::TYPE_SFIXED64, Type::TYPE_DOUBLE, None),
        ],
        oneof_decl: vec![OneofDescriptorProto {
            name: Some("choice".into()),
            ..Default::default()
        }],
        ..Default::default()
    };

    let file = FileDescriptorProto {
        name: Some("full.proto".into()),
        package: Some("full".into()),
        syntax: Some("proto3".into()),
        message_type: vec![sub, full],
        ..Default::default()
    };
    let fds = FileDescriptorSet {
        file: vec![file],
        ..Default::default()
    };
    Arc::new(DescriptorPool::decode(fds.encode_to_vec().as_slice()).unwrap())
}

// ── D1: Float exact bits & Canonical defaults ───────────────────────────────

#[test]
fn d1_float_exact_bits_hashing_canonical_and_store_roundtrip() {
    let pool = build_full_types_pool();
    let desc = pool.message_by_name("full.Full").unwrap();

    let pos_zero_f64 = 0.0_f64;
    let neg_zero_f64 = -0.0_f64;
    let nan1_f64 = f64::from_bits(0x7ff8_0000_0000_0001);
    let nan2_f64 = f64::from_bits(0x7ff8_0000_0000_0002);

    let pos_zero_f32 = 0.0_f32;
    let neg_zero_f32 = -0.0_f32;
    let nan1_f32 = f32::from_bits(0x7fc0_0001);
    let nan2_f32 = f32::from_bits(0x7fc0_0002);

    // Distinct TreeHashes for +0.0, -0.0, and distinct NaN payloads.
    let node_f64 = |v: f64| {
        let mut f = BTreeMap::new();
        f.insert(9, FieldValue::Scalar(Scalar::Double(v)));
        ProtoArc::new(RedactionMode::None, f, vec![])
    };
    let h_pz = node_f64(pos_zero_f64).tree_hash();
    let h_nz = node_f64(neg_zero_f64).tree_hash();
    let h_n1 = node_f64(nan1_f64).tree_hash();
    let h_n2 = node_f64(nan2_f64).tree_hash();
    assert_ne!(h_pz, h_nz);
    assert_ne!(h_n1, h_n2);
    assert_ne!(h_nz, h_n1);

    let node_f32 = |v: f32| {
        let mut f = BTreeMap::new();
        f.insert(8, FieldValue::Scalar(Scalar::Float(v)));
        ProtoArc::new(RedactionMode::None, f, vec![])
    };
    assert_ne!(
        node_f32(pos_zero_f32).tree_hash(),
        node_f32(neg_zero_f32).tree_hash()
    );
    assert_ne!(
        node_f32(nan1_f32).tree_hash(),
        node_f32(nan2_f32).tree_hash()
    );

    // Canonical wire: field 9 (double, tag = (9<<3)|1 = 0x49)
    let wire_pos_zero = [0x49, 0, 0, 0, 0, 0, 0, 0, 0];
    let wire_neg_zero = [0x49, 0, 0, 0, 0, 0, 0, 0, 0x80];
    let mut wire_nan1 = vec![0x49];
    wire_nan1.extend_from_slice(&nan1_f64.to_bits().to_le_bytes());

    // +0.0 is default -> rejected under Canonical rule 4; dropped by from_wire.
    assert!(matches!(
        CanonicalScheme.check(&pool, desc, &wire_pos_zero),
        Err(SchemeError::NonCanonical { rule: 4, .. })
    ));
    assert_eq!(
        from_wire(&pool, desc, &wire_pos_zero, RedactionMode::None)
            .unwrap()
            .tree_hash(),
        ProtoArc::empty(RedactionMode::None).tree_hash()
    );

    // -0.0 and NaN are non-default -> accepted under Canonical, preserved by from_wire & encode_node.
    CanonicalScheme.check(&pool, desc, &wire_neg_zero).unwrap();
    let arc_nz = ProtoArc::from_wire_with_scheme(
        &CanonicalScheme,
        &pool,
        desc,
        &wire_neg_zero,
        RedactionMode::None,
    )
    .unwrap();
    assert_eq!(
        arc_nz
            .to_wire_with_scheme(&CanonicalScheme, &pool, desc)
            .unwrap(),
        wire_neg_zero
    );

    CanonicalScheme.check(&pool, desc, &wire_nan1).unwrap();
    let arc_nan1 = ProtoArc::from_wire_with_scheme(
        &CanonicalScheme,
        &pool,
        desc,
        &wire_nan1,
        RedactionMode::None,
    )
    .unwrap();
    assert_eq!(
        arc_nan1
            .to_wire_with_scheme(&CanonicalScheme, &pool, desc)
            .unwrap(),
        wire_nan1
    );

    // Cosmos ADR-027 omits -0.0 for implicit-presence floats/doubles (gogoproto behavior).
    assert!(matches!(
        CosmosAdr027Scheme.check(&pool, desc, &wire_neg_zero),
        Err(SchemeError::NonCanonical { rule: 4, .. })
    ));
    assert_eq!(
        CosmosAdr027Scheme
            .encode_node(&pool, desc, arc_nz.root())
            .unwrap(),
        Vec::<u8>::new()
    );

    // Dehydrate / from_cold preserves -0.0 exact bits.
    let store = MemStore::new();
    let nz_root = arc_nz.dehydrate(&store).unwrap();
    let loaded = ProtoArc::from_cold(nz_root, &store, RedactionMode::None).unwrap();
    assert_eq!(loaded.tree_hash(), nz_root);
    let Some(FieldValue::Scalar(Scalar::Double(d))) = loaded.get(&FieldPath::fields(&[9])).unwrap()
    else {
        panic!("expected double");
    };
    assert_eq!(d.to_bits(), (-0.0_f64).to_bits());

    // FieldProof rejects swapping +0.0 for -0.0.
    let pz_arc = node_f64(pos_zero_f64);
    let mut proof = pz_arc.prove(&FieldPath::fields(&[9])).unwrap();
    assert!(verify_proof(
        pz_arc.tree_hash(),
        &proof,
        RedactionMode::None
    ));
    proof.value = ProofValue::Scalar(Scalar::Double(neg_zero_f64));
    assert!(!verify_proof(
        pz_arc.tree_hash(),
        &proof,
        RedactionMode::None
    ));
}

// ── D2 & §5: sint, fixed, sfixed, float, double fields & map keys ───────────

#[test]
fn d2_all_scalar_types_and_map_keys_roundtrip_and_canonical_defaults() {
    let pool = build_full_types_pool();
    let desc = pool.message_by_name("full.Full").unwrap();

    // `10 01` (sint32 s32 = -1) must round-trip as `10 01`, never as a 10-byte varint!
    let sint_neg1 = [0x10, 0x01];
    CanonicalScheme.check(&pool, desc, &sint_neg1).unwrap();
    let arc = ProtoArc::from_wire(&pool, desc, &sint_neg1, RedactionMode::None).unwrap();
    assert_eq!(
        arc.get(&FieldPath::fields(&[2])).unwrap(),
        Some(&FieldValue::Scalar(Scalar::Int32(-1)))
    );
    assert_eq!(
        arc.to_wire_with_scheme(&CanonicalScheme, &pool, desc)
            .unwrap(),
        sint_neg1
    );
    assert_eq!(
        arc.to_wire_with_scheme(&ExactScheme, &pool, desc).unwrap(),
        sint_neg1
    );

    // Empty input, `08 00` (implicit default int32), and `52 00` (empty packed repeated field 10)
    // all pass Exact and produce the exact same TreeHash!
    let h_empty =
        ProtoArc::from_wire_with_scheme(&ExactScheme, &pool, desc, &[], RedactionMode::None)
            .unwrap()
            .tree_hash();
    let h_zero = ProtoArc::from_wire_with_scheme(
        &ExactScheme,
        &pool,
        desc,
        &[0x08, 0x00],
        RedactionMode::None,
    )
    .unwrap()
    .tree_hash();
    let h_empty_list = ProtoArc::from_wire_with_scheme(
        &ExactScheme,
        &pool,
        desc,
        &[0x52, 0x00],
        RedactionMode::None,
    )
    .unwrap()
    .tree_hash();
    assert_eq!(h_empty, h_zero);
    assert_eq!(h_empty, h_empty_list);

    // Full message with every scalar kind + map key kind.
    let mut fields = BTreeMap::new();
    fields.insert(1, FieldValue::Scalar(Scalar::Int32(-42)));
    fields.insert(2, FieldValue::Scalar(Scalar::Int32(-1))); // sint32
    fields.insert(3, FieldValue::Scalar(Scalar::Int64(i64::MIN))); // sint64
    fields.insert(4, FieldValue::Scalar(Scalar::Uint32(0xdead_beef))); // fixed32
    fields.insert(5, FieldValue::Scalar(Scalar::Uint64(0x0123_4567_89ab_cdef))); // fixed64
    fields.insert(6, FieldValue::Scalar(Scalar::Int32(-12345))); // sfixed32
    fields.insert(7, FieldValue::Scalar(Scalar::Int64(-987_654_321_000))); // sfixed64
    fields.insert(8, FieldValue::Scalar(Scalar::Float(-0.0)));
    fields.insert(9, FieldValue::Scalar(Scalar::Double(std::f64::consts::PI)));
    fields.insert(
        10,
        FieldValue::repeated(vec![
            FieldValue::Scalar(Scalar::Int32(-1)),
            FieldValue::Scalar(Scalar::Int32(0)),
            FieldValue::Scalar(Scalar::Int32(1)),
        ]),
    );
    fields.insert(
        11,
        FieldValue::repeated(vec![
            FieldValue::Scalar(Scalar::Float(-0.0)),
            FieldValue::Scalar(Scalar::Float(1.5)),
        ]),
    );

    let mut s32_map = BTreeMap::new();
    s32_map.insert(MapKey::Int(-5), FieldValue::Scalar(Scalar::Int32(-10)));
    s32_map.insert(MapKey::Int(5), FieldValue::Scalar(Scalar::Int32(10)));
    fields.insert(13, FieldValue::map(s32_map));

    let mut s64_map = BTreeMap::new();
    s64_map.insert(MapKey::Int(-100), FieldValue::Scalar(Scalar::Int64(-200)));
    fields.insert(14, FieldValue::map(s64_map));

    let mut f32_map = BTreeMap::new();
    f32_map.insert(MapKey::Uint(42), FieldValue::Scalar(Scalar::Uint32(99)));
    fields.insert(15, FieldValue::map(f32_map));

    let mut f64_map = BTreeMap::new();
    f64_map.insert(
        MapKey::Uint(u64::MAX),
        FieldValue::Scalar(Scalar::Uint64(1234)),
    );
    fields.insert(16, FieldValue::map(f64_map));

    let mut sf32_map = BTreeMap::new();
    sf32_map.insert(MapKey::Int(-7), FieldValue::Scalar(Scalar::Float(-0.0)));
    fields.insert(17, FieldValue::map(sf32_map));

    let mut sf64_map = BTreeMap::new();
    sf64_map.insert(MapKey::Int(-9), FieldValue::Scalar(Scalar::Double(2.5)));
    fields.insert(18, FieldValue::map(sf64_map));

    let full_arc = ProtoArc::new(RedactionMode::None, fields, vec![]);
    let wire = full_arc
        .to_wire_with_scheme(&CanonicalScheme, &pool, desc)
        .unwrap();
    CanonicalScheme.check(&pool, desc, &wire).unwrap();
    ExactScheme.check(&pool, desc, &wire).unwrap();

    let decoded = ProtoArc::from_wire(&pool, desc, &wire, RedactionMode::None).unwrap();
    assert_eq!(decoded.tree_hash(), full_arc.tree_hash());
    assert_eq!(
        decoded
            .to_wire_with_scheme(&CanonicalScheme, &pool, desc)
            .unwrap(),
        wire
    );
}

// ── D3 & §2: MerkleCollection domain separation & bounds ────────────────────

#[test]
fn d3_merkle_collection_no_collisions_and_bounds_checked() {
    // 1. [] vs [empty] must have distinct root hashes.
    let empty_col = build_4ary_merkle_tree(vec![]).unwrap();
    let one_empty_leaf =
        build_4ary_merkle_tree(vec![ProtoNode::empty(RedactionMode::None)]).unwrap();
    assert_eq!(empty_col.len(), 0);
    assert_eq!(one_empty_leaf.len(), 1);
    assert_ne!(empty_col.tree_hash(), one_empty_leaf.tree_hash());

    // 2. 5-leaf tree vs 2-leaf tree constructed from the 5-leaf tree's two level-1 buckets.
    let leaves5: Vec<ProtoNode> = (0..5)
        .map(|i| {
            let mut f = BTreeMap::new();
            f.insert(1, FieldValue::Scalar(Scalar::Int32(i)));
            ProtoNode::new(RedactionMode::None, f, vec![])
        })
        .collect();
    let col5 = build_4ary_merkle_tree(leaves5).unwrap();

    let root5 = col5.root().unwrap();
    let FieldValue::Message(NodeRef::Hot(b1)) =
        root5.get(&FieldPath::fields(&[1])).unwrap().unwrap()
    else {
        panic!("expected bucket 1");
    };
    let FieldValue::Message(NodeRef::Hot(b2)) =
        root5.get(&FieldPath::fields(&[2])).unwrap().unwrap()
    else {
        panic!("expected bucket 2");
    };
    // Build a 2-leaf collection whose leaves have the exact same fields as b1 and b2.
    let leaf_b1 = ProtoNode::new(RedactionMode::None, b1.fields().clone(), vec![]);
    let leaf_b2 = ProtoNode::new(RedactionMode::None, b2.fields().clone(), vec![]);
    let col2 = build_4ary_merkle_tree(vec![leaf_b1, leaf_b2]).unwrap();

    assert_ne!(col5.tree_hash(), col2.tree_hash());
    assert_ne!(
        col5.root().unwrap().tree_hash(),
        col2.root().unwrap().tree_hash()
    );

    // 3. Out-of-bounds index returns IndexOutOfBounds.
    assert_eq!(
        merkle_4ary_path(4, 5, &[]).unwrap_err(),
        ArcError::IndexOutOfBounds { index: 5, len: 4 }
    );
    assert_eq!(
        col5.fork_leaf(
            7,
            &[PathStep::field(1)],
            EditOp::Set(FieldValue::Scalar(Scalar::Int32(1)))
        )
        .unwrap_err(),
        ArcError::IndexOutOfBounds { index: 7, len: 5 }
    );

    // Valid collection proof verifies against col5, fails against col2.
    let cproof = col5.prove(4, &[PathStep::field(1)]).unwrap();
    assert!(verify_collection_proof(col5.tree_hash(), &cproof));
    assert!(!verify_collection_proof(col2.tree_hash(), &cproof));
}

// ── D4: Bytes & String hashed by digest; compact proofs ─────────────────────

#[test]
fn d4_large_bytes_and_string_siblings_use_32_byte_digest_in_proof() {
    let big_bytes = vec![0x5Au8; 256 * 1024];
    let big_str = "x".repeat(256 * 1024);

    let mut fields = BTreeMap::new();
    fields.insert(1, FieldValue::Scalar(Scalar::Uint64(42)));
    fields.insert(2, FieldValue::bytes(&big_bytes));
    fields.insert(3, FieldValue::string(&big_str));
    let arc = ProtoArc::new(RedactionMode::None, fields, vec![]);

    let proof = arc.prove(&FieldPath::fields(&[1])).unwrap();
    assert!(verify_proof(arc.tree_hash(), &proof, RedactionMode::None));

    // Sibling fields 2 and 3 in the proof carry 32-byte digests, not raw 256 KiB payloads!
    assert_eq!(
        proof.steps[0].sibling_fields.get(&2),
        Some(&ProofValue::Stub {
            kind: FieldKindTag::BytesTree,
            digest: hash_bytes_leaf(&big_bytes)
        })
    );
    assert_eq!(
        proof.steps[0].sibling_fields.get(&3),
        Some(&ProofValue::Stub {
            kind: FieldKindTag::StringTree,
            digest: hash_string_leaf(&big_str)
        })
    );
}

// ── §2 Defects regression tests ─────────────────────────────────────────────

#[test]
fn defect_remove_below_absent_parent_is_noop() {
    let empty = ProtoArc::empty(RedactionMode::None);
    let forked = empty
        .fork(&FieldDiff::new(vec![FieldEdit::remove(FieldPath::fields(
            &[6, 1],
        ))]))
        .unwrap();
    assert_eq!(forked.tree_hash(), empty.tree_hash());
    assert!(forked.ptr_eq(&empty));
    assert_eq!(forked.get(&FieldPath::fields(&[6])).unwrap(), None);
}

#[test]
fn defect_block_decoder_rejects_unsorted_duplicate_fields_and_map_keys() {
    // Duplicate field number (1, 1).
    let mut dup_field = Vec::new();
    dup_field.extend_from_slice(b"PA3M");
    dup_field.push(0x02); // c = 2
    for _ in 0..2 {
        dup_field.push(0x01); // field_number = 1
        dup_field.push(0x01); // FieldKindTag::Bool
        dup_field.push(0x01); // true
    }
    dup_field.push(0x00); // u = 0
    assert!(matches!(
        decode_node_block(&dup_field),
        Err(ArcError::DecodeBlock(msg)) if msg.contains("strictly ascending")
    ));

    // Descending field numbers (2, 1).
    let mut desc_field = Vec::new();
    desc_field.extend_from_slice(b"PA3M");
    desc_field.push(0x02); // c = 2
    for num in [2u8, 1] {
        desc_field.push(num);
        desc_field.push(0x01); // FieldKindTag::Bool
        desc_field.push(0x01); // true
    }
    desc_field.push(0x00); // u = 0
    assert!(matches!(
        decode_node_block(&desc_field),
        Err(ArcError::DecodeBlock(msg)) if msg.contains("strictly ascending")
    ));

    // Duplicate/descending map keys (2, 1).
    let mut desc_map = Vec::new();
    desc_map.extend_from_slice(b"PA3M");
    desc_map.push(0x01); // c = 1
    desc_map.push(0x01); // field_number = 1
    desc_map.push(0x0F); // FieldKindTag::Map
    desc_map.push(0x02); // map count = 2
    for k in [2i64, 1] {
        desc_map.push(0x02); // MapKeyTag::Int
        desc_map.extend_from_slice(&k.to_le_bytes());
        desc_map.push(0x01); // FieldKindTag::Bool
        desc_map.push(0x01); // true
    }
    desc_map.push(0x00); // u = 0
    assert!(matches!(
        decode_node_block(&desc_map),
        Err(ArcError::DecodeBlock(msg)) if msg.contains("strictly ascending")
    ));
}

#[test]
fn defect_from_wire_rejects_unknown_in_map_entry_and_merges_repeated_singular_submsg() {
    let pool = build_full_types_pool();
    let desc = pool.message_by_name("full.Full").unwrap();

    // Unknown field 3 inside map entry for field 13 (tag = (13<<3)|2 = 0x6a).
    let map_with_unknown = [0x6a, 0x06, 0x08, 0x02, 0x10, 0x02, 0x18, 0x05];
    assert!(matches!(
        from_wire(&pool, desc, &map_with_unknown, RedactionMode::None),
        Err(WireError::UnknownFieldInMapEntry {
            field_number: 13,
            entry_field_number: 3
        })
    ));
    assert_eq!(
        ExactScheme.check(&pool, desc, &map_with_unknown),
        Err(SchemeError::UnknownField { field_number: 3 })
    );

    // Repeated singular sub-message field 12 (tag = (12<<3)|2 = 0x62):
    // first sets sub.x = 5, second is empty (or sets sub.y = "hi") -> must MERGE, keeping sub.x = 5!
    let merged_wire = [0x62, 0x02, 0x08, 0x05, 0x62, 0x04, 0x12, 0x02, b'h', b'i'];
    let arc = from_wire(&pool, desc, &merged_wire, RedactionMode::None).unwrap();
    assert_eq!(
        arc.get(&FieldPath::fields(&[12, 1])).unwrap(),
        Some(&FieldValue::Scalar(Scalar::Int32(5)))
    );
    assert_eq!(
        arc.get(&FieldPath::fields(&[12, 2])).unwrap(),
        Some(&FieldValue::string("hi"))
    );

    // Second empty sub-message must NOT wipe sub.x = 5!
    let merged_empty_second = [0x62, 0x02, 0x08, 0x05, 0x62, 0x00];
    let arc2 = from_wire(&pool, desc, &merged_empty_second, RedactionMode::None).unwrap();
    assert_eq!(
        arc2.get(&FieldPath::fields(&[12, 1])).unwrap(),
        Some(&FieldValue::Scalar(Scalar::Int32(5)))
    );
}

#[test]
fn defect_canonical_unknown_field_error_is_deterministic_in_wire_order() {
    let pool = build_full_types_pool();
    let desc = pool.message_by_name("full.Full").unwrap();

    // Wire has unknown field 50 (tag 400 = [0x90, 0x03]) followed by unknown field 40
    // (tag 320 = [0xc0, 0x02]) -> must always report 50 first!
    let wire = [0x90, 0x03, 0x01, 0xc0, 0x02, 0x01];
    for _ in 0..20 {
        assert_eq!(
            CanonicalScheme.check(&pool, desc, &wire),
            Err(SchemeError::UnknownField { field_number: 50 })
        );
    }
}

// ── §3 Performance & §4 Hygiene ─────────────────────────────────────────────

#[test]
fn perf_batch_1000_edits_in_one_fork_and_arc_map_sharing() {
    let mut big_map = BTreeMap::new();
    for i in 0..1000i64 {
        big_map.insert(MapKey::Int(i), FieldValue::Scalar(Scalar::Int64(i)));
    }
    let mut fields = BTreeMap::new();
    fields.insert(1, FieldValue::Scalar(Scalar::Int64(0)));
    fields.insert(2, FieldValue::bytes(vec![0xABu8; 1024 * 1024])); // 1 MiB leaf
    fields.insert(3, FieldValue::map(big_map));
    let base = ProtoArc::new(RedactionMode::None, fields, vec![]);

    // 1,000 edits in a single fork() rebuild and hash the node once.
    let edits: Vec<FieldEdit> = (1..=1000i64)
        .map(|i| {
            FieldEdit::set(
                FieldPath::fields(&[1]),
                FieldValue::Scalar(Scalar::Int64(i)),
            )
        })
        .collect();
    let forked = base.fork(&FieldDiff::new(edits)).unwrap();
    assert_eq!(
        forked.get(&FieldPath::fields(&[1])).unwrap(),
        Some(&FieldValue::Scalar(Scalar::Int64(1000)))
    );

    // Untouched 1000-entry map shares exact Arc pointer!
    let FieldValue::Map(base_map) = base.get(&FieldPath::fields(&[3])).unwrap().unwrap() else {
        panic!("expected map");
    };
    let FieldValue::Map(fork_map) = forked.get(&FieldPath::fields(&[3])).unwrap().unwrap() else {
        panic!("expected map");
    };
    assert!(Arc::ptr_eq(base_map, fork_map));

    // Fork setting an empty Repeated or Map removes the field consistently.
    let cleared = forked
        .fork(&FieldDiff::new(vec![FieldEdit::set(
            FieldPath::fields(&[3]),
            FieldValue::map(BTreeMap::new()),
        )]))
        .unwrap();
    assert_eq!(cleared.get(&FieldPath::fields(&[3])).unwrap(), None);
}

struct CountingDynStore {
    inner: MemStore,
    gets: AtomicUsize,
    contains_calls: AtomicUsize,
    fail_put: bool,
}

impl BlockStore for CountingDynStore {
    fn get(&self, hash: &TreeHash) -> Result<Option<protoarc::Bytes>, StoreError> {
        self.gets.fetch_add(1, Ordering::Relaxed);
        self.inner.get(hash)
    }

    fn put(&self, hash: TreeHash, bytes: protoarc::Bytes) -> Result<(), StoreError> {
        if self.fail_put {
            return Err("disk full".into());
        }
        self.inner.put(hash, bytes)
    }

    fn contains(&self, hash: &TreeHash) -> Result<bool, StoreError> {
        self.contains_calls.fetch_add(1, Ordering::Relaxed);
        self.inner.contains(hash)
    }
}

#[test]
fn hygiene_dyn_block_store_fallible_contains_and_field_value_size() {
    // FieldValue size stays compact (<= 48 bytes; 40 bytes on 64-bit) regardless of features.
    assert!(
        std::mem::size_of::<FieldValue>() <= 48,
        "FieldValue too large: {} bytes",
        std::mem::size_of::<FieldValue>()
    );

    let store = CountingDynStore {
        inner: MemStore::new(),
        gets: AtomicUsize::new(0),
        contains_calls: AtomicUsize::new(0),
        fail_put: false,
    };
    let dyn_store: &dyn BlockStore = &store;

    let mut f = BTreeMap::new();
    f.insert(1, FieldValue::Scalar(Scalar::Int32(7)));
    let arc = ProtoArc::new(RedactionMode::None, f, vec![]);

    let root = arc.dehydrate(dyn_store).unwrap();
    assert_eq!(
        store.gets.load(Ordering::Relaxed),
        0,
        "dehydrate must use contains, not get"
    );
    assert!(store.contains_calls.load(Ordering::Relaxed) >= 1);

    let loaded = ProtoArc::from_cold_with(
        root,
        dyn_store,
        &DecodeOptions::untrusted(),
        RedactionMode::None,
    )
    .unwrap();
    assert_eq!(loaded.tree_hash(), root);

    // Fallible store error propagates as ArcError::Store.
    let failing = CountingDynStore {
        inner: MemStore::new(),
        gets: AtomicUsize::new(0),
        contains_calls: AtomicUsize::new(0),
        fail_put: true,
    };
    let err = arc.dehydrate(&failing as &dyn BlockStore).unwrap_err();
    assert!(matches!(err, ArcError::Store(msg) if msg.contains("disk full")));
}

// ── §5 Mutation / Property test ─────────────────────────────────────────────

struct XorShift64(u64);

impl XorShift64 {
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn next_usize(&mut self, bound: usize) -> usize {
        (self.next_u64() as usize) % bound
    }
}

fn check_canonical_fixed_point(pool: &Arc<DescriptorPool>, msg_idx: MessageIndex, bytes: &[u8]) {
    let desc = pool.message(msg_idx);
    let canonical_res = CanonicalScheme.check(pool, desc, bytes);
    let exact_res = ExactScheme.check(pool, desc, bytes);
    let _ = CosmosAdr027Scheme.check(pool, desc, bytes);
    let _ = from_wire(pool, desc, bytes, RedactionMode::None);
    let _ = decode_node_block(bytes);

    if canonical_res.is_ok() {
        // Everything Canonical accepts MUST also pass Exact.
        assert!(
            exact_res.is_ok(),
            "Canonical accepted bytes that Exact rejected: {bytes:02x?} -> {exact_res:?}"
        );

        // Must be a fixed point of Canonical::encode_node(from_wire(bytes, RedactionMode::None)).
        let arc = ProtoArc::from_wire_with_scheme(
            &CanonicalScheme,
            pool,
            desc,
            bytes,
            RedactionMode::None,
        )
        .expect("from_wire_with_scheme must succeed when Canonical::check passed");
        let reencoded_node = CanonicalScheme
            .encode_node(pool, desc, arc.root())
            .expect("Canonical::encode_node must succeed");
        assert_eq!(
            reencoded_node, bytes,
            "Canonical::encode_node is not a fixed point for {bytes:02x?}"
        );

        // Must also be a fixed point of Canonical::encode(DynamicMessage::decode(bytes)).
        let dyn_msg = DynamicMessage::decode(Arc::clone(pool), msg_idx, bytes)
            .expect("DynamicMessage::decode must succeed when Canonical::check passed");
        let reencoded_dyn = CanonicalScheme
            .encode(pool, desc, &dyn_msg)
            .expect("Canonical::encode must succeed");
        assert_eq!(
            reencoded_dyn, bytes,
            "Canonical::encode is not a fixed point for {bytes:02x?}"
        );
    }
}

#[test]
fn property_canonical_accepts_implies_exact_and_fixed_point_under_mutations() {
    let pool = build_full_types_pool();
    let msg_idx = pool.message_index("full.Full").unwrap();
    let desc = pool.message(msg_idx);

    // Seed corpus of valid canonical messages exercising all field kinds.
    let mut seeds: Vec<Vec<u8>> = vec![vec![]];

    let mut f1 = BTreeMap::new();
    f1.insert(1, FieldValue::Scalar(Scalar::Int32(-1)));
    f1.insert(2, FieldValue::Scalar(Scalar::Int32(-42)));
    f1.insert(3, FieldValue::Scalar(Scalar::Int64(-999)));
    f1.insert(4, FieldValue::Scalar(Scalar::Uint32(77)));
    f1.insert(5, FieldValue::Scalar(Scalar::Uint64(88)));
    f1.insert(6, FieldValue::Scalar(Scalar::Int32(-5)));
    f1.insert(7, FieldValue::Scalar(Scalar::Int64(-6)));
    f1.insert(8, FieldValue::Scalar(Scalar::Float(-0.0)));
    f1.insert(
        9,
        FieldValue::Scalar(Scalar::Double(f64::from_bits(0x7ff8_0000_0000_0007))),
    );
    f1.insert(
        10,
        FieldValue::repeated(vec![
            FieldValue::Scalar(Scalar::Int32(-2)),
            FieldValue::Scalar(Scalar::Int32(3)),
        ]),
    );
    f1.insert(
        12,
        FieldValue::Message(NodeRef::hot(ProtoNode::new(
            RedactionMode::None,
            BTreeMap::from([(1, FieldValue::Scalar(Scalar::Int32(9)))]),
            vec![],
        ))),
    );
    f1.insert(
        13,
        FieldValue::map(BTreeMap::from([
            (MapKey::Int(-1), FieldValue::Scalar(Scalar::Int32(0))),
            (MapKey::Int(2), FieldValue::Scalar(Scalar::Int32(-3))),
        ])),
    );
    f1.insert(20, FieldValue::Scalar(Scalar::Int32(0))); // oneof explicit presence
    let seed1 = ProtoArc::new(RedactionMode::None, f1, vec![])
        .to_wire_with_scheme(&CanonicalScheme, &pool, desc)
        .unwrap();
    seeds.push(seed1);

    // Also include a serialized PA3M message block in the seed corpus for block-decoder fuzzing.
    let block_seed = encode_node_block(ProtoArc::empty(RedactionMode::None).root());
    seeds.push(block_seed);

    for seed in &seeds {
        check_canonical_fixed_point(&pool, msg_idx, seed);
    }

    // Mutate seeds deterministically 2,000 times and verify the fixed-point invariant on every one.
    let mut rng = XorShift64(0x9e37_79b9_7f4a_7c15);
    for _ in 0..2_000 {
        let mut buf = seeds[rng.next_usize(seeds.len())].clone();
        let ops = 1 + rng.next_usize(4);
        for _ in 0..ops {
            match rng.next_usize(5) {
                0 if !buf.is_empty() => {
                    let i = rng.next_usize(buf.len());
                    buf[i] ^= 1u8 << rng.next_usize(8);
                }
                1 if !buf.is_empty() => {
                    let i = rng.next_usize(buf.len());
                    buf[i] = rng.next_u64() as u8;
                }
                2 if !buf.is_empty() => {
                    let i = rng.next_usize(buf.len());
                    buf.remove(i);
                }
                3 => {
                    let i = rng.next_usize(buf.len() + 1);
                    buf.insert(i, rng.next_u64() as u8);
                }
                _ => {
                    let len = rng.next_usize(buf.len() + 1);
                    buf.truncate(len);
                }
            }
        }
        check_canonical_fixed_point(&pool, msg_idx, &buf);
    }
}
