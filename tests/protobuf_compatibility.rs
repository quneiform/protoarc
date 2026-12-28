// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Differential Protobuf compatibility matrix and direct `ProtoNode` reflection tests.
//!
//! Exercises every row documented in `docs/protobuf-compatibility.md` as well as the curated
//! `protoarc::prelude` front door and zero-wire-roundtrip `ProtoNodeReflectExt`.

use std::collections::BTreeMap;
use std::sync::Arc;

use buffa_descriptor::generated::descriptor::{
    DescriptorProto, Edition, FieldDescriptorProto, FileDescriptorProto, FileDescriptorSet,
    OneofDescriptorProto,
    field_descriptor_proto::{Label, Type},
};
use buffa_descriptor::{DescriptorPool, DynamicMessage, ReflectMessage, ReflectMessageMut, Value};
use protoarc::prelude::*;
use protoarc::{UnknownField, WireType, from_wire_raw, to_wire_raw};

fn scalar_field(
    name: &str,
    number: i32,
    ty: Type,
    label: Label,
    proto3_optional: bool,
    oneof_index: Option<i32>,
) -> FieldDescriptorProto {
    FieldDescriptorProto {
        name: Some(name.into()),
        number: Some(number),
        label: Some(label),
        r#type: Some(ty),
        proto3_optional: proto3_optional.then_some(true),
        oneof_index,
        ..Default::default()
    }
}

fn msg_field(
    name: &str,
    number: i32,
    type_name: &str,
    label: Label,
    oneof_index: Option<i32>,
) -> FieldDescriptorProto {
    FieldDescriptorProto {
        name: Some(name.into()),
        number: Some(number),
        label: Some(label),
        r#type: Some(Type::TYPE_MESSAGE),
        type_name: Some(type_name.into()),
        oneof_index,
        ..Default::default()
    }
}

fn build_compat_pool() -> Arc<DescriptorPool> {
    // Nested message `compat.Meta`
    let meta = DescriptorProto {
        name: Some("Meta".into()),
        field: vec![
            scalar_field(
                "tag",
                1,
                Type::TYPE_STRING,
                Label::LABEL_OPTIONAL,
                false,
                None,
            ),
            scalar_field(
                "rev",
                2,
                Type::TYPE_UINT32,
                Label::LABEL_OPTIONAL,
                false,
                None,
            ),
        ],
        ..Default::default()
    };

    // Map entry `compat.RecordV2.AttrsEntry` (`map<string, int64>`)
    let attrs_entry = DescriptorProto {
        name: Some("AttrsEntry".into()),
        field: vec![
            scalar_field(
                "key",
                1,
                Type::TYPE_STRING,
                Label::LABEL_OPTIONAL,
                false,
                None,
            ),
            scalar_field(
                "value",
                2,
                Type::TYPE_INT64,
                Label::LABEL_OPTIONAL,
                false,
                None,
            ),
        ],
        options: buffa::MessageField::some(
            buffa_descriptor::generated::descriptor::MessageOptions {
                map_entry: Some(true),
                ..Default::default()
            },
        ),
        ..Default::default()
    };

    // Schema v1: fields 1..=6 (lacks field 7 `extra_v2` so v2 payloads test schema evolution).
    let record_v1 = DescriptorProto {
        name: Some("RecordV1".into()),
        field: vec![
            scalar_field(
                "implicit_count",
                1,
                Type::TYPE_UINT64,
                Label::LABEL_OPTIONAL,
                false,
                None,
            ),
            scalar_field(
                "explicit_count",
                2,
                Type::TYPE_UINT64,
                Label::LABEL_OPTIONAL,
                true,
                Some(1),
            ),
            scalar_field(
                "nums",
                3,
                Type::TYPE_INT32,
                Label::LABEL_REPEATED,
                false,
                None,
            ),
            msg_field("meta", 4, ".compat.Meta", Label::LABEL_OPTIONAL, None),
            scalar_field(
                "text_choice",
                5,
                Type::TYPE_STRING,
                Label::LABEL_OPTIONAL,
                false,
                Some(0),
            ),
            msg_field(
                "meta_choice",
                6,
                ".compat.Meta",
                Label::LABEL_OPTIONAL,
                Some(0),
            ),
        ],
        oneof_decl: vec![
            OneofDescriptorProto {
                name: Some("payload".into()),
                ..Default::default()
            },
            OneofDescriptorProto {
                name: Some("_explicit_count".into()),
                ..Default::default()
            },
        ],
        ..Default::default()
    };

    // Schema v2: adds field 7 `extra_v2` (string) and field 8 `attrs` (`map<string, int64>`).
    let mut v2_fields = record_v1.field.clone();
    v2_fields.push(scalar_field(
        "extra_v2",
        7,
        Type::TYPE_STRING,
        Label::LABEL_OPTIONAL,
        false,
        None,
    ));
    v2_fields.push(msg_field(
        "attrs",
        8,
        ".compat.RecordV2.AttrsEntry",
        Label::LABEL_REPEATED,
        None,
    ));
    let record_v2 = DescriptorProto {
        name: Some("RecordV2".into()),
        field: v2_fields,
        nested_type: vec![attrs_entry],
        oneof_decl: record_v1.oneof_decl.clone(),
        ..Default::default()
    };

    let file = FileDescriptorProto {
        name: Some("compat.proto".into()),
        package: Some("compat".into()),
        syntax: Some("proto3".into()),
        edition: Some(Edition::EDITION_PROTO3),
        message_type: vec![meta, record_v1, record_v2],
        ..Default::default()
    };
    let fds = FileDescriptorSet {
        file: vec![file],
        ..Default::default()
    };
    Arc::new(DescriptorPool::new(fds).expect("valid descriptor pool"))
}

#[test]
fn compatibility_matrix_presence_oneof_repeated_maps_unknowns_and_schema_evolution() {
    let pool = build_compat_pool();
    let v1_schema = ProtoSchema::by_name(Arc::clone(&pool), "compat.RecordV1").unwrap();
    let v2_schema = ProtoSchema::by_name(Arc::clone(&pool), "compat.RecordV2").unwrap();
    let v1_desc = v1_schema.descriptor();
    let v2_desc = v2_schema.descriptor();

    // 1. Explicit vs implicit presence: explicit_count = 0 stays present; implicit_count = 0 is omitted.
    let mut wire = Vec::new();
    // field 1 (implicit_count) = 0
    wire.extend_from_slice(&[0x08, 0x00]);
    // field 2 (explicit_count) = 0
    wire.extend_from_slice(&[0x10, 0x00]);
    // field 3 (nums): unpacked [10, 20, 30]
    wire.extend_from_slice(&[0x18, 10, 0x18, 20, 0x18, 30]);
    // field 5 (oneof payload.text_choice) = "first", then replaced by field 6 (meta_choice) on wire.
    wire.extend_from_slice(&[0x2a, 5]);
    wire.extend_from_slice(b"first");
    // field 6 (meta_choice): { tag: "nested", rev: 7 }
    let nested_wire = [0x0a, 6, b'n', b'e', b's', b't', b'e', b'd', 0x10, 7];
    wire.push(0x32);
    wire.push(nested_wire.len() as u8);
    wire.extend_from_slice(&nested_wire);
    // field 7 (extra_v2 = "v2-only"): known in v2, unknown in v1!
    wire.extend_from_slice(&[0x3a, 7]);
    wire.extend_from_slice(b"v2-only");
    // field 8 (attrs map): duplicate key "k" ("k" -> 1, then "a" -> 9, then "k" -> 2 => last-wins).
    let entry1 = [0x0a, 1, b'k', 0x10, 1];
    let entry2 = [0x0a, 1, b'a', 0x10, 9];
    let entry3 = [0x0a, 1, b'k', 0x10, 2];
    for e in [entry1, entry2, entry3] {
        wire.push(0x42);
        wire.push(e.len() as u8);
        wire.extend_from_slice(&e);
    }

    // Open under v2:
    let arc_v2 = from_wire(&pool, v2_desc, &wire, RedactionMode::None).unwrap();
    // Implicit 0 omitted; explicit 0 preserved!
    assert_eq!(arc_v2.get(&FieldPath::fields(&[1])).unwrap(), None);
    assert_eq!(
        arc_v2.get(&FieldPath::fields(&[2])).unwrap(),
        Some(&FieldValue::Scalar(Scalar::Uint64(0)))
    );
    // Oneof: last wire occurrence (field 6 meta_choice) replaced field 5 text_choice.
    assert_eq!(arc_v2.get(&FieldPath::fields(&[5])).unwrap(), None);
    let (arm_num, arm_name, _) =
        active_oneof_field(v2_desc, arc_v2.root(), "payload").expect("active oneof arm");
    assert_eq!((arm_num, arm_name), (6, "meta_choice"));
    // Map duplicate key resolved last-wins ("k" == 2, "a" == 9).
    assert_eq!(
        arc_v2
            .get(&FieldPath::new(vec![PathStep::key(
                8,
                MapKey::String("k".into())
            )]))
            .unwrap(),
        Some(&FieldValue::Scalar(Scalar::Int64(2)))
    );
    assert_eq!(
        arc_v2
            .get(&FieldPath::new(vec![PathStep::key(
                8,
                MapKey::String("a".into())
            )]))
            .unwrap(),
        Some(&FieldValue::Scalar(Scalar::Int64(9)))
    );

    // Canonical re-encoding matches across wire-order variations (structural equality).
    let canon_bytes = to_wire_with_scheme(&CanonicalScheme, &pool, v2_desc, &arc_v2).unwrap();
    let arc_v2_canon = from_wire_with_scheme(
        &CanonicalScheme,
        &pool,
        v2_desc,
        &canon_bytes,
        RedactionMode::None,
    )
    .unwrap();
    assert_eq!(arc_v2.tree_hash(), arc_v2_canon.tree_hash());

    // Repeated field edit (replace + remove) and oneof switch + clear via ProtoDraft / FieldDiff.
    let mut draft = ProtoDraft::new(arc_v2.root());
    draft
        .set(
            FieldPath::new(vec![PathStep::index(3, 1)]),
            FieldValue::Scalar(Scalar::Int32(25)),
        )
        .unwrap();
    draft
        .remove(FieldPath::new(vec![PathStep::index(3, 0)]))
        .unwrap();
    // Switch oneof from field 6 to field 5:
    draft.remove(FieldPath::fields(&[6])).unwrap();
    draft
        .set(FieldPath::fields(&[5]), FieldValue::string("switched"))
        .unwrap();
    let edited = arc_v2.fork(&draft.finish()).unwrap();
    assert_eq!(
        edited.get(&FieldPath::fields(&[3])).unwrap(),
        Some(&FieldValue::Repeated(Arc::from(vec![
            FieldValue::Scalar(Scalar::Int32(25)),
            FieldValue::Scalar(Scalar::Int32(30)),
        ])))
    );
    assert_eq!(
        active_oneof_field(v2_desc, edited.root(), "payload").map(|(n, s, _)| (n, s)),
        Some((5, "text_choice"))
    );

    // Schema evolution: open v2 wire bytes under v1 (fields 7 and 8 preserved as unknown fields!),
    // edit known field 2, re-encode under v1 ExactScheme, and re-open under v2 with zero data loss!
    let arc_v1 = from_wire_with_scheme(
        &ExactScheme,
        &pool,
        v1_desc,
        &canon_bytes,
        RedactionMode::None,
    )
    .unwrap();
    assert!(
        !arc_v1.root().unknown().is_empty(),
        "v2 fields 7 and 8 must survive as preserved unknown fields under v1"
    );
    assert!(
        from_wire_with_scheme(
            &CanonicalScheme,
            &pool,
            v1_desc,
            &canon_bytes,
            RedactionMode::None
        )
        .is_err(),
        "CanonicalScheme must fail closed on unknown fields"
    );

    let arc_v1_edited = arc_v1
        .fork(&FieldDiff::new(vec![FieldEdit::set(
            FieldPath::fields(&[2]),
            FieldValue::Scalar(Scalar::Uint64(99)),
        )]))
        .unwrap();
    let v1_reencoded = to_wire_with_scheme(&ExactScheme, &pool, v1_desc, &arc_v1_edited).unwrap();
    let reopened_v2 = from_wire(&pool, v2_desc, &v1_reencoded, RedactionMode::None).unwrap();
    assert_eq!(
        reopened_v2.get(&FieldPath::fields(&[2])).unwrap(),
        Some(&FieldValue::Scalar(Scalar::Uint64(99)))
    );
    assert_eq!(
        reopened_v2.get(&FieldPath::fields(&[7])).unwrap(),
        Some(&FieldValue::string("v2-only"))
    );
    assert_eq!(
        reopened_v2
            .get(&FieldPath::new(vec![PathStep::key(
                8,
                MapKey::String("k".into())
            )]))
            .unwrap(),
        Some(&FieldValue::Scalar(Scalar::Int64(2)))
    );

    // Schema-less raw wire roundtrip (prost / opaque-envelope interop).
    let raw_arc = from_wire_raw(&canon_bytes, RedactionMode::None).unwrap();
    let raw_out = to_wire_raw(&raw_arc).unwrap();
    assert_eq!(raw_out, canon_bytes);
}

#[test]
fn direct_protonode_dynamic_reflection_handles_nested_messages_oneofs_maps_and_unknowns() {
    let pool = build_compat_pool();
    let v2_schema = ProtoSchema::by_name(Arc::clone(&pool), "compat.RecordV2").unwrap();
    let v2_desc = v2_schema.descriptor();

    // Build a ProtoArc directly with nested messages, real oneof, repeated, MerkleMap, and unknown field.
    let nested = ProtoNode::new(
        RedactionMode::None,
        BTreeMap::from([
            (1, FieldValue::string("inner-tag")),
            (2, FieldValue::Scalar(Scalar::Uint32(11))),
        ]),
        Vec::new(),
    );
    let choice_nested = ProtoNode::new(
        RedactionMode::None,
        BTreeMap::from([
            (1, FieldValue::string("oneof-msg")),
            (2, FieldValue::Scalar(Scalar::Uint32(22))),
        ]),
        Vec::new(),
    );
    let mut attrs = MerkleMap::empty();
    attrs = attrs
        .insert(
            MapKey::String("alpha".into()),
            FieldValue::Scalar(Scalar::Int64(-5)),
        )
        .unwrap();
    attrs = attrs
        .insert(
            MapKey::String("beta".into()),
            FieldValue::Scalar(Scalar::Int64(42)),
        )
        .unwrap();

    let node = ProtoNode::new_with_map_scheme(
        RedactionMode::None,
        MapScheme::Radix16V1 { threshold: 0 },
        BTreeMap::from([
            (1, FieldValue::Scalar(Scalar::Uint64(7))),
            (2, FieldValue::Scalar(Scalar::Uint64(0))),
            (
                3,
                FieldValue::Repeated(Arc::from(vec![
                    FieldValue::Scalar(Scalar::Int32(-1)),
                    FieldValue::Scalar(Scalar::Int32(99)),
                ])),
            ),
            (4, FieldValue::Message(NodeRef::Hot(Arc::new(nested)))),
            (
                6,
                FieldValue::Message(NodeRef::Hot(Arc::new(choice_nested))),
            ),
            (7, FieldValue::string("reflect-v2")),
            (8, FieldValue::MerkleMap(Arc::new(attrs))),
        ]),
        vec![UnknownField::new(77, WireType::Fixed32, vec![1, 2, 3, 4])],
    );
    let arc = ProtoArc::from_node(Arc::new(node));

    // Direct ProtoArc -> DynamicMessage (zero intermediate wire encode/decode).
    let dm: DynamicMessage = arc.to_dynamic(&v2_schema).expect("direct to_dynamic");
    assert_eq!(dm.field_by_number(1), Some(&Value::U64(7)));
    assert_eq!(dm.field_by_number(2), Some(&Value::U64(0)));
    assert!(dm.has(v2_desc.field(2).unwrap()));
    assert_eq!(dm.unknown_fields().len(), 1);
    assert_eq!(dm.unknown_fields().iter().next().unwrap().number, 77);

    // Direct DynamicMessage -> ProtoArc (zero intermediate wire encode/decode) matches root hash
    // when converted under matching MapScheme::Inline / wire parity.
    let roundtrip_arc =
        ProtoArc::from_dynamic(&dm, RedactionMode::None).expect("direct from_dynamic");
    let wire_via_dm = dm.encode_to_vec();
    let arc_via_wire =
        from_wire(&pool, v2_desc, &wire_via_dm, RedactionMode::None).expect("from_wire");
    assert_eq!(roundtrip_arc.tree_hash(), arc_via_wire.tree_hash());

    // Real oneof exclusivity guard: setting BOTH field 5 and field 6 must fail closed!
    let mut bad_dm = dm.clone();
    bad_dm
        .try_set(v2_desc.field(5).unwrap(), Value::String("cleared-6".into()))
        .unwrap();
    // On DynamicMessage itself, setting arm 5 automatically cleared arm 6.
    assert!(bad_dm.field_by_number(6).is_none());

    let conflict_node = ProtoNode::new(
        RedactionMode::None,
        BTreeMap::from([
            (5, FieldValue::string("both")),
            (
                6,
                FieldValue::Message(NodeRef::Hot(Arc::new(ProtoNode::empty(
                    RedactionMode::None,
                )))),
            ),
        ]),
        Vec::new(),
    );
    assert!(
        conflict_node.to_dynamic(&v2_schema).is_err(),
        "direct reflection must fail closed if a ProtoNode populates two arms of one real oneof"
    );
}
