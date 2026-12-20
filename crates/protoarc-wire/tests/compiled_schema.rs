// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::sync::Arc;

use buffa::Message as _;
use buffa_descriptor::generated::descriptor::field_descriptor_proto::{Label, Type};
use buffa_descriptor::generated::descriptor::{
    DescriptorProto, Edition, EnumDescriptorProto, EnumValueDescriptorProto, FeatureSet,
    FieldDescriptorProto, FieldOptions, FileDescriptorProto, FileDescriptorSet, FileOptions,
    MessageOptions, OneofDescriptorProto,
};
use buffa_descriptor::{DescriptorPool, DynamicMessage, ReflectMessageMut, Value};
use protoarc_tree::{
    ColdCollection, FieldPath, FieldValue, Mask, PathStep, ProtoArc, ProtoNode, RecordingObserver,
    RedactionMode, TreeDesc, TreeHash, WireCodec, provisional_chunk_config,
};
use protoarc_wire::{
    CompiledSchema, CompiledSchemaRegistry, ExactScheme, WireError, field_kinds, from_wire,
    from_wire_compiled, from_wire_compiled_observed, pack_dynamic_any, to_wire_compiled,
    to_wire_with_scheme,
};

fn fdp(
    name: &str,
    number: i32,
    label: Label,
    ty: Type,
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

fn any_file_proto() -> FileDescriptorProto {
    FileDescriptorProto {
        name: Some("google/protobuf/any.proto".into()),
        package: Some("google.protobuf".into()),
        syntax: Some("proto3".into()),
        message_type: vec![DescriptorProto {
            name: Some("Any".into()),
            field: vec![
                fdp(
                    "type_url",
                    1,
                    Label::LABEL_OPTIONAL,
                    Type::TYPE_STRING,
                    None,
                ),
                fdp("value", 2, Label::LABEL_OPTIONAL, Type::TYPE_BYTES, None),
            ],
            ..Default::default()
        }],
        ..Default::default()
    }
}

fn make_map_entry(name: &str, key_ty: Type, val_ty: Type, val_tn: Option<&str>) -> DescriptorProto {
    DescriptorProto {
        name: Some(name.into()),
        options: Some(MessageOptions {
            map_entry: Some(true),
            ..Default::default()
        })
        .into(),
        field: vec![
            fdp("key", 1, Label::LABEL_OPTIONAL, key_ty, None),
            fdp("value", 2, Label::LABEL_OPTIONAL, val_ty, val_tn),
        ],
        ..Default::default()
    }
}

fn set_by_name(msg: &mut DynamicMessage, name: &str, val: Value) {
    let pool = Arc::clone(msg.pool());
    let fd = pool
        .message(msg.message_index())
        .field_by_name(name)
        .unwrap();
    msg.try_set(fd, val).unwrap();
}

fn envelope_pool(include_v2_field: bool) -> Arc<DescriptorPool> {
    let explicit_u64 = FieldDescriptorProto {
        options: Some(FieldOptions {
            features: Some(FeatureSet {
                field_presence: Some(
                    buffa_descriptor::generated::descriptor::feature_set::FieldPresence::EXPLICIT,
                ),
                ..Default::default()
            })
            .into(),
            ..Default::default()
        })
        .into(),
        ..fdp("tag", 1, Label::LABEL_OPTIONAL, Type::TYPE_UINT64, None)
    };
    let sub = DescriptorProto {
        name: Some("Sub".into()),
        field: vec![
            explicit_u64,
            fdp("label", 2, Label::LABEL_OPTIONAL, Type::TYPE_STRING, None),
        ],
        ..Default::default()
    };

    let ch_a = FieldDescriptorProto {
        oneof_index: Some(0),
        ..fdp(
            "choice_a",
            7,
            Label::LABEL_OPTIONAL,
            Type::TYPE_SINT64,
            None,
        )
    };
    let ch_b = FieldDescriptorProto {
        oneof_index: Some(0),
        ..fdp(
            "choice_b",
            8,
            Label::LABEL_OPTIONAL,
            Type::TYPE_FIXED32,
            None,
        )
    };

    let mut msg_fields = vec![
        fdp("id", 1, Label::LABEL_OPTIONAL, Type::TYPE_UINT64, None),
        fdp("delta", 2, Label::LABEL_OPTIONAL, Type::TYPE_SINT32, None),
        fdp("nums", 3, Label::LABEL_REPEATED, Type::TYPE_SINT64, None),
        fdp(
            "sub",
            4,
            Label::LABEL_OPTIONAL,
            Type::TYPE_MESSAGE,
            Some(".acme.v1.Sub"),
        ),
        fdp(
            "counts",
            5,
            Label::LABEL_REPEATED,
            Type::TYPE_MESSAGE,
            Some(".acme.v1.Envelope.CountsEntry"),
        ),
        fdp(
            "subs",
            6,
            Label::LABEL_REPEATED,
            Type::TYPE_MESSAGE,
            Some(".acme.v1.Envelope.SubsEntry"),
        ),
        ch_a,
        ch_b,
        fdp(
            "detail",
            9,
            Label::LABEL_OPTIONAL,
            Type::TYPE_MESSAGE,
            Some(".google.protobuf.Any"),
        ),
    ];
    if include_v2_field {
        msg_fields.push(fdp(
            "v2_note",
            10,
            Label::LABEL_OPTIONAL,
            Type::TYPE_STRING,
            None,
        ));
    }

    let msg = DescriptorProto {
        name: Some("Envelope".into()),
        oneof_decl: vec![OneofDescriptorProto {
            name: Some("choice".into()),
            ..Default::default()
        }],
        nested_type: vec![
            make_map_entry("CountsEntry", Type::TYPE_STRING, Type::TYPE_UINT64, None),
            make_map_entry(
                "SubsEntry",
                Type::TYPE_STRING,
                Type::TYPE_MESSAGE,
                Some(".acme.v1.Sub"),
            ),
        ],
        field: msg_fields,
        ..Default::default()
    };

    let file = FileDescriptorProto {
        name: Some("acme/v1/envelope.proto".into()),
        package: Some("acme.v1".into()),
        edition: Some(Edition::EDITION_2023),
        syntax: Some("editions".into()),
        dependency: vec!["google/protobuf/any.proto".into()],
        options: Some(FileOptions {
            features: Some(FeatureSet {
                field_presence: Some(
                    buffa_descriptor::generated::descriptor::feature_set::FieldPresence::IMPLICIT,
                ),
                ..Default::default()
            })
            .into(),
            ..Default::default()
        })
        .into(),
        message_type: vec![sub, msg],
        ..Default::default()
    };

    let fds = FileDescriptorSet {
        file: vec![any_file_proto(), file],
        ..Default::default()
    };
    Arc::new(DescriptorPool::new(fds).unwrap())
}

#[test]
fn compiled_schema_matches_from_wire_with_any_unknowns_and_hot_swap() {
    let pool_v1 = envelope_pool(false);
    let idx_v1 = pool_v1.message_index("acme.v1.Envelope").unwrap();
    let desc_v1 = pool_v1.message(idx_v1);
    let sub_idx = pool_v1.message_index("acme.v1.Sub").unwrap();

    let mut sub_msg = DynamicMessage::new(Arc::clone(&pool_v1), sub_idx);
    set_by_name(&mut sub_msg, "tag", Value::U64(0));
    set_by_name(&mut sub_msg, "label", Value::String("inner".into()));

    let any_msg = pack_dynamic_any(&sub_msg);
    let any_idx = pool_v1.message_index("google.protobuf.Any").unwrap();
    let any_dyn = DynamicMessage::decode(
        Arc::clone(&pool_v1),
        any_idx,
        any_msg.encode_to_vec().as_slice(),
    )
    .unwrap();

    let mut env = DynamicMessage::new(Arc::clone(&pool_v1), idx_v1);
    set_by_name(&mut env, "id", Value::U64(777));
    set_by_name(&mut env, "delta", Value::I32(-42));
    set_by_name(
        &mut env,
        "nums",
        Value::List(vec![Value::I64(-1), Value::I64(0), Value::I64(999)]),
    );
    set_by_name(&mut env, "sub", Value::Message(sub_msg));
    set_by_name(&mut env, "choice_a", Value::I64(-12345));
    set_by_name(&mut env, "detail", Value::Message(any_dyn));

    let mut wire = env.encode_to_vec();
    let mut sub_patch = DynamicMessage::new(Arc::clone(&pool_v1), sub_idx);
    set_by_name(&mut sub_patch, "label", Value::String("merged".into()));
    let sub_patch_bytes = sub_patch.encode_to_vec();
    wire.push(0x22);
    wire.push(sub_patch_bytes.len() as u8);
    wire.extend_from_slice(&sub_patch_bytes);
    wire.extend_from_slice(&[0x98, 0x06, 55]);

    let compiled_v1 = CompiledSchema::from_descriptor(&pool_v1, desc_v1).unwrap();
    let dyn_arc = from_wire(&pool_v1, desc_v1, &wire, RedactionMode::None).unwrap();
    let rec = RecordingObserver::new();
    let cmp_arc =
        from_wire_compiled_observed(&compiled_v1, &wire, RedactionMode::None, &rec).unwrap();

    let obs_snap = rec.snapshot();
    assert_eq!(obs_snap.decodes, 1);
    assert_eq!(obs_snap.decode_bytes, wire.len());
    assert_eq!(obs_snap.decode_unknown_fields, 1);

    assert_eq!(
        dyn_arc.try_tree_hash().unwrap(),
        cmp_arc.try_tree_hash().unwrap()
    );
    assert_eq!(dyn_arc.root().unknown(), cmp_arc.root().unknown());

    let encoded = to_wire_compiled(&compiled_v1, &cmp_arc).unwrap();
    let codec_arc =
        <protoarc_tree::ProtoArc as WireCodec<CompiledSchema>>::decode_wire(&compiled_v1, &encoded)
            .unwrap();
    assert_eq!(
        cmp_arc.try_tree_hash().unwrap(),
        codec_arc.try_tree_hash().unwrap()
    );
    assert_eq!(
        WireCodec::encode_wire(&codec_arc, &compiled_v1).unwrap(),
        encoded
    );

    let (compiled_kinds, _) = compiled_v1.to_field_kind_table().unwrap();
    let desc_kinds = field_kinds(&pool_v1, desc_v1).unwrap();
    let mask = Mask::selecting(vec![
        FieldPath::new(vec![PathStep::field(1)]),
        FieldPath::new(vec![PathStep::field(4), PathStep::field(1)]),
    ]);
    let selected_dyn = dyn_arc.apply(&mask, &desc_kinds).unwrap().into_arc();
    let selected_cmp = cmp_arc.apply(&mask, &compiled_kinds).unwrap().into_arc();
    assert_eq!(
        selected_dyn.try_tree_hash().unwrap(),
        selected_cmp.try_tree_hash().unwrap()
    );
    assert_eq!(
        selected_cmp
            .get(&FieldPath::new(vec![
                PathStep::field(4),
                PathStep::field(1)
            ]))
            .unwrap(),
        Some(&FieldValue::Scalar(protoarc_rule::Scalar::Uint64(0)))
    );

    let mut registry = CompiledSchemaRegistry::new();
    let d1 = registry.register(compiled_v1);
    assert!(registry.get_by_digest(&d1).is_some());

    let pool_v2 = envelope_pool(true);
    let idx_v2 = pool_v2.message_index("acme.v1.Envelope").unwrap();
    let desc_v2 = pool_v2.message(idx_v2);
    let compiled_v2 = CompiledSchema::from_descriptor(&pool_v2, desc_v2).unwrap();
    let mut env_v2 = DynamicMessage::new(Arc::clone(&pool_v2), idx_v2);
    set_by_name(&mut env_v2, "id", Value::U64(888));
    set_by_name(&mut env_v2, "v2_note", Value::String("upgraded".into()));
    let wire_v2 = env_v2.encode_to_vec();

    let (d2, prev) = registry.replace(compiled_v2);
    assert_ne!(d1, d2);
    assert!(prev.is_some());
    assert!(registry.get_by_digest(&d1).is_none());
    let active = registry.get_by_name("acme.v1.Envelope").unwrap();
    assert_eq!(
        from_wire(&pool_v2, desc_v2, &wire_v2, RedactionMode::None)
            .unwrap()
            .try_tree_hash()
            .unwrap(),
        from_wire_compiled(active, &wire_v2, RedactionMode::None)
            .unwrap()
            .try_tree_hash()
            .unwrap()
    );
}

#[test]
fn compiled_schema_supports_plain_hash_stubs_cold_refusals_and_wire_omission() {
    let pool = envelope_pool(false);
    let idx = pool.message_index("acme.v1.Envelope").unwrap();
    let desc = pool.message(idx);
    let sub_idx = pool.message_index("acme.v1.Sub").unwrap();
    let compiled = CompiledSchema::from_descriptor(&pool, desc).unwrap();

    let mut sub_msg = DynamicMessage::new(Arc::clone(&pool), sub_idx);
    set_by_name(&mut sub_msg, "tag", Value::U64(42));
    set_by_name(&mut sub_msg, "label", Value::String("secret".into()));

    let mut env = DynamicMessage::new(Arc::clone(&pool), idx);
    set_by_name(&mut env, "id", Value::U64(99));
    set_by_name(&mut env, "delta", Value::I32(17));
    set_by_name(
        &mut env,
        "nums",
        Value::List(vec![Value::I64(10), Value::I64(20)]),
    );
    set_by_name(&mut env, "sub", Value::Message(sub_msg));
    let wire = env.encode_to_vec();

    let dyn_arc = from_wire(&pool, desc, &wire, RedactionMode::PlainHash).unwrap();
    let cmp_arc = from_wire_compiled(&compiled, &wire, RedactionMode::PlainHash).unwrap();
    assert_eq!(dyn_arc.root().mode(), RedactionMode::PlainHash);
    assert_eq!(cmp_arc.root().mode(), RedactionMode::PlainHash);
    assert_eq!(
        dyn_arc.try_tree_hash().unwrap(),
        cmp_arc.try_tree_hash().unwrap()
    );

    let (compiled_kinds, _) = compiled.to_field_kind_table().unwrap();
    let desc_kinds = field_kinds(&pool, desc).unwrap();
    let mask = Mask::selecting(vec![
        FieldPath::new(vec![PathStep::field(1)]),
        FieldPath::new(vec![PathStep::index(3, 1)]),
        FieldPath::new(vec![PathStep::field(4), PathStep::field(1)]),
    ]);

    let sel_dyn = dyn_arc.apply(&mask, &desc_kinds).unwrap().into_arc();
    let sel_cmp = cmp_arc.apply(&mask, &compiled_kinds).unwrap().into_arc();
    assert_eq!(
        sel_dyn.try_tree_hash().unwrap(),
        sel_cmp.try_tree_hash().unwrap()
    );
    assert_eq!(
        sel_cmp.try_tree_hash().unwrap(),
        cmp_arc.try_tree_hash().unwrap()
    );

    // Both encoders omit stubs identically and agree on resulting wire bytes.
    let wired_scheme = to_wire_with_scheme(&ExactScheme, &pool, desc, &sel_dyn).unwrap();
    let wired_compiled = to_wire_compiled(&compiled, &sel_cmp).unwrap();
    assert_eq!(wired_scheme, wired_compiled);

    // ColdRepeated in compiled encode is explicitly refused with ColdNodeCannotEncode.
    let mut cold_fields = cmp_arc.root().fields().clone();
    cold_fields.insert(
        3,
        FieldValue::ColdRepeated(ColdCollection::single(TreeHash::sha256([1u8; 32]), 2)),
    );
    let cold_root = ProtoNode::new(RedactionMode::PlainHash, cold_fields, Vec::new());
    let cold_arc = ProtoArc::from_node(Arc::new(cold_root));
    assert_eq!(
        to_wire_compiled(&compiled, &cold_arc),
        Err(WireError::ColdNodeCannotEncode)
    );
    let _ = TreeDesc::sha256(RedactionMode::None, provisional_chunk_config());
}

#[test]
fn compiled_schema_closed_enum_matches_from_wire() {
    let enum_proto = EnumDescriptorProto {
        name: Some("Color".into()),
        value: vec![
            EnumValueDescriptorProto {
                name: Some("COLOR_RED".into()),
                number: Some(0),
                ..Default::default()
            },
            EnumValueDescriptorProto {
                name: Some("COLOR_GREEN".into()),
                number: Some(1),
                ..Default::default()
            },
        ],
        ..Default::default()
    };
    let msg = DescriptorProto {
        name: Some("ClosedEnumMsg".into()),
        field: vec![
            fdp(
                "primary",
                1,
                Label::LABEL_OPTIONAL,
                Type::TYPE_ENUM,
                Some(".ce.v1.Color"),
            ),
            fdp(
                "extra",
                2,
                Label::LABEL_OPTIONAL,
                Type::TYPE_ENUM,
                Some(".ce.v1.Color"),
            ),
        ],
        ..Default::default()
    };
    let file = FileDescriptorProto {
        name: Some("ce/v1/color.proto".into()),
        package: Some("ce.v1".into()),
        syntax: Some("proto2".into()),
        enum_type: vec![enum_proto],
        message_type: vec![msg],
        ..Default::default()
    };
    let pool = DescriptorPool::new(FileDescriptorSet {
        file: vec![file],
        ..Default::default()
    })
    .unwrap();
    let desc = pool.message_by_name("ce.v1.ClosedEnumMsg").unwrap();
    let compiled = CompiledSchema::from_descriptor(&pool, desc).unwrap();

    // Field 1 = varint 1 (known enum), Field 2 = varint 99 (out-of-range closed enum).
    let wire = vec![0x08, 0x01, 0x10, 99];
    let dyn_arc = from_wire(&pool, desc, &wire, RedactionMode::None).unwrap();
    let cmp_arc = from_wire_compiled(&compiled, &wire, RedactionMode::None).unwrap();
    assert_eq!(
        dyn_arc.try_tree_hash().unwrap(),
        cmp_arc.try_tree_hash().unwrap()
    );
    assert_eq!(
        cmp_arc
            .get(&FieldPath::new(vec![PathStep::field(2)]))
            .unwrap(),
        Some(&FieldValue::Scalar(protoarc_rule::Scalar::Enum(99)))
    );
    assert_eq!(to_wire_compiled(&compiled, &cmp_arc).unwrap(), wire);
}
