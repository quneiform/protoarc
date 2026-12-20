// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::sync::Arc;

use buffa_descriptor::generated::descriptor::{
    DescriptorProto, Edition, FeatureSet, FieldDescriptorProto, FieldOptions, FileDescriptorProto,
    FileDescriptorSet, FileOptions, feature_set, field_descriptor_proto,
};
use buffa_descriptor::{DescriptorPool, DynamicMessage};
use protoarc_tree::{ProtoArc, RedactionMode};
use protoarc_wire::{
    CanonicalScheme, CompiledSchema, DeclaredScheme, EncodingScheme, ProtoArcWireExt, SchemeError,
    from_wire_compiled, to_wire_compiled_declared,
};

fn edition2023_mixed_packing_fds() -> FileDescriptorSet {
    let packed_nums = FieldDescriptorProto {
        name: Some("packed_nums".to_string()),
        number: Some(1),
        label: Some(field_descriptor_proto::Label::LABEL_REPEATED),
        r#type: Some(field_descriptor_proto::Type::TYPE_INT32),
        ..Default::default()
    };
    let expanded_nums = FieldDescriptorProto {
        name: Some("expanded_nums".to_string()),
        number: Some(2),
        label: Some(field_descriptor_proto::Label::LABEL_REPEATED),
        r#type: Some(field_descriptor_proto::Type::TYPE_INT32),
        options: Some(FieldOptions {
            features: Some(FeatureSet {
                repeated_field_encoding: Some(feature_set::RepeatedFieldEncoding::EXPANDED),
                ..Default::default()
            })
            .into(),
            ..Default::default()
        })
        .into(),
        ..Default::default()
    };
    let label = FieldDescriptorProto {
        name: Some("label".to_string()),
        number: Some(5),
        label: Some(field_descriptor_proto::Label::LABEL_OPTIONAL),
        r#type: Some(field_descriptor_proto::Type::TYPE_STRING),
        ..Default::default()
    };

    FileDescriptorSet {
        file: vec![FileDescriptorProto {
            name: Some("declared_ed2023.proto".to_string()),
            package: Some("declared".to_string()),
            syntax: Some("editions".to_string()),
            edition: Some(Edition::EDITION_2023),
            options: Some(FileOptions {
                features: Some(FeatureSet {
                    field_presence: Some(feature_set::FieldPresence::IMPLICIT),
                    ..Default::default()
                })
                .into(),
                ..Default::default()
            })
            .into(),
            message_type: vec![DescriptorProto {
                name: Some("Sample".to_string()),
                field: vec![packed_nums, expanded_nums, label],
                ..Default::default()
            }],
            ..Default::default()
        }],
        ..Default::default()
    }
}

fn proto3_explicit_unpacked_fds() -> FileDescriptorSet {
    let packed_nums = FieldDescriptorProto {
        name: Some("packed_nums".to_string()),
        number: Some(1),
        label: Some(field_descriptor_proto::Label::LABEL_REPEATED),
        r#type: Some(field_descriptor_proto::Type::TYPE_INT32),
        ..Default::default()
    };
    let unpacked_nums = FieldDescriptorProto {
        name: Some("unpacked_nums".to_string()),
        number: Some(2),
        label: Some(field_descriptor_proto::Label::LABEL_REPEATED),
        r#type: Some(field_descriptor_proto::Type::TYPE_INT32),
        options: Some(FieldOptions {
            packed: Some(false),
            ..Default::default()
        })
        .into(),
        ..Default::default()
    };
    let tag = FieldDescriptorProto {
        name: Some("tag".to_string()),
        number: Some(6),
        label: Some(field_descriptor_proto::Label::LABEL_OPTIONAL),
        r#type: Some(field_descriptor_proto::Type::TYPE_STRING),
        ..Default::default()
    };

    FileDescriptorSet {
        file: vec![FileDescriptorProto {
            name: Some("declared_p3.proto".to_string()),
            package: Some("declared_p3".to_string()),
            syntax: Some("proto3".to_string()),
            message_type: vec![DescriptorProto {
                name: Some("Sample".to_string()),
                field: vec![packed_nums, unpacked_nums, tag],
                ..Default::default()
            }],
            ..Default::default()
        }],
        ..Default::default()
    }
}

#[test]
fn declared_scheme_matches_typed_encoding_with_unknowns_and_declared_packing_ed2023() {
    let pool = Arc::new(DescriptorPool::new(edition2023_mixed_packing_fds()).expect("pool"));
    let msg_idx = pool.message_index("declared.Sample").expect("Sample");
    let desc = pool.message(msg_idx);
    let compiled = CompiledSchema::from_descriptor(&pool, desc).expect("compiled");

    let raw_wire = vec![
        0x0a, 0x02, 0x0a, 0x14, // field 1 packed: [10, 20]
        0x10, 0x01, 0x10, 0x02, // field 2 expanded: [1, 2]
        0x2a, 0x02, b'o', b'k', // field 5 string: "ok"
        0x18, 0x2a, // unknown #3 (< known field #5) = varint 42
        0x9a, 0x06, 0x03, b'e', b'x', b't', // unknown #99 (> known field #5) = "ext"
    ];
    let msg = DynamicMessage::decode(Arc::clone(&pool), msg_idx, &raw_wire).expect("decode dyn");
    let typed_wire = msg.encode_to_vec();
    let declared_dyn = DeclaredScheme.encode(&pool, desc, &msg).expect("encode");
    assert_eq!(
        declared_dyn, typed_wire,
        "DeclaredScheme::encode must equal typed DynamicMessage encoding"
    );

    let arc = ProtoArc::from_wire(&pool, desc, &typed_wire, RedactionMode::None).expect("decode");
    let declared_node = arc
        .to_wire_with_scheme(&DeclaredScheme, &pool, desc)
        .expect("encode_node");
    assert_eq!(
        declared_node, typed_wire,
        "DeclaredScheme::encode_node must equal typed encoding"
    );

    let compiled_arc =
        from_wire_compiled(&compiled, &typed_wire, RedactionMode::None).expect("compiled decode");
    let compiled_declared =
        to_wire_compiled_declared(&compiled, &compiled_arc).expect("to_wire_compiled_declared");
    assert_eq!(
        compiled_declared, typed_wire,
        "to_wire_compiled_declared must equal DeclaredScheme and typed encoding"
    );

    // Check accepts the declared normal form.
    DeclaredScheme
        .check(&pool, desc, &typed_wire)
        .expect("DeclaredScheme::check must accept typed wire bytes");
    assert_eq!(DeclaredScheme.name(), "protoarc.encoding.Declared");
    assert_eq!(DeclaredScheme.version(), "1.0.0");

    // Verify exact wire layout:
    // field 1 packed:   0x0a, 0x02, 0x0a, 0x14
    // field 2 expanded: 0x10, 0x01, 0x10, 0x02
    // field 5 string:   0x2a, 0x02, b'o', b'k'
    // unknown #3:       0x18, 0x2a
    // unknown #99:      0x9a, 0x06, 0x03, b'e', b'x', b't'
    assert_eq!(
        declared_node,
        vec![
            0x0a, 0x02, 0x0a, 0x14, // field 1 packed
            0x10, 0x01, 0x10, 0x02, // field 2 expanded
            0x2a, 0x02, b'o', b'k', // field 5 string
            0x18, 0x2a, // unknown #3
            0x9a, 0x06, 0x03, b'e', b'x', b't', // unknown #99
        ]
    );

    // CanonicalScheme still rejects unknown fields.
    assert!(matches!(
        CanonicalScheme.encode_node(&pool, desc, arc.root()),
        Err(SchemeError::UnknownField { field_number: 3 })
    ));
}

#[test]
fn declared_scheme_proto3_packed_false_and_negative_checks() {
    let pool = Arc::new(DescriptorPool::new(proto3_explicit_unpacked_fds()).expect("pool"));
    let msg_idx = pool.message_index("declared_p3.Sample").expect("Sample");
    let desc = pool.message(msg_idx);
    let compiled = CompiledSchema::from_descriptor(&pool, desc).expect("compiled");

    let raw_wire = vec![
        0x0a, 0x02, 0x07, 0x08, // field 1 packed: [7, 8]
        0x10, 0x09, 0x10, 0x0a, // field 2 [packed = false]: [9, 10]
        0x32, 0x01, b'v', // field 6 string: "v"
        0x20, 0x01, // unknown #4 = varint 1
    ];
    let msg = DynamicMessage::decode(Arc::clone(&pool), msg_idx, &raw_wire).expect("decode dyn");
    let typed_wire = msg.encode_to_vec();
    let arc = ProtoArc::from_wire(&pool, desc, &typed_wire, RedactionMode::None).expect("decode");
    assert_eq!(
        arc.to_wire_with_scheme(&DeclaredScheme, &pool, desc)
            .expect("encode_node"),
        typed_wire
    );
    assert_eq!(
        to_wire_compiled_declared(&compiled, &arc).expect("compiled declared"),
        typed_wire
    );
    DeclaredScheme.check(&pool, desc, &typed_wire).expect("ok");

    // Reject packed encoding on field 2 (declared [packed = false]): 0x12, 0x02, 0x09, 0x0a.
    assert!(matches!(
        DeclaredScheme.check(&pool, desc, &[0x12, 0x02, 0x09, 0x0a]),
        Err(SchemeError::NonCanonical { .. })
    ));

    // Reject unpacked encoding on field 1 (declared packed): 0x08, 0x07, 0x08, 0x08.
    assert!(matches!(
        DeclaredScheme.check(&pool, desc, &[0x08, 0x07, 0x08, 0x08]),
        Err(SchemeError::NonCanonical { .. })
    ));

    // Reject unknown field #4 interleaved BEFORE known field #6:
    // unknown #4 (0x20, 0x01) followed by field 6 "v" (0x32, 0x01, b'v').
    assert!(matches!(
        DeclaredScheme.check(&pool, desc, &[0x20, 0x01, 0x32, 0x01, b'v']),
        Err(SchemeError::NonCanonical { .. })
    ));

    // Reject implicit default scalar (field 6 = "" -> 0x32, 0x00).
    assert!(matches!(
        DeclaredScheme.check(&pool, desc, &[0x32, 0x00]),
        Err(SchemeError::NonCanonical { .. })
    ));
}
