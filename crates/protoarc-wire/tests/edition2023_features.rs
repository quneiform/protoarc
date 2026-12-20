// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Regression tests for Protobuf Edition 2023 feature resolution:
//! 1. `repeated int32` defaults to PACKED under Edition 2023 (and EXPANDED when overridden).
//! 2. File-level `features.field_presence = IMPLICIT` resolves to no explicit presence
//!    unless overridden per-field with `EXPLICIT`.

use std::sync::Arc;

use buffa::editions::FieldPresence as ResolvedFieldPresence;
use buffa_descriptor::generated::descriptor::feature_set::{FieldPresence, RepeatedFieldEncoding};
use buffa_descriptor::generated::descriptor::field_descriptor_proto::{Label, Type as FType};
use buffa_descriptor::generated::descriptor::{
    DescriptorProto, Edition, FeatureSet, FieldDescriptorProto, FieldOptions, FileDescriptorProto,
    FileDescriptorSet, FileOptions,
};
use buffa_descriptor::{DescriptorPool, DynamicMessage, ReflectMessageMut, Value as ReflectValue};
use protoarc_wire::descriptor_path::field_supports_presence;
use protoarc_wire::scheme::{
    EncodingScheme, ImplementationScheme, PackageSemVer, PackageVersionRange,
};

fn edition2023_fds() -> FileDescriptorSet {
    let packed_nums = FieldDescriptorProto {
        name: Some("packed_nums".to_string()),
        number: Some(1),
        label: Some(Label::LABEL_REPEATED),
        r#type: Some(FType::TYPE_INT32),
        json_name: Some("packedNums".to_string()),
        ..Default::default()
    };
    let expanded_nums = FieldDescriptorProto {
        name: Some("expanded_nums".to_string()),
        number: Some(2),
        label: Some(Label::LABEL_REPEATED),
        r#type: Some(FType::TYPE_INT32),
        json_name: Some("expandedNums".to_string()),
        options: Some(FieldOptions {
            features: Some(FeatureSet {
                repeated_field_encoding: Some(RepeatedFieldEncoding::EXPANDED),
                ..Default::default()
            })
            .into(),
            ..Default::default()
        })
        .into(),
        ..Default::default()
    };
    let implicit_scalar = FieldDescriptorProto {
        name: Some("implicit_scalar".to_string()),
        number: Some(3),
        label: Some(Label::LABEL_OPTIONAL),
        r#type: Some(FType::TYPE_INT32),
        json_name: Some("implicitScalar".to_string()),
        ..Default::default()
    };
    let explicit_scalar = FieldDescriptorProto {
        name: Some("explicit_scalar".to_string()),
        number: Some(4),
        label: Some(Label::LABEL_OPTIONAL),
        r#type: Some(FType::TYPE_INT32),
        json_name: Some("explicitScalar".to_string()),
        options: Some(FieldOptions {
            features: Some(FeatureSet {
                field_presence: Some(FieldPresence::EXPLICIT),
                ..Default::default()
            })
            .into(),
            ..Default::default()
        })
        .into(),
        ..Default::default()
    };

    FileDescriptorSet {
        file: vec![FileDescriptorProto {
            name: Some("ed2023/sample.proto".to_string()),
            package: Some("ed2023".to_string()),
            syntax: Some("editions".to_string()),
            edition: Some(Edition::EDITION_2023),
            options: Some(FileOptions {
                features: Some(FeatureSet {
                    field_presence: Some(FieldPresence::IMPLICIT),
                    ..Default::default()
                })
                .into(),
                ..Default::default()
            })
            .into(),
            message_type: vec![DescriptorProto {
                name: Some("Sample".to_string()),
                field: vec![packed_nums, expanded_nums, implicit_scalar, explicit_scalar],
                ..Default::default()
            }],
            ..Default::default()
        }],
        ..Default::default()
    }
}

#[test]
fn edition_2023_repeated_int32_defaults_packed_and_respects_expanded_override() {
    let pool = Arc::new(DescriptorPool::new(edition2023_fds()).expect("pool"));
    let msg_idx = pool.message_index("ed2023.Sample").expect("ed2023.Sample");
    let desc = pool.message(msg_idx);

    let packed_fd = desc.field(1).expect("packed_nums");
    let expanded_fd = desc.field(2).expect("expanded_nums");
    assert!(
        packed_fd.is_packed(),
        "Edition 2023 repeated int32 must default to packed"
    );
    assert!(
        !expanded_fd.is_packed(),
        "Edition 2023 repeated int32 with EXPANDED feature must not be packed"
    );

    // Also verify ImplementationScheme (buffa 0.9) encodes packed_nums with packed tag 0x0a!
    let mut msg = DynamicMessage::new(Arc::clone(&pool), msg_idx);
    msg.set(
        packed_fd,
        ReflectValue::List(vec![
            ReflectValue::I32(1),
            ReflectValue::I32(2),
            ReflectValue::I32(3),
        ]),
    );
    let scheme = ImplementationScheme::new(
        "cargo",
        "buffa",
        Some(PackageVersionRange {
            min: Some(PackageSemVer::new(0, 9, 0, None).unwrap()),
            max: Some(PackageSemVer::new(0, 10, 0, None).unwrap()),
        }),
        vec![],
    )
    .expect("buffa 0.9 scheme");
    let encoded = scheme.encode(&pool, desc, &msg).expect("encode");
    // Field 1 packed: tag (1<<3 | 2) = 0x0a, len = 0x03, values = [1, 2, 3].
    assert_eq!(
        encoded,
        vec![0x0a, 0x03, 0x01, 0x02, 0x03],
        "expected packed wire encoding for Edition 2023 repeated int32"
    );
}

#[test]
fn edition_2023_field_presence_resolves_file_implicit_and_field_explicit() {
    let pool = DescriptorPool::new(edition2023_fds()).expect("pool");
    let desc = pool
        .message_by_name("ed2023.Sample")
        .expect("ed2023.Sample");

    let implicit_fd = desc.field(3).expect("implicit_scalar");
    let explicit_fd = desc.field(4).expect("explicit_scalar");
    assert_eq!(
        implicit_fd.presence(),
        ResolvedFieldPresence::Implicit,
        "Edition 2023 file-level IMPLICIT presence must resolve to Implicit"
    );
    assert!(
        !field_supports_presence(implicit_fd),
        "field_supports_presence must be false for file-level IMPLICIT"
    );
    assert_eq!(
        explicit_fd.presence(),
        ResolvedFieldPresence::Explicit,
        "Edition 2023 field-level EXPLICIT override must resolve to Explicit"
    );
    assert!(
        field_supports_presence(explicit_fd),
        "field_supports_presence must be true for field-level EXPLICIT override"
    );
}
