// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::sync::Arc;

use buffa::Message as _;
use buffa_descriptor::generated::descriptor::{
    DescriptorProto, Edition, FieldDescriptorProto, FileDescriptorProto, FileDescriptorSet,
    MessageOptions, OneofDescriptorProto, field_descriptor_proto,
};
use buffa_descriptor::{
    DescriptorPool, DynamicMessage, MapKey as ReflectMapKey, MapValue, MessageDescriptor,
    ReflectMessage, ReflectMessageMut, Value, ValueRef,
};
use protoarc::{
    CanonicalScheme, CosmosAdr027Scheme, EncodingScheme, ExactScheme, ProtoArc, ProtoArcWireExt,
    ProtoNode, RedactionMode, SchemeError, WireError,
};
use sha2::{Digest, Sha256};

// ── Hex & SHA-256 helpers ───────────────────────────────────────────────────

fn from_hex(s: &str) -> Vec<u8> {
    let clean: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    assert!(clean.len().is_multiple_of(2), "odd hex length");
    (0..clean.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&clean[i..i + 2], 16).expect("valid hex"))
        .collect()
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

// ── Descriptor builders ─────────────────────────────────────────────────────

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

fn set_by_name(msg: &mut DynamicMessage, name: &str, val: Value) {
    let pool = Arc::clone(msg.pool());
    let fd = pool
        .message(msg.message_index())
        .field_by_name(name)
        .unwrap();
    msg.set(fd, val);
}

fn pool_from_files(files: Vec<FileDescriptorProto>) -> Arc<DescriptorPool> {
    let fds = FileDescriptorSet {
        file: files,
        ..Default::default()
    };
    Arc::new(DescriptorPool::decode(fds.encode_to_vec().as_slice()).expect("valid descriptor set"))
}

/// Minimal Edition-2023 descriptor matching `acme.core.Record` (used by V1, V2, V3, V5, V6)
/// and `cel.expr.CheckedExpr` (used by V4) for canonical-encoding conformance.
fn build_vector_pool() -> Arc<DescriptorPool> {
    use field_descriptor_proto::{Label, Type};

    let uuid = DescriptorProto {
        name: Some("Uuid".into()),
        field: vec![field(
            "value",
            1,
            Label::LABEL_OPTIONAL,
            Type::TYPE_BYTES,
            None,
        )],
        ..Default::default()
    };

    let author_ref = DescriptorProto {
        name: Some("AuthorRef".into()),
        field: vec![field(
            "uuid",
            1,
            Label::LABEL_OPTIONAL,
            Type::TYPE_MESSAGE,
            Some(".acme.core.Uuid"),
        )],
        ..Default::default()
    };

    let thing_ref = DescriptorProto {
        name: Some("ThingRef".into()),
        field: vec![field(
            "uuid",
            1,
            Label::LABEL_OPTIONAL,
            Type::TYPE_MESSAGE,
            Some(".acme.core.Uuid"),
        )],
        ..Default::default()
    };

    let target = DescriptorProto {
        name: Some("Target".into()),
        field: vec![field(
            "thing",
            1,
            Label::LABEL_OPTIONAL,
            Type::TYPE_MESSAGE,
            Some(".acme.core.ThingRef"),
        )],
        ..Default::default()
    };

    let schema_ref = DescriptorProto {
        name: Some("SchemaRef".into()),
        field: vec![field(
            "full_name",
            1,
            Label::LABEL_OPTIONAL,
            Type::TYPE_STRING,
            None,
        )],
        ..Default::default()
    };

    let element = DescriptorProto {
        name: Some("Element".into()),
        field: vec![field(
            "field_number",
            1,
            Label::LABEL_OPTIONAL,
            Type::TYPE_UINT32,
            None,
        )],
        ..Default::default()
    };

    let path = DescriptorProto {
        name: Some("Path".into()),
        field: vec![field(
            "elements",
            1,
            Label::LABEL_REPEATED,
            Type::TYPE_MESSAGE,
            Some(".acme.core.Element"),
        )],
        ..Default::default()
    };

    let field_path = DescriptorProto {
        name: Some("FieldPath".into()),
        field: vec![
            field(
                "schema",
                1,
                Label::LABEL_OPTIONAL,
                Type::TYPE_MESSAGE,
                Some(".acme.core.SchemaRef"),
            ),
            field(
                "path",
                2,
                Label::LABEL_OPTIONAL,
                Type::TYPE_MESSAGE,
                Some(".acme.core.Path"),
            ),
        ],
        ..Default::default()
    };

    let value_msg = DescriptorProto {
        name: Some("Value".into()),
        field: vec![field(
            "int64_value",
            3,
            Label::LABEL_OPTIONAL,
            Type::TYPE_INT64,
            None,
        )],
        ..Default::default()
    };

    let edit = DescriptorProto {
        name: Some("Edit".into()),
        field: vec![
            field(
                "target",
                1,
                Label::LABEL_OPTIONAL,
                Type::TYPE_MESSAGE,
                Some(".acme.core.Target"),
            ),
            field(
                "path",
                2,
                Label::LABEL_OPTIONAL,
                Type::TYPE_MESSAGE,
                Some(".acme.core.FieldPath"),
            ),
            field(
                "value",
                3,
                Label::LABEL_OPTIONAL,
                Type::TYPE_MESSAGE,
                Some(".acme.core.Value"),
            ),
        ],
        ..Default::default()
    };

    let diff = DescriptorProto {
        name: Some("Diff".into()),
        field: vec![field(
            "edits",
            1,
            Label::LABEL_REPEATED,
            Type::TYPE_MESSAGE,
            Some(".acme.core.Edit"),
        )],
        ..Default::default()
    };

    let record = DescriptorProto {
        name: Some("Record".into()),
        field: vec![
            field(
                "id",
                1,
                Label::LABEL_OPTIONAL,
                Type::TYPE_MESSAGE,
                Some(".acme.core.Uuid"),
            ),
            field(
                "source",
                2,
                Label::LABEL_OPTIONAL,
                Type::TYPE_MESSAGE,
                Some(".acme.core.AuthorRef"),
            ),
            field(
                "diff",
                4,
                Label::LABEL_OPTIONAL,
                Type::TYPE_MESSAGE,
                Some(".acme.core.Diff"),
            ),
        ],
        ..Default::default()
    };

    let core_file = FileDescriptorProto {
        name: Some("acme/core.proto".into()),
        package: Some("acme.core".into()),
        syntax: Some("editions".into()),
        edition: Some(Edition::EDITION_2023),
        message_type: vec![
            uuid, author_ref, thing_ref, target, schema_ref, element, path, field_path, value_msg,
            edit, diff, record,
        ],
        ..Default::default()
    };

    // cel.expr.CheckedExpr with `reference_map` (field 2: map<int64, Reference>)
    let reference = DescriptorProto {
        name: Some("Reference".into()),
        field: vec![field(
            "name",
            1,
            Label::LABEL_OPTIONAL,
            Type::TYPE_STRING,
            None,
        )],
        ..Default::default()
    };

    let ref_map_entry = map_entry_desc(
        "ReferenceMapEntry",
        Type::TYPE_INT64,
        Type::TYPE_MESSAGE,
        Some(".cel.expr.Reference"),
    );

    let checked_expr = DescriptorProto {
        name: Some("CheckedExpr".into()),
        field: vec![field(
            "reference_map",
            2,
            Label::LABEL_REPEATED,
            Type::TYPE_MESSAGE,
            Some(".cel.expr.CheckedExpr.ReferenceMapEntry"),
        )],
        nested_type: vec![ref_map_entry],
        ..Default::default()
    };

    let cel_file = FileDescriptorProto {
        name: Some("cel/expr/checked.proto".into()),
        package: Some("cel.expr".into()),
        syntax: Some("proto3".into()),
        message_type: vec![reference, checked_expr],
        ..Default::default()
    };

    pool_from_files(vec![core_file, cel_file])
}

/// Comprehensive proto3 + editions descriptor for testing all 8 CanonicalScheme rules
/// and CosmosAdr027Scheme.
fn build_rules_pool() -> Arc<DescriptorPool> {
    use field_descriptor_proto::{Label, Type};

    let sub = DescriptorProto {
        name: Some("Sub".into()),
        field: vec![field("x", 1, Label::LABEL_OPTIONAL, Type::TYPE_INT32, None)],
        ..Default::default()
    };

    let any_msg = DescriptorProto {
        name: Some("Any".into()),
        field: vec![
            field(
                "type_url",
                1,
                Label::LABEL_OPTIONAL,
                Type::TYPE_STRING,
                None,
            ),
            field("value", 2, Label::LABEL_OPTIONAL, Type::TYPE_BYTES, None),
        ],
        ..Default::default()
    };

    let mut opt_int = field("opt_int", 9, Label::LABEL_OPTIONAL, Type::TYPE_INT32, None);
    opt_int.oneof_index = Some(1);
    opt_int.proto3_optional = Some(true);

    let mut choice_a = field(
        "choice_a",
        10,
        Label::LABEL_OPTIONAL,
        Type::TYPE_INT32,
        None,
    );
    choice_a.oneof_index = Some(0);
    let mut choice_b = field(
        "choice_b",
        11,
        Label::LABEL_OPTIONAL,
        Type::TYPE_STRING,
        None,
    );
    choice_b.oneof_index = Some(0);

    let int_map_entry = map_entry_desc("IntMapEntry", Type::TYPE_INT64, Type::TYPE_STRING, None);
    let str_map_entry = map_entry_desc("StrMapEntry", Type::TYPE_STRING, Type::TYPE_INT32, None);
    let bool_map_entry = map_entry_desc("BoolMapEntry", Type::TYPE_BOOL, Type::TYPE_INT32, None);

    let proto3_msg = DescriptorProto {
        name: Some("Proto3Msg".into()),
        field: vec![
            field("a", 1, Label::LABEL_OPTIONAL, Type::TYPE_INT32, None),
            field("b", 2, Label::LABEL_OPTIONAL, Type::TYPE_STRING, None),
            field("flag", 3, Label::LABEL_OPTIONAL, Type::TYPE_BOOL, None),
            field("nums", 4, Label::LABEL_REPEATED, Type::TYPE_INT32, None),
            field("tags", 5, Label::LABEL_REPEATED, Type::TYPE_STRING, None),
            field(
                "sub",
                6,
                Label::LABEL_OPTIONAL,
                Type::TYPE_MESSAGE,
                Some(".test.Sub"),
            ),
            field(
                "any_val",
                7,
                Label::LABEL_OPTIONAL,
                Type::TYPE_MESSAGE,
                Some(".test.Any"),
            ),
            field("raw", 8, Label::LABEL_OPTIONAL, Type::TYPE_BYTES, None),
            opt_int,
            choice_a,
            choice_b,
            field(
                "int_map",
                12,
                Label::LABEL_REPEATED,
                Type::TYPE_MESSAGE,
                Some(".test.Proto3Msg.IntMapEntry"),
            ),
            field(
                "str_map",
                13,
                Label::LABEL_REPEATED,
                Type::TYPE_MESSAGE,
                Some(".test.Proto3Msg.StrMapEntry"),
            ),
            field(
                "bool_map",
                14,
                Label::LABEL_REPEATED,
                Type::TYPE_MESSAGE,
                Some(".test.Proto3Msg.BoolMapEntry"),
            ),
        ],
        nested_type: vec![int_map_entry, str_map_entry, bool_map_entry],
        oneof_decl: vec![
            OneofDescriptorProto {
                name: Some("choice".into()),
                ..Default::default()
            },
            OneofDescriptorProto {
                name: Some("_opt_int".into()),
                ..Default::default()
            },
        ],
        ..Default::default()
    };

    let proto3_file = FileDescriptorProto {
        name: Some("test_proto3.proto".into()),
        package: Some("test".into()),
        syntax: Some("proto3".into()),
        message_type: vec![sub, any_msg, proto3_msg],
        ..Default::default()
    };

    let ed2023_msg = DescriptorProto {
        name: Some("Edition2023Msg".into()),
        field: vec![
            field("major", 1, Label::LABEL_OPTIONAL, Type::TYPE_INT32, None),
            field("minor", 2, Label::LABEL_OPTIONAL, Type::TYPE_INT32, None),
            field("nums", 3, Label::LABEL_REPEATED, Type::TYPE_INT32, None),
        ],
        ..Default::default()
    };

    let ed2023_file = FileDescriptorProto {
        name: Some("test_ed2023.proto".into()),
        package: Some("test.ed2023".into()),
        syntax: Some("editions".into()),
        edition: Some(Edition::EDITION_2023),
        message_type: vec![ed2023_msg],
        ..Default::default()
    };

    pool_from_files(vec![proto3_file, ed2023_file])
}

// ── V1–V6 exact canonical-encoding test vectors ───────────────

const V1_HEX: &str = "0a120a1001935a1000007000800000000000000112140a120a1001935a1000007000800000000000000222340a320a160a140a120a107f3c9b2011225333844455667788990012140a0c0a0a61636d652e4f7264657212040a0208021a021805";
const V1_SHA256: &str = "e5328a046ce7a553958dd90434b59773650e47cf8f15be592acc3200929df308";

const V2_HEX: &str = "22340a320a160a140a120a107f3c9b2011225333844455667788990012140a0c0a0a61636d652e4f7264657212040a0208021a0218050a120a1001935a1000007000800000000000000112140a120a1001935a10000070008000000000000002";
const V2_SHA256: &str = "2ac77af461509680d5f06d2898130dfa4cfca93caad32459162a1f77fa84e170";

const V3_HEX: &str = "0a130a900001935a1000007000800000000000000112140a120a1001935a1000007000800000000000000222340a320a160a140a120a107f3c9b2011225333844455667788990012140a0c0a0a61636d652e4f7264657212040a0208021a021805";

const V4_CANON_HEX: &str = "1207080112030a01781207080212030a0178";
const V4_CANON_SHA256: &str = "addf3307bfe90bce01602703c6e1cc09e5092b523bc58e1682250816832bf7bd";
const V4_NONCANON_HEX: &str = "1207080212030a01781207080112030a0178";

const V6_HEX: &str = "0a120a1001935a100000700080000000000000010a120a1001935a1000007000800000000000000112140a120a1001935a1000007000800000000000000222340a320a160a140a120a107f3c9b2011225333844455667788990012140a0c0a0a61636d652e4f7264657212040a0208021a021805";

#[test]
fn vectors_v1_through_v6_canonical_and_exact() {
    let pool = build_vector_pool();
    let record_idx = pool.message_index("acme.core.Record").unwrap();
    let record_desc = pool.message(record_idx);
    let checked_idx = pool.message_index("cel.expr.CheckedExpr").unwrap();
    let checked_desc = pool.message(checked_idx);

    let v1 = from_hex(V1_HEX);
    assert_eq!(v1.len(), 96);
    assert_eq!(sha256_hex(&v1), V1_SHA256);

    let v2 = from_hex(V2_HEX);
    assert_eq!(v2.len(), 96);
    assert_eq!(sha256_hex(&v2), V2_SHA256);

    let v3 = from_hex(V3_HEX);
    assert_eq!(v3.len(), 97);

    let v4_canon = from_hex(V4_CANON_HEX);
    assert_eq!(sha256_hex(&v4_canon), V4_CANON_SHA256);
    let v4_noncanon = from_hex(V4_NONCANON_HEX);

    let mut v5 = v1.clone();
    v5.extend_from_slice(&[0x48, 0x01]); // unknown field 9 = varint 1

    let v6 = from_hex(V6_HEX);
    assert_eq!(v6.len(), 116);

    // V1: canonical passes both Exact and Canonical, and re-encodes byte-identically.
    ExactScheme.check(&pool, record_desc, &v1).unwrap();
    CanonicalScheme.check(&pool, record_desc, &v1).unwrap();
    let msg_v1 = DynamicMessage::decode(Arc::clone(&pool), record_idx, v1.as_slice()).unwrap();
    assert_eq!(
        CanonicalScheme.encode(&pool, record_desc, &msg_v1).unwrap(),
        v1
    );

    // V2: reordered fields -> Exact passes, Canonical rejects (rule 1), re-encoding produces V1.
    ExactScheme.check(&pool, record_desc, &v2).unwrap();
    let err_v2 = CanonicalScheme.check(&pool, record_desc, &v2).unwrap_err();
    assert!(
        matches!(err_v2, SchemeError::NonCanonical { rule: 1, .. }),
        "expected rule 1 for V2, got {err_v2:?}"
    );
    let msg_v2 = DynamicMessage::decode(Arc::clone(&pool), record_idx, v2.as_slice()).unwrap();
    assert_eq!(
        CanonicalScheme.encode(&pool, record_desc, &msg_v2).unwrap(),
        v1
    );

    // V3: padded varint `90 00` -> Exact passes, Canonical rejects (rule 2), re-encoding produces V1.
    ExactScheme.check(&pool, record_desc, &v3).unwrap();
    let err_v3 = CanonicalScheme.check(&pool, record_desc, &v3).unwrap_err();
    assert!(
        matches!(err_v3, SchemeError::NonCanonical { rule: 2, .. }),
        "expected rule 2 for V3, got {err_v3:?}"
    );
    let msg_v3 = DynamicMessage::decode(Arc::clone(&pool), record_idx, v3.as_slice()).unwrap();
    assert_eq!(
        CanonicalScheme.encode(&pool, record_desc, &msg_v3).unwrap(),
        v1
    );

    // V4: map order -> canonical passes, reversed keys rejected (rule 5), re-encoding produces V4 canonical.
    ExactScheme.check(&pool, checked_desc, &v4_canon).unwrap();
    CanonicalScheme
        .check(&pool, checked_desc, &v4_canon)
        .unwrap();
    let msg_v4_c =
        DynamicMessage::decode(Arc::clone(&pool), checked_idx, v4_canon.as_slice()).unwrap();
    assert_eq!(
        CanonicalScheme
            .encode(&pool, checked_desc, &msg_v4_c)
            .unwrap(),
        v4_canon
    );

    ExactScheme
        .check(&pool, checked_desc, &v4_noncanon)
        .unwrap();
    let err_v4 = CanonicalScheme
        .check(&pool, checked_desc, &v4_noncanon)
        .unwrap_err();
    assert!(
        matches!(err_v4, SchemeError::NonCanonical { rule: 5, .. }),
        "expected rule 5 for V4 non-canonical, got {err_v4:?}"
    );
    let msg_v4_nc =
        DynamicMessage::decode(Arc::clone(&pool), checked_idx, v4_noncanon.as_slice()).unwrap();
    assert_eq!(
        CanonicalScheme
            .encode(&pool, checked_desc, &msg_v4_nc)
            .unwrap(),
        v4_canon
    );

    // V5: unknown field 9 -> Exact passes, Canonical rejects with UnknownField { field_number: 9 }.
    ExactScheme.check(&pool, record_desc, &v5).unwrap();
    assert_eq!(
        CanonicalScheme.check(&pool, record_desc, &v5),
        Err(SchemeError::UnknownField { field_number: 9 })
    );

    // V6: duplicate singular field `id` -> Exact passes, Canonical rejects (rule 1), re-encoding produces V1.
    ExactScheme.check(&pool, record_desc, &v6).unwrap();
    let err_v6 = CanonicalScheme.check(&pool, record_desc, &v6).unwrap_err();
    assert!(
        matches!(err_v6, SchemeError::NonCanonical { rule: 1, .. }),
        "expected rule 1 for V6, got {err_v6:?}"
    );
    let msg_v6 = DynamicMessage::decode(Arc::clone(&pool), record_idx, v6.as_slice()).unwrap();
    assert_eq!(
        CanonicalScheme.encode(&pool, record_desc, &msg_v6).unwrap(),
        v1
    );

    // ProtoArc::from_wire_with_scheme integration on V1 vs V2/V5.
    let arc_v1 = ProtoArc::from_wire_with_scheme(
        &CanonicalScheme,
        &pool,
        record_desc,
        &v1,
        RedactionMode::None,
    )
    .unwrap();
    let arc_v2_exact =
        ProtoArc::from_wire_with_scheme(&ExactScheme, &pool, record_desc, &v2, RedactionMode::None)
            .unwrap();
    assert_eq!(arc_v1.tree_hash(), arc_v2_exact.tree_hash());
    assert!(matches!(
        ProtoArc::from_wire_with_scheme(
            &CanonicalScheme,
            &pool,
            record_desc,
            &v2,
            RedactionMode::None
        ),
        Err(WireError::Scheme(SchemeError::NonCanonical { rule: 1, .. }))
    ));
    assert!(matches!(
        ProtoArc::from_wire_with_scheme(
            &CanonicalScheme,
            &pool,
            record_desc,
            &v5,
            RedactionMode::None
        ),
        Err(WireError::Scheme(SchemeError::UnknownField {
            field_number: 9
        }))
    ));
}

#[test]
fn scheme_names_and_versions() {
    assert_eq!(ExactScheme.name(), "protoarc.encoding.Exact");
    assert_eq!(ExactScheme.version(), "1.0.0");
    assert_eq!(CanonicalScheme.name(), "protoarc.encoding.Canonical");
    assert_eq!(CanonicalScheme.version(), "1.0.0");
    assert_eq!(CosmosAdr027Scheme.name(), "protoarc.encoding.CosmosAdr027");
    assert_eq!(CosmosAdr027Scheme.version(), "1.0.0");
}

#[test]
fn exact_scheme_rejects_malformed_wire_and_allows_unknown() {
    let pool = build_rules_pool();
    let desc = pool.message_by_name("test.Proto3Msg").unwrap();

    // Unknown field 99 is allowed under ExactScheme.
    ExactScheme.check(&pool, desc, &[0x98, 0x06, 0x01]).unwrap();

    // Zero field number (tag 0x00) -> MalformedWire.
    assert!(matches!(
        ExactScheme.check(&pool, desc, &[0x00, 0x01]),
        Err(SchemeError::MalformedWire(_))
    ));

    // Invalid wire type 6 (field 1, wire type 6 -> 0x0e).
    assert!(matches!(
        ExactScheme.check(&pool, desc, &[0x0e]),
        Err(SchemeError::MalformedWire(_))
    ));

    // Invalid wire type 7 (field 1, wire type 7 -> 0x0f).
    assert!(matches!(
        ExactScheme.check(&pool, desc, &[0x0f]),
        Err(SchemeError::MalformedWire(_))
    ));

    // Truncated length-delimited field.
    assert!(matches!(
        ExactScheme.check(&pool, desc, &[0x12, 0x05, b'a', b'b']),
        Err(SchemeError::MalformedWire(_))
    ));

    // Varint overflow (11 continuation bytes).
    assert!(matches!(
        ExactScheme.check(
            &pool,
            desc,
            &[
                0x08, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x01
            ]
        ),
        Err(SchemeError::MalformedWire(_))
    ));

    // Invalid UTF-8 in known string field 2 -> InvalidUtf8.
    assert_eq!(
        ExactScheme.check(&pool, desc, &[0x12, 0x02, 0xff, 0xfe]),
        Err(SchemeError::InvalidUtf8)
    );
}

#[test]
fn canonical_rule_1_field_order_duplicates_and_non_consecutive_repeated() {
    let pool = build_rules_pool();
    let desc = pool.message_by_name("test.Proto3Msg").unwrap();

    // Canonical: field 1 = 7, field 2 = "hi".
    let good = [0x08, 0x07, 0x12, 0x02, b'h', b'i'];
    CanonicalScheme.check(&pool, desc, &good).unwrap();

    // Out of order: field 2 before field 1.
    let reordered = [0x12, 0x02, b'h', b'i', 0x08, 0x07];
    assert!(matches!(
        CanonicalScheme.check(&pool, desc, &reordered),
        Err(SchemeError::NonCanonical { rule: 1, .. })
    ));

    // Duplicate singular field 1.
    let dup = [0x08, 0x01, 0x08, 0x02];
    assert!(matches!(
        CanonicalScheme.check(&pool, desc, &dup),
        Err(SchemeError::NonCanonical { rule: 1, .. })
    ));

    // Unpacked repeated string (field 5) consecutive is canonical; split across field 6 is not.
    let consecutive = [0x2a, 0x01, b'a', 0x2a, 0x01, b'b', 0x32, 0x00];
    CanonicalScheme.check(&pool, desc, &consecutive).unwrap();
    let split = [0x2a, 0x01, b'a', 0x32, 0x00, 0x2a, 0x01, b'b'];
    assert!(matches!(
        CanonicalScheme.check(&pool, desc, &split),
        Err(SchemeError::NonCanonical { rule: 1, .. })
    ));
}

#[test]
fn canonical_rule_2_minimal_varints_and_negative_int32() {
    let pool = build_rules_pool();
    let idx = pool.message_index("test.Proto3Msg").unwrap();
    let desc = pool.message(idx);

    // Padded value varint: field 1 = 1 written as `81 00`.
    assert!(matches!(
        CanonicalScheme.check(&pool, desc, &[0x08, 0x81, 0x00]),
        Err(SchemeError::NonCanonical { rule: 2, .. })
    ));

    // Non-canonical bool varint: field 3 = 2.
    assert!(matches!(
        CanonicalScheme.check(&pool, desc, &[0x18, 0x02]),
        Err(SchemeError::NonCanonical { rule: 2, .. })
    ));

    // Negative int32 (-1) must use 10-byte two's complement.
    let mut msg = DynamicMessage::new(Arc::clone(&pool), idx);
    set_by_name(&mut msg, "a", Value::I32(-1));
    let encoded = CanonicalScheme.encode(&pool, desc, &msg).unwrap();
    assert_eq!(
        encoded,
        vec![
            0x08, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01
        ]
    );
    CanonicalScheme.check(&pool, desc, &encoded).unwrap();

    // Truncated 5-byte negative int32 (`ff ff ff ff 0f`) is rejected under rule 2.
    assert!(matches!(
        CanonicalScheme.check(&pool, desc, &[0x08, 0xff, 0xff, 0xff, 0xff, 0x0f]),
        Err(SchemeError::NonCanonical { rule: 2, .. })
    ));
}

#[test]
fn canonical_rule_3_packed_repeated_and_empty_omitted() {
    let pool = build_rules_pool();
    let p3_idx = pool.message_index("test.Proto3Msg").unwrap();
    let p3_desc = pool.message(p3_idx);
    let ed_idx = pool.message_index("test.ed2023.Edition2023Msg").unwrap();
    let ed_desc = pool.message(ed_idx);

    // Packed repeated int32 (field 4 = [1, 2, 3]) -> tag 0x22, len 3, 01 02 03.
    let packed = [0x22, 0x03, 0x01, 0x02, 0x03];
    CanonicalScheme.check(&pool, p3_desc, &packed).unwrap();

    // Unpacked repeated int32 (field 4 = 1, field 4 = 2) -> rejected under rule 3.
    let unpacked = [0x20, 0x01, 0x20, 0x02];
    assert!(matches!(
        CanonicalScheme.check(&pool, p3_desc, &unpacked),
        Err(SchemeError::NonCanonical { rule: 3, .. })
    ));

    // Empty packed repeated field on wire -> rejected under rule 3.
    assert!(matches!(
        CanonicalScheme.check(&pool, p3_desc, &[0x22, 0x00]),
        Err(SchemeError::NonCanonical { rule: 3, .. })
    ));

    // Edition 2023 repeated scalar is also written packed by CanonicalScheme (Rule 3).
    let mut ed_msg = DynamicMessage::new(Arc::clone(&pool), ed_idx);
    set_by_name(
        &mut ed_msg,
        "nums",
        Value::List(vec![Value::I32(10), Value::I32(20)]),
    );
    let ed_bytes = CanonicalScheme.encode(&pool, ed_desc, &ed_msg).unwrap();
    assert_eq!(ed_bytes, vec![0x1a, 0x02, 0x0a, 0x14]);
    CanonicalScheme.check(&pool, ed_desc, &ed_bytes).unwrap();

    // Empty list in DynamicMessage is omitted on encode.
    let mut empty_list_msg = DynamicMessage::new(Arc::clone(&pool), p3_idx);
    set_by_name(&mut empty_list_msg, "nums", Value::List(vec![]));
    assert!(
        CanonicalScheme
            .encode(&pool, p3_desc, &empty_list_msg)
            .unwrap()
            .is_empty()
    );
}

#[test]
fn canonical_rule_4_explicit_vs_implicit_presence_and_empty_submessage() {
    let pool = build_rules_pool();
    let p3_idx = pool.message_index("test.Proto3Msg").unwrap();
    let p3_desc = pool.message(p3_idx);
    let ed_idx = pool.message_index("test.ed2023.Edition2023Msg").unwrap();
    let ed_desc = pool.message(ed_idx);
    let sub_idx = pool.message_index("test.Sub").unwrap();

    // Proto3 implicit presence: `a = 0` on wire (`08 00`) is non-canonical (rule 4).
    assert!(matches!(
        CanonicalScheme.check(&pool, p3_desc, &[0x08, 0x00]),
        Err(SchemeError::NonCanonical { rule: 4, .. })
    ));

    // Proto3 `optional int32 opt_int = 9` has explicit presence: `48 00` IS canonical.
    CanonicalScheme
        .check(&pool, p3_desc, &[0x48, 0x00])
        .unwrap();
    let mut p3_opt = DynamicMessage::new(Arc::clone(&pool), p3_idx);
    set_by_name(&mut p3_opt, "opt_int", Value::I32(0));
    assert_eq!(
        CanonicalScheme.encode(&pool, p3_desc, &p3_opt).unwrap(),
        vec![0x48, 0x00]
    );

    // Edition 2023 scalar `major = 0` has explicit presence: `08 00` IS canonical.
    CanonicalScheme
        .check(&pool, ed_desc, &[0x08, 0x00])
        .unwrap();
    let mut ed_zero = DynamicMessage::new(Arc::clone(&pool), ed_idx);
    set_by_name(&mut ed_zero, "major", Value::I32(0));
    assert_eq!(
        CanonicalScheme.encode(&pool, ed_desc, &ed_zero).unwrap(),
        vec![0x08, 0x00]
    );

    // Empty set sub-message `sub = {}` (field 6) is written as tag + 0 length (`32 00`).
    CanonicalScheme
        .check(&pool, p3_desc, &[0x32, 0x00])
        .unwrap();
    let mut with_empty_sub = DynamicMessage::new(Arc::clone(&pool), p3_idx);
    set_by_name(
        &mut with_empty_sub,
        "sub",
        Value::Message(DynamicMessage::new(Arc::clone(&pool), sub_idx)),
    );
    assert_eq!(
        CanonicalScheme
            .encode(&pool, p3_desc, &with_empty_sub)
            .unwrap(),
        vec![0x32, 0x00]
    );
}

#[test]
fn canonical_rule_5_sorted_maps_and_both_key_value_written() {
    let pool = build_rules_pool();
    let idx = pool.message_index("test.Proto3Msg").unwrap();
    let desc = pool.message(idx);

    // Signed int64 map with negative, zero, and positive keys + default empty string value.
    let int_map = MapValue::from_entries(vec![
        (ReflectMapKey::I64(2), Value::String("two".into())),
        (ReflectMapKey::I64(-1), Value::String("neg".into())),
        (ReflectMapKey::I64(0), Value::String(String::new())),
    ]);

    // String map (bytewise UTF-8) and bool map (false < true).
    let str_map = MapValue::from_entries(vec![
        (ReflectMapKey::String("b".into()), Value::I32(2)),
        (ReflectMapKey::String("a".into()), Value::I32(0)),
    ]);

    let bool_map = MapValue::from_entries(vec![
        (ReflectMapKey::Bool(true), Value::I32(1)),
        (ReflectMapKey::Bool(false), Value::I32(0)),
    ]);

    let mut msg = DynamicMessage::new(Arc::clone(&pool), idx);
    set_by_name(&mut msg, "int_map", Value::Map(int_map));
    set_by_name(&mut msg, "str_map", Value::Map(str_map));
    set_by_name(&mut msg, "bool_map", Value::Map(bool_map));

    let encoded = CanonicalScheme.encode(&pool, desc, &msg).unwrap();
    CanonicalScheme.check(&pool, desc, &encoded).unwrap();

    // Verify map entry for key 0 -> "" in CanonicalScheme has BOTH field 1 (08 00) and field 2 (12 00).
    let mut single_zero = DynamicMessage::new(Arc::clone(&pool), idx);
    let m = MapValue::from_entries(vec![(ReflectMapKey::I64(0), Value::String(String::new()))]);
    set_by_name(&mut single_zero, "int_map", Value::Map(m));
    let zero_bytes = CanonicalScheme.encode(&pool, desc, &single_zero).unwrap();
    // field 12 (0x62), len 4, key 1 = 0 (08 00), val 2 = "" (12 00)
    assert_eq!(zero_bytes, vec![0x62, 0x04, 0x08, 0x00, 0x12, 0x00]);
    CanonicalScheme.check(&pool, desc, &zero_bytes).unwrap();

    // Missing value field in map entry -> rejected under rule 5 in CanonicalScheme.
    assert!(matches!(
        CanonicalScheme.check(&pool, desc, &[0x62, 0x02, 0x08, 0x00]),
        Err(SchemeError::NonCanonical { rule: 5, .. })
    ));

    // Unsorted bool map (true before false) -> rejected under rule 5.
    let unsorted_bool = [
        0x72, 0x04, 0x08, 0x01, 0x10, 0x01, // true -> 1
        0x72, 0x04, 0x08, 0x00, 0x10, 0x00, // false -> 0
    ];
    assert!(matches!(
        CanonicalScheme.check(&pool, desc, &unsorted_bool),
        Err(SchemeError::NonCanonical { rule: 5, .. })
    ));
}

#[test]
fn canonical_rule_6_oneof_rule_7_utf8_rule_8_opaque_bytes() {
    let pool = build_rules_pool();
    let idx = pool.message_index("test.Proto3Msg").unwrap();
    let desc = pool.message(idx);
    let any_idx = pool.message_index("test.Any").unwrap();

    // Rule 6: both `choice_a` (field 10) and `choice_b` (field 11) on wire -> rejected (rule 6).
    let two_oneof = [0x50, 0x01, 0x5a, 0x01, b'x'];
    assert!(matches!(
        CanonicalScheme.check(&pool, desc, &two_oneof),
        Err(SchemeError::NonCanonical { rule: 6, .. })
    ));
    // Single oneof member is canonical.
    CanonicalScheme.check(&pool, desc, &[0x50, 0x01]).unwrap();

    // Rule 7: invalid UTF-8 in `string` field 2 -> InvalidUtf8.
    assert_eq!(
        CanonicalScheme.check(&pool, desc, &[0x12, 0x02, 0xc3, 0x28]),
        Err(SchemeError::InvalidUtf8)
    );

    // Rule 8: `bytes` fields (including `Any.value`) carrying non-canonical protobuf bytes (V2)
    // are written verbatim without decoding or canonicalizing contents.
    let non_canonical_inner = from_hex(V2_HEX);
    let mut any_msg = DynamicMessage::new(Arc::clone(&pool), any_idx);
    set_by_name(
        &mut any_msg,
        "type_url",
        Value::String("type.googleapis.com/acme.core.Record".into()),
    );
    set_by_name(
        &mut any_msg,
        "value",
        Value::Bytes(non_canonical_inner.clone()),
    );

    let mut outer = DynamicMessage::new(Arc::clone(&pool), idx);
    set_by_name(&mut outer, "any_val", Value::Message(any_msg));
    set_by_name(&mut outer, "raw", Value::Bytes(non_canonical_inner.clone()));

    let encoded = CanonicalScheme.encode(&pool, desc, &outer).unwrap();
    CanonicalScheme.check(&pool, desc, &encoded).unwrap();

    // Confirm raw bytes inside `Any.value` and `raw` were preserved verbatim.
    let decoded = DynamicMessage::decode(Arc::clone(&pool), idx, encoded.as_slice()).unwrap();
    let raw_fd = desc.field_by_name("raw").unwrap();
    match decoded.get(raw_fd) {
        ValueRef::Bytes(b) => assert_eq!(b, non_canonical_inner.as_slice()),
        other => panic!("expected bytes, got {other:?}"),
    }
}

#[test]
fn canonical_rejects_unknown_fields_at_nested_depths_and_map_entries() {
    let pool = build_rules_pool();
    let desc = pool.message_by_name("test.Proto3Msg").unwrap();

    // Unknown field 7 inside nested `Sub` (field 6).
    let nested_unknown = [0x32, 0x02, 0x38, 0x01];
    assert_eq!(
        CanonicalScheme.check(&pool, desc, &nested_unknown),
        Err(SchemeError::UnknownField { field_number: 7 })
    );

    // Unknown field 3 inside a map entry of `int_map` (field 12).
    let map_entry_unknown = [0x62, 0x06, 0x08, 0x01, 0x12, 0x00, 0x18, 0x05];
    assert_eq!(
        CanonicalScheme.check(&pool, desc, &map_entry_unknown),
        Err(SchemeError::UnknownField { field_number: 3 })
    );
}

#[test]
fn cosmos_adr027_scheme_rules_and_rejects_maps() {
    let pool = build_rules_pool();
    let idx = pool.message_index("test.Proto3Msg").unwrap();
    let desc = pool.message(idx);

    // Non-default non-map fields encode identically to CanonicalScheme.
    let mut msg = DynamicMessage::new(Arc::clone(&pool), idx);
    set_by_name(&mut msg, "a", Value::I32(42));
    set_by_name(
        &mut msg,
        "nums",
        Value::List(vec![Value::I32(1), Value::I32(2)]),
    );

    let adr_bytes = CosmosAdr027Scheme.encode(&pool, desc, &msg).unwrap();
    CosmosAdr027Scheme.check(&pool, desc, &adr_bytes).unwrap();
    assert_eq!(
        adr_bytes,
        CanonicalScheme.encode(&pool, desc, &msg).unwrap()
    );

    // Implicit default `a = 0` on wire is rejected.
    assert!(matches!(
        CosmosAdr027Scheme.check(&pool, desc, &[0x08, 0x00]),
        Err(SchemeError::NonCanonical { rule: 4, .. })
    ));

    // Unknown fields are rejected.
    assert_eq!(
        CosmosAdr027Scheme.check(&pool, desc, &[0x98, 0x06, 0x01]),
        Err(SchemeError::UnknownField { field_number: 99 })
    );

    // ADR-027: "Implementations must reject documents containing maps as invalid input."
    let mut map_msg = DynamicMessage::new(Arc::clone(&pool), idx);
    let m = MapValue::from_entries(vec![(ReflectMapKey::I64(1), Value::String("a".into()))]);
    set_by_name(&mut map_msg, "int_map", Value::Map(m));

    assert!(matches!(
        CosmosAdr027Scheme.encode(&pool, desc, &map_msg),
        Err(SchemeError::Unsupported(_))
    ));
    let canonical_map_bytes = CanonicalScheme.encode(&pool, desc, &map_msg).unwrap();
    assert!(matches!(
        CosmosAdr027Scheme.check(&pool, desc, &canonical_map_bytes),
        Err(SchemeError::Unsupported(_))
    ));
    let map_arc =
        ProtoArc::from_wire(&pool, desc, &canonical_map_bytes, RedactionMode::None).unwrap();
    assert!(matches!(
        CosmosAdr027Scheme.encode_node(&pool, desc, map_arc.root()),
        Err(SchemeError::Unsupported(_))
    ));
}

/// Custom caller-defined encoding scheme implementing `EncodingScheme`.
struct MaxLenCanonicalScheme {
    max_bytes: usize,
}

impl EncodingScheme for MaxLenCanonicalScheme {
    fn name(&self) -> &str {
        "acme.encoding.MaxLenCanonical"
    }

    fn version(&self) -> &str {
        "0.1.0"
    }

    fn check(
        &self,
        pool: &DescriptorPool,
        desc: &MessageDescriptor,
        bytes: &[u8],
    ) -> Result<(), SchemeError> {
        if bytes.len() > self.max_bytes {
            return Err(SchemeError::Unsupported(format!(
                "payload {} bytes exceeds custom limit {}",
                bytes.len(),
                self.max_bytes
            )));
        }
        CanonicalScheme.check(pool, desc, bytes)
    }

    fn encode(
        &self,
        pool: &DescriptorPool,
        desc: &MessageDescriptor,
        msg: &DynamicMessage,
    ) -> Result<Vec<u8>, SchemeError> {
        let out = CanonicalScheme.encode(pool, desc, msg)?;
        if out.len() > self.max_bytes {
            return Err(SchemeError::Unsupported(format!(
                "encoded {} bytes exceeds custom limit {}",
                out.len(),
                self.max_bytes
            )));
        }
        Ok(out)
    }

    fn encode_node(
        &self,
        pool: &DescriptorPool,
        desc: &MessageDescriptor,
        node: &ProtoNode,
    ) -> Result<Vec<u8>, SchemeError> {
        let out = CanonicalScheme.encode_node(pool, desc, node)?;
        if out.len() > self.max_bytes {
            return Err(SchemeError::Unsupported(format!(
                "encoded {} bytes exceeds custom limit {}",
                out.len(),
                self.max_bytes
            )));
        }
        Ok(out)
    }
}

#[test]
fn custom_scheme_trait_implementation_works_with_protoarc() {
    let pool = build_rules_pool();
    let idx = pool.message_index("test.Proto3Msg").unwrap();
    let desc = pool.message(idx);
    let custom = MaxLenCanonicalScheme { max_bytes: 8 };

    assert_eq!(custom.name(), "acme.encoding.MaxLenCanonical");
    assert_eq!(custom.version(), "0.1.0");

    let mut small = DynamicMessage::new(Arc::clone(&pool), idx);
    set_by_name(&mut small, "a", Value::I32(7));
    let small_bytes = custom.encode(&pool, desc, &small).unwrap();
    let arc =
        ProtoArc::from_wire_with_scheme(&custom, &pool, desc, &small_bytes, RedactionMode::None)
            .unwrap();
    assert_eq!(arc.root().fields().len(), 1);

    let mut large = DynamicMessage::new(Arc::clone(&pool), idx);
    set_by_name(
        &mut large,
        "b",
        Value::String("this string is too long".into()),
    );
    assert!(matches!(
        custom.encode(&pool, desc, &large),
        Err(SchemeError::Unsupported(_))
    ));
    let large_bytes = CanonicalScheme.encode(&pool, desc, &large).unwrap();
    assert!(matches!(
        ProtoArc::from_wire_with_scheme(&custom, &pool, desc, &large_bytes, RedactionMode::None),
        Err(WireError::Scheme(SchemeError::Unsupported(_)))
    ));
}
