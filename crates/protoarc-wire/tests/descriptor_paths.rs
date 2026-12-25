// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Descriptor-guided field paths and `google.protobuf.Any` packing over `DynamicMessage`.
//!
//! Descriptor-guided `path`/`wire` tests: resolution checks, typed map keys,
//! overlap classification, edition-aware presence, exact-bit `-0.0`, implicit-default
//! writes through unset messages and real oneofs, removals, projection, and Any packing.

use std::sync::Arc;

use buffa_descriptor::generated::descriptor::feature_set::FieldPresence;
use buffa_descriptor::generated::descriptor::field_descriptor_proto::{Label, Type as FType};
use buffa_descriptor::generated::descriptor::{
    DescriptorProto, Edition, EnumDescriptorProto, EnumValueDescriptorProto, FeatureSet,
    FieldDescriptorProto, FieldOptions, FileDescriptorProto, FileDescriptorSet, FileOptions,
    MessageOptions, OneofDescriptorProto,
};
use buffa_descriptor::{
    DescriptorPool, DynamicMessage, FieldKind, MapKey, ReflectMessage, ReflectMessageMut,
    ScalarType, SingularKind, Value as BuffaValue,
};
use buffa_types::google::protobuf::{Any, Duration};
use bytes::Bytes;
use protoarc_rule::{
    FieldPath as StructuralFieldPath, IndexRange, MapKey as RMapKey, PathStep, Subscript,
};
use protoarc_tree::RedactionMode;
use protoarc_wire::any::{
    AnyError, canonical_type_url, pack_dynamic_any, pack_message_any, strip_type_url_prefix,
    unpack_dynamic_any, unpack_message_any,
};
use protoarc_wire::descriptor_path::{
    CanonicalFieldPath, CanonicalMapKey, CanonicalStep, CanonicalSubscript, OverlapKind,
    PathElement, PathError, classify_overlap, dynamic_has_field, field_supports_presence,
    is_terminal_list_index, parse_field_path, path_covers_as_ancestor, project_message,
    read_at_path, read_for_expr, remove_at_path, resolve_field_path, terminal_field_shape,
    write_at_path,
};
use protoarc_wire::{CanonicalScheme, EncodingScheme};

// ---------------------------------------------------------------------------
// Descriptor builders
// ---------------------------------------------------------------------------

fn field(
    name: &str,
    number: i32,
    label: Label,
    ftype: FType,
    type_name: Option<&str>,
    oneof_index: Option<i32>,
) -> FieldDescriptorProto {
    FieldDescriptorProto {
        name: Some(name.to_string()),
        number: Some(number),
        label: Some(label),
        r#type: Some(ftype),
        type_name: type_name.map(str::to_string),
        oneof_index,
        json_name: Some(name.to_string()),
        ..Default::default()
    }
}

fn opt(name: &str, number: i32, ftype: FType) -> FieldDescriptorProto {
    field(name, number, Label::LABEL_OPTIONAL, ftype, None, None)
}

fn with_presence(mut fd: FieldDescriptorProto, presence: FieldPresence) -> FieldDescriptorProto {
    fd.options = Some(FieldOptions {
        features: Some(FeatureSet {
            field_presence: Some(presence),
            ..Default::default()
        })
        .into(),
        ..Default::default()
    })
    .into();
    fd
}

fn map_entry(name: &str, key: FType, value: FType, value_type: Option<&str>) -> DescriptorProto {
    DescriptorProto {
        name: Some(name.to_string()),
        field: vec![
            opt("key", 1, key),
            field("value", 2, Label::LABEL_OPTIONAL, value, value_type, None),
        ],
        options: Some(MessageOptions {
            map_entry: Some(true),
            ..Default::default()
        })
        .into(),
        ..Default::default()
    }
}

fn editions_2023(mut file: FileDescriptorProto) -> FileDescriptorProto {
    file.syntax = Some("editions".to_string());
    file.edition = Some(Edition::EDITION_2023);
    file.options = Some(FileOptions {
        features: Some(FeatureSet {
            field_presence: Some(FieldPresence::EXPLICIT),
            ..Default::default()
        })
        .into(),
        ..Default::default()
    })
    .into();
    file
}

fn pool_of(files: Vec<FileDescriptorProto>) -> Arc<DescriptorPool> {
    Arc::new(
        DescriptorPool::new(FileDescriptorSet {
            file: files,
            ..Default::default()
        })
        .expect("test descriptor pool"),
    )
}

fn new_msg(pool: &Arc<DescriptorPool>, name: &str) -> DynamicMessage {
    let idx = pool.message_index(name).unwrap();
    DynamicMessage::new(Arc::clone(pool), idx)
}

fn set_by_name(msg: &mut DynamicMessage, name: &str, val: BuffaValue) {
    let pool = Arc::clone(msg.pool());
    let fd = pool
        .message(msg.message_index())
        .field_by_name(name)
        .unwrap();
    msg.try_set(fd, val).unwrap();
}

fn get_by_name(msg: &DynamicMessage, name: &str) -> BuffaValue {
    let fd = msg.message_descriptor().field_by_name(name).unwrap();
    msg.get(fd).to_owned()
}

fn has_by_name(msg: &DynamicMessage, name: &str) -> bool {
    let fd = msg.message_descriptor().field_by_name(name).unwrap();
    msg.has(fd)
}

fn any_file() -> FileDescriptorProto {
    FileDescriptorProto {
        name: Some("google/protobuf/any.proto".to_string()),
        package: Some("google.protobuf".to_string()),
        syntax: Some("proto3".to_string()),
        message_type: vec![DescriptorProto {
            name: Some("Any".to_string()),
            field: vec![
                opt("type_url", 1, FType::TYPE_STRING),
                opt("value", 2, FType::TYPE_BYTES),
            ],
            ..Default::default()
        }],
        ..Default::default()
    }
}

/// Package `acme` test schema:
///
/// ```text
/// enum OrderStatus { ORDER_STATUS_UNSPECIFIED = 0; DRAFT = 1; PAID = 2; }
/// message Shipping { string city = 1; string zip = 2; }
/// message OrderLine { string sku = 1; int32 qty = 2; }
/// message Order {
///   string id = 1; int64 count = 2; OrderStatus status = 3; Shipping shipping = 4;
///   repeated OrderLine lines = 5; map<string, int32> counts = 6;
///   google.protobuf.Any payload = 7;
///   oneof payment { string card = 8; string bank = 9; }
///   repeated string tags = 10;
/// }
/// message AllKeyMaps { map<bool|int32|int64|uint32|uint64|string, string> ... = 1..6; }
/// ```
fn acme_pool() -> Arc<DescriptorPool> {
    let order = DescriptorProto {
        name: Some("Order".to_string()),
        field: vec![
            opt("id", 1, FType::TYPE_STRING),
            opt("count", 2, FType::TYPE_INT64),
            field(
                "status",
                3,
                Label::LABEL_OPTIONAL,
                FType::TYPE_ENUM,
                Some(".acme.OrderStatus"),
                None,
            ),
            field(
                "shipping",
                4,
                Label::LABEL_OPTIONAL,
                FType::TYPE_MESSAGE,
                Some(".acme.Shipping"),
                None,
            ),
            field(
                "lines",
                5,
                Label::LABEL_REPEATED,
                FType::TYPE_MESSAGE,
                Some(".acme.OrderLine"),
                None,
            ),
            field(
                "counts",
                6,
                Label::LABEL_REPEATED,
                FType::TYPE_MESSAGE,
                Some(".acme.Order.CountsEntry"),
                None,
            ),
            field(
                "payload",
                7,
                Label::LABEL_OPTIONAL,
                FType::TYPE_MESSAGE,
                Some(".google.protobuf.Any"),
                None,
            ),
            field(
                "card",
                8,
                Label::LABEL_OPTIONAL,
                FType::TYPE_STRING,
                None,
                Some(0),
            ),
            field(
                "bank",
                9,
                Label::LABEL_OPTIONAL,
                FType::TYPE_STRING,
                None,
                Some(0),
            ),
            field(
                "tags",
                10,
                Label::LABEL_REPEATED,
                FType::TYPE_STRING,
                None,
                None,
            ),
        ],
        nested_type: vec![map_entry(
            "CountsEntry",
            FType::TYPE_STRING,
            FType::TYPE_INT32,
            None,
        )],
        oneof_decl: vec![OneofDescriptorProto {
            name: Some("payment".to_string()),
            ..Default::default()
        }],
        ..Default::default()
    };
    let map_field = |name: &str, number: i32, entry: &str| {
        field(
            name,
            number,
            Label::LABEL_REPEATED,
            FType::TYPE_MESSAGE,
            Some(&format!(".acme.AllKeyMaps.{entry}")),
            None,
        )
    };
    let all_key_maps = DescriptorProto {
        name: Some("AllKeyMaps".to_string()),
        field: vec![
            map_field("b_map", 1, "BMapEntry"),
            map_field("i32_map", 2, "I32MapEntry"),
            map_field("i64_map", 3, "I64MapEntry"),
            map_field("u32_map", 4, "U32MapEntry"),
            map_field("u64_map", 5, "U64MapEntry"),
            map_field("s_map", 6, "SMapEntry"),
        ],
        nested_type: vec![
            map_entry("BMapEntry", FType::TYPE_BOOL, FType::TYPE_STRING, None),
            map_entry("I32MapEntry", FType::TYPE_INT32, FType::TYPE_STRING, None),
            map_entry("I64MapEntry", FType::TYPE_INT64, FType::TYPE_STRING, None),
            map_entry("U32MapEntry", FType::TYPE_UINT32, FType::TYPE_STRING, None),
            map_entry("U64MapEntry", FType::TYPE_UINT64, FType::TYPE_STRING, None),
            map_entry("SMapEntry", FType::TYPE_STRING, FType::TYPE_STRING, None),
        ],
        ..Default::default()
    };
    let file = FileDescriptorProto {
        name: Some("acme/order.proto".to_string()),
        package: Some("acme".to_string()),
        syntax: Some("proto3".to_string()),
        dependency: vec!["google/protobuf/any.proto".to_string()],
        enum_type: vec![EnumDescriptorProto {
            name: Some("OrderStatus".to_string()),
            value: ["ORDER_STATUS_UNSPECIFIED", "DRAFT", "PAID"]
                .iter()
                .enumerate()
                .map(|(i, n)| EnumValueDescriptorProto {
                    name: Some((*n).to_string()),
                    number: Some(i as i32),
                    ..Default::default()
                })
                .collect(),
            ..Default::default()
        }],
        message_type: vec![
            DescriptorProto {
                name: Some("Shipping".to_string()),
                field: vec![
                    opt("city", 1, FType::TYPE_STRING),
                    opt("zip", 2, FType::TYPE_STRING),
                ],
                ..Default::default()
            },
            DescriptorProto {
                name: Some("OrderLine".to_string()),
                field: vec![
                    opt("sku", 1, FType::TYPE_STRING),
                    opt("qty", 2, FType::TYPE_INT32),
                ],
                ..Default::default()
            },
            order,
            all_key_maps,
        ],
        ..Default::default()
    };
    pool_of(vec![any_file(), file])
}

fn el(fnum: i32, sub: Option<Subscript>) -> PathElement {
    match sub {
        None => PathElement::field(fnum),
        Some(s) => PathElement::subscripted(fnum, s),
    }
}

fn resolve(pool: &DescriptorPool, schema: &str, elems: Vec<PathElement>) -> CanonicalFieldPath {
    resolve_field_path(pool, schema, &elems, false)
        .expect("path resolves")
        .1
}

fn csteps(schema: &str, fnums: &[u32]) -> CanonicalFieldPath {
    CanonicalFieldPath {
        schema_full_name: schema.to_string(),
        steps: fnums
            .iter()
            .map(|&n| CanonicalStep {
                field_number: n,
                subscript: None,
                byte_range: None,
            })
            .collect(),
    }
}

fn line(pool: &Arc<DescriptorPool>, sku: &str) -> BuffaValue {
    let mut m = new_msg(pool, "acme.OrderLine");
    set_by_name(&mut m, "sku", BuffaValue::String(sku.into()));
    BuffaValue::Message(m)
}

// ---------------------------------------------------------------------------
// Resolution
// ---------------------------------------------------------------------------

#[test]
fn resolve_refuses_unknown_schema_empty_name_and_empty_paths() {
    let pool = acme_pool();
    assert_eq!(
        resolve_field_path(&pool, "acme.Nope", &[PathElement::field(1)], false).unwrap_err(),
        PathError::UnknownSchema("acme.Nope".into())
    );
    assert!(matches!(
        resolve_field_path(&pool, "", &[PathElement::field(1)], false),
        Err(PathError::InvalidArgument(_))
    ));
    assert!(matches!(
        resolve_field_path(&pool, "acme.Order", &[], false),
        Err(PathError::InvalidArgument(_))
    ));
    let (root, empty) = resolve_field_path(&pool, "acme.Order", &[], true).unwrap();
    assert_eq!(root.full_name(), "acme.Order");
    assert!(empty.steps.is_empty());

    for bad in [
        PathElement::default(),
        PathElement::field(0),
        PathElement::field(-3),
        PathElement::field(99),
    ] {
        assert!(matches!(
            resolve_field_path(&pool, "acme.Order", &[bad], false),
            Err(PathError::InvalidArgument(_))
        ));
    }
    // Intermediate repeated/map step without subscript, and descending through a scalar.
    for elems in [
        vec![el(5, None), el(1, None)],
        vec![el(6, None), el(1, None)],
        vec![el(1, None), el(1, None)],
    ] {
        assert!(matches!(
            resolve_field_path(&pool, "acme.Order", &elems, false),
            Err(PathError::InvalidArgument(_))
        ));
    }
    // Index on a non-repeated field, map key on a list.
    for elems in [
        vec![el(4, Some(Subscript::Index(0)))],
        vec![el(5, Some(Subscript::Key(RMapKey::String("x".into()))))],
    ] {
        assert!(matches!(
            resolve_field_path(&pool, "acme.Order", &elems, false),
            Err(PathError::InvalidArgument(_))
        ));
    }
}

#[test]
fn resolve_name_type_key_and_value_cross_checks() {
    let pool = acme_pool();
    let bad_name = PathElement {
        field_name: Some("wrong_name".into()),
        ..PathElement::field(2)
    };
    assert!(matches!(
        resolve_field_path(&pool, "acme.Order", &[bad_name], false),
        Err(PathError::InvalidArgument(_))
    ));
    let bad_type = PathElement {
        field_type: Some(FType::TYPE_STRING),
        ..PathElement::field(2)
    };
    assert!(matches!(
        resolve_field_path(&pool, "acme.Order", &[bad_type], false),
        Err(PathError::InvalidArgument(_))
    ));
    let good = PathElement {
        field_name: Some("count".into()),
        field_type: Some(FType::TYPE_INT64),
        ..PathElement::field(2)
    };
    assert!(resolve_field_path(&pool, "acme.Order", &[good], false).is_ok());

    let keyed = |kt: FType, vt: FType| PathElement {
        key_type: Some(kt),
        value_type: Some(vt),
        ..PathElement::subscripted(6, Subscript::Key(RMapKey::String("k".into())))
    };
    assert!(
        resolve_field_path(
            &pool,
            "acme.Order",
            &[keyed(FType::TYPE_STRING, FType::TYPE_INT32)],
            false
        )
        .is_ok()
    );
    for (kt, vt) in [
        (FType::TYPE_INT32, FType::TYPE_INT32),
        (FType::TYPE_STRING, FType::TYPE_INT64),
    ] {
        assert!(matches!(
            resolve_field_path(&pool, "acme.Order", &[keyed(kt, vt)], false),
            Err(PathError::InvalidArgument(_))
        ));
    }
}

#[test]
fn map_all_key_variants_write_read_and_type_mismatch() {
    let pool = acme_pool();
    let mut msg = new_msg(&pool, "acme.AllKeyMaps");
    let cases = [
        (
            1,
            Subscript::Key(RMapKey::Bool(true)),
            MapKey::Bool(true),
            "yes",
        ),
        (2, Subscript::Key(RMapKey::Int(-7)), MapKey::I32(-7), "i32"),
        (
            3,
            Subscript::Key(RMapKey::Int(1_000_000_000_000)),
            MapKey::I64(1_000_000_000_000),
            "i64",
        ),
        (4, Subscript::Key(RMapKey::Uint(42)), MapKey::U32(42), "u32"),
        (
            5,
            Subscript::Key(RMapKey::Uint(u64::MAX)),
            MapKey::U64(u64::MAX),
            "u64",
        ),
        (
            6,
            Subscript::Key(RMapKey::String("k".into())),
            MapKey::String("k".into()),
            "str",
        ),
    ];
    for (fnum, sub, typed, val) in cases.clone() {
        let path = resolve(&pool, "acme.AllKeyMaps", vec![el(fnum, Some(sub))]);
        assert_eq!(
            path.steps[0].subscript,
            Some(CanonicalSubscript::MapKey(CanonicalMapKey(typed)))
        );
        write_at_path(&mut msg, &path, BuffaValue::String(val.into())).unwrap();
    }
    for (fnum, sub, _, val) in cases {
        let path = resolve(&pool, "acme.AllKeyMaps", vec![el(fnum, Some(sub))]);
        assert_eq!(
            read_at_path(&msg, &path).unwrap(),
            Some(BuffaValue::String(val.into()))
        );
    }
    // Absent key reads as None.
    let absent = resolve(
        &pool,
        "acme.AllKeyMaps",
        vec![el(1, Some(Subscript::Key(RMapKey::Bool(false))))],
    );
    assert_eq!(read_at_path(&msg, &absent).unwrap(), None);

    // Wrong key variant, i32 and u32 overflow.
    for elems in [
        vec![el(1, Some(Subscript::Key(RMapKey::String("bad".into()))))],
        vec![el(
            2,
            Some(Subscript::Key(RMapKey::Int(i64::from(i32::MAX) + 1))),
        )],
        vec![el(
            4,
            Some(Subscript::Key(RMapKey::Uint(u64::from(u32::MAX) + 1))),
        )],
    ] {
        assert!(matches!(
            resolve_field_path(&pool, "acme.AllKeyMaps", &elems, false),
            Err(PathError::InvalidArgument(_))
        ));
    }
}

#[test]
fn structural_paths_round_trip_and_narrow_keys() {
    let pool = acme_pool();
    let typed = resolve(
        &pool,
        "acme.AllKeyMaps",
        vec![el(2, Some(Subscript::Key(RMapKey::Int(-7))))],
    );
    let structural = typed.to_structural().unwrap();
    assert_eq!(
        structural,
        StructuralFieldPath::new(vec![PathStep::key(2, protoarc_rule::MapKey::Int(-7))])
    );
    let elems = PathElement::from_structural(&structural).unwrap();
    assert_eq!(resolve(&pool, "acme.AllKeyMaps", elems), typed);

    let nested = resolve(
        &pool,
        "acme.Order",
        vec![el(5, Some(Subscript::Index(3))), el(1, None)],
    );
    let s = nested.to_structural().unwrap();
    assert_eq!(
        s,
        StructuralFieldPath::new(vec![PathStep::index(5, 3), PathStep::field(1)])
    );
    assert_eq!(
        resolve(
            &pool,
            "acme.Order",
            PathElement::from_structural(&s).unwrap()
        ),
        nested
    );

    // An empty canonical path names the whole message and has no structural form.
    assert!(matches!(
        csteps("acme.Order", &[]).to_structural(),
        Err(PathError::InvalidArgument(_))
    ));

    let key_kind = match pool
        .message_by_name("acme.AllKeyMaps")
        .unwrap()
        .field_by_name("u32_map")
        .unwrap()
        .kind()
    {
        FieldKind::Map { key, .. } => key,
        other => panic!("expected map, got {other:?}"),
    };
    assert_eq!(
        CanonicalMapKey::from_structural(&protoarc_rule::MapKey::Uint(9), key_kind).unwrap(),
        CanonicalMapKey(MapKey::U32(9))
    );
    assert!(matches!(
        CanonicalMapKey::from_structural(
            &protoarc_rule::MapKey::Uint(u64::from(u32::MAX) + 1),
            key_kind
        ),
        Err(PathError::InvalidArgument(_))
    ));
    assert!(matches!(
        CanonicalMapKey::from_structural(&protoarc_rule::MapKey::Bool(true), key_kind),
        Err(PathError::InvalidArgument(_))
    ));
}

#[test]
fn overlap_classification_and_ancestor_cover() {
    let pool = acme_pool();
    let p = |elems| resolve(&pool, "acme.Order", elems);
    let p_id = p(vec![el(1, None)]);
    let p_count = p(vec![el(2, None)]);
    let p_ship = p(vec![el(4, None)]);
    let p_ship_city = p(vec![el(4, None), el(1, None)]);
    let p_card = p(vec![el(8, None)]);
    let p_bank = p(vec![el(9, None)]);
    let p_line0 = p(vec![el(5, Some(Subscript::Index(0)))]);
    let p_line2 = p(vec![el(5, Some(Subscript::Index(2))), el(1, None)]);
    let p_count_a = p(vec![el(
        6,
        Some(Subscript::Key(RMapKey::String("a".into()))),
    )]);
    let p_count_b = p(vec![el(
        6,
        Some(Subscript::Key(RMapKey::String("b".into()))),
    )]);

    let k = |a, b, ar, br| classify_overlap(a, b, ar, br, &pool).unwrap();
    assert_eq!(k(&p_id, &p_count, false, false), OverlapKind::Disjoint);
    assert_eq!(k(&p_id, &p_id, false, false), OverlapKind::Identical);
    assert_eq!(
        k(&p_ship, &p_ship_city, false, false),
        OverlapKind::AncestorDescendant
    );
    assert_eq!(k(&p_card, &p_bank, false, false), OverlapKind::OneofSibling);
    assert_eq!(k(&p_line0, &p_line2, false, false), OverlapKind::Disjoint);
    assert_eq!(
        k(&p_line0, &p_line2, true, false),
        OverlapKind::ListIndexShift
    );
    assert_eq!(
        k(&p_count_a, &p_count_b, false, false),
        OverlapKind::Disjoint
    );

    let other_schema = csteps("acme.Shipping", &[1]);
    assert_eq!(k(&p_id, &other_schema, false, false), OverlapKind::Disjoint);

    assert!(path_covers_as_ancestor(&p_ship, &p_ship_city));
    assert!(!path_covers_as_ancestor(&p_ship_city, &p_ship));
    assert!(!path_covers_as_ancestor(&p_id, &p_id));
    assert!(is_terminal_list_index(&p_line0));
    assert!(!is_terminal_list_index(&p_line2));
}

// ---------------------------------------------------------------------------
// Reads, writes and removals
// ---------------------------------------------------------------------------

#[test]
fn nested_message_auto_vivify_set_and_read() {
    let pool = acme_pool();
    let mut order = new_msg(&pool, "acme.Order");
    let city = resolve(&pool, "acme.Order", vec![el(4, None), el(1, None)]);
    assert_eq!(read_at_path(&order, &city).unwrap(), None);
    write_at_path(&mut order, &city, BuffaValue::String("Portland".into())).unwrap();
    assert_eq!(
        read_at_path(&order, &city).unwrap(),
        Some(BuffaValue::String("Portland".into()))
    );
    // read_for_expr on an unset nested message reads the default without vivifying.
    let zip = resolve(&pool, "acme.Order", vec![el(4, None), el(2, None)]);
    let fresh = new_msg(&pool, "acme.Order");
    let (val, kind) = read_for_expr(&fresh, &zip).unwrap();
    assert_eq!(val, BuffaValue::String(String::new()));
    assert_eq!(
        kind,
        FieldKind::Singular(SingularKind::Scalar(ScalarType::String))
    );
    assert!(matches!(
        read_for_expr(&fresh, &csteps("acme.Order", &[])),
        Err(PathError::InvalidArgument(_))
    ));
    // The empty path reads the whole message.
    assert_eq!(
        read_at_path(&order, &csteps("acme.Order", &[])).unwrap(),
        Some(BuffaValue::Message(order.clone()))
    );
}

#[test]
fn repeated_index_valid_out_of_range_and_remove() {
    let pool = acme_pool();
    let mut order = new_msg(&pool, "acme.Order");
    let lines = resolve(&pool, "acme.Order", vec![el(5, None)]);
    write_at_path(
        &mut order,
        &lines,
        BuffaValue::List(vec![line(&pool, "A"), line(&pool, "B")]),
    )
    .unwrap();

    // Out of range index 5 never pads.
    let oob = resolve(
        &pool,
        "acme.Order",
        vec![el(5, Some(Subscript::Index(5))), el(1, None)],
    );
    assert_eq!(
        write_at_path(&mut order, &oob, BuffaValue::String("Z".into())).unwrap_err(),
        PathError::IndexOutOfRange { index: 5, len: 2 }
    );
    assert_eq!(read_at_path(&order, &oob).unwrap(), None);
    assert!(matches!(
        read_for_expr(&order, &oob),
        Err(PathError::IndexOutOfRange { index: 5, len: 2 })
    ));
    assert_eq!(
        remove_at_path(
            &mut order,
            &resolve(&pool, "acme.Order", vec![el(5, Some(Subscript::Index(2)))])
        )
        .unwrap_err(),
        PathError::IndexOutOfRange { index: 2, len: 2 }
    );

    let sku1 = resolve(
        &pool,
        "acme.Order",
        vec![el(5, Some(Subscript::Index(1))), el(1, None)],
    );
    write_at_path(&mut order, &sku1, BuffaValue::String("B2".into())).unwrap();
    remove_at_path(
        &mut order,
        &resolve(&pool, "acme.Order", vec![el(5, Some(Subscript::Index(0)))]),
    )
    .unwrap();
    let sku0 = resolve(
        &pool,
        "acme.Order",
        vec![el(5, Some(Subscript::Index(0))), el(1, None)],
    );
    assert_eq!(
        read_at_path(&order, &sku0).unwrap(),
        Some(BuffaValue::String("B2".into()))
    );

    // Writing into a missing element of an empty list reports len 0.
    let mut empty = new_msg(&pool, "acme.Order");
    assert_eq!(
        write_at_path(&mut empty, &sku0, BuffaValue::String("x".into())).unwrap_err(),
        PathError::IndexOutOfRange { index: 0, len: 0 }
    );
}

#[test]
fn oneof_exclusivity_and_sibling_preserved_on_remove() {
    let pool = acme_pool();
    let mut order = new_msg(&pool, "acme.Order");
    let card = resolve(&pool, "acme.Order", vec![el(8, None)]);
    let bank = resolve(&pool, "acme.Order", vec![el(9, None)]);
    write_at_path(&mut order, &card, BuffaValue::String("4111".into())).unwrap();
    write_at_path(&mut order, &bank, BuffaValue::String("DE89".into())).unwrap();
    assert_eq!(read_at_path(&order, &card).unwrap(), None);
    assert_eq!(
        read_at_path(&order, &bank).unwrap(),
        Some(BuffaValue::String("DE89".into()))
    );
    // Removing the inactive arm leaves the active one in place.
    remove_at_path(&mut order, &card).unwrap();
    assert_eq!(
        read_at_path(&order, &bank).unwrap(),
        Some(BuffaValue::String("DE89".into()))
    );
    remove_at_path(&mut order, &bank).unwrap();
    assert_eq!(read_at_path(&order, &bank).unwrap(), None);

    // Removing a map key, and below an unset message, are no-ops that succeed.
    let counts_a = resolve(
        &pool,
        "acme.Order",
        vec![el(6, Some(Subscript::Key(RMapKey::String("a".into()))))],
    );
    write_at_path(&mut order, &counts_a, BuffaValue::I32(3)).unwrap();
    assert_eq!(
        read_at_path(&order, &counts_a).unwrap(),
        Some(BuffaValue::I32(3))
    );
    remove_at_path(&mut order, &counts_a).unwrap();
    assert_eq!(read_at_path(&order, &counts_a).unwrap(), None);
    let city = resolve(&pool, "acme.Order", vec![el(4, None), el(1, None)]);
    remove_at_path(&mut order, &city).unwrap();
    assert!(order.encode_to_vec().is_empty());
}

#[test]
fn terminal_field_shape_reports_map_entry_element_and_value_kinds() {
    let pool = acme_pool();
    let root = pool.message_by_name("acme.Order").unwrap();
    let (fd, kind) = terminal_field_shape(&pool, root, &csteps("acme.Order", &[6])).unwrap();
    assert!(matches!(fd.kind(), FieldKind::Map { .. }));
    assert_eq!(
        kind,
        FieldKind::Map {
            key: ScalarType::String,
            value: SingularKind::Scalar(ScalarType::Int32),
        }
    );
    let keyed = resolve(
        &pool,
        "acme.Order",
        vec![el(6, Some(Subscript::Key(RMapKey::String("a".into()))))],
    );
    let (_, kind) = terminal_field_shape(&pool, root, &keyed).unwrap();
    assert_eq!(
        kind,
        FieldKind::Singular(SingularKind::Scalar(ScalarType::Int32))
    );
    assert!(matches!(
        terminal_field_shape(&pool, root, &csteps("acme.Order", &[])),
        Err(PathError::InvalidArgument(_))
    ));
}

// ---------------------------------------------------------------------------
// Presence, -0.0, and implicit defaults
// ---------------------------------------------------------------------------

fn presence_pool() -> Arc<DescriptorPool> {
    let imp = |fd| with_presence(fd, FieldPresence::IMPLICIT);
    let float_box = DescriptorProto {
        name: Some("FloatBox".to_string()),
        field: vec![
            opt("f32", 1, FType::TYPE_FLOAT),
            opt("f64", 2, FType::TYPE_DOUBLE),
        ],
        ..Default::default()
    };
    let ed_sub = DescriptorProto {
        name: Some("EdSub".to_string()),
        field: vec![
            imp(opt("imp_i64", 1, FType::TYPE_INT64)),
            imp(opt("imp_str", 2, FType::TYPE_STRING)),
            imp(opt("imp_bytes", 3, FType::TYPE_BYTES)),
            imp(opt("imp_bool", 4, FType::TYPE_BOOL)),
            opt("exp_i64", 5, FType::TYPE_INT64),
        ],
        ..Default::default()
    };
    let ed_rec = DescriptorProto {
        name: Some("EdRecord".to_string()),
        field: vec![
            imp(opt("imp_i64", 1, FType::TYPE_INT64)),
            with_presence(
                opt("exp_label", 2, FType::TYPE_STRING),
                FieldPresence::EXPLICIT,
            ),
            field(
                "sub",
                9,
                Label::LABEL_OPTIONAL,
                FType::TYPE_MESSAGE,
                Some(".acme.ed.EdSub"),
                None,
            ),
            field(
                "items",
                10,
                Label::LABEL_REPEATED,
                FType::TYPE_INT64,
                None,
                None,
            ),
        ],
        ..Default::default()
    };
    pool_of(vec![
        FileDescriptorProto {
            name: Some("acme/negzero.proto".to_string()),
            package: Some("acme.negzero".to_string()),
            syntax: Some("proto3".to_string()),
            message_type: vec![float_box],
            ..Default::default()
        },
        editions_2023(FileDescriptorProto {
            name: Some("acme/ed.proto".to_string()),
            package: Some("acme.ed".to_string()),
            message_type: vec![ed_sub, ed_rec],
            ..Default::default()
        }),
    ])
}

#[test]
fn edition_2023_presence_and_read_semantics() {
    let pool = presence_pool();
    let rec = pool.message_by_name("acme.ed.EdRecord").unwrap();
    let imp_fd = rec.field(1).unwrap();
    let exp_fd = rec.field(2).unwrap();
    let sub_fd = rec.field(9).unwrap();
    let items_fd = rec.field(10).unwrap();
    assert!(!field_supports_presence(imp_fd));
    assert!(field_supports_presence(exp_fd));
    assert!(field_supports_presence(sub_fd));
    assert!(!field_supports_presence(items_fd));
    // A field with no feature of its own inherits the file default (EXPLICIT).
    let sub = pool.message_by_name("acme.ed.EdSub").unwrap();
    assert!(field_supports_presence(sub.field(5).unwrap()));

    let mut msg = new_msg(&pool, "acme.ed.EdRecord");
    let imp_path = csteps("acme.ed.EdRecord", &[1]);
    let exp_path = csteps("acme.ed.EdRecord", &[2]);
    // Unset IMPLICIT scalar reads its default; unset EXPLICIT scalar reads None.
    assert_eq!(
        read_at_path(&msg, &imp_path).unwrap(),
        Some(BuffaValue::I64(0))
    );
    assert_eq!(read_at_path(&msg, &exp_path).unwrap(), None);
    assert_eq!(
        read_at_path(&msg, &csteps("acme.ed.EdRecord", &[10])).unwrap(),
        None
    );

    // A stored default on an IMPLICIT field is not present; EXPLICIT "" is.
    msg.try_set(imp_fd, BuffaValue::I64(0)).unwrap();
    msg.try_set(exp_fd, BuffaValue::String(String::new()))
        .unwrap();
    assert!(!dynamic_has_field(&msg, imp_fd));
    assert!(dynamic_has_field(&msg, exp_fd));
    assert_eq!(
        read_at_path(&msg, &exp_path).unwrap(),
        Some(BuffaValue::String(String::new()))
    );
    msg.try_set(imp_fd, BuffaValue::I64(1)).unwrap();
    assert!(dynamic_has_field(&msg, imp_fd));
}

#[test]
fn negative_zero_is_present_and_survives_the_wire() {
    let pool = presence_pool();
    let fbox = pool.message_by_name("acme.negzero.FloatBox").unwrap();
    let mut msg = new_msg(&pool, "acme.negzero.FloatBox");
    write_at_path(
        &mut msg,
        &csteps("acme.negzero.FloatBox", &[1]),
        BuffaValue::F32(-0.0),
    )
    .unwrap();
    write_at_path(
        &mut msg,
        &csteps("acme.negzero.FloatBox", &[2]),
        BuffaValue::F64(-0.0),
    )
    .unwrap();
    assert!(dynamic_has_field(&msg, fbox.field(1).unwrap()));
    assert!(dynamic_has_field(&msg, fbox.field(2).unwrap()));
    let wire = msg.encode_to_vec();
    assert_eq!(wire, vec![13, 0, 0, 0, 128, 17, 0, 0, 0, 0, 0, 0, 0, 128]);
    CanonicalScheme.check(&pool, fbox, &wire).unwrap();

    // +0.0 on an implicit field is the default and is cleared.
    write_at_path(
        &mut msg,
        &csteps("acme.negzero.FloatBox", &[1]),
        BuffaValue::F32(0.0),
    )
    .unwrap();
    assert!(!dynamic_has_field(&msg, fbox.field(1).unwrap()));
    assert_eq!(msg.encode_to_vec(), vec![17, 0, 0, 0, 0, 0, 0, 0, 128]);
}

#[test]
fn implicit_defaults_do_not_vivify_unset_messages() {
    let pool = presence_pool();
    let rec = pool.message_by_name("acme.ed.EdRecord").unwrap();
    let mut msg = new_msg(&pool, "acme.ed.EdRecord");
    for (fnum, val) in [
        (1u32, BuffaValue::I64(0)),
        (2, BuffaValue::String(String::new())),
        (3, BuffaValue::Bytes(Vec::new())),
        (4, BuffaValue::Bool(false)),
    ] {
        write_at_path(&mut msg, &csteps("acme.ed.EdRecord", &[9, fnum]), val).unwrap();
    }
    assert!(!msg.has(rec.field(9).unwrap()));
    assert!(msg.encode_to_vec().is_empty());

    // A non-default then a default keeps `sub = {}`.
    write_at_path(
        &mut msg,
        &csteps("acme.ed.EdRecord", &[9, 1]),
        BuffaValue::I64(7),
    )
    .unwrap();
    write_at_path(
        &mut msg,
        &csteps("acme.ed.EdRecord", &[9, 1]),
        BuffaValue::I64(0),
    )
    .unwrap();
    assert!(msg.has(rec.field(9).unwrap()));
    assert_eq!(msg.encode_to_vec(), vec![0x4a, 0x00]);

    // An invalid value under an unset message is still refused.
    let mut fresh = new_msg(&pool, "acme.ed.EdRecord");
    assert!(matches!(
        write_at_path(
            &mut fresh,
            &csteps("acme.ed.EdRecord", &[9, 1]),
            BuffaValue::String(String::new())
        ),
        Err(PathError::InvalidArgument(_))
    ));
}

fn oneof_pool(pkg: &str, editions: bool) -> Arc<DescriptorPool> {
    let imp = |fd| {
        if editions {
            with_presence(fd, FieldPresence::IMPLICIT)
        } else {
            fd
        }
    };
    let msg = |name: &str| format!(".{pkg}.{name}");
    let oneof = |name: &str| OneofDescriptorProto {
        name: Some(name.to_string()),
        ..Default::default()
    };
    let arm_a = DescriptorProto {
        name: Some("ArmA".to_string()),
        field: vec![imp(opt("label", 1, FType::TYPE_STRING))],
        ..Default::default()
    };
    let arm_b = DescriptorProto {
        name: Some("ArmB".to_string()),
        field: vec![
            imp(opt("val", 1, FType::TYPE_INT32)),
            imp(opt("other", 2, FType::TYPE_STRING)),
        ],
        ..Default::default()
    };
    let sub_msg = DescriptorProto {
        name: Some("SubMsg".to_string()),
        field: vec![imp(opt("val", 1, FType::TYPE_INT32))],
        ..Default::default()
    };
    let msg_field = |name: &str, n: i32, ty: &str, oo: Option<i32>| {
        field(
            name,
            n,
            Label::LABEL_OPTIONAL,
            FType::TYPE_MESSAGE,
            Some(&msg(ty)),
            oo,
        )
    };
    let oneof_doc = DescriptorProto {
        name: Some("OneofDoc".to_string()),
        oneof_decl: vec![oneof("choice")],
        field: vec![
            msg_field("a", 1, "ArmA", Some(0)),
            msg_field("b", 2, "ArmB", Some(0)),
        ],
        ..Default::default()
    };
    let outer_arm_b = DescriptorProto {
        name: Some("OuterArmB".to_string()),
        field: vec![msg_field("sub", 1, "SubMsg", None)],
        ..Default::default()
    };
    let outer = DescriptorProto {
        name: Some("Outer".to_string()),
        oneof_decl: vec![oneof("choice")],
        field: vec![
            msg_field("a", 1, "ArmA", Some(0)),
            msg_field("b", 2, "OuterArmB", Some(0)),
        ],
        ..Default::default()
    };
    let order_arm_b = DescriptorProto {
        name: Some("OrderArmB".to_string()),
        oneof_decl: vec![oneof("in_choice")],
        field: vec![
            field(
                "items",
                1,
                Label::LABEL_REPEATED,
                FType::TYPE_MESSAGE,
                Some(&msg("ArmA")),
                None,
            ),
            msg_field("in_a", 2, "ArmA", Some(0)),
            msg_field("in_slow", 3, "SubMsg", Some(0)),
            imp(opt("val", 4, FType::TYPE_INT32)),
        ],
        ..Default::default()
    };
    let sub_holder = DescriptorProto {
        name: Some("SubHolder".to_string()),
        oneof_decl: vec![oneof("inner")],
        field: vec![
            msg_field("a", 1, "ArmA", Some(0)),
            msg_field("b", 2, "OrderArmB", Some(0)),
        ],
        ..Default::default()
    };
    let order = DescriptorProto {
        name: Some("Order".to_string()),
        oneof_decl: vec![oneof("choice")],
        field: vec![
            msg_field("sub", 1, "SubHolder", None),
            msg_field("a", 2, "ArmA", Some(0)),
            msg_field("b", 3, "OrderArmB", Some(0)),
        ],
        ..Default::default()
    };
    let file = FileDescriptorProto {
        name: Some(format!("{}.proto", pkg.replace('.', "/"))),
        package: Some(pkg.to_string()),
        syntax: Some("proto3".to_string()),
        message_type: vec![
            arm_a,
            arm_b,
            sub_msg,
            oneof_doc,
            outer_arm_b,
            outer,
            order_arm_b,
            sub_holder,
            order,
        ],
        ..Default::default()
    };
    pool_of(vec![if editions { editions_2023(file) } else { file }])
}

#[test]
fn implicit_default_into_a_real_oneof_arm_selects_it_and_clears_the_sibling() {
    for (pkg, editions) in [("acme.oo_p3", false), ("acme.oo_ed", true)] {
        let pool = oneof_pool(pkg, editions);
        let doc_name = format!("{pkg}.OneofDoc");
        let doc = pool.message_by_name(&doc_name).unwrap();

        // 1. Active `a` then `b.val = 0`: clears `a`, selects `b = {}`, omits `val`.
        let mut m = new_msg(&pool, &doc_name);
        write_at_path(
            &mut m,
            &csteps(&doc_name, &[1, 1]),
            BuffaValue::String("hello".into()),
        )
        .unwrap();
        write_at_path(&mut m, &csteps(&doc_name, &[2, 1]), BuffaValue::I32(0)).unwrap();
        assert!(!m.has(doc.field(1).unwrap()));
        assert!(m.has(doc.field(2).unwrap()));
        assert_eq!(m.encode_to_vec(), vec![0x12, 0x00]);
        CanonicalScheme
            .check(&pool, doc, &m.encode_to_vec())
            .unwrap();

        // 2. Empty doc then `b.val = 0`: selects `b = {}`.
        let mut e = new_msg(&pool, &doc_name);
        write_at_path(&mut e, &csteps(&doc_name, &[2, 1]), BuffaValue::I32(0)).unwrap();
        assert_eq!(e.encode_to_vec(), vec![0x12, 0x00]);

        // 3. Active `b` with `other` and `val = 7`, then `val = 0`: keeps `other`, clears `val`.
        let mut k = new_msg(&pool, &doc_name);
        write_at_path(
            &mut k,
            &csteps(&doc_name, &[2, 2]),
            BuffaValue::String("keep".into()),
        )
        .unwrap();
        write_at_path(&mut k, &csteps(&doc_name, &[2, 1]), BuffaValue::I32(7)).unwrap();
        write_at_path(&mut k, &csteps(&doc_name, &[2, 1]), BuffaValue::I32(0)).unwrap();
        let BuffaValue::Message(b) = k.get(doc.field(2).unwrap()).to_owned() else {
            panic!("expected message for b");
        };
        assert_eq!(
            b.get(b.message_descriptor().field(2).unwrap()).to_owned(),
            BuffaValue::String("keep".into())
        );
        assert!(!b.has(b.message_descriptor().field(1).unwrap()));

        // 4. `Outer.b.sub.val = 0` with `a` active: selects `b = {}`, does not vivify `b.sub`.
        let outer_name = format!("{pkg}.Outer");
        let outer = pool.message_by_name(&outer_name).unwrap();
        let mut o = new_msg(&pool, &outer_name);
        write_at_path(
            &mut o,
            &csteps(&outer_name, &[1, 1]),
            BuffaValue::String("a".into()),
        )
        .unwrap();
        write_at_path(&mut o, &csteps(&outer_name, &[2, 1, 1]), BuffaValue::I32(0)).unwrap();
        assert!(!o.has(outer.field(1).unwrap()));
        let BuffaValue::Message(ob) = o.get(outer.field(2).unwrap()).to_owned() else {
            panic!("expected message for ob");
        };
        assert!(!ob.has(ob.message_descriptor().field(1).unwrap()));
        assert_eq!(o.encode_to_vec(), vec![0x12, 0x00]);

        // 5. Chained real oneofs below a plain message.
        let order_name = format!("{pkg}.Order");
        let order = pool.message_by_name(&order_name).unwrap();
        let mut d = new_msg(&pool, &order_name);
        write_at_path(&mut d, &csteps(&order_name, &[1, 2, 4]), BuffaValue::I32(0)).unwrap();
        assert_eq!(d.encode_to_vec(), vec![0x0a, 0x02, 0x12, 0x00]);
        let mut c = new_msg(&pool, &order_name);
        write_at_path(
            &mut c,
            &csteps(&order_name, &[1, 1, 1]),
            BuffaValue::String("hi".into()),
        )
        .unwrap();
        write_at_path(
            &mut c,
            &csteps(&order_name, &[1, 2, 3, 1]),
            BuffaValue::I32(0),
        )
        .unwrap();
        assert_eq!(c.encode_to_vec(), vec![0x0a, 0x04, 0x12, 0x02, 0x1a, 0x00]);

        // 6. An out-of-range index under an unset arm fails without clearing `a` or vivifying `b`.
        let mut x = new_msg(&pool, &order_name);
        write_at_path(
            &mut x,
            &csteps(&order_name, &[2, 1]),
            BuffaValue::String("keep-a".into()),
        )
        .unwrap();
        let oob = CanonicalFieldPath {
            schema_full_name: order_name.clone(),
            steps: vec![
                CanonicalStep {
                    field_number: 3,
                    subscript: None,
                    byte_range: None,
                },
                CanonicalStep {
                    field_number: 1,
                    subscript: Some(CanonicalSubscript::Index(0)),
                    byte_range: None,
                },
                CanonicalStep {
                    field_number: 1,
                    subscript: None,
                    byte_range: None,
                },
            ],
        };
        assert_eq!(
            write_at_path(&mut x, &oob, BuffaValue::String(String::new())).unwrap_err(),
            PathError::IndexOutOfRange { index: 0, len: 0 }
        );
        assert!(x.has(order.field(2).unwrap()));
        assert!(!x.has(order.field(3).unwrap()));
    }
}

// ---------------------------------------------------------------------------
// Projection
// ---------------------------------------------------------------------------

#[test]
fn projection_preserves_indices_and_skips_unset_selections() {
    let pool = acme_pool();
    let mut order = new_msg(&pool, "acme.Order");
    write_at_path(
        &mut order,
        &csteps("acme.Order", &[5]),
        BuffaValue::List(vec![line(&pool, "A"), line(&pool, "B"), line(&pool, "C")]),
    )
    .unwrap();
    write_at_path(
        &mut order,
        &resolve(&pool, "acme.Order", vec![el(4, None), el(1, None)]),
        BuffaValue::String("Oslo".into()),
    )
    .unwrap();
    write_at_path(
        &mut order,
        &csteps("acme.Order", &[1]),
        BuffaValue::String("o-1".into()),
    )
    .unwrap();

    let sku2 = resolve(
        &pool,
        "acme.Order",
        vec![el(5, Some(Subscript::Index(2))), el(1, None)],
    );
    let city = resolve(&pool, "acme.Order", vec![el(4, None), el(1, None)]);
    let projected = project_message(&order, &[sku2.clone(), city.clone()])
        .unwrap()
        .expect("something selected");
    // Index 2 keeps its position behind default placeholders for 0 and 1.
    let BuffaValue::List(lines) = get_by_name(&projected, "lines") else {
        panic!("expected list for lines");
    };
    assert_eq!(lines.len(), 3);
    let BuffaValue::Message(line0) = &lines[0] else {
        panic!("expected message");
    };
    let BuffaValue::Message(line1) = &lines[1] else {
        panic!("expected message");
    };
    assert!(line0.encode_to_vec().is_empty());
    assert!(line1.encode_to_vec().is_empty());
    assert_eq!(
        read_at_path(&projected, &sku2).unwrap(),
        Some(BuffaValue::String("C".into()))
    );
    assert_eq!(
        read_at_path(&projected, &city).unwrap(),
        Some(BuffaValue::String("Oslo".into()))
    );
    assert!(!has_by_name(&projected, "id"));

    // Selections that hit nothing project to None; other schemas are ignored.
    let unset = resolve(&pool, "acme.Order", vec![el(5, Some(Subscript::Index(9)))]);
    assert_eq!(project_message(&order, &[unset]).unwrap(), None);
    assert_eq!(
        project_message(&order, &[csteps("acme.Shipping", &[1])]).unwrap(),
        None
    );
    // The empty path selects the whole message.
    assert_eq!(
        project_message(&order, &[csteps("acme.Order", &[])]).unwrap(),
        Some(order.clone())
    );
}

#[test]
fn projection_drops_elements_whose_selected_leaf_is_unset_and_trims_placeholders() {
    let pool = acme_pool();
    let mk_line = |sku: Option<&str>, qty: Option<i32>| {
        let mut m = new_msg(&pool, "acme.OrderLine");
        if let Some(s) = sku {
            set_by_name(&mut m, "sku", BuffaValue::String(s.into()));
        }
        if let Some(q) = qty {
            set_by_name(&mut m, "qty", BuffaValue::I32(q));
        }
        BuffaValue::Message(m)
    };
    // lines: [ {sku: "A"}, {}, {qty: 30} (sku unset), {qty: 40} ]
    let mut order = new_msg(&pool, "acme.Order");
    write_at_path(
        &mut order,
        &csteps("acme.Order", &[5]),
        BuffaValue::List(vec![
            mk_line(Some("A"), None),
            mk_line(None, None),
            mk_line(None, Some(30)),
            mk_line(None, Some(40)),
        ]),
    )
    .unwrap();
    let leaf = |idx: usize, fnum: i32| {
        resolve(
            &pool,
            "acme.Order",
            vec![el(5, Some(Subscript::Index(idx))), el(fnum, None)],
        )
    };

    // lines[2].sku is unset: the element exists, but nothing is selected.
    assert_eq!(project_message(&order, &[leaf(2, 1)]).unwrap(), None);

    // lines[0].sku plus the unset lines[2].sku: the trailing placeholder is trimmed.
    let mixed = project_message(&order, &[leaf(0, 1), leaf(2, 1)])
        .unwrap()
        .expect("lines[0].sku selected");
    let BuffaValue::List(lines) = get_by_name(&mixed, "lines") else {
        panic!("expected list for lines");
    };
    assert_eq!(lines.len(), 1);
    let BuffaValue::Message(m0) = &lines[0] else {
        panic!("expected message");
    };
    assert_eq!(get_by_name(m0, "sku"), BuffaValue::String("A".into()));

    // lines[0].sku plus the set lines[2].qty: index 2 keeps its place behind a placeholder.
    let kept = project_message(&order, &[leaf(0, 1), leaf(2, 2)])
        .unwrap()
        .expect("both leaves selected");
    let BuffaValue::List(lines) = get_by_name(&kept, "lines") else {
        panic!("expected list for lines");
    };
    assert_eq!(lines.len(), 3);
    let BuffaValue::Message(m1) = &lines[1] else {
        panic!("expected message");
    };
    assert!(m1.encode_to_vec().is_empty());
    let BuffaValue::Message(m2) = &lines[2] else {
        panic!("expected message");
    };
    assert_eq!(get_by_name(m2, "qty"), BuffaValue::I32(30));
    assert!(!has_by_name(m2, "sku"));
}

#[test]
fn classify_overlap_refuses_an_unknown_schema() {
    let pool = acme_pool();
    let mut bad = resolve(&pool, "acme.Order", vec![el(1, None)]);
    bad.schema_full_name = "acme.UnknownSchema".to_string();
    assert!(matches!(
        classify_overlap(&bad, &bad, false, false, &pool),
        Err(PathError::Descriptor(_))
    ));
}

/// The Display text of each error is fixed here, so callers that format these errors into
/// their own messages can rely on it.
#[test]
fn error_display_texts_are_stable() {
    let pool = acme_pool();
    let unknown = resolve_field_path(&pool, "acme.Nope", &[el(1, None)], false).unwrap_err();
    assert_eq!(unknown, PathError::UnknownSchema("acme.Nope".into()));
    assert_eq!(unknown.to_string(), "unknown schema 'acme.Nope'");
    assert_eq!(
        PathError::InvalidArgument("x".into()).to_string(),
        "invalid argument: x"
    );
    assert_eq!(
        PathError::Unsupported("x".into()).to_string(),
        "unsupported: x"
    );
    assert_eq!(
        PathError::Descriptor("x".into()).to_string(),
        "descriptor error: x"
    );
    assert_eq!(
        PathError::IndexOutOfRange { index: 9, len: 3 }.to_string(),
        "repeated index 9 out of range for length 3"
    );

    let bad_url = strip_type_url_prefix("bad-no-slash").unwrap_err();
    assert_eq!(
        bad_url,
        AnyError::InvalidTypeUrl(
            "Any.type_url must start with 'type.googleapis.com/', got 'bad-no-slash'".into()
        )
    );
    assert_eq!(
        bad_url.to_string(),
        "invalid type url: Any.type_url must start with 'type.googleapis.com/', got 'bad-no-slash'"
    );
    assert_eq!(
        AnyError::UnknownSchema("acme.Nope".into()).to_string(),
        "unknown schema 'acme.Nope'"
    );
    assert_eq!(
        AnyError::TypeMismatch {
            expected: "a.B".into(),
            got: "c.D".into()
        }
        .to_string(),
        "expected 'a.B', got 'c.D'"
    );
    assert_eq!(
        AnyError::Decode {
            full_name: "a.B".into(),
            message: "eof".into()
        }
        .to_string(),
        "failed to decode 'a.B': eof"
    );
}

// ---------------------------------------------------------------------------
// google.protobuf.Any
// ---------------------------------------------------------------------------

#[test]
fn dynamic_and_generated_any_round_trip_and_refusals() {
    let pool = acme_pool();
    let mut ship = new_msg(&pool, "acme.Shipping");
    set_by_name(&mut ship, "city", BuffaValue::String("Seattle".into()));
    let packed = pack_dynamic_any(&ship);
    assert_eq!(packed.type_url, "type.googleapis.com/acme.Shipping");
    let unpacked = unpack_dynamic_any(&packed, &pool).unwrap();
    assert_eq!(unpacked, ship);

    let unknown = Any {
        type_url: canonical_type_url("acme.Nope"),
        ..Default::default()
    };
    assert_eq!(
        unpack_dynamic_any(&unknown, &pool).unwrap_err(),
        AnyError::UnknownSchema("acme.Nope".into())
    );
    let garbage = Any {
        type_url: canonical_type_url("acme.Shipping"),
        value: Bytes::from_static(&[0xff, 0xff, 0xff]),
        ..Default::default()
    };
    assert!(matches!(
        unpack_dynamic_any(&garbage, &pool),
        Err(AnyError::Decode { .. })
    ));

    for bad in ["", "acme.Shipping", "type.googleapis.com/"] {
        assert!(matches!(
            strip_type_url_prefix(bad),
            Err(AnyError::InvalidTypeUrl(_))
        ));
    }
    assert_eq!(
        strip_type_url_prefix("type.googleapis.com/a.B").unwrap(),
        "a.B"
    );

    let d = Duration {
        seconds: 5,
        nanos: 7,
        ..Default::default()
    };
    let packed_d = pack_message_any(&d);
    assert_eq!(
        packed_d.type_url,
        "type.googleapis.com/google.protobuf.Duration"
    );
    assert_eq!(unpack_message_any::<Duration>(&packed_d).unwrap(), d);
    assert_eq!(
        unpack_message_any::<Duration>(&packed).unwrap_err(),
        AnyError::TypeMismatch {
            expected: "google.protobuf.Duration".into(),
            got: "acme.Shipping".into(),
        }
    );
}

// ---------------------------------------------------------------------------
// Numbered text form, with wildcards and ranges
// ---------------------------------------------------------------------------

#[test]
fn text_form_parses_and_prints_wildcards_and_ranges() {
    let pool = acme_pool();
    let range = |start, end, inclusive| {
        CanonicalSubscript::Range(IndexRange {
            start,
            end,
            inclusive,
        })
    };
    let cases = [
        ("acme.Order#5[*]", CanonicalSubscript::Wildcard),
        ("acme.Order#5[2..5]", range(Some(2), Some(5), false)),
        ("acme.Order#5[2..=4]", range(Some(2), Some(4), true)),
        ("acme.Order#5[-10..]", range(Some(-10), None, false)),
        ("acme.Order#5[..3]", range(None, Some(3), false)),
        ("acme.Order#5[..]", range(None, None, false)),
        ("acme.Order#10[*]", CanonicalSubscript::Wildcard),
        ("acme.Order#6[*]", CanonicalSubscript::Wildcard),
        ("acme.Order#5[2]", CanonicalSubscript::Index(2)),
        (
            r#"acme.Order#6["k"]"#,
            CanonicalSubscript::MapKey(CanonicalMapKey(MapKey::String("k".into()))),
        ),
    ];
    for (text, sub) in cases {
        let (root, path) = parse_field_path(&pool, text).unwrap_or_else(|e| panic!("{text}: {e}"));
        assert_eq!(root.full_name(), "acme.Order");
        assert_eq!(path.steps.len(), 1, "{text}");
        assert_eq!(path.steps[0].subscript.as_ref(), Some(&sub), "{text}");
        assert_eq!(path.to_string(), text, "{text}: prints back");
    }

    // Descending through a wildcard or range into the element message.
    for text in [
        "acme.Order#5[*]#1",
        "acme.Order#5[-10..]#2",
        "acme.Order#4#1",
    ] {
        let (_, path) = parse_field_path(&pool, text).unwrap_or_else(|e| panic!("{text}: {e}"));
        assert_eq!(path.to_string(), text);
    }
    // A bare schema is the whole message.
    let (_, whole) = parse_field_path(&pool, "acme.Order").unwrap();
    assert!(whole.steps.is_empty());
}

#[test]
fn text_form_map_keys_print_and_parse_by_key_kind() {
    let pool = acme_pool();
    for text in [
        "acme.AllKeyMaps#1[true]",
        "acme.AllKeyMaps#2[-7]",
        "acme.AllKeyMaps#3[1000000000000]",
        "acme.AllKeyMaps#4[42u]",
        "acme.AllKeyMaps#5[18446744073709551615u]",
        r#"acme.AllKeyMaps#6["a \"quoted\" ] key\n"]"#,
        // ".." and "..=" inside a string key are part of the key, not a range.
        r#"acme.AllKeyMaps#6["a..b"]"#,
        r#"acme.AllKeyMaps#6["..="]"#,
        r#"acme.AllKeyMaps#6[".."]"#,
        "acme.AllKeyMaps#6[*]",
    ] {
        let (_, path) = parse_field_path(&pool, text).unwrap_or_else(|e| panic!("{text}: {e}"));
        assert_eq!(path.to_string(), text);
    }
    // An unsigned key is accepted without its `u` suffix too.
    let (_, path) = parse_field_path(&pool, "acme.AllKeyMaps#4[42]").unwrap();
    assert_eq!(path.to_string(), "acme.AllKeyMaps#4[42u]");
}

#[test]
fn text_form_refuses_wildcards_and_ranges_where_they_do_not_apply() {
    let pool = acme_pool();
    for text in [
        // A wildcard or range on a singular field.
        "acme.Order#2[*]",
        "acme.Order#4[*]",
        "acme.Order#2[1..]",
        // A range on a map.
        "acme.Order#6[1..2]",
        // Malformed text.
        "acme.Order#5[*",
        "acme.Order#5[x]",
        "acme.Order#5[1..y]",
        // A quoted key on a list.
        r#"acme.Order#5["1..2"]"#,
        "#5",
    ] {
        assert!(
            matches!(
                parse_field_path(&pool, text),
                Err(PathError::InvalidArgument(_))
            ),
            "{text}: {:?}",
            parse_field_path(&pool, text)
        );
    }
    assert_eq!(
        parse_field_path(&pool, "acme.Nope#1").unwrap_err(),
        PathError::UnknownSchema("acme.Nope".into())
    );
    // Without '#', the whole text is the schema name.
    assert_eq!(
        parse_field_path(&pool, "acme.Order5").unwrap_err(),
        PathError::UnknownSchema("acme.Order5".into())
    );
}

#[test]
fn resolution_takes_wildcards_and_ranges_from_path_elements() {
    let pool = acme_pool();
    let range = IndexRange {
        start: Some(-10),
        end: None,
        inclusive: false,
    };
    let path = resolve(
        &pool,
        "acme.Order",
        vec![el(5, Some(Subscript::Range(range))), el(1, None)],
    );
    assert_eq!(
        path.steps[0].subscript,
        Some(CanonicalSubscript::Range(range))
    );
    assert_eq!(
        path.first_inexact(),
        Some((5, protoarc_rule::SubscriptKind::Range))
    );
    // The structural form carries both kinds unchanged.
    let structural = path.to_structural().unwrap();
    assert_eq!(structural.steps()[0], PathStep::range(5, range));
    let elements = PathElement::from_structural(&structural).unwrap();
    assert_eq!(
        resolve_field_path(&pool, "acme.Order", &elements, false)
            .unwrap()
            .1,
        path
    );
}

#[test]
fn reads_writes_removals_projection_and_overlap_refuse_inexact_paths() {
    use protoarc_rule::SubscriptKind;
    let pool = acme_pool();
    let mut order = new_msg(&pool, "acme.Order");
    write_at_path(
        &mut order,
        &csteps("acme.Order", &[10]),
        BuffaValue::List(vec![BuffaValue::String("a".into())]),
    )
    .unwrap();
    for (text, field, kind) in [
        ("acme.Order#10[*]", 10, SubscriptKind::Wildcard),
        ("acme.Order#10[0..1]", 10, SubscriptKind::Range),
        ("acme.Order#6[*]", 6, SubscriptKind::Wildcard),
        ("acme.Order#5[*]#1", 5, SubscriptKind::Wildcard),
    ] {
        let (_, path) = parse_field_path(&pool, text).unwrap();
        let refused = PathError::InexactSubscript {
            field_number: field,
            kind,
        };
        assert_eq!(read_at_path(&order, &path).unwrap_err(), refused, "{text}");
        assert_eq!(read_for_expr(&order, &path).unwrap_err(), refused, "{text}");
        let mut m = order.clone();
        assert_eq!(
            write_at_path(&mut m, &path, BuffaValue::String("x".into())).unwrap_err(),
            refused,
            "{text}"
        );
        assert_eq!(
            remove_at_path(&mut m, &path).unwrap_err(),
            refused,
            "{text}"
        );
        assert_eq!(m, order, "{text}: nothing changed");
        assert_eq!(
            project_message(&order, std::slice::from_ref(&path)).unwrap_err(),
            refused,
            "{text}"
        );
        let plain = csteps("acme.Order", &[field]);
        assert_eq!(
            classify_overlap(&path, &plain, false, false, &pool).unwrap_err(),
            refused,
            "{text}"
        );
        assert_eq!(
            classify_overlap(&plain, &path, false, false, &pool).unwrap_err(),
            refused,
            "{text}"
        );
    }
}

#[test]
fn buffa_tree_get_and_fork_refuse_inexact_paths() {
    use protoarc_rule::SubscriptKind;
    use protoarc_tree::{
        FieldDiff, FieldEdit, FieldValue, ProtoTree, TreeDesc, provisional_chunk_config,
    };
    use protoarc_wire::{BuffaBackendError, BuffaTree, ProtoSchema};
    let pool = acme_pool();
    let order_idx = pool.message_index("acme.Order").unwrap();
    let tree = BuffaTree::new(
        &ProtoSchema::new(Arc::clone(&pool), order_idx),
        TreeDesc::sha256(RedactionMode::None, provisional_chunk_config()),
    );
    let range = IndexRange {
        start: Some(-10),
        end: None,
        inclusive: false,
    };
    for (path, field, kind) in [
        (
            StructuralFieldPath::new(vec![PathStep::wildcard(10)]),
            10,
            SubscriptKind::Wildcard,
        ),
        (
            StructuralFieldPath::new(vec![PathStep::range(10, range)]),
            10,
            SubscriptKind::Range,
        ),
        (
            StructuralFieldPath::new(vec![PathStep::wildcard(5), PathStep::field(1)]),
            5,
            SubscriptKind::Wildcard,
        ),
    ] {
        let refused = |e: BuffaBackendError| {
            matches!(e, BuffaBackendError::InexactSubscript { field_number, kind: k }
                if field_number == field && k == kind)
        };
        assert!(refused(tree.get(&path).err().unwrap()), "get {path:?}");
        let set = FieldDiff::new(vec![FieldEdit::set(path.clone(), FieldValue::string("x"))]);
        assert!(refused(tree.fork(&set).err().unwrap()), "fork set {path:?}");
        let remove = FieldDiff::new(vec![FieldEdit::remove(path.clone())]);
        assert!(
            refused(tree.fork(&remove).err().unwrap()),
            "fork remove {path:?}"
        );
    }
}
