//! Descriptor-guided field paths and `google.protobuf.Any` packing over `DynamicMessage`.
//!
//! Ported from the qune core `path`/`wire` tests: resolution checks, typed map keys,
//! overlap classification, edition-aware presence, exact-bit `-0.0`, implicit-default
//! writes through unset messages and real oneofs, removals, projection, and Any packing.

use buffa_descriptor::generated::descriptor::feature_set::FieldPresence;
use buffa_descriptor::generated::descriptor::field_descriptor_proto::{Label, Type as FType};
use buffa_descriptor::generated::descriptor::{
    DescriptorProto, Edition, EnumDescriptorProto, EnumValueDescriptorProto, FeatureSet,
    FieldDescriptorProto, FieldOptions, FileDescriptorProto, FileDescriptorSet, FileOptions,
    MessageOptions, OneofDescriptorProto,
};
use buffa_reflect::{DescriptorPool, DynamicMessage, MapKey, Value as BuffaValue};
use buffa_types::google::protobuf::{Any, Duration};
use bytes::Bytes;
use protoarc_rule::{FieldPath as StructuralFieldPath, PathStep};
use protoarc_wire::any::{
    AnyError, canonical_type_url, pack_dynamic_any, pack_message_any, strip_type_url_prefix,
    unpack_dynamic_any, unpack_message_any,
};
use protoarc_wire::descriptor_path::{
    CanonicalFieldPath, CanonicalMapKey, CanonicalStep, CanonicalSubscript, ElementSubscript,
    OverlapKind, PathElement, PathError, classify_overlap, dynamic_has_field,
    field_supports_presence, is_terminal_list_index, path_covers_as_ancestor, project_message,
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

fn pool_of(files: Vec<FileDescriptorProto>) -> DescriptorPool {
    DescriptorPool::from_file_descriptor_set(FileDescriptorSet {
        file: files,
        ..Default::default()
    })
    .expect("test descriptor pool")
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

/// Package `acme`, mirroring the qune core test schema:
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
fn acme_pool() -> DescriptorPool {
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

fn el(fnum: i32, sub: Option<ElementSubscript>) -> PathElement {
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
            })
            .collect(),
    }
}

fn line(pool: &DescriptorPool, sku: &str) -> BuffaValue {
    let mut m = DynamicMessage::new(pool.get_message_by_name("acme.OrderLine").unwrap());
    m.try_set_field_by_name("sku", BuffaValue::String(sku.into()))
        .unwrap();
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
        vec![el(4, Some(ElementSubscript::Index(0)))],
        vec![el(5, Some(ElementSubscript::StringKey("x".into())))],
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
        ..PathElement::subscripted(6, ElementSubscript::StringKey("k".into()))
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
    let mut msg = DynamicMessage::new(pool.get_message_by_name("acme.AllKeyMaps").unwrap());
    let cases = [
        (
            1,
            ElementSubscript::BoolKey(true),
            MapKey::Bool(true),
            "yes",
        ),
        (2, ElementSubscript::IntKey(-7), MapKey::I32(-7), "i32"),
        (
            3,
            ElementSubscript::IntKey(1_000_000_000_000),
            MapKey::I64(1_000_000_000_000),
            "i64",
        ),
        (4, ElementSubscript::UintKey(42), MapKey::U32(42), "u32"),
        (
            5,
            ElementSubscript::UintKey(u64::MAX),
            MapKey::U64(u64::MAX),
            "u64",
        ),
        (
            6,
            ElementSubscript::StringKey("k".into()),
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
        vec![el(1, Some(ElementSubscript::BoolKey(false)))],
    );
    assert_eq!(read_at_path(&msg, &absent).unwrap(), None);

    // Wrong key variant, i32 and u32 overflow.
    for elems in [
        vec![el(1, Some(ElementSubscript::StringKey("bad".into())))],
        vec![el(
            2,
            Some(ElementSubscript::IntKey(i64::from(i32::MAX) + 1)),
        )],
        vec![el(
            4,
            Some(ElementSubscript::UintKey(u64::from(u32::MAX) + 1)),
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
        vec![el(2, Some(ElementSubscript::IntKey(-7)))],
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
        vec![el(5, Some(ElementSubscript::Index(3))), el(1, None)],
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

    let key_kind = pool
        .get_message_by_name("acme.AllKeyMaps.U32MapEntry")
        .unwrap()
        .get_field_by_number(1)
        .unwrap()
        .kind();
    assert_eq!(
        CanonicalMapKey::from_structural(&protoarc_rule::MapKey::Uint(9), &key_kind).unwrap(),
        CanonicalMapKey(MapKey::U32(9))
    );
    assert!(matches!(
        CanonicalMapKey::from_structural(
            &protoarc_rule::MapKey::Uint(u64::from(u32::MAX) + 1),
            &key_kind
        ),
        Err(PathError::InvalidArgument(_))
    ));
    assert!(matches!(
        CanonicalMapKey::from_structural(&protoarc_rule::MapKey::Bool(true), &key_kind),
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
    let p_line0 = p(vec![el(5, Some(ElementSubscript::Index(0)))]);
    let p_line2 = p(vec![el(5, Some(ElementSubscript::Index(2))), el(1, None)]);
    let p_count_a = p(vec![el(6, Some(ElementSubscript::StringKey("a".into())))]);
    let p_count_b = p(vec![el(6, Some(ElementSubscript::StringKey("b".into())))]);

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
    let mut order = DynamicMessage::new(pool.get_message_by_name("acme.Order").unwrap());
    let city = resolve(&pool, "acme.Order", vec![el(4, None), el(1, None)]);
    assert_eq!(read_at_path(&order, &city).unwrap(), None);
    write_at_path(&mut order, &city, BuffaValue::String("Portland".into())).unwrap();
    assert_eq!(
        read_at_path(&order, &city).unwrap(),
        Some(BuffaValue::String("Portland".into()))
    );
    // read_for_expr on an unset nested message reads the default without vivifying.
    let zip = resolve(&pool, "acme.Order", vec![el(4, None), el(2, None)]);
    let fresh = DynamicMessage::new(pool.get_message_by_name("acme.Order").unwrap());
    let (val, _kind, is_list, map_entry) = read_for_expr(&fresh, &zip).unwrap();
    assert_eq!(val, BuffaValue::String(String::new()));
    assert!(!is_list && map_entry.is_none());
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
    let mut order = DynamicMessage::new(pool.get_message_by_name("acme.Order").unwrap());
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
        vec![el(5, Some(ElementSubscript::Index(5))), el(1, None)],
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
            &resolve(
                &pool,
                "acme.Order",
                vec![el(5, Some(ElementSubscript::Index(2)))]
            )
        )
        .unwrap_err(),
        PathError::IndexOutOfRange { index: 2, len: 2 }
    );

    let sku1 = resolve(
        &pool,
        "acme.Order",
        vec![el(5, Some(ElementSubscript::Index(1))), el(1, None)],
    );
    write_at_path(&mut order, &sku1, BuffaValue::String("B2".into())).unwrap();
    remove_at_path(
        &mut order,
        &resolve(
            &pool,
            "acme.Order",
            vec![el(5, Some(ElementSubscript::Index(0)))],
        ),
    )
    .unwrap();
    let sku0 = resolve(
        &pool,
        "acme.Order",
        vec![el(5, Some(ElementSubscript::Index(0))), el(1, None)],
    );
    assert_eq!(
        read_at_path(&order, &sku0).unwrap(),
        Some(BuffaValue::String("B2".into()))
    );

    // Writing into a missing element of an empty list reports len 0.
    let mut empty = DynamicMessage::new(pool.get_message_by_name("acme.Order").unwrap());
    assert_eq!(
        write_at_path(&mut empty, &sku0, BuffaValue::String("x".into())).unwrap_err(),
        PathError::IndexOutOfRange { index: 0, len: 0 }
    );
}

#[test]
fn oneof_exclusivity_and_sibling_preserved_on_remove() {
    let pool = acme_pool();
    let mut order = DynamicMessage::new(pool.get_message_by_name("acme.Order").unwrap());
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
        vec![el(6, Some(ElementSubscript::StringKey("a".into())))],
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
    let root = pool.get_message_by_name("acme.Order").unwrap();
    let (fd, entry, _) = terminal_field_shape(&root, &csteps("acme.Order", &[6])).unwrap();
    assert!(fd.is_map());
    assert_eq!(entry.unwrap().full_name(), "acme.Order.CountsEntry");
    let keyed = resolve(
        &pool,
        "acme.Order",
        vec![el(6, Some(ElementSubscript::StringKey("a".into())))],
    );
    let (_, entry, kind) = terminal_field_shape(&root, &keyed).unwrap();
    assert!(entry.is_none());
    assert!(matches!(kind, buffa_reflect::Kind::Int32));
    assert!(matches!(
        terminal_field_shape(&root, &csteps("acme.Order", &[])),
        Err(PathError::InvalidArgument(_))
    ));
}

// ---------------------------------------------------------------------------
// Presence, -0.0, and implicit defaults
// ---------------------------------------------------------------------------

fn presence_pool() -> DescriptorPool {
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
    let rec = pool.get_message_by_name("acme.ed.EdRecord").unwrap();
    let imp_fd = rec.get_field_by_number(1).unwrap();
    let exp_fd = rec.get_field_by_number(2).unwrap();
    let sub_fd = rec.get_field_by_number(9).unwrap();
    let items_fd = rec.get_field_by_number(10).unwrap();
    assert!(!field_supports_presence(&imp_fd));
    assert!(field_supports_presence(&exp_fd));
    assert!(field_supports_presence(&sub_fd));
    assert!(!field_supports_presence(&items_fd));
    // A field with no feature of its own inherits the file default (EXPLICIT).
    let sub = pool.get_message_by_name("acme.ed.EdSub").unwrap();
    assert!(field_supports_presence(
        &sub.get_field_by_number(5).unwrap()
    ));

    let mut msg = DynamicMessage::new(rec);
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
    msg.try_set_field(&imp_fd, BuffaValue::I64(0)).unwrap();
    msg.try_set_field(&exp_fd, BuffaValue::String(String::new()))
        .unwrap();
    assert!(!dynamic_has_field(&msg, &imp_fd));
    assert!(dynamic_has_field(&msg, &exp_fd));
    assert_eq!(
        read_at_path(&msg, &exp_path).unwrap(),
        Some(BuffaValue::String(String::new()))
    );
    msg.try_set_field(&imp_fd, BuffaValue::I64(1)).unwrap();
    assert!(dynamic_has_field(&msg, &imp_fd));
}

#[test]
fn negative_zero_is_present_and_survives_the_wire() {
    let pool = presence_pool();
    let fbox = pool.get_message_by_name("acme.negzero.FloatBox").unwrap();
    let mut msg = DynamicMessage::new(fbox.clone());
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
    assert!(dynamic_has_field(
        &msg,
        &fbox.get_field_by_number(1).unwrap()
    ));
    assert!(dynamic_has_field(
        &msg,
        &fbox.get_field_by_number(2).unwrap()
    ));
    let wire = msg.encode_to_vec();
    assert_eq!(wire, vec![13, 0, 0, 0, 128, 17, 0, 0, 0, 0, 0, 0, 0, 128]);
    CanonicalScheme.check(&fbox, &wire).unwrap();

    // +0.0 on an implicit field is the default and is cleared.
    write_at_path(
        &mut msg,
        &csteps("acme.negzero.FloatBox", &[1]),
        BuffaValue::F32(0.0),
    )
    .unwrap();
    assert!(!dynamic_has_field(
        &msg,
        &fbox.get_field_by_number(1).unwrap()
    ));
    assert_eq!(msg.encode_to_vec(), vec![17, 0, 0, 0, 0, 0, 0, 0, 128]);
}

#[test]
fn implicit_defaults_do_not_vivify_unset_messages() {
    let pool = presence_pool();
    let rec = pool.get_message_by_name("acme.ed.EdRecord").unwrap();
    let mut msg = DynamicMessage::new(rec.clone());
    for (fnum, val) in [
        (1u32, BuffaValue::I64(0)),
        (2, BuffaValue::String(String::new())),
        (3, BuffaValue::Bytes(Bytes::new())),
        (4, BuffaValue::Bool(false)),
    ] {
        write_at_path(&mut msg, &csteps("acme.ed.EdRecord", &[9, fnum]), val).unwrap();
    }
    assert!(!msg.has_field(&rec.get_field_by_number(9).unwrap()));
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
    assert!(msg.has_field(&rec.get_field_by_number(9).unwrap()));
    assert_eq!(msg.encode_to_vec(), vec![0x4a, 0x00]);

    // An invalid value under an unset message is still refused.
    let mut fresh = DynamicMessage::new(rec);
    assert!(matches!(
        write_at_path(
            &mut fresh,
            &csteps("acme.ed.EdRecord", &[9, 1]),
            BuffaValue::String(String::new())
        ),
        Err(PathError::InvalidArgument(_))
    ));
}

fn oneof_pool(pkg: &str, editions: bool) -> DescriptorPool {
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
        let doc = pool.get_message_by_name(&doc_name).unwrap();

        // 1. Active `a` then `b.val = 0`: clears `a`, selects `b = {}`, omits `val`.
        let mut m = DynamicMessage::new(doc.clone());
        write_at_path(
            &mut m,
            &csteps(&doc_name, &[1, 1]),
            BuffaValue::String("hello".into()),
        )
        .unwrap();
        write_at_path(&mut m, &csteps(&doc_name, &[2, 1]), BuffaValue::I32(0)).unwrap();
        assert!(!m.has_field(&doc.get_field_by_number(1).unwrap()));
        assert!(m.has_field(&doc.get_field_by_number(2).unwrap()));
        assert_eq!(m.encode_to_vec(), vec![0x12, 0x00]);
        CanonicalScheme.check(&doc, &m.encode_to_vec()).unwrap();

        // 2. Empty doc then `b.val = 0`: selects `b = {}`.
        let mut e = DynamicMessage::new(doc.clone());
        write_at_path(&mut e, &csteps(&doc_name, &[2, 1]), BuffaValue::I32(0)).unwrap();
        assert_eq!(e.encode_to_vec(), vec![0x12, 0x00]);

        // 3. Active `b` with `other` and `val = 7`, then `val = 0`: keeps `other`, clears `val`.
        let mut k = DynamicMessage::new(doc.clone());
        write_at_path(
            &mut k,
            &csteps(&doc_name, &[2, 2]),
            BuffaValue::String("keep".into()),
        )
        .unwrap();
        write_at_path(&mut k, &csteps(&doc_name, &[2, 1]), BuffaValue::I32(7)).unwrap();
        write_at_path(&mut k, &csteps(&doc_name, &[2, 1]), BuffaValue::I32(0)).unwrap();
        let b = k
            .get_field(&doc.get_field_by_number(2).unwrap())
            .as_message()
            .unwrap()
            .clone();
        assert_eq!(
            b.get_field(&b.descriptor().get_field_by_number(2).unwrap())
                .as_str(),
            Some("keep")
        );
        assert!(!b.has_field(&b.descriptor().get_field_by_number(1).unwrap()));

        // 4. `Outer.b.sub.val = 0` with `a` active: selects `b = {}`, does not vivify `b.sub`.
        let outer_name = format!("{pkg}.Outer");
        let outer = pool.get_message_by_name(&outer_name).unwrap();
        let mut o = DynamicMessage::new(outer.clone());
        write_at_path(
            &mut o,
            &csteps(&outer_name, &[1, 1]),
            BuffaValue::String("a".into()),
        )
        .unwrap();
        write_at_path(&mut o, &csteps(&outer_name, &[2, 1, 1]), BuffaValue::I32(0)).unwrap();
        assert!(!o.has_field(&outer.get_field_by_number(1).unwrap()));
        let ob = o
            .get_field(&outer.get_field_by_number(2).unwrap())
            .as_message()
            .unwrap()
            .clone();
        assert!(!ob.has_field(&ob.descriptor().get_field_by_number(1).unwrap()));
        assert_eq!(o.encode_to_vec(), vec![0x12, 0x00]);

        // 5. Chained real oneofs below a plain message.
        let order_name = format!("{pkg}.Order");
        let order = pool.get_message_by_name(&order_name).unwrap();
        let mut d = DynamicMessage::new(order.clone());
        write_at_path(&mut d, &csteps(&order_name, &[1, 2, 4]), BuffaValue::I32(0)).unwrap();
        assert_eq!(d.encode_to_vec(), vec![0x0a, 0x02, 0x12, 0x00]);
        let mut c = DynamicMessage::new(order.clone());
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
        let mut x = DynamicMessage::new(order.clone());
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
                },
                CanonicalStep {
                    field_number: 1,
                    subscript: Some(CanonicalSubscript::Index(0)),
                },
                CanonicalStep {
                    field_number: 1,
                    subscript: None,
                },
            ],
        };
        assert_eq!(
            write_at_path(&mut x, &oob, BuffaValue::String(String::new())).unwrap_err(),
            PathError::IndexOutOfRange { index: 0, len: 0 }
        );
        assert!(x.has_field(&order.get_field_by_number(2).unwrap()));
        assert!(!x.has_field(&order.get_field_by_number(3).unwrap()));
    }
}

// ---------------------------------------------------------------------------
// Projection
// ---------------------------------------------------------------------------

#[test]
fn projection_preserves_indices_and_skips_unset_selections() {
    let pool = acme_pool();
    let mut order = DynamicMessage::new(pool.get_message_by_name("acme.Order").unwrap());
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
        vec![el(5, Some(ElementSubscript::Index(2))), el(1, None)],
    );
    let city = resolve(&pool, "acme.Order", vec![el(4, None), el(1, None)]);
    let projected = project_message(&order, &[sku2.clone(), city.clone()])
        .unwrap()
        .expect("something selected");
    // Index 2 keeps its position behind default placeholders for 0 and 1.
    let lines = projected.get_field_by_name("lines").unwrap();
    let lines = lines.as_list().unwrap();
    assert_eq!(lines.len(), 3);
    assert!(lines[0].as_message().unwrap().is_empty());
    assert!(lines[1].as_message().unwrap().is_empty());
    assert_eq!(
        read_at_path(&projected, &sku2).unwrap(),
        Some(BuffaValue::String("C".into()))
    );
    assert_eq!(
        read_at_path(&projected, &city).unwrap(),
        Some(BuffaValue::String("Oslo".into()))
    );
    assert!(!projected.has_field_by_name("id"));

    // Selections that hit nothing project to None; other schemas are ignored.
    let unset = resolve(
        &pool,
        "acme.Order",
        vec![el(5, Some(ElementSubscript::Index(9)))],
    );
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
    let line_desc = pool.get_message_by_name("acme.OrderLine").unwrap();
    let mk_line = |sku: Option<&str>, qty: Option<i32>| {
        let mut m = DynamicMessage::new(line_desc.clone());
        if let Some(s) = sku {
            m.try_set_field_by_name("sku", BuffaValue::String(s.into()))
                .unwrap();
        }
        if let Some(q) = qty {
            m.try_set_field_by_name("qty", BuffaValue::I32(q)).unwrap();
        }
        BuffaValue::Message(m)
    };
    // lines: [ {sku: "A"}, {}, {qty: 30} (sku unset), {qty: 40} ]
    let mut order = DynamicMessage::new(pool.get_message_by_name("acme.Order").unwrap());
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
    let leaf = |idx: u64, fnum: i32| {
        resolve(
            &pool,
            "acme.Order",
            vec![el(5, Some(ElementSubscript::Index(idx))), el(fnum, None)],
        )
    };

    // lines[2].sku is unset: the element exists, but nothing is selected.
    assert_eq!(project_message(&order, &[leaf(2, 1)]).unwrap(), None);

    // lines[0].sku plus the unset lines[2].sku: the trailing placeholder is trimmed.
    let mixed = project_message(&order, &[leaf(0, 1), leaf(2, 1)])
        .unwrap()
        .expect("lines[0].sku selected");
    let lines = mixed.get_field_by_name("lines").unwrap();
    let lines = lines.as_list().unwrap();
    assert_eq!(lines.len(), 1);
    assert_eq!(
        lines[0]
            .as_message()
            .unwrap()
            .get_field_by_name("sku")
            .unwrap()
            .as_str(),
        Some("A")
    );

    // lines[0].sku plus the set lines[2].qty: index 2 keeps its place behind a placeholder.
    let kept = project_message(&order, &[leaf(0, 1), leaf(2, 2)])
        .unwrap()
        .expect("both leaves selected");
    let lines = kept.get_field_by_name("lines").unwrap();
    let lines = lines.as_list().unwrap();
    assert_eq!(lines.len(), 3);
    assert!(lines[1].as_message().unwrap().is_empty());
    assert_eq!(
        lines[2]
            .as_message()
            .unwrap()
            .get_field_by_name("qty")
            .unwrap()
            .as_i32(),
        Some(30)
    );
    assert!(!lines[2].as_message().unwrap().has_field_by_name("sku"));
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
    let mut ship = DynamicMessage::new(pool.get_message_by_name("acme.Shipping").unwrap());
    ship.try_set_field_by_name("city", BuffaValue::String("Seattle".into()))
        .unwrap();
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
