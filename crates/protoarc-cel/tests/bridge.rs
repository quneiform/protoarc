//! CEL bridge over `buffa-descriptor` reflection pools.
//!
//! Ported from the qune core CEL tests: compile, `CheckedExpr` round trip and evaluation,
//! leading-dot type names, message construction with `null` fields, the nine wrapper types
//! and `NullValue`, integer narrowing, enum typing, `ObjectValue` typing, and value
//! conversion by `FieldKind` for lists and maps.

use std::sync::Arc;

use buffa::Message;
use buffa_descriptor::generated::descriptor::field_descriptor_proto::{Label, Type as FType};
use buffa_descriptor::generated::descriptor::{
    DescriptorProto, EnumDescriptorProto, EnumValueDescriptorProto, FieldDescriptorProto,
    FileDescriptorProto, FileDescriptorSet, MessageOptions,
};
use buffa_descriptor::{
    DescriptorPool, DynamicMessage, FieldKind, MapKey, MapValue, ReflectMessage, ReflectMessageMut,
    ScalarType, SingularKind, Value as BuffaValue,
};
use bytes::Bytes;
use protoarc_cel::cel_core::{self, CelType, Env, Value as CelValue};
use protoarc_cel::expr as cel_pb;
use protoarc_cel::{
    BuffaFieldShape, BuffaMessageValue, BuffaProtoRegistry, CEL_EXPR_FDS, CelError,
    ast_to_checked_expr, buffa_value_with_kind_to_cel, cel_to_buffa_value, checked_expr_to_ast,
    decode_value_at_path, eval_checked_expr, eval_checked_expr_detailed, proto_value_to_buffa,
};
use protoarc_wire::any::pack_dynamic_any;
use protoarc_wire::descriptor_path::{
    CanonicalFieldPath, CanonicalStep, CanonicalSubscript, PathElement, PathError, Subscript,
    resolve_field_path,
};

fn field(
    name: &str,
    number: i32,
    label: Label,
    ftype: FType,
    type_name: Option<&str>,
) -> FieldDescriptorProto {
    FieldDescriptorProto {
        name: Some(name.to_string()),
        number: Some(number),
        label: Some(label),
        r#type: Some(ftype),
        type_name: type_name.map(str::to_string),
        json_name: Some(name.to_string()),
        ..Default::default()
    }
}

fn opt(name: &str, number: i32, ftype: FType) -> FieldDescriptorProto {
    field(name, number, Label::LABEL_OPTIONAL, ftype, None)
}

fn opt_msg(name: &str, number: i32, type_name: &str) -> FieldDescriptorProto {
    field(
        name,
        number,
        Label::LABEL_OPTIONAL,
        FType::TYPE_MESSAGE,
        Some(type_name),
    )
}

/// `cel.expr` and its imported well-known types, plus the test files.
fn pool_with(files: Vec<FileDescriptorProto>) -> Arc<DescriptorPool> {
    let mut fds = FileDescriptorSet::decode_from_slice(CEL_EXPR_FDS).expect("CEL_EXPR_FDS");
    fds.file.extend(files);
    Arc::new(DescriptorPool::new(fds).expect("test descriptor pool"))
}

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
            ),
            opt_msg("shipping", 4, ".acme.Shipping"),
            field(
                "lines",
                5,
                Label::LABEL_REPEATED,
                FType::TYPE_MESSAGE,
                Some(".acme.OrderLine"),
            ),
            field(
                "counts",
                6,
                Label::LABEL_REPEATED,
                FType::TYPE_MESSAGE,
                Some(".acme.Order.CountsEntry"),
            ),
            opt_msg("payload", 7, ".google.protobuf.Any"),
        ],
        nested_type: vec![DescriptorProto {
            name: Some("CountsEntry".to_string()),
            field: vec![
                opt("key", 1, FType::TYPE_STRING),
                opt("value", 2, FType::TYPE_INT32),
            ],
            options: Some(MessageOptions {
                map_entry: Some(true),
                ..Default::default()
            })
            .into(),
            ..Default::default()
        }],
        ..Default::default()
    };
    let wkt_holders = DescriptorProto {
        name: Some("WktHolders".to_string()),
        field: vec![
            opt_msg("b", 1, ".google.protobuf.BoolValue"),
            opt_msg("i32", 2, ".google.protobuf.Int32Value"),
            opt_msg("i64", 3, ".google.protobuf.Int64Value"),
            opt_msg("u32", 4, ".google.protobuf.UInt32Value"),
            opt_msg("u64", 5, ".google.protobuf.UInt64Value"),
            opt_msg("f32", 6, ".google.protobuf.FloatValue"),
            opt_msg("f64", 7, ".google.protobuf.DoubleValue"),
            opt_msg("str_v", 8, ".google.protobuf.StringValue"),
            opt_msg("bytes_v", 9, ".google.protobuf.BytesValue"),
            field(
                "null_v",
                10,
                Label::LABEL_OPTIONAL,
                FType::TYPE_ENUM,
                Some(".google.protobuf.NullValue"),
            ),
            opt_msg("ts", 11, ".google.protobuf.Timestamp"),
            opt_msg("dur", 12, ".google.protobuf.Duration"),
        ],
        ..Default::default()
    };
    pool_with(vec![
        FileDescriptorProto {
            name: Some("acme/order.proto".to_string()),
            package: Some("acme".to_string()),
            syntax: Some("proto3".to_string()),
            dependency: vec![
                "google/protobuf/any.proto".to_string(),
                "google/protobuf/wrappers.proto".to_string(),
                "google/protobuf/struct.proto".to_string(),
                "google/protobuf/timestamp.proto".to_string(),
                "google/protobuf/duration.proto".to_string(),
            ],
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
                    field: vec![opt("city", 1, FType::TYPE_STRING)],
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
                wkt_holders,
            ],
            ..Default::default()
        },
        FileDescriptorProto {
            name: Some("root_shipping.proto".to_string()),
            syntax: Some("proto3".to_string()),
            message_type: vec![DescriptorProto {
                name: Some("RootShipping".to_string()),
                field: vec![opt("city", 1, FType::TYPE_STRING)],
                ..Default::default()
            }],
            ..Default::default()
        },
    ])
}

fn env(pool: &Arc<DescriptorPool>) -> Env {
    Env::with_standard_library()
        .with_all_extensions()
        .with_proto_registry(Arc::new(BuffaProtoRegistry::new(Arc::clone(pool))))
}

fn compile(src: &str, vars: &[(&str, CelType)], pool: &Arc<DescriptorPool>) -> cel_pb::CheckedExpr {
    let mut e = env(pool);
    for (name, ty) in vars {
        e = e.with_variable(*name, ty.clone());
    }
    ast_to_checked_expr(&e.compile(src).expect("compile CEL")).expect("ast to CheckedExpr")
}

fn pv(kind: cel_pb::value::Kind) -> cel_pb::Value {
    cel_pb::Value {
        kind: Some(kind),
        ..Default::default()
    }
}

fn path(schema: &str, elems: Vec<PathElement>, pool: &DescriptorPool) -> CanonicalFieldPath {
    resolve_field_path(pool, schema, &elems, false).unwrap().1
}

fn inner_of(v: &BuffaValue) -> BuffaValue {
    let BuffaValue::Message(msg) = v else {
        panic!("expected wrapper message");
    };
    msg.field_by_number(1).expect("wrapper value").clone()
}

fn set_by_name(msg: &mut DynamicMessage, name: &str, val: BuffaValue) {
    let pool = Arc::clone(msg.pool());
    let fd = pool
        .message(msg.message_index())
        .field_by_name(name)
        .unwrap();
    msg.try_set(fd, val).unwrap();
}

fn has_by_name(msg: &DynamicMessage, name: &str) -> bool {
    let fd = msg.message_descriptor().field_by_name(name).unwrap();
    msg.has(fd)
}

#[test]
fn predicate_compiles_round_trips_the_wire_and_evaluates() {
    let pool = acme_pool();
    let order_idx = pool.message_index("acme.Order").unwrap();
    let mut order = DynamicMessage::new(Arc::clone(&pool), order_idx);
    set_by_name(&mut order, "count", BuffaValue::I64(40));
    set_by_name(&mut order, "status", BuffaValue::EnumNumber(2));

    let checked = compile(
        "self.count >= 40 && self.status == 2",
        &[("self", CelType::message("acme.Order"))],
        &pool,
    );
    let decoded = cel_pb::CheckedExpr::decode_from_slice(&checked.encode_to_vec()).unwrap();
    checked_expr_to_ast(&decoded).unwrap();
    let self_val = CelValue::Message(Box::new(BuffaMessageValue::new(order)));
    assert_eq!(
        eval_checked_expr(&decoded, &[("self", self_val.clone())], &pool).unwrap(),
        CelValue::Bool(true)
    );

    // A runtime evaluation error stays inside the detailed result.
    let div = compile(
        "1 / self.count",
        &[("self", CelType::message("acme.Order"))],
        &pool,
    );
    let empty = CelValue::Message(Box::new(BuffaMessageValue::new(DynamicMessage::new(
        Arc::clone(&pool),
        order_idx,
    ))));
    assert!(matches!(
        eval_checked_expr_detailed(&div, &[("self", empty.clone())], &pool),
        Ok(Err(_))
    ));
    assert!(matches!(
        eval_checked_expr(&div, &[("self", empty)], &pool),
        Err(CelError::InvalidArgument(_))
    ));

    // A CheckedExpr without its root expression is malformed.
    assert!(matches!(
        checked_expr_to_ast(&cel_pb::CheckedExpr::default()),
        Err(CelError::InvalidArgument(_))
    ));
}

#[test]
fn leading_dot_type_names_and_null_fields_in_construction() {
    let pool = acme_pool();
    let e = env(&pool);

    let checked = ast_to_checked_expr(&e.compile(".acme.Shipping{city: 'NYC'}").unwrap()).unwrap();
    let rt = checked_expr_to_ast(&checked).unwrap();
    assert!(matches!(
        &rt.expr().node,
        cel_core::types::Expr::Struct { type_name, .. }
            if matches!(
                &type_name.node,
                cel_core::types::Expr::Member { expr, field, .. }
                    if field == "Shipping"
                        && matches!(&expr.node, cel_core::types::Expr::RootIdent(root) if root == "acme")
            )
    ));
    let CelValue::Message(bm) = eval_checked_expr(&checked, &[], &pool).unwrap() else {
        panic!("expected Message");
    };
    assert_eq!(bm.type_name(), "acme.Shipping");

    let checked_root =
        ast_to_checked_expr(&e.compile(".RootShipping{city: 'LA'}").unwrap()).unwrap();
    let rt_root = checked_expr_to_ast(&checked_root).unwrap();
    assert!(matches!(
        &rt_root.expr().node,
        cel_core::types::Expr::Struct { type_name, .. }
            if matches!(&type_name.node, cel_core::types::Expr::RootIdent(root) if root == "RootShipping")
    ));
    let CelValue::Message(bm_root) = eval_checked_expr(&checked_root, &[], &pool).unwrap() else {
        panic!("expected Message");
    };
    assert_eq!(bm_root.type_name(), "RootShipping");

    // `i32: null` leaves the wrapper unset.
    let checked_null = ast_to_checked_expr(
        &e.compile(".acme.WktHolders{i32: null, str_v: 'ok'}")
            .unwrap(),
    )
    .unwrap();
    let CelValue::Message(held) = eval_checked_expr(&checked_null, &[], &pool).unwrap() else {
        panic!("expected Message");
    };
    let held = held
        .as_any()
        .downcast_ref::<BuffaMessageValue>()
        .unwrap()
        .dynamic();
    assert!(!has_by_name(held, "i32"));
    assert!(has_by_name(held, "str_v"));
}

#[test]
fn wrapper_expressions_evaluate_and_convert_back_to_buffa() {
    let pool = acme_pool();
    let holders = pool.message_by_name("acme.WktHolders").unwrap();
    let kind_of = |name: &str| holders.field_by_name(name).unwrap().kind();
    let shape_of = |name: &str| BuffaFieldShape::from_field_kind(kind_of(name));
    let cases: [(&str, &str, CelType, BuffaValue); 9] = [
        ("b", "!self", CelType::Bool, BuffaValue::Bool(false)),
        (
            "i32",
            "google.protobuf.Int32Value{value: 7}",
            CelType::Int,
            BuffaValue::I32(7),
        ),
        ("i64", "self + 1", CelType::Int, BuffaValue::I64(-19)),
        ("u32", "self + 1u", CelType::UInt, BuffaValue::U32(31)),
        ("u64", "self + 2u", CelType::UInt, BuffaValue::U64(42)),
        ("f32", "self + 0.5", CelType::Double, BuffaValue::F32(2.0)),
        ("f64", "self + 1.0", CelType::Double, BuffaValue::F64(3.5)),
        (
            "str_v",
            "self + '!'",
            CelType::String,
            BuffaValue::String("hi!".into()),
        ),
        (
            "bytes_v",
            "b'cd'",
            CelType::Bytes,
            BuffaValue::Bytes(b"cd".to_vec()),
        ),
    ];
    let inputs = [
        CelValue::Bool(true),
        CelValue::Int(10),
        CelValue::Int(-20),
        CelValue::UInt(30),
        CelValue::UInt(40),
        CelValue::Double(1.5),
        CelValue::Double(2.5),
        CelValue::String("hi".into()),
        CelValue::Bytes(Arc::from(&b"ab"[..])),
    ];
    for ((name, src, ty, expected), input) in cases.into_iter().zip(inputs) {
        let checked = compile(src, &[("self", ty)], &pool);
        let out = eval_checked_expr(&checked, &[("self", input)], &pool).unwrap();
        let bv = cel_to_buffa_value(&out, shape_of(name), &pool).unwrap();
        assert_eq!(inner_of(&bv), expected, "field {name}");
    }

    // Overflow into Int32Value / UInt32Value, and null into a non-NullValue field.
    let i32_shape = shape_of("i32");
    let u32_shape = shape_of("u32");
    let null_shape = shape_of("null_v");
    assert!(matches!(
        cel_to_buffa_value(&CelValue::Int(i64::from(i32::MAX) + 1), i32_shape, &pool),
        Err(CelError::InvalidArgument(_))
    ));
    assert!(matches!(
        cel_to_buffa_value(&CelValue::UInt(u64::from(u32::MAX) + 1), u32_shape, &pool),
        Err(CelError::InvalidArgument(_))
    ));
    assert!(matches!(
        cel_to_buffa_value(&CelValue::Null, i32_shape, &pool),
        Err(CelError::InvalidArgument(_))
    ));
    assert_eq!(
        cel_to_buffa_value(&CelValue::Null, null_shape, &pool).unwrap(),
        BuffaValue::EnumNumber(0)
    );

    // Timestamp and Duration convert to their messages and back.
    let ts = cel_to_buffa_value(&CelValue::timestamp(12, 34), shape_of("ts"), &pool).unwrap();
    let BuffaValue::Message(ts_msg) = &ts else {
        panic!("expected timestamp message");
    };
    assert_eq!(ts_msg.field_by_number(1), Some(&BuffaValue::I64(12)));
    assert_eq!(ts_msg.field_by_number(2), Some(&BuffaValue::I32(34)));
    assert_eq!(
        buffa_value_with_kind_to_cel(&ts, kind_of("ts"), &pool).unwrap(),
        CelValue::timestamp(12, 34)
    );
    let dur = cel_to_buffa_value(&CelValue::duration(5, 6), shape_of("dur"), &pool).unwrap();
    assert_eq!(
        buffa_value_with_kind_to_cel(&dur, kind_of("dur"), &pool).unwrap(),
        CelValue::duration(5, 6)
    );
}

#[test]
fn proto_values_write_all_wrappers_and_null_value() {
    let pool = acme_pool();
    let root = pool.message_by_name("acme.WktHolders").unwrap();
    let cases = [
        (
            1,
            cel_pb::value::Kind::BoolValue(true),
            BuffaValue::Bool(true),
        ),
        (2, cel_pb::value::Kind::Int64Value(10), BuffaValue::I32(10)),
        (
            3,
            cel_pb::value::Kind::Int64Value(-20),
            BuffaValue::I64(-20),
        ),
        (4, cel_pb::value::Kind::Uint64Value(30), BuffaValue::U32(30)),
        (5, cel_pb::value::Kind::Uint64Value(40), BuffaValue::U64(40)),
        (
            6,
            cel_pb::value::Kind::DoubleValue(1.5),
            BuffaValue::F32(1.5),
        ),
        (
            7,
            cel_pb::value::Kind::DoubleValue(2.5),
            BuffaValue::F64(2.5),
        ),
        (
            8,
            cel_pb::value::Kind::StringValue("hi".into()),
            BuffaValue::String("hi".into()),
        ),
        (
            9,
            cel_pb::value::Kind::BytesValue(Bytes::from_static(b"ab")),
            BuffaValue::Bytes(b"ab".to_vec()),
        ),
    ];
    for (fnum, kind, expected) in cases {
        let p = path("acme.WktHolders", vec![PathElement::field(fnum)], &pool);
        let bv = decode_value_at_path(root, &p, &pv(kind), &pool).unwrap();
        assert_eq!(inner_of(&bv), expected, "field #{fnum}");
    }
    let null_path = path("acme.WktHolders", vec![PathElement::field(10)], &pool);
    let null = pv(cel_pb::value::Kind::NullValue(buffa::EnumValue::Known(
        buffa_types::google::protobuf::NullValue::NULL_VALUE,
    )));
    assert_eq!(
        decode_value_at_path(root, &null_path, &null, &pool).unwrap(),
        BuffaValue::EnumNumber(0)
    );
    // Null into a wrapper field is refused.
    let i32_path = path("acme.WktHolders", vec![PathElement::field(2)], &pool);
    assert!(matches!(
        decode_value_at_path(root, &i32_path, &null, &pool),
        Err(CelError::InvalidArgument(_))
    ));
    // An empty path has no terminal field.
    let empty = CanonicalFieldPath {
        schema_full_name: "acme.WktHolders".into(),
        steps: vec![],
    };
    assert!(matches!(
        decode_value_at_path(root, &empty, &null, &pool),
        Err(CelError::Path(PathError::InvalidArgument(_)))
    ));
}

#[test]
fn int_narrowing_enum_typing_and_object_value_typing() {
    let pool = acme_pool();
    let order = pool.message_by_name("acme.Order").unwrap();

    // lines[0].qty is int32: an i64 above i32::MAX is refused.
    let qty = path(
        "acme.Order",
        vec![
            PathElement::subscripted(5, Subscript::Index(0)),
            PathElement::field(2),
        ],
        &pool,
    );
    assert!(matches!(
        decode_value_at_path(
            order,
            &qty,
            &pv(cel_pb::value::Kind::Int64Value(i64::from(i32::MAX) + 1)),
            &pool
        ),
        Err(CelError::InvalidArgument(_))
    ));
    assert_eq!(
        decode_value_at_path(order, &qty, &pv(cel_pb::value::Kind::Int64Value(3)), &pool).unwrap(),
        BuffaValue::I32(3)
    );

    // EnumValue must name the field's enum; a bare int64 is accepted.
    let status = path("acme.Order", vec![PathElement::field(3)], &pool);
    let wrong_enum = pv(cel_pb::value::Kind::EnumValue(Box::new(
        cel_pb::EnumValue {
            r#type: "acme.WrongEnum".to_string(),
            value: 2,
            ..Default::default()
        },
    )));
    assert!(matches!(
        decode_value_at_path(order, &status, &wrong_enum, &pool),
        Err(CelError::InvalidArgument(_))
    ));
    let right_enum = pv(cel_pb::value::Kind::EnumValue(Box::new(
        cel_pb::EnumValue {
            r#type: "acme.OrderStatus".to_string(),
            value: 2,
            ..Default::default()
        },
    )));
    assert_eq!(
        decode_value_at_path(order, &status, &right_enum, &pool).unwrap(),
        BuffaValue::EnumNumber(2)
    );

    // ObjectValue must carry the field's message type; Any fields take any message.
    let line_idx = pool.message_index("acme.OrderLine").unwrap();
    let line = DynamicMessage::new(Arc::clone(&pool), line_idx);
    let shipping = path("acme.Order", vec![PathElement::field(4)], &pool);
    let object = pv(cel_pb::value::Kind::ObjectValue(Box::new(
        pack_dynamic_any(&line),
    )));
    assert!(matches!(
        decode_value_at_path(order, &shipping, &object, &pool),
        Err(CelError::InvalidArgument(_))
    ));
    let payload = path("acme.Order", vec![PathElement::field(7)], &pool);
    let packed = decode_value_at_path(order, &payload, &object, &pool).unwrap();
    let BuffaValue::Message(packed_msg) = &packed else {
        panic!("expected Any message");
    };
    assert_eq!(
        packed_msg.field_by_number(1),
        Some(&BuffaValue::String(
            "type.googleapis.com/acme.OrderLine".into()
        ))
    );

    // A whole repeated field takes a ListValue of objects.
    let mut l0 = DynamicMessage::new(Arc::clone(&pool), line_idx);
    set_by_name(&mut l0, "sku", BuffaValue::String("A".into()));
    let lines = path("acme.Order", vec![PathElement::field(5)], &pool);
    let list = pv(cel_pb::value::Kind::ListValue(Box::new(
        cel_pb::ListValue {
            values: vec![pv(cel_pb::value::Kind::ObjectValue(Box::new(
                pack_dynamic_any(&l0),
            )))],
            ..Default::default()
        },
    )));
    assert_eq!(
        decode_value_at_path(order, &lines, &list, &pool).unwrap(),
        BuffaValue::List(vec![BuffaValue::Message(l0)])
    );

    // A map entry value is converted against the map value kind.
    let count_a = CanonicalFieldPath {
        schema_full_name: "acme.Order".into(),
        steps: vec![CanonicalStep {
            field_number: 6,
            subscript: Some(CanonicalSubscript::MapKey(
                protoarc_wire::descriptor_path::CanonicalMapKey(MapKey::String("a".into())),
            )),
        }],
    };
    assert_eq!(
        decode_value_at_path(
            order,
            &count_a,
            &pv(cel_pb::value::Kind::Int64Value(9)),
            &pool
        )
        .unwrap(),
        BuffaValue::I32(9)
    );
    // A whole map takes a MapValue.
    let counts = path("acme.Order", vec![PathElement::field(6)], &pool);
    let map = pv(cel_pb::value::Kind::MapValue(Box::new(cel_pb::MapValue {
        entries: vec![cel_pb::map_value::Entry {
            key: Some(pv(cel_pb::value::Kind::StringValue("a".into()))).into(),
            value: Some(pv(cel_pb::value::Kind::Int64Value(9))).into(),
            ..Default::default()
        }],
        ..Default::default()
    })));
    let BuffaValue::Map(m) = decode_value_at_path(order, &counts, &map, &pool).unwrap() else {
        panic!("expected map");
    };
    assert_eq!(
        m.get(&MapKey::String("a".into())),
        Some(&BuffaValue::I32(9))
    );
    let scalar_for_map = pv(cel_pb::value::Kind::Int64Value(1));
    assert!(matches!(
        proto_value_to_buffa(
            &scalar_for_map,
            BuffaFieldShape::List(SingularKind::Scalar(ScalarType::Int32)),
            &pool
        ),
        Err(CelError::InvalidArgument(_))
    ));
}

#[test]
fn values_by_kind_convert_lists_maps_and_refuse_non_entries() {
    let pool = acme_pool();
    let order = pool.message_by_name("acme.Order").unwrap();
    let counts_kind = order.field_by_name("counts").unwrap().kind();
    let status_kind = order.field_by_name("status").unwrap().kind();

    let list = buffa_value_with_kind_to_cel(
        &BuffaValue::List(vec![BuffaValue::I64(1), BuffaValue::I64(2)]),
        FieldKind::List(SingularKind::Scalar(ScalarType::Int64)),
        &pool,
    )
    .unwrap();
    assert_eq!(
        list,
        CelValue::List(Arc::from(vec![CelValue::Int(1), CelValue::Int(2)]))
    );

    let entries = MapValue::from_entries(vec![(MapKey::String("a".into()), BuffaValue::I32(3))]);
    let map = buffa_value_with_kind_to_cel(&BuffaValue::Map(entries), counts_kind, &pool).unwrap();
    let CelValue::Map(m) = map else {
        panic!("expected CEL map");
    };
    assert_eq!(
        m.get(&cel_core::MapKey::String("a".into())),
        Some(&CelValue::Int(3))
    );

    // A map value with a non-map kind is a descriptor error.
    let ship_kind = order.field_by_name("shipping").unwrap().kind();
    assert!(matches!(
        buffa_value_with_kind_to_cel(
            &BuffaValue::Map(MapValue::from_entries(Vec::new())),
            ship_kind,
            &pool
        ),
        Err(CelError::Descriptor(_))
    ));
    assert!(matches!(
        buffa_value_with_kind_to_cel(
            &BuffaValue::Map(MapValue::from_entries(Vec::new())),
            FieldKind::Singular(SingularKind::Scalar(ScalarType::Int64)),
            &pool
        ),
        Err(CelError::Descriptor(_))
    ));

    // Enums convert to strongly typed CEL enums by kind.
    let e = buffa_value_with_kind_to_cel(&BuffaValue::EnumNumber(2), status_kind, &pool).unwrap();
    assert_eq!(
        e,
        CelValue::Enum(cel_core::EnumValue::new("acme.OrderStatus", 2))
    );
}

#[test]
fn corrupt_any_and_bad_paths_fail_explicitly() {
    let pool = acme_pool();
    let order_idx = pool.message_index("acme.Order").unwrap();
    let order_desc = pool.message(order_idx);

    // A corrupt google.protobuf.Any inside a message fails evaluation instead of
    // surfacing the raw Any.
    let any_idx = pool.message_index("google.protobuf.Any").unwrap();
    let mut bad_any = DynamicMessage::new(Arc::clone(&pool), any_idx);
    set_by_name(
        &mut bad_any,
        "type_url",
        BuffaValue::String("bad-no-slash".into()),
    );
    set_by_name(&mut bad_any, "value", BuffaValue::Bytes(vec![0x01, 0x02]));
    let mut ord = DynamicMessage::new(Arc::clone(&pool), order_idx);
    set_by_name(&mut ord, "payload", BuffaValue::Message(bad_any));
    let checked = compile(
        "self.payload",
        &[("self", CelType::message("acme.Order"))],
        &pool,
    );
    let err = eval_checked_expr(
        &checked,
        &[(
            "self",
            CelValue::Message(Box::new(BuffaMessageValue::new(ord))),
        )],
        &pool,
    )
    .unwrap_err();
    assert!(matches!(err, CelError::InvalidArgument(_)), "{err:?}");
    assert!(err.to_string().contains("bad-no-slash"), "{err}");

    // A bad type URL in an ObjectValue converts through From<AnyError> to InvalidArgument,
    // carrying the type URL message unchanged.
    let shipping = path("acme.Order", vec![PathElement::field(4)], &pool);
    let object = pv(cel_pb::value::Kind::ObjectValue(Box::new(
        buffa_types::google::protobuf::Any {
            type_url: "bad-no-slash".into(),
            value: Bytes::from_static(b"\x01\x02"),
            ..Default::default()
        },
    )));
    let err = decode_value_at_path(order_desc, &shipping, &object, &pool).unwrap_err();
    assert_eq!(
        err,
        CelError::InvalidArgument(
            "Any.type_url must start with 'type.googleapis.com/', got 'bad-no-slash'".into()
        )
    );
    assert_eq!(
        err.to_string(),
        "invalid argument: Any.type_url must start with 'type.googleapis.com/', got 'bad-no-slash'"
    );

    // A path that does not fit the descriptor comes back as CelError::Path, keeping the
    // PathError category and its Display text.
    let foreign = CanonicalFieldPath {
        schema_full_name: "acme.Order".into(),
        steps: vec![CanonicalStep {
            field_number: 99,
            subscript: None,
        }],
    };
    let err = decode_value_at_path(
        order_desc,
        &foreign,
        &pv(cel_pb::value::Kind::Int64Value(1)),
        &pool,
    )
    .unwrap_err();
    let CelError::Path(inner) = &err else {
        panic!("expected CelError::Path, got {err:?}");
    };
    assert_eq!(err.to_string(), inner.to_string());
}
