use std::sync::Arc;

use buffa::Message;
use buffa_descriptor::generated::descriptor::field_descriptor_proto::{Label, Type as FType};
use buffa_descriptor::generated::descriptor::{
    DescriptorProto, EnumDescriptorProto, EnumValueDescriptorProto, FieldDescriptorProto,
    FileDescriptorProto, FileDescriptorSet, MessageOptions,
};
use buffa_descriptor::{
    DescriptorPool, DynamicMessage, MapKey, MapValue, ReflectMessageMut, Value as BuffaValue,
};
use protoarc_cel::cel_core::{self, Value as CelValue};
use protoarc_cel::{
    BuffaMessageValue, CEL_EXPR_FDS, CelEvalCache, CelProgram, ProtoArcMessageValue,
    diff_protoarc_paths, protoarc_cel_env,
};
use protoarc_tree::{
    ColdCollection, FieldDiff, FieldEdit, FieldKindTag, FieldPath, FieldValue, Mask, PathStep,
    ProtoNode, RedactionMode, Scalar, Stub, TreeHash,
};
use protoarc_wire::{field_kinds, from_wire};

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

fn acme_pool() -> Arc<DescriptorPool> {
    let opt = |n, num, t| field(n, num, Label::LABEL_OPTIONAL, t, None);
    let opt_msg = |n, num, tn| field(n, num, Label::LABEL_OPTIONAL, FType::TYPE_MESSAGE, Some(tn));
    let order = DescriptorProto {
        name: Some("Order".into()),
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
            opt_msg("created_at", 7, ".google.protobuf.Timestamp"),
            opt_msg("ttl", 8, ".google.protobuf.Duration"),
            opt_msg("note", 9, ".google.protobuf.StringValue"),
        ],
        nested_type: vec![DescriptorProto {
            name: Some("CountsEntry".into()),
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
    let mut fds = FileDescriptorSet::decode_from_slice(CEL_EXPR_FDS).unwrap();
    fds.file.push(FileDescriptorProto {
        name: Some("acme/order.proto".into()),
        package: Some("acme".into()),
        syntax: Some("proto3".into()),
        dependency: vec![
            "google/protobuf/timestamp.proto".into(),
            "google/protobuf/duration.proto".into(),
            "google/protobuf/wrappers.proto".into(),
        ],
        enum_type: vec![EnumDescriptorProto {
            name: Some("OrderStatus".into()),
            value: ["ORDER_STATUS_UNSPECIFIED", "DRAFT", "PAID"]
                .iter()
                .enumerate()
                .map(|(i, n)| EnumValueDescriptorProto {
                    name: Some((*n).into()),
                    number: Some(i as i32),
                    ..Default::default()
                })
                .collect(),
            ..Default::default()
        }],
        message_type: vec![
            DescriptorProto {
                name: Some("Shipping".into()),
                field: vec![opt("city", 1, FType::TYPE_STRING)],
                ..Default::default()
            },
            DescriptorProto {
                name: Some("OrderLine".into()),
                field: vec![
                    opt("sku", 1, FType::TYPE_STRING),
                    opt("qty", 2, FType::TYPE_INT32),
                ],
                ..Default::default()
            },
            order,
        ],
        ..Default::default()
    });
    Arc::new(DescriptorPool::new(fds).unwrap())
}

fn set_by_name(msg: &mut DynamicMessage, name: &str, val: BuffaValue) {
    let pool = Arc::clone(msg.pool());
    let fd = pool
        .message(msg.message_index())
        .field_by_name(name)
        .unwrap();
    msg.set(fd, val);
}

fn sample_order(pool: &Arc<DescriptorPool>) -> DynamicMessage {
    let od = pool.message_index("acme.Order").unwrap();
    let sd = pool.message_index("acme.Shipping").unwrap();
    let ld = pool.message_index("acme.OrderLine").unwrap();
    let td = pool.message_index("google.protobuf.Timestamp").unwrap();
    let dd = pool.message_index("google.protobuf.Duration").unwrap();
    let wd = pool.message_index("google.protobuf.StringValue").unwrap();

    let mut ship = DynamicMessage::new(Arc::clone(pool), sd);
    set_by_name(&mut ship, "city", BuffaValue::String("Denver".into()));
    let mut line = DynamicMessage::new(Arc::clone(pool), ld);
    set_by_name(&mut line, "sku", BuffaValue::String("WIDGET".into()));
    set_by_name(&mut line, "qty", BuffaValue::I32(3));
    let mut ts = DynamicMessage::new(Arc::clone(pool), td);
    set_by_name(&mut ts, "seconds", BuffaValue::I64(1_700_000_000));
    let mut dur = DynamicMessage::new(Arc::clone(pool), dd);
    set_by_name(&mut dur, "seconds", BuffaValue::I64(600));
    let mut note = DynamicMessage::new(Arc::clone(pool), wd);
    set_by_name(&mut note, "value", BuffaValue::String("rush".into()));

    let mut msg = DynamicMessage::new(Arc::clone(pool), od);
    set_by_name(&mut msg, "id", BuffaValue::String("ord-1".into()));
    set_by_name(&mut msg, "count", BuffaValue::I64(42));
    set_by_name(&mut msg, "status", BuffaValue::EnumNumber(2));
    set_by_name(&mut msg, "shipping", BuffaValue::Message(ship));
    set_by_name(
        &mut msg,
        "lines",
        BuffaValue::List(vec![BuffaValue::Message(line)]),
    );
    set_by_name(
        &mut msg,
        "counts",
        BuffaValue::Map(MapValue::from_entries(vec![(
            MapKey::String("a".into()),
            BuffaValue::I32(5),
        )])),
    );
    set_by_name(&mut msg, "created_at", BuffaValue::Message(ts));
    set_by_name(&mut msg, "ttl", BuffaValue::Message(dur));
    set_by_name(&mut msg, "note", BuffaValue::Message(note));
    msg
}

#[test]
fn protoarc_cel_parity_extensions_and_cache() {
    let pool = acme_pool();
    let od_idx = pool.message_index("acme.Order").unwrap();
    let od = pool.message(od_idx);
    let dyn_msg = sample_order(&pool);
    let wire = dyn_msg.encode_to_vec();
    let arc = from_wire(&pool, od, &wire, RedactionMode::None).unwrap();

    let empty_dyn = DynamicMessage::new(Arc::clone(&pool), od_idx);
    let empty_arc = from_wire(&pool, od, &empty_dyn.encode_to_vec(), RedactionMode::None).unwrap();

    let order_ty = cel_core::proto_message_to_cel_type("acme.Order");
    let prog = CelProgram::compile_source(
        "o.id == 'ord-1' && o.count == 42 && o.shipping.city == 'Denver' && \
         has(o.shipping) && has(o.?shipping.city) && \
         !has(e.shipping) && !has(e.?shipping.city) && \
         e.?shipping.city.orValue('none') == 'none' && \
         o.lines.exists(l, l.qty > 2 && l.sku == 'WIDGET') && \
         o.counts['a'] == 5 && o.note == 'rush' && \
         (o.created_at + o.ttl) > o.created_at && int(o.status) == 2",
        &[("o", order_ty.clone()), ("e", order_ty.clone())],
        &pool,
    )
    .unwrap();

    let buffa_val = CelValue::Message(Box::new(BuffaMessageValue::new(dyn_msg)));
    let buffa_empty = CelValue::Message(Box::new(BuffaMessageValue::new(empty_dyn)));
    let arc_msg = ProtoArcMessageValue::new(arc.clone(), Arc::clone(&pool), od_idx);
    let arc_empty = ProtoArcMessageValue::new(empty_arc, Arc::clone(&pool), od_idx).into_cel_value();
    assert_eq!(
        prog.eval(&[("o", buffa_val), ("e", buffa_empty)]).unwrap(),
        CelValue::Bool(true)
    );
    assert_eq!(
        prog.eval(&[
            ("o", arc_msg.clone().into_cel_value()),
            ("e", arc_empty.clone())
        ])
        .unwrap(),
        CelValue::Bool(true)
    );
    assert_eq!(
        arc_msg.clone().into_cel_value(),
        arc_msg.clone().into_cel_value()
    );

    let hash_prog =
        CelProgram::compile_source("tree_hash(o)", &[("o", order_ty.clone())], &pool).unwrap();
    let h = hash_prog
        .eval(&[("o", arc_msg.clone().into_cel_value())])
        .unwrap();
    assert_eq!(
        h,
        CelValue::Bytes(Arc::from(arc.tree_hash().as_bytes().as_slice()))
    );

    let city_diff = FieldDiff::new(vec![FieldEdit::set(
        FieldPath::new(vec![PathStep::field(4), PathStep::field(1)]),
        FieldValue::string("Boulder"),
    )]);
    let count_diff = FieldDiff::new(vec![FieldEdit::set(
        FieldPath::new(vec![PathStep::key(6, "a")]),
        FieldValue::Scalar(Scalar::Int32(9)),
    )]);
    let fork_ab = arc.fork(&city_diff).unwrap().fork(&count_diff).unwrap();
    let fork_ba = arc.fork(&count_diff).unwrap().fork(&city_diff).unwrap();
    assert_eq!(fork_ab.tree_hash(), fork_ba.tree_hash());

    let after_ab = ProtoArcMessageValue::new(fork_ab.clone(), Arc::clone(&pool), od_idx);
    let after_ba = ProtoArcMessageValue::new(fork_ba.clone(), Arc::clone(&pool), od_idx);
    assert_eq!(
        diff_protoarc_paths(&arc_msg, &after_ab).unwrap(),
        vec!["shipping.city".to_string(), "counts[a]".to_string()]
    );

    let guard_prog = CelProgram::compile_source(
        "changed_paths(before, after).all(p, p == 'shipping.city' || p.startsWith('counts['))",
        &[("before", order_ty.clone()), ("after", order_ty.clone())],
        &pool,
    )
    .unwrap();
    assert_eq!(
        guard_prog
            .eval(&[
                ("before", arc_msg.into_cel_value()),
                ("after", after_ab.clone().into_cel_value())
            ])
            .unwrap(),
        CelValue::Bool(true)
    );

    // Cache stores both Ok results and deterministic Err results and evicts cleanly at capacity.
    let _ = protoarc_cel_env(&pool);
    let cache = CelEvalCache::new(16);
    assert_eq!(
        prog.eval_cached(
            fork_ab.tree_hash(),
            1,
            &[
                ("o", after_ab.clone().into_cel_value()),
                ("e", arc_empty.clone())
            ],
            &cache
        )
        .unwrap(),
        CelValue::Bool(false)
    );
    assert_eq!(
        prog.eval_cached(
            fork_ba.tree_hash(),
            1,
            &[("o", after_ba.into_cel_value()), ("e", arc_empty)],
            &cache
        )
        .unwrap(),
        CelValue::Bool(false)
    );
    let err_prog = CelProgram::compile_source("o.count / 0", &[("o", order_ty)], &pool).unwrap();
    assert!(
        err_prog
            .eval_cached(
                fork_ab.tree_hash(),
                2,
                &[("o", after_ab.clone().into_cel_value())],
                &cache
            )
            .is_err()
    );
    assert!(
        err_prog
            .eval_cached(
                fork_ab.tree_hash(),
                2,
                &[("o", after_ab.into_cel_value())],
                &cache
            )
            .is_err()
    );
    let stats = cache.stats();
    assert_eq!(stats.hits, 2);
    assert_eq!(stats.misses, 2);
}

#[test]
fn protoarc_cel_handles_plain_hash_stubs_and_cold_repeated_collections() {
    let pool = acme_pool();
    let od_idx = pool.message_index("acme.Order").unwrap();
    let od = pool.message(od_idx);
    let wire = sample_order(&pool).encode_to_vec();
    let kinds = field_kinds(&pool, od).unwrap();

    // Redact `count` (field 2) under PlainHash so field 2 becomes a Stub.
    let ph_arc = from_wire(&pool, od, &wire, RedactionMode::PlainHash)
        .unwrap()
        .apply(
            &Mask::selecting(vec![FieldPath::new(vec![PathStep::field(1)])]),
            &kinds,
        )
        .unwrap()
        .into_arc();

    let order_ty = cel_core::proto_message_to_cel_type("acme.Order");
    let ph_val = ProtoArcMessageValue::new(ph_arc.clone(), Arc::clone(&pool), od_idx).into_cel_value();

    let has_count =
        CelProgram::compile_source("has(o.count)", &[("o", order_ty.clone())], &pool).unwrap();
    assert_eq!(
        has_count.eval(&[("o", ph_val.clone())]).unwrap(),
        CelValue::Bool(true)
    );

    let read_count =
        CelProgram::compile_source("o.count", &[("o", order_ty.clone())], &pool).unwrap();
    let err = read_count.eval(&[("o", ph_val)]).unwrap_err();
    assert!(
        err.message.contains("redacted protoarc stub"),
        "unexpected stub error: {}",
        err.message
    );

    // ColdRepeated reports presence from len() and refuses unhydrated materialization.
    let mut cold_fields = Arc::unwrap_or_clone(Arc::clone(ph_arc.root()))
        .fields()
        .clone();
    cold_fields.insert(
        5,
        FieldValue::ColdRepeated(ColdCollection::single(TreeHash::sha256([9u8; 32]), 70)),
    );
    cold_fields.insert(
        2,
        FieldValue::Stub(Stub::value(
            FieldKindTag::Int64,
            TreeHash::sha256([7u8; 32]),
        )),
    );
    let cold_node_a = Arc::new(ProtoNode::new(
        RedactionMode::PlainHash,
        cold_fields.clone(),
        Vec::new(),
    ));
    let cold_val_a = ProtoArcMessageValue::from_node(cold_node_a, Arc::clone(&pool), od_idx);

    let has_lines =
        CelProgram::compile_source("has(o.lines)", &[("o", order_ty.clone())], &pool).unwrap();
    assert_eq!(
        has_lines
            .eval(&[("o", cold_val_a.clone().into_cel_value())])
            .unwrap(),
        CelValue::Bool(true)
    );

    let read_lines = CelProgram::compile_source("o.lines", &[("o", order_ty)], &pool).unwrap();
    let cold_err = read_lines
        .eval(&[("o", cold_val_a.clone().into_cel_value())])
        .unwrap_err();
    assert!(
        cold_err.message.contains("requires hydration"),
        "unexpected cold list error: {}",
        cold_err.message
    );

    // Diff detects changed ColdRepeated root.
    cold_fields.insert(
        5,
        FieldValue::ColdRepeated(ColdCollection::single(TreeHash::sha256([8u8; 32]), 70)),
    );
    let cold_val_b = ProtoArcMessageValue::from_node(
        Arc::new(ProtoNode::new(
            RedactionMode::PlainHash,
            cold_fields,
            Vec::new(),
        )),
        Arc::clone(&pool),
        od_idx,
    );
    assert_eq!(
        diff_protoarc_paths(&cold_val_a, &cold_val_b).unwrap(),
        vec!["lines".to_string()]
    );
}

#[test]
fn protoarc_cel_strict_stubs_and_fallible_tree_hash() {
    let pool = acme_pool();
    let od_idx = pool.message_index("acme.Order").unwrap();
    let order_ty = cel_core::proto_message_to_cel_type("acme.Order");

    // 1. Strict stubs mode rejects `has()` on redacted Stub and ColdRepeated fields.
    let mut fields = std::collections::BTreeMap::new();
    fields.insert(
        2,
        FieldValue::Stub(Stub::value(
            FieldKindTag::Int64,
            TreeHash::sha256([7u8; 32]),
        )),
    );
    fields.insert(
        5,
        FieldValue::ColdRepeated(ColdCollection::single(TreeHash::sha256([9u8; 32]), 3)),
    );
    let strict_val = ProtoArcMessageValue::from_node(
        Arc::new(ProtoNode::new(
            RedactionMode::PlainHash,
            fields,
            Vec::new(),
        )),
        Arc::clone(&pool),
        od_idx,
    )
    .with_strict_stubs(true)
    .into_cel_value();

    let has_count =
        CelProgram::compile_source("has(o.count)", &[("o", order_ty.clone())], &pool).unwrap();
    let err = has_count.eval(&[("o", strict_val.clone())]).unwrap_err();
    assert!(
        err.message.contains("strict CEL mode"),
        "expected strict stub error, got: {}",
        err.message
    );

    let has_lines =
        CelProgram::compile_source("has(o.lines)", &[("o", order_ty.clone())], &pool).unwrap();
    let err = has_lines.eval(&[("o", strict_val)]).unwrap_err();
    assert!(
        err.message.contains("strict CEL mode"),
        "expected strict cold error, got: {}",
        err.message
    );

    // 2. Non-SHA-256 (BLAKE3-only) stub does NOT panic in eq_message, tree_hash(), or changed_paths().
    let mut b3_fields = std::collections::BTreeMap::new();
    b3_fields.insert(
        2,
        FieldValue::Stub(Stub::value(
            FieldKindTag::Int64,
            TreeHash::new(protoarc_tree::HashAlgorithm::Blake3, [0xAB; 32]),
        )),
    );
    let b3_a = ProtoArcMessageValue::from_node(
        Arc::new(ProtoNode::new(
            RedactionMode::PlainHash,
            b3_fields.clone(),
            Vec::new(),
        )),
        Arc::clone(&pool),
        od_idx,
    );
    let b3_b = ProtoArcMessageValue::from_node(
        Arc::new(ProtoNode::new(
            RedactionMode::PlainHash,
            b3_fields,
            Vec::new(),
        )),
        Arc::clone(&pool),
        od_idx,
    );

    let eq_prog = CelProgram::compile_source(
        "a == b",
        &[("a", order_ty.clone()), ("b", order_ty.clone())],
        &pool,
    )
    .unwrap();
    assert_eq!(
        eq_prog
            .eval(&[
                ("a", b3_a.clone().into_cel_value()),
                ("b", b3_b.clone().into_cel_value()),
            ])
            .unwrap(),
        CelValue::Bool(false)
    );

    let th_prog =
        CelProgram::compile_source("tree_hash(o)", &[("o", order_ty.clone())], &pool).unwrap();
    assert!(
        th_prog
            .eval(&[("o", b3_a.clone().into_cel_value())])
            .is_err()
    );

    assert!(diff_protoarc_paths(&b3_a, &b3_b).is_err());

    // 3. Different RedactionMode fails closed in eq_message.
    let empty_none = ProtoArcMessageValue::from_node(
        Arc::new(ProtoNode::empty(RedactionMode::None)),
        Arc::clone(&pool),
        od_idx,
    );
    let empty_ph = ProtoArcMessageValue::from_node(
        Arc::new(ProtoNode::empty(RedactionMode::PlainHash)),
        Arc::clone(&pool),
        od_idx,
    );
    assert_eq!(
        eq_prog
            .eval(&[
                ("a", empty_none.into_cel_value()),
                ("b", empty_ph.into_cel_value()),
            ])
            .unwrap(),
        CelValue::Bool(false)
    );
}
