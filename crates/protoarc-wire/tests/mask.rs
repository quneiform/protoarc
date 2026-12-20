// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Projection masks with descriptor-built field-kind tables: `field_kinds` from a
//! descriptor, `mask_from_proto`, and materializing results to protobuf bytes (cases 4 and 7)
//! under `NONE` and `PLAIN_HASH`.

use std::collections::BTreeMap;
use std::sync::Arc;

use buffa_descriptor::DescriptorPool;
use buffa_descriptor::generated::descriptor::field_descriptor_proto::{Label, Type as FType};
use buffa_descriptor::generated::descriptor::{
    DescriptorProto, FieldDescriptorProto, FileDescriptorProto, FileDescriptorSet, MessageOptions,
    OneofDescriptorProto,
};
use protoarc_rule::{FieldPath, IndexRange, MapKey, PathStep, Subscript};
use protoarc_tree::{
    FieldKind, FieldKindTable, FieldValue, Mask, NodeRef, ProtoArc, ProtoNode, RedactionMode,
    Scalar, ScalarKind, ValueKind,
};
use protoarc_wire::proto::{self, field_path_element::Subscript as P};
use protoarc_wire::{
    ExactScheme, PathError, field_kinds, from_wire, mask_from_proto, to_wire_with_scheme,
};

const PH: RedactionMode = RedactionMode::PlainHash;
const MODES: [RedactionMode; 2] = [RedactionMode::None, PH];
const SSN_PREFIX: &[u8] = b"ssn:900-00-";
const SECRET_W: &[u8] = b"SECRET-W-";
const SECRET_BLOB: &[u8] = b"S3CRET-FIELD-#01";

// ── Schema ───────────────────────────────────────────────────────────────────────────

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

fn msg_field(name: &str, number: i32, label: Label, type_name: &str) -> FieldDescriptorProto {
    field(name, number, label, FType::TYPE_MESSAGE, Some(type_name))
}

fn message(name: &str, field: Vec<FieldDescriptorProto>) -> DescriptorProto {
    DescriptorProto {
        name: Some(name.to_string()),
        field,
        ..Default::default()
    }
}

fn map_entry(name: &str, value: FieldDescriptorProto) -> DescriptorProto {
    DescriptorProto {
        name: Some(name.to_string()),
        field: vec![opt("key", 1, FType::TYPE_STRING), value],
        options: Some(MessageOptions {
            map_entry: Some(true),
            ..Default::default()
        })
        .into(),
        ..Default::default()
    }
}

/// ```text
/// message Order {
///   string id = 1; repeated Line lines = 2; Ship shipping = 3; map<string, string> tags = 4;
///   uint64 amount = 6; bytes blob = 7; repeated int32 codes = 8;
///   oneof pay { string card = 9; string iban = 10; }
///   repeated int64 history = 11; repeated User users = 12; map<string, Entry> m = 13;
/// }
/// message Line { string sku = 1; uint32 qty = 2; string note = 3; }
/// message Ship { string address = 1; int64 zip = 2; }
/// message User { string name = 1; string ssn = 2; }
/// message Entry { string v = 1; string w = 2; }
/// message Tree { repeated Tree children = 1; string label = 2; }
/// ```
fn pool() -> DescriptorPool {
    let mut card = opt("card", 9, FType::TYPE_STRING);
    card.oneof_index = Some(0);
    let mut iban = opt("iban", 10, FType::TYPE_STRING);
    iban.oneof_index = Some(0);
    let mut order = message(
        "Order",
        vec![
            opt("id", 1, FType::TYPE_STRING),
            msg_field("lines", 2, Label::LABEL_REPEATED, ".acme.Line"),
            msg_field("shipping", 3, Label::LABEL_OPTIONAL, ".acme.Ship"),
            msg_field("tags", 4, Label::LABEL_REPEATED, ".acme.Order.TagsEntry"),
            opt("amount", 6, FType::TYPE_UINT64),
            opt("blob", 7, FType::TYPE_BYTES),
            field("codes", 8, Label::LABEL_REPEATED, FType::TYPE_INT32, None),
            card,
            iban,
            field(
                "history",
                11,
                Label::LABEL_REPEATED,
                FType::TYPE_INT64,
                None,
            ),
            msg_field("users", 12, Label::LABEL_REPEATED, ".acme.User"),
            msg_field("m", 13, Label::LABEL_REPEATED, ".acme.Order.MEntry"),
        ],
    );
    order.oneof_decl = vec![OneofDescriptorProto {
        name: Some("pay".to_string()),
        ..Default::default()
    }];
    order.nested_type = vec![
        map_entry("TagsEntry", opt("value", 2, FType::TYPE_STRING)),
        map_entry(
            "MEntry",
            msg_field("value", 2, Label::LABEL_OPTIONAL, ".acme.Entry"),
        ),
    ];
    let file = FileDescriptorProto {
        name: Some("acme/order.proto".to_string()),
        package: Some("acme".to_string()),
        syntax: Some("proto3".to_string()),
        message_type: vec![
            order,
            message(
                "Line",
                vec![
                    opt("sku", 1, FType::TYPE_STRING),
                    opt("qty", 2, FType::TYPE_UINT32),
                    opt("note", 3, FType::TYPE_STRING),
                ],
            ),
            message(
                "Ship",
                vec![
                    opt("address", 1, FType::TYPE_STRING),
                    opt("zip", 2, FType::TYPE_INT64),
                ],
            ),
            message(
                "User",
                vec![
                    opt("name", 1, FType::TYPE_STRING),
                    opt("ssn", 2, FType::TYPE_STRING),
                ],
            ),
            message(
                "Entry",
                vec![
                    opt("v", 1, FType::TYPE_STRING),
                    opt("w", 2, FType::TYPE_STRING),
                ],
            ),
            message(
                "Tree",
                vec![
                    msg_field("children", 1, Label::LABEL_REPEATED, ".acme.Tree"),
                    opt("label", 2, FType::TYPE_STRING),
                ],
            ),
        ],
        ..Default::default()
    };
    DescriptorPool::new(FileDescriptorSet {
        file: vec![file],
        ..Default::default()
    })
    .expect("test descriptor pool")
}

/// The same schema, by hand.
fn hand_kinds() -> FieldKindTable {
    use FieldKind::*;
    use ValueKind as V;
    let mut t = FieldKindTable::new();
    let order = t.root();
    let line = t.message();
    let ship = t.message();
    let user = t.message();
    let entry = t.message();
    let oneof = |value| Oneof { group: 0, value };
    t.field(order, 1, Singular(V::String))
        .unwrap()
        .field(order, 2, List(V::Message(line)))
        .unwrap()
        .field(order, 3, Singular(V::Message(ship)))
        .unwrap()
        .field(order, 4, Map(V::String))
        .unwrap()
        .field(order, 6, Singular(V::Scalar(ScalarKind::Uint64)))
        .unwrap()
        .field(order, 7, Singular(V::Bytes))
        .unwrap()
        .field(order, 8, List(V::Scalar(ScalarKind::Int32)))
        .unwrap()
        .field(order, 9, oneof(V::String))
        .unwrap()
        .field(order, 10, oneof(V::String))
        .unwrap()
        .field(order, 11, List(V::Scalar(ScalarKind::Int64)))
        .unwrap()
        .field(order, 12, List(V::Message(user)))
        .unwrap()
        .field(order, 13, Map(V::Message(entry)))
        .unwrap();
    for (m, fields) in [
        (line, &[1u32, 3][..]),
        (ship, &[1]),
        (user, &[1, 2]),
        (entry, &[1, 2]),
    ] {
        for &n in fields {
            t.field(m, n, Singular(V::String)).unwrap();
        }
    }
    t.field(line, 2, Singular(V::Scalar(ScalarKind::Uint32)))
        .unwrap()
        .field(ship, 2, Singular(V::Scalar(ScalarKind::Int64)))
        .unwrap();
    t
}

// ── Fixture ──────────────────────────────────────────────────────────────────────────

fn node(mode: RedactionMode, fields: Vec<(u32, FieldValue)>) -> FieldValue {
    FieldValue::Message(NodeRef::hot(ProtoNode::new(
        mode,
        fields.into_iter().collect(),
        vec![],
    )))
}

fn s(v: impl AsRef<str>) -> FieldValue {
    FieldValue::string(v)
}

fn history_value(i: usize) -> FieldValue {
    FieldValue::Scalar(Scalar::Int64(1000 + i as i64))
}

fn order(mode: RedactionMode) -> ProtoArc {
    let ssn = std::str::from_utf8(SSN_PREFIX).unwrap();
    let w = std::str::from_utf8(SECRET_W).unwrap();
    let lines = (0..30)
        .map(|i| {
            node(
                mode,
                vec![
                    (1, s(format!("SKU-{i:02}"))),
                    (2, FieldValue::Scalar(Scalar::Uint32(i + 1))),
                    (3, s(format!("note-{i:02}"))),
                ],
            )
        })
        .collect();
    let users = (0..5)
        .map(|i| {
            node(
                mode,
                vec![(1, s(format!("user-{i}"))), (2, s(format!("{ssn}{i:04}")))],
            )
        })
        .collect();
    let mut m = BTreeMap::new();
    for key in ["a", "b", "c"] {
        m.insert(
            MapKey::from(key),
            node(
                mode,
                vec![(1, s(format!("v-{key}"))), (2, s(format!("{w}{key}")))],
            ),
        );
    }
    let mut tags = BTreeMap::new();
    tags.insert(MapKey::from("k"), s("tag-k"));
    let fields: BTreeMap<u32, FieldValue> = [
        (1, s("ORD-BIG")),
        (2, FieldValue::repeated(lines)),
        (
            3,
            node(
                mode,
                vec![
                    (1, s("1 Quay Street")),
                    (2, FieldValue::Scalar(Scalar::Int64(94110))),
                ],
            ),
        ),
        (4, FieldValue::map(tags)),
        (6, FieldValue::Scalar(Scalar::Uint64(4200))),
        (7, FieldValue::bytes(SECRET_BLOB)),
        (
            8,
            FieldValue::repeated(vec![
                FieldValue::Scalar(Scalar::Int32(7)),
                FieldValue::Scalar(Scalar::Int32(8)),
            ]),
        ),
        (9, s("4111")),
        (
            11,
            FieldValue::repeated((0..100).map(history_value).collect()),
        ),
        (12, FieldValue::repeated(users)),
        (13, FieldValue::map(m)),
    ]
    .into_iter()
    .collect();
    ProtoArc::from_node(Arc::new(ProtoNode::new(mode, fields, vec![])))
}

fn path(steps: Vec<PathStep>) -> FieldPath {
    FieldPath::new(steps)
}

fn f(n: u32) -> PathStep {
    PathStep::field(n)
}

fn last_ten() -> PathStep {
    PathStep::range(
        11,
        IndexRange {
            start: Some(-10),
            end: None,
            inclusive: false,
        },
    )
}

fn masks() -> Vec<Mask> {
    vec![
        Mask::selecting(vec![path(vec![PathStep::wildcard(2), f(1)])]),
        Mask::selecting(vec![path(vec![last_ten()])]),
        Mask::dropping(vec![path(vec![PathStep::wildcard(12), f(2)])]),
        Mask::new(
            vec![path(vec![f(12)])],
            vec![path(vec![PathStep::wildcard(12), f(2)])],
        ),
        Mask::selecting(vec![path(vec![PathStep::wildcard(13), f(1)])]),
        Mask::selecting(vec![path(vec![f(9)]), path(vec![f(10)])]),
        Mask::new(
            vec![path(vec![last_ten()]), path(vec![f(1)])],
            vec![path(vec![PathStep::index(11, 95)])],
        ),
    ]
}

fn wire(arc: &ProtoArc) -> Vec<u8> {
    let p = pool();
    let desc = p.message_by_name("acme.Order").unwrap();
    to_wire_with_scheme(&ExactScheme, &p, desc, arc).unwrap()
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

// ── Tests ────────────────────────────────────────────────────────────────────────────

/// The table built from the descriptor gives the same results as the hand-built one, and a
/// recursive schema is described once per message type.
#[test]
fn field_kinds_from_a_descriptor_match_the_hand_built_table() {
    let p = pool();
    let desc = p.message_by_name("acme.Order").unwrap();
    let from_desc = field_kinds(&p, desc).unwrap();
    let by_hand = hand_kinds();
    for mode in MODES {
        let arc = order(mode);
        for m in masks() {
            let a = arc.apply(&m, &from_desc).unwrap();
            let b = arc.apply(&m, &by_hand).unwrap();
            assert_eq!(a.tree_hash(), b.tree_hash(), "{mode} {m:?}");
            assert_eq!(wire(&a), wire(&b), "{mode} {m:?}");
        }
    }
    // Two members of the oneof `pay` are one group: both kept is refused.
    let both = ProtoArc::new(
        RedactionMode::None,
        [(9, s("4111")), (10, s("GB00"))].into_iter().collect(),
        vec![],
    );
    assert!(both.apply(&Mask::default(), &from_desc).is_err());

    let tree_desc = p.message_by_name("acme.Tree").unwrap();
    let tree_kinds = field_kinds(&p, tree_desc).unwrap();
    let leaf = node(RedactionMode::None, vec![(2, s("leaf"))]);
    let mid = node(
        RedactionMode::None,
        vec![(1, FieldValue::repeated(vec![leaf])), (2, s("mid"))],
    );
    let tree = ProtoArc::new(
        RedactionMode::None,
        [(1, FieldValue::repeated(vec![mid]))].into_iter().collect(),
        vec![],
    );
    let labels = tree
        .select(
            &[path(vec![
                PathStep::wildcard(1),
                PathStep::wildcard(1),
                f(2),
            ])],
            &tree_kinds,
        )
        .unwrap();
    assert!(!labels.nothing_set());
    assert!(!contains(
        &to_wire_with_scheme(&ExactScheme, &p, tree_desc, &labels).unwrap(),
        b"mid"
    ));
}

/// The proto `Mask` converts path by path, wildcards and ranges included; a malformed
/// element is refused.
#[test]
fn mask_from_proto_converts_select_and_drop() {
    let element = |n: i32, sub: Option<P>| proto::FieldPathElement {
        field_number: Some(n),
        subscript: sub,
        ..Default::default()
    };
    let path_of = |elements: Vec<proto::FieldPathElement>| proto::FieldPath {
        elements,
        ..Default::default()
    };
    let m = proto::Mask {
        select: vec![
            path_of(vec![element(12, None)]),
            path_of(vec![element(
                11,
                Some(P::Range(Box::new(proto::IndexRange {
                    start: Some(-10),
                    ..Default::default()
                }))),
            )]),
        ],
        drop: vec![path_of(vec![
            element(12, Some(P::Wildcard(Box::default()))),
            element(2, None),
        ])],
        ..Default::default()
    };
    let converted = mask_from_proto(&m).unwrap();
    assert_eq!(
        converted,
        Mask::new(
            vec![path(vec![f(12)]), path(vec![last_ten()])],
            vec![path(vec![PathStep::wildcard(12), f(2)])],
        )
    );
    assert_eq!(
        converted.drop[0].steps()[0].subscript,
        Some(Subscript::Wildcard)
    );
    let bad = proto::Mask {
        select: vec![path_of(vec![element(0, None)])],
        ..Default::default()
    };
    assert!(matches!(
        mask_from_proto(&bad),
        Err(PathError::InvalidArgument(_))
    ));
}

/// Mask case 4: one `Mask` and the chain give the same root and the same materialized bytes.
#[test]
fn a7_4_one_mask_and_the_chain_materialize_the_same_bytes() {
    let p = pool();
    let desc = p.message_by_name("acme.Order").unwrap();
    let kinds = field_kinds(&p, desc).unwrap();
    for mode in MODES {
        let arc = order(mode);
        let users = path(vec![f(12)]);
        let ssn = path(vec![PathStep::wildcard(12), f(2)]);
        let once = arc
            .apply(&Mask::new(vec![users.clone()], vec![ssn.clone()]), &kinds)
            .unwrap();
        let chained = arc
            .select(&[users], &kinds)
            .unwrap()
            .drop(&[ssn], &kinds)
            .unwrap();
        assert_eq!(once.tree_hash(), chained.tree_hash(), "{mode}");
        assert_eq!(wire(&once), wire(&chained), "{mode}");
    }
}

/// Mask case 7: materializing a result to protobuf bytes omits stubs, re-indexes stubbed
/// lists from 0 and holds no planted secret.
#[test]
fn a7_7_materializing_omits_stubs_and_reindexes_stubbed_lists() {
    let p = pool();
    let desc = p.message_by_name("acme.Order").unwrap();
    let kinds = field_kinds(&p, desc).unwrap();
    for mode in MODES {
        let arc = order(mode);
        let control = wire(&arc);
        for secret in [SSN_PREFIX, SECRET_W, SECRET_BLOB] {
            assert!(contains(&control, secret), "the fixture lost a secret");
        }
        for (i, m) in masks().into_iter().enumerate() {
            let out = arc.apply(&m, &kinds).unwrap();
            let bytes = wire(&out);
            // Mask 2 drops only the ssns and keeps the rest.
            let hidden: &[&[u8]] = if i == 2 {
                &[SSN_PREFIX]
            } else {
                &[SSN_PREFIX, SECRET_W, SECRET_BLOB]
            };
            for &secret in hidden {
                assert!(!contains(&bytes, secret), "{mode} {m:?} leaked {secret:?}");
            }
        }

        // The last ten: under PLAIN_HASH the 90 stubs are left out, so the bytes hold ten
        // elements at positions 0..10; under NONE the 90 placeholders are real elements.
        let out = arc
            .apply(&Mask::selecting(vec![path(vec![last_ten()])]), &kinds)
            .unwrap();
        let back = from_wire(&p, desc, &wire(&out), RedactionMode::None).unwrap();
        let Some(FieldValue::Repeated(items)) = back.root().get_field(11) else {
            panic!("history")
        };
        let tail: Vec<FieldValue> = (90..100).map(history_value).collect();
        match mode {
            PH => assert_eq!(items.as_ref(), tail.as_slice()),
            _ => {
                assert_eq!(items.len(), 100);
                assert_eq!(&items[90..], tail.as_slice());
            }
        }
        assert_eq!(back.root().fields().len(), 1, "{mode}: only history");

        // An element stub inside a kept list and a map entry stub are left out too.
        let out = arc
            .apply(
                &Mask::dropping(vec![
                    path(vec![PathStep::index(8, 0)]),
                    path(vec![PathStep::key(13, "b")]),
                ]),
                &kinds,
            )
            .unwrap();
        let back = from_wire(&p, desc, &wire(&out), RedactionMode::None).unwrap();
        let Some(FieldValue::Repeated(codes)) = back.root().get_field(8) else {
            panic!("codes")
        };
        let expected_codes = match mode {
            PH => vec![FieldValue::Scalar(Scalar::Int32(8))],
            _ => vec![
                FieldValue::Scalar(Scalar::Int32(0)),
                FieldValue::Scalar(Scalar::Int32(8)),
            ],
        };
        assert_eq!(codes.as_ref(), expected_codes.as_slice(), "{mode}");
        let Some(FieldValue::Map(entries)) = back.root().get_field(13) else {
            panic!("m")
        };
        assert!(!entries.contains_key(&MapKey::from("b")), "{mode}");
        assert_eq!(entries.len(), 2);
    }
}
