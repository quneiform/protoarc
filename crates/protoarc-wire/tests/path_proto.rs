// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Wire compatibility: `protoarc.FieldPath` reads bytes written under
//! `buf.validate.FieldPath` and writes them back byte-identically, and converting
//! proto -> Rust path -> proto is the identity.
//!
//! The reference bytes were generated once from `buf/validate/validate.proto` with the
//! protoc that `protoc-bin-vendored` 3.3.0 ships (libprotoc 36.2), one text-format case per
//! line, e.g.:
//!
//! ```sh
//! printf 'elements { field_number: 5 index: 2 }' \
//!   | protoc --encode=buf.validate.FieldPath -I <dir holding buf/validate/validate.proto> \
//!       -I <protoc-bin-vendored include> buf/validate/validate.proto | xxd -p
//! ```
//!
//! The text-format input of each case is beside its hex below.

use buffa::Message;
use buffa_descriptor::generated::descriptor::field_descriptor_proto::Type as FType;
use protoarc_rule::{FieldPath as StructuralFieldPath, IndexRange, MapKey, PathStep, Subscript};
use protoarc_wire::proto::{self, field_path_element::Subscript as P};
use protoarc_wire::{PathElement, PathError};

fn hex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2), "odd hex {s}");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

/// (what, text-format input to protoc, bytes protoc wrote under buf.validate.FieldPath).
/// One case per `FieldPathElement` field kind: numbers 1-5, each subscript arm 6-10, and an
/// element with no subscript set; then zero values under explicit presence, V1's inner path
/// and a two-element path.
const BUF_VALIDATE_CASES: &[(&str, &str, &str)] = &[
    (
        "field_number (1)",
        "elements { field_number: 3 }",
        "0a020803",
    ),
    (
        "field_name (2)",
        r#"elements { field_name: "lines" }"#,
        "0a0712056c696e6573",
    ),
    (
        "field_type (3)",
        "elements { field_type: TYPE_MESSAGE }",
        "0a02180b",
    ),
    (
        "key_type (4)",
        "elements { key_type: TYPE_STRING }",
        "0a022009",
    ),
    (
        "value_type (5)",
        "elements { value_type: TYPE_INT64 }",
        "0a022803",
    ),
    (
        "index (6)",
        "elements { field_number: 5 index: 2 }",
        "0a0408053002",
    ),
    (
        "bool_key (7)",
        "elements { field_number: 6 bool_key: true }",
        "0a0408063801",
    ),
    (
        "int_key (8)",
        "elements { field_number: 6 int_key: -7 }",
        "0a0d080640f9ffffffffffffffff01",
    ),
    (
        "uint_key (9)",
        "elements { field_number: 6 uint_key: 42 }",
        "0a040806482a",
    ),
    (
        "string_key (10)",
        r#"elements { field_number: 6 string_key: "k" }"#,
        "0a05080652016b",
    ),
    (
        "subscript unset",
        r#"elements { field_number: 5 field_name: "lines" field_type: TYPE_MESSAGE }"#,
        "0a0b080512056c696e6573180b",
    ),
    (
        "explicit zero values",
        r#"elements { field_number: 0 field_name: "" index: 0 }"#,
        "0a06080012003000",
    ),
    (
        "bool_key false",
        "elements { field_number: 6 bool_key: false }",
        "0a0408063800",
    ),
    ("V1 inner path", "elements { field_number: 2 }", "0a020802"),
    (
        "two elements, every field",
        r#"elements { field_number: 6 field_name: "tags" field_type: TYPE_MESSAGE key_type: TYPE_STRING value_type: TYPE_INT32 string_key: "k" } elements { field_number: 1 index: 0 }"#,
        "0a110806120474616773180b2009280552016b0a0408013000",
    ),
];

#[test]
fn buf_validate_bytes_decode_and_reencode_byte_identically() {
    for (what, _text, h) in BUF_VALIDATE_CASES {
        let bytes = hex(h);
        let path = proto::FieldPath::decode_from_slice(&bytes)
            .unwrap_or_else(|e| panic!("{what}: decode: {e}"));
        assert_eq!(path.encode_to_vec(), bytes, "{what}: re-encode");
    }
}

#[test]
fn decoded_values_match_buf_validate_numbers_and_types() {
    let one = |h: &str| {
        let p = proto::FieldPath::decode_from_slice(&hex(h)).unwrap();
        assert_eq!(p.elements.len(), 1);
        p.elements[0].clone()
    };
    assert_eq!(one("0a020803").field_number, Some(3));
    assert_eq!(
        one("0a0712056c696e6573").field_name.as_deref(),
        Some("lines")
    );
    assert_eq!(one("0a02180b").field_type, Some(FType::TYPE_MESSAGE));
    assert_eq!(one("0a022009").key_type, Some(FType::TYPE_STRING));
    assert_eq!(one("0a022803").value_type, Some(FType::TYPE_INT64));
    assert_eq!(one("0a0408053002").subscript, Some(P::Index(2)));
    assert_eq!(one("0a0408063801").subscript, Some(P::BoolKey(true)));
    assert_eq!(
        one("0a0d080640f9ffffffffffffffff01").subscript,
        Some(P::IntKey(-7))
    );
    assert_eq!(one("0a040806482a").subscript, Some(P::UintKey(42)));
    assert_eq!(
        one("0a05080652016b").subscript,
        Some(P::StringKey("k".into()))
    );
    assert_eq!(one("0a0b080512056c696e6573180b").subscript, None);
    // Explicit presence, as with buf.validate's proto2 `optional`: zero values are present.
    let zeros = one("0a06080012003000");
    assert_eq!(zeros.field_number, Some(0));
    assert_eq!(zeros.field_name.as_deref(), Some(""));
    assert_eq!(zeros.subscript, Some(P::Index(0)));
}

#[test]
fn v1_inner_path_bytes() {
    // Canonical-encoding vector V1's inner FieldPath: one element, field_number 2.
    let bytes = [0x0a, 0x02, 0x08, 0x02];
    let path = proto::FieldPath::decode_from_slice(&bytes).unwrap();
    assert_eq!(path.elements[0].field_number, Some(2));
    assert_eq!(path.encode_to_vec(), bytes);
}

#[test]
fn unknown_closed_enum_number_survives_as_unknown_field() {
    // field_type = 99 is not a FieldDescriptorProto.Type value. The enum is closed (proto2),
    // so the number goes to unknown fields and is written back unchanged.
    let bytes = hex("0a021863");
    let path = proto::FieldPath::decode_from_slice(&bytes).unwrap();
    assert_eq!(path.elements[0].field_type, None);
    assert_eq!(path.encode_to_vec(), bytes);
}

fn wildcard_and_range_cases() -> Vec<(&'static str, proto::FieldPath)> {
    let el = |n: i32, sub: P| proto::FieldPathElement {
        field_number: Some(n),
        subscript: Some(sub),
        ..Default::default()
    };
    let range = |start: Option<i64>, end: Option<i64>, inclusive: bool| {
        P::Range(Box::new(proto::IndexRange {
            start,
            end,
            inclusive,
            ..Default::default()
        }))
    };
    let path = |elements: Vec<proto::FieldPathElement>| proto::FieldPath {
        elements,
        ..Default::default()
    };
    vec![
        ("wildcard", path(vec![el(5, P::Wildcard(Box::default()))])),
        (
            "range 2..5",
            path(vec![el(5, range(Some(2), Some(5), false))]),
        ),
        (
            "range 2..=4",
            path(vec![el(5, range(Some(2), Some(4), true))]),
        ),
        (
            "range -10..",
            path(vec![el(5, range(Some(-10), None, false))]),
        ),
        ("range ..", path(vec![el(5, range(None, None, false))])),
        (
            "wildcard then field then range",
            path(vec![
                el(6, P::Wildcard(Box::default())),
                proto::FieldPathElement {
                    field_number: Some(1),
                    field_name: Some("sku".into()),
                    ..Default::default()
                },
                el(3, range(Some(0), Some(0), true)),
            ]),
        ),
    ]
}

#[test]
fn proto_to_rust_path_to_proto_is_the_identity() {
    let mut cases: Vec<(String, proto::FieldPath)> = BUF_VALIDATE_CASES
        .iter()
        .map(|(what, _, h)| {
            (
                (*what).to_string(),
                proto::FieldPath::decode_from_slice(&hex(h)).unwrap(),
            )
        })
        .collect();
    cases.extend(
        wildcard_and_range_cases()
            .into_iter()
            .map(|(w, p)| (w.to_string(), p)),
    );
    for (what, original) in cases {
        let rust = PathElement::from_proto_path(&original).unwrap();
        let back = PathElement::to_proto_path(&rust).unwrap();
        assert_eq!(back, original, "{what}: value");
        assert_eq!(
            back.encode_to_vec(),
            original.encode_to_vec(),
            "{what}: bytes"
        );
        // The bytes decode to the same Rust path again.
        let again = proto::FieldPath::decode_from_slice(&back.encode_to_vec()).unwrap();
        assert_eq!(
            PathElement::from_proto_path(&again).unwrap(),
            rust,
            "{what}: re-decode"
        );
    }
}

#[test]
fn wildcard_and_range_wire_bytes() {
    let one = |p: &proto::FieldPath| p.encode_to_vec();
    let cases = wildcard_and_range_cases();
    // elements { field_number: 5 wildcard {} }: 0a 04 | 08 05 | 5a 00
    assert_eq!(one(&cases[0].1), hex("0a0408055a00"));
    // range { start: 2 end: 5 }: 62 04 | 08 02 | 10 05 (inclusive false is not written)
    assert_eq!(one(&cases[1].1), hex("0a080805620408021005"));
    // range { start: 2 end: 4 inclusive: true }: ... 18 01
    assert_eq!(one(&cases[2].1), hex("0a0a08056206080210041801"));
    // range {} : 62 00
    assert_eq!(one(&cases[4].1), hex("0a0408056200"));
}

#[test]
fn rust_elements_convert_to_and_from_the_structural_path() {
    let structural = StructuralFieldPath::new(vec![
        PathStep::index(5, 2),
        PathStep::key(6, MapKey::String("k".into())),
        PathStep::wildcard(7),
        PathStep::range(
            8,
            IndexRange {
                start: Some(-10),
                end: None,
                inclusive: false,
            },
        ),
        PathStep::field(1),
    ]);
    let elements = PathElement::from_structural(&structural).unwrap();
    assert_eq!(elements[2].subscript, Some(Subscript::Wildcard));
    assert_eq!(PathElement::to_structural(&elements).unwrap(), structural);
    // Through the proto and back.
    let proto = PathElement::to_proto_path(&elements).unwrap();
    let back = PathElement::from_proto_path(&proto).unwrap();
    assert_eq!(PathElement::to_structural(&back).unwrap(), structural);
}

#[test]
fn byte_range_proto_and_structural_roundtrip() {
    use protoarc_wire::ByteRange;
    for structural in [
        StructuralFieldPath::new(vec![PathStep::byte_range(3, ByteRange::bounded(64, 128))]),
        StructuralFieldPath::new(vec![
            PathStep::key(1, MapKey::Uint(42)).with_byte_range(ByteRange::bounded(64, 128)),
        ]),
        StructuralFieldPath::new(vec![
            PathStep::wildcard(1).with_byte_range(ByteRange::from(4096)),
        ]),
    ] {
        let elements = PathElement::from_structural(&structural).unwrap();
        let proto = PathElement::to_proto_path(&elements).unwrap();
        let wire = proto.encode_to_vec();
        let decoded = proto::FieldPath::decode_from_slice(&wire).unwrap();
        let back_elems = PathElement::from_proto_path(&decoded).unwrap();
        assert_eq!(PathElement::to_structural(&back_elems).unwrap(), structural);
    }
}

#[test]
fn unknown_fields_are_refused_by_the_rust_conversion() {
    // `PathElement` has no place for unknown fields, so `from_proto_path` refuses them rather
    // than drop them; the generated message still writes them back (see the test above).
    let cases: &[(&str, &str, Option<i32>, &str)] = &[
        // elements { field_type: 99 }: an unknown closed-enum number.
        ("field_type 99", "0a021863", None, "FieldPathElement"),
        // elements { field_number: 5, <field 15 varint 1> }
        (
            "element field 15",
            "0a0408057801",
            Some(5),
            "FieldPathElement",
        ),
        // elements { field_number: 5, wildcard { <field 1 varint 1> } }
        ("wildcard field 1", "0a0608055a020801", Some(5), "Wildcard"),
        // elements { field_number: 5, range { <field 9 varint 1> } }
        ("range field 9", "0a06080562024801", Some(5), "IndexRange"),
        // <FieldPath field 2 varint 1>
        ("path field 2", "1001", None, "FieldPath"),
    ];
    for (what, h, field_number, message) in cases {
        let bytes = hex(h);
        let path = proto::FieldPath::decode_from_slice(&bytes).unwrap();
        assert_eq!(path.encode_to_vec(), bytes, "{what}: the proto keeps them");
        assert_eq!(
            PathElement::from_proto_path(&path).unwrap_err(),
            PathError::UnknownFields {
                field_number: *field_number,
                message: (*message).to_string(),
            },
            "{what}"
        );
    }
}

#[test]
fn bundled_path_proto_matches_workspace_root() {
    let manifest_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    for rel in [
        "protoarc/path.proto",
        "protoarc/mask_algebra.proto",
        "protoarc/derived_index.proto",
    ] {
        let local = manifest_dir.join("proto").join(rel);
        let root = manifest_dir.join("../../proto").join(rel);
        assert!(
            local.exists(),
            "bundled proto missing at {}",
            local.display()
        );
        if root.exists() {
            let local_bytes = std::fs::read(&local).expect("read bundled proto");
            let root_bytes = std::fs::read(&root).expect("read root proto");
            assert_eq!(
                local_bytes, root_bytes,
                "crates/protoarc-wire/proto/{rel} drifted from proto/{rel}"
            );
        }
    }
}
