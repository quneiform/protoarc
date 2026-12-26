// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! One value has one root, whichever encoding it came from.

mod common;

use std::sync::Arc;

use DerForm::*;
use common::{
    Rule, X509, corpus, decode_lowered, decode_rules, implicit, lowering, message, plain, pool,
    refused_at, value, with_default,
};
use protoarc_arcstar::Step::Field as F;
use protoarc_arcstar::{Decoded, DerForm};
use protoarc_tree::{FieldValue, ProtoArc, RedactionMode, Scalar};
use protoarc_wire::{CanonicalScheme, from_wire_with_scheme, to_wire_with_scheme};

const REQUIRED: &[(&str, u32, Rule)] = &[
    ("Required", 1, plain(BOOLEAN)),
    ("Required", 2, plain(INTEGER)),
    ("Required", 3, plain(OCTET_STRING)),
    ("Required", 4, plain(SEQUENCE_OF)),
    ("Required", 5, plain(SEQUENCE)),
    ("Required", 6, plain(INTEGER)),
];

const OPTIONAL: &[(&str, u32, Rule)] = &[
    ("Optional", 1, plain(BOOLEAN)),
    ("Optional", 2, plain(INTEGER)),
    ("Optional", 3, plain(OCTET_STRING)),
    ("Optional", 4, plain(CHOICE)),
    ("Optional", 5, plain(SEQUENCE)),
    ("Set", 1, plain(SET_OF)),
];

#[test]
fn root_equals_canonical_proto() {
    let x509 = X509::new();
    for mode in [RedactionMode::None, RedactionMode::PlainHash] {
        let mut same = 0;
        for (n, der) in corpus().iter().enumerate() {
            let node = x509.decode_in(der, mode).expect("decodes").node;
            let arc = ProtoArc::from_node(Arc::new(node));
            let (pool, desc) = (&x509.pool, x509.desc());
            let wire = to_wire_with_scheme(&CanonicalScheme, pool, desc, &arc).expect("writes");
            let back = from_wire_with_scheme(&CanonicalScheme, pool, desc, &wire, mode)
                .expect("canonical wire");
            assert_eq!(arc.tree_hash(), back.tree_hash(), "certificate {n}");
            same += 1;
        }
        assert_eq!(
            same,
            if common::is_internal_roots_corpus() {
                123
            } else {
                36
            }
        );
    }
}

/// The root of `decoded` and that of the canonical proto wire `wire`.
fn roots(name: &str, decoded: Decoded, wire: &[u8]) -> [protoarc_tree::TreeHash; 2] {
    let pool = pool();
    let desc = message(&pool, &format!("der.test.{name}"));
    let proto = from_wire_with_scheme(&CanonicalScheme, &pool, desc, wire, RedactionMode::None)
        .expect("canonical wire");
    [decoded.node.tree_hash(), proto.tree_hash()]
}

#[test]
fn defaults_in_implicit_fields_are_absent() {
    // FALSE, 0, no octets, an empty list, an empty message, 0.
    let der = [0x30, 15, 1, 1, 0, 2, 1, 0, 4, 0, 0x30, 0, 0x30, 0, 2, 1, 0];
    let decoded = decode_rules(REQUIRED, "Required", &der).expect("decodes");
    let present: Vec<u32> = decoded.node.fields().keys().copied().collect();
    assert_eq!(present, [5]);
    // The bytes are there, so the spans are.
    assert_eq!(decoded.spans.len(), 7);
    let [ours, protos] = roots("Required", decoded, &[0x2a, 0]);
    assert_eq!(ours, protos);
}

#[test]
fn other_values_in_implicit_fields_are_present() {
    let der = [
        0x30, 19, 1, 1, 0xff, 2, 1, 7, 4, 1, 9, 0x30, 3, 2, 1, 0, 0x30, 0, 2, 1, 0xff,
    ];
    let decoded = decode_rules(REQUIRED, "Required", &der).expect("decodes");
    let wire = [8, 1, 16, 7, 26, 1, 9, 34, 1, 0, 42, 0, 48, 1];
    let [ours, protos] = roots("Required", decoded, &wire);
    assert_eq!(ours, protos);
}

#[test]
fn a_missing_required_element_is_refused() {
    // Position of the element that is there instead, or the end of the sequence.
    let cases: [(&[u8], u64, &str); 4] = [
        (&[0x30, 9, 2, 1, 0, 4, 0, 0x30, 0, 0x30, 0], 2, "1"),
        (&[0x30, 9, 1, 1, 0, 4, 0, 0x30, 0, 0x30, 0], 5, "2"),
        (&[0x30, 6, 1, 1, 0, 2, 1, 0], 8, "3"),
        // A message field has presence in proto, but only `optional` makes it OPTIONAL.
        (&[0x30, 10, 1, 1, 0, 2, 1, 0, 4, 0, 0x30, 0], 12, "5"),
    ];
    for (der, at, path) in cases {
        let refused = refused_at(decode_rules(REQUIRED, "Required", der));
        assert_eq!(refused, (at, path.into()), "{der:?}");
    }
}

#[test]
fn an_optional_element_is_absent_or_present() {
    let none = decode_rules(OPTIONAL, "Optional", &[0x30, 0]).expect("decodes");
    assert!(none.node.fields().is_empty());

    // 0, no octets, an empty set and an empty message are values here.
    let der = [0x30, 9, 2, 1, 0, 4, 0, 0x31, 0, 0x30, 0];
    let some = decode_rules(OPTIONAL, "Optional", &der).expect("decodes");
    let present: Vec<u32> = some.node.fields().keys().copied().collect();
    assert_eq!(present, [2, 3, 4, 5]);
    let zero = FieldValue::Scalar(Scalar::Uint64(0));
    assert_eq!(value(&some.node, &[F(2)]), Some(&zero));
    let [ours, protos] = roots("Optional", some, &[16, 0, 26, 0, 34, 0, 42, 0]);
    assert_eq!(ours, protos);
}

#[test]
fn an_optional_boolean_without_a_default_can_be_false() {
    let no = decode_rules(OPTIONAL, "Optional", &[0x30, 3, 1, 1, 0]).expect("decodes");
    let expected = FieldValue::Scalar(Scalar::Bool(false));
    assert_eq!(value(&no.node, &[F(1)]), Some(&expected));
    let [ours, protos] = roots("Optional", no, &[8, 0]);
    assert_eq!(ours, protos);
}

#[test]
fn a_default_written_out_is_refused() {
    let decode = |number, content: &[u8], der: &[u8]| {
        let lowering = lowering("der.test", OPTIONAL);
        let lowering = with_default(lowering, "der.test.Optional", number, content);
        decode_lowered(lowering, "der.test.Optional", der)
    };
    for (number, default, der) in [
        (1, &[0xff][..], &[0x30, 3, 1, 1, 0xff][..]),
        (2, &[1, 0], &[0x30, 4, 2, 2, 1, 0]),
        (3, &[], &[0x30, 2, 4, 0]),
        (5, &[], &[0x30, 2, 0x30, 0]),
    ] {
        let refused = refused_at(decode(number, default, der));
        assert_eq!(refused, (2, number.to_string()), "{der:?}");
    }
    decode(2, &[1, 0], &[0x30, 3, 2, 1, 0]).expect("another number");
    decode(2, &[1, 0], &[0x30, 0]).expect("left out");
    // The position of the element, not of the sequence.
    let refused = refused_at(decode(3, &[7], &[0x30, 6, 2, 1, 0, 4, 1, 7]));
    assert_eq!(refused, (5, "3".into()));
}

#[test]
fn presence_follows_the_syntax_of_the_file() {
    for package in ["der.proto2", "der.edition"] {
        let fields = [
            ("Labels", 1, implicit(1, SEQUENCE)),
            ("Labels", 2, plain(SEQUENCE)),
        ];
        let decode = |der: &[u8]| {
            decode_lowered(
                lowering(package, &fields),
                &format!("{package}.Labels"),
                der,
            )
        };
        decode(&[0x30, 4, 0xa1, 0, 0x30, 0]).expect("both");
        let one = decode(&[0x30, 2, 0x30, 0]).expect("without the optional one");
        assert_eq!(one.node.fields().keys().collect::<Vec<_>>(), [&2]);
        assert_eq!(refused_at(decode(&[0x30, 2, 0xa1, 0])), (4, "2".into()));
    }
}
