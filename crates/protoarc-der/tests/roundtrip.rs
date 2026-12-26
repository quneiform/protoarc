// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! `to_der` is the inverse of `from_der`, and refuses every node that `from_der` never gives.

mod common;

use std::collections::BTreeMap;

use DerForm::*;
use common::{
    Codec, KIND, Rule, X509, corpus, explicit, implicit, lowering, plain, start, tlv, unwritable,
    with_default,
};
use protoarc_arcstar::DerForm;
use protoarc_arcstar::Step::{Decoded as D, Field as F, Index as I};
use protoarc_der::{DerError, DerScheme};
use protoarc_tree::{
    ColdCollection, ColdRef, FieldKindTag, FieldValue, NodeKind, NodeRef, ProtoNode, RedactionMode,
    Scalar, Stub, TreeHash, UnknownField, WireType, provisional_chunk_config,
};
use protoarc_wire::{EncodingScheme, SchemeError};

const OPTIONAL: &[(&str, u32, Rule)] = &[
    ("Optional", 1, plain(BOOLEAN)),
    ("Optional", 2, explicit(0, INTEGER)),
    ("Optional", 3, implicit(40, OCTET_STRING)),
    ("Optional", 4, plain(CHOICE)),
    ("Optional", 5, plain(SEQUENCE)),
    ("Set", 1, plain(SET_OF)),
];
const REQUIRED: &[(&str, u32, Rule)] = &[
    ("Required", 1, plain(BOOLEAN)),
    ("Required", 2, plain(INTEGER)),
    ("Required", 3, plain(OCTET_STRING)),
    ("Required", 4, plain(SEQUENCE_OF)),
    ("Required", 5, plain(SEQUENCE)),
    ("Required", 6, plain(INTEGER)),
];
const WIDE: &[(&str, u32, Rule)] = &[
    ("WideIntegers", 1, plain(INTEGER)),
    ("WideIntegers", 2, plain(INTEGER)),
    ("WideIntegers", 3, explicit(0, INTEGER)),
    ("WideIntegers", 4, explicit(1, INTEGER)),
];
const HELD: &[(&str, u32, Rule)] = &[
    ("NestedHeld", 1, plain(OCTET_STRING)),
    ("NestedHeld", 2, plain(OCTET_STRING)),
    ("HeldChoice", 1, plain(SEQUENCE)),
];
const ATTRIBUTE: &[(&str, u32, Rule)] = &[("Attribute", 1, KIND), ("Attribute", 2, plain(ANY))];

fn rules(name: &str, fields: &[(&str, u32, Rule)]) -> Codec {
    Codec::new(lowering("der.test", fields), &format!("der.test.{name}"))
}

/// `Optional` with a DEFAULT for each element whose form can have one.
fn defaults() -> Codec {
    let mut lowering = lowering("der.test", OPTIONAL);
    for (number, content) in [(1, &[0][..]), (2, &[7]), (3, b"x"), (5, &[])] {
        lowering = with_default(lowering, "der.test.Optional", number, content);
    }
    Codec::new(lowering, "der.test.Optional")
}

/// `Value` with arm `n` in the explicit tag `n`.
fn values() -> Codec {
    let forms = [
        BOOLEAN,
        INTEGER,
        INTEGER,
        INTEGER,
        INTEGER,
        INTEGER,
        INTEGER,
        INTEGER,
        OCTET_STRING,
        DER_FORM_UNSPECIFIED,
        DER_FORM_UNSPECIFIED,
        DER_FORM_UNSPECIFIED,
        DER_FORM_UNSPECIFIED,
        ANY,
    ];
    let arms = (1..)
        .zip(forms)
        .map(|(n, form)| ("Value", n, explicit(n, form)));
    let fields: Vec<_> = [("Value", 0, plain(CHOICE))]
        .into_iter()
        .chain(arms)
        .collect();
    rules("Value", &fields)
}

/// `WideIntegers` with DEFAULT -1 for `i128` and 200 for `u128`.
fn wide() -> Codec {
    let lowering = lowering("der.test", WIDE);
    let lowering = with_default(lowering, "der.test.WideIntegers", 3, &[0, 200]);
    let lowering = with_default(lowering, "der.test.WideIntegers", 4, &[0xff]);
    Codec::new(lowering, "der.test.WideIntegers")
}

fn attribute() -> Codec {
    rules("Attribute", ATTRIBUTE)
}

fn node<const N: usize>(fields: [(u32, FieldValue); N]) -> ProtoNode {
    ProtoNode::new(RedactionMode::None, BTreeMap::from(fields), Vec::new())
}
fn message(node: ProtoNode) -> FieldValue {
    FieldValue::Message(NodeRef::hot(node))
}
fn uint(value: u64) -> FieldValue {
    FieldValue::Scalar(Scalar::Uint64(value))
}
fn int(value: i64) -> FieldValue {
    FieldValue::Scalar(Scalar::Int64(value))
}
fn boolean(value: bool) -> FieldValue {
    FieldValue::Scalar(Scalar::Bool(value))
}
fn uints(values: &[u64]) -> FieldValue {
    FieldValue::repeated(values.iter().copied().map(uint).collect())
}

/// Checks that `to_der` refuses `node`, at `path`, for a reason that has `why` in it.
#[track_caller]
fn refuses(codec: &Codec, node: &ProtoNode, path: &str, why: &str) {
    let (at, reason) = unwritable(codec.encode(node));
    assert_eq!(at.to_string(), path, "{reason}");
    assert!(reason.contains(why), "{reason:?} does not say {why:?}");
}

#[test]
fn all_123_certificates_reencode_identically() {
    let x509 = X509::new();
    for mode in [RedactionMode::None, RedactionMode::PlainHash] {
        let mut same = 0;
        for (n, der) in corpus().iter().enumerate() {
            let decoded = x509.decode_in(der, mode).expect("decodes");
            let again = x509.encode(&decoded.node);
            assert_eq!(again.as_ref(), Ok(der), "certificate {n}");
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

#[test]
fn scheme_check_agrees_with_from_der() {
    let x509 = X509::new();
    let check = |der: &[u8]| x509.scheme.check(&x509.pool, x509.desc(), der);
    let certs = corpus();
    for (n, der) in certs.iter().enumerate() {
        assert_eq!(check(der), Ok(()), "certificate {n}");
    }
    // The serial's length in long form, with the enclosing lengths corrected.
    let mut der = certs[0].clone();
    let serial = start(&x509.decode(&der).expect("decodes"), &[F(1), F(2)]);
    der.splice(serial + 1..serial + 2, [0x81, der[serial + 1]]);
    for at in [0, 4] {
        assert_eq!(der[at + 1], 0x82);
        let len = u16::from_be_bytes([der[at + 2], der[at + 3]]) + 1;
        der[at + 2..at + 4].copy_from_slice(&len.to_be_bytes());
    }
    match check(&der) {
        Err(SchemeError::NonCanonical { offset, detail, .. }) => {
            assert_eq!(offset, 16);
            assert!(detail.contains("1.2"), "{detail}");
        }
        other => panic!("expected NonCanonical, got {other:?}"),
    }
}

#[test]
fn der_is_an_encoding_scheme() {
    let x509 = X509::new();
    let scheme: &dyn EncodingScheme = &x509.scheme;
    assert_eq!(scheme.name(), "protoarc.encoding.Der");
    assert_eq!(scheme.version(), "0.1.0");

    let der = corpus().remove(0);
    let decoded = x509.decode(&der).expect("decodes").node;
    let again = scheme.encode_node(&x509.pool, x509.desc(), &decoded);
    assert_eq!(again, Ok(der));
    // The path is in the error.
    let empty = scheme.encode_node(&x509.pool, x509.desc(), &node([(1, message(node([])))]));
    match empty {
        Err(SchemeError::Unsupported(why)) => assert!(why.contains("1.2"), "{why}"),
        other => panic!("expected Unsupported, got {other:?}"),
    }

    // A schema that the lowering does not describe.
    let other = DerScheme::new(lowering("der.test", OPTIONAL)).expect("a DER lowering");
    let result = other.check(&x509.pool, x509.desc(), &[]);
    assert!(matches!(result, Err(SchemeError::Unsupported(_))));
}

#[test]
fn integers_are_written_minimally() {
    let codec = values();
    for (arm, value, content) in [
        (2, uint(0), &[0][..]),
        (2, uint(127), &[0x7f]),
        (2, uint(128), &[0, 0x80]),
        (2, uint(255), &[0, 0xff]),
        (4, uint(256), &[1, 0]),
        (
            4,
            uint(u64::MAX),
            &[0, 255, 255, 255, 255, 255, 255, 255, 255],
        ),
        (3, int(0), &[0]),
        (3, int(-1), &[0xff]),
        (3, int(-128), &[0x80]),
        (3, int(-129), &[0xff, 0x7f]),
        (3, int(128), &[0, 0x80]),
        (5, int(i64::MIN), &[0x80, 0, 0, 0, 0, 0, 0, 0]),
        (5, int(i64::MAX), &[0x7f, 255, 255, 255, 255, 255, 255, 255]),
    ] {
        let node = node([(arm, value)]);
        let expected = tlv(0xa0 | arm as u8, &tlv(2, content));
        assert_eq!(codec.encode(&node), Ok(expected), "{node:?}");
    }
}

/// `low` after `fill`, `len` octets in all.
fn wide_octets(len: usize, fill: u8, low: &[u8]) -> FieldValue {
    let mut octets = vec![fill; len - low.len()];
    octets.extend(low);
    FieldValue::bytes(octets)
}

#[test]
fn a_stated_width_above_64_is_the_length_in_the_tree() {
    let codec = wide();
    let nodes = |u65, i65| node([(1, u65), (2, i65)]);
    let zero = || wide_octets(9, 0, &[]);
    // Zero has nine octets, so it is there although the field has no presence.
    let zeros = codec.decode(&[0x30, 6, 2, 1, 0, 2, 1, 0]).expect("zeros");
    assert_eq!(zeros.fields(), nodes(zero(), zero()).fields());
    refuses(&codec, &node([(2, zero())]), "1", "0 octets where");
    refuses(&codec, &node([(1, zero())]), "2", "0 octets where");
    refuses(
        &codec,
        &nodes(FieldValue::bytes([]), zero()),
        "1",
        "without presence",
    );

    let max = nodes(wide_octets(9, 0xff, &[]), zero());
    refuses(&codec, &max, "1", "72 bits where 65");
    let max = nodes(FieldValue::bytes([&[1][..], &[0xff; 8]].concat()), zero());
    let content = [&[1][..], &[0xff; 8]].concat();
    let der = tlv(0x30, &[tlv(2, &content), vec![2, 1, 0]].concat());
    assert_eq!(codec.encode(&max), Ok(der));
    for (octets, why) in [
        // The minimal content, one octet too many and one too few.
        (FieldValue::bytes([5]), "1 octets where"),
        (wide_octets(10, 0, &[5]), "10 octets where"),
        (wide_octets(8, 0, &[5]), "8 octets where"),
        // A bit above the width that is not the sign.
        (
            FieldValue::bytes([1, 0, 0, 0, 0, 0, 0, 0, 0]),
            "66 bits where 65",
        ),
        (
            FieldValue::bytes([0xfe, 0, 0, 0, 0, 0, 0, 0, 0]),
            "66 bits where 65",
        ),
        (
            FieldValue::bytes([0x7f, 255, 255, 255, 255, 255, 255, 255, 255]),
            "72 bits where 65",
        ),
    ] {
        refuses(&codec, &nodes(zero(), octets), "2", why);
    }
    let bad = FieldValue::bytes([2, 0, 0, 0, 0, 0, 0, 0, 0]);
    refuses(&codec, &nodes(bad, zero()), "1", "66 bits where 65");
}

#[test]
fn the_default_of_a_wide_integer_is_its_content() {
    let codec = wide();
    let with = |number, value| {
        let zero = || wide_octets(9, 0, &[]);
        node([(1, zero()), (2, zero()), (number, value)])
    };
    refuses(&codec, &with(3, wide_octets(16, 0, &[200])), "3", "DEFAULT");
    refuses(&codec, &with(4, wide_octets(16, 0xff, &[])), "4", "DEFAULT");
    // The same on the side of the bytes, at the element.
    for element in [&[0xa0, 4, 2, 2, 0, 200][..], &[0xa1, 3, 2, 1, 0xff]] {
        let der = tlv(0x30, &[&[2, 1, 0, 2, 1, 0], element].concat());
        let refusal = common::refusal(codec.decode(&der));
        assert_eq!(refusal.at, 8);
        assert!(refusal.why.contains("DEFAULT"), "{}", refusal.why);
    }
    for (number, value) in [
        (3, wide_octets(16, 0, &[201])),
        (4, wide_octets(16, 0, &[0xff])),
    ] {
        let node = with(number, value);
        let der = codec.encode(&node).expect("not the default");
        let back = codec.decode(&der).expect("decodes");
        assert_eq!(back.tree_hash(), node.tree_hash());
    }
}

#[test]
fn a_wide_integer_selects_by_its_value_in_the_tree() {
    let fields = |message: &'static str| {
        [
            (message, 1, plain(INTEGER)),
            (message, 2, plain(OCTET_STRING)),
            ("HeldOctets", 1, plain(OCTET_STRING)),
            ("HeldOctets", 2, plain(OCTET_STRING)),
        ]
    };
    let codec = rules("HeldByWide", &fields("HeldByWide"));
    for (id, arm) in [(5, 1), (0, 2)] {
        let der = [0x30, 8, 2, 1, id, 4, 3, 4, 1, 7];
        let node = codec.decode(&der).expect("decodes");
        let value = common::value(&node, &[F(2), F(arm)]);
        assert_eq!(value, Some(&FieldValue::bytes([7])));
        assert_eq!(codec.encode(&node), Ok(der.to_vec()));
    }
    // A key that is no value of the field would never be found.
    let codec = rules("HeldByContent", &fields("HeldByContent"));
    match codec.decode(&[0x30, 0]) {
        Err(DerError::Lowering(why)) => assert!(why.contains("1 octets where"), "{why}"),
        other => panic!("expected a lowering error, got {other:?}"),
    }
}

#[test]
fn lengths_and_tags_are_minimal() {
    let codec = rules("Optional", OPTIONAL);
    for len in [0, 0x7f, 0x80, 0xff, 0x100, 0xffff, 0x10000] {
        let octets = vec![7; len];
        let node = node([(3, FieldValue::bytes(&octets))]);
        // Tag 40 is in the long form.
        let element = [&[0x9f][..], &tlv(40, &octets)].concat();
        assert_eq!(codec.encode(&node), Ok(tlv(0x30, &element)), "{len}");
    }
    for (tag, octets) in [
        (30, &[0xbe][..]),
        (31, &[0xbf, 31]),
        (127, &[0xbf, 0x7f]),
        (128, &[0xbf, 0x81, 0]),
        (u32::MAX, &[0xbf, 0x8f, 0xff, 0xff, 0xff, 0x7f]),
    ] {
        let mut fields = OPTIONAL.to_vec();
        fields[1] = ("Optional", 2, explicit(tag, INTEGER));
        let codec = rules("Optional", &fields);
        let expected = tlv(0x30, &[octets, &[3, 2, 1, 5]].concat());
        assert_eq!(codec.encode(&node([(2, uint(5))])), Ok(expected), "{tag}");
    }
}

#[test]
fn an_absent_element_is_its_default_or_nothing() {
    let required = rules("Required", REQUIRED);
    let der = [0x30, 15, 1, 1, 0, 2, 1, 0, 4, 0, 0x30, 0, 0x30, 0, 2, 1, 0];
    let empty = message(node([]));
    let only_message = node([(5, empty.clone())]);
    assert_eq!(required.encode(&only_message), Ok(der.to_vec()));
    // A message field has presence, so its absence is not a value.
    refuses(&required, &node([]), "5", "not there");

    let optional = rules("Optional", OPTIONAL);
    assert_eq!(optional.encode(&node([])), Ok(vec![0x30, 0]));
    // An absent list in a message that is there is an empty list.
    let list = node([(4, empty)]);
    assert_eq!(optional.encode(&list), Ok(vec![0x30, 2, 0x31, 0]));
}

#[test]
fn a_default_that_the_tree_leaves_out_is_refused() {
    let codec = rules("Required", REQUIRED);
    for (number, value) in [
        (1, boolean(false)),
        (2, uint(0)),
        (3, FieldValue::bytes([])),
        (4, uints(&[])),
        (6, int(0)),
    ] {
        let node = node([(5, message(node([]))), (number, value)]);
        refuses(&codec, &node, &number.to_string(), "without presence");
    }
}

#[test]
fn a_default_that_der_leaves_out_is_refused() {
    let codec = defaults();
    for (number, default, other) in [
        (1, boolean(false), boolean(true)),
        (2, uint(7), uint(0)),
        (3, FieldValue::bytes(b"x"), FieldValue::bytes([])),
    ] {
        let node = |value| node([(number, value)]);
        refuses(&codec, &node(default), &number.to_string(), "DEFAULT");
        codec.encode(&node(other)).expect("not the default");
    }
    refuses(&codec, &node([(5, message(node([])))]), "5", "DEFAULT");
}

#[test]
fn content_that_der_does_not_have_is_refused() {
    let codec = values();
    let bytes = |octets: &[u8]| FieldValue::bytes(octets);
    for (arm, value, why) in [
        (2, uint(256), "9 bits where 8"),
        (3, int(32768), "17 bits where 16"),
        (6, bytes(&[0xff]), "1 octets where"),
        (7, bytes(&[0; 10]), "10 octets where"),
        (8, bytes(&[]), "without content"),
        (10, bytes(&[0x2a, 0x86]), "without an end"),
        (11, bytes(&[1, 1]), "unused bit"),
        (12, bytes(b"5001010000Z"), "digits"),
        (13, bytes(b"20500101000000.50Z"), "trailing zero"),
        // One whole value of a type that exists.
        (14, bytes(&[]), "tag"),
        (14, bytes(&[2]), "length"),
        (14, bytes(&[2, 2, 5]), "2 are stated"),
        (14, bytes(&[2, 1, 5, 0]), "1 octets after"),
        (14, bytes(&[0x24, 0]), "constructed"),
        (14, bytes(&[0x0f, 0]), "no universal type"),
        (14, bytes(&[2, 0x81, 1, 5]), "length"),
    ] {
        refuses(&codec, &node([(arm, value)]), &arm.to_string(), why);
    }
}

#[test]
fn a_value_of_another_type_is_refused() {
    let codec = values();
    let digest = node([]).tree_hash();
    let cold = || ColdRef::single(digest);
    let stub = |kind| FieldValue::Stub(Stub::value(kind, digest));
    for (arm, value) in [
        (1, uint(1)),
        (1, FieldValue::bytes([0xff])),
        (2, int(1)),
        (2, FieldValue::Scalar(Scalar::Uint32(1))),
        (3, uint(1)),
        (3, FieldValue::Scalar(Scalar::Enum(1))),
        (8, uint(1)),
        (9, FieldValue::string("a")),
        (9, uints(&[1])),
        (9, message(node([]))),
        (9, FieldValue::map(BTreeMap::new())),
        (14, uint(1)),
        (2, stub(FieldKindTag::Uint64)),
        (9, stub(FieldKindTag::BytesInline)),
        (9, FieldValue::ColdBytes(cold())),
        (9, FieldValue::ColdString(cold())),
        (
            9,
            FieldValue::ColdRepeated(ColdCollection::single(digest, 99)),
        ),
    ] {
        let node = node([(arm, value)]);
        refuses(&codec, &node, &arm.to_string(), "expected");
    }
    let codec = rules("Optional", OPTIONAL);
    for (number, value) in [
        (4, FieldValue::Message(NodeRef::cold(digest))),
        (5, FieldValue::Message(NodeRef::cold(digest))),
        (5, stub(FieldKindTag::Message)),
        (5, uint(1)),
    ] {
        let node = node([(number, value)]);
        refuses(&codec, &node, &number.to_string(), "expected");
    }
    let list = |entries| message(node([(1, entries)]));
    let hidden = FieldValue::repeated(vec![uint(1), stub(FieldKindTag::Uint64)]);
    refuses(&codec, &node([(4, list(hidden))]), "4.1[1]", "expected");
    let cold = FieldValue::ColdRepeated(ColdCollection::single(digest, 99));
    refuses(&codec, &node([(4, list(cold))]), "4.1", "expected");
}

#[test]
fn set_of_entries_out_of_order_are_refused() {
    let codec = rules("Optional", OPTIONAL);
    let set = |entries: &[u64]| node([(4, message(node([(1, uints(entries))])))]);
    codec.encode(&set(&[1, 1, 2, 256])).expect("ascending");
    refuses(&codec, &set(&[1, 3, 2]), "4.1[2]", "sorts before");
    // By encoding: 5 is shorter than 256.
    refuses(&codec, &set(&[256, 5]), "4.1[1]", "sorts before");
}

#[test]
fn a_choice_has_one_arm() {
    let codec = values();
    refuses(&codec, &node([]), "", "0 arms");
    refuses(
        &codec,
        &node([(1, boolean(true)), (2, uint(1))]),
        "",
        "2 arms",
    );
}

#[test]
fn a_held_value_is_the_selected_arm() {
    let codec = rules("NestedHeld", HELD);
    let choice = |arm| message(node([(1, message(arm))]));
    let id = |id: &str| FieldValue::bytes(id);
    let inner = node([(1, id("b")), (2, choice(node([])))]);
    // The inner id selects nothing, then the arm is not there.
    refuses(&codec, &inner, "2", "no case");
    let (path, _) = unwritable(codec.encode(&node([(1, id("a")), (2, choice(inner))])));
    assert_eq!(path.0, [F(2), D, F(1), F(2)]);
    let (path, why) = unwritable(codec.encode(&node([(1, id("a")), (2, message(node([])))])));
    assert_eq!(path.0, [F(2), D, F(1)], "{why}");

    // In X.509, move a key identifier to the arm for what no case names, and back.
    let x509 = X509::new();
    let der = corpus().remove(0);
    let decoded = x509.decode(&der).expect("decodes").node;
    let list = [F(1), F(10), F(1)];
    let held = |i: u32| [&list[..], &[I(i), F(3)]].concat();
    let i = (0..)
        .find(|i| common::value(&decoded, &[held(*i), vec![F(3)]].concat()).is_some())
        .expect("a key identifier");
    let moved = replace(&decoded, &held(i), &|value| {
        let FieldValue::Message(NodeRef::Hot(arms)) = value else {
            panic!("a held message")
        };
        message(node([(15, arms.get_field(3).expect("arm").clone())]))
    });
    let (path, why) = unwritable(x509.encode(&moved));
    assert_eq!(path.0, [held(i), vec![D]].concat());
    assert!(why.contains("arm 15"), "{why}");
}

#[test]
fn an_absent_selector_is_the_empty_key() {
    let codec = rules(
        "HeldByEmpty",
        &[
            ("HeldByEmpty", 1, plain(OCTET_STRING)),
            ("HeldByEmpty", 2, plain(OCTET_STRING)),
            ("HeldOctets", 1, plain(OCTET_STRING)),
            ("HeldOctets", 2, plain(OCTET_STRING)),
        ],
    );
    let held = |arm| (2, message(node([(arm, FieldValue::bytes([7]))])));
    let unnamed = node([held(1)]);
    let der = vec![0x30, 7, 4, 0, 4, 3, 4, 1, 7];
    assert_eq!(codec.encode(&unnamed), Ok(der.clone()));
    let back = codec.decode(&der).expect("decodes");
    assert_eq!(back.tree_hash(), unnamed.tree_hash());
    let (_, why) = unwritable(codec.encode(&node([held(2)])));
    assert!(why.contains("selects arm 1"), "{why}");
    let named = node([(1, FieldValue::bytes(b"a")), held(2)]);
    codec.encode(&named).expect("the named arm");
}

#[test]
fn the_limit_is_on_the_octets_written() {
    for (n, (codec, der)) in samples().iter().enumerate() {
        let node = codec.decode(der).expect("a sample");
        let len = der.len() as u64;
        for limit in [len, len + 1, u64::MAX] {
            assert_eq!(codec.encode_within(&node, limit).as_ref(), Ok(der), "{n}");
        }
        for limit in 0..len {
            let (_, why) = unwritable(codec.encode_within(&node, limit));
            assert!(why.contains(&format!("limit of {limit} octets")), "{why}");
        }
    }
}

/// `root` with the value at `path` replaced.
fn replace(
    root: &ProtoNode,
    path: &[protoarc_arcstar::Step],
    with: &dyn Fn(&FieldValue) -> FieldValue,
) -> ProtoNode {
    fn inside(
        value: &FieldValue,
        path: &[protoarc_arcstar::Step],
        with: &dyn Fn(&FieldValue) -> FieldValue,
    ) -> FieldValue {
        match (path.first(), value) {
            (None, value) => with(value),
            (Some(F(_)), FieldValue::Message(NodeRef::Hot(node))) => {
                message(replace(node, path, with))
            }
            (Some(I(i)), FieldValue::Repeated(entries)) => {
                let mut entries = entries.to_vec();
                let i = *i as usize;
                entries[i] = inside(&entries[i], &path[1..], with);
                FieldValue::repeated(entries)
            }
            other => panic!("cannot follow {other:?}"),
        }
    }
    let Some(F(number)) = path.first() else {
        panic!("a path starts at a field")
    };
    let mut fields = root.fields().clone();
    let value = fields.get_mut(number).expect("a value at the path");
    *value = inside(value, &path[1..], with);
    ProtoNode::new(root.mode(), fields, Vec::new())
}

#[test]
fn a_node_that_from_der_never_gives_is_refused() {
    let codec = rules("Optional", OPTIONAL);
    refuses(&codec, &node([(9, uint(1))]), "9", "no such field");

    let unknown = vec![UnknownField::new(77, WireType::Varint, vec![1])];
    let unknown = ProtoNode::new(RedactionMode::None, BTreeMap::new(), unknown);
    refuses(&codec, &unknown, "77", "unknown field");
    refuses(
        &codec,
        &node([(5, message(unknown))]),
        "5.77",
        "unknown field",
    );

    let bucket = ProtoNode::new_bucket(RedactionMode::None, BTreeMap::new());
    refuses(&codec, &node([(5, message(bucket))]), "5", "bucket");

    // One mode throughout, whichever it is.
    let plain = || ProtoNode::empty(RedactionMode::PlainHash);
    refuses(
        &codec,
        &node([(5, message(plain()))]),
        "5",
        "redaction mode",
    );
    let fields = BTreeMap::from([(5, message(plain()))]);
    let both = ProtoNode::new(RedactionMode::PlainHash, fields, Vec::new());
    assert_eq!(codec.encode(&both), Ok(vec![0x30, 2, 0x30, 0]));

    let mut config = provisional_chunk_config();
    config.chunk_size *= 2;
    let chunked = ProtoNode::with_chunk_config(
        NodeKind::Message,
        RedactionMode::None,
        BTreeMap::new(),
        Vec::new(),
        config,
    )
    .expect("a valid configuration");
    refuses(&codec, &chunked, "", "chunk");
}

#[test]
fn nesting_is_bounded_as_in_from_der() {
    let codec = rules("Nested", &[("Nested", 1, plain(SEQUENCE))]);
    let nest = |levels| (1..levels).fold(node([]), |inner, _| node([(1, message(inner))]));
    let der = codec.encode(&nest(64)).expect("64 levels");
    codec.decode(&der).expect("64 levels");
    let (path, why) = unwritable(codec.encode(&nest(65)));
    assert_eq!(path.0.len(), 64);
    assert!(why.contains("64"), "{why}");
}

/// `Strings`: every string type, and any other value in arm 9.
fn strings() -> Codec {
    let forms = [
        UTF8_STRING,
        NUMERIC_STRING,
        PRINTABLE_STRING,
        IA5_STRING,
        VISIBLE_STRING,
        TELETEX_STRING,
        UNIVERSAL_STRING,
        BMP_STRING,
        ANY,
    ];
    let arms = (1..)
        .zip(forms)
        .map(|(n, form)| ("Strings", n, plain(form)));
    let fields: Vec<_> = [("Strings", 0, plain(CHOICE))]
        .into_iter()
        .chain(arms)
        .collect();
    rules("Strings", &fields)
}

/// The tags of the string arms of `Strings`.
const STRING_TAGS: [u8; 8] = [12, 18, 19, 22, 26, 20, 28, 30];

#[test]
fn each_string_type_has_its_characters() {
    let codec = strings();
    // By X.680: digits and space; letters, digits and these; seven bits; seven bits that print.
    let printable = |c: u8| c.is_ascii_alphanumeric() || b" '()+,-./:=?".contains(&c);
    for octet in 0..=255u8 {
        let allowed = [
            octet < 0x80,
            octet.is_ascii_digit() || octet == b' ',
            printable(octet),
            octet < 0x80,
            (0x20..0x7f).contains(&octet),
            true,
        ];
        for ((arm, tag), allowed) in (1..).zip(STRING_TAGS).zip(allowed) {
            // Behind an octet that every type has.
            let content = [b'1', octet];
            let der = tlv(tag, &content);
            let value = match arm {
                1..=5 => String::from_utf8(content.to_vec())
                    .ok()
                    .map(FieldValue::string),
                _ => Some(FieldValue::bytes(content)),
            };
            if allowed {
                let node = codec.decode(&der).expect("decodes");
                assert_eq!(node.get_field(arm), value.as_ref(), "{arm} {octet:#x}");
                assert_eq!(codec.encode(&node), Ok(der));
            } else {
                let refused = common::refused_at(codec.decode(&der));
                assert_eq!(refused, (3, arm.to_string()), "{octet:#x}");
                if let Some(value) = value {
                    refuses(&codec, &node([(arm, value)]), &arm.to_string(), "octet 0x");
                }
            }
        }
    }
}

#[test]
fn string_contents_have_their_form() {
    let codec = strings();
    let text = "a\u{0}\u{e9}\u{20ac}\u{1f600}";
    let der = tlv(12, text.as_bytes());
    let decoded = codec.decode(&der).expect("UTF-8");
    assert_eq!(decoded.get_field(1), Some(&FieldValue::string(text)));
    assert_eq!(codec.encode(&decoded), Ok(der));
    // Overlong, a surrogate, a cut one: at the first octet of what is not a character.
    for wrong in [
        &[b'a', 0xc0, 0x80][..],
        &[b'a', 0xed, 0xa0, 0x80],
        &[b'a', 0xe2, 0x82],
    ] {
        let refused = common::refused_at(codec.decode(&tlv(12, wrong)));
        assert_eq!(refused, (3, "1".into()), "{wrong:x?}");
    }
    // A character above ASCII is of none of the other types on `string`.
    for (tag, arm) in [(18, 2), (19, 3), (22, 4), (26, 5)] {
        let refused = common::refused_at(codec.decode(&tlv(tag, "1\u{e9}".as_bytes())));
        assert_eq!(refused, (3, arm.to_string()));
        let value = FieldValue::string("1\u{e9}");
        refuses(&codec, &node([(arm, value)]), &arm.to_string(), "octet 0x");
    }
    // Four octets a character, and two. The first one missing is after the last there is.
    for (tag, arm, unit) in [(28, 7, 4), (30, 8, 2)] {
        for len in 0..9 {
            let content = vec![1; len];
            let der = tlv(tag, &content);
            let node = node([(arm, FieldValue::bytes(&content))]);
            if len.is_multiple_of(unit) {
                assert_eq!(codec.decode(&der).expect("whole").fields(), node.fields());
                assert_eq!(codec.encode(&node), Ok(der));
            } else {
                let refused = common::refused_at(codec.decode(&der));
                assert_eq!(refused, (2 + len as u64, arm.to_string()));
                refuses(&codec, &node, &arm.to_string(), "octets a character");
            }
        }
    }
    // An empty one is a value, and a constructed one is BER.
    for (arm, tag) in (1..).zip(STRING_TAGS) {
        let empty = codec.decode(&[tag, 0]).expect("empty");
        assert!(empty.get_field(arm).is_some());
        assert_eq!(codec.encode(&empty), Ok(vec![tag, 0]));
        let refused = common::refused_at(codec.decode(&[tag | 0x20, 0]));
        assert_eq!(refused, (0, arm.to_string()));
    }
}

#[test]
fn text_is_a_string_and_the_rest_are_bytes() {
    let codec = strings();
    for arm in 1..=5 {
        refuses(
            &codec,
            &node([(arm, FieldValue::bytes(b"1"))]),
            &arm.to_string(),
            "expected",
        );
    }
    for arm in 6..=9 {
        refuses(
            &codec,
            &node([(arm, FieldValue::string("1111"))]),
            &arm.to_string(),
            "expected",
        );
    }
    let fields = [
        ("Texts", 1, plain(PRINTABLE_STRING)),
        ("Texts", 2, plain(UTF8_STRING)),
    ];
    let lowering = with_default(lowering("der.test", &fields), "der.test.Texts", 2, b"en");
    let codec = Codec::new(lowering, "der.test.Texts");
    // Empty text in a field without presence is absent, and in an optional one it is a value.
    let empty = codec.decode(&[0x30, 4, 19, 0, 12, 0]).expect("decodes");
    assert_eq!(empty.fields(), node([(2, FieldValue::string(""))]).fields());
    assert_eq!(codec.encode(&empty), Ok(vec![0x30, 4, 19, 0, 12, 0]));
    refuses(
        &codec,
        &node([(1, FieldValue::string(""))]),
        "1",
        "without presence",
    );
    refuses(
        &codec,
        &node([(2, FieldValue::string("en"))]),
        "2",
        "DEFAULT",
    );
    let refused = common::refused_at(codec.decode(&[0x30, 6, 19, 0, 12, 2, b'e', b'n']));
    assert_eq!(refused, (4, "2".into()));
}

#[test]
fn the_last_arm_takes_every_other_tag() {
    let codec = strings();
    for (first, constructed) in (0..=255u8).map(|first| (first, first & 0x20 != 0)) {
        // Numbers from 31 are in the long form: 31, a universal type, for class universal.
        let long = first & 0x1f == 0x1f;
        let any = if long {
            vec![first, 31, 0]
        } else {
            vec![first, 0]
        };
        let other = node([(9, FieldValue::bytes(&any))]);
        let universal = first & 0xc0 == 0;
        let string = universal && STRING_TAGS.contains(&(first & 0x1f));
        let valid = !universal
            || match first & 0x1f {
                0 | 15 => false,
                8 | 11 | 16 | 17 | 29 => constructed,
                _ => !constructed,
            };
        match codec.decode(&any) {
            Ok(node) if string => assert!(node.get_field(9).is_none(), "{first:#x}"),
            Ok(node) => {
                assert!(valid, "{first:#x}");
                assert_eq!(node.fields(), other.fields(), "{first:#x}");
            }
            Err(e) => assert!(!valid, "{first:#x}: {e}"),
        }
        if valid && !string {
            assert_eq!(codec.encode(&other), Ok(any), "{first:#x}");
        } else if valid {
            refuses(&codec, &other, "9", "another arm");
        } else {
            refuses(&codec, &other, "9", "ANY");
        }
    }
}

/// xorshift64.
struct Random(u64);

impl Random {
    fn below(&mut self, end: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        ((self.0 >> 32) as usize) % end
    }

    fn pick<T: Clone>(&mut self, from: &[T]) -> T {
        from[self.below(from.len())].clone()
    }
}

/// Values of every kind, those of no use to DER among them.
fn strange(digest: TreeHash) -> Vec<FieldValue> {
    let cold = || ColdRef::single(digest);
    let stub = |kind| FieldValue::Stub(Stub::value(kind, digest));
    let octets: [&[u8]; 18] = [
        &[0; 9],
        &[0xff; 9],
        &[1, 0, 0, 0, 0, 0, 0, 0, 0],
        &[0xff; 16],
        &[],
        &[0],
        &[7],
        &[0, 0x80],
        &[0, 1],
        &[0x30, 0],
        &[0x24, 0],
        &[2, 1, 5],
        &[2, 1, 5, 0],
        &[0x55, 0x1d, 0x0e],
        &[0x55, 0x1d, 0x13],
        b"a",
        b"500101000000Z",
        b"20500101000000.5Z",
    ];
    let mut all: Vec<_> = octets.iter().map(FieldValue::bytes).collect();
    all.extend([0, 1, 7, 127, 128, 256, u64::MAX].map(uint));
    all.extend([0, -1, 128, -129, i64::MIN].map(int));
    all.extend([
        boolean(true),
        boolean(false),
        FieldValue::Scalar(Scalar::Uint32(1)),
        FieldValue::string("a"),
        uints(&[]),
        uints(&[1, 2]),
        uints(&[2, 1]),
        FieldValue::map(BTreeMap::new()),
        message(node([])),
        message(node([(1, uints(&[1, 2]))])),
        message(node([(15, FieldValue::bytes([1]))])),
        message(ProtoNode::empty(RedactionMode::PlainHash)),
        FieldValue::Message(NodeRef::cold(digest)),
        FieldValue::ColdBytes(cold()),
        FieldValue::ColdString(cold()),
        FieldValue::ColdRepeated(ColdCollection::single(digest, 99)),
        stub(FieldKindTag::Message),
        stub(FieldKindTag::BytesTree),
        stub(FieldKindTag::Uint64),
    ]);
    all
}

/// `node` with one change somewhere in it.
fn alter(node: &ProtoNode, random: &mut Random, strange: &[FieldValue]) -> ProtoNode {
    let mut fields = node.fields().clone();
    let mut unknown = node.unknown().to_vec();
    let present: Vec<u32> = fields.keys().copied().collect();
    match random.below(12) {
        0 => {
            fields.insert(1 + random.below(15) as u32, random.pick(strange));
        }
        1 if !present.is_empty() => {
            fields.remove(&random.pick(&present));
        }
        2 if random.below(4) == 0 => {
            unknown.push(UnknownField::new(99, WireType::Varint, vec![1]));
        }
        _ if !present.is_empty() => {
            let value = fields.get_mut(&random.pick(&present)).expect("present");
            *value = alter_value(value, random, strange);
        }
        _ => {}
    }
    ProtoNode::new(node.mode(), fields, unknown)
}

fn alter_value(value: &FieldValue, random: &mut Random, strange: &[FieldValue]) -> FieldValue {
    if random.below(12) == 0 {
        return random.pick(strange);
    }
    match value {
        FieldValue::Message(NodeRef::Hot(inner)) => message(alter(inner, random, strange)),
        FieldValue::Repeated(entries) if !entries.is_empty() => {
            let mut entries = entries.to_vec();
            let (i, j) = (random.below(entries.len()), random.below(entries.len()));
            match random.below(8) {
                0 => entries.swap(i, j),
                1 => entries.insert(i, entries[j].clone()),
                2 => {
                    entries.remove(i);
                }
                _ => entries[i] = alter_value(&entries[i], random, strange),
            }
            FieldValue::repeated(entries)
        }
        FieldValue::Bytes(octets) => {
            let mut octets = octets.to_vec();
            let i = random.below(octets.len() + 1);
            match random.below(3) {
                0 if i < octets.len() => octets[i] ^= 1 << random.below(8),
                1 => octets.truncate(i),
                _ => octets.insert(i, random.below(256) as u8),
            }
            FieldValue::bytes(octets)
        }
        _ => random.pick(strange),
    }
}

/// The schemas for the tests on altered values, each with the DER of a value.
fn samples() -> Vec<(Codec, Vec<u8>)> {
    let id = [0x55, 0x1d, 0x0e];
    // Tag 40 takes two octets.
    let optional = [
        0x30, 20, 1, 1, 0xff, 0xa0, 3, 2, 1, 5, 0x9f, 40, 1, 9, 0x31, 6, 2, 1, 1, 2, 1, 2,
    ];
    let required = [
        0x30, 19, 1, 1, 0xff, 2, 1, 7, 4, 1, 9, 0x30, 3, 2, 1, 5, 0x30, 0, 2, 1, 0xff,
    ];
    let wide_der = [
        0x30, 16, 2, 1, 5, 2, 1, 0xfd, 0xa0, 3, 2, 1, 7, 0xa1, 3, 2, 1, 0x80,
    ];
    let attribute_der = tlv(0x30, &[tlv(6, &id), vec![0x30, 0]].concat());
    let certificate = Codec::new(common::x509_lowering(), "x509.test.Certificate");
    vec![
        (certificate, corpus().remove(0)),
        (defaults(), optional.to_vec()),
        (rules("Optional", OPTIONAL), optional.to_vec()),
        (rules("Required", REQUIRED), required.to_vec()),
        (wide(), wide_der.to_vec()),
        (values(), vec![0xa4, 3, 2, 1, 5]),
        (attribute(), attribute_der),
        (strings(), vec![0x13, 3, b'a', b'b', b'c']),
    ]
}

#[test]
fn an_altered_node_is_refused_or_decodes_to_its_root() {
    let strange = strange(node([]).tree_hash());
    let mut random = Random(0x9e37_79b9_7f4a_7c15);
    for (n, (codec, der)) in samples().iter().enumerate() {
        let (mut written, mut refused) = (0, 0);
        for mode in [RedactionMode::None, RedactionMode::PlainHash] {
            let original = codec.decode_in(der, mode).expect("a sample").node;
            for round in 0..1_000 {
                let mut altered = alter(&original, &mut random, &strange);
                for _ in 0..random.below(3) {
                    altered = alter(&altered, &mut random, &strange);
                }
                let place = format!("sample {n}, {mode}, round {round}");
                match codec.encode(&altered) {
                    Ok(der) => {
                        let back = codec
                            .decode_in(&der, mode)
                            .unwrap_or_else(|e| panic!("{place}: {e}\n{altered:?}"));
                        let root = |node: &ProtoNode| node.try_tree_hash().expect("root");
                        assert_eq!(root(&back.node), root(&altered), "{place}: {altered:?}");
                        written += 1;
                    }
                    Err(DerError::Node { .. }) => refused += 1,
                    Err(e) => panic!("{place}: {e}"),
                }
            }
        }
        println!("sample {n}: {written} written, {refused} refused");
        assert!(written > 20 && refused > 20, "sample {n}");
    }
}

#[test]
fn whatever_from_der_accepts_is_written_back() {
    let mut random = Random(0x2545_f491_4f6c_dd1d);
    for (n, (codec, der)) in samples().iter().enumerate() {
        let mut accepted = 0;
        for _ in 0..3_000 {
            let mut der = der.clone();
            for _ in 0..=random.below(2) {
                let i = random.below(der.len());
                der[i] = match random.below(2) {
                    0 => der[i] ^ 1 << random.below(8),
                    _ => random.below(256) as u8,
                };
            }
            if let Ok(node) = codec.decode(&der) {
                assert_eq!(codec.encode(&node), Ok(der), "sample {n}");
                accepted += 1;
            }
        }
        println!("sample {n}: {accepted} accepted");
        assert!(accepted > 20, "sample {n}");
    }
}
