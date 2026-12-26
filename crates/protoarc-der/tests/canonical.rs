// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Bytes that are not the one DER encoding of a value are refused, with where and what.

mod common;

use DerForm::*;
use common::{
    KIND, Rule, X509, corpus, decode_lowered, decode_rules, explicit, implicit, lowering, plain,
    refusal, refused_at, start, tlv, value,
};
use protoarc_arcstar::Step::{Decoded as D, Field as F, Index as I};
use protoarc_arcstar::{Decoded, DerForm, How, Layout, Lowering, Source, Step};
use protoarc_der::{DerError, DerScheme};
use protoarc_tree::{FieldValue, Scalar};

fn first_certificate() -> (X509, Vec<u8>, Decoded) {
    let x509 = X509::new();
    let der = corpus().remove(0);
    let decoded = x509.decode(&der).expect("decodes");
    (x509, der, decoded)
}

/// Adds `by` to the two-octet length of the value at `at`.
fn grow(der: &mut [u8], at: usize, by: i32) {
    assert_eq!(der[at + 1], 0x82, "two-octet length expected");
    let len = i32::from(u16::from_be_bytes([der[at + 2], der[at + 3]])) + by;
    der[at + 2..at + 4].copy_from_slice(&u16::try_from(len).unwrap().to_be_bytes());
}

/// The tree of the first certificate of the corpus. If this changes, so has the root of every value
/// decoded from DER, and the version of the scheme has to change with it.
#[test]
fn the_recorded_root_has_not_changed() {
    let (x509, _, decoded) = first_certificate();
    if common::is_internal_roots_corpus() {
        assert_eq!(
            decoded.node.tree_hash().to_string(),
            "sha256:0a2e2b1f57343055e3b70f4b10398f920933d0ca307e7f191bd1f58a52029697"
        );
    }
    let synth0 = common::synthetic_corpus().remove(0);
    let synth_decoded = x509.decode(&synth0).expect("synthetic[0] decodes");
    assert_eq!(
        synth_decoded.node.tree_hash(),
        x509.decode(&common::synthetic_corpus()[0])
            .expect("deterministic synthetic[0]")
            .node
            .tree_hash()
    );
}

#[test]
fn retagged_serial_is_refused() {
    let (x509, mut der, decoded) = first_certificate();
    let serial = start(&decoded, &[F(1), F(2)]);
    // OCTET STRING, EXTERNAL, UniversalString and a constructed INTEGER.
    for tag in [0x04, 0x28, 0x1c, 0x22] {
        der[serial] = tag;
        let refused = refused_at(x509.decode(&der));
        assert_eq!(refused, (serial as u64, "1.2".into()), "{tag:#x}");
    }
}

#[test]
fn truncated_input_is_refused() {
    let (x509, mut der, _) = first_certificate();
    der.pop();
    // The first byte that is not there.
    let refusal = refusal(x509.decode(&der));
    assert_eq!((refusal.at, refusal.path.0), (der.len() as u64, vec![]));
}

#[test]
fn trailing_byte_is_refused() {
    let (x509, mut der, _) = first_certificate();
    let end = der.len() as u64;
    der.push(0);
    assert_eq!(refused_at(x509.decode(&der)), (end, String::new()));
}

#[test]
fn non_minimal_length_is_refused() {
    // The serial's length in long form, with the enclosing lengths corrected.
    let (x509, mut der, decoded) = first_certificate();
    let serial = start(&decoded, &[F(1), F(2)]);
    let len = der[serial + 1];
    assert!(len < 0x80);
    der.splice(serial + 1..serial + 2, [0x81, len]);
    grow(&mut der, 0, 1);
    grow(&mut der, 4, 1);
    assert_eq!(refused_at(x509.decode(&der)), (16, "1.2".into()));
}

#[test]
fn explicit_default_is_refused() {
    let (x509, der, decoded) = first_certificate();
    let list = [F(1), F(10), F(1)];
    let at = |rest: &[Step]| [&list[..], rest].concat();
    // An extension without `critical`, which means FALSE.
    let i = (0..)
        .find(|i| value(&decoded.node, &at(&[I(*i), F(2)])).is_none())
        .unwrap();
    let extension = start(&decoded, &at(&[I(i)]));
    let octets = start(&decoded, &at(&[I(i), F(3)]));

    let with = |critical: &[u8]| {
        let mut der = der.clone();
        der.splice(octets..octets, critical.iter().copied());
        assert!(der[extension + 1] < 0x80 - 3, "one-octet length expected");
        der[extension + 1] += 3;
        let list = start(&decoded, &list);
        // The list, and its explicit tag before it.
        for start in [
            list,
            list.checked_sub(if der[list + 1] < 0x80 { 2 } else { 3 })
                .unwrap(),
        ] {
            match der[start + 1] {
                0x81 => der[start + 2] = der[start + 2].checked_add(3).unwrap(),
                len => {
                    assert!(len < 0x80 - 3);
                    der[start + 1] += 3;
                }
            }
        }
        grow(&mut der, 4, 3);
        grow(&mut der, 0, 3);
        der
    };
    // TRUE in the same place decodes, so FALSE is the only thing wrong.
    x509.decode(&with(&[1, 1, 0xff]))
        .expect("critical extension");
    let refused = refused_at(x509.decode(&with(&[1, 1, 0])));
    assert_eq!(refused, (octets as u64, format!("1.10.1[{i}].2")));
}

#[test]
fn explicit_default_version_is_refused() {
    let (x509, mut der, decoded) = first_certificate();
    let version = start(&decoded, &[F(1), F(1)]);
    assert_eq!(der[version..version + 3], [2, 1, 2]);
    der[version + 2] = 1;
    x509.decode(&der).expect("version 2");
    der[version + 2] = 0;
    // At the explicit tag, where the element starts.
    let refused = refused_at(x509.decode(&der));
    assert_eq!(refused, (version as u64 - 2, "1.1".into()));
}

const SET: &[(&str, u32, Rule)] = &[("Set", 0, plain(CHOICE)), ("Set", 1, plain(SET_OF))];

#[test]
fn unsorted_set_of_is_refused() {
    let decode = |bytes: &[u8]| decode_rules(SET, "Set", bytes);
    let sorted = decode(&[0x31, 6, 2, 1, 1, 2, 1, 2]).expect("sorted");
    let entries = [1, 2].map(|n| FieldValue::Scalar(Scalar::Uint64(n)));
    let expected = FieldValue::repeated(entries.to_vec());
    assert_eq!(value(&sorted.node, &[F(1)]), Some(&expected));
    // The second entry is the one out of order.
    let unsorted = decode(&[0x31, 6, 2, 1, 2, 2, 1, 1]);
    assert_eq!(refused_at(unsorted), (5, "1[1]".into()));
    // A SET OF can hold an entry twice, and it orders encodings, not values.
    decode(&[0x31, 6, 2, 1, 1, 2, 1, 1]).expect("twice the same");
    decode(&[0x31, 7, 2, 1, 5, 2, 2, 1, 0]).expect("shorter first");
    let longer_first = decode(&[0x31, 7, 2, 2, 1, 0, 2, 1, 5]);
    assert_eq!(refused_at(longer_first), (6, "1[1]".into()));
}

#[test]
fn a_layout_lowering_is_not_a_der_scheme() {
    let layout = Lowering {
        how: Some(How::Layout(Box::new(Layout {
            source: Some(Source::Abi(Box::default())),
            ..Default::default()
        }))),
        ..Default::default()
    };
    assert!(matches!(DerScheme::new(layout), Err(DerError::Lowering(_))));
}

/// The forms of the arms of `Value`, by field number from 1.
const FORMS: [DerForm; 14] = [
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
/// The universal tag of each. INTEGER for the arm that takes any.
const TAGS: [u8; 14] = [1, 2, 2, 2, 2, 2, 2, 2, 4, 6, 3, 23, 24, 2];

/// Decodes `content` as arm `arm` of `Value`, in an explicit and in an implicit tag. Both give
/// the same value or a refusal at the same octet of the content, which this returns.
#[track_caller]
fn arm(arm: u32, content: &[u8]) -> Result<Option<FieldValue>, u64> {
    let i = arm as usize - 1;
    let decode = |implicitly: bool| {
        let mut fields = vec![("Value", 0, plain(CHOICE))];
        for (number, form) in (1..).zip(FORMS) {
            fields.push(match implicitly && form != ANY {
                true => ("Value", number, implicit(number, form)),
                false => ("Value", number, explicit(number, form)),
            });
        }
        let bytes = match implicitly && FORMS[i] != ANY {
            true => tlv(0x80 | arm as u8, content),
            false => tlv(0xa0 | arm as u8, &tlv(TAGS[i], content)),
        };
        let header = (bytes.len() - content.len()) as u64;
        match decode_rules(&fields, "Value", &bytes) {
            Ok(decoded) => Ok(value(&decoded.node, &[F(arm)]).cloned()),
            Err(DerError::Refused(refusal)) => {
                assert_eq!(refusal.path.0, [F(arm)], "{}", refusal.why);
                Err(refusal.at - header)
            }
            Err(e) => panic!("{e}"),
        }
    };
    let result = decode(false);
    assert_eq!(result, decode(true), "arm {arm}, {content:?}");
    result
}

fn kept(content: &[u8]) -> Result<Option<FieldValue>, u64> {
    Ok(Some(FieldValue::bytes(content)))
}
fn scalar(value: Scalar) -> Result<Option<FieldValue>, u64> {
    Ok(Some(FieldValue::Scalar(value)))
}

#[test]
fn booleans_are_ff_or_00() {
    assert_eq!(arm(1, &[0xff]), scalar(Scalar::Bool(true)));
    // In a CHOICE the arm is what is chosen, not a default.
    assert_eq!(arm(1, &[0]), scalar(Scalar::Bool(false)));
    for wrong in [&[1][..], &[0x80], &[], &[0xff, 0xff]] {
        assert_eq!(arm(1, wrong), Err(0), "{wrong:?}");
    }
}

#[test]
fn integers_are_minimal() {
    for number in 2..=8 {
        for wrong in [&[][..], &[0, 0], &[0, 0x7f], &[0xff, 0x80], &[0xff, 0xff]] {
            assert_eq!(arm(number, wrong), Err(0), "arm {number}, {wrong:?}");
        }
    }
    assert_eq!(arm(8, &[0, 0x80]), kept(&[0, 0x80]));
    assert_eq!(arm(8, &[0xff, 0x7f]), kept(&[0xff, 0x7f]));
}

#[test]
fn integers_fit_their_width() {
    // u8
    assert_eq!(arm(2, &[0]), scalar(Scalar::Uint64(0)));
    assert_eq!(arm(2, &[0, 0xff]), scalar(Scalar::Uint64(255)));
    assert_eq!(arm(2, &[1, 0]), Err(0));
    assert_eq!(arm(2, &[0xff]), Err(0));
    // i16
    assert_eq!(arm(3, &[0xff]), scalar(Scalar::Int64(-1)));
    assert_eq!(arm(3, &[0x7f, 0xff]), scalar(Scalar::Int64(32767)));
    assert_eq!(arm(3, &[0x80, 0]), scalar(Scalar::Int64(-32768)));
    assert_eq!(arm(3, &[0, 0x80, 0]), Err(0));
    assert_eq!(arm(3, &[0xff, 0x7f, 0xff]), Err(0));
    // u64
    let max = [&[0][..], &[0xff; 8]].concat();
    assert_eq!(arm(4, &max), scalar(Scalar::Uint64(u64::MAX)));
    assert_eq!(arm(4, &[1, 0, 0, 0, 0, 0, 0, 0, 0]), Err(0));
    assert_eq!(arm(4, &[0x80, 0, 0, 0, 0, 0, 0, 0]), Err(0));
    // i64
    let min = [0x80, 0, 0, 0, 0, 0, 0, 0];
    assert_eq!(arm(5, &min), scalar(Scalar::Int64(i64::MIN)));
    let max = [0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff];
    assert_eq!(arm(5, &max), scalar(Scalar::Int64(i64::MAX)));
    assert_eq!(arm(5, &[0, 0x80, 0, 0, 0, 0, 0, 0, 0]), Err(0));
    // u72 and i72 have nine octets in the tree, whatever the content has.
    let max = [&[0][..], &[0xff; 9]].concat();
    assert_eq!(arm(6, &max), kept(&[0xff; 9]));
    assert_eq!(arm(6, &[5]), kept(&[0, 0, 0, 0, 0, 0, 0, 0, 5]));
    assert_eq!(arm(6, &[1, 0, 0, 0, 0, 0, 0, 0, 0, 0]), Err(0));
    assert_eq!(arm(6, &[0xff]), Err(0));
    assert_eq!(arm(7, &[0xff]), kept(&[0xff; 9]));
    assert_eq!(arm(7, &max), Err(0));
    // Without a width nothing but the encoding is checked.
    assert_eq!(arm(8, &[0x80; 40]), kept(&[0x80; 40]));
}

#[test]
fn unused_bits_are_zero() {
    for good in [&[0][..], &[0, 0xff], &[3, 0xf8], &[7, 0, 0x80]] {
        assert_eq!(arm(11, good), kept(good));
    }
    assert_eq!(arm(11, &[]), Err(0));
    assert_eq!(arm(11, &[8, 0]), Err(0));
    assert_eq!(arm(11, &[1]), Err(0));
    // The octet with the bit that is set.
    assert_eq!(arm(11, &[3, 0, 0xf4]), Err(2));
}

#[test]
fn object_identifiers_are_minimal() {
    let long = [&[0x2a][..], &[0x81; 60], &[1]].concat();
    for good in [&[0x55, 0x1d, 0x13][..], &[0x2a, 0x86, 0x48], &long] {
        assert_eq!(arm(10, good), kept(good));
    }
    assert_eq!(arm(10, &[]), Err(0));
    assert_eq!(arm(10, &[0x80, 1]), Err(0));
    assert_eq!(arm(10, &[0x2a, 0x80, 1]), Err(1));
    // The last octet says that another follows.
    assert_eq!(arm(10, &[0x2a, 0x86]), Err(1));
}

#[test]
fn times_have_one_form() {
    // 1950 to 1969 are years like others.
    for good in ["500101000000Z", "491231235959Z"] {
        assert_eq!(arm(12, good.as_bytes()), kept(good.as_bytes()));
    }
    for (wrong, at) in [
        ("5001010000Z", 10),
        ("500101000000+0000", 12),
        ("500101000000", 12),
        ("500101000000Z0", 13),
        ("5001010000 0Z", 10),
        ("500101240000Z", 6),
        ("", 0),
    ] {
        assert_eq!(arm(12, wrong.as_bytes()), Err(at), "{wrong}");
    }
    for good in ["20500101000000Z", "20500101000000.5Z", "20500101000000.05Z"] {
        assert_eq!(arm(13, good.as_bytes()), kept(good.as_bytes()));
    }
    for (wrong, at) in [
        ("205001010000Z", 12),
        ("20500101000000", 14),
        ("20500101000000.Z", 15),
        ("20500101000000.50Z", 16),
        ("20500101000000,5Z", 14),
        ("20500101240000Z", 8),
    ] {
        assert_eq!(arm(13, wrong.as_bytes()), Err(at), "{wrong}");
    }
}

#[test]
fn any_is_kept_whole() {
    assert_eq!(arm(14, &[0, 0]), kept(&[2, 2, 0, 0]));
}

/// A universal tag, in the long form from 31.
fn universal(number: u8, constructed: bool) -> Vec<u8> {
    let bit = if constructed { 0x20 } else { 0 };
    match number {
        0..=30 => vec![bit | number],
        _ => vec![bit | 31, number],
    }
}

#[test]
fn any_takes_the_universal_types() {
    let fields: Vec<_> = [("Value", 0, plain(CHOICE))]
        .into_iter()
        .chain(
            (1..)
                .zip(FORMS)
                .map(|(n, form)| ("Value", n, explicit(n, form))),
        )
        .collect();
    for number in 0..=127 {
        for constructed in [false, true] {
            let any = [universal(number, constructed), vec![0]].concat();
            let result = decode_rules(&fields, "Value", &tlv(0xae, &any));
            let expected = match number {
                // EXTERNAL, EMBEDDED PDV, SEQUENCE, SET, CHARACTER STRING
                8 | 11 | 16 | 17 | 29 => constructed,
                // Not assigned to a type.
                0 | 15 | 37.. => false,
                _ => !constructed,
            };
            if expected {
                let decoded = result.unwrap_or_else(|e| panic!("{number} {constructed}: {e}"));
                let kept = FieldValue::bytes(&any);
                assert_eq!(value(&decoded.node, &[F(14)]), Some(&kept));
            } else {
                let refused = refused_at(result);
                assert_eq!(refused, (2, "14".into()), "{number} {constructed}");
            }
        }
    }
}

#[test]
fn any_takes_the_other_classes() {
    let fields = [("Attribute", 1, KIND), ("Attribute", 2, plain(ANY))];
    // Application, context-specific and private, primitive and constructed.
    for tag in [0x41, 0x61, 0x80, 0xa0, 0xc1, 0xe1] {
        let der = [0x30, 5, 6, 1, 0x2a, tag, 0];
        let lowering = lowering("der.test", &fields);
        let decoded = decode_lowered(lowering, "der.test.Attribute", &der);
        let kept = FieldValue::bytes([tag, 0]);
        assert_eq!(value(&decoded.expect("decodes").node, &[F(2)]), Some(&kept));
    }
}

#[test]
fn tags_and_lengths_have_one_form() {
    let big = explicit(31, INTEGER);
    let max = explicit(u32::MAX, INTEGER);
    let decode = |rule: Rule, bytes: &[u8]| {
        let fields = [
            ("Optional", 1, plain(BOOLEAN)),
            ("Optional", 2, rule),
            ("Optional", 3, plain(OCTET_STRING)),
            ("Optional", 4, plain(CHOICE)),
            ("Optional", 5, plain(SEQUENCE)),
            ("Set", 1, plain(SET_OF)),
        ];
        decode_rules(&fields, "Optional", bytes)
    };
    decode(big, &[0x30, 6, 0xbf, 31, 3, 2, 1, 5]).expect("tag 31");
    let largest = [0x30, 10, 0xbf, 0x8f, 0xff, 0xff, 0xff, 0x7f, 3, 2, 1, 5];
    decode(max, &largest).expect("the largest tag");
    let small = explicit(1, INTEGER);
    decode(small, &[0x30, 5, 0xa1, 3, 2, 1, 5]).expect("tag 1");
    for (wrong, at) in [
        // Tag 1 in the long form, then tag 31 with a leading zero.
        (&[0x30, 6, 0xbf, 1, 3, 2, 1, 5][..], 4),
        (&[0x30, 7, 0xbf, 0x80, 31, 3, 2, 1, 5], 4),
        // Indefinite length, 0x81 for a short one, a leading zero, five octets.
        (&[0x30, 0x80, 0, 0], 2),
        (&[0x30, 0x81, 0], 3),
        (&[0x30, 0x82, 0, 0x80], 4),
        (&[0x30, 0x85, 0, 0, 0, 0, 0], 2),
        // An explicit tag that is not constructed, and one with two values in it.
        (&[0x30, 5, 0x81, 3, 2, 1, 5], 2),
        (&[0x30, 8, 0xa1, 6, 2, 1, 5, 2, 1, 5], 7),
        // A constructed OCTET STRING.
        (&[0x30, 5, 0x24, 3, 4, 1, 5], 2),
        // A tag number over 32 bits, and one that does not end.
        (&[0x30, 7, 0xbf, 0x90, 0x80, 0x80, 0x80, 0, 0], 8),
        (&[0x30, 3, 0xbf, 0x8f, 0xff], 5),
    ] {
        assert_eq!(refusal(decode(small, wrong)).at, at, "{wrong:x?}");
    }
}

#[test]
fn implicit_tags_keep_the_form_of_their_type() {
    let fields = [("Set", 0, plain(CHOICE)), ("Set", 1, implicit(1, SET_OF))];
    decode_rules(&fields, "Set", &[0xa1, 3, 2, 1, 5]).expect("constructed");
    let primitive = decode_rules(&fields, "Set", &[0x81, 3, 2, 1, 5]);
    assert_eq!(refused_at(primitive), (0, "1".into()));
    let fields = &[("NestedHeld", 1, implicit(1, OCTET_STRING))];
    let fields = [&fields[..], &HELD[1..]].concat();
    let constructed = decode_rules(&fields, "NestedHeld", &[0x30, 3, 0xa1, 1, 0x61]);
    assert_eq!(refused_at(constructed), (2, "1".into()));
}

const HELD: &[(&str, u32, Rule)] = &[
    ("NestedHeld", 1, plain(OCTET_STRING)),
    ("NestedHeld", 2, plain(OCTET_STRING)),
    ("HeldChoice", 1, plain(SEQUENCE)),
];

#[test]
fn a_held_value_is_selected_and_fills_its_octets() {
    let decode = |bytes: &[u8]| decode_rules(HELD, "NestedHeld", bytes);
    // No case for the id "b", and no arm for what no case names.
    let unselected = decode(&[0x30, 5, 4, 1, 0x62, 4, 0]);
    assert_eq!(refused_at(unselected), (5, "2".into()));
    // The held SEQUENCE has no id.
    let empty = decode(&[0x30, 7, 4, 1, 0x61, 4, 2, 0x30, 0]);
    let refused = refusal(empty);
    assert_eq!((refused.at, refused.path.0), (9, vec![F(2), D, F(1), F(1)]));
    let nothing = decode(&[0x30, 5, 4, 1, 0x61, 4, 0]);
    assert_eq!(refusal(nothing).at, 7);
}

#[test]
fn a_held_value_leaves_no_octet_over() {
    let (x509, mut der, decoded) = first_certificate();
    // Shorten a held key identifier by one, so that its last octet follows it.
    let list = [F(1), F(10), F(1)];
    let at = |rest: &[Step]| [&list[..], rest].concat();
    let i = (0..)
        .find(|i| value(&decoded.node, &at(&[I(*i), F(3), F(3)])).is_some())
        .unwrap();
    let held = start(&decoded, &at(&[I(i), F(3), D, F(3)]));
    der[held + 1] -= 1;
    let end = held + 2 + der[held + 1] as usize;
    assert_eq!(refusal(x509.decode(&der)).at, end as u64);
}

#[test]
fn a_length_past_its_enclosing_value_is_refused() {
    // The integer runs into the bytes after the sequence.
    let bytes = [0x31, 3, 2, 2, 1, 1];
    assert_eq!(
        refused_at(decode_rules(SET, "Set", &bytes)),
        (5, "1[0]".into())
    );
    // Four gigabytes that are not there.
    let bytes = [0x31, 0x84, 0xff, 0xff, 0xff, 0xff];
    assert_eq!(
        refused_at(decode_rules(SET, "Set", &bytes)),
        (6, "1".into())
    );
    assert_eq!(refused_at(decode_rules(SET, "Set", &[])), (0, "1".into()));
}

/// `levels` values, each the content of the next one out.
fn nest(levels: usize, wrap: impl Fn(Vec<u8>) -> Vec<u8>) -> Vec<u8> {
    (0..levels).fold(Vec::new(), |inner, _| wrap(inner))
}

#[test]
fn nesting_is_bounded() {
    let sequence = |inner: Vec<u8>| tlv(0x30, &inner);
    let one = &[("Nested", 1, plain(SEQUENCE))][..];
    let list = &[("NestedList", 1, plain(SEQUENCE_OF))][..];
    let held = |inner: Vec<u8>| {
        let id = tlv(4, b"a");
        tlv(0x30, &[id, tlv(4, &inner)].concat())
    };
    decode_rules(one, "Nested", &nest(64, sequence)).expect("64 levels");
    let refused = refusal(decode_rules(one, "Nested", &nest(65, sequence)));
    assert!(refused.why.contains("64"), "{}", refused.why);
    assert_eq!(refused.path.0.len(), 64);
    for (fields, name, bytes) in [
        (one, "Nested", nest(20_000, sequence)),
        (list, "NestedList", nest(20_000, sequence)),
        (HELD, "NestedHeld", nest(5_000, held)),
    ] {
        let refused = refusal(decode_rules(fields, name, &bytes));
        assert!(refused.why.contains("64"), "{name}: {}", refused.why);
    }
}

#[test]
fn a_damaged_certificate_is_refused_or_has_another_root() {
    let (x509, der, decoded) = first_certificate();
    let root = decoded.node.tree_hash();
    let mut refused = 0;
    for i in 0..der.len() {
        for flip in [0x01, 0x20, 0x80, 0xff] {
            let mut damaged = der.clone();
            damaged[i] ^= flip;
            match x509.decode(&damaged) {
                Ok(other) => assert_ne!(other.node.tree_hash(), root, "byte {i} ^ {flip:#x}"),
                Err(DerError::Refused(_)) => refused += 1,
                Err(e) => panic!("{e}"),
            }
        }
        let refusal = refusal(x509.decode(&der[..i]));
        assert_eq!(refusal.at, i as u64);
    }
    assert!(refused > 0);
}
