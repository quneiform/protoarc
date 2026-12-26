// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! An integer above 64 bits has one root, whether it was decoded from a C layout, from DER, or from
//! canonical proto wire that carries this form.

mod common;

use common::{decode, message, named, pool};
use protoarc_arcstar::{Der, DerField, DerForm, How, Lowering};
use protoarc_der::{DerScheme, from_der, to_der};
use protoarc_layout::{offset_of, size_of};
use protoarc_tree::{FieldValue, RedactionMode};
use protoarc_wire::{CanonicalScheme, from_wire_with_scheme};

/// A number in two's complement, most significant octet first, wider than any width here.
type Number = [u8; 40];

/// `2^k`.
fn power(k: usize) -> Number {
    let mut out = [0; 40];
    out[39 - k / 8] = 1 << (k % 8);
    out
}

/// `a + b`, where `b` is small.
fn plus(a: Number, b: i8) -> Number {
    let mut out = a;
    let mut carry = i16::from(b);
    for octet in out.iter_mut().rev() {
        carry += i16::from(*octet);
        *octet = carry as u8;
        carry >>= 8;
    }
    out
}

fn negate(a: Number) -> Number {
    plus(a.map(|octet| !octet), 1)
}

/// Every power of two in range, its negative if `signed`, and the numbers beside them. So 0, 1, -1,
/// the extremes and both sides of every place where the DER content grows are there.
fn numbers(bits: usize, signed: bool) -> Vec<Number> {
    let mut all = vec![];
    for k in 0..=bits {
        for step in -3..=3 {
            all.push(plus(power(k), step));
            all.push(plus(negate(power(k)), step));
        }
    }
    let used = if signed { bits - 1 } else { bits };
    // In range if every bit above is the sign, and the sign is 0 unless `signed`.
    all.retain(|number| {
        let bit = |k: usize| number[39 - k / 8] >> (k % 8) & 1;
        (used..320).all(|k| bit(k) == bit(319)) && (signed || bit(319) == 0)
    });
    all.sort();
    all.dedup();
    all
}

/// The least octets that give `number` when its sign is repeated before them.
fn minimal(number: &Number) -> &[u8] {
    (1..=40)
        .map(|len| &number[40 - len..])
        .find(|tail| {
            let sign = if tail[0] & 0x80 == 0 { 0 } else { 0xff };
            number[..40 - tail.len()].iter().all(|octet| *octet == sign)
        })
        .expect("all of it does")
}

fn der_scheme(name: &str) -> DerScheme {
    let fields = (1..=2).map(|number| DerField {
        message: format!("layout.test.{name}"),
        number,
        form: DerForm::INTEGER.into(),
        ..Default::default()
    });
    DerScheme::new(Lowering {
        how: Some(How::Der(Box::new(Der {
            fields: fields.collect(),
            ..Default::default()
        }))),
        ..Default::default()
    })
    .expect("a DER lowering")
}

#[test]
fn wide_integers_have_one_root() {
    let pool = pool();
    let mode = RedactionMode::None;
    let mut checked = 0;
    for bits in [65, 127, 128, 200, 255, 256] {
        for signed in [false, true] {
            let name = format!("{}{bits}", if signed { "I" } else { "U" });
            let desc = message(&pool, &name);
            let der_scheme = der_scheme(&name);
            let targets = ["aarch64-none-elf", "aarch64_be-none-elf"].map(|triple| {
                let target = named(triple);
                let scheme = target.scheme();
                let size = size_of(&scheme, &pool, desc).expect("size") as usize;
                let second = offset_of(&scheme, &pool, desc, 2).expect("offset") as usize / 8;
                assert_eq!(size, 2 * second);
                (target.big, scheme, second)
            });
            let numbers = numbers(bits, signed);
            for zero in [0, 1] {
                assert!(numbers.contains(&plus([0; 40], zero)));
            }
            assert_eq!(numbers.contains(&[0xff; 40]), signed);
            for number in &numbers {
                let place = format!("{name} {:02x?}", minimal(number));
                let tree = &number[40 - bits.div_ceil(8)..];

                let content = minimal(number);
                let element = [&[2, content.len() as u8], content].concat();
                let mut der = vec![0x30, 2 * element.len() as u8];
                der.extend([&element[..], &element].concat());
                let decoded = from_der(&der_scheme, &pool, desc, &der, mode)
                    .unwrap_or_else(|e| panic!("{place}: {e}"))
                    .node;
                // There in both fields, also when it is zero.
                let expected = FieldValue::bytes(tree);
                let fields: Vec<_> = decoded.fields().iter().collect();
                assert_eq!(fields, [(&1, &expected), (&2, &expected)], "{place}");
                let again = to_der(&der_scheme, &pool, desc, &decoded);
                assert_eq!(again.as_ref(), Ok(&der), "{place}");

                let len = tree.len() as u8;
                let wire = [&[0x0a, len], tree, &[0x12, len], tree].concat();
                let proto = from_wire_with_scheme(&CanonicalScheme, &pool, desc, &wire, mode)
                    .expect("canonical wire");
                assert_eq!(decoded.tree_hash(), proto.tree_hash(), "{place}");

                for (big, scheme, storage) in &targets {
                    let mut member = number[40 - storage..].to_vec();
                    if !big {
                        member.reverse();
                    }
                    let bytes = [&member[..], &member].concat();
                    let layout = decode(scheme, &pool, &name, &bytes).expect("layout").node;
                    assert_eq!(layout.tree_hash(), decoded.tree_hash(), "{place}");
                    let written = to_der(&der_scheme, &pool, desc, &layout);
                    assert_eq!(written.as_ref(), Ok(&der), "{place}");
                }
                checked += 1;
            }
        }
    }
    println!("{checked} values");
}
