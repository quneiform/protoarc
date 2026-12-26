// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! One value has one root, whether it was decoded from a C layout or from canonical proto wire.

mod common;

use common::*;
use protoarc_arcstar::Span;
use protoarc_layout::from_layout;
use protoarc_tree::RedactionMode;
use protoarc_wire::{CanonicalScheme, from_wire_with_scheme};

#[derive(Clone)]
enum Value {
    Varint(u64),
    Fixed64(u64),
    Bytes(Vec<u8>),
    Packed(Vec<u8>),
    Message(Vec<(u32, Value)>),
}

fn varint(mut v: u64, out: &mut Vec<u8>) {
    while v >= 0x80 {
        out.push(v as u8 | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}

/// Canonical proto wire, written here so that nothing of protoarc's encoder is assumed: fields
/// by number, and a default value only if its field is `optional`.
fn wire(fields: &[(u32, Value)], optional: bool) -> Vec<u8> {
    let mut out = Vec::new();
    for (number, value) in fields {
        let (wire_type, payload) = match value {
            Value::Varint(0) | Value::Fixed64(0) if !optional => continue,
            Value::Varint(v) => {
                varint(u64::from(number << 3), &mut out);
                varint(*v, &mut out);
                continue;
            }
            Value::Fixed64(v) => (1, v.to_le_bytes().to_vec()),
            // Entries below 128, one byte each.
            Value::Bytes(b) | Value::Packed(b) => (2, b.clone()),
            Value::Message(fields) => (2, wire(fields, optional)),
        };
        varint(u64::from(number << 3 | wire_type), &mut out);
        if wire_type == 2 {
            varint(payload.len() as u64, &mut out);
        }
        out.extend(payload);
    }
    out
}

/// Sets the value at `path` to zero.
fn clear(fields: &mut [(u32, Value)], path: &str) {
    let (head, rest) = match path.split_once('.') {
        Some((head, rest)) => (head, Some(rest)),
        None => (path, None),
    };
    let number: u32 = head.parse().unwrap();
    let (_, value) = fields.iter_mut().find(|(n, _)| *n == number).unwrap();
    match (value, rest) {
        (Value::Message(inner), Some(rest)) => clear(inner, rest),
        (Value::Varint(v) | Value::Fixed64(v), None) => *v = 0,
        (Value::Bytes(b) | Value::Packed(b), None) => b.fill(0),
        _ => panic!("no value at {path}"),
    }
}

fn check(name: &str, bytes: &[u8], fields: &[(u32, Value)], paths: &[&str]) {
    let pool = pool();
    let scheme = named("aarch64-none-elf").scheme();
    let spans: Vec<Span> = decode(&scheme, &pool, name, bytes).unwrap().spans;

    // Everything as in the fixture, each value zero by itself, and all of them zero.
    let mut cases = vec![vec![], paths.to_vec()];
    cases.extend(paths.iter().map(|path| vec![*path]));
    for zeroed in cases {
        let (mut bytes, mut fields) = (bytes.to_vec(), fields.to_vec());
        for path in &zeroed {
            clear(&mut fields, path);
            let span = spans.iter().find(|s| s.path.to_string() == *path).unwrap();
            for bit in span.bits.clone() {
                bytes[bit as usize / 8] &= !(1 << (bit % 8));
            }
        }
        for (name, optional) in [(name.to_string(), false), (format!("{name}Optional"), true)] {
            let desc = message(&pool, &name);
            let proto = wire(&fields, optional);
            for mode in [RedactionMode::None, RedactionMode::PlainHash] {
                let ours = from_layout(&scheme, &pool, desc, &bytes[..], 0, mode).unwrap();
                let canonical =
                    from_wire_with_scheme(&CanonicalScheme, &pool, desc, &proto, mode).unwrap();
                assert_eq!(
                    ours.node.tree_hash(),
                    canonical.tree_hash(),
                    "{name} with {zeroed:?} zero: {:?}",
                    ours.node
                );
                // A value left out of the node was still read.
                assert_eq!(ours.spans, spans);
            }
        }
    }
}

/// The trees of the fixtures, which are the same on every target. If one changes, so has the root of
/// every value decoded from a C structure.
#[test]
fn the_recorded_roots_have_not_changed() {
    let pool = pool();
    let root = |target: &Target, name, bytes: &[u8]| {
        let decoded = decode(&target.scheme(), &pool, name, bytes).unwrap();
        decoded.node.tree_hash().to_string()
    };
    for target in &TARGETS {
        let rec = root(target, "Rec", &load_rec(target).0);
        assert_eq!(
            rec, "sha256:edc4b28c7268f356dc47d5303b9062c1fd5c876b74808fb5e619f8f11ca79e90",
            "{}",
            target.triple
        );
        if target.wide_unit != 0 {
            let (bytes, _) = load("w-", target, "WIDE", "WOFF");
            let wide = root(target, "Wide", &bytes);
            assert_eq!(
                wide, "sha256:9bbd0dca10135a7b602180acd50203a6cda0bf0c58ee0387365ec5dcf9110486",
                "{}",
                target.triple
            );
        }
    }
}

#[test]
fn root_equals_canonical_proto() {
    use Value::{Bytes, Fixed64, Message, Packed, Varint};
    let target = named("aarch64-none-elf");
    let rec = [
        (1, Varint(0x7A)),
        (2, Varint(0xBEEF)),
        (
            3,
            Message(vec![
                (1, Varint(5)),
                (2, Varint(0x1B)),
                (3, Varint(0xABCDEF)),
            ]),
        ),
        (4, Fixed64(0x1234)),
        (5, Varint(0x9988_7766)),
        (
            6,
            Message(vec![
                (1, Varint(0x0102)),
                (2, Varint(0x1122_3344_5566_7788)),
            ]),
        ),
        (7, Packed(vec![1, 2, 3, 4, 5])),
        (8, Varint(0xCAFE_F00D)),
    ];
    let paths = [
        "1", "2", "3.1", "3.2", "3.3", "4", "5", "6.1", "6.2", "7", "8",
    ];
    check("Rec", &load_rec(&target).0, &rec, &paths);

    let mut w65 = vec![0; 9];
    (w65[0], w65[1], w65[8]) = (1, 0xF0, 0x0E);
    let mut w128 = vec![0; 16];
    (w128[0], w128[15]) = (0xC0, 0xF2);
    let wide = [
        (1, Varint(0xA1)),
        (2, Varint(1)),
        (3, Varint(0xABCDEF)),
        (4, Bytes(w65)),
        (5, Varint(0xB2)),
        (6, Bytes(w128)),
        (7, Varint(0xE3)),
    ];
    let (bytes, _) = load("w-", &target, "WIDE", "WOFF");
    check("Wide", &bytes, &wide, &["1", "2", "3", "4", "5", "6", "7"]);
}
