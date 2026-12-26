// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Integers of 1 to 256 bits as structure members, against clang's `_BitInt` output, and the
//! tree form of integers.

mod common;

use common::*;
use protoarc_layout::{offset_of, size_of};
use protoarc_tree::{FieldValue, ProtoNode, Scalar, TreeHash};

/// The minimal hex of an unsigned value, after checking the length of a wide one.
fn hex(value: &FieldValue, bits: usize) -> String {
    let digits: String = match value {
        FieldValue::Scalar(Scalar::Uint64(v)) if bits <= 64 => format!("{v:x}"),
        FieldValue::Bytes(b) if bits > 64 => {
            assert_eq!(b.len(), bits.div_ceil(8));
            b.iter().map(|b| format!("{b:02x}")).collect()
        }
        other => panic!("unexpected {other:?} for {bits} bits"),
    };
    digits.trim_start_matches('0').to_string()
}

fn check(prefix: &str, name: &str, target: &Target, fields: &[(usize, &str)]) -> TreeHash {
    let pool = pool();
    let desc = message(&pool, name);
    let scheme = target.scheme();
    let (bytes, key) = load(prefix, target, "WIDE", "WOFF");
    // The key: sizeof, then the offset of every member but the first.
    let mut ours = vec![size_of(&scheme, &pool, desc).unwrap() * 8];
    ours.extend((2..=fields.len() as u32).map(|n| offset_of(&scheme, &pool, desc, n).unwrap()));
    assert_eq!(ours, key.iter().map(|b| b * 8).collect::<Vec<_>>());
    let node: ProtoNode = decode(&scheme, &pool, name, &bytes)
        .unwrap_or_else(|e| panic!("{prefix}{}: {e}\n{bytes:02x?}", target.triple))
        .node;
    for (number, (bits, want)) in (1..).zip(fields) {
        let value = node.get_field(number).expect("field");
        assert_eq!(hex(value, *bits), *want, "{} {number}", target.triple);
    }
    node.tree_hash()
}

const BASE: [(usize, &str); 6] = [
    (8, "a1"),
    (1, "1"),
    (24, "abcdef"),
    (65, "1f00000000000000e"),
    (8, "b2"),
    (128, "c00000000000000000000000000000f2"),
];

#[test]
fn wide_integers_six_targets() {
    let mut fields = BASE.to_vec();
    fields.push((8, "e3"));
    let roots: Vec<_> = TARGETS[..6]
        .iter()
        .map(|target| check("w-", "Wide", target, &fields))
        .collect();
    assert!(roots.iter().all(|root| *root == roots[0]));
}

#[test]
fn wide_integers_to_256_on_x86() {
    let mut fields = BASE.to_vec();
    fields.extend([
        (8, "b3"),
        (200, "c1000000000000000000000000000000000000000000000002"),
        (
            256,
            "d100000000000000000000000000000000000000000000000000000000000003",
        ),
        (8, "e3"),
    ]);
    let roots = ["x86_64-unknown-linux-gnu", "i386-unknown-linux-gnu"]
        .map(|triple| check("w256-", "Wide256", &named(triple), &fields));
    assert_eq!(roots[0], roots[1]);
}

/// `Signed { narrow: -2, wide: -3 }`: 12 bits in 2 bytes, 65 bits in 16.
fn signed_bytes(big: bool) -> Vec<u8> {
    let (narrow, wide) = ((-2i16), (-3i128));
    let mut bytes = Vec::new();
    if big {
        bytes.extend(narrow.to_be_bytes());
        bytes.extend([0; 6]);
        bytes.extend(wide.to_be_bytes());
    } else {
        bytes.extend(narrow.to_le_bytes());
        bytes.extend([0; 6]);
        bytes.extend(wide.to_le_bytes());
    }
    bytes
}

#[test]
fn signed_integers_are_sign_extended() {
    let pool = pool();
    for triple in ["armv7-none-eabi", "armebv7-none-eabi"] {
        let target = named(triple);
        let node = decode(&target.scheme(), &pool, "Signed", &signed_bytes(target.big))
            .unwrap()
            .node;
        assert_eq!(
            node.get_field(1),
            Some(&FieldValue::Scalar(Scalar::Int64(-2)))
        );
        // Nine bytes, most significant first.
        let mut want = [0xFF; 9];
        want[8] = 0xFD;
        assert_eq!(node.get_field(2), Some(&FieldValue::bytes(want)));
    }
}

#[test]
fn storage_bits_above_the_width_are_checked() {
    let pool = pool();
    let (little, big) = (named("armv7-none-eabi"), named("armebv7-none-eabi"));
    let unsigned = |target: &Target, bytes: &[u8]| {
        refused_at(decode(&target.scheme(), &pool, "Unsigned", bytes))
    };
    assert_eq!(unsigned(&little, &[0xFF, 0x1F]), (1, "1".into()));
    assert_eq!(unsigned(&big, &[0x1F, 0xFF]), (0, "1".into()));

    // The sign bit is set and bit 15 is not.
    let mut bytes = signed_bytes(false);
    bytes[1] = 0x7F;
    let scheme = little.scheme();
    assert_eq!(
        refused_at(decode(&scheme, &pool, "Signed", &bytes)),
        (1, "1".into())
    );
    // Bit 65 of the wide one, in byte 8 of its storage.
    let mut bytes = signed_bytes(false);
    bytes[8 + 8] = 0xFD;
    assert_eq!(
        refused_at(decode(&scheme, &pool, "Signed", &bytes)),
        (16, "2".into())
    );
}

#[test]
fn signed_widths_and_long() {
    let pool = pool();
    for triple in [
        "armv7-none-eabi",
        "armebv7-none-eabi",
        "aarch64-none-elf",
        "aarch64_be-none-elf",
    ] {
        let target = named(triple);
        let cases = [
            [-128, i64::from(i32::MIN), i64::MIN, -5, -(1 << 39)],
            [127, i64::from(i32::MAX), i64::MAX, 5, (1 << 39) - 1],
        ];
        for values in cases {
            let mut bytes = [0; 32];
            let long = target.word as usize;
            for ((at, len), value) in [(0, 1), (4, 4), (8, 8), (16, long), (24, 8)]
                .into_iter()
                .zip(values)
            {
                let stored = if target.big {
                    value.to_be_bytes()[8 - len..].to_vec()
                } else {
                    value.to_le_bytes()[..len].to_vec()
                };
                bytes[at..at + len].copy_from_slice(&stored);
            }
            let node = decode(&target.scheme(), &pool, "SignedWidths", &bytes)
                .unwrap()
                .node;
            let want = values.map(|value| FieldValue::Scalar(Scalar::Int64(value)));
            assert!(node.fields().values().eq(&want), "{triple}: {node:?}");
        }
    }
}
