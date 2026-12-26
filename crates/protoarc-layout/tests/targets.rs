// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! One schema, one ABI per target, against the bytes and offsets clang and rustc emitted for
//! nine targets.

mod common;

use buffa_descriptor::DescriptorPool;
use common::*;
use protoarc_arcstar::Decoded;
use protoarc_layout::{LayoutScheme, from_layout, offset_of, size_of};
use protoarc_tree::{FieldValue, ProtoNode, RedactionMode, Scalar};

/// Every scalar of the tree with its path, in field order.
fn values(node: &ProtoNode) -> Vec<(String, u64)> {
    fn walk(value: &FieldValue, path: String, out: &mut Vec<(String, u64)>) {
        match value {
            FieldValue::Scalar(Scalar::Uint64(v)) => out.push((path, *v)),
            FieldValue::Message(node) => {
                for (number, value) in node.as_hot().expect("hot node").fields() {
                    walk(value, format!("{path}.{number}"), out);
                }
            }
            FieldValue::Repeated(items) => {
                for (i, value) in items.iter().enumerate() {
                    walk(value, format!("{path}[{i}]"), out);
                }
            }
            other => panic!("unexpected {other:?} at {path}"),
        }
    }
    let mut out = Vec::new();
    for (number, value) in node.fields() {
        walk(value, number.to_string(), &mut out);
    }
    out
}

/// The initializer of `REC` in the fixtures' source.
fn expected() -> Vec<(String, u64)> {
    [
        ("1", 0x7A),
        ("2", 0xBEEF),
        ("3.1", 5),
        ("3.2", 0x1B),
        ("3.3", 0xABCDEF),
        ("4", 0x1234),
        ("5", 0x9988_7766),
        ("6.1", 0x0102),
        ("6.2", 0x1122_3344_5566_7788),
        ("7[0]", 1),
        ("7[1]", 2),
        ("7[2]", 3),
        ("7[3]", 4),
        ("7[4]", 5),
        ("8", 0xCAFE_F00D),
    ]
    .map(|(path, value)| (path.to_string(), value))
    .to_vec()
}

fn rec(scheme: &LayoutScheme, pool: &DescriptorPool, bytes: &[u8]) -> Decoded {
    decode(scheme, pool, "Rec", bytes).expect("Rec decodes")
}

#[test]
fn one_schema_nine_targets() {
    let pool = pool();
    let (rec_desc, inner) = (message(&pool, "Rec"), message(&pool, "Inner"));
    for target in &TARGETS {
        let scheme = target.scheme();
        let (bytes, key) = load_rec(target);
        let offset = |number| offset_of(&scheme, &pool, rec_desc, number).unwrap();
        // The key: sizeof, then kind, flags, next, count, in, in.wide, name, tail.
        let ours = [
            size_of(&scheme, &pool, rec_desc).unwrap() * 8,
            offset(1),
            offset(2),
            offset(4),
            offset(5),
            offset(6),
            offset(6) + offset_of(&scheme, &pool, inner, 2).unwrap(),
            offset(7),
            offset(8),
        ];
        assert_eq!(ours.to_vec(), key.iter().map(|b| b * 8).collect::<Vec<_>>());
        assert_eq!(bytes.len() as u64, key[0]);

        let decoded = rec(&scheme, &pool, &bytes);
        assert_eq!(values(&decoded.node), expected(), "{}", target.triple);

        let span = |path: &str| {
            let mut found = decoded.spans.iter().filter(|s| s.path.to_string() == path);
            let span = found.next().expect(path);
            assert!(found.next().is_none(), "two spans for {path}");
            assert_eq!(span.content, None);
            span.bits.clone()
        };
        assert_eq!(span("1"), 0..8);
        assert_eq!(span("3"), 32..64);
        assert_eq!(span("3.1"), 32..35);
        assert_eq!(span("3.2"), 35..40);
        assert_eq!(span("6.2"), key[6] * 8..key[6] * 8 + 64);
        assert_eq!(span("7"), key[7] * 8..key[7] * 8 + 40);
        assert_eq!(span("7[4]"), key[7] * 8 + 32..key[7] * 8 + 40);
        assert_eq!(decoded.spans.len(), 15 + 3);
    }
}

#[test]
fn wrong_abi_gives_wrong_values() {
    let pool = pool();
    let mut agree = Vec::new();
    for bytes_of in &TARGETS {
        let (bytes, _) = load_rec(bytes_of);
        for read_as in &TARGETS {
            if bytes_of.triple == read_as.triple {
                continue;
            }
            let scheme = read_as.scheme();
            let size = size_of(&scheme, &pool, message(&pool, "Rec")).unwrap();
            let same = size == bytes.len() as u64
                && decode(&scheme, &pool, "Rec", &bytes)
                    .is_ok_and(|decoded| values(&decoded.node) == expected());
            if same {
                agree.push((bytes_of.triple, read_as.triple));
            }
        }
    }
    let groups = [
        [
            "aarch64-none-elf",
            "x86_64-unknown-linux-gnu",
            "riscv64gc-unknown-none-elf",
        ],
        [
            "armv7-none-eabi",
            "riscv32imac-unknown-none-elf",
            "wasm32-unknown-unknown",
        ],
    ];
    let mut want = Vec::new();
    for group in groups {
        for a in group {
            want.extend(group.iter().filter(|b| **b != a).map(|b| (a, *b)));
        }
    }
    agree.sort();
    want.sort();
    assert_eq!(want.len(), 12);
    assert_eq!(agree, want);
}

#[test]
fn placement_equals_abi() {
    let pool = pool();
    let target = named("aarch64-none-elf");
    let abi = target.scheme();
    let sizes = ["Rec", "Bits", "Inner"]
        .map(|name| (name, size_of(&abi, &pool, message(&pool, name)).unwrap()));
    let fields = [
        ("Rec", 1, 8),
        ("Rec", 2, 16),
        ("Rec", 3, 32),
        ("Rec", 4, 64),
        ("Rec", 5, 64),
        ("Rec", 6, 128),
        ("Rec", 7, 40),
        ("Rec", 8, 32),
        ("Bits", 1, 3),
        ("Bits", 2, 5),
        ("Bits", 3, 24),
        ("Inner", 1, 16),
        ("Inner", 2, 64),
    ]
    .map(|(name, number, bits)| {
        let offset = offset_of(&abi, &pool, message(&pool, name), number).unwrap();
        (name, number, offset, bits)
    });
    let placed = LayoutScheme::new(placed_lowering(&sizes, &fields)).unwrap();
    let (bytes, _) = load_rec(&target);
    let (a, b) = (rec(&abi, &pool, &bytes), rec(&placed, &pool, &bytes));
    assert_eq!(a.node.tree_hash(), b.node.tree_hash());
    assert_eq!(a.spans, b.spans);
}

#[test]
fn same_value_same_root() {
    let pool = pool();
    let root = |triple: &str| {
        let target = named(triple);
        rec(&target.scheme(), &pool, &load_rec(&target).0)
            .node
            .tree_hash()
    };
    assert_eq!(root("aarch64-none-elf"), root("armebv7-none-eabi"));
    for target in &TARGETS {
        assert_eq!(root(target.triple), root("aarch64-none-elf"));
    }
}

#[test]
fn a_structure_away_from_address_zero() {
    let pool = pool();
    let target = named("aarch64-none-elf");
    let (bytes, _) = load_rec(&target);
    let mut memory = vec![0xEE; 100];
    memory.extend_from_slice(&bytes);
    memory.extend_from_slice(&[0xEE; 9]);
    let at_100 = from_layout(
        &target.scheme(),
        &pool,
        message(&pool, "Rec"),
        memory.as_slice(),
        100,
        RedactionMode::PlainHash,
    )
    .unwrap();
    assert_eq!(values(&at_100.node), expected());
    assert_eq!(at_100.node.mode(), RedactionMode::PlainHash);
    // Spans count from the start of the structure.
    assert_eq!(at_100.spans, rec(&target.scheme(), &pool, &bytes).spans);
}
