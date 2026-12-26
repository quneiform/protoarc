// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Bytes that do not fit the layout: padding, short input, and sources that fail.

mod common;

use std::borrow::Cow;
use std::cell::RefCell;

use common::*;
use protoarc_arcstar::{BitOrder, ByteSource, Refusal, StarPath};
use protoarc_layout::{LayoutScheme, from_layout};
use protoarc_tree::{FieldValue, RedactionMode, Scalar};

fn aarch64() -> (LayoutScheme, Vec<u8>) {
    let target = named("aarch64-none-elf");
    (target.scheme(), load_rec(&target).0)
}

#[test]
fn nonzero_padding_is_refused() {
    let pool = pool();
    let (scheme, mut bytes) = aarch64();
    bytes[1] = 0xff;
    let refused = refusal(decode(&scheme, &pool, "Rec", &bytes));
    assert_eq!(refused.at, 1);
    assert!(refused.why.contains("padding"), "{}", refused.why);
}

/// Every byte outside the fields is padding: 1, 26..32, 45..48 and 52..56 on aarch64.
#[test]
fn every_padding_byte_is_checked() {
    let pool = pool();
    let (scheme, bytes) = aarch64();
    let mut found = Vec::new();
    for at in 0..bytes.len() {
        let mut bytes = bytes.clone();
        bytes[at] ^= 0x01;
        match decode(&scheme, &pool, "Rec", &bytes) {
            Ok(_) => {}
            other => {
                let (refused, path) = refused_at(other);
                assert_eq!(refused, at as u64);
                found.push((at, path));
            }
        }
    }
    let want: Vec<(usize, String)> = [1, 26, 27, 28, 29, 30, 31, 45, 46, 47, 52, 53, 54, 55]
        .map(|at| (at, if at < 32 && at > 1 { "6" } else { "" }.to_string()))
        .to_vec();
    assert_eq!(found, want);
}

#[test]
fn unused_unit_bits_are_padding() {
    let pool = pool();
    let little = named("armv7-none-eabi").scheme();
    let big = named("armebv7-none-eabi").scheme();
    // Byte order and bit-field order are separate values.
    let mut abi = named("armebv7-none-eabi").abi();
    abi.bit_field_order = BitOrder::LOW_FIRST.into();
    let mixed = LayoutScheme::new(abi_lowering(abi)).unwrap();
    // low = 5, next = -1.
    let want = [Scalar::Uint64(5), Scalar::Int64(-1)].map(FieldValue::Scalar);
    for (scheme, bytes) in [
        (&little, [0b1111_1101, 0, 0, 0]),
        (&big, [0b1011_1111, 0, 0, 0]),
        (&mixed, [0, 0, 0, 0b1111_1101]),
    ] {
        let node = decode(scheme, &pool, "PartUnit", &bytes).unwrap().node;
        assert!(node.fields().values().eq(&want));
    }
    // low = 5, next = -3.
    let want = [Scalar::Uint64(5), Scalar::Int64(-3)].map(FieldValue::Scalar);
    for (scheme, bytes) in [
        (&little, [0b1110_1101, 0, 0, 0]),
        (&big, [0b1011_1101, 0, 0, 0]),
    ] {
        let node = decode(scheme, &pool, "PartUnit", &bytes).unwrap().node;
        assert!(node.fields().values().eq(&want));
    }
    for (scheme, bytes, at) in [
        (&little, [0, 0, 0x80, 0], 2),
        (&big, [0, 0x80, 0, 0], 1),
        (&big, [0, 0, 0, 1], 3),
    ] {
        assert_eq!(
            refused_at(decode(scheme, &pool, "PartUnit", &bytes)),
            (at, String::new())
        );
    }
}

#[test]
fn short_input_is_refused() {
    let pool = pool();
    let (scheme, bytes) = aarch64();
    assert_eq!(
        refused_at(decode(&scheme, &pool, "Rec", &bytes[..55])).0,
        55
    );
    // The path names the field the missing byte is in.
    for (len, path) in [(0, "1"), (5, "3"), (30, "6"), (33, "6.2"), (43, "7[3]")] {
        assert_eq!(
            refused_at(decode(&scheme, &pool, "Rec", &bytes[..len])),
            (len as u64, path.to_string())
        );
    }
}

#[test]
fn refusals_name_the_entry_and_the_source_address() {
    let pool = pool();
    let scheme = named("aarch64-none-elf").scheme();
    // At 3: lead, pad, then two { key, pad, value }.
    let memory = [9, 9, 9, 1, 0, 2, 0, 3, 0, 4, 7, 5, 0];
    let result = from_layout(
        &scheme,
        &pool,
        message(&pool, "Entries"),
        memory.as_slice(),
        3,
        RedactionMode::None,
    );
    assert_eq!(refused_at(result), (10, "2[1]".into()));
}

#[test]
fn a_size_the_source_cannot_hold_is_refused() {
    let pool = pool();
    let scheme = named("aarch64-none-elf").scheme();
    assert_eq!(
        refused_at(decode(&scheme, &pool, "Large", &[0; 5000])),
        (5000, "1[5000]".into())
    );
}

#[test]
fn a_structure_past_the_last_address_is_refused() {
    let pool = pool();
    let (scheme, bytes) = aarch64();
    let result = from_layout(
        &scheme,
        &pool,
        message(&pool, "Rec"),
        bytes.as_slice(),
        u64::MAX - 10,
        RedactionMode::None,
    );
    assert_eq!(refusal(result).at, u64::MAX - 10);
}

/// Memory at the top of the address space, recording what is read.
struct Kernel<'a> {
    base: u64,
    bytes: &'a [u8],
    reads: RefCell<Vec<(u64, usize)>>,
}

impl ByteSource for Kernel<'_> {
    fn read(&self, at: u64, len: usize) -> Result<Cow<'_, [u8]>, Refusal> {
        self.reads.borrow_mut().push((at, len));
        let Some(start) = at.checked_sub(self.base) else {
            return Err(Refusal {
                at,
                path: StarPath::default(),
                why: "not mapped".into(),
            });
        };
        self.bytes.read(start, len).map_err(|r| Refusal {
            at: self.base + r.at,
            ..r
        })
    }
}

#[test]
fn a_structure_at_a_kernel_address() {
    let pool = pool();
    let (scheme, bytes) = aarch64();
    let base = 0xffff_8000_0000_0000;
    let source = Kernel {
        base,
        bytes: &bytes,
        reads: RefCell::default(),
    };
    let desc = message(&pool, "Rec");
    let decoded = from_layout(&scheme, &pool, desc, &source, base, RedactionMode::None).unwrap();
    let plain = decode(&scheme, &pool, "Rec", &bytes).unwrap();
    assert_eq!(decoded.node.tree_hash(), plain.node.tree_hash());
    // Read once, so that live memory gives one consistent copy.
    assert_eq!(*source.reads.borrow(), [(base, 56)]);

    let short = Kernel {
        base,
        bytes: &bytes[..50],
        reads: RefCell::default(),
    };
    let result = from_layout(&scheme, &pool, desc, &short, base, RedactionMode::None);
    assert_eq!(refused_at(result), (base + 50, "8".into()));
}

#[test]
fn a_placement_reads_only_the_placed_fields() {
    let pool = pool();
    let scheme = LayoutScheme::new(placed_lowering(
        &[("Entry", 1 << 20)],
        &[("Entry", 1, 8, 8), ("Entry", 2, 48, 16)],
    ))
    .unwrap();
    // The bytes between the fields are not known to be padding, so they are not checked.
    let bytes = [0xEE, 7, 0xEE, 0xEE, 0xEE, 0xEE, 0x34, 0x12];
    let source = Kernel {
        base: 0,
        bytes: &bytes,
        reads: RefCell::default(),
    };
    let desc = message(&pool, "Entry");
    let decoded = from_layout(&scheme, &pool, desc, &source, 0, RedactionMode::None).unwrap();
    let want = [Scalar::Uint64(7), Scalar::Uint64(0x1234)].map(FieldValue::Scalar);
    assert!(decoded.node.fields().values().eq(&want));
    assert_eq!(*source.reads.borrow(), [(1, 1), (6, 2)]);
}

/// A source that answers with fewer bytes than asked for.
struct Stingy;

impl ByteSource for Stingy {
    fn read(&self, _: u64, len: usize) -> Result<Cow<'_, [u8]>, Refusal> {
        Ok(vec![0; len - 1].into())
    }
}

#[test]
fn a_source_that_returns_the_wrong_length_is_refused() {
    let pool = pool();
    let (scheme, _) = aarch64();
    let desc = message(&pool, "Rec");
    let result = from_layout(&scheme, &pool, desc, &Stingy, 0, RedactionMode::None);
    assert_eq!(refusal(result).at, 55);
}

/// A source that answers with one byte more than asked for.
struct Generous;

impl ByteSource for Generous {
    fn read(&self, _: u64, len: usize) -> Result<Cow<'_, [u8]>, Refusal> {
        Ok(vec![0; len + 1].into())
    }
}

#[test]
fn a_structure_that_ends_at_the_last_address() {
    let pool = pool();
    let (scheme, bytes) = aarch64();
    let desc = message(&pool, "Rec");
    let base = u64::MAX - 55;
    let source = Kernel {
        base,
        bytes: &bytes,
        reads: RefCell::default(),
    };
    let decoded = from_layout(&scheme, &pool, desc, &source, base, RedactionMode::None).unwrap();
    let plain = decode(&scheme, &pool, "Rec", &bytes).unwrap();
    assert_eq!(decoded.node.tree_hash(), plain.node.tree_hash());

    let result = from_layout(&scheme, &pool, desc, &Generous, base, RedactionMode::None);
    assert_eq!(refusal(result).at, base);
    let result = from_layout(&scheme, &pool, desc, &Stingy, base, RedactionMode::None);
    assert_eq!(refusal(result).at, u64::MAX);
}
