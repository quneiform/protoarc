// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Lowerings and schemas that state no layout, or an impossible one.

mod common;

use buffa::{ExtensionSet, UnknownField, UnknownFieldData};
use buffa_descriptor::DescriptorPool;
use buffa_descriptor::generated::descriptor::field_descriptor_proto::{Label, Type};
use buffa_descriptor::generated::descriptor::{
    DescriptorProto, FieldDescriptorProto, FileDescriptorProto, FileDescriptorSet,
};
use common::*;
use protoarc_arcstar::{Abi, BitOrder, ByteOrder, Der, How, Lowering};
use protoarc_layout::{LayoutError, LayoutScheme, offset_of, size_of};
use protoarc_tree::store::DEFAULT_MAX_DECODE_DEPTH;
use protoarc_tree::{FieldValue, Scalar};

#[track_caller]
fn why<T: std::fmt::Debug>(result: Result<T, LayoutError>) -> String {
    match result {
        Err(LayoutError::Lowering(why)) => why,
        other => panic!("expected a lowering error, got {other:?}"),
    }
}

fn abi() -> Abi {
    named("aarch64-none-elf").abi()
}

#[test]
fn a_lowering_without_a_layout_is_an_error() {
    why(LayoutScheme::new(Lowering::default()));
    why(LayoutScheme::new(lowering(None)));
    why(LayoutScheme::new(Lowering {
        how: Some(How::Der(Box::<Der>::default())),
        ..Default::default()
    }));
}

#[test]
fn a_field_the_lowering_does_not_know_is_an_error() {
    let mut abi = abi();
    abi.unknown_fields_mut().push(UnknownField {
        number: 15,
        data: UnknownFieldData::Varint(1),
    });
    assert!(why(LayoutScheme::new(abi_lowering(abi))).contains("15"));
}

#[test]
fn impossible_abi_values_are_errors() {
    let changes: [fn(&mut Abi); 8] = [
        |a| a.pointer_bytes = 3,
        |a| a.pointer_bytes = 16,
        |a| a.long_bytes = 6,
        |a| a.int64_align = 12,
        |a| a.int64_align = 16,
        |a| a.wide_unit = 24,
        |a| a.byte_order = 7.into(),
        |a| a.bit_field_order = 7.into(),
    ];
    for (i, change) in changes.iter().enumerate() {
        let mut abi = abi();
        change(&mut abi);
        let result = LayoutScheme::new(abi_lowering(abi));
        assert!(matches!(result, Err(LayoutError::Lowering(_))), "case {i}");
    }
}

/// proto3 cannot tell 0 from absent, so 0 is an error where the value is needed.
#[test]
fn an_abi_value_of_zero_is_an_error_when_needed() {
    let pool = pool();
    type Case = (fn(&mut Abi), &'static str, &'static str);
    let cases: [Case; 4] = [
        (|a| a.pointer_bytes = 0, "Rec", "pointer_bytes"),
        (|a| a.long_bytes = 0, "Rec", "long_bytes"),
        (|a| a.int64_align = 0, "Inner", "int64_align"),
        (|a| a.wide_unit = 0, "Wide", "wide_unit"),
    ];
    for (change, name, value) in cases {
        let mut abi = abi();
        change(&mut abi);
        let scheme = LayoutScheme::new(abi_lowering(abi)).unwrap();
        let why = why(size_of(&scheme, &pool, message(&pool, name)));
        assert!(why.contains(value), "{why}");
        assert_eq!(size_of(&scheme, &pool, message(&pool, "Entry")).unwrap(), 4);
    }
}

/// A lowering for a big-endian target whose author left out an order must not decode as if the
/// target were little-endian.
#[test]
fn an_order_that_is_left_out_is_an_error_when_needed() {
    let pool = pool();
    let target = named("armebv7-none-eabi");
    let without_bytes = Abi {
        byte_order: ByteOrder::default().into(),
        ..target.abi()
    };
    let without_bits = Abi {
        bit_field_order: BitOrder::default().into(),
        ..target.abi()
    };
    let scheme = |abi| LayoutScheme::new(abi_lowering(abi)).unwrap();
    let (no_bytes, no_bits) = (scheme(without_bytes), scheme(without_bits));
    let (rec, _) = load_rec(&target);
    for (scheme, name, order) in [
        (&no_bytes, "Rec", "byte_order"),
        (&no_bytes, "Entry", "byte_order"),
        (&no_bytes, "PartUnit", "byte_order"),
        (&no_bits, "Rec", "bit_field_order"),
        (&no_bits, "PartUnit", "bit_field_order"),
    ] {
        let why = why(decode(scheme, &pool, name, &rec));
        assert!(
            why.contains(&format!("does not state {order}")),
            "{name}: {why}"
        );
    }
    // No bit-field, and no value of more than one byte.
    decode(&no_bits, &pool, "Entry", &rec[..4]).unwrap();
    decode(&no_bytes, &pool, "OneByte", &[7]).unwrap();
}

#[test]
fn schemas_without_a_layout_are_errors() {
    let pool = pool();
    let scheme = named("aarch64-none-elf").scheme();
    for (name, reason) in [
        ("BareBytes", "nothing states its width"),
        ("Huge", "does not fit in 64 bits"),
        ("BareString", "String field"),
        ("BareInteger", "nothing states its width"),
        ("BareFixed", "nothing states its width"),
        ("BareEnum", "enum"),
        ("Mapped", "map"),
        ("Empty", "without fields"),
        ("HoldsEmpty", "without fields"),
        ("Recursive", "contains itself"),
        ("Choice", "oneof kind"),
        ("CountedBy", "counted by a sibling"),
        ("Uncounted", "without fixed_count"),
        ("CountZero", "no entries"),
        ("CountOnSingular", "not repeated"),
        ("CountTooLarge", "too many"),
        ("NoWidth", "0 bits"),
        ("TooWideForUint64", "65 bits"),
        ("TooNarrowForBytes", "64 bits"),
        ("TooWide", "257 bits"),
        ("SignMismatch", "sint64"),
        ("LongWithBits", "c_long"),
        ("PointerOnUint64", "these facts"),
        ("Time", "these facts"),
        ("Held", "another encoding"),
        ("UnitTooFull", "32-bit unit"),
        ("UnitOf64", "a unit of 64 bits"),
        ("UnitWithPointer", "one integer"),
    ] {
        let sized = why(size_of(&scheme, &pool, message(&pool, name)));
        assert!(sized.contains(reason), "{name}: {sized}");
        assert_eq!(why(decode(&scheme, &pool, name, &[0; 64])), sized);
    }
}

/// `D0` holds `D1` and so on down to `D<levels - 1>`, which holds an integer.
fn nested(levels: usize) -> (DescriptorPool, LayoutScheme) {
    let names: Vec<String> = (0..levels).map(|i| format!("D{i}")).collect();
    let messages = (0..levels).map(|i| {
        let inner = names.get(i + 1);
        DescriptorProto {
            name: Some(names[i].clone()),
            field: vec![FieldDescriptorProto {
                name: Some("value".into()),
                number: Some(1),
                label: Some(Label::LABEL_OPTIONAL),
                r#type: Some(match inner {
                    Some(_) => Type::TYPE_MESSAGE,
                    None => Type::TYPE_UINT64,
                }),
                type_name: inner.map(|name| format!(".layout.test.{name}")),
                ..Default::default()
            }],
            ..Default::default()
        }
    });
    let file = FileDescriptorProto {
        name: Some("nested.proto".into()),
        package: Some("layout.test".into()),
        syntax: Some("proto3".into()),
        message_type: messages.collect(),
        ..Default::default()
    };
    let pool = DescriptorPool::new(FileDescriptorSet {
        file: vec![file],
        ..Default::default()
    })
    .unwrap();
    let sizes: Vec<_> = names.iter().map(|name| (name.as_str(), 1)).collect();
    let fields: Vec<_> = names.iter().map(|name| (name.as_str(), 1, 0, 8)).collect();
    let scheme = LayoutScheme::new(placed_lowering(&sizes, &fields)).unwrap();
    (pool, scheme)
}

#[test]
fn deep_nesting_is_an_error() {
    let (pool, scheme) = nested(DEFAULT_MAX_DECODE_DEPTH);
    decode(&scheme, &pool, "D0", &[1]).unwrap();
    let (pool, scheme) = nested(DEFAULT_MAX_DECODE_DEPTH + 1);
    assert!(why(decode(&scheme, &pool, "D0", &[1])).contains("nested"));
    let (pool, scheme) = nested(20_000);
    assert!(why(decode(&scheme, &pool, "D0", &[1])).contains("nested"));
}

#[test]
fn a_missing_field_number_is_an_error() {
    let pool = pool();
    let scheme = named("aarch64-none-elf").scheme();
    why(offset_of(&scheme, &pool, message(&pool, "Rec"), 99));
}

#[test]
fn a_descriptor_of_another_pool_is_an_error() {
    let (ours, other) = (pool(), pool());
    let scheme = named("aarch64-none-elf").scheme();
    why(size_of(&scheme, &ours, message(&other, "Rec")));
}

#[test]
fn impossible_placements_are_errors() {
    type Case<'a> = (
        &'a str,
        &'a [(&'a str, u64)],
        &'a [(&'a str, u32, u64, u64)],
    );
    let pool = pool();
    let entry: &[(&str, u64)] = &[("Entry", 4)];
    let cases: &[Case] = &[
        (
            "no message size",
            &[],
            &[("Entry", 1, 0, 8), ("Entry", 2, 16, 16)],
        ),
        ("no field", entry, &[("Entry", 1, 0, 8)]),
        ("overlap", entry, &[("Entry", 1, 0, 8), ("Entry", 2, 7, 16)]),
        (
            "past the end",
            entry,
            &[("Entry", 1, 0, 8), ("Entry", 2, 17, 16)],
        ),
        (
            "offset overflow",
            entry,
            &[("Entry", 1, 0, 8), ("Entry", 2, u64::MAX, 16)],
        ),
        (
            "narrower than declared",
            entry,
            &[("Entry", 1, 0, 8), ("Entry", 2, 16, 15)],
        ),
        (
            "zero width",
            entry,
            &[("Entry", 1, 0, 0), ("Entry", 2, 16, 16)],
        ),
        (
            "twice",
            entry,
            &[("Entry", 1, 0, 8), ("Entry", 1, 8, 8), ("Entry", 2, 16, 16)],
        ),
        (
            "unknown field",
            entry,
            &[("Entry", 1, 0, 8), ("Entry", 2, 16, 16), ("Entry", 3, 8, 8)],
        ),
        (
            "zero size",
            &[("Entry", 0)],
            &[("Entry", 1, 0, 8), ("Entry", 2, 16, 16)],
        ),
        (
            "size twice",
            &[("Entry", 4), ("Entry", 8)],
            &[("Entry", 1, 0, 8), ("Entry", 2, 16, 16)],
        ),
        (
            "size overflow",
            &[("Entry", u64::MAX)],
            &[("Entry", 1, 0, 8), ("Entry", 2, 16, 16)],
        ),
    ];
    for (case, sizes, fields) in cases {
        let result = LayoutScheme::new(placed_lowering(sizes, fields))
            .and_then(|scheme| size_of(&scheme, &pool, message(&pool, "Entry")));
        assert!(matches!(result, Err(LayoutError::Lowering(_))), "{case}");
    }

    // Entries of 4 bytes: the field must be 2 x 32 bits and start on a byte.
    for (offset, bits) in [(8, 63), (8, 48), (12, 64)] {
        let scheme = LayoutScheme::new(placed_lowering(
            &[("Entry", 4), ("Entries", 16)],
            &[
                ("Entries", 1, 0, 8),
                ("Entries", 2, offset, bits),
                ("Entry", 1, 0, 8),
                ("Entry", 2, 16, 16),
            ],
        ))
        .unwrap();
        why(size_of(&scheme, &pool, message(&pool, "Entries")));
    }
}

/// Under a placement the stated size is the width, so uninterpreted bytes and plain integers
/// have a layout.
#[test]
fn a_placement_gives_the_width_a_field_lacks() {
    let pool = pool();
    let scheme = LayoutScheme::new(placed_lowering(
        &[("BareBytes", 4), ("BareInteger", 4), ("BareString", 4)],
        &[
            ("BareBytes", 1, 8, 24),
            ("BareInteger", 1, 4, 12),
            ("BareString", 1, 0, 32),
        ],
    ))
    .unwrap();
    let field = |name| {
        let node = decode(&scheme, &pool, name, &[0x1F, 2, 3, 4]).unwrap().node;
        node.get_field(1).cloned().unwrap()
    };
    assert_eq!(field("BareBytes"), FieldValue::bytes([2, 3, 4]));
    assert_eq!(
        field("BareInteger"),
        FieldValue::Scalar(Scalar::Uint64(0x021))
    );
    why(size_of(&scheme, &pool, message(&pool, "BareString")));
}
