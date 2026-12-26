// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Reading the ArcStar options off linked descriptors, path display, and slice reads.

use std::error::Error;

use buffa::{ExtensionSet, Message, UnknownField, UnknownFieldData};
use buffa_descriptor::DescriptorPool;
use buffa_descriptor::generated::descriptor::FileDescriptorSet;
use protoarc_arcstar::{
    ByteSource, Facts, Int, Kind, Pointer, Refusal, StarError, StarPath, Step, field_facts,
    is_bit_unit,
};

/// `sample.proto` and everything it imports, written by build.rs.
const SAMPLE: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/sample.fds"));

fn pool() -> DescriptorPool {
    DescriptorPool::decode(SAMPLE).expect("sample pool")
}

fn read(pool: &DescriptorPool, message: &str, number: u32) -> Result<Option<Facts>, StarError> {
    let message = pool.message_by_name(message).expect("message");
    field_facts(message.field(number).expect("field"))
}

fn facts(message: &str, number: u32) -> Option<Facts> {
    read(&pool(), message, number).expect("well-formed option")
}

fn int(facts: &Facts) -> &Int {
    match &facts.kind {
        Some(Kind::Int(int)) => int,
        other => panic!("expected int, got {other:?}"),
    }
}

fn pointer(facts: &Facts) -> &Pointer {
    match &facts.kind {
        Some(Kind::Pointer(pointer)) => pointer,
        other => panic!("expected pointer, got {other:?}"),
    }
}

#[test]
fn int_option_is_read() {
    assert_eq!(int(&facts("sample.Pte", 5).unwrap()).bits, 36);
}

#[test]
fn pointer_option_is_read() {
    let facts = facts("sample.Pte", 6).unwrap();
    let p = pointer(&facts);
    assert_eq!((p.target.as_str(), p.adjust), ("sample.Pte", -8));
}

#[test]
fn a_field_without_the_option_has_none() {
    assert!(facts("sample.Pte", 7).is_none());
}

/// The facts of `sample.Pte.frame` when its options hold exactly these 50871 records.
fn frame_facts(
    records: impl IntoIterator<Item = UnknownFieldData>,
) -> Result<Option<Facts>, StarError> {
    let mut set = FileDescriptorSet::decode_from_slice(SAMPLE).expect("descriptor set");
    let field = set
        .file
        .iter_mut()
        .flat_map(|file| &mut file.message_type)
        .flat_map(|message| &mut message.field)
        .find(|field| field.name.as_deref() == Some("frame"))
        .expect("frame");
    let unknown = field.options.get_or_insert_default().unknown_fields_mut();
    unknown.clear();
    for data in records {
        unknown.push(UnknownField {
            number: 50871,
            data,
        });
    }
    let pool = DescriptorPool::new(set).expect("pool");
    read(&pool, "sample.Pte", 5)
}

fn record(bytes: &[u8]) -> UnknownFieldData {
    UnknownFieldData::LengthDelimited(bytes.to_vec())
}

#[test]
fn a_malformed_option_is_an_error() {
    // Facts whose `int` announces five bytes and holds none; and a varint where a message belongs.
    for data in [record(&[0x0a, 0x05]), UnknownFieldData::Varint(1)] {
        assert!(frame_facts([data]).is_err());
    }
}

#[test]
fn facts_this_version_does_not_know_are_an_error() {
    // Each holds field 15 as a varint (0x78, 0x01) in one of the messages.
    for (bytes, holder) in [
        (&[0x78, 0x01][..], "Facts"),
        (&[0x0a, 0x02, 0x78, 0x01], "Int"),
        (&[0x12, 0x02, 0x78, 0x01], "Pointer"),
        (&[0x1a, 0x02, 0x78, 0x01], "Holds"),
        (&[0x1a, 0x04, 0x12, 0x02, 0x78, 0x01], "Case"),
    ] {
        let why = frame_facts([record(bytes)]).expect_err(holder).why;
        assert_eq!(why, format!("unknown field 15 in {holder}"));
    }
    let why = frame_facts([record(&[0x20, 0x63])]).unwrap_err().why;
    assert_eq!(why, "unknown BytesKind value 99");
}

#[test]
fn a_later_record_does_not_hide_an_unknown_fact() {
    // `int` with an unknown field, then a record that replaces it with `pointer`.
    let records = [
        record(&[0x0a, 0x02, 0x78, 0x01]),
        record(&[0x12, 0x02, 0x18, 0x0f]),
    ];
    assert!(frame_facts(records).is_err());
    // The same in one record, and an unknown BytesKind value in the place of the unknown field.
    for (bytes, why) in [
        (
            &[0x0a, 0x02, 0x78, 0x01, 0x12, 0x02, 0x18, 0x0f][..],
            "unknown field 15 in Int",
        ),
        (
            &[0x20, 0x63, 0x12, 0x02, 0x18, 0x0f],
            "unknown BytesKind value 99",
        ),
    ] {
        assert_eq!(frame_facts([record(bytes)]).unwrap_err().why, why);
    }
}

#[test]
fn records_on_one_field_merge() {
    // `int { bits: 36 }`, then `int { signed: true }` with `counted_by: 3`.
    let facts = frame_facts([
        record(&[0x0a, 0x02, 0x08, 0x24]),
        record(&[0x0a, 0x02, 0x10, 0x01, 0x48, 0x03]),
    ])
    .unwrap()
    .unwrap();
    assert_eq!((int(&facts).bits, int(&facts).signed), (36, true));
    assert_eq!(facts.counted_by, Some(3));
}

#[test]
fn a_count_is_read_with_and_without_a_kind() {
    let with_kind = facts("sample.Lists", 1).unwrap();
    assert_eq!((int(&with_kind).bits, with_kind.fixed_count), (12, Some(4)));
    let alone = facts("sample.Lists", 2).unwrap();
    assert!(alone.kind.is_none());
    assert_eq!(alone.fixed_count, Some(8));
}

#[test]
fn bit_unit_option_is_read() {
    let pool = pool();
    let is_unit = |name| is_bit_unit(pool.message_by_name(name).expect("message")).unwrap();
    assert!(is_unit("sample.Flags"));
    assert!(!is_unit("sample.Pte"));
}

#[test]
fn a_unit_of_another_size_is_an_error() {
    let read = |bits: &[u64]| {
        let mut set = FileDescriptorSet::decode_from_slice(SAMPLE).expect("descriptor set");
        let flags = set
            .file
            .iter_mut()
            .flat_map(|file| &mut file.message_type)
            .find(|message| message.name.as_deref() == Some("Flags"))
            .expect("Flags");
        let unknown = flags.options.get_or_insert_default().unknown_fields_mut();
        unknown.clear();
        for bits in bits {
            unknown.push(UnknownField {
                number: 50872,
                data: UnknownFieldData::Varint(*bits),
            });
        }
        let pool = DescriptorPool::new(set).expect("pool");
        is_bit_unit(pool.message_by_name("sample.Flags").expect("message"))
    };
    assert_eq!(read(&[]), Ok(false));
    assert_eq!(read(&[32]), Ok(true));
    // 0 states a size, which an option that is absent does not. The last is 32 only in 32 bits.
    for bits in [0, 1, 16, 64, (1 << 32) + 32] {
        let why = read(&[bits]).expect_err("another size").why;
        assert_eq!(why, format!("a unit of {bits} bits, and only 32 is known"));
    }
    // A later record does not hide one that is wrong.
    assert!(read(&[64, 32]).is_err());
}

#[test]
fn path_display() {
    assert_eq!(
        StarPath(vec![
            Step::Field(1),
            Step::Field(10),
            Step::Index(2),
            Step::Field(3),
            Step::Decoded,
            Step::Field(1),
            Step::Followed,
        ])
        .to_string(),
        "1.10[2].3!.1*"
    );
}

#[test]
fn a_refusal_is_an_error_that_says_where() {
    let refusal = Refusal {
        at: 7,
        path: StarPath(vec![Step::Field(1), Step::Index(2)]),
        why: "nonzero padding".into(),
    };
    let error: Box<dyn Error> = Box::new(refusal);
    assert_eq!(
        error.to_string(),
        "refused at byte 7 (path \"1[2]\"): nonzero padding"
    );
}

#[test]
fn a_slice_refuses_a_read_past_its_end() {
    let bytes: &[u8] = &[1, 2, 3, 4];
    assert_eq!(&*bytes.read(1, 3).unwrap(), &[2, 3, 4]);
    assert_eq!(&*bytes.read(4, 0).unwrap(), &[] as &[u8]);
    // `at` is the first position that is not available.
    assert_eq!(bytes.read(2, 3).unwrap_err().at, 4);
    assert_eq!(bytes.read(9, 1).unwrap_err().at, 9);
    assert_eq!(bytes.read(u64::MAX, usize::MAX).unwrap_err().at, u64::MAX);
}
