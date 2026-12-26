// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! What the caller did not write has a bounded cost.
//!
//! `to_der_within` stops before it copies what would pass its limit. The parts of a node are
//! shared, so a node that takes little memory can stand for a great many octets. And a schema with
//! its lowering costs what its size does, however wide its messages are.

mod common;

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use DerForm::*;
use buffa::{ExtensionSet, Message, UnknownField, UnknownFieldData};
use buffa_descriptor::DescriptorPool;
use buffa_descriptor::generated::descriptor::{
    DescriptorProto, FieldDescriptorProto, FileDescriptorProto, FileDescriptorSet,
    OneofDescriptorProto,
    field_descriptor_proto::{Label, Type},
};
use common::{Codec, KIND, Rule, implicit, lowering, message, plain, tlv, unwritable};
use protoarc_arcstar::{Case, Decoded, DerForm, Facts, Holds, Kind};
use protoarc_der::{DerError, DerScheme, from_der};
use protoarc_tree::{FieldValue, NodeRef, ProtoNode, RedactionMode};

thread_local! {
    /// Bytes this thread asked for, whether or not it gave them back.
    static ALLOCATED: Cell<usize> = const { Cell::new(0) };
}

struct Counting;

// SAFETY: every call goes to the system allocator with the arguments it came with. The counter
// is a `Cell` without a destructor, so using it does not allocate.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        ALLOCATED.set(ALLOCATED.get() + layout.size());
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, at: *mut u8, layout: Layout) {
        unsafe { System.dealloc(at, layout) }
    }

    unsafe fn realloc(&self, at: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        ALLOCATED.set(ALLOCATED.get() + size);
        unsafe { System.realloc(at, layout, size) }
    }
}

#[global_allocator]
static COUNTING: Counting = Counting;

const MIB: usize = 1 << 20;

/// Refuses `node` for the limit, and gives the path and the bytes allocated on the way.
#[track_caller]
fn stopped(codec: &Codec, node: &ProtoNode, limit: usize) -> (String, usize) {
    let before = ALLOCATED.get();
    let result = codec.encode_within(node, limit as u64);
    let allocated = ALLOCATED.get() - before;
    let (path, why) = unwritable(result);
    assert!(why.contains(&format!("limit of {limit} octets")), "{why}");
    (path.to_string(), allocated)
}

fn node<const N: usize>(fields: [(u32, FieldValue); N]) -> ProtoNode {
    ProtoNode::new(RedactionMode::None, BTreeMap::from(fields), Vec::new())
}

fn codec(package: &str, name: &str, fields: &[(&str, u32, Rule)]) -> Codec {
    Codec::new(lowering(package, fields), &format!("{package}.{name}"))
}

#[test]
fn a_nested_list_of_shared_entries_is_stopped() {
    let codec = codec(
        "der.test",
        "NestedList",
        &[("NestedList", 1, plain(SEQUENCE_OF))],
    );
    // Every level holds the one below twice: 2^25 empty lists in 26 nodes.
    let shared = (0..25).fold(node([]), |inner, _| {
        let inner = FieldValue::Message(NodeRef::hot(inner));
        node([(1, FieldValue::repeated(vec![inner.clone(), inner]))])
    });
    let (path, allocated) = stopped(&codec, &shared, MIB / 16);
    assert!(path.starts_with("1[0].1[0]"), "{path}");
    // Each octet is copied once for every level it is in, into a buffer that doubles.
    assert!(allocated < 16 * MIB, "{allocated} bytes allocated");
}

#[test]
fn a_shared_large_value_is_stopped() {
    let names = codec(
        "der.test",
        "Attributes",
        &[
            ("Attributes", 0, plain(CHOICE)),
            ("Attributes", 1, plain(SEQUENCE_OF)),
            ("Attribute", 1, KIND),
            ("Attribute", 2, plain(ANY)),
        ],
    );
    let large = FieldValue::bytes(tlv(4, &vec![7; MIB / 2]));
    let entry = node([(1, FieldValue::bytes([0x2a])), (2, large)]);
    let entry = FieldValue::Message(NodeRef::hot(entry));
    let shared = node([(1, FieldValue::repeated(vec![entry; 1_000]))]);
    // One entry fits, and the value of the next does not.
    let (path, allocated) = stopped(&names, &shared, MIB);
    assert_eq!(path, "1[1].2");
    assert!(allocated < 4 * MIB, "{allocated} bytes allocated");
    // Not even one fits, so the large value is not copied at all.
    let (path, allocated) = stopped(&names, &shared, MIB / 4);
    assert_eq!(path, "1[0].2");
    assert!(allocated < MIB / 8, "{allocated} bytes allocated");

    // The same for a value whose content is checked.
    let octets = codec(
        "x509.test",
        "SubjectPublicKeyInfo",
        &[
            ("SubjectPublicKeyInfo", 1, plain(SEQUENCE)),
            ("SubjectPublicKeyInfo", 2, KIND),
            ("AlgorithmIdentifier", 1, KIND),
            ("AlgorithmIdentifier", 2, plain(ANY)),
        ],
    );
    let algorithm = node([(1, FieldValue::bytes([0x2a]))]);
    let algorithm = FieldValue::Message(NodeRef::hot(algorithm));
    let key = node([(1, algorithm), (2, FieldValue::bytes(vec![0; MIB]))]);
    let (path, allocated) = stopped(&octets, &key, MIB / 4);
    assert_eq!(path, "2");
    assert!(allocated < MIB / 8, "{allocated} bytes allocated");
}

/// Field `number`, of the message `of` or of bytes.
fn field(number: usize, of: Option<&str>) -> FieldDescriptorProto {
    FieldDescriptorProto {
        name: Some(format!("f{number}")),
        number: Some(number as i32),
        label: Some(Label::LABEL_OPTIONAL),
        r#type: Some(of.map_or(Type::TYPE_BYTES, |_| Type::TYPE_MESSAGE)),
        type_name: of.map(|name| format!(".w.{name}")),
        ..Default::default()
    }
}

fn sequence(name: &str, field: Vec<FieldDescriptorProto>) -> DescriptorProto {
    DescriptorProto {
        name: Some(name.into()),
        field,
        ..Default::default()
    }
}

/// `fields` as the arms of one oneof.
fn choice(name: &str, mut fields: Vec<FieldDescriptorProto>) -> DescriptorProto {
    for field in &mut fields {
        field.oneof_index = Some(0);
    }
    DescriptorProto {
        oneof_decl: vec![OneofDescriptorProto {
            name: Some("kind".into()),
            ..Default::default()
        }],
        ..sequence(name, fields)
    }
}

/// Decodes `bytes` as `w.Root`, and gives what that took: the bytes allocated and the time.
fn decode_wide(
    messages: Vec<DescriptorProto>,
    rules: &[(&str, u32, Rule)],
    bytes: &[u8],
) -> (Result<Decoded, DerError>, usize, Duration) {
    let pool = DescriptorPool::new(FileDescriptorSet {
        file: vec![FileDescriptorProto {
            name: Some("wide.proto".into()),
            package: Some("w".into()),
            syntax: Some("proto3".into()),
            message_type: messages,
            ..Default::default()
        }],
        ..Default::default()
    })
    .expect("a wide schema");
    let scheme = DerScheme::new(lowering("w", rules)).expect("a scheme");
    let root = message(&pool, "w.Root");
    let (before, start) = (ALLOCATED.get(), Instant::now());
    let decoded = from_der(&scheme, &pool, root, bytes, RedactionMode::None);
    let took = start.elapsed();
    (decoded, ALLOCATED.get() - before, took)
}

const WIDE: usize = 4_000;

/// `WIDE` arms with a tag each, and their part of the lowering.
fn wide_choice() -> (DescriptorProto, Vec<(&'static str, u32, Rule)>) {
    let arms = choice("Wide", (1..=WIDE).map(|n| field(n, None)).collect());
    let rules = (1..=WIDE as u32).map(|n| ("Wide", n, implicit(n, OCTET_STRING)));
    (arms, rules.collect())
}

#[test]
fn a_wide_choice_is_kept_once_for_all_its_fields() {
    let (arms, mut rules) = wide_choice();
    rules.extend((1..=WIDE as u32).map(|n| ("Root", n, plain(CHOICE))));
    let fields = (1..=WIDE).map(|n| field(n, Some("Wide"))).collect();
    let (decoded, allocated, took) =
        decode_wide(vec![sequence("Root", fields), arms], &rules, &[0x30, 0]);
    assert_eq!(common::refusal(decoded).at, 2);
    // A copy for every field takes over 190 MiB.
    assert!(allocated < 32 * MIB, "{allocated} bytes allocated");
    assert!(took < Duration::from_secs(5), "{took:?}");
}

#[test]
fn a_wide_choice_in_many_others_is_refused() {
    let (arms, mut rules) = wide_choice();
    // Each has one arm of its own beside the wide one, so none can share its tags.
    let names: Vec<_> = (1..=WIDE).map(|n| format!("C{n}")).collect();
    let mut messages = vec![arms];
    for name in &names {
        messages.push(choice(name, vec![field(1, None), field(2, Some("Wide"))]));
        rules.extend([
            (&**name, 1, plain(OCTET_STRING)),
            (&**name, 2, plain(CHOICE)),
        ]);
    }
    rules.extend((1..=WIDE as u32).map(|n| ("Root", n, plain(CHOICE))));
    let fields = (1..).zip(&names).map(|(n, name)| field(n, Some(name)));
    messages.push(sequence("Root", fields.collect()));
    let (decoded, allocated, _) = decode_wide(messages, &rules, &[0x30, 0]);
    let Err(DerError::Lowering(why)) = decoded else {
        panic!("expected a lowering error, got {decoded:?}")
    };
    assert!(why.contains("tags in all"), "{why}");
    assert!(allocated < 64 * MIB, "{allocated} bytes allocated");
}

#[test]
fn many_cases_of_a_held_value_are_looked_up() {
    const CASES: usize = 100_000;
    let key = |n: usize| (n as u32).to_be_bytes().to_vec();
    let holds = Holds {
        selected_by: 1,
        cases: (1..=CASES)
            .map(|n| Case {
                key: key(n),
                arm: 1 + (n % 2) as u32,
                ..Default::default()
            })
            .collect(),
        ..Default::default()
    };
    let facts = Facts {
        kind: Some(Kind::Holds(Box::new(holds))),
        ..Default::default()
    };
    let mut held = field(2, Some("Held"));
    let options = held.options.get_or_insert_default();
    options.unknown_fields_mut().push(UnknownField {
        number: 50871,
        data: UnknownFieldData::LengthDelimited(facts.encode_to_vec()),
    });
    let messages = vec![
        sequence("Root", vec![field(1, None), held]),
        choice("Held", vec![field(1, None), field(2, None)]),
    ];
    let rules = ["Root", "Held"].map(|name| [1, 2].map(|n| (name, n, plain(OCTET_STRING))));
    let value = [tlv(4, &key(CASES)), tlv(4, &tlv(4, &[7]))].concat();
    let (decoded, _, took) = decode_wide(messages, &rules.concat(), &tlv(0x30, &value));
    let node = decoded.expect("decodes").node;
    let Some(FieldValue::Message(held)) = node.get_field(2) else {
        panic!("a held value")
    };
    let arm = held.as_hot().expect("loaded").get_field(1);
    assert_eq!(arm, Some(&FieldValue::bytes([7])));
    // Comparing every case with every other takes 9 s, and 28 s in a debug build.
    assert!(took < Duration::from_secs(2), "{took:?}");
}
