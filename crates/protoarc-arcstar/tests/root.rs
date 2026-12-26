// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The root of a schema with its lowering: what it covers, what it does not depend on, and what
//! is refused.

use std::cmp::Reverse;
use std::collections::BTreeMap;
use std::mem;

use buffa::encoding::encode_varint;
use buffa::{EnumValue, ExtensionSet, Message, UnknownField as Record, UnknownFieldData};
use buffa_descriptor::generated::descriptor::feature_set::{
    EnumType, FieldPresence, MessageEncoding,
};
use buffa_descriptor::generated::descriptor::field_descriptor_proto::{Label, Type};
use buffa_descriptor::generated::descriptor::source_code_info::Location;
use buffa_descriptor::generated::descriptor::{
    DescriptorProto, Edition, FeatureSet, FieldDescriptorProto, FileDescriptorProto,
    FileDescriptorSet, OneofDescriptorProto, SourceCodeInfo,
};
use buffa_descriptor::{DescriptorPool, FieldKind, MessageDescriptor, SingularKind};
use protoarc_arcstar::proto::{BIT_UNIT, FACTS};
use protoarc_arcstar::{
    Abi, Der, DerField, DerForm, How, Layout, Lowering, Placed, Placement, RootError, Sized,
    Source, Tagging, check_lowering_root, lowering_root, schema_root,
};
use protoarc_rule::{Blake3Alg, ChunkTreeConfig, UnknownField};
use protoarc_tree::{ProtoArc, RedactionMode, Sha256Alg, TreeHash};
use protoarc_wire::{from_wire_raw, root_from_wire_with, to_wire_raw};

/// `sample.proto` and everything it imports, written by build.rs.
const SAMPLE: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/sample.fds"));

/// `arcstar_lowering.proto`, `arcstar.proto` and `descriptor.proto`, written by build.rs. No schema
/// has the first of them.
const LOWERING: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/arcstar.fds"));

/// As the definition has it, stated a second time.
const CHUNKS: ChunkTreeConfig = ChunkTreeConfig {
    inline_bytes_threshold: 256,
    chunk_size: 4096,
    arity: 4,
};

type Edit<T> = (&'static str, fn(&mut T));

fn sample() -> FileDescriptorSet {
    FileDescriptorSet::decode_from_slice(SAMPLE).expect("descriptor set")
}

fn root(set: &FileDescriptorSet) -> TreeHash {
    schema_root(&Sha256Alg::new(), set).expect("schema root")
}

fn refused(set: &FileDescriptorSet) -> String {
    let error = schema_root(&Sha256Alg::new(), set).expect_err("refused");
    assert!(matches!(error, RootError::Refused { .. }), "{error}");
    error.to_string()
}

fn lowered(lowering: &Lowering) -> TreeHash {
    lowering_root(&Sha256Alg::new(), lowering).expect("lowering root")
}

fn lowering_refused(lowering: &Lowering) -> String {
    let error = lowering_root(&Sha256Alg::new(), lowering).expect_err("refused");
    assert!(matches!(error, RootError::Refused { .. }), "{error}");
    error.to_string()
}

fn file_named<'a>(set: &'a mut FileDescriptorSet, name: &str) -> &'a mut FileDescriptorProto {
    set.file
        .iter_mut()
        .find(|file| file.name.as_deref() == Some(name))
        .expect("file")
}

fn file(set: &mut FileDescriptorSet) -> &mut FileDescriptorProto {
    file_named(set, "sample.proto")
}

fn message<'a>(set: &'a mut FileDescriptorSet, name: &str) -> &'a mut DescriptorProto {
    file(set)
        .message_type
        .iter_mut()
        .find(|message| message.name.as_deref() == Some(name))
        .expect("message")
}

/// `sample.Pte.plain`, which has no options.
fn plain(set: &mut FileDescriptorSet) -> &mut FieldDescriptorProto {
    &mut message(set, "Pte").field[2]
}

/// The features of `sample.Pte.plain`.
fn features(set: &mut FileDescriptorSet) -> &mut FeatureSet {
    let options = plain(set).options.get_or_insert_default();
    options.features.get_or_insert_default()
}

/// The options records of `sample.Pte.frame` are these.
fn set_frame(set: &mut FileDescriptorSet, records: impl IntoIterator<Item = (u32, Vec<u8>)>) {
    let options = message(set, "Pte").field[0].options.get_or_insert_default();
    let unknown = options.unknown_fields_mut();
    unknown.clear();
    for (number, bytes) in records {
        unknown.push(Record {
            number,
            data: UnknownFieldData::LengthDelimited(bytes),
        });
    }
}

fn varint(number: u32, value: u64) -> Record {
    Record {
        number,
        data: UnknownFieldData::Varint(value),
    }
}

/// Every edit gives a root that is neither that of `base` nor that of another edit.
fn all_differ<T: Clone>(base: &T, edits: &[Edit<T>], root: impl Fn(&T) -> TreeHash) {
    let mut seen = BTreeMap::from([(root(base), "no edit")]);
    for (name, edit) in edits {
        let mut edited = base.clone();
        edit(&mut edited);
        if let Some(other) = seen.insert(root(&edited), name) {
            panic!("{name} has the root of {other}");
        }
    }
}

#[test]
fn the_schema_root_covers_what_a_decode_depends_on() {
    let edits: &[Edit<FileDescriptorSet>] = &[
        ("message name", |set| {
            message(set, "Pte").name = Some("Pt".into())
        }),
        ("field name", |set| plain(set).name = Some("other".into())),
        ("field number", |set| plain(set).number = Some(8)),
        ("field type", |set| {
            plain(set).r#type = Some(Type::TYPE_UINT32)
        }),
        ("label", |set| {
            plain(set).label = Some(Label::LABEL_REPEATED)
        }),
        ("proto3 optional", |set| {
            plain(set).proto3_optional = Some(true)
        }),
        ("oneof declared", |set| {
            message(set, "Pte").oneof_decl.push(OneofDescriptorProto {
                name: Some("pick".into()),
                ..Default::default()
            });
        }),
        ("oneof member", |set| plain(set).oneof_index = Some(0)),
        ("syntax", |set| file(set).syntax = Some("proto2".into())),
        ("no syntax", |set| file(set).syntax = None),
        ("edition 2023", |set| {
            file(set).edition = Some(Edition::EDITION_2023)
        }),
        ("edition 2024", |set| {
            file(set).edition = Some(Edition::EDITION_2024)
        }),
        ("package", |set| file(set).package = Some("simple".into())),
        ("field order", |set| message(set, "Pte").field.swap(0, 1)),
        ("facts: width", |set| {
            set_frame(set, [(50871, vec![0x0a, 2, 0x08, 0x25])])
        }),
        ("facts: sign", |set| {
            set_frame(set, [(50871, vec![0x0a, 4, 0x08, 0x24, 0x10, 1])]);
        }),
        ("facts: none", |set| set_frame(set, [])),
        ("facts: added", |set| {
            let options = plain(set).options.get_or_insert_default();
            options.unknown_fields_mut().push(Record {
                number: FACTS.number(),
                data: UnknownFieldData::LengthDelimited(vec![0x0a, 2, 0x08, 0x24]),
            });
        }),
        ("bit_unit: none", |set| {
            let options = message(set, "Flags").options.get_or_insert_default();
            options.unknown_fields_mut().clear();
        }),
        ("bit_unit: 64", |set| {
            let options = message(set, "Flags").options.get_or_insert_default();
            options.unknown_fields_mut().clear();
            options
                .unknown_fields_mut()
                .push(varint(BIT_UNIT.number(), 64));
        }),
        ("bit_unit: added", |set| {
            let options = message(set, "Pte").options.get_or_insert_default();
            options
                .unknown_fields_mut()
                .push(varint(BIT_UNIT.number(), 32));
        }),
        ("type name", |set| {
            let field = plain(set);
            field.r#type = Some(Type::TYPE_MESSAGE);
            field.type_name = Some(".sample.Pte".into());
        }),
        ("other type name", |set| {
            let field = plain(set);
            field.r#type = Some(Type::TYPE_MESSAGE);
            field.type_name = Some(".sample.Flags".into());
        }),
        ("default value", |set| {
            plain(set).default_value = Some("1".into())
        }),
        ("packed", |set| {
            plain(set).options.get_or_insert_default().packed = Some(true);
        }),
        ("not packed", |set| {
            plain(set).options.get_or_insert_default().packed = Some(false);
        }),
        ("map entry", |set| {
            let options = message(set, "Pte").options.get_or_insert_default();
            options.map_entry = Some(true);
        }),
        ("field presence", |set| {
            features(set).field_presence = Some(FieldPresence::LEGACY_REQUIRED);
        }),
        ("message encoding", |set| {
            features(set).message_encoding = Some(MessageEncoding::DELIMITED);
        }),
        ("enum type", |set| {
            features(set).enum_type = Some(EnumType::CLOSED);
        }),
        ("file features", |set| {
            let options = file(set).options.get_or_insert_default();
            let features = options.features.get_or_insert_default();
            features.field_presence = Some(FieldPresence::LEGACY_REQUIRED);
        }),
        ("extendee", |set| {
            let options = file_named(set, "protoarc/arcstar.proto");
            options.extension[0].extendee = Some(".google.protobuf.OneofOptions".into());
        }),
        ("enum value number", |set| {
            let options = file_named(set, "protoarc/arcstar.proto");
            options.enum_type[0].value[1].number = Some(77);
        }),
        ("enum value name", |set| {
            let options = file_named(set, "protoarc/arcstar.proto");
            options.enum_type[0].value[1].name = Some("OTHER".into());
        }),
    ];
    all_differ(&sample(), edits, root);
}

/// The root covers every file of the set, so what no schema imports cannot change a schema's root.
#[test]
fn no_schema_holds_the_lowering_file() {
    let names = |bytes: &[u8]| -> Vec<String> {
        let set = FileDescriptorSet::decode_from_slice(bytes).expect("descriptor set");
        let names = set.file.iter().filter_map(|file| file.name.clone());
        names.collect()
    };
    let (descriptor, options) = ("google/protobuf/descriptor.proto", "protoarc/arcstar.proto");
    assert_eq!(names(SAMPLE), [descriptor, options, "sample.proto"]);
    assert!(names(LOWERING).contains(&"protoarc/arcstar_lowering.proto".into()));

    let mut set = sample();
    let options = file_named(&mut set, options);
    assert_eq!(options.dependency, [descriptor]);
    let messages = options.message_type.iter().map(|m| m.name.as_deref());
    let enums = options.enum_type.iter().map(|e| e.name.as_deref());
    let declared: Vec<_> = messages.chain(enums).flatten().collect();
    let facts = ["Facts", "Int", "Pointer", "Holds", "Case", "BytesKind"];
    assert_eq!(declared, facts);
}

/// The root protoarc gives `bytes` as message `name`, under the descriptors in `set`.
fn protoarc_root(set: &[u8], name: &str, bytes: &[u8]) -> TreeHash {
    let pool = DescriptorPool::decode(set).expect("pool");
    let desc = pool.message_by_name(name).expect("message");
    let (alg, mode) = (Sha256Alg::new(), RedactionMode::None);
    root_from_wire_with(&pool, desc, bytes, &alg, &CHUNKS, mode).expect("root")
}

#[test]
fn the_roots_are_protoarcs() {
    // Without ArcStar options descriptor.proto itself describes every byte.
    // Many files are hashed in chunks.
    for count in [1, 2, 1000] {
        let file = |i| FileDescriptorProto {
            name: Some(format!("{i:04}.proto")),
            message_type: vec![DescriptorProto {
                name: Some(format!("M{i}")),
                ..Default::default()
            }],
            ..Default::default()
        };
        let set = FileDescriptorSet {
            file: (0..count).map(file).collect(),
            ..Default::default()
        };
        let expected = protoarc_root(
            SAMPLE,
            "google.protobuf.FileDescriptorSet",
            &set.encode_to_vec(),
        );
        assert_eq!(root(&set), expected);
    }

    let lowering = der();
    let bytes = lowering.encode_to_vec();
    let expected = protoarc_root(LOWERING, "protoarc.arcstar.v0.Lowering", &bytes);
    assert_eq!(lowered(&lowering), expected);
}

#[test]
fn the_set_does_not_say_how_it_is_hashed() {
    // Its descriptor.proto has no field options and another number for a message's fields, and
    // its arcstar.proto has nothing. Neither describes the set any more.
    let altered = |mut set: FileDescriptorSet| {
        let own = file_named(&mut set, "google/protobuf/descriptor.proto");
        own.message_type
            .retain(|message| message.name.as_deref() != Some("FieldOptions"));
        for message in &mut own.message_type {
            if message.name.as_deref() == Some("DescriptorProto") {
                message.field[1].number = Some(200);
            }
        }
        let own = file_named(&mut set, "protoarc/arcstar.proto");
        own.message_type.clear();
        own.extension.clear();
        set
    };
    let base = root(&altered(sample()));
    assert_ne!(base, root(&sample()));

    // Still covered, and still in normal form inside the options.
    let mut wider = sample();
    set_frame(&mut wider, [(50871, vec![0x0a, 2, 0x08, 0x25])]);
    assert_ne!(root(&altered(wider)), base);
    let signed = |facts: Vec<u8>| {
        let mut set = sample();
        set_frame(&mut set, [(50871, facts)]);
        root(&altered(set))
    };
    assert_eq!(
        signed(vec![0x0a, 4, 0x08, 0x24, 0x10, 1]),
        signed(vec![0x0a, 4, 0x10, 1, 0x08, 0x24])
    );
}

#[test]
fn comments_and_the_order_of_files_do_not_count() {
    let base = sample();
    let mut set = base.clone();
    for file in &mut set.file {
        *file.source_code_info.get_or_insert_default() = SourceCodeInfo {
            location: vec![Location {
                leading_comments: Some("a comment".into()),
                ..Default::default()
            }],
            ..Default::default()
        };
    }
    set.file.reverse();
    assert!(set.file.len() > 2);
    assert_eq!(root(&set), root(&base));
}

/// `bytes` with the fields of every message in descending order of their numbers. The order
/// among records of one number means something, and stays.
fn reorder(pool: &DescriptorPool, desc: &MessageDescriptor, bytes: &[u8]) -> Vec<u8> {
    let raw = from_wire_raw(bytes, RedactionMode::None).expect("wire");
    let mut records: Vec<UnknownField> = raw.root().unknown().to_vec();
    for record in &mut records {
        let inner = match desc.field(record.field_number).map(|field| field.kind()) {
            Some(
                FieldKind::Singular(SingularKind::Message(index))
                | FieldKind::List(SingularKind::Message(index)),
            ) => Some(pool.message(index)),
            None if record.field_number == FACTS.number() => {
                pool.message_by_name("protoarc.arcstar.v0.Facts")
            }
            _ => None,
        };
        if let Some(inner) = inner {
            record.raw_bytes = reorder(pool, inner, &record.raw_bytes);
        }
    }
    records.sort_by_key(|record| Reverse(record.field_number));
    to_wire_raw(&ProtoArc::new(
        RedactionMode::None,
        BTreeMap::new(),
        records,
    ))
    .expect("wire")
}

#[test]
fn another_wire_order_gives_the_same_root() {
    let pool = DescriptorPool::decode(SAMPLE).expect("sample pool");
    let desc = pool
        .message_by_name("google.protobuf.FileDescriptorSet")
        .expect("message");
    let bytes = reorder(&pool, desc, SAMPLE);
    let mut set = FileDescriptorSet::decode_from_slice(&bytes).expect("descriptor set");
    // The pointer facts, which are bytes to buffa, are in another order too.
    let options = |set: &mut FileDescriptorSet| message(set, "Pte").field[1].options.clone();
    assert_ne!(options(&mut set), options(&mut sample()));
    assert_eq!(root(&set), root(&sample()));
}

#[test]
fn facts_in_one_record_or_several_have_the_same_root() {
    // `int { bits: 36 signed: true }`, `counted_by: 3`.
    let mut one = sample();
    set_frame(
        &mut one,
        [(50871, vec![0x0a, 4, 0x08, 0x24, 0x10, 1, 0x48, 3])],
    );
    let mut several = sample();
    set_frame(
        &mut several,
        [
            (50871, vec![0x48, 3]),
            (50871, vec![0x0a, 2, 0x10, 1]),
            (50871, vec![0x0a, 2, 0x08, 0x24]),
        ],
    );
    assert_eq!(root(&one), root(&several));
}

#[test]
fn an_option_that_cannot_be_covered_is_refused() {
    let place = "file sample.proto, message_type[0].field[0].options";
    let mut set = sample();
    set_frame(&mut set, [(50999, vec![])]);
    let why = "field 50999 is not one this version knows";
    assert_eq!(refused(&set), format!("{place}: {why}"));

    // A fact this version does not know, also when a later record replaces its kind.
    set_frame(
        &mut set,
        [
            (50871, vec![0x0a, 2, 0x78, 1]),
            (50871, vec![0x12, 2, 0x18, 15]),
        ],
    );
    let why = "field 15 is not one this version knows";
    assert_eq!(refused(&set), format!("{place}.facts.int: {why}"));

    set_frame(&mut set, [(50871, vec![0x20, 0x63])]);
    let why = "99 is not a value of protoarc.arcstar.v0.BytesKind";
    assert_eq!(refused(&set), format!("{place}.facts.bytes_kind: {why}"));

    // Facts that end early, and a message option on a field.
    set_frame(&mut set, [(50871, vec![0x0a, 5])]);
    assert!(refused(&set).starts_with(&format!("{place}.facts: ")));
    set_frame(&mut set, [(BIT_UNIT.number(), vec![])]);
    assert!(refused(&set).starts_with(place));

    // An option of a oneof, which has none of ours.
    let mut set = sample();
    let mut oneof = OneofDescriptorProto::default();
    let options = oneof.options.get_or_insert_default();
    options.unknown_fields_mut().push(varint(50871, 1));
    message(&mut set, "Pte").oneof_decl.push(oneof);
    assert!(refused(&set).contains("message_type[0].oneof_decl[0].options: field 50871"));
}

#[test]
fn a_value_that_parsers_can_differ_on_is_refused() {
    // buffa keeps an enum value it does not know beside the one it does. Which of the two
    // another parser takes depends on their order.
    let mut set = sample();
    plain(&mut set).unknown_fields_mut().push(varint(4, 3));
    let why = refused(&set);
    assert!(why.ends_with("field[2].label: stated twice"), "{why}");

    let mut set = sample();
    let field = plain(&mut set);
    field.label = None;
    field.unknown_fields_mut().push(varint(4, 9));
    let why = refused(&set);
    assert!(why.contains("9 is not a value of"), "{why}");
}

#[test]
fn files_are_told_apart_by_name() {
    let mut set = sample();
    let copy = file(&mut set).clone();
    set.file.insert(0, copy);
    assert_eq!(
        refused(&set),
        "file sample.proto: there are two of this name"
    );

    for name in [None, Some(String::new())] {
        let mut set = sample();
        set.file[1].name = name;
        assert_eq!(refused(&set), "file[1]: it has no name");
    }
    assert_eq!(
        refused(&FileDescriptorSet::default()),
        "the schema: it has no files"
    );

    let mut set = sample();
    set.unknown_fields_mut().push(varint(536_000_000, 1));
    assert!(refused(&set).contains("536000000"));
}

#[test]
fn another_hash_algorithm_is_refused() {
    let alg = Blake3Alg::new();
    let errors = [
        schema_root(&alg, &sample()).unwrap_err(),
        lowering_root(&alg, &der()).unwrap_err(),
    ];
    for error in errors {
        assert!(matches!(error, RootError::Refused { .. }), "{error}");
        assert!(error.to_string().starts_with("the hash algorithm: "));
    }
}

fn entry(message: &str, number: u32) -> DerField {
    DerField {
        message: message.into(),
        number,
        form: DerForm::INTEGER.into(),
        ..Default::default()
    }
}

fn with_schema(how: How) -> Lowering {
    Lowering {
        schema: root(&sample()).as_bytes().to_vec(),
        how: Some(how),
        ..Default::default()
    }
}

/// With the entries in the order of the normal form.
fn der() -> Lowering {
    with_schema(How::Der(Box::new(Der {
        fields: vec![
            entry("sample.Flags", 1),
            entry("sample.Pte", 5),
            entry("sample.Pte", 7),
        ],
        ..Default::default()
    })))
}

fn placement() -> Placement {
    let placed = |number, bit_offset| Placed {
        message: "sample.Pte".into(),
        number,
        bit_offset,
        bit_size: 64,
        ..Default::default()
    };
    let sized = |message: &str| Sized {
        message: message.into(),
        bytes: 24,
        ..Default::default()
    };
    Placement {
        fields: vec![placed(5, 0), placed(6, 64), placed(7, 128)],
        messages: vec![sized("sample.Flags"), sized("sample.Pte")],
        ..Default::default()
    }
}

fn placed(placement: Placement) -> Lowering {
    with_schema(How::Layout(Box::new(Layout {
        source: Some(Source::Placed(Box::new(placement))),
        ..Default::default()
    })))
}

fn der_fields(lowering: &mut Lowering) -> &mut Vec<DerField> {
    match &mut lowering.how {
        Some(How::Der(der)) => &mut der.fields,
        _ => panic!("a DER lowering"),
    }
}

#[test]
fn the_lowering_root_covers_every_part() {
    let edits: &[Edit<Lowering>] = &[
        ("schema", |lowering| lowering.schema[0] ^= 1),
        ("message", |l| {
            der_fields(l)[0].message = "sample.Lists".into()
        }),
        ("number", |l| der_fields(l)[0].number = 2),
        ("tag", |l| der_fields(l)[0].tag = 1),
        ("tagging", |l| {
            der_fields(l)[0].tagging = Tagging::IMPLICIT.into()
        }),
        ("form", |l| der_fields(l)[0].form = DerForm::BOOLEAN.into()),
        ("empty default", |l| der_fields(l)[0].default = Some(vec![])),
        ("default", |l| der_fields(l)[0].default = Some(vec![0])),
        ("an entry less", |l| drop(der_fields(l).pop())),
        ("no encoding", |l| l.how = None),
        ("placed", |l| *l = placed(placement())),
        ("abi", |l| {
            *l = with_schema(How::Layout(Box::new(Layout {
                source: Some(Source::Abi(Box::new(Abi {
                    pointer_bytes: 8,
                    ..Default::default()
                }))),
                ..Default::default()
            })));
        }),
    ];
    all_differ(&der(), edits, lowered);
}

#[test]
fn the_order_of_lowering_entries_does_not_count() {
    let mut reversed = der();
    der_fields(&mut reversed).reverse();
    assert_eq!(lowered(&reversed), lowered(&der()));

    let mut reversed = placement();
    reversed.fields.reverse();
    reversed.messages.reverse();
    assert_eq!(lowered(&placed(reversed)), lowered(&placed(placement())));
}

#[test]
fn a_duplicate_lowering_entry_is_refused() {
    let mut twice = der();
    // Also when the two do not say the same.
    der_fields(&mut twice).push(DerField {
        tag: 4,
        ..entry("sample.Flags", 1)
    });
    let why = "the lowering, sample.Flags field 1: there are two entries";
    assert_eq!(lowering_refused(&twice), why);

    let mut twice = placement();
    twice.fields.push(twice.fields[0].clone());
    let why = "the lowering, sample.Pte field 5: there are two entries";
    assert_eq!(lowering_refused(&placed(twice)), why);

    let mut twice = placement();
    twice.messages.push(twice.messages[0].clone());
    let why = "the lowering, sample.Flags: there are two sizes";
    assert_eq!(lowering_refused(&placed(twice)), why);
}

#[test]
fn a_lowering_that_does_not_name_a_schema_is_refused() {
    for len in [0, 31, 33] {
        let mut lowering = der();
        lowering.schema = vec![1; len];
        let why = format!("the lowering, schema: {len} bytes are not the 32 of a root");
        assert_eq!(lowering_refused(&lowering), why);
    }
}

#[test]
fn a_lowering_this_version_does_not_know_is_refused() {
    let mut lowering = der();
    let unknown = der_fields(&mut lowering)[1].unknown_fields_mut();
    unknown.push(varint(15, 1));
    let why = "the lowering, der.fields[1]: field 15 is not one this version knows";
    assert_eq!(lowering_refused(&lowering), why);

    let mut lowering = der();
    der_fields(&mut lowering)[2].form = EnumValue::Unknown(99);
    let why = "the lowering, der.fields[2].form: 99 is not a value of protoarc.arcstar.v0.DerForm";
    assert_eq!(lowering_refused(&lowering), why);
}

#[test]
fn a_check_says_which_part_does_not_match() {
    let alg = Sha256Alg::new();
    let (set, lowering) = (sample(), der());
    let expected = lowered(&lowering);
    assert_eq!(check_lowering_root(&alg, expected, &set, &lowering), Ok(()));

    let mut other = lowering.clone();
    der_fields(&mut other)[0].tag = 1;
    let error = check_lowering_root(&alg, expected, &set, &other).unwrap_err();
    let found = lowered(&other);
    assert_eq!(error, RootError::OtherLowering { expected, found });

    let mut other = set.clone();
    plain(&mut other).name = Some("other".into());
    let error = check_lowering_root(&alg, expected, &other, &lowering).unwrap_err();
    let (expected, found) = (root(&set), root(&other));
    assert_eq!(error, RootError::OtherSchema { expected, found });
}

/// Every kind of value the parameters act on, built here and not by protoc, so that no other
/// file can change it.
fn recorded_schema() -> FileDescriptorSet {
    let text = |len: usize| Some("0123456789".chars().cycle().take(len).collect::<String>());
    let field = |number: i32, default: usize| FieldDescriptorProto {
        name: Some(format!("f{number}")),
        number: Some(number),
        label: Some(Label::LABEL_OPTIONAL),
        r#type: Some(Type::TYPE_STRING),
        default_value: text(default),
        ..Default::default()
    };
    let mut width = FieldDescriptorProto {
        name: Some("width".into()),
        number: Some(1),
        label: Some(Label::LABEL_OPTIONAL),
        r#type: Some(Type::TYPE_UINT64),
        ..Default::default()
    };
    // `int { bits: 36 signed: true }`, `counted_by: 3`.
    let options = width.options.get_or_insert_default();
    options.unknown_fields_mut().push(Record {
        number: 50871,
        data: UnknownFieldData::LengthDelimited(vec![0x0a, 4, 0x08, 0x24, 0x10, 1, 0x48, 3]),
    });
    let mut unit = DescriptorProto {
        name: Some("Unit".into()),
        field: vec![width],
        ..Default::default()
    };
    let options = unit.options.get_or_insert_default();
    options.unknown_fields_mut().push(varint(50872, 32));
    let sizes = DescriptorProto {
        name: Some("Sizes".into()),
        // Inline up to 256 bytes; then one chunk, two, and 20 chunks under three levels.
        field: vec![
            field(1, 256),
            field(2, 300),
            field(3, 5000),
            field(4, 20 * 4096),
        ],
        ..Default::default()
    };
    FileDescriptorSet {
        file: vec![FileDescriptorProto {
            name: Some("recorded.proto".into()),
            package: Some("recorded".into()),
            message_type: vec![unit, sizes],
            syntax: Some("proto2".into()),
            ..Default::default()
        }],
        ..Default::default()
    }
}

fn hex(root: TreeHash) -> String {
    root.as_bytes()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// A failure here means that the definition has changed, and with it the root of every schema.
#[test]
fn the_recorded_roots_have_not_changed() {
    let schema = root(&recorded_schema());
    assert_eq!(
        hex(schema),
        "20fec8d29d135f057f78dd58f6656cfaf7e171c310cb34e4451448938baa1db9"
    );
    let lowering = Lowering {
        schema: schema.as_bytes().to_vec(),
        how: Some(How::Der(Box::new(Der {
            fields: vec![
                DerField {
                    default: Some(vec![7; 5000]),
                    ..entry("recorded.Sizes", 3)
                },
                DerField {
                    default: Some(vec![7; 300]),
                    ..entry("recorded.Sizes", 2)
                },
                entry("recorded.Unit", 1),
            ],
            ..Default::default()
        }))),
        ..Default::default()
    };
    assert_eq!(
        hex(lowered(&lowering)),
        "7f6e14eea6c0a860809598ce0ee3cd5c462c451a7ef77b486a95779cacf3a7eb"
    );
}

/// A set with one message inside another, `levels` deep.
fn nested(levels: usize) -> FileDescriptorSet {
    let mut message = DescriptorProto::default();
    for _ in 1..levels {
        message = DescriptorProto {
            nested_type: vec![message],
            ..Default::default()
        };
    }
    FileDescriptorSet {
        file: vec![FileDescriptorProto {
            name: Some("deep.proto".into()),
            message_type: vec![message],
            ..Default::default()
        }],
        ..Default::default()
    }
}

#[test]
fn nesting_is_limited_before_the_stack_is() {
    root(&nested(100));
    for levels in [101, 5_000, 20_000] {
        let mut set = nested(levels);
        let why = "file deep.proto: messages are nested more than 100 deep";
        assert_eq!(refused(&set), why);
        // Dropping it whole would recurse too.
        let mut inner = mem::take(&mut set.file[0].message_type);
        while let Some(mut message) = inner.pop() {
            inner.append(&mut message.nested_type);
        }
    }
}

/// The same messages, with all but the outermost as records that buffa did not parse.
fn nested_in_records(levels: usize) -> FileDescriptorSet {
    // Back to front, so that each level costs only its own tag and length.
    let mut reversed: Vec<u8> = Vec::new();
    for _ in 2..levels {
        let mut head = vec![0x1a];
        encode_varint(reversed.len() as u64, &mut head);
        reversed.extend(head.iter().rev());
    }
    reversed.reverse();
    let mut set = nested(1);
    let unknown = set.file[0].message_type[0].unknown_fields_mut();
    unknown.push(Record {
        number: 3,
        data: UnknownFieldData::LengthDelimited(reversed),
    });
    set
}

#[test]
fn nesting_in_unparsed_records_is_limited_too() {
    assert_eq!(root(&nested_in_records(100)), root(&nested(100)));
    for levels in [101, 20_000] {
        let why = "file deep.proto: messages are nested more than 100 deep";
        assert_eq!(refused(&nested_in_records(levels)), why);
    }
}

#[test]
fn protoarc_sieve_algebra_and_derived_index_options_are_covered_alongside_arcstar() {
    // 50401 = FieldSieveOptions { use_classes: ["clinical"] } -> tag 1 (0x0a), len 8, "clinical"
    // 50402 = FieldAlgebraOptions { builtin: ADD_I64 (1) } -> tag 1 (0x08), val 1
    // 50403 = FieldDerivedIndexOptions { index_name: "rx", kind: CUMULATIVE_COUNT (1), key_field_number: 1 }
    let mut with_all = sample();
    set_frame(
        &mut with_all,
        [
            (50401, b"\x0a\x08clinical".to_vec()),
            (50402, vec![0x08, 0x01]),
            (50403, b"\x0a\x02rx\x10\x01\x18\x01".to_vec()),
            (50871, vec![0x0a, 2, 0x08, 0x24]),
        ],
    );
    let r_all = root(&with_all);

    let mut with_other_index = sample();
    set_frame(
        &mut with_other_index,
        [
            (50401, b"\x0a\x08clinical".to_vec()),
            (50402, vec![0x08, 0x01]),
            (50403, b"\x0a\x02ry\x10\x01\x18\x01".to_vec()),
            (50871, vec![0x0a, 2, 0x08, 0x24]),
        ],
    );
    assert_ne!(r_all, root(&with_other_index));
}
