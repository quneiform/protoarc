// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! What the schema and the lowering cannot say is an error of the lowering, not a refusal.

mod common;

use DerForm::*;
use buffa::EnumValue;
use buffa_descriptor::DescriptorPool;
use buffa_descriptor::generated::descriptor::{
    DescriptorProto, FieldDescriptorProto, FileDescriptorProto, FileDescriptorSet,
    OneofDescriptorProto,
    field_descriptor_proto::{Label, Type},
};
use common::{
    KIND, Rule, decode_lowered, decode_rules, explicit, implicit, lowering, message, plain, pool,
    with_default,
};
use protoarc_arcstar::{DerForm, How, Lowering, Tagging};
use protoarc_der::{DerError, DerScheme, from_der};
use protoarc_tree::RedactionMode;

/// Why `name` cannot be decoded under `fields`. The bytes are never looked at.
#[track_caller]
fn why(fields: &[(&str, u32, Rule)], name: &str) -> String {
    match decode_rules(fields, name, &[]) {
        Err(DerError::Lowering(why)) => why,
        other => panic!("expected a lowering error, got {other:?}"),
    }
}

#[track_caller]
fn assert_why(fields: &[(&str, u32, Rule)], name: &str, part: &str) {
    let why = why(fields, name);
    assert!(why.contains(part), "{why:?} does not say {part:?}");
}

const HELD_ID: (&str, u32, Rule) = ("HeldChoice", 1, plain(SEQUENCE));
const NESTED_HELD: [(&str, u32, Rule); 2] = [
    ("NestedHeld", 1, plain(OCTET_STRING)),
    ("NestedHeld", 2, plain(OCTET_STRING)),
];

#[test]
fn every_field_has_one_entry() {
    assert_why(&[], "Nested", "no entry");
    let twice = [("Nested", 1, plain(SEQUENCE)); 2];
    assert_why(&twice, "Nested", "twice");
    let fields = [
        ("Nested", 1, plain(SEQUENCE)),
        ("Nested", 2, plain(INTEGER)),
    ];
    assert_why(&fields, "Nested", "no field 2");
    let fields = [("Nested", 1, plain(SEQUENCE)), ("Nesttd", 0, plain(CHOICE))];
    assert_why(&fields, "Nested", "no message der.test.Nesttd");
    // Also in a message the root does not reach.
    let fields = [("Nested", 1, plain(SEQUENCE)), ("Set", 7, plain(SET_OF))];
    assert_why(&fields, "Nested", "der.test.Set: there is no field 7");
}

#[test]
fn tag_numbers_go_with_a_tagging() {
    let fields = [("Nested", 1, (Tagging::UNIVERSAL, 5, SEQUENCE))];
    assert_why(&fields, "Nested", "tag 5");
    // ASN.1 has no implicit tag on a type that has no tag of its own.
    let fields = [("ByteLists", 1, implicit(1, ANY))];
    assert_why(&fields, "ByteLists", "ANY");
    let fields = [("Set", 0, explicit(1, CHOICE)), ("Set", 1, plain(SET_OF))];
    assert_why(&fields, "Set", "itself");
}

#[test]
fn a_default_is_for_an_optional_element() {
    let why = |fields: &[(&str, u32, Rule)], message: &str, number, content: &[u8]| {
        let name = format!("der.test.{message}");
        let lowering = with_default(lowering("der.test", fields), &name, number, content);
        match decode_lowered(lowering, &name, &[]) {
            Err(DerError::Lowering(why)) => why,
            other => panic!("expected a lowering error, got {other:?}"),
        }
    };
    let nested = [("NestedList", 1, plain(SEQUENCE_OF))];
    assert!(why(&nested, "NestedList", 1, &[]).contains("OPTIONAL"));
    // An arm has presence, and is still not an element that can be left out.
    let arm = [("Value", 0, plain(CHOICE)), ("Value", 1, plain(BOOLEAN))];
    assert!(why(&arm, "Value", 1, &[0]).contains("OPTIONAL"));
    let tagged = [("Loop", 0, plain(CHOICE)), ("Loop", 1, explicit(0, CHOICE))];
    assert!(why(&tagged, "Loop", 1, &[]).contains("CHOICE"));
    assert!(why(&tagged, "Loop", 0, &[]).contains("itself"));
    // Content does not say which arm or which type it is of.
    let same = |rule| [("SameTags", 1, rule), ("SameTags", 2, plain(OCTET_STRING))];
    assert!(why(&same(explicit(0, ANY)), "SameTags", 1, &[]).contains("ANY"));
    // Content no value has would never be found.
    assert!(why(&same(explicit(0, INTEGER)), "SameTags", 1, &[0, 0]).contains("leading zero"));
}

/// Content that no value has would never be found in one, so the lowering would not mean what it
/// says.
#[test]
fn a_default_is_the_content_of_a_value() {
    let decode = |fields: &[(&str, u32, Rule)], message: &str, number, content: &[u8]| {
        let name = format!("der.test.{message}");
        let lowering = with_default(lowering("der.test", fields), &name, number, content);
        // An empty SEQUENCE, which the messages here refuse at most for what is missing.
        match decode_lowered(lowering, &name, &[0x30, 0]) {
            Err(DerError::Lowering(why)) => Some(why),
            _ => None,
        }
    };
    let bad = |why: Option<String>, part: &str| {
        let why = why.expect("a lowering error");
        assert!(why.contains("its default is not"), "{why}");
        assert!(why.contains(part), "{why:?} does not say {part:?}");
    };

    // A SEQUENCE: no elements, one that is well formed, a stray octet, a cut one.
    for tagging in [plain(SEQUENCE), implicit(3, SEQUENCE)] {
        let nested = [("Nested", 1, tagging)];
        assert_eq!(decode(&nested, "Nested", 1, &[]), None);
        bad(
            decode(&nested, "Nested", 1, &[5, 0]),
            "after the last value",
        );
        bad(decode(&nested, "Nested", 1, &[0x30]), "incomplete");
    }
    let nested = [("Nested", 1, plain(SEQUENCE))];
    assert_eq!(decode(&nested, "Nested", 1, &[0x30, 0]), None);

    // A SEQUENCE with a list, whose entries have a type and, in a SET OF, an order.
    let list = |form| {
        [
            ("Optional", 1, plain(BOOLEAN)),
            ("Optional", 2, plain(INTEGER)),
            ("Optional", 3, plain(OCTET_STRING)),
            ("Optional", 4, implicit(0, SEQUENCE)),
            ("Optional", 5, plain(SEQUENCE)),
            ("Set", 1, plain(form)),
        ]
    };
    let set = |tag, first, second| [tag, 6, 2, 1, first, 2, 1, second];
    let (sorted, swapped) = (set(0x31, 1, 2), set(0x31, 2, 1));
    assert_eq!(decode(&list(SET_OF), "Optional", 4, &sorted), None);
    bad(decode(&list(SET_OF), "Optional", 4, &swapped), "sorts");
    let swapped = set(0x30, 2, 1);
    assert_eq!(decode(&list(SEQUENCE_OF), "Optional", 4, &swapped), None);
    bad(decode(&list(SEQUENCE_OF), "Optional", 4, &sorted), "tag");

    // A held value: what some arm takes, since the selecting value is not known here.
    let held = [
        ("OptionalHeld", 1, plain(OCTET_STRING)),
        ("OptionalHeld", 2, plain(OCTET_STRING)),
        ("HeldPair", 1, plain(BOOLEAN)),
        ("HeldPair", 2, plain(OCTET_STRING)),
    ];
    assert_eq!(decode(&held, "OptionalHeld", 2, &[1, 1, 0]), None);
    assert_eq!(decode(&held, "OptionalHeld", 2, &[4, 1, 9]), None);
    bad(decode(&held, "OptionalHeld", 2, &[2, 1, 0]), "no arm");
    bad(decode(&held, "OptionalHeld", 2, &[1, 1, 0, 0]), "no arm");
}

#[test]
fn deep_choices_are_checked_once() {
    // Each CHOICE has the next one in two arms, so the arms cannot be told apart. Following both
    // everywhere would take 2^60 steps.
    const LEVELS: u32 = 60;
    let messages = (0..=LEVELS).map(|level| {
        let arm = |number: i32| FieldDescriptorProto {
            name: Some(format!("arm{number}")),
            number: Some(number),
            label: Some(Label::LABEL_OPTIONAL),
            r#type: Some(match level {
                LEVELS => Type::TYPE_BOOL,
                _ => Type::TYPE_MESSAGE,
            }),
            type_name: (level < LEVELS).then(|| format!(".deep.C{}", level + 1)),
            oneof_index: Some(0),
            ..Default::default()
        };
        DescriptorProto {
            name: Some(format!("C{level}")),
            field: vec![arm(1), arm(2)],
            oneof_decl: vec![OneofDescriptorProto {
                name: Some("kind".into()),
                ..Default::default()
            }],
            ..Default::default()
        }
    });
    let file = FileDescriptorProto {
        name: Some("deep.proto".into()),
        package: Some("deep".into()),
        syntax: Some("proto3".into()),
        message_type: messages.collect(),
        ..Default::default()
    };
    let pool = DescriptorPool::new(FileDescriptorSet {
        file: vec![file],
        ..Default::default()
    })
    .expect("pool");
    let names: Vec<String> = (0..=LEVELS).map(|level| format!("C{level}")).collect();
    let mut fields = vec![("C0", 0, plain(CHOICE))];
    for (level, name) in (0..).zip(&names) {
        let form = if level == LEVELS { BOOLEAN } else { CHOICE };
        fields.extend([
            (name.as_str(), 1, plain(form)),
            (name.as_str(), 2, plain(form)),
        ]);
    }
    let scheme = DerScheme::new(lowering("deep", &fields)).expect("scheme");
    let desc = message(&pool, "deep.C0");
    let error = from_der(&scheme, &pool, desc, &[1, 1, 0], RedactionMode::None);
    let error = error.expect_err("ambiguous").to_string();
    assert!(error.contains("same tag"), "{error}");
}

#[test]
fn unknown_values_are_refused() {
    let mut unknown = lowering("der.test", &[("Nested", 1, plain(SEQUENCE))]);
    let Some(How::Der(der)) = &mut unknown.how else {
        panic!("a DER lowering")
    };
    let mut form = (**der).clone();
    form.fields[0].form = EnumValue::Unknown(99);
    let mut tagging = (**der).clone();
    tagging.fields[0].tagging = EnumValue::Unknown(99);
    for der in [form, tagging] {
        let lowering = Lowering {
            how: Some(How::Der(Box::new(der))),
            ..Default::default()
        };
        let error = DerScheme::new(lowering).expect_err("unknown value");
        assert!(matches!(error, DerError::Lowering(why) if why.contains("99")));
    }
    assert!(matches!(
        DerScheme::new(Lowering::default()),
        Err(DerError::Lowering(_))
    ));
    let empty = Lowering {
        how: Some(How::Der(Box::default())),
        ..Default::default()
    };
    let scheme = DerScheme::new(empty).expect("an empty DER lowering");
    let pool = pool();
    // A message without fields needs no entry.
    let desc = message(&pool, "der.test.Empty");
    from_der(&scheme, &pool, desc, &[0x30, 0], RedactionMode::None).expect("decodes");
}

#[test]
fn the_form_fits_the_field() {
    for (name, rule, part) in [
        ("Nested", plain(INTEGER), "INTEGER"),
        ("Nested", plain(SEQUENCE_OF), "SEQUENCE_OF"),
        ("Nested", KIND, "UNSPECIFIED"),
        ("NestedList", plain(SEQUENCE), "SEQUENCE"),
        ("NoWidth", plain(INTEGER), "width"),
        ("Unspecified", KIND, "BYTES_KIND_UNSPECIFIED"),
        ("Unspecified", plain(OCTET_STRING), "BYTES_KIND_UNSPECIFIED"),
        ("Text", plain(OCTET_STRING), "string field"),
        // A string is text, and these are kept as they are.
        ("Text", plain(BMP_STRING), "string field"),
        ("Text", plain(ANY), "string field"),
        ("Text", KIND, "string field"),
        ("BareBytes", plain(UTF8_STRING), "bytes field"),
        ("BareBytes", plain(PRINTABLE_STRING), "bytes field"),
        ("Counted", plain(SEQUENCE_OF), "count"),
        // OCTET STRING or ANY: nothing says which.
        ("ByteLists", plain(SEQUENCE_OF), "entries"),
        ("OneofInSequence", plain(OCTET_STRING), "oneof"),
        // Whatever the octets are is only for a value held in others.
        ("SameTags", KIND, "UNSPECIFIED"),
    ] {
        assert_why(&[(name, 1, rule)], name, part);
    }
    // A type stated by the facts is not stated again.
    let bits = [
        ("Value", 0, plain(CHOICE)),
        ("Value", 1, plain(BOOLEAN)),
        ("Value", 2, plain(OCTET_STRING)),
    ];
    assert_why(&bits, "Value", "OCTET_STRING");
}

#[test]
fn a_message_has_one_form() {
    // As the root it is a SEQUENCE, unless number 0 says otherwise.
    assert_why(&[("Nested", 1, plain(CHOICE))], "Nested", "both");
    let fields = [
        ("Nested", 0, plain(INTEGER)),
        ("Nested", 1, plain(SEQUENCE)),
    ];
    assert_why(&fields, "Nested", "itself");
    // A CHOICE has a oneof with all its fields, or one list.
    let fields = [("Nested", 0, plain(CHOICE)), ("Nested", 1, plain(CHOICE))];
    assert_why(&fields, "Nested", "CHOICE");
}

#[test]
fn elements_are_told_apart_by_tag() {
    let rules = |first| [("SameTags", 1, first), ("SameTags", 2, plain(OCTET_STRING))];
    assert_why(&rules(plain(OCTET_STRING)), "SameTags", "tag");
    assert_why(&rules(plain(ANY)), "SameTags", "tag");
    let tagged = rules(implicit(0, OCTET_STRING));
    decode_rules(&tagged, "SameTags", &[0x30, 2, 4, 0]).expect("tagged apart");
}

#[test]
fn a_choice_that_holds_itself_is_refused() {
    let fields = |rule| [("Loop", 0, plain(CHOICE)), ("Loop", 1, rule)];
    assert_why(&fields(plain(CHOICE)), "Loop", "itself");
    let tagged = decode_rules(&fields(explicit(0, CHOICE)), "Loop", &[0xa0, 0]);
    assert_eq!(common::refusal(tagged).at, 2);
}

#[test]
fn held_cases_name_what_is_there() {
    let rules = |name| {
        let [mut id, mut value] = NESTED_HELD;
        (id.0, value.0) = (name, name);
        [NESTED_HELD[0], NESTED_HELD[1], HELD_ID, id, value]
    };
    assert_why(&rules("MissingArm"), "MissingArm", "arm 7");
    assert_why(&rules("SameKey"), "SameKey", "twice");
    assert_why(&rules("UnselectedArm"), "UnselectedArm", "arm 1");
    assert_why(&rules("LateSelector"), "LateSelector", "field 2");
    // A value held in octets is an OCTET STRING.
    let fields = [NESTED_HELD[0], ("NestedHeld", 2, plain(SEQUENCE)), HELD_ID];
    assert_why(&fields, "NestedHeld", "SEQUENCE");
    // The selecting value has to be bytes.
    let fields = [("NestedHeld", 1, plain(ANY)), NESTED_HELD[1], HELD_ID];
    assert_why(&fields, "NestedHeld", "selected by field 1");
}

#[test]
fn a_choice_has_one_arm_for_any_other_tag_and_it_is_last() {
    let arms = |forms: [Rule; 3]| {
        let mut fields = vec![("Arms", 0, plain(CHOICE))];
        fields.extend((1..).zip(forms).map(|(n, rule)| ("Arms", n, rule)));
        fields
    };
    let (int, octets, any) = (plain(INTEGER), plain(OCTET_STRING), plain(ANY));
    decode_rules(&arms([int, octets, any]), "Arms", &[5, 0]).expect("NULL");
    // In a tag of its own an ANY is an arm like others.
    let tagged = arms([explicit(0, ANY), int, any]);
    let node = decode_rules(&tagged, "Arms", &[0xa0, 2, 5, 0]).expect("tagged");
    assert!(node.node.get_field(1).is_some());
    for forms in [
        [int, any, any],
        [any, int, any],
        [any, int, octets],
        [int, any, octets],
    ] {
        assert_why(&arms(forms), "Arms", "takes any tag");
    }
    // The others still have to be told apart.
    assert_why(&arms([int, int, any]), "Arms", "same tag");

    let within = |name: &'static str, rules: &[Rule]| {
        let mut fields = arms([int, octets, any]);
        fields.extend((1..).zip(rules).map(|(n, rule)| (name, n, *rule)));
        fields
    };
    // An arm that is a CHOICE with such an arm takes every tag too.
    let mut nested = within("ArmsInArm", &[plain(BOOLEAN), plain(CHOICE)]);
    nested[4].2 = plain(INTEGER);
    nested.push(("ArmsInArm", 0, plain(CHOICE)));
    assert_why(&nested, "ArmsInArm", "same tag");
    nested[5].2 = explicit(0, CHOICE);
    decode_rules(&nested, "ArmsInArm", &[0xa0, 2, 5, 0]).expect("tagged");

    // Before the last one it would leave nothing for those after it.
    let mut first = within("ArmsFirst", &[plain(CHOICE), any]);
    first.push(("ArmsFirst", 0, plain(CHOICE)));
    assert_why(&first, "ArmsFirst", "arm 1 takes any tag");
    first[4].2 = explicit(0, CHOICE);
    let node = decode_rules(&first, "ArmsFirst", &[5, 0]).expect("the last arm");
    assert!(node.node.get_field(2).is_some());

    // What can be left out has to differ from what follows it.
    let fields = within(
        "OptionalThenArms",
        &[implicit(0, OCTET_STRING), plain(CHOICE)],
    );
    assert_why(&fields, "OptionalThenArms", "same tag");
    let fields = within(
        "ArmsThenOptional",
        &[plain(CHOICE), implicit(0, OCTET_STRING)],
    );
    assert_why(&fields, "ArmsThenOptional", "same tag");
    let fields = within("ArmsLast", &[octets, plain(CHOICE)]);
    decode_rules(&fields, "ArmsLast", &[0x30, 2, 4, 0]).expect("left out");
    decode_rules(&fields, "ArmsLast", &[0x30, 4, 4, 0, 5, 0]).expect("there");
}

#[test]
fn a_selector_is_bytes() {
    let held = |name: &'static str, id: Rule| {
        vec![
            (name, 1, id),
            (name, 2, plain(OCTET_STRING)),
            ("HeldOctets", 1, plain(OCTET_STRING)),
            ("HeldOctets", 2, plain(OCTET_STRING)),
        ]
    };
    let mut fields = held("HeldByArms", plain(CHOICE));
    fields.extend([
        ("Arms", 1, plain(INTEGER)),
        ("Arms", 2, plain(OCTET_STRING)),
        ("Arms", 3, plain(ANY)),
    ]);
    assert_why(&fields, "HeldByArms", "selected by field 1");
    assert_why(
        &held("HeldByText", plain(UTF8_STRING)),
        "HeldByText",
        "selected by field 1",
    );
    // A key of one octet is no BMPString, and is a TeletexString.
    assert_why(
        &held("HeldByBytes", plain(BMP_STRING)),
        "HeldByBytes",
        "octets a character",
    );
    let fields = held("HeldByBytes", plain(TELETEX_STRING));
    decode_rules(&fields, "HeldByBytes", &[0x30, 7, 20, 1, 0x61, 4, 2, 4, 0]).expect("arm 1");
}

/// Messages `C0` to `C<levels - 1>` with one field, of the form `link`: the next one, and in the last a
/// BOOLEAN. `Shared` is a SEQUENCE of `C<middle>` and `C0`, in that order, and `List` one of a list of `C0`.
fn chain(levels: usize, middle: usize, link: Rule) -> (DescriptorPool, DerScheme) {
    let field = |number, next: Option<usize>| FieldDescriptorProto {
        name: Some(format!("f{number}")),
        number: Some(number),
        label: Some(Label::LABEL_OPTIONAL),
        r#type: Some(next.map_or(Type::TYPE_BOOL, |_| Type::TYPE_MESSAGE)),
        type_name: next.map(|next| format!(".c.C{next}")),
        ..Default::default()
    };
    let mut messages: Vec<_> = (0..levels)
        .map(|i| DescriptorProto {
            name: Some(format!("C{i}")),
            field: vec![FieldDescriptorProto {
                oneof_index: Some(0),
                ..field(1, (i + 1 < levels).then_some(i + 1))
            }],
            oneof_decl: vec![OneofDescriptorProto {
                name: Some("kind".into()),
                ..Default::default()
            }],
            ..Default::default()
        })
        .collect();
    messages.push(DescriptorProto {
        name: Some("Shared".into()),
        field: vec![field(1, Some(middle)), field(2, Some(0))],
        ..Default::default()
    });
    messages.push(DescriptorProto {
        name: Some("List".into()),
        field: vec![FieldDescriptorProto {
            label: Some(Label::LABEL_REPEATED),
            ..field(1, Some(0))
        }],
        ..Default::default()
    });
    let pool = DescriptorPool::new(FileDescriptorSet {
        file: vec![FileDescriptorProto {
            name: Some("chain.proto".into()),
            package: Some("c".into()),
            syntax: Some("proto3".into()),
            message_type: messages,
            ..Default::default()
        }],
        ..Default::default()
    })
    .expect("a chain");
    let names: Vec<_> = (0..levels).map(|i| format!("C{i}")).collect();
    let mut rules = vec![
        ("Shared", 1, link),
        ("Shared", 2, link),
        ("List", 1, plain(SEQUENCE_OF)),
    ];
    for (i, name) in names.iter().enumerate() {
        rules.push((name, 0, plain(CHOICE)));
        let last = i + 1 == levels;
        rules.push((name, 1, if last { plain(BOOLEAN) } else { link }));
    }
    let scheme = DerScheme::new(lowering("c", &rules)).expect("a scheme");
    (pool, scheme)
}

#[test]
fn choices_in_choices_are_limited_before_the_stack_is() {
    let decode = |(pool, scheme): &(DescriptorPool, DerScheme), name: &str, der: &[u8]| {
        let desc = message(pool, name);
        from_der(scheme, pool, desc, der, RedactionMode::None).map(drop)
    };
    let nested = |result| match result {
        Err(DerError::Lowering(why)) => assert!(why.contains("nested more than 64"), "{why}"),
        other => panic!("expected a lowering error, got {other:?}"),
    };
    let link = plain(CHOICE);
    // The BOOLEAN is a level too, so 64 are more than any value has.
    decode(&chain(63, 0, link), "c.C0", &[1, 1, 0xff]).expect("64 levels");
    let refused = decode(&chain(64, 0, link), "c.C0", &[1, 1, 0xff]);
    assert!(matches!(refused, Err(DerError::Refused(_))), "{refused:?}");
    for levels in [20_000, 65] {
        nested(decode(&chain(levels, 0, link), "c.C0", &[1, 1, 0xff]));
    }
    // It does not depend on which of them is looked at first.
    for middle in [0, 1, 30, 64] {
        nested(decode(&chain(65, middle, link), "c.Shared", &[0x30, 0]));
        let refused = decode(&chain(64, middle.min(63), link), "c.Shared", &[0x30, 0]);
        assert!(matches!(refused, Err(DerError::Refused(_))), "{refused:?}");
    }
    nested(decode(&chain(65, 0, link), "c.List", &[0x30, 2, 0x30, 0]));
    decode(&chain(64, 0, link), "c.List", &[0x30, 2, 0x30, 0]).expect("an empty list");
    // A tag of its own says what an arm starts with, whatever is inside.
    let tagged = chain(20_000, 0, explicit(0, CHOICE));
    let refused = decode(&tagged, "c.C0", &[0xa0, 0]);
    assert!(matches!(refused, Err(DerError::Refused(_))), "{refused:?}");
}
