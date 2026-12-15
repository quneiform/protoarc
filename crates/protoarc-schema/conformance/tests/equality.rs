//! `#[derive(Schema)]` held equal to protoc and buffa, shape by shape. For each fixture in
//! `proto/`, the Rust type below declares the same schema, and the test asserts:
//!
//! 1. the derived `FileDescriptorProto` equals protoc's, after the normalisations in
//!    [`normalise`] and nothing else;
//! 2. the schema identity of both is equal;
//! 3. the derived encoding is byte-equal to buffa's for the same values;
//! 4. decoding round-trips, both ways across the two codecs;
//! 5. `protoarc_wire::from_wire` gives one ProtoArc root over both descriptors and bytes.

use buffa::{EnumValue, Message as _, MessageField};
use buffa_descriptor::DescriptorPool;
use buffa_descriptor::generated::descriptor::{FileDescriptorProto, FileDescriptorSet};
use protoarc_rule::RedactionMode;
use protoarc_schema::{Described, Schema, identity_of};
use protoarc_schema_conformance::FIXTURES_FDS;
use protoarc_schema_conformance::generated::example::shapes::v1 as buffa_shapes;

mod derived {
    use protoarc_schema::Schema;

    /// Every supported scalar, with implicit presence.
    /// Fields 6 and 7 are declared out of tag order: encoding is in tag order regardless.
    #[derive(Schema, Debug, Clone, PartialEq, Default)]
    #[schema(name = "example.shapes.v1.Scalars")]
    pub struct Scalars {
        /// An unsigned 32-bit count.
        #[schema(tag = 1)]
        pub count: u32,
        #[schema(tag = 2)]
        pub total: u64,
        /// May be negative: a negative int32 takes 10 bytes on the wire.
        #[schema(tag = 3)]
        pub offset: i32,
        #[schema(tag = 4)]
        pub balance: i64,
        #[schema(tag = 5)]
        pub active: bool,
        #[schema(tag = 7)]
        pub payload: Vec<u8>,
        #[schema(tag = 6)]
        pub label: String,
    }

    /// A proto enum from a Rust enum of unit variants.
    #[derive(Schema, Debug, Clone, Copy, PartialEq, Eq)]
    #[schema(name = "example.shapes.v1.Color")]
    pub enum Color {
        /// Unset.
        #[schema(tag = 0)]
        Unspecified,
        #[schema(tag = 1)]
        Red,
        /// Blue, numbered out of order.
        #[schema(tag = 5)]
        Blue,
        #[schema(tag = 2)]
        DeepGreen,
    }

    /// A nested message.
    #[derive(Schema, Debug, Clone, PartialEq)]
    #[schema(name = "example.shapes.v1.Inner")]
    pub struct Inner {
        #[schema(tag = 1)]
        pub name: String,
        #[schema(tag = 2)]
        pub color: Color,
    }

    /// Explicit presence: Option<T>.
    #[derive(Schema, Debug, Clone, PartialEq)]
    #[schema(name = "example.shapes.v1.Optionals")]
    pub struct Optionals {
        #[schema(tag = 1)]
        pub count: Option<u32>,
        #[schema(tag = 2)]
        pub balance: Option<i64>,
        #[schema(tag = 3)]
        pub active: Option<bool>,
        #[schema(tag = 4)]
        pub label: Option<String>,
        #[schema(tag = 5)]
        pub payload: Option<Vec<u8>>,
        #[schema(tag = 6)]
        pub color: Option<Color>,
        /// An Option of a message is the message field's own presence: no feature.
        #[schema(tag = 7)]
        pub inner: Option<Inner>,
    }

    /// Repeated fields: numbers, bools and enums packed.
    #[derive(Schema, Debug, Clone, PartialEq)]
    #[schema(name = "example.shapes.v1.Lists")]
    pub struct Lists {
        #[schema(tag = 1)]
        pub counts: Vec<u32>,
        #[schema(tag = 2)]
        pub balances: Vec<i64>,
        #[schema(tag = 3)]
        pub flags: Vec<bool>,
        #[schema(tag = 4)]
        pub labels: Vec<String>,
        #[schema(tag = 5)]
        pub payloads: Vec<Vec<u8>>,
        #[schema(tag = 6)]
        pub inners: Vec<Inner>,
        #[schema(tag = 7)]
        pub colors: Vec<Color>,
    }

    /// Messages inside messages, two levels down.
    #[derive(Schema, Debug, Clone, PartialEq)]
    #[schema(name = "example.shapes.v1.Outer")]
    pub struct Outer {
        #[schema(tag = 1)]
        pub id: u64,
        /// Always written, even when empty.
        #[schema(tag = 2)]
        pub inner: Inner,
        #[schema(tag = 3)]
        pub scalars: Scalars,
    }

    /// A Rust enum with data variants: one oneof, one nested message per variant.
    #[derive(Schema, Debug, Clone, PartialEq)]
    #[schema(name = "example.shapes.v1.Event")]
    pub enum Event {
        /// Tokens moved from one side to the other.
        #[schema(tag = 1)]
        Swap {
            #[schema(tag = 1)]
            amount_in: u64,
            #[schema(tag = 2)]
            amount_out: u64,
        },
        #[schema(tag = 2)]
        Mint {
            /// Who received it.
            #[schema(tag = 1)]
            to: Inner,
            #[schema(tag = 2)]
            amounts: Vec<u64>,
        },
        /// No data: an empty message.
        #[schema(tag = 3)]
        Halt,
    }
}

use derived::{Color, Event, Inner, Lists, Optionals, Outer, Scalars};

fn protoc_set() -> FileDescriptorSet {
    FileDescriptorSet::decode_from_slice(FIXTURES_FDS).expect("protoc's descriptor set decodes")
}

fn protoc_file(name: &str) -> FileDescriptorProto {
    protoc_set()
        .file
        .into_iter()
        .find(|f| f.name.as_deref() == Some(name))
        .unwrap_or_else(|| panic!("protoc compiled no {name}"))
}

/// What protoc writes that the derive cannot know, removed from both sides. This is the
/// whole list:
///
/// - **N1.** `source_code_info` locations without leading comments are dropped. protoc
///   records a location for every element and token (the file, `syntax`, `package`, each
///   name, number, type and label); the derive records one per documented element.
/// - **N2.** `span`, `trailing_comments` and `leading_detached_comments` are cleared. The
///   derive has no source text for a span to point into, and a Rust doc comment is always
///   leading.
/// - **N3.** Locations are compared in path order. protoc lists them in source order, which
///   for nested messages declared before a oneof's fields differs from the derive's
///   traversal order; the set of (path, comment) pairs is what carries meaning.
fn normalise(mut file: FileDescriptorProto) -> FileDescriptorProto {
    if let Some(info) = file.source_code_info.as_option_mut() {
        info.location.retain(|l| l.leading_comments.is_some()); // N1
        for location in &mut info.location {
            location.span.clear(); // N2
            location.trailing_comments = None;
            location.leading_detached_comments.clear();
        }
        info.location.sort_by(|a, b| a.path.cmp(&b.path)); // N3
    }
    file
}

fn assert_descriptor_equal<T: Described>() {
    let derived = T::file();
    let protoc = protoc_file(T::TYPE.file);
    assert_eq!(
        normalise(derived),
        normalise(protoc),
        "{}: the derived descriptor differs from protoc's",
        T::TYPE.full_name
    );
    let derived_identity = T::identity().expect("derived identity");
    let protoc_identity = identity_of(&protoc_set(), T::TYPE.full_name).expect("protoc identity");
    assert_eq!(
        derived_identity,
        protoc_identity,
        "{}: identities differ",
        T::TYPE.full_name
    );
}

/// The derived value and buffa's value of one schema: equal bytes, round trips, one root.
fn assert_codecs_equal<T, B>(derived: &T, generated: &B)
where
    T: Schema + PartialEq + std::fmt::Debug,
    B: buffa::Message + PartialEq + std::fmt::Debug,
{
    let name = T::TYPE.full_name;
    let derived_bytes = derived.encode();
    let buffa_bytes = generated.encode_to_vec();
    assert_eq!(derived_bytes, buffa_bytes, "{name}: encodings differ");

    assert_eq!(
        &T::decode(&buffa_bytes).expect("derived decodes buffa's bytes"),
        derived
    );
    assert_eq!(
        &B::decode_from_slice(&derived_bytes).expect("buffa decodes the derived bytes"),
        generated
    );

    let protoc_pool = DescriptorPool::new(protoc_set()).expect("protoc pool");
    let derived_pool = protoarc_schema::pool_of::<T>().expect("derived pool");
    for redaction in [RedactionMode::None, RedactionMode::PlainHash] {
        let protoc_arc = protoarc_wire::from_wire(
            &protoc_pool,
            protoc_pool
                .message_by_name(name)
                .expect("protoc has the message"),
            &buffa_bytes,
            redaction,
        )
        .expect("from_wire over protoc's descriptor");
        let derived_arc = protoarc_schema::lower(&derived_pool, derived, redaction).expect("lower");
        assert_eq!(
            derived_arc.tree_hash(),
            protoc_arc.tree_hash(),
            "{name}: ProtoArc roots differ"
        );
        let raised: T = protoarc_schema::raise(&derived_pool, &derived_arc).expect("raise");
        assert_eq!(&raised, derived);
    }
}

fn some_scalars() -> (Scalars, buffa_shapes::Scalars) {
    let derived = Scalars {
        count: 7,
        total: u64::MAX,
        offset: -3,
        balance: i64::MIN,
        active: true,
        payload: vec![0, 1, 255],
        label: "pool A/B".to_owned(),
    };
    let generated = buffa_shapes::Scalars {
        count: 7,
        total: u64::MAX,
        offset: -3,
        balance: i64::MIN,
        active: true,
        payload: vec![0, 1, 255],
        label: "pool A/B".to_owned(),
        ..Default::default()
    };
    (derived, generated)
}

fn some_inner() -> (Inner, buffa_shapes::Inner) {
    (
        Inner {
            name: "ada".to_owned(),
            color: Color::Blue,
        },
        buffa_shapes::Inner {
            name: "ada".to_owned(),
            color: EnumValue::from(buffa_shapes::Color::COLOR_BLUE),
            ..Default::default()
        },
    )
}

#[test]
fn scalars() {
    assert_descriptor_equal::<Scalars>();
    let (derived, generated) = some_scalars();
    assert_codecs_equal(&derived, &generated);
    // Every field at its default writes nothing.
    assert_codecs_equal(&Scalars::default(), &buffa_shapes::Scalars::default());
    assert!(Scalars::default().encode().is_empty());
}

#[test]
fn unit_enum() {
    assert_descriptor_equal::<Color>();
    // An enum field at its zero value is omitted; another is written.
    let (derived, generated) = some_inner();
    assert_codecs_equal(&derived, &generated);
    let zero = Inner {
        name: String::new(),
        color: Color::Unspecified,
    };
    assert!(zero.encode().is_empty());
    assert_codecs_equal(&zero, &buffa_shapes::Inner::default());
}

#[test]
fn nested_message() {
    assert_descriptor_equal::<Inner>();
    assert_descriptor_equal::<Outer>();
    let (scalars, buffa_scalars) = some_scalars();
    let (inner, buffa_inner) = some_inner();
    assert_codecs_equal(
        &Outer {
            id: 9,
            inner,
            scalars,
        },
        &buffa_shapes::Outer {
            id: 9,
            inner: MessageField::some(buffa_inner),
            scalars: MessageField::some(buffa_scalars),
            ..Default::default()
        },
    );
    // A plain message field is written even when empty: buffa's set-but-empty field.
    assert_codecs_equal(
        &Outer {
            id: 0,
            inner: Inner {
                name: String::new(),
                color: Color::Unspecified,
            },
            scalars: Scalars::default(),
        },
        &buffa_shapes::Outer {
            inner: MessageField::some(buffa_shapes::Inner::default()),
            scalars: MessageField::some(buffa_shapes::Scalars::default()),
            ..Default::default()
        },
    );
}

#[test]
fn optionals() {
    assert_descriptor_equal::<Optionals>();
    // Some(default) is written: that is what explicit presence is for.
    let (inner, buffa_inner) = some_inner();
    assert_codecs_equal(
        &Optionals {
            count: Some(0),
            balance: Some(-1),
            active: Some(false),
            label: Some(String::new()),
            payload: Some(Vec::new()),
            color: Some(Color::Unspecified),
            inner: Some(inner),
        },
        &buffa_shapes::Optionals {
            count: Some(0),
            balance: Some(-1),
            active: Some(false),
            label: Some(String::new()),
            payload: Some(Vec::new()),
            color: Some(EnumValue::from(buffa_shapes::Color::COLOR_UNSPECIFIED)),
            inner: MessageField::some(buffa_inner),
            ..Default::default()
        },
    );
    let none = Optionals {
        count: None,
        balance: None,
        active: None,
        label: None,
        payload: None,
        color: None,
        inner: None,
    };
    assert!(none.encode().is_empty());
    assert_codecs_equal(&none, &buffa_shapes::Optionals::default());
}

#[test]
fn lists() {
    assert_descriptor_equal::<Lists>();
    let (inner, buffa_inner) = some_inner();
    assert_codecs_equal(
        &Lists {
            counts: vec![1, 300, 0],
            balances: vec![-5, 0, i64::MAX],
            flags: vec![true, false],
            labels: vec!["a".to_owned(), String::new()],
            payloads: vec![vec![], vec![9]],
            inners: vec![inner.clone(), inner],
            colors: vec![Color::Red, Color::Unspecified, Color::DeepGreen],
        },
        &buffa_shapes::Lists {
            counts: vec![1, 300, 0],
            balances: vec![-5, 0, i64::MAX],
            flags: vec![true, false],
            labels: vec!["a".to_owned(), String::new()],
            payloads: vec![vec![], vec![9]],
            inners: vec![buffa_inner.clone(), buffa_inner],
            colors: vec![
                EnumValue::from(buffa_shapes::Color::COLOR_RED),
                EnumValue::from(buffa_shapes::Color::COLOR_UNSPECIFIED),
                EnumValue::from(buffa_shapes::Color::COLOR_DEEP_GREEN),
            ],
            ..Default::default()
        },
    );
}

#[test]
fn lists_decode_unpacked_numbers() {
    // Field 1, three unpacked varints: a decoder takes both forms.
    let unpacked = [0x08, 0x01, 0x08, 0xac, 0x02, 0x08, 0x00];
    let lists = Lists::decode(&unpacked).expect("unpacked decodes");
    assert_eq!(lists.counts, vec![1, 300, 0]);
}

#[test]
fn data_enum() {
    assert_descriptor_equal::<Event>();
    let (inner, buffa_inner) = some_inner();
    use buffa_shapes::event;
    let cases = [
        (
            Event::Swap {
                amount_in: 5,
                amount_out: 0,
            },
            event::Kind::Swap(Box::new(event::Swap {
                amount_in: 5,
                amount_out: 0,
                ..Default::default()
            })),
        ),
        (
            Event::Mint {
                to: inner,
                amounts: vec![1, 2],
            },
            event::Kind::Mint(Box::new(event::Mint {
                to: MessageField::some(buffa_inner),
                amounts: vec![1, 2],
                ..Default::default()
            })),
        ),
        (Event::Halt, event::Kind::Halt(Box::default())),
    ];
    for (derived, kind) in cases {
        assert_codecs_equal(
            &derived,
            &buffa_shapes::Event {
                kind: Some(kind),
                ..Default::default()
            },
        );
    }
    // No variant set is refused, not defaulted.
    assert_eq!(
        Event::decode(&[]),
        Err(protoarc_schema::DecodeError::NoVariant {
            message: "example.shapes.v1.Event"
        })
    );
}

#[test]
fn refuses_what_the_rust_type_cannot_hold() {
    // Inner.color = 3: Color has no 3.
    assert!(matches!(
        Inner::decode(&[0x10, 0x03]),
        Err(protoarc_schema::DecodeError::UnknownEnumNumber { number: 3, .. })
    ));
    // Outer.inner given twice.
    assert!(matches!(
        Outer::decode(&[0x12, 0x00, 0x12, 0x00]),
        Err(protoarc_schema::DecodeError::DuplicateMessageField { .. })
    ));
    // Unknown field 15 is skipped.
    assert_eq!(Scalars::decode(&[0x78, 0x01]), Ok(Scalars::default()));
}

#[test]
fn file_set_ships_every_listed_type_once() {
    let set = protoarc_schema::file_set(&[Outer::TYPE, Lists::TYPE, Event::TYPE]).expect("set");
    let names: Vec<_> = set.file.iter().map(|f| f.name.clone().unwrap()).collect();
    for expected in [
        "example/shapes/v1/color.proto",
        "example/shapes/v1/inner.proto",
        "example/shapes/v1/scalars.proto",
        "example/shapes/v1/outer.proto",
        "example/shapes/v1/lists.proto",
        "example/shapes/v1/event.proto",
    ] {
        assert_eq!(
            names.iter().filter(|n| *n == expected).count(),
            1,
            "{expected} once"
        );
    }
    // Each file's dependencies come before it.
    for (i, file) in set.file.iter().enumerate() {
        for dependency in &file.dependency {
            let at = names
                .iter()
                .position(|n| n == dependency)
                .expect("dependency shipped");
            assert!(at < i, "{dependency} before {:?}", file.name);
        }
    }
    let bytes = protoarc_schema::encode_file_set(&set);
    let pool = DescriptorPool::decode(&bytes).expect("the .fds bytes build a pool");
    assert!(
        pool.message_by_name("example.shapes.v1.Event.Swap")
            .is_some()
    );
}

#[test]
fn oneof_paths_classify_as_siblings() {
    use protoarc_wire::OverlapKind;
    use protoarc_wire::descriptor_path::classify_overlap;
    let pool = protoarc_schema::pool_of::<Event>().expect("pool");
    let swap_in = Event::paths().swap().amount_in().to_canonical();
    let swap_out = Event::paths().swap().amount_out().to_canonical();
    let mint_to = Event::paths().mint().to().name().to_canonical();
    let halt = Event::paths().halt().path().to_canonical();
    let classify = |a, b| classify_overlap(a, b, false, false, &pool).expect("classify");
    assert_eq!(classify(&swap_in, &mint_to), OverlapKind::OneofSibling);
    assert_eq!(classify(&swap_in, &halt), OverlapKind::OneofSibling);
    assert_eq!(classify(&swap_in, &swap_out), OverlapKind::Disjoint);
    assert_eq!(
        classify(&Event::paths().mint().path().to_canonical(), &mint_to),
        OverlapKind::AncestorDescendant
    );
    // The descriptor marks each variant's field a member of the oneof.
    let event = &Event::file().message_type[0];
    assert_eq!(event.oneof_decl[0].name.as_deref(), Some("kind"));
    assert!(event.field.iter().all(|f| f.oneof_index == Some(0)));
}
