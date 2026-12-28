// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! One root for a schema and its lowering, so that a statement can name what it is made under.
//!
//! The root of a [`Lowering`] is protoarc's structure root of that message, and its `schema`
//! field holds the structure root of the `google.protobuf.FileDescriptorSet` with the schema. The
//! one root therefore names both.
//!
//! # Definition
//!
//! Nothing here is the caller's choice. A change to any of it gives other roots.
//!
//! | Parameter | Value |
//! |---|---|
//! | Hash algorithm | SHA-256; the caller supplies the implementation, and another algorithm is refused |
//! | Chunk configuration | a `string` or `bytes` value of up to 256 bytes is hashed whole, and a longer one in chunks of 4096 bytes under a tree of arity 4 |
//! | Redaction mode | [`RedactionMode::None`] |
//! | Decode mode | protoarc's `Exact`, over the encoding of the parsed message in the normal form below |
//! | Descriptors | `google/protobuf/descriptor.proto` plus the built-in `protoarc/{arcstar,arcstar_lowering,arcstar_dissect,arc,path,mask_algebra,derived_index}.proto` schemas compiled into this crate |
//!
//! The options [`Facts`](crate::Facts) (50871) and `bit_unit` (50872) are extensions, which
//! protoarc would hash as bytes in whatever order they were written. In the descriptors used here
//! they are ordinary fields of `FieldOptions` and `MessageOptions`, so they are hashed by
//! structure as everything else is. To compute a root elsewhere, change the descriptors in the
//! same way. The copies of the first two files inside a hashed set are data, and have no say in how it
//! is hashed.
//!
//! # Normal form
//!
//! - The files are in ascending order of their names, compared as bytes. A file without a name,
//!   two files of one name, and a set without files are refused.
//! - `source_code_info` is left out: it holds comments and positions.
//! - The entries of a [`Der`](crate::Der) and of a [`Placement`](crate::Placement) are in
//!   ascending order of message name, compared as bytes, and field number. Two entries for one
//!   field, or two sizes for one message, are refused, also if they agree.
//! - Several records of `facts` on one field are merged, as every parser does.
//!
//! Everything else counts, whether or not a decode depends on it: the order of declarations
//! inside a file (that of fields is the order of DER elements), the cases of a
//! [`Holds`](crate::Holds), JSON names, options such as `deprecated`, a value stated to be its
//! default where the field has presence, and every file in the set, imports included.
//!
//! # Keep the descriptor set
//!
//! A schema that uses the ArcStar options imports `protoarc/arcstar.proto`, and through it
//! `google/protobuf/descriptor.proto`. Both are then files of its set. Any field, enum value or
//! other declaration added to `arcstar.proto` therefore changes the root of every schema that
//! imports it, and so does a protoc that comes with another `descriptor.proto`. A schema that a
//! root names is kept as its descriptor set, not as `.proto` files to compile again.
//!
//! Lowerings are declared in `protoarc/arcstar_lowering.proto`, which no schema imports. An addition
//! there, such as another form of DER, changes neither the root of a schema nor that of a lowering
//! that does not use it.
//!
//! # Refused
//!
//! A root covers all of its input or there is none. Refused are, with the place:
//! - a field the descriptors above do not have, which every other custom option is;
//! - a number that is not a value of its enum. Parsers disagree on what a message holds that
//!   states one such value and one they know;
//! - a singular scalar stated twice in one message, which is how such a disagreement looks after
//!   parsing. Within the bytes of one option record a plain repetition looks the same, so it is
//!   refused too;
//! - messages nested more than 100 deep, which is as deep as protoarc decodes. protoc itself
//!   stops far earlier.
//!
//! # Input that is not trusted
//!
//! The functions here are for schemas and lowerings that nothing vouches for yet. Besides the
//! input they hold a copy of it and its encoding, one file at a time for a schema, and not a
//! copy per level of nesting. Limit the size of what is parsed: that is what they grow with.
//!
//! Parse the schema with buffa, which stops at 100 levels of messages and of unknown groups. The
//! limit here is on messages. The unknown fields of a schema that was built in memory can have
//! groups nested deeper than any parser accepts, and [`schema_root`] follows them by recursion before
//! it refuses them, so enough of them overflow the stack.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt;
use std::sync::LazyLock;

use buffa::encoding::{Tag, WireType, decode_varint, skip_field};
use buffa::{DecodeError, ExtensionSet, Message};
use buffa_descriptor::generated::descriptor::{FileDescriptorProto, FileDescriptorSet};
use buffa_descriptor::{DescriptorPool, FieldKind, MessageDescriptor, SingularKind};
use protoarc_rule::{AlgorithmId, ChunkTreeConfig, HasherAlg, NodeKind, TreeHash};
use protoarc_tree::{FieldValue, NodeRef, ProtoNode, RedactionMode};
use protoarc_wire::root_from_wire_with;

use crate::proto::Lowering;
use crate::proto::layout::Source;
use crate::proto::lowering::How;

/// Part of the definition, and so not protoarc's `provisional_chunk_config`, which may change.
const CHUNKS: ChunkTreeConfig = ChunkTreeConfig {
    inline_bytes_threshold: 256,
    chunk_size: 4096,
    arity: 4,
};

/// Levels of messages in messages: protoarc's limit on the depth of what it decodes.
const MAX_NESTING: usize = 100;

/// Built-in descriptors (`descriptor.proto` plus `protoarc/{arcstar,arcstar_lowering,arcstar_dissect,arc,path,mask_algebra,derived_index}.proto`) written by `build.rs`.
const DESCRIPTORS: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/arcstar.fds"));

/// The descriptors everything here is hashed under: [`DESCRIPTORS`] with the ArcStar options
/// as fields of the messages they extend.
static POOL: LazyLock<DescriptorPool> = LazyLock::new(|| {
    let mut set = FileDescriptorSet::decode_from_slice(DESCRIPTORS).expect("the set protoc wrote");
    let options: Vec<_> = set
        .file
        .iter_mut()
        .flat_map(|file| file.extension.drain(..))
        .collect();
    let mut messages: HashMap<String, _> = set
        .file
        .iter_mut()
        .filter(|file| file.package.as_deref() == Some("google.protobuf"))
        .flat_map(|file| &mut file.message_type)
        .map(|message| {
            let name = message.name.as_deref().expect("a message has a name");
            (format!(".google.protobuf.{name}"), message)
        })
        .collect();
    for mut option in options {
        let extendee = option.extendee.take().expect("an extension extends");
        let message = messages.get_mut(&extendee).expect("an options message");
        message.field.push(option);
    }
    DescriptorPool::new(set).expect("the set protoc wrote, linked")
});

/// Why there is no root, or not the one expected.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum RootError {
    /// The input has no root.
    #[error("{on}: {why}")]
    Refused {
        /// The part that is wrong: a file or an entry, with the path in it.
        on: String,
        why: String,
    },
    /// The lowering is not the one the expected root names.
    #[error("the lowering has root {found}, not {expected}")]
    OtherLowering { expected: TreeHash, found: TreeHash },
    /// The lowering is the expected one, but the schema is not the one it names.
    #[error("the schema has root {found}, and the lowering names {expected}")]
    OtherSchema { expected: TreeHash, found: TreeHash },
}

fn refuse(on: impl Into<String>, why: impl Into<String>) -> RootError {
    RootError::Refused {
        on: on.into(),
        why: why.into(),
    }
}

/// The root of the schema that `schema` holds. Its 32 bytes go into [`Lowering`]'s `schema`.
///
/// It is protoarc's structure root of the parsed message in a normal form: SHA-256, chunk
/// configuration 256/4096/4, redaction mode `None`, decode mode `Exact`, under this crate's own
/// descriptors. It covers names, numbers, types, presence, oneofs, syntax and
/// edition, and the ArcStar options; it does not depend on comments, positions or the order of
/// files. What cannot be covered is refused. The [module](self) states the whole definition.
///
/// `schema` need not be trusted or valid: it is not linked.
///
/// This is not `CompiledSchema::schema_digest` of protoarc-wire, which covers neither field
/// names nor the ArcStar options, so two schemas that decode differently can share it.
pub fn schema_root(alg: &dyn HasherAlg, schema: &FileDescriptorSet) -> Result<TreeHash, RootError> {
    only_sha256(alg)?;
    if let Some(field) = schema.unknown_fields().iter().next() {
        return Err(refuse("the schema", not_known(field.number)));
    }
    let mut files = BTreeMap::new();
    for (i, file) in schema.file.iter().enumerate() {
        let name = match file.name.as_deref() {
            None | Some("") => return Err(refuse(format!("file[{i}]"), "it has no name")),
            Some(name) => name,
        };
        if files.insert(name, file).is_some() {
            let on = format!("file {name}");
            return Err(refuse(on, "there are two of this name"));
        }
    }
    if files.is_empty() {
        return Err(refuse("the schema", "it has no files"));
    }
    let files = files
        .into_iter()
        .map(|(name, file)| {
            Ok(FieldValue::Message(NodeRef::cold(file_root(
                alg, name, file,
            )?)))
        })
        .collect::<Result<_, RootError>>()?;
    let fields = BTreeMap::from([(1, FieldValue::repeated(files))]);
    ProtoNode::with_chunk_config(
        NodeKind::Message,
        RedactionMode::None,
        fields,
        Vec::new(),
        CHUNKS,
    )
    .and_then(|set| set.hash_for(alg))
    .map_err(|e| refuse("the schema", e.to_string()))
}

/// The structure root of one file, which is its part of the set's.
fn file_root(
    alg: &dyn HasherAlg,
    name: &str,
    file: &FileDescriptorProto,
) -> Result<TreeHash, RootError> {
    let on = format!("file {name}");
    // Before anything that recurses into the messages, as cloning and encoding do.
    limit_nesting(file, &on)?;
    let mut file = file.clone();
    file.source_code_info.take();
    let bytes = encode(&file, &on)?;
    drop(file);
    let desc = descriptor("google.protobuf.FileDescriptorProto");
    check(desc, &bytes, Place::root(&on))?;
    hash(alg, desc, &bytes, &on)
}

fn too_deep(on: &str) -> RootError {
    let why = format!("messages are nested more than {MAX_NESTING} deep");
    refuse(on, why)
}

fn limit_nesting(file: &FileDescriptorProto, on: &str) -> Result<(), RootError> {
    let mut left: Vec<_> = file
        .message_type
        .iter()
        .map(|message| (message, 1))
        .collect();
    while let Some((message, depth)) = left.pop() {
        if depth > MAX_NESTING {
            return Err(too_deep(on));
        }
        left.extend(message.nested_type.iter().map(|inner| (inner, depth + 1)));
    }
    Ok(())
}

/// The root of `lowering`, and through its `schema` field of the schema too.
///
/// It is computed as [`schema_root`] is, with the same fixed parameters, and does not depend on
/// the order of the entries. A `schema` that is empty, or cannot be a [`schema_root`] for its
/// length, is refused: the root would not name what is lowered. Whether it is the root of a
/// particular schema is for [`check_lowering_root`], and whether the lowering makes sense for
/// that schema is for the decoders.
pub fn lowering_root(alg: &dyn HasherAlg, lowering: &Lowering) -> Result<TreeHash, RootError> {
    const ON: &str = "the lowering";
    only_sha256(alg)?;
    schema_named_by(lowering)?;
    let desc = descriptor("protoarc.arcstar.v0.Lowering");
    // Before sorting, so that a path has the caller's indexes.
    check(desc, &encode(lowering, ON)?, Place::root(ON))?;
    hash(alg, desc, &encode(&normal(lowering)?, ON)?, ON)
}

/// Checks that `expected` is the root of `lowering`, and that `lowering` names `schema`.
///
/// Until this succeeds, `schema` and `lowering` are whatever someone sent. Call it before
/// building a [`DescriptorPool`] or a decoder's scheme from them, and then build those from the
/// same two values: it takes the parsed messages, links nothing, and covers what was parsed and
/// not the bytes that were received.
///
/// `expected` comes from the statement being checked. A statement that holds no root, or not
/// exactly 32 bytes, is the caller's to refuse, since a [`TreeHash`] cannot say so.
///
/// The lowering is compared first. [`RootError::OtherSchema`] therefore means that the lowering
/// is the right one and only the schema is not.
pub fn check_lowering_root(
    alg: &dyn HasherAlg,
    expected: TreeHash,
    schema: &FileDescriptorSet,
    lowering: &Lowering,
) -> Result<(), RootError> {
    let found = lowering_root(alg, lowering)?;
    if found != expected {
        return Err(RootError::OtherLowering { expected, found });
    }
    let expected = schema_named_by(lowering)?;
    let found = schema_root(alg, schema)?;
    if found != expected {
        return Err(RootError::OtherSchema { expected, found });
    }
    Ok(())
}

fn only_sha256(alg: &dyn HasherAlg) -> Result<(), RootError> {
    match alg.algorithm_id() {
        AlgorithmId::SHA256 => Ok(()),
        other => Err(refuse(
            "the hash algorithm",
            format!("{other} where {} is fixed", AlgorithmId::SHA256),
        )),
    }
}

fn schema_named_by(lowering: &Lowering) -> Result<TreeHash, RootError> {
    let bytes = <[u8; 32]>::try_from(lowering.schema.as_slice()).map_err(|_| {
        let len = lowering.schema.len();
        refuse(
            "the lowering, schema",
            format!("{len} bytes are not the 32 of a root"),
        )
    })?;
    Ok(TreeHash::sha256(bytes))
}

/// `lowering` with its entries in order.
fn normal(lowering: &Lowering) -> Result<Lowering, RootError> {
    let two_entries = |message: &str, number: u32| {
        refuse(
            format!("the lowering, {message} field {number}"),
            "there are two entries",
        )
    };
    let mut lowering = lowering.clone();
    match &mut lowering.how {
        Some(How::Der(der)) => {
            let twice = sort(&mut der.fields, |a| (&a.message, a.number));
            if let Some(field) = twice {
                return Err(two_entries(&field.message, field.number));
            }
        }
        Some(How::Layout(layout)) => {
            if let Some(Source::Placed(placement)) = &mut layout.source {
                let twice = sort(&mut placement.fields, |a| (&a.message, a.number));
                if let Some(field) = twice {
                    return Err(two_entries(&field.message, field.number));
                }
                let twice = sort(&mut placement.messages, |a| (&a.message, 0));
                if let Some(sized) = twice {
                    let on = format!("the lowering, {}", sized.message);
                    return Err(refuse(on, "there are two sizes"));
                }
            }
        }
        None => {}
    }
    Ok(lowering)
}

/// Sorts `entries`, and returns one whose key another has too.
fn sort<T>(entries: &mut [T], key: fn(&T) -> (&String, u32)) -> Option<&T> {
    entries.sort_by(|a, b| key(a).cmp(&key(b)));
    entries
        .windows(2)
        .find(|pair| key(&pair[0]) == key(&pair[1]))
        .map(|pair| &pair[0])
}

fn descriptor(name: &str) -> &'static MessageDescriptor {
    POOL.message_by_name(name).expect("one of our descriptors")
}

fn encode(message: &impl Message, on: &str) -> Result<Vec<u8>, RootError> {
    message
        .try_encode_to_vec()
        .map_err(|e| refuse(on, e.to_string()))
}

/// protoarc's structure root of the message in `bytes`, with every parameter fixed.
fn hash(
    alg: &dyn HasherAlg,
    desc: &MessageDescriptor,
    bytes: &[u8],
    on: &str,
) -> Result<TreeHash, RootError> {
    root_from_wire_with(&POOL, desc, bytes, alg, &CHUNKS, RedactionMode::None)
        .map_err(|e| refuse(on, e.to_string()))
}

fn not_known(number: u32) -> String {
    format!("field {number} is not one this version knows")
}

/// Splits the first record off `bytes`: its tag and its payload, without a length.
fn record<'a>(bytes: &mut &'a [u8]) -> Result<(Tag, &'a [u8]), DecodeError> {
    let tag = Tag::decode(bytes)?;
    let payload;
    if tag.wire_type() == WireType::LengthDelimited {
        let len = decode_varint(bytes)?;
        let len = usize::try_from(len).map_err(|_| DecodeError::UnexpectedEof)?;
        (payload, *bytes) = bytes
            .split_at_checked(len)
            .ok_or(DecodeError::UnexpectedEof)?;
    } else {
        let start = *bytes;
        skip_field(tag, bytes)?;
        payload = &start[..start.len() - bytes.len()];
    }
    Ok((tag, payload))
}

/// The place of a message in the input. It is written out only for a refusal.
#[derive(Clone, Copy)]
struct Place<'a> {
    on: &'a str,
    /// The message around this one, and where in it this one is.
    within: Option<(&'a Place<'a>, Entry<'a>)>,
    /// Messages around this one.
    depth: usize,
}

/// A field of a message, and the index in it if it is repeated.
#[derive(Clone, Copy)]
struct Entry<'a> {
    name: &'a str,
    index: Option<usize>,
}

impl<'a> Place<'a> {
    fn root(on: &'a str) -> Self {
        Self {
            on,
            within: None,
            depth: 0,
        }
    }

    fn enter(&'a self, entry: Entry<'a>) -> Self {
        Self {
            on: self.on,
            within: Some((self, entry)),
            depth: self.depth + 1,
        }
    }
}

/// `file a.proto, message_type[0].field[2]`
impl fmt::Display for Place<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Some((outer, Entry { name, index })) = self.within else {
            return f.write_str(self.on);
        };
        let separator = match outer.within {
            Some(_) => ".",
            None => ", ",
        };
        write!(f, "{outer}{separator}{name}")?;
        match index {
            Some(index) => write!(f, "[{index}]"),
            None => Ok(()),
        }
    }
}

/// Refuses what [`hash`] would hash but a parser could pass over or take differently. It looks
/// at each record as written, so also at those a later one replaces.
///
/// `place` is that of the message in `bytes`. Its depth is limited here and not only by
/// [`limit_nesting`], which does not see messages in records that were not parsed.
fn check(desc: &MessageDescriptor, mut bytes: &[u8], place: Place<'_>) -> Result<(), RootError> {
    if place.depth > MAX_NESTING {
        return Err(too_deep(place.on));
    }
    let mut entries: BTreeMap<u32, usize> = BTreeMap::new();
    let mut stated = BTreeSet::new();
    while !bytes.is_empty() {
        let (tag, payload) =
            record(&mut bytes).map_err(|e| refuse(place.to_string(), e.to_string()))?;
        let number = tag.field_number();
        let field = desc
            .field(number)
            .ok_or_else(|| refuse(place.to_string(), not_known(number)))?;
        let name = field.name();
        let refused = |index, why: String| {
            let inner = place.enter(Entry { name, index });
            refuse(inner.to_string(), why)
        };
        let (kind, index) = match field.kind() {
            FieldKind::Singular(kind) => {
                let merges = matches!(kind, SingularKind::Message(_));
                if !merges && !stated.insert(number) {
                    return Err(refused(None, "stated twice".into()));
                }
                (kind, None)
            }
            FieldKind::List(kind) => {
                let next = entries.entry(number).or_default();
                let index = *next;
                *next += 1;
                (kind, Some(index))
            }
            FieldKind::Map { .. } => {
                let why = "a map, which no descriptor here has";
                return Err(refused(None, why.into()));
            }
        };
        match kind {
            SingularKind::Message(message) => {
                if tag.wire_type() != WireType::LengthDelimited {
                    return Err(refused(index, "a message without a length".into()));
                }
                let inner = place.enter(Entry { name, index });
                check(POOL.message(message), payload, inner)?;
            }
            SingularKind::Enum(values) => {
                let values = POOL.enumeration(values);
                // One value, or those of a packed list.
                let mut rest = payload;
                while !rest.is_empty() {
                    let value =
                        decode_varint(&mut rest).map_err(|e| refused(index, e.to_string()))?;
                    // Enums are 32 bits, which is what a parser keeps of a longer varint.
                    let value = value as i32;
                    if values.value(value).is_none() {
                        let name = values.full_name();
                        let why = format!("{value} is not a value of {name}");
                        return Err(refused(index, why));
                    }
                }
            }
            SingularKind::Scalar(_) => {}
        }
    }
    Ok(())
}
