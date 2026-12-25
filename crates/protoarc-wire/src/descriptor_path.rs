// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Descriptor-guided field paths over `buffa-descriptor` `DynamicMessage`s: resolution of
//! numbered paths (protoarc's `protoarc.FieldPath`, `proto/protoarc/path.proto`) into typed
//! canonical paths, overlap classification, edition-aware presence, reads, writes, removals
//! and index-preserving projection.
//!
//! Three forms of one path, with conversions between them:
//! - [`crate::proto::FieldPath`] / [`crate::proto::FieldPathElement`], the generated messages
//!   (the wire form); [`PathElement::from_proto`] and [`PathElement::to_proto`] convert.
//! - [`PathElement`], an unresolved step whose subscript is [`protoarc_rule::Subscript`], the
//!   one in-memory subscript type; [`PathElement::from_structural`] and
//!   [`PathElement::to_structural`] convert to and from [`protoarc_rule::FieldPath`], the
//!   descriptor-free path used to address a `ProtoArc` tree.
//! - [`CanonicalFieldPath`], resolved against a descriptor, with map keys narrowed to the key
//!   kind; [`CanonicalFieldPath::to_structural`] converts back.
//!
//! Wildcards and ranges resolve (they are for reading through a mask), but every read, write,
//! removal and projection here resolves exactly one target and refuses them with
//! [`PathError::InexactSubscript`].

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::sync::Arc;

use buffa::Enumeration as _;
use buffa::editions::FieldPresence;
use buffa_descriptor::generated::descriptor::field_descriptor_proto::Type as ProtoFieldType;
use buffa_descriptor::{
    DescriptorPool, DynamicMessage, FieldDescriptor, FieldKind, MapKey, MapValue,
    MessageDescriptor, ReflectMessage, ReflectMessageMut, ScalarType, SingularKind,
    Value as BuffaValue,
};
use bytes::Bytes;
use protoarc_rule::{
    FieldPath as StructuralFieldPath, MapKey as StructuralMapKey, PathStep as StructuralPathStep,
    Subscript as StructuralSubscript,
};
use thiserror::Error;

use crate::proto;

/// The in-memory subscript type and its ranges, re-exported so callers of [`PathElement`]
/// need not depend on `protoarc-rule` directly.
pub use protoarc_rule::{ByteRange, IndexRange, Subscript, SubscriptKind};

/// Errors from resolving, reading, writing and projecting descriptor-guided paths.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum PathError {
    #[error("invalid argument: {0}")]
    InvalidArgument(String),
    #[error("unsupported: {0}")]
    Unsupported(String),
    #[error("descriptor error: {0}")]
    Descriptor(String),
    /// The root schema named by a path is not in the descriptor pool.
    #[error("unknown schema '{0}'")]
    UnknownSchema(String),
    #[error("repeated index {index} out of range for length {len}")]
    IndexOutOfRange { index: u64, len: usize },
    /// A wildcard or range subscript reached a read, write, removal or projection, each of
    /// which resolves exactly one target.
    #[error(
        "field {field_number}: a {kind} subscript names a set of positions; this operation needs exactly one"
    )]
    InexactSubscript {
        field_number: u32,
        kind: SubscriptKind,
    },
    /// A generated `protoarc` path message carried unknown fields, which the Rust form has no
    /// place for. `field_number` is the element's, when the message belongs to one.
    #[error(
        "{message} (element field_number {field_number:?}) has unknown fields; the Rust path form cannot carry them"
    )]
    UnknownFields {
        field_number: Option<i32>,
        message: String,
    },
}

pub type SharedSchemaDigestMap = Arc<HashMap<Box<str>, Bytes>>;

/// Shared, copy-on-write index mapping normalized schema/package/symbol names to exact
/// `FileDescriptorSet` bytes without cloning byte buffers across symbols or holders.
#[derive(Clone, Debug, Default)]
pub struct SchemaDigestIndex {
    shared: Option<SharedSchemaDigestMap>,
    overrides: HashMap<String, Bytes>,
}

impl SchemaDigestIndex {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn from_shared(shared: SharedSchemaDigestMap) -> Self {
        Self {
            shared: Some(shared),
            overrides: HashMap::new(),
        }
    }

    pub fn shared_map(&self) -> Option<&SharedSchemaDigestMap> {
        self.shared.as_ref()
    }

    pub fn insert(&mut self, full_name: impl Into<String>, exact_bytes: impl Into<Bytes>) {
        let name = full_name.into();
        let bytes = exact_bytes.into();
        if self
            .shared
            .as_ref()
            .and_then(|m| m.get(name.as_str()))
            .is_some_and(|existing| existing == &bytes)
        {
            self.overrides.remove(name.as_str());
            return;
        }
        self.overrides.insert(name, bytes);
    }

    pub fn get(&self, key: &str) -> Option<&[u8]> {
        self.get_bytes(key).map(Bytes::as_ref)
    }

    pub fn get_bytes(&self, key: &str) -> Option<&Bytes> {
        self.overrides
            .get(key)
            .or_else(|| self.shared.as_ref().and_then(|m| m.get(key)))
    }

    pub fn contains_key(&self, key: &str) -> bool {
        self.overrides.contains_key(key)
            || self.shared.as_ref().is_some_and(|m| m.contains_key(key))
    }

    pub fn len(&self) -> usize {
        match &self.shared {
            None => self.overrides.len(),
            Some(shared) if self.overrides.is_empty() => shared.len(),
            Some(shared) => {
                let extra = self
                    .overrides
                    .keys()
                    .filter(|k| !shared.contains_key(k.as_str()))
                    .count();
                shared.len() + extra
            }
        }
    }

    pub fn is_empty(&self) -> bool {
        self.overrides.is_empty() && self.shared.as_ref().is_none_or(|m| m.is_empty())
    }

    pub fn iter(&self) -> impl Iterator<Item = (&str, &[u8])> {
        self.overrides
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_ref()))
            .chain(self.shared.iter().flat_map(|shared| {
                shared
                    .iter()
                    .filter(|(k, _)| !self.overrides.contains_key(k.as_ref()))
                    .map(|(k, v)| (k.as_ref(), v.as_ref()))
            }))
    }

    pub fn iter_bytes(&self) -> impl Iterator<Item = (&str, &Bytes)> {
        self.overrides
            .iter()
            .map(|(k, v)| (k.as_str(), v))
            .chain(self.shared.iter().flat_map(|shared| {
                shared
                    .iter()
                    .filter(|(k, _)| !self.overrides.contains_key(k.as_ref()))
                    .map(|(k, v)| (k.as_ref(), v))
            }))
    }

    pub fn sync_from(&mut self, other: &Self) {
        if self.overrides.is_empty() {
            self.shared = other.shared.clone();
            self.overrides = other.overrides.clone();
            return;
        }
        let prev_overrides = std::mem::take(&mut self.overrides);
        self.shared = other.shared.clone();
        self.overrides = other.overrides.clone();
        for (k, v) in prev_overrides {
            if !self.contains_key(&k) {
                self.overrides.insert(k, v);
            }
        }
    }
}

/// A resolved subscript: an index, a map key narrowed to the descriptor's key kind, a
/// wildcard (list or map) or a range (list).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CanonicalSubscript {
    Index(u64),
    MapKey(CanonicalMapKey),
    Wildcard,
    Range(IndexRange),
}

impl CanonicalSubscript {
    pub fn kind(&self) -> SubscriptKind {
        match self {
            Self::Index(_) => SubscriptKind::Index,
            Self::MapKey(_) => SubscriptKind::Key,
            Self::Wildcard => SubscriptKind::Wildcard,
            Self::Range(_) => SubscriptKind::Range,
        }
    }
}

fn inexact(field_number: u32, sub: &CanonicalSubscript) -> PathError {
    PathError::InexactSubscript {
        field_number,
        kind: sub.kind(),
    }
}

/// Ordered `MapKey` wrapper (`buffa_descriptor::MapKey` already derives `Ord`, `Eq`, `Hash`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CanonicalMapKey(pub MapKey);

impl CanonicalMapKey {
    pub fn as_buffa(&self) -> &MapKey {
        &self.0
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CanonicalStep {
    pub field_number: u32,
    pub subscript: Option<CanonicalSubscript>,
    pub byte_range: Option<ByteRange>,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CanonicalFieldPath {
    pub schema_full_name: String,
    pub steps: Vec<CanonicalStep>,
}

impl CanonicalFieldPath {
    /// The field number and kind of the first wildcard or range step, if any.
    pub fn first_inexact(&self) -> Option<(u32, SubscriptKind)> {
        self.steps.iter().find_map(|s| match &s.subscript {
            Some(sub @ (CanonicalSubscript::Wildcard | CanonicalSubscript::Range(_))) => {
                Some((s.field_number, sub.kind()))
            }
            Some(CanonicalSubscript::Index(_) | CanonicalSubscript::MapKey(_)) | None => None,
        })
    }

    /// Refuse this path when it has a wildcard or range step.
    pub fn require_exact(&self) -> Result<(), PathError> {
        match self.first_inexact() {
            None => Ok(()),
            Some((field_number, kind)) => Err(PathError::InexactSubscript { field_number, kind }),
        }
    }
}

fn fmt_canonical_subscript(sub: &CanonicalSubscript, out: &mut impl fmt::Write) -> fmt::Result {
    match sub {
        CanonicalSubscript::Index(i) => write!(out, "[{i}]"),
        CanonicalSubscript::MapKey(k) => match &k.0 {
            MapKey::Bool(b) => write!(out, "[{b}]"),
            MapKey::I32(v) => write!(out, "[{v}]"),
            MapKey::I64(v) => write!(out, "[{v}]"),
            MapKey::U32(v) => write!(out, "[{v}u]"),
            MapKey::U64(v) => write!(out, "[{v}u]"),
            MapKey::String(v) => write!(out, "[{v:?}]"),
        },
        CanonicalSubscript::Wildcard => out.write_str("[*]"),
        CanonicalSubscript::Range(r) => write!(out, "[{r}]"),
    }
}

/// The numbered text form: `Schema#3[2]`, `Schema#3[*]`, `Schema#3[2..5]`, `Schema#3[2..=4]`,
/// `Schema#3[-10..]`, and map keys as `[true]`, `[-7]`, `[42u]`, `["k"]`. [`parse_field_path`]
/// reads the same form back.
impl fmt::Display for CanonicalFieldPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.schema_full_name)?;
        for s in &self.steps {
            write!(f, "#{}", s.field_number)?;
            if let Some(sub) = &s.subscript {
                fmt_canonical_subscript(sub, f)?;
            }
            if let Some(br) = s.byte_range {
                write!(f, "[bytes {br}]")?;
            }
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OverlapKind {
    Disjoint,
    Identical,
    AncestorDescendant,
    OneofSibling,
    ListIndexShift,
}

fn scalar_to_proto_type(scalar: ScalarType) -> ProtoFieldType {
    match scalar {
        ScalarType::Double => ProtoFieldType::TYPE_DOUBLE,
        ScalarType::Float => ProtoFieldType::TYPE_FLOAT,
        ScalarType::Int64 => ProtoFieldType::TYPE_INT64,
        ScalarType::Uint64 => ProtoFieldType::TYPE_UINT64,
        ScalarType::Int32 => ProtoFieldType::TYPE_INT32,
        ScalarType::Fixed64 => ProtoFieldType::TYPE_FIXED64,
        ScalarType::Fixed32 => ProtoFieldType::TYPE_FIXED32,
        ScalarType::Bool => ProtoFieldType::TYPE_BOOL,
        ScalarType::String => ProtoFieldType::TYPE_STRING,
        ScalarType::Bytes => ProtoFieldType::TYPE_BYTES,
        ScalarType::Uint32 => ProtoFieldType::TYPE_UINT32,
        ScalarType::Sfixed32 => ProtoFieldType::TYPE_SFIXED32,
        ScalarType::Sfixed64 => ProtoFieldType::TYPE_SFIXED64,
        ScalarType::Sint32 => ProtoFieldType::TYPE_SINT32,
        ScalarType::Sint64 => ProtoFieldType::TYPE_SINT64,
    }
}

fn singular_to_proto_type(kind: SingularKind) -> ProtoFieldType {
    match kind {
        SingularKind::Scalar(s) => scalar_to_proto_type(s),
        SingularKind::Message(_) => ProtoFieldType::TYPE_MESSAGE,
        SingularKind::Enum(_) => ProtoFieldType::TYPE_ENUM,
    }
}

fn field_kind_to_proto_type(kind: FieldKind) -> ProtoFieldType {
    match kind {
        FieldKind::Singular(sk) | FieldKind::List(sk) => singular_to_proto_type(sk),
        FieldKind::Map { .. } => ProtoFieldType::TYPE_MESSAGE,
    }
}

/// One unresolved step of a numbered field path: the Rust form of `protoarc.FieldPathElement`.
///
/// `field_name`, `field_type`, `key_type` and `value_type` are optional cross-checks: when
/// set, [`resolve_field_path`] refuses a path whose descriptor disagrees with them. The
/// subscript is [`protoarc_rule::Subscript`], the one in-memory subscript type.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct PathElement {
    pub field_number: Option<i32>,
    pub field_name: Option<String>,
    pub field_type: Option<ProtoFieldType>,
    pub key_type: Option<ProtoFieldType>,
    pub value_type: Option<ProtoFieldType>,
    pub subscript: Option<StructuralSubscript>,
    pub byte_range: Option<ByteRange>,
}

impl PathElement {
    /// A plain field step.
    pub fn field(field_number: i32) -> Self {
        Self {
            field_number: Some(field_number),
            ..Default::default()
        }
    }

    /// A field step with a subscript.
    pub fn subscripted(field_number: i32, subscript: StructuralSubscript) -> Self {
        Self {
            field_number: Some(field_number),
            subscript: Some(subscript),
            ..Default::default()
        }
    }

    /// Unresolved elements for a structural [`StructuralFieldPath`].
    ///
    /// Field numbers above `i32::MAX` cannot name a protobuf field and are refused.
    pub fn from_structural(path: &StructuralFieldPath) -> Result<Vec<Self>, PathError> {
        path.steps()
            .iter()
            .map(|step| {
                let fnum = i32::try_from(step.field_number).map_err(|_| {
                    PathError::InvalidArgument(format!(
                        "invalid field_number {}",
                        step.field_number
                    ))
                })?;
                Ok(Self {
                    field_number: Some(fnum),
                    subscript: step.subscript.clone(),
                    byte_range: step.byte_range,
                    ..Default::default()
                })
            })
            .collect()
    }

    /// The structural path for `elements`: field numbers and subscripts, without the
    /// cross-check fields. Every element needs a positive `field_number`.
    pub fn to_structural(elements: &[Self]) -> Result<StructuralFieldPath, PathError> {
        let steps = elements
            .iter()
            .map(|e| {
                let n = e.field_number.ok_or_else(|| {
                    PathError::InvalidArgument("FieldPathElement.field_number must be set".into())
                })?;
                let field_number = u32::try_from(n).ok().filter(|n| *n > 0).ok_or_else(|| {
                    PathError::InvalidArgument(format!("invalid field_number {n}"))
                })?;
                Ok(StructuralPathStep {
                    field_number,
                    subscript: e.subscript.clone(),
                    byte_range: e.byte_range,
                })
            })
            .collect::<Result<Vec<_>, PathError>>()?;
        Ok(StructuralFieldPath::new(steps))
    }

    /// Convert a generated `protoarc.FieldPathElement`. Every field is carried over; an
    /// `index` above `usize::MAX` is refused (only possible where `usize` is 32 bits).
    ///
    /// `PathElement` has no place for unknown fields, so an element carrying any (an unknown
    /// `field_type` number, or an unknown field in the element, its `Wildcard` or its
    /// `IndexRange`) is refused with [`PathError::UnknownFields`] rather than dropped. The
    /// generated message keeps them, if a caller needs the bytes unchanged.
    pub fn from_proto(element: &proto::FieldPathElement) -> Result<Self, PathError> {
        use proto::field_path_element::Subscript as P;
        let field_number = element.field_number;
        let refuse_unknowns = |what: &str, unknowns: &buffa::UnknownFields| {
            if unknowns.is_empty() {
                Ok(())
            } else {
                Err(PathError::UnknownFields {
                    field_number,
                    message: what.to_string(),
                })
            }
        };
        refuse_unknowns("FieldPathElement", &element.__buffa_unknown_fields)?;
        match &element.subscript {
            Some(P::Wildcard(w)) => refuse_unknowns("Wildcard", &w.__buffa_unknown_fields)?,
            Some(P::Range(r)) => refuse_unknowns("IndexRange", &r.__buffa_unknown_fields)?,
            _ => {}
        }
        let subscript = match &element.subscript {
            None => None,
            Some(P::Index(i)) => Some(StructuralSubscript::Index(usize::try_from(*i).map_err(
                |_| PathError::InvalidArgument(format!("index {i} does not fit in usize")),
            )?)),
            Some(P::BoolKey(b)) => Some(StructuralSubscript::Key(StructuralMapKey::Bool(*b))),
            Some(P::IntKey(i)) => Some(StructuralSubscript::Key(StructuralMapKey::Int(*i))),
            Some(P::UintKey(u)) => Some(StructuralSubscript::Key(StructuralMapKey::Uint(*u))),
            Some(P::StringKey(k)) => Some(StructuralSubscript::Key(StructuralMapKey::String(
                k.clone(),
            ))),
            Some(P::Wildcard(_)) => Some(StructuralSubscript::Wildcard),
            Some(P::Range(r)) => Some(StructuralSubscript::Range(IndexRange {
                start: r.start,
                end: r.end,
                inclusive: r.inclusive,
            })),
        };
        if let Some(br) = element.byte_range.as_option() {
            refuse_unknowns("ByteRange", &br.__buffa_unknown_fields)?;
        }
        let byte_range = element.byte_range.as_option().map(|br| ByteRange {
            start: br.start,
            end: br.end,
        });
        Ok(Self {
            field_number: element.field_number,
            field_name: element.field_name.clone(),
            field_type: element.field_type,
            key_type: element.key_type,
            value_type: element.value_type,
            subscript,
            byte_range,
        })
    }

    /// The generated `protoarc.FieldPathElement` for this element. A structural map key with
    /// no `FieldPathElement` arm (none today; `MapKey` is non-exhaustive) is refused.
    pub fn to_proto(&self) -> Result<proto::FieldPathElement, PathError> {
        use proto::field_path_element::Subscript as P;
        let subscript = match &self.subscript {
            None => None,
            Some(StructuralSubscript::Index(i)) => Some(P::Index(*i as u64)),
            Some(StructuralSubscript::Key(StructuralMapKey::Bool(b))) => Some(P::BoolKey(*b)),
            Some(StructuralSubscript::Key(StructuralMapKey::Int(i))) => Some(P::IntKey(*i)),
            Some(StructuralSubscript::Key(StructuralMapKey::Uint(u))) => Some(P::UintKey(*u)),
            Some(StructuralSubscript::Key(StructuralMapKey::String(k))) => {
                Some(P::StringKey(k.clone()))
            }
            Some(StructuralSubscript::Key(other)) => {
                return Err(PathError::Unsupported(format!(
                    "map key {other:?} has no protoarc.FieldPathElement form"
                )));
            }
            Some(StructuralSubscript::Wildcard) => Some(P::Wildcard(Box::default())),
            Some(StructuralSubscript::Range(r)) => Some(P::Range(Box::new(proto::IndexRange {
                start: r.start,
                end: r.end,
                inclusive: r.inclusive,
                ..Default::default()
            }))),
        };
        let byte_range = match self.byte_range {
            None => buffa::MessageField::none(),
            Some(br) => buffa::MessageField::some(proto::ByteRange {
                start: br.start,
                end: br.end,
                ..Default::default()
            }),
        };
        Ok(proto::FieldPathElement {
            field_number: self.field_number,
            field_name: self.field_name.clone(),
            field_type: self.field_type,
            key_type: self.key_type,
            value_type: self.value_type,
            subscript,
            byte_range,
            ..Default::default()
        })
    }

    /// Elements for a generated `protoarc.FieldPath`. Unknown fields are refused as in
    /// [`PathElement::from_proto`].
    pub fn from_proto_path(path: &proto::FieldPath) -> Result<Vec<Self>, PathError> {
        if !path.__buffa_unknown_fields.is_empty() {
            return Err(PathError::UnknownFields {
                field_number: None,
                message: "FieldPath".to_string(),
            });
        }
        path.elements.iter().map(Self::from_proto).collect()
    }

    /// The generated `protoarc.FieldPath` for `elements`.
    pub fn to_proto_path(elements: &[Self]) -> Result<proto::FieldPath, PathError> {
        Ok(proto::FieldPath {
            elements: elements
                .iter()
                .map(Self::to_proto)
                .collect::<Result<Vec<_>, _>>()?,
            ..Default::default()
        })
    }
}

/// Parse the numbered text form that [`CanonicalFieldPath`]'s `Display` prints, and resolve it
/// against `pool`.
///
/// ```text
/// path      := schema step*            e.g. acme.Order#3[*]#1
/// step      := "#" field_number ( "[" subscript "]" )?
/// subscript := "*" | range | index | map_key
/// range     := int? ( ".." | "..=" ) int?     2..5, 2..=4, -10.., ..3, ..
/// index     := digits                          on a repeated field
/// map_key   := "true" | "false" | int | digits "u" | quoted string    on a map field
/// ```
///
/// A number in brackets is an index on a repeated field and a key on a map field with an
/// integer key. Resolution then applies [`resolve_field_path`]'s checks, so a wildcard or
/// range on a singular field is refused, and so is a range on a map. For dot-separated
/// field-name paths (such as `slots[3].key`), use [`parse_named_field_path`].
pub fn parse_field_path<'a>(
    pool: &'a DescriptorPool,
    text: &str,
) -> Result<(&'a MessageDescriptor, CanonicalFieldPath), PathError> {
    let bad = |why: &str| PathError::InvalidArgument(format!("path text {text:?}: {why}"));
    let (schema, mut rest) = match text.find('#') {
        Some(i) => (&text[..i], &text[i..]),
        None => (text, ""),
    };
    if schema.is_empty() {
        return Err(bad("missing schema name"));
    }
    let root = pool
        .message_by_name(schema)
        .ok_or_else(|| PathError::UnknownSchema(schema.to_string()))?;
    let mut cur = Some(root);
    let mut elements = Vec::new();
    while !rest.is_empty() {
        rest = rest.strip_prefix('#').ok_or_else(|| bad("expected '#'"))?;
        let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
        let field_number: i32 = rest[..digits]
            .parse()
            .map_err(|_| bad("expected a field number after '#'"))?;
        rest = &rest[digits..];
        let desc = cur
            .take()
            .ok_or_else(|| bad("a step follows a field that is not a message"))?;
        let fd = u32::try_from(field_number).ok().and_then(|n| desc.field(n));
        let mut subscript = None;
        let mut byte_range = None;
        if let Some(after) = rest.strip_prefix('[') {
            let close = closing_bracket(after).ok_or_else(|| bad("unclosed '['"))?;
            let token = &after[..close];
            rest = &after[close + 1..];
            if let Some(br_tok) = token.strip_prefix("bytes ") {
                byte_range = Some(parse_byte_range(br_tok).map_err(|why| bad(&why))?);
            } else {
                let key_kind = fd.and_then(|f| match f.kind() {
                    FieldKind::Map { key, .. } => Some(key),
                    _ => None,
                });
                subscript = Some(parse_subscript(token, key_kind).map_err(|why| bad(&why))?);
                if let Some(after2) = rest.strip_prefix('[') {
                    let close2 = closing_bracket(after2).ok_or_else(|| bad("unclosed '['"))?;
                    let tok2 = &after2[..close2];
                    let br_tok = tok2
                        .strip_prefix("bytes ")
                        .ok_or_else(|| bad("expected '[bytes start..end]' after subscript"))?;
                    rest = &after2[close2 + 1..];
                    byte_range = Some(parse_byte_range(br_tok).map_err(|why| bad(&why))?);
                }
            }
        }
        // Descend for the next step; resolution below reports a bad step precisely.
        if let Some(fd) = fd {
            cur = match (&subscript, fd.kind()) {
                (
                    Some(_),
                    FieldKind::Map {
                        value: SingularKind::Message(idx),
                        ..
                    },
                ) => Some(pool.message(idx)),
                (Some(_), FieldKind::List(SingularKind::Message(idx)))
                | (None, FieldKind::Singular(SingularKind::Message(idx))) => {
                    Some(pool.message(idx))
                }
                _ => None,
            };
        }
        elements.push(PathElement {
            field_number: Some(field_number),
            subscript,
            byte_range,
            ..Default::default()
        });
    }
    let steps = resolve_steps(pool, root, &elements, true)?;
    Ok((
        root,
        CanonicalFieldPath {
            schema_full_name: schema.to_string(),
            steps,
        },
    ))
}

/// Parse a dot-separated named field path (such as `"slots[3].key"`, `"shipping.city"`,
/// `"owners[\"alice\"].weight"`, `"items[*].sku"`, or `""` for the root message) against
/// `root` in `pool` and resolve it into a [`CanonicalFieldPath`].
///
/// Each segment matches protobuf field `name` first, falling back to `json_name`. Bracket
/// subscripts use the exact same syntax as [`parse_field_path`] (indices, wildcards, ranges,
/// and typed map keys) and pass through [`resolve_steps`] so named and numbered paths obey
/// identical validation rules and produce identical canonical steps.
pub fn parse_named_field_path(
    pool: &DescriptorPool,
    root: &MessageDescriptor,
    text: &str,
) -> Result<CanonicalFieldPath, PathError> {
    let bad = |why: &str| PathError::InvalidArgument(format!("named path {text:?}: {why}"));
    if text.is_empty() {
        return Ok(CanonicalFieldPath {
            schema_full_name: root.full_name().to_string(),
            steps: Vec::new(),
        });
    }

    let mut rest = text;
    let mut cur = Some(root);
    let mut elements = Vec::new();

    loop {
        let ident_len = rest
            .bytes()
            .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_')
            .count();
        if ident_len == 0 {
            return Err(bad("expected a field name"));
        }
        let ident = &rest[..ident_len];
        rest = &rest[ident_len..];

        let desc = cur
            .take()
            .ok_or_else(|| bad("a step follows a field that is not a message"))?;
        let fd = desc
            .field_by_name(ident)
            .or_else(|| desc.fields().iter().find(|f| f.json_name() == ident))
            .ok_or_else(|| {
                PathError::InvalidArgument(format!(
                    "named path {text:?}: message '{}' has no field '{ident}'",
                    desc.full_name()
                ))
            })?;

        let subscript = match rest.strip_prefix('[') {
            None => None,
            Some(after) => {
                let close = closing_bracket(after).ok_or_else(|| bad("unclosed '['"))?;
                let token = &after[..close];
                rest = &after[close + 1..];
                let key_kind = match fd.kind() {
                    FieldKind::Map { key, .. } => Some(key),
                    _ => None,
                };
                Some(parse_subscript(token, key_kind).map_err(|why| bad(&why))?)
            }
        };

        cur = match (&subscript, fd.kind()) {
            (
                Some(_),
                FieldKind::Map {
                    value: SingularKind::Message(idx),
                    ..
                },
            ) => Some(pool.message(idx)),
            (Some(_), FieldKind::List(SingularKind::Message(idx)))
            | (None, FieldKind::Singular(SingularKind::Message(idx))) => Some(pool.message(idx)),
            _ => None,
        };

        elements.push(PathElement {
            field_number: Some(i32::try_from(fd.number()).map_err(|_| {
                PathError::Descriptor(format!("field number {} overflows i32", fd.number()))
            })?),
            subscript,
            ..Default::default()
        });

        if rest.is_empty() {
            break;
        }
        rest = rest
            .strip_prefix('.')
            .ok_or_else(|| bad("expected '.' or end of path"))?;
        if rest.is_empty() {
            return Err(bad("trailing '.'"));
        }
    }

    let steps = resolve_steps(pool, root, &elements, true)?;
    Ok(CanonicalFieldPath {
        schema_full_name: root.full_name().to_string(),
        steps,
    })
}

/// Format a [`CanonicalFieldPath`] back into its canonical dot-separated named form
/// (e.g. `"slots[3].key"`, `"owners[\"alice\"].weight"`, or `""` for an empty root path).
///
/// Exact inverse of [`parse_named_field_path`]: passing the returned string back to
/// [`parse_named_field_path`] reproduces the identical [`CanonicalFieldPath`].
pub fn format_named_field_path(
    pool: &DescriptorPool,
    root: &MessageDescriptor,
    path: &CanonicalFieldPath,
) -> Result<String, PathError> {
    if !path.schema_full_name.is_empty() && path.schema_full_name != root.full_name() {
        return Err(PathError::InvalidArgument(format!(
            "path schema '{}' does not match descriptor '{}'",
            path.schema_full_name,
            root.full_name()
        )));
    }

    let mut out = String::new();
    let mut cur = Some(root);
    for (idx, step) in path.steps.iter().enumerate() {
        let desc = cur.take().ok_or_else(|| {
            PathError::InvalidArgument(format!(
                "step {idx} (field #{}) follows a field that is not a message",
                step.field_number
            ))
        })?;
        let fd = desc.field(step.field_number).ok_or_else(|| {
            PathError::InvalidArgument(format!(
                "message '{}' has no field #{}",
                desc.full_name(),
                step.field_number
            ))
        })?;
        if idx > 0 {
            out.push('.');
        }
        out.push_str(fd.name());
        if let Some(sub) = &step.subscript {
            let _ = fmt_canonical_subscript(sub, &mut out);
        }
        cur = match (&step.subscript, fd.kind()) {
            (
                Some(_),
                FieldKind::Map {
                    value: SingularKind::Message(midx),
                    ..
                },
            ) => Some(pool.message(midx)),
            (Some(_), FieldKind::List(SingularKind::Message(midx)))
            | (None, FieldKind::Singular(SingularKind::Message(midx))) => Some(pool.message(midx)),
            _ => None,
        };
    }
    Ok(out)
}

/// Index of the `]` closing a subscript, skipping a quoted string key.
fn closing_bracket(s: &str) -> Option<usize> {
    let mut in_str = false;
    let mut escaped = false;
    for (i, c) in s.char_indices() {
        match (in_str, escaped, c) {
            (true, true, _) => escaped = false,
            (true, false, '\\') => escaped = true,
            (true, false, '"') => in_str = false,
            (true, false, _) => {}
            (false, _, '"') => in_str = true,
            (false, _, ']') => return Some(i),
            (false, _, _) => {}
        }
    }
    None
}

/// One subscript token. `key_kind` is the map key kind when the field is a map.
fn parse_byte_range(token: &str) -> Result<ByteRange, String> {
    let token = token.trim();
    let Some(dots) = token.find("..") else {
        return Err(format!(
            "byte range {token:?} must have form 'start..end' or 'start..'"
        ));
    };
    let (lo, hi) = (&token[..dots], &token[dots + 2..]);
    let start = if lo.is_empty() {
        0u64
    } else {
        lo.parse::<u64>()
            .map_err(|_| format!("byte range start {lo:?} is not an unsigned integer"))?
    };
    let end = if hi.is_empty() {
        None
    } else {
        Some(
            hi.parse::<u64>()
                .map_err(|_| format!("byte range end {hi:?} is not an unsigned integer"))?,
        )
    };
    Ok(ByteRange::new(start, end))
}

fn parse_subscript(
    token: &str,
    key_kind: Option<ScalarType>,
) -> Result<StructuralSubscript, String> {
    if token == "*" {
        return Ok(StructuralSubscript::Wildcard);
    }
    // A quoted token is a string map key, and ".." inside it is part of the key.
    let quoted = token.starts_with('"');
    if let (false, Some(dots)) = (quoted, token.find("..")) {
        let (lo, hi) = (&token[..dots], &token[dots + 2..]);
        let (inclusive, hi) = match hi.strip_prefix('=') {
            Some(h) => (true, h),
            None => (false, hi),
        };
        let bound = |b: &str| -> Result<Option<i64>, String> {
            if b.is_empty() {
                Ok(None)
            } else {
                b.parse()
                    .map(Some)
                    .map_err(|_| format!("range bound {b:?} is not an integer"))
            }
        };
        return Ok(StructuralSubscript::Range(IndexRange {
            start: bound(lo)?,
            end: bound(hi)?,
            inclusive,
        }));
    }
    match key_kind {
        None => token
            .parse::<usize>()
            .map(StructuralSubscript::Index)
            .map_err(|_| format!("subscript {token:?} is not an index, a range or '*'")),
        Some(kind) => parse_map_key(token, kind).map(StructuralSubscript::Key),
    }
}

fn parse_map_key(token: &str, kind: ScalarType) -> Result<StructuralMapKey, String> {
    let not = |what: &str| format!("map key {token:?} is not {what}");
    match kind {
        ScalarType::Bool => match token {
            "true" => Ok(StructuralMapKey::Bool(true)),
            "false" => Ok(StructuralMapKey::Bool(false)),
            _ => Err(not("true or false")),
        },
        ScalarType::Int32
        | ScalarType::Sint32
        | ScalarType::Sfixed32
        | ScalarType::Int64
        | ScalarType::Sint64
        | ScalarType::Sfixed64 => token
            .parse()
            .map(StructuralMapKey::Int)
            .map_err(|_| not("an integer")),
        ScalarType::Uint32 | ScalarType::Fixed32 | ScalarType::Uint64 | ScalarType::Fixed64 => {
            token
                .strip_suffix('u')
                .unwrap_or(token)
                .parse()
                .map(StructuralMapKey::Uint)
                .map_err(|_| not("an unsigned integer"))
        }
        ScalarType::String => unquote(token).map(StructuralMapKey::String),
        other => Err(format!("map key kind {other:?} has no text form")),
    }
}

/// Reverse of Rust's `{:?}` for a string: a double-quoted string with `\\`, `\"`, `\'`,
/// `\n`, `\r`, `\t`, `\0` and `\u{...}` escapes.
fn unquote(token: &str) -> Result<String, String> {
    let inner = token
        .strip_prefix('"')
        .and_then(|t| t.strip_suffix('"'))
        .ok_or_else(|| format!("string key {token:?} is not quoted"))?;
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match chars.next() {
            Some('\\') => out.push('\\'),
            Some('"') => out.push('"'),
            Some('\'') => out.push('\''),
            Some('n') => out.push('\n'),
            Some('r') => out.push('\r'),
            Some('t') => out.push('\t'),
            Some('0') => out.push('\0'),
            Some('u') => {
                let rest: String = chars.by_ref().take_while(|c| *c != '}').collect();
                let hex = rest
                    .strip_prefix('{')
                    .ok_or_else(|| format!("bad \\u escape in {token:?}"))?;
                let ch = u32::from_str_radix(hex, 16)
                    .ok()
                    .and_then(char::from_u32)
                    .ok_or_else(|| format!("bad \\u escape in {token:?}"))?;
                out.push(ch);
            }
            _ => return Err(format!("bad escape in {token:?}")),
        }
    }
    Ok(out)
}

/// Resolve `elements` against the message `schema_full_name` in `pool`.
///
/// Returns the root descriptor and the typed canonical path. Every intermediate step must
/// descend into a message, a repeated or map step that is not last must carry a subscript,
/// and map keys are narrowed to the descriptor's key kind.
pub fn resolve_field_path<'a>(
    pool: &'a DescriptorPool,
    schema_full_name: &str,
    elements: &[PathElement],
    allow_empty_elements: bool,
) -> Result<(&'a MessageDescriptor, CanonicalFieldPath), PathError> {
    if schema_full_name.is_empty() {
        return Err(PathError::InvalidArgument(
            "schema full name must be non-empty".to_string(),
        ));
    }
    let root_desc = pool
        .message_by_name(schema_full_name)
        .ok_or_else(|| PathError::UnknownSchema(schema_full_name.to_string()))?;
    let steps = resolve_steps(pool, root_desc, elements, allow_empty_elements)?;
    Ok((
        root_desc,
        CanonicalFieldPath {
            schema_full_name: schema_full_name.to_string(),
            steps,
        },
    ))
}

/// Resolve `elements` starting at `root_desc` into canonical steps.
pub fn resolve_steps(
    pool: &DescriptorPool,
    root_desc: &MessageDescriptor,
    elements: &[PathElement],
    allow_empty_elements: bool,
) -> Result<Vec<CanonicalStep>, PathError> {
    if elements.is_empty() && !allow_empty_elements {
        return Err(PathError::InvalidArgument(
            "FieldPath requires at least one element".to_string(),
        ));
    }

    let mut cur_desc = root_desc;
    let mut steps = Vec::with_capacity(elements.len());
    for (idx, elem) in elements.iter().enumerate() {
        let fnum_i32 = elem.field_number.ok_or_else(|| {
            PathError::InvalidArgument("FieldPathElement.field_number must be set".to_string())
        })?;
        let fnum = u32::try_from(fnum_i32)
            .ok()
            .filter(|n| *n > 0)
            .ok_or_else(|| {
                PathError::InvalidArgument(format!("invalid field_number {fnum_i32}"))
            })?;
        let fd = cur_desc.field(fnum).ok_or_else(|| {
            PathError::InvalidArgument(format!(
                "field number {fnum} does not exist on '{}'",
                cur_desc.full_name()
            ))
        })?;
        let field_full_name = || format!("{}.{}", cur_desc.full_name(), fd.name());

        if let Some(name) = &elem.field_name
            && name != fd.name()
        {
            return Err(PathError::InvalidArgument(format!(
                "field_name mismatch on '{}'#{}: expected '{}', got '{name}'",
                cur_desc.full_name(),
                fnum,
                fd.name()
            )));
        }
        if let Some(ft) = &elem.field_type {
            let expected_i32 = field_kind_to_proto_type(fd.kind()).to_i32();
            if ft.to_i32() != expected_i32 {
                return Err(PathError::InvalidArgument(format!(
                    "field_type mismatch on '{}'#{}: expected {expected_i32}, got {}",
                    cur_desc.full_name(),
                    fnum,
                    ft.to_i32()
                )));
            }
        }

        let is_last = idx + 1 == elements.len();
        let canon_sub = match &elem.subscript {
            None => {
                if !is_last {
                    match fd.kind() {
                        FieldKind::List(_) | FieldKind::Map { .. } => {
                            return Err(PathError::InvalidArgument(format!(
                                "intermediate step '{}' must carry subscript for repeated/map field",
                                field_full_name()
                            )));
                        }
                        FieldKind::Singular(SingularKind::Message(next_idx)) => {
                            cur_desc = pool.message(next_idx);
                        }
                        FieldKind::Singular(_) => {
                            return Err(PathError::InvalidArgument(format!(
                                "cannot descend through non-message field '{}'",
                                field_full_name()
                            )));
                        }
                    }
                }
                None
            }
            Some(StructuralSubscript::Index(i)) => {
                let FieldKind::List(elem_kind) = fd.kind() else {
                    return Err(PathError::InvalidArgument(format!(
                        "index subscript requires repeated non-map field '{}'",
                        field_full_name()
                    )));
                };
                if !is_last {
                    cur_desc = descend_list_element(pool, &field_full_name(), elem_kind)?;
                }
                Some(CanonicalSubscript::Index(*i as u64))
            }
            Some(StructuralSubscript::Range(r)) => {
                let FieldKind::List(elem_kind) = fd.kind() else {
                    return Err(PathError::InvalidArgument(format!(
                        "range subscript requires repeated non-map field '{}'",
                        field_full_name()
                    )));
                };
                if !is_last {
                    cur_desc = descend_list_element(pool, &field_full_name(), elem_kind)?;
                }
                Some(CanonicalSubscript::Range(*r))
            }
            Some(StructuralSubscript::Wildcard) => match fd.kind() {
                FieldKind::Map { key, value } => {
                    check_map_types(elem, key, value)?;
                    if !is_last {
                        cur_desc = descend_map_value(pool, &field_full_name(), value)?;
                    }
                    Some(CanonicalSubscript::Wildcard)
                }
                FieldKind::List(elem_kind) => {
                    if !is_last {
                        cur_desc = descend_list_element(pool, &field_full_name(), elem_kind)?;
                    }
                    Some(CanonicalSubscript::Wildcard)
                }
                FieldKind::Singular(_) => {
                    return Err(PathError::InvalidArgument(format!(
                        "wildcard subscript requires a repeated or map field '{}'",
                        field_full_name()
                    )));
                }
            },
            Some(StructuralSubscript::Key(key)) => {
                let FieldKind::Map {
                    key: key_kind,
                    value: val_kind,
                } = fd.kind()
                else {
                    return Err(PathError::InvalidArgument(format!(
                        "map subscript requires map field '{}'",
                        field_full_name()
                    )));
                };
                check_map_types(elem, key_kind, val_kind)?;
                let map_key = CanonicalMapKey::from_structural(key, key_kind)?;
                if !is_last {
                    cur_desc = descend_map_value(pool, &field_full_name(), val_kind)?;
                }
                Some(CanonicalSubscript::MapKey(map_key))
            }
        };

        if elem.byte_range.is_some() {
            if !is_last {
                return Err(PathError::InvalidArgument(format!(
                    "byte_range is only allowed on the terminal step (found on '{}')",
                    field_full_name()
                )));
            }
            let value_is_bytes_or_string = matches!(
                (&canon_sub, fd.kind()),
                (
                    None,
                    FieldKind::Singular(SingularKind::Scalar(
                        ScalarType::Bytes | ScalarType::String,
                    )),
                ) | (
                    Some(_),
                    FieldKind::List(SingularKind::Scalar(ScalarType::Bytes | ScalarType::String)),
                ) | (
                    Some(_),
                    FieldKind::Map {
                        value: SingularKind::Scalar(ScalarType::Bytes | ScalarType::String),
                        ..
                    },
                )
            );
            if !value_is_bytes_or_string {
                return Err(PathError::InvalidArgument(format!(
                    "byte_range requires a bytes or string target on '{}'",
                    field_full_name()
                )));
            }
        }

        steps.push(CanonicalStep {
            field_number: fnum,
            subscript: canon_sub,
            byte_range: elem.byte_range,
        });
    }
    Ok(steps)
}

fn descend_list_element<'a>(
    pool: &'a DescriptorPool,
    field_full_name: &str,
    elem_kind: SingularKind,
) -> Result<&'a MessageDescriptor, PathError> {
    match elem_kind {
        SingularKind::Message(idx) => Ok(pool.message(idx)),
        _ => Err(PathError::InvalidArgument(format!(
            "cannot descend through repeated non-message field '{field_full_name}'"
        ))),
    }
}

fn descend_map_value<'a>(
    pool: &'a DescriptorPool,
    field_full_name: &str,
    val_kind: SingularKind,
) -> Result<&'a MessageDescriptor, PathError> {
    match val_kind {
        SingularKind::Message(idx) => Ok(pool.message(idx)),
        _ => Err(PathError::InvalidArgument(format!(
            "cannot descend through non-message map value on '{field_full_name}'"
        ))),
    }
}

/// Refuse `elem` when its `key_type` or `value_type` cross-check disagrees with the map.
fn check_map_types(
    elem: &PathElement,
    key_kind: ScalarType,
    val_kind: SingularKind,
) -> Result<(), PathError> {
    if let Some(kt) = &elem.key_type
        && kt.to_i32() != scalar_to_proto_type(key_kind).to_i32()
    {
        return Err(PathError::InvalidArgument(
            "FieldPathElement.key_type mismatch".into(),
        ));
    }
    if let Some(vt) = &elem.value_type
        && vt.to_i32() != singular_to_proto_type(val_kind).to_i32()
    {
        return Err(PathError::InvalidArgument(
            "FieldPathElement.value_type mismatch".into(),
        ));
    }
    Ok(())
}

impl CanonicalMapKey {
    /// The structural (`protoarc-rule`) key: signed kinds widen to `Int`, unsigned to `Uint`.
    pub fn to_structural(&self) -> StructuralMapKey {
        match &self.0 {
            MapKey::Bool(b) => StructuralMapKey::Bool(*b),
            MapKey::I32(v) => StructuralMapKey::Int(i64::from(*v)),
            MapKey::I64(v) => StructuralMapKey::Int(*v),
            MapKey::U32(v) => StructuralMapKey::Uint(u64::from(*v)),
            MapKey::U64(v) => StructuralMapKey::Uint(*v),
            MapKey::String(s) => StructuralMapKey::String(s.clone()),
        }
    }

    /// Narrow a structural key to the descriptor's key kind.
    pub fn from_structural(
        key: &StructuralMapKey,
        key_kind: ScalarType,
    ) -> Result<Self, PathError> {
        let typed = match (key, key_kind) {
            (StructuralMapKey::Bool(b), ScalarType::Bool) => MapKey::Bool(*b),
            (
                StructuralMapKey::Int(i),
                ScalarType::Int32 | ScalarType::Sint32 | ScalarType::Sfixed32,
            ) => {
                let n = i32::try_from(*i).map_err(|_| {
                    PathError::InvalidArgument(format!("i32 map key overflow: {i}"))
                })?;
                MapKey::I32(n)
            }
            (
                StructuralMapKey::Int(i),
                ScalarType::Int64 | ScalarType::Sint64 | ScalarType::Sfixed64,
            ) => MapKey::I64(*i),
            (StructuralMapKey::Uint(u), ScalarType::Uint32 | ScalarType::Fixed32) => {
                let n = u32::try_from(*u).map_err(|_| {
                    PathError::InvalidArgument(format!("u32 map key overflow: {u}"))
                })?;
                MapKey::U32(n)
            }
            (StructuralMapKey::Uint(u), ScalarType::Uint64 | ScalarType::Fixed64) => {
                MapKey::U64(*u)
            }
            (StructuralMapKey::String(s), ScalarType::String) => MapKey::String(s.clone()),
            _ => {
                return Err(PathError::InvalidArgument(format!(
                    "protoarc MapKey {key:?} incompatible with descriptor key kind {key_kind:?}"
                )));
            }
        };
        Ok(Self(typed))
    }
}

impl CanonicalStep {
    /// The structural (`protoarc-rule`) step. An index above `usize::MAX` is out of range.
    pub fn to_structural(&self) -> Result<StructuralPathStep, PathError> {
        let subscript = match &self.subscript {
            None => None,
            Some(CanonicalSubscript::Index(u)) => {
                let idx = usize::try_from(*u)
                    .map_err(|_| PathError::IndexOutOfRange { index: *u, len: 0 })?;
                Some(StructuralSubscript::Index(idx))
            }
            Some(CanonicalSubscript::MapKey(mk)) => {
                Some(StructuralSubscript::Key(mk.to_structural()))
            }
            Some(CanonicalSubscript::Wildcard) => Some(StructuralSubscript::Wildcard),
            Some(CanonicalSubscript::Range(r)) => Some(StructuralSubscript::Range(*r)),
        };
        Ok(StructuralPathStep {
            field_number: self.field_number,
            subscript,
            byte_range: self.byte_range,
        })
    }
}

impl CanonicalFieldPath {
    /// The structural (`protoarc-rule`) path used to address a `ProtoArc` tree. An empty
    /// path names the whole message and has no structural form, so it is refused.
    pub fn to_structural(&self) -> Result<StructuralFieldPath, PathError> {
        if self.steps.is_empty() {
            return Err(PathError::InvalidArgument("empty FieldPath".into()));
        }
        let steps = self
            .steps
            .iter()
            .map(CanonicalStep::to_structural)
            .collect::<Result<Vec<_>, _>>()?;
        Ok(StructuralFieldPath::new(steps))
    }
}

/// Classify whether two `CanonicalFieldPath`s overlap, including `oneof` siblings and
/// repeated-list index shifts when one operation removes an element.
pub fn classify_overlap(
    a: &CanonicalFieldPath,
    b: &CanonicalFieldPath,
    a_is_list_remove: bool,
    b_is_list_remove: bool,
    pool: &DescriptorPool,
) -> Result<OverlapKind, PathError> {
    a.require_exact()?;
    b.require_exact()?;
    if a.schema_full_name != b.schema_full_name {
        return Ok(OverlapKind::Disjoint);
    }
    let mut cur_desc = pool.message_by_name(&a.schema_full_name).ok_or_else(|| {
        PathError::Descriptor(format!(
            "unknown schema '{}' in classify_overlap",
            a.schema_full_name
        ))
    })?;

    let min_len = a.steps.len().min(b.steps.len());
    for i in 0..min_len {
        let sa = &a.steps[i];
        let sb = &b.steps[i];
        if sa.field_number != sb.field_number {
            let fa = cur_desc.field(sa.field_number).ok_or_else(|| {
                PathError::Descriptor(format!(
                    "unknown field #{} on '{}' in classify_overlap",
                    sa.field_number,
                    cur_desc.full_name()
                ))
            })?;
            let fb = cur_desc.field(sb.field_number).ok_or_else(|| {
                PathError::Descriptor(format!(
                    "unknown field #{} on '{}' in classify_overlap",
                    sb.field_number,
                    cur_desc.full_name()
                ))
            })?;
            if let (Some(oa), Some(ob)) = (fa.oneof_index(), fb.oneof_index())
                && !cur_desc.oneofs()[oa as usize].is_synthetic()
                && !cur_desc.oneofs()[ob as usize].is_synthetic()
                && oa == ob
            {
                return Ok(OverlapKind::OneofSibling);
            }
            return Ok(OverlapKind::Disjoint);
        }

        let fd = cur_desc.field(sa.field_number).ok_or_else(|| {
            PathError::Descriptor(format!(
                "unknown field #{} on '{}' in classify_overlap",
                sa.field_number,
                cur_desc.full_name()
            ))
        })?;
        match (&sa.subscript, &sb.subscript) {
            (None, None) => {}
            (None, Some(_)) | (Some(_), None) => {
                return Ok(OverlapKind::AncestorDescendant);
            }
            (Some(CanonicalSubscript::Index(ia)), Some(CanonicalSubscript::Index(ib))) => {
                if ia != ib {
                    let a_removes_this = a_is_list_remove && i + 1 == a.steps.len();
                    let b_removes_this = b_is_list_remove && i + 1 == b.steps.len();
                    if (a_removes_this && *ib >= *ia) || (b_removes_this && *ia >= *ib) {
                        return Ok(OverlapKind::ListIndexShift);
                    }
                    return Ok(OverlapKind::Disjoint);
                }
            }
            (Some(CanonicalSubscript::MapKey(ka)), Some(CanonicalSubscript::MapKey(kb))) => {
                if ka != kb {
                    return Ok(OverlapKind::Disjoint);
                }
            }
            (Some(CanonicalSubscript::Index(_)), Some(CanonicalSubscript::MapKey(_)))
            | (Some(CanonicalSubscript::MapKey(_)), Some(CanonicalSubscript::Index(_))) => {
                return Ok(OverlapKind::Disjoint);
            }
            // Overlap is classified between edits, which name exactly one target each.
            (Some(s @ (CanonicalSubscript::Wildcard | CanonicalSubscript::Range(_))), Some(_))
            | (Some(_), Some(s @ (CanonicalSubscript::Wildcard | CanonicalSubscript::Range(_)))) => {
                return Err(inexact(sa.field_number, s));
            }
        }

        if i + 1 < min_len {
            cur_desc = match fd.kind() {
                FieldKind::Map {
                    value: SingularKind::Message(idx),
                    ..
                }
                | FieldKind::List(SingularKind::Message(idx))
                | FieldKind::Singular(SingularKind::Message(idx)) => pool.message(idx),
                FieldKind::Map { .. } => {
                    return Err(PathError::Descriptor(format!(
                        "intermediate map value on '{}.{}' is not a message",
                        cur_desc.full_name(),
                        fd.name()
                    )));
                }
                _ => {
                    return Err(PathError::Descriptor(format!(
                        "intermediate field '{}.{}' is not a message",
                        cur_desc.full_name(),
                        fd.name()
                    )));
                }
            };
        }
    }

    if a.steps.len() == b.steps.len() {
        Ok(OverlapKind::Identical)
    } else {
        Ok(OverlapKind::AncestorDescendant)
    }
}

/// Returns `true` iff `ancestor` strictly covers `descendant` along a shared prefix.
pub fn path_covers_as_ancestor(
    ancestor: &CanonicalFieldPath,
    descendant: &CanonicalFieldPath,
) -> bool {
    if ancestor.schema_full_name != descendant.schema_full_name {
        return false;
    }
    let min_len = ancestor.steps.len().min(descendant.steps.len());
    for k in 0..min_len {
        if ancestor.steps[k].field_number != descendant.steps[k].field_number {
            return false;
        }
        if ancestor.steps[k].subscript.is_none() && descendant.steps[k].subscript.is_some() {
            return true;
        }
        if ancestor.steps[k].subscript.is_some() && descendant.steps[k].subscript.is_none() {
            return false;
        }
        if ancestor.steps[k].subscript != descendant.steps[k].subscript {
            return false;
        }
    }
    ancestor.steps.len() < descendant.steps.len()
}

pub fn is_terminal_list_index(path: &CanonicalFieldPath) -> bool {
    matches!(
        path.steps.last().and_then(|s| s.subscript.as_ref()),
        Some(CanonicalSubscript::Index(_))
    )
}

/// Return the terminal field descriptor and effective [`FieldKind`] (unwrapping `List` / `Map`
/// when the final step carries a subscript).
pub fn terminal_field_shape<'a>(
    pool: &'a DescriptorPool,
    root_desc: &'a MessageDescriptor,
    path: &CanonicalFieldPath,
) -> Result<(&'a FieldDescriptor, FieldKind), PathError> {
    let mut cur = root_desc;
    for (idx, step) in path.steps.iter().enumerate() {
        let fd = cur.field(step.field_number).ok_or_else(|| {
            PathError::InvalidArgument(format!("unknown field #{}", step.field_number))
        })?;
        let is_last = idx + 1 == path.steps.len();
        if is_last {
            return match (&step.subscript, fd.kind()) {
                (None, kind) => Ok((fd, kind)),
                // The element kind of a list; a range or wildcard names list elements too.
                (
                    Some(
                        CanonicalSubscript::Index(_)
                        | CanonicalSubscript::Range(_)
                        | CanonicalSubscript::Wildcard,
                    ),
                    FieldKind::List(elem),
                ) => Ok((fd, FieldKind::Singular(elem))),
                // The value kind of a map, for one key or every key.
                (
                    Some(CanonicalSubscript::MapKey(_) | CanonicalSubscript::Wildcard),
                    FieldKind::Map { value, .. },
                ) => Ok((fd, FieldKind::Singular(value))),
                (Some(CanonicalSubscript::MapKey(_)), _) => {
                    Err(PathError::InvalidArgument("expected map".into()))
                }
                _ => Err(PathError::InvalidArgument("expected repeated list".into())),
            };
        }
        cur = descend_message_descriptor(pool, fd, step.subscript.is_some())?;
    }
    Err(PathError::InvalidArgument(
        "empty FieldPath has no terminal field".to_string(),
    ))
}

fn descend_message_descriptor<'a>(
    pool: &'a DescriptorPool,
    fd: &FieldDescriptor,
    has_subscript: bool,
) -> Result<&'a MessageDescriptor, PathError> {
    match fd.kind() {
        FieldKind::Map { value, .. } => {
            if !has_subscript {
                return Err(PathError::InvalidArgument("map step missing key".into()));
            }
            match value {
                SingularKind::Message(idx) => Ok(pool.message(idx)),
                _ => Err(PathError::InvalidArgument(
                    "map value is not a message".into(),
                )),
            }
        }
        FieldKind::List(SingularKind::Message(idx))
        | FieldKind::Singular(SingularKind::Message(idx)) => Ok(pool.message(idx)),
        _ => Err(PathError::InvalidArgument(
            "intermediate field is not a message".into(),
        )),
    }
}

/// Resolve whether `fd` tracks explicit presence using `buffa-descriptor`'s edition-resolved
/// [`FieldPresence`].
pub fn field_supports_presence(fd: &FieldDescriptor) -> bool {
    fd.presence() != FieldPresence::Implicit
}

/// Exact-bit default check matching `protoarc_rule::Scalar::is_default` (so `-0.0` is non-default).
pub fn buffa_value_is_exact_default(val: &BuffaValue) -> bool {
    match val {
        BuffaValue::Bool(v) => !*v,
        BuffaValue::I32(v) => *v == 0,
        BuffaValue::I64(v) => *v == 0,
        BuffaValue::U32(v) => *v == 0,
        BuffaValue::U64(v) => *v == 0,
        BuffaValue::EnumNumber(v) => *v == 0,
        BuffaValue::F32(v) => v.to_bits() == 0,
        BuffaValue::F64(v) => v.to_bits() == 0,
        BuffaValue::String(s) => s.is_empty(),
        BuffaValue::Bytes(b) => b.is_empty(),
        BuffaValue::List(l) => l.is_empty(),
        BuffaValue::Map(m) => m.is_empty(),
        BuffaValue::Message(_) => false,
    }
}

/// Construct the default owned [`BuffaValue`] for a [`SingularKind`].
pub fn default_singular_value(pool: &Arc<DescriptorPool>, kind: SingularKind) -> BuffaValue {
    match kind {
        SingularKind::Scalar(ScalarType::Bool) => BuffaValue::Bool(false),
        SingularKind::Scalar(ScalarType::Int32 | ScalarType::Sint32 | ScalarType::Sfixed32) => {
            BuffaValue::I32(0)
        }
        SingularKind::Scalar(ScalarType::Int64 | ScalarType::Sint64 | ScalarType::Sfixed64) => {
            BuffaValue::I64(0)
        }
        SingularKind::Scalar(ScalarType::Uint32 | ScalarType::Fixed32) => BuffaValue::U32(0),
        SingularKind::Scalar(ScalarType::Uint64 | ScalarType::Fixed64) => BuffaValue::U64(0),
        SingularKind::Scalar(ScalarType::Float) => BuffaValue::F32(0.0),
        SingularKind::Scalar(ScalarType::Double) => BuffaValue::F64(0.0),
        SingularKind::Scalar(ScalarType::String) => BuffaValue::String(String::new()),
        SingularKind::Scalar(ScalarType::Bytes) => BuffaValue::Bytes(Vec::new()),
        SingularKind::Enum(_) => BuffaValue::EnumNumber(0),
        SingularKind::Message(idx) => {
            BuffaValue::Message(DynamicMessage::new(Arc::clone(pool), idx))
        }
    }
}

fn value_matches_singular(pool: &DescriptorPool, val: &BuffaValue, kind: SingularKind) -> bool {
    match (val, kind) {
        (BuffaValue::Bool(_), SingularKind::Scalar(ScalarType::Bool))
        | (
            BuffaValue::I32(_),
            SingularKind::Scalar(ScalarType::Int32 | ScalarType::Sint32 | ScalarType::Sfixed32),
        )
        | (
            BuffaValue::I64(_),
            SingularKind::Scalar(ScalarType::Int64 | ScalarType::Sint64 | ScalarType::Sfixed64),
        )
        | (BuffaValue::U32(_), SingularKind::Scalar(ScalarType::Uint32 | ScalarType::Fixed32))
        | (BuffaValue::U64(_), SingularKind::Scalar(ScalarType::Uint64 | ScalarType::Fixed64))
        | (BuffaValue::F32(_), SingularKind::Scalar(ScalarType::Float))
        | (BuffaValue::F64(_), SingularKind::Scalar(ScalarType::Double))
        | (BuffaValue::String(_), SingularKind::Scalar(ScalarType::String))
        | (BuffaValue::Bytes(_), SingularKind::Scalar(ScalarType::Bytes))
        | (BuffaValue::EnumNumber(_), SingularKind::Enum(_)) => true,
        (BuffaValue::Message(m), SingularKind::Message(idx)) => {
            m.message_descriptor().full_name() == pool.message(idx).full_name()
        }
        _ => false,
    }
}

fn map_key_matches_scalar(key: &MapKey, scalar: ScalarType) -> bool {
    matches!(
        (key, scalar),
        (MapKey::Bool(_), ScalarType::Bool)
            | (
                MapKey::I32(_),
                ScalarType::Int32 | ScalarType::Sint32 | ScalarType::Sfixed32
            )
            | (
                MapKey::I64(_),
                ScalarType::Int64 | ScalarType::Sint64 | ScalarType::Sfixed64
            )
            | (MapKey::U32(_), ScalarType::Uint32 | ScalarType::Fixed32)
            | (MapKey::U64(_), ScalarType::Uint64 | ScalarType::Fixed64)
            | (MapKey::String(_), ScalarType::String)
    )
}

fn value_matches_field(pool: &DescriptorPool, val: &BuffaValue, fd: &FieldDescriptor) -> bool {
    match (val, fd.kind()) {
        (BuffaValue::List(items), FieldKind::List(elem)) => items
            .iter()
            .all(|item| value_matches_singular(pool, item, elem)),
        (BuffaValue::Map(entries), FieldKind::Map { key, value }) => entries
            .iter()
            .all(|(k, v)| map_key_matches_scalar(k, key) && value_matches_singular(pool, v, value)),
        (v, FieldKind::Singular(sk)) => value_matches_singular(pool, v, sk),
        _ => false,
    }
}

/// Edition-aware `has_field` check for `DynamicMessage`, ensuring `IMPLICIT` Edition 2023
/// scalar/enum fields holding default values report `false` just like `proto3`, while
/// treating `-0.0` as non-default to match exact-bit `protoarc` semantics.
pub fn dynamic_has_field(msg: &DynamicMessage, fd: &FieldDescriptor) -> bool {
    let Some(v) = msg.field_by_number(fd.number()) else {
        return false;
    };
    match fd.kind() {
        FieldKind::List(_) => matches!(v, BuffaValue::List(items) if !items.is_empty()),
        FieldKind::Map { .. } => matches!(v, BuffaValue::Map(entries) if !entries.is_empty()),
        FieldKind::Singular(_) => {
            if field_supports_presence(fd) {
                true
            } else {
                !buffa_value_is_exact_default(v)
            }
        }
    }
}

/// Read value at `path` for a field read or projection. Returns `Ok(None)` if
/// an intermediate message is unset, a singular presence field is unset, an index is out
/// of range, or a map key is absent.
pub fn read_at_path(
    root: &DynamicMessage,
    path: &CanonicalFieldPath,
) -> Result<Option<BuffaValue>, PathError> {
    path.require_exact()?;
    if path.steps.is_empty() {
        return Ok(Some(BuffaValue::Message(root.clone())));
    }
    let mut cur_msg = root;
    for (idx, step) in path.steps.iter().enumerate() {
        let desc = cur_msg.message_descriptor();
        let fd = desc.field(step.field_number).ok_or_else(|| {
            PathError::InvalidArgument(format!("unknown field #{}", step.field_number))
        })?;
        let is_last = idx + 1 == path.steps.len();

        if is_last {
            return match &step.subscript {
                Some(s @ (CanonicalSubscript::Wildcard | CanonicalSubscript::Range(_))) => {
                    Err(inexact(step.field_number, s))
                }
                None => {
                    let is_container =
                        matches!(fd.kind(), FieldKind::List(_) | FieldKind::Map { .. });
                    if (field_supports_presence(fd) || is_container)
                        && !dynamic_has_field(cur_msg, fd)
                    {
                        Ok(None)
                    } else {
                        Ok(Some(cur_msg.get(fd).to_owned()))
                    }
                }
                Some(CanonicalSubscript::Index(i)) => {
                    let Ok(u_idx) = usize::try_from(*i) else {
                        return Ok(None);
                    };
                    let Some(BuffaValue::List(list)) = cur_msg.field_by_number(fd.number()) else {
                        return Ok(None);
                    };
                    Ok(list.get(u_idx).cloned())
                }
                Some(CanonicalSubscript::MapKey(k)) => {
                    let Some(BuffaValue::Map(map)) = cur_msg.field_by_number(fd.number()) else {
                        return Ok(None);
                    };
                    Ok(map.get(k.as_buffa()).cloned())
                }
            };
        }

        // Intermediate step: must resolve to a nested DynamicMessage.
        match &step.subscript {
            Some(s @ (CanonicalSubscript::Wildcard | CanonicalSubscript::Range(_))) => {
                return Err(inexact(step.field_number, s));
            }
            None => {
                if !cur_msg.has(fd) {
                    return Ok(None);
                }
                let Some(BuffaValue::Message(m)) = cur_msg.field_by_number(fd.number()) else {
                    return Ok(None);
                };
                cur_msg = m;
            }
            Some(CanonicalSubscript::Index(i)) => {
                let Ok(u_idx) = usize::try_from(*i) else {
                    return Ok(None);
                };
                let Some(BuffaValue::List(list)) = cur_msg.field_by_number(fd.number()) else {
                    return Ok(None);
                };
                let Some(BuffaValue::Message(m)) = list.get(u_idx) else {
                    return Ok(None);
                };
                cur_msg = m;
            }
            Some(CanonicalSubscript::MapKey(k)) => {
                let Some(BuffaValue::Map(map)) = cur_msg.field_by_number(fd.number()) else {
                    return Ok(None);
                };
                let Some(BuffaValue::Message(m)) = map.get(k.as_buffa()) else {
                    return Ok(None);
                };
                cur_msg = m;
            }
        }
    }
    Ok(None)
}

/// Read the current value (`self`) at `path` for a CEL expression bound to `self`.
pub fn read_for_expr(
    root: &DynamicMessage,
    path: &CanonicalFieldPath,
) -> Result<(BuffaValue, FieldKind), PathError> {
    path.require_exact()?;
    if path.steps.is_empty() {
        return Err(PathError::InvalidArgument(
            "expression FieldPath cannot be empty".into(),
        ));
    }
    let pool = Arc::clone(root.pool());
    let mut cur_msg = root;
    let mut owned_holder: Option<DynamicMessage>;
    for (idx, step) in path.steps.iter().enumerate() {
        let desc = cur_msg.message_descriptor();
        let fd = desc.field(step.field_number).ok_or_else(|| {
            PathError::InvalidArgument(format!("unknown field #{}", step.field_number))
        })?;
        let is_last = idx + 1 == path.steps.len();

        if is_last {
            return match (&step.subscript, fd.kind()) {
                (Some(s @ (CanonicalSubscript::Wildcard | CanonicalSubscript::Range(_))), _) => {
                    Err(inexact(step.field_number, s))
                }
                (None, kind) => Ok((cur_msg.get(fd).to_owned(), kind)),
                (Some(CanonicalSubscript::Index(i)), FieldKind::List(elem_kind)) => {
                    let list = match cur_msg.field_by_number(fd.number()) {
                        Some(BuffaValue::List(l)) => l.as_slice(),
                        None => &[],
                        _ => {
                            return Err(PathError::InvalidArgument(
                                "expected repeated list".into(),
                            ));
                        }
                    };
                    let u_idx = usize::try_from(*i).map_err(|_| PathError::IndexOutOfRange {
                        index: *i,
                        len: list.len(),
                    })?;
                    let elem = list.get(u_idx).cloned().ok_or(PathError::IndexOutOfRange {
                        index: *i,
                        len: list.len(),
                    })?;
                    Ok((elem, FieldKind::Singular(elem_kind)))
                }
                (Some(CanonicalSubscript::Index(_)), _) => {
                    Err(PathError::InvalidArgument("expected repeated list".into()))
                }
                (
                    Some(CanonicalSubscript::MapKey(k)),
                    FieldKind::Map {
                        value: val_kind, ..
                    },
                ) => {
                    let cur_val = match cur_msg.field_by_number(fd.number()) {
                        Some(BuffaValue::Map(m)) => m.get(k.as_buffa()).cloned(),
                        _ => None,
                    }
                    .unwrap_or_else(|| default_singular_value(&pool, val_kind));
                    Ok((cur_val, FieldKind::Singular(val_kind)))
                }
                (Some(CanonicalSubscript::MapKey(_)), _) => {
                    Err(PathError::InvalidArgument("expected map field".into()))
                }
            };
        }

        match (&step.subscript, fd.kind()) {
            (Some(s @ (CanonicalSubscript::Wildcard | CanonicalSubscript::Range(_))), _) => {
                return Err(inexact(step.field_number, s));
            }
            (None, FieldKind::Singular(SingularKind::Message(sub_idx))) => {
                if let Some(BuffaValue::Message(m)) = cur_msg.field_by_number(fd.number()) {
                    cur_msg = m;
                } else {
                    owned_holder = Some(DynamicMessage::new(Arc::clone(&pool), sub_idx));
                    cur_msg = owned_holder.as_ref().expect("just set");
                }
            }
            (None, _) => {
                return Err(PathError::InvalidArgument(
                    "intermediate field is not a message".into(),
                ));
            }
            (Some(CanonicalSubscript::Index(i)), FieldKind::List(_)) => {
                let list = match cur_msg.field_by_number(fd.number()) {
                    Some(BuffaValue::List(l)) => l.as_slice(),
                    None => &[],
                    _ => return Err(PathError::InvalidArgument("expected list".into())),
                };
                let u_idx = usize::try_from(*i).map_err(|_| PathError::IndexOutOfRange {
                    index: *i,
                    len: list.len(),
                })?;
                let elem = list.get(u_idx).ok_or(PathError::IndexOutOfRange {
                    index: *i,
                    len: list.len(),
                })?;
                let BuffaValue::Message(m) = elem else {
                    return Err(PathError::InvalidArgument(
                        "element is not a message".into(),
                    ));
                };
                cur_msg = m;
            }
            (Some(CanonicalSubscript::Index(_)), _) => {
                return Err(PathError::InvalidArgument("expected list".into()));
            }
            (
                Some(CanonicalSubscript::MapKey(k)),
                FieldKind::Map {
                    value: SingularKind::Message(sub_idx),
                    ..
                },
            ) => {
                let next = match cur_msg.field_by_number(fd.number()) {
                    Some(BuffaValue::Map(m)) => match m.get(k.as_buffa()) {
                        Some(BuffaValue::Message(sub)) => sub.clone(),
                        _ => DynamicMessage::new(Arc::clone(&pool), sub_idx),
                    },
                    _ => DynamicMessage::new(Arc::clone(&pool), sub_idx),
                };
                owned_holder = Some(next);
                cur_msg = owned_holder.as_ref().expect("just set");
            }
            (Some(CanonicalSubscript::MapKey(_)), FieldKind::Map { .. }) => {
                return Err(PathError::InvalidArgument(
                    "map value is not a message".into(),
                ));
            }
            (Some(CanonicalSubscript::MapKey(_)), _) => {
                return Err(PathError::InvalidArgument("expected map".into()));
            }
        }
    }
    Err(PathError::InvalidArgument("empty FieldPath".into()))
}

/// Write `val` at `path`, auto-vivifying intermediate singular messages (and clearing any
/// intermediate `oneof` sibling), and rejecting out-of-range repeated indices.
pub fn write_at_path(
    root: &mut DynamicMessage,
    path: &CanonicalFieldPath,
    val: BuffaValue,
) -> Result<(), PathError> {
    path.require_exact()?;
    if path.steps.is_empty() {
        return Err(PathError::InvalidArgument(
            "FieldPath cannot be empty".into(),
        ));
    }
    let pool = Arc::clone(root.pool());
    let root_desc = pool.message(root.message_index());
    let (term_fd, _term_kind) = terminal_field_shape(&pool, root_desc, path)?;
    let last_sub = &path
        .steps
        .last()
        .ok_or_else(|| PathError::InvalidArgument("FieldPath cannot be empty".into()))?
        .subscript;
    let omit_implicit_default = last_sub.is_none()
        && matches!(term_fd.kind(), FieldKind::Singular(_))
        && !field_supports_presence(term_fd)
        && buffa_value_is_exact_default(&val);
    write_steps(root, &path.steps, val, omit_implicit_default)
}

fn validate_absent_implicit_default_tail(
    pool: &DescriptorPool,
    start_desc: &MessageDescriptor,
    tail: &[CanonicalStep],
    val: &BuffaValue,
) -> Result<bool, PathError> {
    let mut cur = start_desc;
    let mut needs_vivification = false;
    for (idx, step) in tail.iter().enumerate() {
        let fd = cur.field(step.field_number).ok_or_else(|| {
            PathError::InvalidArgument(format!("unknown field #{}", step.field_number))
        })?;
        let is_last = idx + 1 == tail.len();
        if let Some(CanonicalSubscript::Index(i)) = &step.subscript {
            if !matches!(fd.kind(), FieldKind::List(_)) {
                return Err(PathError::InvalidArgument("expected repeated list".into()));
            }
            return Err(PathError::IndexOutOfRange { index: *i, len: 0 });
        }
        if is_last {
            if !value_matches_field(pool, val, fd) {
                return Err(PathError::InvalidArgument(format!(
                    "invalid value {val:?} for field '{}.{}'",
                    cur.full_name(),
                    fd.name()
                )));
            }
            return Ok(needs_vivification);
        }
        let is_real_oneof = fd
            .oneof_index()
            .is_some_and(|o| !cur.oneofs()[o as usize].is_synthetic());
        if matches!(step.subscript, Some(CanonicalSubscript::MapKey(_)))
            || (step.subscript.is_none() && is_real_oneof)
        {
            needs_vivification = true;
        }
        cur = descend_message_descriptor(pool, fd, step.subscript.is_some())?;
    }
    Ok(needs_vivification)
}

fn ensure_field_slot(
    msg: &mut DynamicMessage,
    field_number: u32,
) -> Result<&mut BuffaValue, PathError> {
    if msg.field_by_number(field_number).is_none() {
        let pool = Arc::clone(msg.pool());
        let fd = pool
            .message(msg.message_index())
            .field(field_number)
            .ok_or_else(|| PathError::InvalidArgument(format!("unknown field #{field_number}")))?;
        let init = match fd.kind() {
            FieldKind::Singular(SingularKind::Message(sub_idx)) => {
                BuffaValue::Message(DynamicMessage::new(Arc::clone(&pool), sub_idx))
            }
            FieldKind::List(_) => BuffaValue::List(Vec::new()),
            FieldKind::Map { .. } => BuffaValue::Map(MapValue::from_entries(Vec::new())),
            FieldKind::Singular(_) => {
                return Err(PathError::InvalidArgument(
                    "intermediate field is not a message".into(),
                ));
            }
        };
        msg.try_set(fd, init)
            .map_err(|e| PathError::InvalidArgument(e.to_string()))?;
    }
    Ok(msg
        .field_by_number_mut(field_number)
        .expect("field just initialized"))
}

fn write_steps(
    msg: &mut DynamicMessage,
    steps: &[CanonicalStep],
    val: BuffaValue,
    omit_implicit_default: bool,
) -> Result<(), PathError> {
    let pool = Arc::clone(msg.pool());
    let desc = pool.message(msg.message_index());
    let step = &steps[0];
    let fd = desc.field(step.field_number).ok_or_else(|| {
        PathError::InvalidArgument(format!("unknown field #{}", step.field_number))
    })?;

    if steps.len() == 1 {
        return match &step.subscript {
            Some(s @ (CanonicalSubscript::Wildcard | CanonicalSubscript::Range(_))) => {
                Err(inexact(step.field_number, s))
            }
            None => {
                let clear_implicit_default = matches!(fd.kind(), FieldKind::Singular(_))
                    && !field_supports_presence(fd)
                    && buffa_value_is_exact_default(&val);
                msg.try_set(fd, val)
                    .map_err(|e| PathError::InvalidArgument(e.to_string()))?;
                if clear_implicit_default {
                    msg.clear(fd);
                }
                Ok(())
            }
            Some(CanonicalSubscript::Index(i)) => {
                if !matches!(fd.kind(), FieldKind::List(_)) {
                    return Err(PathError::InvalidArgument("expected repeated list".into()));
                }
                let BuffaValue::List(list) = ensure_field_slot(msg, fd.number())? else {
                    return Err(PathError::InvalidArgument("expected repeated list".into()));
                };
                let u_idx = usize::try_from(*i).map_err(|_| PathError::IndexOutOfRange {
                    index: *i,
                    len: list.len(),
                })?;
                if u_idx >= list.len() {
                    return Err(PathError::IndexOutOfRange {
                        index: *i,
                        len: list.len(),
                    });
                }
                list[u_idx] = val;
                Ok(())
            }
            Some(CanonicalSubscript::MapKey(k)) => {
                if !matches!(fd.kind(), FieldKind::Map { .. }) {
                    return Err(PathError::InvalidArgument("expected map field".into()));
                }
                let BuffaValue::Map(map) = ensure_field_slot(msg, fd.number())? else {
                    return Err(PathError::InvalidArgument("expected map field".into()));
                };
                map.insert(k.as_buffa().clone(), val);
                Ok(())
            }
        };
    }

    match &step.subscript {
        Some(s @ (CanonicalSubscript::Wildcard | CanonicalSubscript::Range(_))) => {
            Err(inexact(step.field_number, s))
        }
        None => {
            if omit_implicit_default && !msg.has(fd) {
                let next_desc = descend_message_descriptor(&pool, fd, false)?;
                let tail_needs_vivification =
                    validate_absent_implicit_default_tail(&pool, next_desc, &steps[1..], &val)?;
                let this_is_real_oneof = fd
                    .oneof_index()
                    .is_some_and(|o| !desc.oneofs()[o as usize].is_synthetic());
                if !this_is_real_oneof && !tail_needs_vivification {
                    return Ok(());
                }
            }
            let BuffaValue::Message(sub_msg) = ensure_field_slot(msg, fd.number())? else {
                return Err(PathError::InvalidArgument(
                    "intermediate field is not a message".into(),
                ));
            };
            write_steps(sub_msg, &steps[1..], val, omit_implicit_default)
        }
        Some(CanonicalSubscript::Index(i)) => {
            if !matches!(fd.kind(), FieldKind::List(_)) {
                return Err(PathError::InvalidArgument("expected repeated list".into()));
            }
            let BuffaValue::List(list) = ensure_field_slot(msg, fd.number())? else {
                return Err(PathError::InvalidArgument("expected repeated list".into()));
            };
            let u_idx = usize::try_from(*i).map_err(|_| PathError::IndexOutOfRange {
                index: *i,
                len: list.len(),
            })?;
            let Some(item) = list.get_mut(u_idx) else {
                return Err(PathError::IndexOutOfRange {
                    index: *i,
                    len: list.len(),
                });
            };
            let BuffaValue::Message(sub_msg) = item else {
                return Err(PathError::InvalidArgument(
                    "repeated element is not a message".into(),
                ));
            };
            write_steps(sub_msg, &steps[1..], val, omit_implicit_default)
        }
        Some(CanonicalSubscript::MapKey(k)) => {
            let FieldKind::Map {
                value: SingularKind::Message(sub_idx),
                ..
            } = fd.kind()
            else {
                return Err(PathError::InvalidArgument(
                    "map value is not a message".into(),
                ));
            };
            let BuffaValue::Map(map) = ensure_field_slot(msg, fd.number())? else {
                return Err(PathError::InvalidArgument("expected map".into()));
            };
            let mut vec = std::mem::take(map).into_entries();
            let pos = if let Some(pos) = vec.iter().position(|(ek, _)| ek == k.as_buffa()) {
                pos
            } else {
                vec.push((
                    k.as_buffa().clone(),
                    BuffaValue::Message(DynamicMessage::new(Arc::clone(&pool), sub_idx)),
                ));
                vec.len() - 1
            };
            let res = match &mut vec[pos].1 {
                BuffaValue::Message(sub_msg) => {
                    write_steps(sub_msg, &steps[1..], val, omit_implicit_default)
                }
                _ => Err(PathError::InvalidArgument(
                    "map value is not a message".into(),
                )),
            };
            *map = MapValue::from_entries(vec);
            res
        }
    }
}

/// Remove/clear at `path`, rejecting out-of-range repeated indices.
pub fn remove_at_path(
    root: &mut DynamicMessage,
    path: &CanonicalFieldPath,
) -> Result<(), PathError> {
    path.require_exact()?;
    if path.steps.is_empty() {
        return Err(PathError::InvalidArgument(
            "FieldPath cannot be empty".into(),
        ));
    }
    remove_steps(root, &path.steps)
}

fn remove_steps(msg: &mut DynamicMessage, steps: &[CanonicalStep]) -> Result<(), PathError> {
    let pool = Arc::clone(msg.pool());
    let desc = pool.message(msg.message_index());
    let step = &steps[0];
    let fd = desc.field(step.field_number).ok_or_else(|| {
        PathError::InvalidArgument(format!("unknown field #{}", step.field_number))
    })?;

    if steps.len() == 1 {
        return match &step.subscript {
            Some(s @ (CanonicalSubscript::Wildcard | CanonicalSubscript::Range(_))) => {
                Err(inexact(step.field_number, s))
            }
            None => {
                if fd.oneof_index().is_some() && !msg.has(fd) {
                    return Ok(());
                }
                msg.clear(fd);
                Ok(())
            }
            Some(CanonicalSubscript::Index(i)) => {
                let len = match msg.field_by_number(fd.number()) {
                    Some(BuffaValue::List(l)) => l.len(),
                    _ => 0,
                };
                let u_idx = usize::try_from(*i)
                    .map_err(|_| PathError::IndexOutOfRange { index: *i, len })?;
                if u_idx >= len {
                    return Err(PathError::IndexOutOfRange { index: *i, len });
                }
                if let Some(BuffaValue::List(list)) = msg.field_by_number_mut(fd.number()) {
                    list.remove(u_idx);
                }
                Ok(())
            }
            Some(CanonicalSubscript::MapKey(k)) => {
                if !msg.has(fd) {
                    return Ok(());
                }
                if let Some(BuffaValue::Map(map)) = msg.field_by_number_mut(fd.number()) {
                    let mut vec = std::mem::take(map).into_entries();
                    vec.retain(|(ek, _)| ek != k.as_buffa());
                    *map = MapValue::from_entries(vec);
                }
                Ok(())
            }
        };
    }

    if !msg.has(fd) {
        if let Some(CanonicalSubscript::Index(i)) = &step.subscript {
            return Err(PathError::IndexOutOfRange { index: *i, len: 0 });
        }
        return Ok(());
    }

    match &step.subscript {
        Some(s @ (CanonicalSubscript::Wildcard | CanonicalSubscript::Range(_))) => {
            Err(inexact(step.field_number, s))
        }
        None => {
            if let Some(BuffaValue::Message(sub)) = msg.field_by_number_mut(fd.number()) {
                remove_steps(sub, &steps[1..])?;
            }
            Ok(())
        }
        Some(CanonicalSubscript::Index(i)) => {
            let len = match msg.field_by_number(fd.number()) {
                Some(BuffaValue::List(l)) => l.len(),
                _ => 0,
            };
            let u_idx =
                usize::try_from(*i).map_err(|_| PathError::IndexOutOfRange { index: *i, len })?;
            if u_idx >= len {
                return Err(PathError::IndexOutOfRange { index: *i, len });
            }
            if let Some(BuffaValue::List(list)) = msg.field_by_number_mut(fd.number())
                && let BuffaValue::Message(sub) = &mut list[u_idx]
            {
                remove_steps(sub, &steps[1..])?;
            }
            Ok(())
        }
        Some(CanonicalSubscript::MapKey(k)) => {
            if let Some(BuffaValue::Map(map)) = msg.field_by_number_mut(fd.number()) {
                let mut vec = std::mem::take(map).into_entries();
                let res = if let Some((_, BuffaValue::Message(sub))) =
                    vec.iter_mut().find(|(ek, _)| ek == k.as_buffa())
                {
                    remove_steps(sub, &steps[1..])
                } else {
                    Ok(())
                };
                *map = MapValue::from_entries(vec);
                res?;
            }
            Ok(())
        }
    }
}

/// Project `root` to the union of `paths` (a field mask), preserving original
/// repeated-element indices via default placeholders for `0..max_selected_index`.
pub fn project_message(
    root: &DynamicMessage,
    paths: &[CanonicalFieldPath],
) -> Result<Option<DynamicMessage>, PathError> {
    for p in paths {
        p.require_exact()?;
    }
    let schema_name = root.message_descriptor().full_name();
    let matching: Vec<&CanonicalFieldPath> = paths
        .iter()
        .filter(|p| p.schema_full_name == schema_name)
        .collect();
    if matching.is_empty() {
        return Ok(None);
    }
    if matching.iter().any(|p| p.steps.is_empty()) {
        return Ok(Some(root.clone()));
    }

    let step_slices: Vec<&[CanonicalStep]> = matching.iter().map(|p| p.steps.as_slice()).collect();
    let mut out = DynamicMessage::new(Arc::clone(root.pool()), root.message_index());
    let any_copied = project_steps(root, &mut out, &step_slices)?;
    if any_copied { Ok(Some(out)) } else { Ok(None) }
}

fn project_steps(
    src: &DynamicMessage,
    dst: &mut DynamicMessage,
    paths: &[&[CanonicalStep]],
) -> Result<bool, PathError> {
    let pool = Arc::clone(src.pool());
    let desc = pool.message(src.message_index());
    let mut by_field: BTreeMap<u32, Vec<&[CanonicalStep]>> = BTreeMap::new();
    for p in paths {
        if !p.is_empty() {
            by_field.entry(p[0].field_number).or_default().push(p);
        }
    }

    let mut copied_any = false;
    for (fnum, group) in by_field {
        let fd = desc.field(fnum).ok_or_else(|| {
            PathError::InvalidArgument(format!(
                "unknown field #{fnum} on '{}' during projection",
                desc.full_name()
            ))
        })?;
        if !dynamic_has_field(src, fd) {
            continue;
        }
        // If any path ends at this field without subscript, copy the whole field.
        if group
            .iter()
            .any(|p| p.len() == 1 && p[0].subscript.is_none())
        {
            let val = src.get(fd).to_owned();
            dst.try_set(fd, val)
                .map_err(|e| PathError::InvalidArgument(e.to_string()))?;
            copied_any = true;
            continue;
        }

        match fd.kind() {
            FieldKind::List(elem_kind) => {
                let Some(BuffaValue::List(src_list)) = src.field_by_number(fd.number()) else {
                    continue;
                };
                let mut by_idx: BTreeMap<usize, Vec<&[CanonicalStep]>> = BTreeMap::new();
                for p in &group {
                    if let Some(CanonicalSubscript::Index(i)) = p[0].subscript
                        && let Ok(u_idx) = usize::try_from(i)
                        && u_idx < src_list.len()
                    {
                        by_idx.entry(u_idx).or_default().push(&p[1..]);
                    }
                }
                if by_idx.is_empty() {
                    continue;
                }
                let mut projected_elems: BTreeMap<usize, BuffaValue> = BTreeMap::new();
                for (i, sub_paths) in by_idx {
                    let item = &src_list[i];
                    if sub_paths.iter().any(|sp| sp.is_empty()) {
                        projected_elems.insert(i, item.clone());
                    } else if let BuffaValue::Message(sub_src) = item {
                        let mut sub_dst =
                            DynamicMessage::new(Arc::clone(&pool), sub_src.message_index());
                        if project_steps(sub_src, &mut sub_dst, &sub_paths)? {
                            projected_elems.insert(i, BuffaValue::Message(sub_dst));
                        }
                    } else {
                        projected_elems.insert(i, item.clone());
                    }
                }
                if projected_elems.is_empty() {
                    continue;
                }
                let max_idx = *projected_elems.keys().next_back().expect("non-empty");
                let mut out_list = Vec::with_capacity(max_idx + 1);
                for i in 0..=max_idx {
                    out_list.push(
                        projected_elems
                            .remove(&i)
                            .unwrap_or_else(|| default_singular_value(&pool, elem_kind)),
                    );
                }
                dst.try_set(fd, BuffaValue::List(out_list))
                    .map_err(|e| PathError::InvalidArgument(e.to_string()))?;
                copied_any = true;
            }
            FieldKind::Map { .. } => {
                let Some(BuffaValue::Map(src_map)) = src.field_by_number(fd.number()) else {
                    continue;
                };
                let mut by_key: BTreeMap<CanonicalMapKey, Vec<&[CanonicalStep]>> = BTreeMap::new();
                for p in &group {
                    if let Some(CanonicalSubscript::MapKey(k)) = &p[0].subscript
                        && src_map.get(k.as_buffa()).is_some()
                    {
                        by_key.entry(k.clone()).or_default().push(&p[1..]);
                    }
                }
                if by_key.is_empty() {
                    continue;
                }
                let mut out_entries = Vec::new();
                for (k, sub_paths) in by_key {
                    let Some(v) = src_map.get(k.as_buffa()) else {
                        continue;
                    };
                    if sub_paths.iter().any(|sp| sp.is_empty()) {
                        out_entries.push((k.0, v.clone()));
                    } else if let BuffaValue::Message(sub_src) = v {
                        let mut sub_dst =
                            DynamicMessage::new(Arc::clone(&pool), sub_src.message_index());
                        if project_steps(sub_src, &mut sub_dst, &sub_paths)? {
                            out_entries.push((k.0, BuffaValue::Message(sub_dst)));
                        }
                    } else {
                        out_entries.push((k.0, v.clone()));
                    }
                }
                if !out_entries.is_empty() {
                    dst.try_set(fd, BuffaValue::Map(MapValue::from_entries(out_entries)))
                        .map_err(|e| PathError::InvalidArgument(e.to_string()))?;
                    copied_any = true;
                }
            }
            FieldKind::Singular(SingularKind::Message(sub_idx)) => {
                let Some(BuffaValue::Message(sub_src)) = src.field_by_number(fd.number()) else {
                    continue;
                };
                let sub_paths: Vec<&[CanonicalStep]> = group.iter().map(|p| &p[1..]).collect();
                let mut sub_dst = DynamicMessage::new(Arc::clone(&pool), sub_idx);
                if project_steps(sub_src, &mut sub_dst, &sub_paths)? {
                    dst.try_set(fd, BuffaValue::Message(sub_dst))
                        .map_err(|e| PathError::InvalidArgument(e.to_string()))?;
                    copied_any = true;
                }
            }
            FieldKind::Singular(_) => {}
        }
    }
    Ok(copied_any)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn schema_digest_index_shadowing_removal_uniqueness_and_sync_from() {
        let mut empty = SchemaDigestIndex::new();
        assert!(empty.is_empty());
        assert_eq!(empty.len(), 0);
        assert!(empty.shared_map().is_none());

        let shared_a = Bytes::from_static(b"shared-a-bytes");
        let shared_b = Bytes::from_static(b"shared-b-bytes");
        let mut shared_map: HashMap<Box<str>, Bytes> = HashMap::new();
        shared_map.insert("pkg.A".into(), shared_a.clone());
        shared_map.insert("pkg.B".into(), shared_b.clone());
        let shared = Arc::new(shared_map);

        let mut idx = SchemaDigestIndex::from_shared(Arc::clone(&shared));
        assert!(!idx.is_empty());
        assert_eq!(idx.len(), 2);
        assert!(Arc::ptr_eq(idx.shared_map().unwrap(), &shared));
        assert_eq!(idx.get("pkg.A"), Some(b"shared-a-bytes".as_slice()));
        assert_eq!(idx.get_bytes("pkg.A").unwrap().as_ptr(), shared_a.as_ptr());

        // Shadow shared key "pkg.A" with distinct bytes -> no duplicate key or length inflation.
        let override_a = Bytes::from_static(b"override-a-bytes");
        idx.insert("pkg.A", override_a.clone());
        assert_eq!(idx.len(), 2);
        assert!(idx.contains_key("pkg.A"));
        assert_eq!(idx.get("pkg.A"), Some(b"override-a-bytes".as_slice()));

        // Insert a non-shared key "pkg.C" -> len becomes 3.
        let extra_c = Bytes::from_static(b"extra-c-bytes");
        idx.insert("pkg.C", extra_c.clone());
        assert_eq!(idx.len(), 3);
        assert!(idx.contains_key("pkg.C"));

        let mut seen_keys = HashSet::new();
        let mut iter_map = HashMap::new();
        for (k, v) in idx.iter() {
            assert!(seen_keys.insert(k.to_string()), "duplicate iter() key {k}");
            iter_map.insert(k.to_string(), v.to_vec());
        }
        assert_eq!(iter_map.len(), 3);
        assert_eq!(iter_map["pkg.A"], b"override-a-bytes");
        assert_eq!(iter_map["pkg.B"], b"shared-b-bytes");
        assert_eq!(iter_map["pkg.C"], b"extra-c-bytes");

        let mut seen_byte_keys = HashSet::new();
        let mut iter_bytes_map = HashMap::new();
        for (k, v) in idx.iter_bytes() {
            assert!(
                seen_byte_keys.insert(k.to_string()),
                "duplicate iter_bytes() key {k}"
            );
            iter_bytes_map.insert(k.to_string(), v.clone());
        }
        assert_eq!(iter_bytes_map.len(), 3);
        assert_eq!(iter_bytes_map["pkg.A"], override_a);
        assert_eq!(iter_bytes_map["pkg.B"].as_ptr(), shared_b.as_ptr());
        assert_eq!(iter_bytes_map["pkg.C"].as_ptr(), extra_c.as_ptr());

        // Re-inserting bytes identical to `shared` removes the override and restores shared ptr.
        idx.insert("pkg.A", Bytes::from_static(b"shared-a-bytes"));
        assert_eq!(idx.len(), 3);
        assert_eq!(idx.get_bytes("pkg.A").unwrap().as_ptr(), shared_a.as_ptr());
        assert!(idx.overrides.len() == 1 && idx.overrides.contains_key("pkg.C"));

        // Re-shadow "pkg.A", keep local-only "pkg.LocalOnly", then sync_from(other):
        // - `other` wins on "pkg.A" (shared) and "pkg.D" (other override)
        // - "pkg.B" is dropped because `other`'s shared map no longer has it
        // - "pkg.LocalOnly" survives because `other` does not contain it
        idx.insert("pkg.A", Bytes::from_static(b"local-shadow-a"));
        idx.insert("pkg.LocalOnly", Bytes::from_static(b"local-only"));
        idx.overrides.remove("pkg.C");

        let mut other_shared_map: HashMap<Box<str>, Bytes> = HashMap::new();
        let other_a = Bytes::from_static(b"other-shared-a");
        other_shared_map.insert("pkg.A".into(), other_a.clone());
        let mut other = SchemaDigestIndex::from_shared(Arc::new(other_shared_map));
        other.insert("pkg.D", Bytes::from_static(b"other-override-d"));

        idx.sync_from(&other);
        assert_eq!(idx.len(), 3);
        assert_eq!(idx.get("pkg.A"), Some(b"other-shared-a".as_slice()));
        assert_eq!(idx.get_bytes("pkg.A").unwrap().as_ptr(), other_a.as_ptr());
        assert!(!idx.contains_key("pkg.B"));
        assert_eq!(idx.get("pkg.D"), Some(b"other-override-d".as_slice()));
        assert_eq!(idx.get("pkg.LocalOnly"), Some(b"local-only".as_slice()));

        // Empty-overrides fast path in sync_from.
        empty.sync_from(&other);
        assert_eq!(empty.len(), 2);
        assert_eq!(empty.get("pkg.A"), Some(b"other-shared-a".as_slice()));
        assert_eq!(empty.get("pkg.D"), Some(b"other-override-d".as_slice()));
    }
}
