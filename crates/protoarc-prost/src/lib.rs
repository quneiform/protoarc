//! `protoarc-prost` — Naive `prost-reflect` (`DynamicMessage`) backend implementing
//! [`ProtoTree`], [`RootedTree`], [`NodeView`], and [`WireCodec`].
//!
//! Kept in an isolated workspace crate so `protoarc-rule`, `protoarc-tree`, `protoarc-wire`,
//! and the root `protoarc` facade remain zero-`prost`.

use std::borrow::Cow;
use std::collections::HashMap;

use prost::Message as _;
use prost::encoding::WireType as ProstWireType;
use prost_reflect::{
    DynamicMessage, FieldDescriptor, Kind, MapKey as ProstMapKey, MessageDescriptor,
    ReflectMessage, Value as ProstValue,
};
use thiserror::Error;

use protoarc_rule::{
    FieldPath, FieldVisitor, HasherAlg, MapEntryVisitor, MapKey, MapKeyRef, MapView, NodeKind,
    NodeView, PathStep, RedactionMode, RepeatedView, RuleError, Scalar, Subscript, SubscriptKind,
    TreeHash, UnknownVisitor, ValueVisitor, WireType, hash_node_dyn,
};
use protoarc_tree::{
    EditOp, FieldDiff, FieldValue, NodeRef, ProtoTree, RootedTree, TreeDesc, ValueView, WireCodec,
    provisional_chunk_config,
};

/// Errors returned by [`ProstTree`] operations.
#[non_exhaustive]
#[derive(Debug, Error)]
pub enum ProstBackendError {
    #[error("empty field path")]
    EmptyPath,
    #[error("field {field_number} not found in descriptor {message}")]
    UnknownField { message: String, field_number: u32 },
    #[error("field {field_number} is not a message")]
    NotAMessage { field_number: u32 },
    #[error("field {field_number} is not a repeated field")]
    NotRepeated { field_number: u32 },
    #[error("field {field_number} is not a map field")]
    NotAMap { field_number: u32 },
    #[error("repeated index {index} out of bounds (len {len})")]
    IndexOutOfBounds { index: usize, len: usize },
    #[error("cold references are unsupported by naive ProstTree backend")]
    UnsupportedColdRef,
    #[error("type mismatch for field {field_number}: {detail}")]
    TypeMismatch { field_number: u32, detail: String },
    #[error("prost decode error: {0}")]
    Decode(#[from] prost::DecodeError),
    #[error("prost set field error: {0}")]
    SetField(String),
    #[error("tree-hash rule error: {0}")]
    Rule(#[from] RuleError),
    /// A wildcard or range subscript in a path given to `get` or `fork`, which resolve exactly
    /// one target per path.
    #[error(
        "field {field_number}: a {kind} subscript names a set of positions; this operation needs exactly one"
    )]
    InexactSubscript {
        field_number: u32,
        kind: SubscriptKind,
    },
}

fn require_exact(path: &FieldPath) -> Result<(), ProstBackendError> {
    match path.first_inexact() {
        None => Ok(()),
        Some((field_number, kind)) => {
            Err(ProstBackendError::InexactSubscript { field_number, kind })
        }
    }
}

/// Naive `prost_reflect::DynamicMessage` backend implementing [`ProtoTree`], [`RootedTree`],
/// [`NodeView`], and [`WireCodec`].
#[derive(Debug, Clone, PartialEq)]
pub struct ProstTree {
    msg: DynamicMessage,
    /// The hash algorithm and chunk configuration roots are computed with (the list
    /// collection threshold and chunk size are format constants; core/E5.0.2).
    tree: TreeDesc,
}

/// The descriptor the schema-only [`WireCodec`] decode uses: SHA-256 with the provisional
/// chunk configuration, as `ProtoArc`'s `WireCodec` decode builds its nodes with.
fn wire_codec_tree_desc() -> TreeDesc {
    TreeDesc::sha256(RedactionMode::None, provisional_chunk_config())
}

impl ProstTree {
    /// An empty message of `desc`, hashed under `tree`.
    pub fn new(desc: MessageDescriptor, tree: TreeDesc) -> Self {
        Self {
            msg: DynamicMessage::new(desc),
            tree,
        }
    }

    /// `msg`, hashed under `tree`.
    pub fn from_dynamic(msg: DynamicMessage, tree: TreeDesc) -> Self {
        Self { msg, tree }
    }

    /// The descriptor this tree's roots are computed under.
    pub fn tree_desc(&self) -> TreeDesc {
        self.tree
    }

    /// This tree, hashed under `tree` instead.
    pub fn with_tree_desc(self, tree: TreeDesc) -> Self {
        Self { tree, ..self }
    }

    pub fn into_inner(self) -> DynamicMessage {
        self.msg
    }

    pub fn as_dynamic(&self) -> &DynamicMessage {
        &self.msg
    }

    pub fn as_dynamic_mut(&mut self) -> &mut DynamicMessage {
        &mut self.msg
    }
}

impl WireCodec<MessageDescriptor> for ProstTree {
    type Error = ProstBackendError;

    fn decode_wire(schema: &MessageDescriptor, bytes: &[u8]) -> Result<Self, Self::Error> {
        let msg = DynamicMessage::decode(schema.clone(), bytes)?;
        Ok(Self {
            msg,
            tree: wire_codec_tree_desc(),
        })
    }

    fn encode_wire(&self, _schema: &MessageDescriptor) -> Result<Vec<u8>, Self::Error> {
        Ok(self.msg.encode_to_vec())
    }
}

impl WireCodec<(MessageDescriptor, TreeDesc)> for ProstTree {
    type Error = ProstBackendError;

    fn decode_wire(
        schema: &(MessageDescriptor, TreeDesc),
        bytes: &[u8],
    ) -> Result<Self, Self::Error> {
        let msg = DynamicMessage::decode(schema.0.clone(), bytes)?;
        Ok(Self {
            msg,
            tree: schema.1,
        })
    }

    fn encode_wire(&self, _schema: &(MessageDescriptor, TreeDesc)) -> Result<Vec<u8>, Self::Error> {
        Ok(self.msg.encode_to_vec())
    }
}

impl ProtoTree for ProstTree {
    type Error = ProstBackendError;

    fn get(&self, path: &FieldPath) -> Result<Option<ValueView<'_>>, Self::Error> {
        if path.is_empty() {
            return Err(ProstBackendError::EmptyPath);
        }
        require_exact(path)?;
        get_in_prost(&self.msg, path.steps())
    }

    fn fork(&self, diff: &FieldDiff) -> Result<Self, Self::Error> {
        let mut cloned = self.msg.clone();
        for edit in diff.edits() {
            if edit.path.is_empty() {
                return Err(ProstBackendError::EmptyPath);
            }
            require_exact(&edit.path)?;
            apply_steps_prost(&mut cloned, edit.path.steps(), &edit.op)?;
        }
        Ok(Self {
            msg: cloned,
            tree: self.tree,
        })
    }
}

impl RootedTree for ProstTree {
    type Error = ProstBackendError;

    fn root_hash(&self, alg: &dyn HasherAlg) -> Result<TreeHash, Self::Error> {
        let view = ProstNodeView(&self.msg);
        Ok(hash_node_dyn(
            alg,
            &self.tree.chunk_config,
            self.tree.mode,
            &view,
        )?)
    }
}

struct ProstNodeView<'a>(&'a DynamicMessage);

fn prost_field_present(msg: &DynamicMessage, fd: &FieldDescriptor, val: &ProstValue) -> bool {
    if !msg.has_field(fd) {
        return false;
    }
    match val {
        ProstValue::List(items) => !items.is_empty(),
        ProstValue::Map(entries) => !entries.is_empty(),
        _ => true,
    }
}

fn prost_sorted_fields(msg: &DynamicMessage) -> Vec<(FieldDescriptor, &ProstValue)> {
    let mut fields: Vec<(FieldDescriptor, &ProstValue)> = msg
        .fields()
        .filter(|(fd, v)| prost_field_present(msg, fd, v))
        .collect();
    fields.sort_by_key(|(fd, _)| fd.number());
    fields
}

fn read_varint_prefix(buf: &[u8]) -> Option<(u64, usize)> {
    let mut result = 0u64;
    let mut shift = 0u32;
    for (i, &b) in buf.iter().enumerate() {
        result |= u64::from(b & 0x7f) << shift;
        if b & 0x80 == 0 {
            return Some((result, i + 1));
        }
        shift += 7;
        if shift >= 64 {
            return None;
        }
    }
    None
}

impl NodeView<TreeHash> for ProstNodeView<'_> {
    fn kind(&self) -> NodeKind {
        NodeKind::Message
    }

    fn field_count(&self) -> usize {
        self.0
            .fields()
            .filter(|(fd, v)| prost_field_present(self.0, fd, v))
            .count()
    }

    fn visit_fields<V: FieldVisitor<TreeHash>>(&self, visitor: &mut V) -> Result<(), V::Error> {
        for (fd, val) in prost_sorted_fields(self.0) {
            let fnum = fd.number();
            match val {
                ProstValue::Bool(b) => visitor.visit_scalar(fnum, Scalar::Bool(*b))?,
                ProstValue::I32(v) => visitor.visit_scalar(fnum, Scalar::Int32(*v))?,
                ProstValue::I64(v) => visitor.visit_scalar(fnum, Scalar::Int64(*v))?,
                ProstValue::U32(v) => visitor.visit_scalar(fnum, Scalar::Uint32(*v))?,
                ProstValue::U64(v) => visitor.visit_scalar(fnum, Scalar::Uint64(*v))?,
                ProstValue::F32(v) => visitor.visit_scalar(fnum, Scalar::Float(*v))?,
                ProstValue::F64(v) => visitor.visit_scalar(fnum, Scalar::Double(*v))?,
                ProstValue::EnumNumber(v) => visitor.visit_scalar(fnum, Scalar::Enum(*v))?,
                ProstValue::Bytes(b) => visitor.visit_bytes(fnum, b.as_ref())?,
                ProstValue::String(s) => visitor.visit_string(fnum, s.as_str())?,
                ProstValue::Message(child) => {
                    visitor.visit_message_node(fnum, &ProstNodeView(child))?;
                }
                ProstValue::List(items) => {
                    visitor.visit_repeated(fnum, &ProstRepeatedView(items))?;
                }
                ProstValue::Map(entries) => {
                    visitor.visit_map(fnum, &ProstMapView(entries))?;
                }
            }
        }
        Ok(())
    }

    fn unknown_count(&self) -> usize {
        self.0.unknown_fields().count()
    }

    fn visit_unknown<V: UnknownVisitor>(&self, visitor: &mut V) -> Result<(), V::Error> {
        for uf in self.0.unknown_fields() {
            let wt = match uf.wire_type() {
                ProstWireType::Varint => WireType::Varint,
                ProstWireType::SixtyFourBit => WireType::Fixed64,
                ProstWireType::LengthDelimited => WireType::LengthDelimited,
                ProstWireType::ThirtyTwoBit => WireType::Fixed32,
                ProstWireType::StartGroup | ProstWireType::EndGroup => {
                    return Err(RuleError::InvalidWireType(3).into());
                }
            };
            let mut buf = Vec::new();
            uf.encode(&mut buf);
            let (_, tag_len) = read_varint_prefix(&buf).ok_or(RuleError::UnexpectedEof)?;
            let rest = &buf[tag_len..];
            let payload = if wt == WireType::LengthDelimited {
                let (_, len_prefix) = read_varint_prefix(rest).ok_or(RuleError::UnexpectedEof)?;
                &rest[len_prefix..]
            } else {
                rest
            };
            visitor.visit_unknown(uf.number(), wt, payload)?;
        }
        Ok(())
    }
}

struct ProstRepeatedView<'a>(&'a [ProstValue]);

impl RepeatedView<TreeHash> for ProstRepeatedView<'_> {
    fn len(&self) -> usize {
        self.0.len()
    }

    fn visit_items<V: ValueVisitor<TreeHash>>(&self, visitor: &mut V) -> Result<(), V::Error> {
        for item in self.0 {
            visit_prost_value(item, visitor)?;
        }
        Ok(())
    }
}

struct ProstMapView<'a>(&'a HashMap<ProstMapKey, ProstValue>);

fn prost_map_key_ref(k: &ProstMapKey) -> MapKeyRef<'_> {
    match k {
        ProstMapKey::Bool(b) => MapKeyRef::Bool(*b),
        ProstMapKey::I32(v) => MapKeyRef::Int(i64::from(*v)),
        ProstMapKey::I64(v) => MapKeyRef::Int(*v),
        ProstMapKey::U32(v) => MapKeyRef::Uint(u64::from(*v)),
        ProstMapKey::U64(v) => MapKeyRef::Uint(*v),
        ProstMapKey::String(s) => MapKeyRef::String(s.as_str()),
    }
}

impl MapView<TreeHash> for ProstMapView<'_> {
    fn len(&self) -> usize {
        self.0.len()
    }

    fn visit_entries<V: MapEntryVisitor<TreeHash>>(&self, visitor: &mut V) -> Result<(), V::Error> {
        let mut sorted: Vec<(MapKeyRef<'_>, &ProstValue)> = self
            .0
            .iter()
            .map(|(k, v)| (prost_map_key_ref(k), v))
            .collect();
        sorted.sort_by_key(|(a, _)| *a);
        for (k, v) in sorted {
            visitor.begin_entry(k)?;
            visit_prost_value(v, visitor)?;
        }
        Ok(())
    }
}

fn visit_prost_value<V: ValueVisitor<TreeHash>>(
    val: &ProstValue,
    visitor: &mut V,
) -> Result<(), V::Error> {
    match val {
        ProstValue::Bool(b) => visitor.visit_scalar(Scalar::Bool(*b)),
        ProstValue::I32(v) => visitor.visit_scalar(Scalar::Int32(*v)),
        ProstValue::I64(v) => visitor.visit_scalar(Scalar::Int64(*v)),
        ProstValue::U32(v) => visitor.visit_scalar(Scalar::Uint32(*v)),
        ProstValue::U64(v) => visitor.visit_scalar(Scalar::Uint64(*v)),
        ProstValue::F32(v) => visitor.visit_scalar(Scalar::Float(*v)),
        ProstValue::F64(v) => visitor.visit_scalar(Scalar::Double(*v)),
        ProstValue::EnumNumber(v) => visitor.visit_scalar(Scalar::Enum(*v)),
        ProstValue::Bytes(b) => visitor.visit_bytes(b.as_ref()),
        ProstValue::String(s) => visitor.visit_string(s.as_str()),
        ProstValue::Message(child) => visitor.visit_message_node(&ProstNodeView(child)),
        ProstValue::List(_) | ProstValue::Map(_) => Err(RuleError::NestedCollection.into()),
    }
}

fn prost_value_to_view(val: &ProstValue) -> ValueView<'_> {
    match val {
        ProstValue::Bool(b) => ValueView::Scalar(Scalar::Bool(*b)),
        ProstValue::I32(v) => ValueView::Scalar(Scalar::Int32(*v)),
        ProstValue::I64(v) => ValueView::Scalar(Scalar::Int64(*v)),
        ProstValue::U32(v) => ValueView::Scalar(Scalar::Uint32(*v)),
        ProstValue::U64(v) => ValueView::Scalar(Scalar::Uint64(*v)),
        ProstValue::F32(v) => ValueView::Scalar(Scalar::Float(*v)),
        ProstValue::F64(v) => ValueView::Scalar(Scalar::Double(*v)),
        ProstValue::EnumNumber(v) => ValueView::Scalar(Scalar::Enum(*v)),
        ProstValue::Bytes(b) => ValueView::Bytes(Cow::Borrowed(b.as_ref())),
        ProstValue::String(s) => ValueView::String(Cow::Borrowed(s.as_str())),
        ProstValue::Message(_) => ValueView::Message,
        ProstValue::List(items) => ValueView::Repeated(items.len()),
        ProstValue::Map(entries) => ValueView::Map(entries.len()),
    }
}

fn get_present_field_ref(msg: &DynamicMessage, number: u32) -> Option<&ProstValue> {
    msg.fields()
        .find(|(fd, v)| fd.number() == number && prost_field_present(msg, fd, v))
        .map(|(_, v)| v)
}

fn lookup_prost_map<'a>(
    entries: &'a HashMap<ProstMapKey, ProstValue>,
    key: &MapKey,
) -> Option<&'a ProstValue> {
    match key {
        MapKey::Bool(b) => entries.get(&ProstMapKey::Bool(*b)),
        MapKey::Int(v) => entries.get(&ProstMapKey::I64(*v)).or_else(|| {
            i32::try_from(*v)
                .ok()
                .and_then(|i| entries.get(&ProstMapKey::I32(i)))
        }),
        MapKey::Uint(v) => entries.get(&ProstMapKey::U64(*v)).or_else(|| {
            u32::try_from(*v)
                .ok()
                .and_then(|u| entries.get(&ProstMapKey::U32(u)))
        }),
        MapKey::String(s) => entries.get(&ProstMapKey::String(s.clone())),
        _ => None,
    }
}

fn get_in_prost<'a>(
    msg: &'a DynamicMessage,
    steps: &[PathStep],
) -> Result<Option<ValueView<'a>>, ProstBackendError> {
    let (head, tail) = steps.split_first().ok_or(ProstBackendError::EmptyPath)?;
    let Some(val) = get_present_field_ref(msg, head.field_number) else {
        return Ok(None);
    };
    let selected = match &head.subscript {
        None => val,
        Some(Subscript::Index(idx)) => match val {
            ProstValue::List(items) => match items.get(*idx) {
                Some(item) => item,
                None => return Ok(None),
            },
            _ => {
                return Err(ProstBackendError::NotRepeated {
                    field_number: head.field_number,
                });
            }
        },
        Some(Subscript::Key(k)) => match val {
            ProstValue::Map(entries) => match lookup_prost_map(entries, k) {
                Some(v) => v,
                None => return Ok(None),
            },
            _ => {
                return Err(ProstBackendError::NotAMap {
                    field_number: head.field_number,
                });
            }
        },
        Some(s @ (Subscript::Wildcard | Subscript::Range(_))) => {
            return Err(ProstBackendError::InexactSubscript {
                field_number: head.field_number,
                kind: s.kind(),
            });
        }
    };

    if tail.is_empty() {
        return Ok(Some(prost_value_to_view(selected)));
    }
    match selected {
        ProstValue::Message(child) => get_in_prost(child, tail),
        _ => Err(ProstBackendError::NotAMessage {
            field_number: head.field_number,
        }),
    }
}

fn map_key_for_kind(
    key: &MapKey,
    kind: &Kind,
    field_number: u32,
) -> Result<ProstMapKey, ProstBackendError> {
    match (key, kind) {
        (MapKey::Bool(b), Kind::Bool) => Ok(ProstMapKey::Bool(*b)),
        (MapKey::Int(v), Kind::Int32 | Kind::Sint32 | Kind::Sfixed32) => {
            let i = i32::try_from(*v).map_err(|_| ProstBackendError::TypeMismatch {
                field_number,
                detail: format!("int32 map key out of range: {v}"),
            })?;
            Ok(ProstMapKey::I32(i))
        }
        (MapKey::Int(v), Kind::Int64 | Kind::Sint64 | Kind::Sfixed64) => Ok(ProstMapKey::I64(*v)),
        (MapKey::Uint(v), Kind::Uint32 | Kind::Fixed32) => {
            let u = u32::try_from(*v).map_err(|_| ProstBackendError::TypeMismatch {
                field_number,
                detail: format!("uint32 map key out of range: {v}"),
            })?;
            Ok(ProstMapKey::U32(u))
        }
        (MapKey::Uint(v), Kind::Uint64 | Kind::Fixed64) => Ok(ProstMapKey::U64(*v)),
        (MapKey::String(s), Kind::String) => Ok(ProstMapKey::String(s.clone())),
        _ => Err(ProstBackendError::TypeMismatch {
            field_number,
            detail: format!("incompatible map key {key:?} for kind {kind:?}"),
        }),
    }
}

fn field_value_to_prost_singular(
    val: &FieldValue,
    kind: &Kind,
    field_number: u32,
) -> Result<ProstValue, ProstBackendError> {
    match (val, kind) {
        (FieldValue::Scalar(Scalar::Bool(b)), Kind::Bool) => Ok(ProstValue::Bool(*b)),
        (FieldValue::Scalar(Scalar::Int32(v)), Kind::Int32 | Kind::Sint32 | Kind::Sfixed32) => {
            Ok(ProstValue::I32(*v))
        }
        (FieldValue::Scalar(Scalar::Int64(v)), Kind::Int64 | Kind::Sint64 | Kind::Sfixed64) => {
            Ok(ProstValue::I64(*v))
        }
        (FieldValue::Scalar(Scalar::Uint32(v)), Kind::Uint32 | Kind::Fixed32) => {
            Ok(ProstValue::U32(*v))
        }
        (FieldValue::Scalar(Scalar::Uint64(v)), Kind::Uint64 | Kind::Fixed64) => {
            Ok(ProstValue::U64(*v))
        }
        (FieldValue::Scalar(Scalar::Float(v)), Kind::Float) => Ok(ProstValue::F32(*v)),
        (FieldValue::Scalar(Scalar::Double(v)), Kind::Double) => Ok(ProstValue::F64(*v)),
        (FieldValue::Scalar(Scalar::Enum(v)), Kind::Enum(_)) => Ok(ProstValue::EnumNumber(*v)),
        (FieldValue::Bytes(b), Kind::Bytes) => Ok(ProstValue::Bytes(b.clone())),
        (FieldValue::String(s), Kind::String) => Ok(ProstValue::String(s.as_ref().to_owned())),
        (FieldValue::Message(NodeRef::Hot(child)), Kind::Message(desc)) => {
            let mut dm = DynamicMessage::new(desc.clone());
            for (&fnum, fv) in child.fields() {
                let fd = desc
                    .get_field(fnum)
                    .ok_or_else(|| ProstBackendError::UnknownField {
                        message: desc.full_name().to_owned(),
                        field_number: fnum,
                    })?;
                let pv = field_value_to_prost_field(fv, &fd)?;
                dm.try_set_field(&fd, pv)
                    .map_err(|e| ProstBackendError::SetField(format!("{e:?}")))?;
            }
            Ok(ProstValue::Message(dm))
        }
        (
            FieldValue::ColdBytes(_)
            | FieldValue::ColdString(_)
            | FieldValue::Message(NodeRef::Cold(_)),
            _,
        ) => Err(ProstBackendError::UnsupportedColdRef),
        _ => Err(ProstBackendError::TypeMismatch {
            field_number,
            detail: format!("cannot convert {val:?} into prost kind {kind:?}"),
        }),
    }
}

fn field_value_to_prost_field(
    val: &FieldValue,
    fd: &FieldDescriptor,
) -> Result<ProstValue, ProstBackendError> {
    if fd.is_map() {
        let FieldValue::Map(entries) = val else {
            return Err(ProstBackendError::NotAMap {
                field_number: fd.number(),
            });
        };
        let Kind::Message(entry_desc) = fd.kind() else {
            return Err(ProstBackendError::NotAMap {
                field_number: fd.number(),
            });
        };
        let key_kind = entry_desc.map_entry_key_field().kind();
        let val_kind = entry_desc.map_entry_value_field().kind();
        let mut out = HashMap::with_capacity(entries.len());
        for (k, v) in entries.iter() {
            let pk = map_key_for_kind(k, &key_kind, fd.number())?;
            let pv = field_value_to_prost_singular(v, &val_kind, fd.number())?;
            out.insert(pk, pv);
        }
        return Ok(ProstValue::Map(out));
    }
    if fd.is_list() {
        let FieldValue::Repeated(items) = val else {
            return Err(ProstBackendError::NotRepeated {
                field_number: fd.number(),
            });
        };
        let elem_kind = fd.kind();
        let mut out = Vec::with_capacity(items.len());
        for item in items.iter() {
            out.push(field_value_to_prost_singular(
                item,
                &elem_kind,
                fd.number(),
            )?);
        }
        return Ok(ProstValue::List(out));
    }
    field_value_to_prost_singular(val, &fd.kind(), fd.number())
}

fn apply_steps_prost(
    msg: &mut DynamicMessage,
    steps: &[PathStep],
    op: &EditOp,
) -> Result<(), ProstBackendError> {
    let (head, tail) = steps.split_first().ok_or(ProstBackendError::EmptyPath)?;
    let desc = msg.descriptor();
    let fd = desc
        .get_field(head.field_number)
        .ok_or_else(|| ProstBackendError::UnknownField {
            message: desc.full_name().to_owned(),
            field_number: head.field_number,
        })?;

    if tail.is_empty() {
        match &head.subscript {
            None => match op {
                EditOp::Set(fv) => {
                    let pv = field_value_to_prost_field(fv, &fd)?;
                    msg.try_set_field(&fd, pv)
                        .map_err(|e| ProstBackendError::SetField(format!("{e:?}")))?;
                }
                EditOp::Remove => {
                    msg.clear_field(&fd);
                }
                _ => {
                    return Err(ProstBackendError::TypeMismatch {
                        field_number: head.field_number,
                        detail: "unsupported EditOp".into(),
                    });
                }
            },
            Some(Subscript::Index(idx)) => {
                if !fd.is_list() {
                    return Err(ProstBackendError::NotRepeated {
                        field_number: head.field_number,
                    });
                }
                let elem_kind = fd.kind();
                let ProstValue::List(items) = msg.get_field_mut(&fd) else {
                    return Err(ProstBackendError::NotRepeated {
                        field_number: head.field_number,
                    });
                };
                if *idx >= items.len() {
                    return Err(ProstBackendError::IndexOutOfBounds {
                        index: *idx,
                        len: items.len(),
                    });
                }
                match op {
                    EditOp::Set(fv) => {
                        items[*idx] =
                            field_value_to_prost_singular(fv, &elem_kind, head.field_number)?;
                    }
                    EditOp::Remove => {
                        items.remove(*idx);
                    }
                    _ => {
                        return Err(ProstBackendError::TypeMismatch {
                            field_number: head.field_number,
                            detail: "unsupported EditOp".into(),
                        });
                    }
                }
            }
            Some(Subscript::Key(k)) => {
                if !fd.is_map() {
                    return Err(ProstBackendError::NotAMap {
                        field_number: head.field_number,
                    });
                }
                let Kind::Message(entry_desc) = fd.kind() else {
                    return Err(ProstBackendError::NotAMap {
                        field_number: head.field_number,
                    });
                };
                let key_kind = entry_desc.map_entry_key_field().kind();
                let val_kind = entry_desc.map_entry_value_field().kind();
                let pk = map_key_for_kind(k, &key_kind, head.field_number)?;
                let ProstValue::Map(entries) = msg.get_field_mut(&fd) else {
                    return Err(ProstBackendError::NotAMap {
                        field_number: head.field_number,
                    });
                };
                match op {
                    EditOp::Set(fv) => {
                        let pv = field_value_to_prost_singular(fv, &val_kind, head.field_number)?;
                        entries.insert(pk, pv);
                    }
                    EditOp::Remove => {
                        entries.remove(&pk);
                    }
                    _ => {
                        return Err(ProstBackendError::TypeMismatch {
                            field_number: head.field_number,
                            detail: "unsupported EditOp".into(),
                        });
                    }
                }
            }
            Some(s @ (Subscript::Wildcard | Subscript::Range(_))) => {
                return Err(ProstBackendError::InexactSubscript {
                    field_number: head.field_number,
                    kind: s.kind(),
                });
            }
        }
        return Ok(());
    }

    match &head.subscript {
        None => {
            let ProstValue::Message(child) = msg.get_field_mut(&fd) else {
                return Err(ProstBackendError::NotAMessage {
                    field_number: head.field_number,
                });
            };
            apply_steps_prost(child, tail, op)
        }
        Some(Subscript::Index(idx)) => {
            let ProstValue::List(items) = msg.get_field_mut(&fd) else {
                return Err(ProstBackendError::NotRepeated {
                    field_number: head.field_number,
                });
            };
            let len = items.len();
            let item = items
                .get_mut(*idx)
                .ok_or(ProstBackendError::IndexOutOfBounds { index: *idx, len })?;
            let ProstValue::Message(child) = item else {
                return Err(ProstBackendError::NotAMessage {
                    field_number: head.field_number,
                });
            };
            apply_steps_prost(child, tail, op)
        }
        Some(Subscript::Key(k)) => {
            let Kind::Message(entry_desc) = fd.kind() else {
                return Err(ProstBackendError::NotAMap {
                    field_number: head.field_number,
                });
            };
            let key_kind = entry_desc.map_entry_key_field().kind();
            let val_kind = entry_desc.map_entry_value_field().kind();
            let pk = map_key_for_kind(k, &key_kind, head.field_number)?;
            let ProstValue::Map(entries) = msg.get_field_mut(&fd) else {
                return Err(ProstBackendError::NotAMap {
                    field_number: head.field_number,
                });
            };
            let entry = entries.entry(pk).or_insert_with(|| match &val_kind {
                Kind::Message(sub) => ProstValue::Message(DynamicMessage::new(sub.clone())),
                _ => ProstValue::Bool(false),
            });
            let ProstValue::Message(child) = entry else {
                return Err(ProstBackendError::NotAMessage {
                    field_number: head.field_number,
                });
            };
            apply_steps_prost(child, tail, op)
        }
        Some(s @ (Subscript::Wildcard | Subscript::Range(_))) => {
            Err(ProstBackendError::InexactSubscript {
                field_number: head.field_number,
                kind: s.kind(),
            })
        }
    }
}
