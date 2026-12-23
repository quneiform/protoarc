// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::borrow::Cow;
use std::sync::Arc;

use buffa::encoding::encode_varint;
use buffa::unknown_fields::UnknownFieldData;
use buffa_descriptor::{
    DescriptorPool, DynamicMessage, FieldDescriptor, FieldKind, MapKey as BuffaMapKey, MapValue,
    MessageDescriptor, MessageIndex, ReflectError, ReflectMessage, ReflectMessageMut, ScalarType,
    SingularKind, Value as BuffaValue,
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

/// Errors returned by [`BuffaTree`] operations.
#[non_exhaustive]
#[derive(Debug, Error)]
pub enum BuffaBackendError {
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
    #[error("cold references are unsupported by naive BuffaTree backend")]
    UnsupportedColdRef,
    #[error("type mismatch for field {field_number}: {detail}")]
    TypeMismatch { field_number: u32, detail: String },
    #[error("buffa decode error: {0}")]
    Decode(#[from] buffa::DecodeError),
    #[error("buffa reflect error: {0}")]
    Reflect(#[from] ReflectError),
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

fn require_exact(path: &FieldPath) -> Result<(), BuffaBackendError> {
    match path.first_inexact() {
        None => Ok(()),
        Some((field_number, kind)) => {
            Err(BuffaBackendError::InexactSubscript { field_number, kind })
        }
    }
}

/// Owned schema handle binding a [`MessageIndex`] to its owning [`DescriptorPool`] for
/// [`WireCodec`] dispatch across [`protoarc_tree::ProtoArc`] and [`BuffaTree`].
#[derive(Debug, Clone)]
pub struct ProtoSchema {
    pool: Arc<DescriptorPool>,
    msg_idx: MessageIndex,
}

impl ProtoSchema {
    /// Construct a schema handle from a pool and message index.
    pub fn new(pool: Arc<DescriptorPool>, msg_idx: MessageIndex) -> Self {
        Self { pool, msg_idx }
    }

    /// Resolve a message by fully-qualified name in `pool`.
    pub fn by_name(pool: Arc<DescriptorPool>, full_name: &str) -> Option<Self> {
        let msg_idx = pool.message_index(full_name)?;
        Some(Self { pool, msg_idx })
    }

    /// The owning descriptor pool.
    pub fn pool(&self) -> &Arc<DescriptorPool> {
        &self.pool
    }

    /// The pool-local message index.
    pub fn message_index(&self) -> MessageIndex {
        self.msg_idx
    }

    /// Borrow the linked [`MessageDescriptor`].
    pub fn descriptor(&self) -> &MessageDescriptor {
        self.pool.message(self.msg_idx)
    }
}

/// Schema marker for schema-less raw wire codecs (`from_wire_raw` / `to_wire_raw`).
#[derive(Debug, Clone, Copy, Default)]
pub struct RawWireSchema;

/// Naive `buffa_descriptor::DynamicMessage` backend implementing [`ProtoTree`], [`RootedTree`],
/// [`NodeView`], and [`WireCodec`].
///
/// Serves both as a non-COW reference backend and as a direct apples-to-apples benchmark
/// baseline against [`protoarc_tree::ProtoArc`] and [`protoarc_tree::StoreBackedTree`].
#[derive(Debug, Clone, PartialEq)]
pub struct BuffaTree {
    msg: DynamicMessage,
    /// The hash algorithm and chunk configuration roots are computed with (the list
    /// collection threshold and chunk size are format constants).
    tree: TreeDesc,
}

/// The descriptor the schema-only [`WireCodec`] decode uses: SHA-256, mode `NONE` and the
/// provisional chunk configuration, as `ProtoArc`'s schema-only `WireCodec` decode builds its
/// nodes with.
fn wire_codec_tree_desc() -> TreeDesc {
    TreeDesc::sha256(RedactionMode::None, provisional_chunk_config())
}

impl BuffaTree {
    /// An empty message for `schema`, hashed under `tree`.
    pub fn new(schema: &ProtoSchema, tree: TreeDesc) -> Self {
        Self {
            msg: DynamicMessage::new(Arc::clone(schema.pool()), schema.message_index()),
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

impl WireCodec<ProtoSchema> for BuffaTree {
    type Error = BuffaBackendError;

    fn decode_wire(schema: &ProtoSchema, bytes: &[u8]) -> Result<Self, Self::Error> {
        let msg = DynamicMessage::decode(Arc::clone(schema.pool()), schema.message_index(), bytes)?;
        Ok(Self {
            msg,
            tree: wire_codec_tree_desc(),
        })
    }

    fn encode_wire(&self, _schema: &ProtoSchema) -> Result<Vec<u8>, Self::Error> {
        Ok(self.msg.encode_to_vec())
    }
}

impl WireCodec<(ProtoSchema, TreeDesc)> for BuffaTree {
    type Error = BuffaBackendError;

    fn decode_wire(schema: &(ProtoSchema, TreeDesc), bytes: &[u8]) -> Result<Self, Self::Error> {
        let msg =
            DynamicMessage::decode(Arc::clone(schema.0.pool()), schema.0.message_index(), bytes)?;
        Ok(Self {
            msg,
            tree: schema.1,
        })
    }

    fn encode_wire(&self, _schema: &(ProtoSchema, TreeDesc)) -> Result<Vec<u8>, Self::Error> {
        Ok(self.msg.encode_to_vec())
    }
}

impl ProtoTree for BuffaTree {
    type Error = BuffaBackendError;

    fn get(&self, path: &FieldPath) -> Result<Option<ValueView<'_>>, Self::Error> {
        if path.is_empty() {
            return Err(BuffaBackendError::EmptyPath);
        }
        require_exact(path)?;
        get_in_buffa(&self.msg, path.steps())
    }

    fn fork(&self, diff: &FieldDiff) -> Result<Self, Self::Error> {
        let mut cloned = self.msg.clone();
        for edit in diff.edits() {
            if edit.path.is_empty() {
                return Err(BuffaBackendError::EmptyPath);
            }
            require_exact(&edit.path)?;
            apply_steps_buffa(&mut cloned, edit.path.steps(), &edit.op)?;
        }
        Ok(Self {
            msg: cloned,
            tree: self.tree,
        })
    }
}

impl RootedTree for BuffaTree {
    type Error = BuffaBackendError;

    fn root_hash(&self, alg: &dyn HasherAlg) -> Result<TreeHash, Self::Error> {
        let view = BuffaNodeView(&self.msg);
        Ok(hash_node_dyn(
            alg,
            &self.tree.chunk_config,
            self.tree.mode,
            &view,
        )?)
    }
}

struct BuffaNodeView<'a>(&'a DynamicMessage);

fn buffa_field_present(msg: &DynamicMessage, fd: &FieldDescriptor, val: &BuffaValue) -> bool {
    if !msg.has(fd) {
        return false;
    }
    match val {
        BuffaValue::List(items) => !items.is_empty(),
        BuffaValue::Map(entries) => !entries.is_empty(),
        _ => true,
    }
}

fn buffa_sorted_fields(msg: &DynamicMessage) -> Vec<(&FieldDescriptor, &BuffaValue)> {
    let mut fields: Vec<(&FieldDescriptor, &BuffaValue)> = msg
        .message_descriptor()
        .fields()
        .iter()
        .filter_map(|fd| {
            let val = msg.field_by_number(fd.number())?;
            if buffa_field_present(msg, fd, val) {
                Some((fd, val))
            } else {
                None
            }
        })
        .collect();
    fields.sort_by_key(|(fd, _)| fd.number());
    fields
}

impl NodeView<TreeHash> for BuffaNodeView<'_> {
    fn kind(&self) -> NodeKind {
        NodeKind::Message
    }

    fn field_count(&self) -> usize {
        self.0
            .message_descriptor()
            .fields()
            .iter()
            .filter(|fd| {
                self.0
                    .field_by_number(fd.number())
                    .is_some_and(|v| buffa_field_present(self.0, fd, v))
            })
            .count()
    }

    fn visit_fields<V: FieldVisitor<TreeHash>>(&self, visitor: &mut V) -> Result<(), V::Error> {
        for (fd, val) in buffa_sorted_fields(self.0) {
            let fnum = fd.number();
            match val {
                BuffaValue::Bool(b) => visitor.visit_scalar(fnum, Scalar::Bool(*b))?,
                BuffaValue::I32(v) => visitor.visit_scalar(fnum, Scalar::Int32(*v))?,
                BuffaValue::I64(v) => visitor.visit_scalar(fnum, Scalar::Int64(*v))?,
                BuffaValue::U32(v) => visitor.visit_scalar(fnum, Scalar::Uint32(*v))?,
                BuffaValue::U64(v) => visitor.visit_scalar(fnum, Scalar::Uint64(*v))?,
                BuffaValue::F32(v) => visitor.visit_scalar(fnum, Scalar::Float(*v))?,
                BuffaValue::F64(v) => visitor.visit_scalar(fnum, Scalar::Double(*v))?,
                BuffaValue::EnumNumber(v) => visitor.visit_scalar(fnum, Scalar::Enum(*v))?,
                BuffaValue::Bytes(b) => visitor.visit_bytes(fnum, b.as_slice())?,
                BuffaValue::String(s) => visitor.visit_string(fnum, s.as_str())?,
                BuffaValue::Message(child) => {
                    visitor.visit_message_node(fnum, &BuffaNodeView(child))?;
                }
                BuffaValue::List(items) => {
                    visitor.visit_repeated(fnum, &BuffaRepeatedView(items))?;
                }
                BuffaValue::Map(entries) => {
                    visitor.visit_map(fnum, &BuffaMapView(entries))?;
                }
            }
        }
        Ok(())
    }

    fn unknown_count(&self) -> usize {
        self.0.unknown_fields().len()
    }

    fn visit_unknown<V: UnknownVisitor>(&self, visitor: &mut V) -> Result<(), V::Error> {
        for uf in self.0.unknown_fields().iter() {
            match &uf.data {
                UnknownFieldData::Varint(v) => {
                    let mut buf = Vec::with_capacity(10);
                    encode_varint(*v, &mut buf);
                    visitor.visit_unknown(uf.number, WireType::Varint, &buf)?;
                }
                UnknownFieldData::Fixed64(v) => {
                    visitor.visit_unknown(uf.number, WireType::Fixed64, &v.to_le_bytes())?;
                }
                UnknownFieldData::Fixed32(v) => {
                    visitor.visit_unknown(uf.number, WireType::Fixed32, &v.to_le_bytes())?;
                }
                UnknownFieldData::LengthDelimited(b) => {
                    visitor.visit_unknown(uf.number, WireType::LengthDelimited, b.as_slice())?;
                }
                UnknownFieldData::Group(_) => {
                    return Err(RuleError::InvalidWireType(3).into());
                }
            }
        }
        Ok(())
    }
}

struct BuffaRepeatedView<'a>(&'a [BuffaValue]);

impl RepeatedView<TreeHash> for BuffaRepeatedView<'_> {
    fn len(&self) -> usize {
        self.0.len()
    }

    fn visit_items<V: ValueVisitor<TreeHash>>(&self, visitor: &mut V) -> Result<(), V::Error> {
        for item in self.0 {
            visit_buffa_value(item, visitor)?;
        }
        Ok(())
    }
}

struct BuffaMapView<'a>(&'a MapValue);

fn buffa_map_key_ref(k: &BuffaMapKey) -> MapKeyRef<'_> {
    match k {
        BuffaMapKey::Bool(b) => MapKeyRef::Bool(*b),
        BuffaMapKey::I32(v) => MapKeyRef::Int(i64::from(*v)),
        BuffaMapKey::I64(v) => MapKeyRef::Int(*v),
        BuffaMapKey::U32(v) => MapKeyRef::Uint(u64::from(*v)),
        BuffaMapKey::U64(v) => MapKeyRef::Uint(*v),
        BuffaMapKey::String(s) => MapKeyRef::String(s.as_str()),
    }
}

impl MapView<TreeHash> for BuffaMapView<'_> {
    fn len(&self) -> usize {
        self.0.len()
    }

    fn visit_entries<V: MapEntryVisitor<TreeHash>>(&self, visitor: &mut V) -> Result<(), V::Error> {
        let mut sorted: Vec<(MapKeyRef<'_>, &BuffaValue)> = self
            .0
            .iter()
            .map(|(k, v)| (buffa_map_key_ref(k), v))
            .collect();
        sorted.sort_by_key(|(a, _)| *a);
        for (k, v) in sorted {
            visitor.begin_entry(k)?;
            visit_buffa_value(v, visitor)?;
        }
        Ok(())
    }
}

fn visit_buffa_value<V: ValueVisitor<TreeHash>>(
    val: &BuffaValue,
    visitor: &mut V,
) -> Result<(), V::Error> {
    match val {
        BuffaValue::Bool(b) => visitor.visit_scalar(Scalar::Bool(*b)),
        BuffaValue::I32(v) => visitor.visit_scalar(Scalar::Int32(*v)),
        BuffaValue::I64(v) => visitor.visit_scalar(Scalar::Int64(*v)),
        BuffaValue::U32(v) => visitor.visit_scalar(Scalar::Uint32(*v)),
        BuffaValue::U64(v) => visitor.visit_scalar(Scalar::Uint64(*v)),
        BuffaValue::F32(v) => visitor.visit_scalar(Scalar::Float(*v)),
        BuffaValue::F64(v) => visitor.visit_scalar(Scalar::Double(*v)),
        BuffaValue::EnumNumber(v) => visitor.visit_scalar(Scalar::Enum(*v)),
        BuffaValue::Bytes(b) => visitor.visit_bytes(b.as_slice()),
        BuffaValue::String(s) => visitor.visit_string(s.as_str()),
        BuffaValue::Message(child) => visitor.visit_message_node(&BuffaNodeView(child)),
        BuffaValue::List(_) | BuffaValue::Map(_) => Err(RuleError::NestedCollection.into()),
    }
}

fn buffa_value_to_view(val: &BuffaValue) -> ValueView<'_> {
    match val {
        BuffaValue::Bool(b) => ValueView::Scalar(Scalar::Bool(*b)),
        BuffaValue::I32(v) => ValueView::Scalar(Scalar::Int32(*v)),
        BuffaValue::I64(v) => ValueView::Scalar(Scalar::Int64(*v)),
        BuffaValue::U32(v) => ValueView::Scalar(Scalar::Uint32(*v)),
        BuffaValue::U64(v) => ValueView::Scalar(Scalar::Uint64(*v)),
        BuffaValue::F32(v) => ValueView::Scalar(Scalar::Float(*v)),
        BuffaValue::F64(v) => ValueView::Scalar(Scalar::Double(*v)),
        BuffaValue::EnumNumber(v) => ValueView::Scalar(Scalar::Enum(*v)),
        BuffaValue::Bytes(b) => ValueView::Bytes(Cow::Borrowed(b.as_slice())),
        BuffaValue::String(s) => ValueView::String(Cow::Borrowed(s.as_str())),
        BuffaValue::Message(_) => ValueView::Message,
        BuffaValue::List(items) => ValueView::Repeated(items.len()),
        BuffaValue::Map(entries) => ValueView::Map(entries.len()),
    }
}

fn get_present_field_ref(msg: &DynamicMessage, number: u32) -> Option<&BuffaValue> {
    let fd = msg.message_descriptor().field(number)?;
    let val = msg.field_by_number(number)?;
    buffa_field_present(msg, fd, val).then_some(val)
}

fn lookup_buffa_map<'a>(entries: &'a MapValue, key: &MapKey) -> Option<&'a BuffaValue> {
    match key {
        MapKey::Bool(b) => entries.get(&BuffaMapKey::Bool(*b)),
        MapKey::Int(v) => entries.get(&BuffaMapKey::I64(*v)).or_else(|| {
            i32::try_from(*v)
                .ok()
                .and_then(|i| entries.get(&BuffaMapKey::I32(i)))
        }),
        MapKey::Uint(v) => entries.get(&BuffaMapKey::U64(*v)).or_else(|| {
            u32::try_from(*v)
                .ok()
                .and_then(|u| entries.get(&BuffaMapKey::U32(u)))
        }),
        MapKey::String(s) => entries.get_str(s.as_str()),
        _ => None,
    }
}

fn get_in_buffa<'a>(
    msg: &'a DynamicMessage,
    steps: &[PathStep],
) -> Result<Option<ValueView<'a>>, BuffaBackendError> {
    let (head, tail) = steps.split_first().ok_or(BuffaBackendError::EmptyPath)?;
    let Some(val) = get_present_field_ref(msg, head.field_number) else {
        return Ok(None);
    };
    let selected = match &head.subscript {
        None => val,
        Some(Subscript::Index(idx)) => match val {
            BuffaValue::List(items) => match items.get(*idx) {
                Some(item) => item,
                None => return Ok(None),
            },
            _ => {
                return Err(BuffaBackendError::NotRepeated {
                    field_number: head.field_number,
                });
            }
        },
        Some(Subscript::Key(k)) => match val {
            BuffaValue::Map(entries) => match lookup_buffa_map(entries, k) {
                Some(v) => v,
                None => return Ok(None),
            },
            _ => {
                return Err(BuffaBackendError::NotAMap {
                    field_number: head.field_number,
                });
            }
        },
        Some(s @ (Subscript::Wildcard | Subscript::Range(_))) => {
            return Err(BuffaBackendError::InexactSubscript {
                field_number: head.field_number,
                kind: s.kind(),
            });
        }
    };

    if tail.is_empty() {
        return Ok(Some(buffa_value_to_view(selected)));
    }
    match selected {
        BuffaValue::Message(child) => get_in_buffa(child, tail),
        _ => Err(BuffaBackendError::NotAMessage {
            field_number: head.field_number,
        }),
    }
}

fn map_key_for_kind(
    key: &MapKey,
    kind: ScalarType,
    field_number: u32,
) -> Result<BuffaMapKey, BuffaBackendError> {
    match (key, kind) {
        (MapKey::Bool(b), ScalarType::Bool) => Ok(BuffaMapKey::Bool(*b)),
        (MapKey::Int(v), ScalarType::Int32 | ScalarType::Sint32 | ScalarType::Sfixed32) => {
            let i = i32::try_from(*v).map_err(|_| BuffaBackendError::TypeMismatch {
                field_number,
                detail: format!("int32 map key out of range: {v}"),
            })?;
            Ok(BuffaMapKey::I32(i))
        }
        (MapKey::Int(v), ScalarType::Int64 | ScalarType::Sint64 | ScalarType::Sfixed64) => {
            Ok(BuffaMapKey::I64(*v))
        }
        (MapKey::Uint(v), ScalarType::Uint32 | ScalarType::Fixed32) => {
            let u = u32::try_from(*v).map_err(|_| BuffaBackendError::TypeMismatch {
                field_number,
                detail: format!("uint32 map key out of range: {v}"),
            })?;
            Ok(BuffaMapKey::U32(u))
        }
        (MapKey::Uint(v), ScalarType::Uint64 | ScalarType::Fixed64) => Ok(BuffaMapKey::U64(*v)),
        (MapKey::String(s), ScalarType::String) => Ok(BuffaMapKey::String(s.clone())),
        _ => Err(BuffaBackendError::TypeMismatch {
            field_number,
            detail: format!("incompatible map key {key:?} for kind {kind:?}"),
        }),
    }
}

fn field_value_to_buffa_singular(
    pool: &Arc<DescriptorPool>,
    val: &FieldValue,
    kind: SingularKind,
    field_number: u32,
) -> Result<BuffaValue, BuffaBackendError> {
    match (val, kind) {
        (FieldValue::Scalar(Scalar::Bool(b)), SingularKind::Scalar(ScalarType::Bool)) => {
            Ok(BuffaValue::Bool(*b))
        }
        (
            FieldValue::Scalar(Scalar::Int32(v)),
            SingularKind::Scalar(ScalarType::Int32 | ScalarType::Sint32 | ScalarType::Sfixed32),
        ) => Ok(BuffaValue::I32(*v)),
        (
            FieldValue::Scalar(Scalar::Int64(v)),
            SingularKind::Scalar(ScalarType::Int64 | ScalarType::Sint64 | ScalarType::Sfixed64),
        ) => Ok(BuffaValue::I64(*v)),
        (
            FieldValue::Scalar(Scalar::Uint32(v)),
            SingularKind::Scalar(ScalarType::Uint32 | ScalarType::Fixed32),
        ) => Ok(BuffaValue::U32(*v)),
        (
            FieldValue::Scalar(Scalar::Uint64(v)),
            SingularKind::Scalar(ScalarType::Uint64 | ScalarType::Fixed64),
        ) => Ok(BuffaValue::U64(*v)),
        (FieldValue::Scalar(Scalar::Float(v)), SingularKind::Scalar(ScalarType::Float)) => {
            Ok(BuffaValue::F32(*v))
        }
        (FieldValue::Scalar(Scalar::Double(v)), SingularKind::Scalar(ScalarType::Double)) => {
            Ok(BuffaValue::F64(*v))
        }
        (FieldValue::Scalar(Scalar::Enum(v)), SingularKind::Enum(_)) => {
            Ok(BuffaValue::EnumNumber(*v))
        }
        (FieldValue::Bytes(b), SingularKind::Scalar(ScalarType::Bytes)) => {
            Ok(BuffaValue::Bytes(b.to_vec()))
        }
        (FieldValue::String(s), SingularKind::Scalar(ScalarType::String)) => {
            Ok(BuffaValue::String(s.as_ref().to_owned()))
        }
        (FieldValue::Message(NodeRef::Hot(child)), SingularKind::Message(sub_idx)) => {
            let desc = pool.message(sub_idx);
            let mut dm = DynamicMessage::new(Arc::clone(pool), sub_idx);
            for (&fnum, fv) in child.fields() {
                let fd = desc
                    .field(fnum)
                    .ok_or_else(|| BuffaBackendError::UnknownField {
                        message: desc.full_name().to_owned(),
                        field_number: fnum,
                    })?;
                let bv = field_value_to_buffa_field(pool, fv, fd)?;
                dm.try_set(fd, bv)?;
            }
            Ok(BuffaValue::Message(dm))
        }
        (
            FieldValue::ColdBytes(_)
            | FieldValue::ColdString(_)
            | FieldValue::Message(NodeRef::Cold(_)),
            _,
        ) => Err(BuffaBackendError::UnsupportedColdRef),
        _ => Err(BuffaBackendError::TypeMismatch {
            field_number,
            detail: format!("cannot convert {val:?} into buffa kind {kind:?}"),
        }),
    }
}

fn field_value_to_buffa_field(
    pool: &Arc<DescriptorPool>,
    val: &FieldValue,
    fd: &FieldDescriptor,
) -> Result<BuffaValue, BuffaBackendError> {
    match fd.kind() {
        FieldKind::Map {
            key: key_kind,
            value: val_kind,
        } => {
            let owned_entries;
            let entries: &std::collections::BTreeMap<MapKey, FieldValue> = match val {
                FieldValue::Map(entries) => entries.as_ref(),
                FieldValue::MerkleMap(mm) => {
                    owned_entries = mm
                        .collect_entries_checked()
                        .map_err(|_| BuffaBackendError::UnsupportedColdRef)?;
                    &owned_entries
                }
                _ => {
                    return Err(BuffaBackendError::NotAMap {
                        field_number: fd.number(),
                    });
                }
            };
            let mut out = Vec::with_capacity(entries.len());
            for (k, v) in entries.iter() {
                let bk = map_key_for_kind(k, key_kind, fd.number())?;
                let bv = field_value_to_buffa_singular(pool, v, val_kind, fd.number())?;
                out.push((bk, bv));
            }
            Ok(BuffaValue::Map(MapValue::from_entries(out)))
        }
        FieldKind::List(elem_kind) => {
            let FieldValue::Repeated(items) = val else {
                return Err(BuffaBackendError::NotRepeated {
                    field_number: fd.number(),
                });
            };
            let mut out = Vec::with_capacity(items.len());
            for item in items.iter() {
                out.push(field_value_to_buffa_singular(
                    pool,
                    item,
                    elem_kind,
                    fd.number(),
                )?);
            }
            Ok(BuffaValue::List(out))
        }
        FieldKind::Singular(sk) => field_value_to_buffa_singular(pool, val, sk, fd.number()),
    }
}

fn ensure_container_or_message_mut(
    msg: &mut DynamicMessage,
    field_number: u32,
) -> Result<&mut BuffaValue, BuffaBackendError> {
    if msg.field_by_number(field_number).is_none() {
        let pool = Arc::clone(msg.pool());
        let fd = pool
            .message(msg.message_index())
            .field(field_number)
            .ok_or_else(|| BuffaBackendError::UnknownField {
                message: pool.message(msg.message_index()).full_name().to_owned(),
                field_number,
            })?;
        let default_val = match fd.kind() {
            FieldKind::Singular(SingularKind::Message(sub_idx)) => {
                BuffaValue::Message(DynamicMessage::new(Arc::clone(&pool), sub_idx))
            }
            FieldKind::List(_) => BuffaValue::List(Vec::new()),
            FieldKind::Map { .. } => BuffaValue::Map(MapValue::from_entries(Vec::new())),
            FieldKind::Singular(_) => {
                return Err(BuffaBackendError::NotAMessage { field_number });
            }
        };
        msg.try_set(fd, default_val)?;
    }
    Ok(msg
        .field_by_number_mut(field_number)
        .expect("field just initialized"))
}

fn apply_steps_buffa(
    msg: &mut DynamicMessage,
    steps: &[PathStep],
    op: &EditOp,
) -> Result<(), BuffaBackendError> {
    let (head, tail) = steps.split_first().ok_or(BuffaBackendError::EmptyPath)?;
    let pool = Arc::clone(msg.pool());
    let desc = pool.message(msg.message_index());
    let fd = desc
        .field(head.field_number)
        .ok_or_else(|| BuffaBackendError::UnknownField {
            message: desc.full_name().to_owned(),
            field_number: head.field_number,
        })?;

    if tail.is_empty() {
        match &head.subscript {
            None => match op {
                EditOp::Set(fv) => {
                    let bv = field_value_to_buffa_field(&pool, fv, fd)?;
                    msg.try_set(fd, bv)?;
                }
                EditOp::Remove => {
                    msg.clear(fd);
                }
                _ => {
                    return Err(BuffaBackendError::TypeMismatch {
                        field_number: head.field_number,
                        detail: "unsupported EditOp".into(),
                    });
                }
            },
            Some(Subscript::Index(idx)) => {
                let FieldKind::List(elem_kind) = fd.kind() else {
                    return Err(BuffaBackendError::NotRepeated {
                        field_number: head.field_number,
                    });
                };
                let BuffaValue::List(items) =
                    ensure_container_or_message_mut(msg, head.field_number)?
                else {
                    return Err(BuffaBackendError::NotRepeated {
                        field_number: head.field_number,
                    });
                };
                if *idx >= items.len() {
                    return Err(BuffaBackendError::IndexOutOfBounds {
                        index: *idx,
                        len: items.len(),
                    });
                }
                match op {
                    EditOp::Set(fv) => {
                        items[*idx] =
                            field_value_to_buffa_singular(&pool, fv, elem_kind, head.field_number)?;
                    }
                    EditOp::Remove => {
                        items.remove(*idx);
                    }
                    _ => {
                        return Err(BuffaBackendError::TypeMismatch {
                            field_number: head.field_number,
                            detail: "unsupported EditOp".into(),
                        });
                    }
                }
            }
            Some(Subscript::Key(k)) => {
                let FieldKind::Map {
                    key: key_kind,
                    value: val_kind,
                } = fd.kind()
                else {
                    return Err(BuffaBackendError::NotAMap {
                        field_number: head.field_number,
                    });
                };
                let bk = map_key_for_kind(k, key_kind, head.field_number)?;
                let BuffaValue::Map(entries) =
                    ensure_container_or_message_mut(msg, head.field_number)?
                else {
                    return Err(BuffaBackendError::NotAMap {
                        field_number: head.field_number,
                    });
                };
                match op {
                    EditOp::Set(fv) => {
                        let bv =
                            field_value_to_buffa_singular(&pool, fv, val_kind, head.field_number)?;
                        entries.insert(bk, bv);
                    }
                    EditOp::Remove => {
                        let mut vec = std::mem::take(entries).into_entries();
                        vec.retain(|(ek, _)| ek != &bk);
                        *entries = MapValue::from_entries(vec);
                    }
                    _ => {
                        return Err(BuffaBackendError::TypeMismatch {
                            field_number: head.field_number,
                            detail: "unsupported EditOp".into(),
                        });
                    }
                }
            }
            Some(s @ (Subscript::Wildcard | Subscript::Range(_))) => {
                return Err(BuffaBackendError::InexactSubscript {
                    field_number: head.field_number,
                    kind: s.kind(),
                });
            }
        }
        return Ok(());
    }

    // Descend into nested submessage.
    match &head.subscript {
        None => {
            if !matches!(fd.kind(), FieldKind::Singular(SingularKind::Message(_))) {
                return Err(BuffaBackendError::NotAMessage {
                    field_number: head.field_number,
                });
            }
            let BuffaValue::Message(child) =
                ensure_container_or_message_mut(msg, head.field_number)?
            else {
                return Err(BuffaBackendError::NotAMessage {
                    field_number: head.field_number,
                });
            };
            apply_steps_buffa(child, tail, op)
        }
        Some(Subscript::Index(idx)) => {
            let FieldKind::List(_) = fd.kind() else {
                return Err(BuffaBackendError::NotRepeated {
                    field_number: head.field_number,
                });
            };
            let BuffaValue::List(items) = ensure_container_or_message_mut(msg, head.field_number)?
            else {
                return Err(BuffaBackendError::NotRepeated {
                    field_number: head.field_number,
                });
            };
            let len = items.len();
            let item = items
                .get_mut(*idx)
                .ok_or(BuffaBackendError::IndexOutOfBounds { index: *idx, len })?;
            let BuffaValue::Message(child) = item else {
                return Err(BuffaBackendError::NotAMessage {
                    field_number: head.field_number,
                });
            };
            apply_steps_buffa(child, tail, op)
        }
        Some(Subscript::Key(k)) => {
            let FieldKind::Map {
                key: key_kind,
                value: val_kind,
            } = fd.kind()
            else {
                return Err(BuffaBackendError::NotAMap {
                    field_number: head.field_number,
                });
            };
            let bk = map_key_for_kind(k, key_kind, head.field_number)?;
            let BuffaValue::Map(entries) = ensure_container_or_message_mut(msg, head.field_number)?
            else {
                return Err(BuffaBackendError::NotAMap {
                    field_number: head.field_number,
                });
            };
            let mut vec = std::mem::take(entries).into_entries();
            let pos = if let Some(pos) = vec.iter().position(|(ek, _)| ek == &bk) {
                pos
            } else {
                let default_v = match val_kind {
                    SingularKind::Message(sub_idx) => {
                        BuffaValue::Message(DynamicMessage::new(Arc::clone(&pool), sub_idx))
                    }
                    _ => BuffaValue::Bool(false),
                };
                vec.push((bk, default_v));
                vec.len() - 1
            };
            let res = match &mut vec[pos].1 {
                BuffaValue::Message(child) => apply_steps_buffa(child, tail, op),
                _ => Err(BuffaBackendError::NotAMessage {
                    field_number: head.field_number,
                }),
            };
            *entries = MapValue::from_entries(vec);
            res
        }
        Some(s @ (Subscript::Wildcard | Subscript::Range(_))) => {
            Err(BuffaBackendError::InexactSubscript {
                field_number: head.field_number,
                kind: s.kind(),
            })
        }
    }
}
