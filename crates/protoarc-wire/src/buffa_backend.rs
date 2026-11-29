use std::borrow::Cow;
use std::collections::HashMap;

use buffa::encoding::encode_varint;
use buffa::unknown_fields::UnknownFieldData;
use buffa_reflect::{
    DynamicMessage, FieldDescriptor, Kind, MapKey as BuffaMapKey, MessageDescriptor,
    Value as BuffaValue,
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
    #[error("buffa set field error: {0}")]
    SetField(#[from] buffa_reflect::SetFieldError),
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

/// Schema handle wrapping a `buffa_reflect::MessageDescriptor` for [`WireCodec`] dispatch
/// across [`ProtoArc`] and [`BuffaTree`].
#[derive(Debug, Clone)]
pub struct ProtoSchema(pub MessageDescriptor);

/// Schema marker for schema-less raw wire codecs (`from_wire_raw` / `to_wire_raw`).
#[derive(Debug, Clone, Copy, Default)]
pub struct RawWireSchema;

/// Naive `buffa_reflect::DynamicMessage` backend implementing [`ProtoTree`], [`RootedTree`],
/// [`NodeView`], and [`WireCodec`].
///
/// Serves both as a non-COW reference backend and as a direct apples-to-apples benchmark
/// baseline against [`protoarc_tree::ProtoArc`] and [`protoarc_tree::StoreBackedTree`].
#[derive(Debug, Clone, PartialEq)]
pub struct BuffaTree {
    msg: DynamicMessage,
    /// The hash algorithm and chunk configuration roots are computed with (the list
    /// collection threshold and chunk size are format constants; core/E5.0.2).
    tree: TreeDesc,
}

/// The descriptor the schema-only [`WireCodec`] decode uses: SHA-256, mode `NONE` and the
/// provisional chunk configuration, as `ProtoArc`'s schema-only `WireCodec` decode builds its
/// nodes with.
fn wire_codec_tree_desc() -> TreeDesc {
    TreeDesc::sha256(RedactionMode::None, provisional_chunk_config())
}

impl BuffaTree {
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

impl WireCodec<MessageDescriptor> for BuffaTree {
    type Error = BuffaBackendError;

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

impl WireCodec<ProtoSchema> for BuffaTree {
    type Error = BuffaBackendError;

    fn decode_wire(schema: &ProtoSchema, bytes: &[u8]) -> Result<Self, Self::Error> {
        Self::decode_wire(&schema.0, bytes)
    }

    fn encode_wire(&self, schema: &ProtoSchema) -> Result<Vec<u8>, Self::Error> {
        self.encode_wire(&schema.0)
    }
}

impl WireCodec<(MessageDescriptor, TreeDesc)> for BuffaTree {
    type Error = BuffaBackendError;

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
    if !msg.has_field(fd) {
        return false;
    }
    match val {
        BuffaValue::List(items) => !items.is_empty(),
        BuffaValue::Map(entries) => !entries.is_empty(),
        _ => true,
    }
}

fn buffa_sorted_fields(msg: &DynamicMessage) -> Vec<(FieldDescriptor, &BuffaValue)> {
    let mut fields: Vec<(FieldDescriptor, &BuffaValue)> = msg
        .fields()
        .filter(|(fd, v)| buffa_field_present(msg, fd, v))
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
            .fields()
            .filter(|(fd, v)| buffa_field_present(self.0, fd, v))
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
                BuffaValue::Bytes(b) => visitor.visit_bytes(fnum, b.as_ref())?,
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
        self.0.unknown_fields().map(|(_, s)| s.len()).sum()
    }

    fn visit_unknown<V: UnknownVisitor>(&self, visitor: &mut V) -> Result<(), V::Error> {
        for (fnum, set) in self.0.unknown_fields() {
            for uf in set.iter() {
                match &uf.data {
                    UnknownFieldData::Varint(v) => {
                        let mut buf = Vec::with_capacity(10);
                        encode_varint(*v, &mut buf);
                        visitor.visit_unknown(fnum, WireType::Varint, &buf)?;
                    }
                    UnknownFieldData::Fixed64(v) => {
                        visitor.visit_unknown(fnum, WireType::Fixed64, &v.to_le_bytes())?;
                    }
                    UnknownFieldData::Fixed32(v) => {
                        visitor.visit_unknown(fnum, WireType::Fixed32, &v.to_le_bytes())?;
                    }
                    UnknownFieldData::LengthDelimited(b) => {
                        visitor.visit_unknown(fnum, WireType::LengthDelimited, b.as_ref())?;
                    }
                    UnknownFieldData::Group(_) => {
                        return Err(RuleError::InvalidWireType(3).into());
                    }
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

struct BuffaMapView<'a>(&'a HashMap<BuffaMapKey, BuffaValue>);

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
        BuffaValue::Bytes(b) => visitor.visit_bytes(b.as_ref()),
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
        BuffaValue::Bytes(b) => ValueView::Bytes(Cow::Borrowed(b.as_ref())),
        BuffaValue::String(s) => ValueView::String(Cow::Borrowed(s.as_str())),
        BuffaValue::Message(_) => ValueView::Message,
        BuffaValue::List(items) => ValueView::Repeated(items.len()),
        BuffaValue::Map(entries) => ValueView::Map(entries.len()),
    }
}

fn get_present_field_ref(msg: &DynamicMessage, number: u32) -> Option<&BuffaValue> {
    msg.fields()
        .find(|(fd, v)| fd.number() == number && buffa_field_present(msg, fd, v))
        .map(|(_, v)| v)
}

fn lookup_buffa_map<'a>(
    entries: &'a HashMap<BuffaMapKey, BuffaValue>,
    key: &MapKey,
) -> Option<&'a BuffaValue> {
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
        MapKey::String(s) => entries.get(&BuffaMapKey::String(s.clone())),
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
    kind: &Kind,
    field_number: u32,
) -> Result<BuffaMapKey, BuffaBackendError> {
    match (key, kind) {
        (MapKey::Bool(b), Kind::Bool) => Ok(BuffaMapKey::Bool(*b)),
        (MapKey::Int(v), Kind::Int32 | Kind::Sint32 | Kind::Sfixed32) => {
            let i = i32::try_from(*v).map_err(|_| BuffaBackendError::TypeMismatch {
                field_number,
                detail: format!("int32 map key out of range: {v}"),
            })?;
            Ok(BuffaMapKey::I32(i))
        }
        (MapKey::Int(v), Kind::Int64 | Kind::Sint64 | Kind::Sfixed64) => Ok(BuffaMapKey::I64(*v)),
        (MapKey::Uint(v), Kind::Uint32 | Kind::Fixed32) => {
            let u = u32::try_from(*v).map_err(|_| BuffaBackendError::TypeMismatch {
                field_number,
                detail: format!("uint32 map key out of range: {v}"),
            })?;
            Ok(BuffaMapKey::U32(u))
        }
        (MapKey::Uint(v), Kind::Uint64 | Kind::Fixed64) => Ok(BuffaMapKey::U64(*v)),
        (MapKey::String(s), Kind::String) => Ok(BuffaMapKey::String(s.clone())),
        _ => Err(BuffaBackendError::TypeMismatch {
            field_number,
            detail: format!("incompatible map key {key:?} for kind {kind:?}"),
        }),
    }
}

fn field_value_to_buffa_singular(
    val: &FieldValue,
    kind: &Kind,
    field_number: u32,
) -> Result<BuffaValue, BuffaBackendError> {
    match (val, kind) {
        (FieldValue::Scalar(Scalar::Bool(b)), Kind::Bool) => Ok(BuffaValue::Bool(*b)),
        (FieldValue::Scalar(Scalar::Int32(v)), Kind::Int32 | Kind::Sint32 | Kind::Sfixed32) => {
            Ok(BuffaValue::I32(*v))
        }
        (FieldValue::Scalar(Scalar::Int64(v)), Kind::Int64 | Kind::Sint64 | Kind::Sfixed64) => {
            Ok(BuffaValue::I64(*v))
        }
        (FieldValue::Scalar(Scalar::Uint32(v)), Kind::Uint32 | Kind::Fixed32) => {
            Ok(BuffaValue::U32(*v))
        }
        (FieldValue::Scalar(Scalar::Uint64(v)), Kind::Uint64 | Kind::Fixed64) => {
            Ok(BuffaValue::U64(*v))
        }
        (FieldValue::Scalar(Scalar::Float(v)), Kind::Float) => Ok(BuffaValue::F32(*v)),
        (FieldValue::Scalar(Scalar::Double(v)), Kind::Double) => Ok(BuffaValue::F64(*v)),
        (FieldValue::Scalar(Scalar::Enum(v)), Kind::Enum(_)) => Ok(BuffaValue::EnumNumber(*v)),
        (FieldValue::Bytes(b), Kind::Bytes) => Ok(BuffaValue::Bytes(b.clone())),
        (FieldValue::String(s), Kind::String) => Ok(BuffaValue::String(s.as_ref().to_owned())),
        (FieldValue::Message(NodeRef::Hot(child)), Kind::Message(desc)) => {
            let mut dm = DynamicMessage::new(desc.clone());
            for (&fnum, fv) in child.fields() {
                let fd = desc.get_field_by_number(fnum).ok_or_else(|| {
                    BuffaBackendError::UnknownField {
                        message: desc.full_name().to_owned(),
                        field_number: fnum,
                    }
                })?;
                let bv = field_value_to_buffa_field(fv, &fd)?;
                dm.try_set_field(&fd, bv)?;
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
    val: &FieldValue,
    fd: &FieldDescriptor,
) -> Result<BuffaValue, BuffaBackendError> {
    if fd.is_map() {
        let FieldValue::Map(entries) = val else {
            return Err(BuffaBackendError::NotAMap {
                field_number: fd.number(),
            });
        };
        let Kind::Message(entry_desc) = fd.kind() else {
            return Err(BuffaBackendError::NotAMap {
                field_number: fd.number(),
            });
        };
        let key_kind = entry_desc
            .get_field_by_number(1)
            .ok_or(BuffaBackendError::NotAMap {
                field_number: fd.number(),
            })?
            .kind();
        let val_kind = entry_desc
            .get_field_by_number(2)
            .ok_or(BuffaBackendError::NotAMap {
                field_number: fd.number(),
            })?
            .kind();
        let mut out = HashMap::with_capacity(entries.len());
        for (k, v) in entries.iter() {
            let bk = map_key_for_kind(k, &key_kind, fd.number())?;
            let bv = field_value_to_buffa_singular(v, &val_kind, fd.number())?;
            out.insert(bk, bv);
        }
        return Ok(BuffaValue::Map(out));
    }
    if fd.is_list() {
        let FieldValue::Repeated(items) = val else {
            return Err(BuffaBackendError::NotRepeated {
                field_number: fd.number(),
            });
        };
        let elem_kind = fd.kind();
        let mut out = Vec::with_capacity(items.len());
        for item in items.iter() {
            out.push(field_value_to_buffa_singular(
                item,
                &elem_kind,
                fd.number(),
            )?);
        }
        return Ok(BuffaValue::List(out));
    }
    field_value_to_buffa_singular(val, &fd.kind(), fd.number())
}

fn apply_steps_buffa(
    msg: &mut DynamicMessage,
    steps: &[PathStep],
    op: &EditOp,
) -> Result<(), BuffaBackendError> {
    let (head, tail) = steps.split_first().ok_or(BuffaBackendError::EmptyPath)?;
    let desc = msg.descriptor();
    let fd = desc.get_field_by_number(head.field_number).ok_or_else(|| {
        BuffaBackendError::UnknownField {
            message: desc.full_name().to_owned(),
            field_number: head.field_number,
        }
    })?;

    if tail.is_empty() {
        match &head.subscript {
            None => match op {
                EditOp::Set(fv) => {
                    let bv = field_value_to_buffa_field(fv, &fd)?;
                    msg.try_set_field(&fd, bv)?;
                }
                EditOp::Remove => {
                    msg.clear_field(&fd);
                }
                _ => {
                    return Err(BuffaBackendError::TypeMismatch {
                        field_number: head.field_number,
                        detail: "unsupported EditOp".into(),
                    });
                }
            },
            Some(Subscript::Index(idx)) => {
                if !fd.is_list() {
                    return Err(BuffaBackendError::NotRepeated {
                        field_number: head.field_number,
                    });
                }
                let elem_kind = fd.kind();
                let BuffaValue::List(items) = msg.get_field_mut(&fd) else {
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
                            field_value_to_buffa_singular(fv, &elem_kind, head.field_number)?;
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
                if !fd.is_map() {
                    return Err(BuffaBackendError::NotAMap {
                        field_number: head.field_number,
                    });
                }
                let Kind::Message(entry_desc) = fd.kind() else {
                    return Err(BuffaBackendError::NotAMap {
                        field_number: head.field_number,
                    });
                };
                let key_kind = entry_desc
                    .get_field_by_number(1)
                    .ok_or(BuffaBackendError::NotAMap {
                        field_number: head.field_number,
                    })?
                    .kind();
                let val_kind = entry_desc
                    .get_field_by_number(2)
                    .ok_or(BuffaBackendError::NotAMap {
                        field_number: head.field_number,
                    })?
                    .kind();
                let bk = map_key_for_kind(k, &key_kind, head.field_number)?;
                let BuffaValue::Map(entries) = msg.get_field_mut(&fd) else {
                    return Err(BuffaBackendError::NotAMap {
                        field_number: head.field_number,
                    });
                };
                match op {
                    EditOp::Set(fv) => {
                        let bv = field_value_to_buffa_singular(fv, &val_kind, head.field_number)?;
                        entries.insert(bk, bv);
                    }
                    EditOp::Remove => {
                        entries.remove(&bk);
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
            let BuffaValue::Message(child) = msg.get_field_mut(&fd) else {
                return Err(BuffaBackendError::NotAMessage {
                    field_number: head.field_number,
                });
            };
            apply_steps_buffa(child, tail, op)
        }
        Some(Subscript::Index(idx)) => {
            let BuffaValue::List(items) = msg.get_field_mut(&fd) else {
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
            let Kind::Message(entry_desc) = fd.kind() else {
                return Err(BuffaBackendError::NotAMap {
                    field_number: head.field_number,
                });
            };
            let key_kind = entry_desc
                .get_field_by_number(1)
                .ok_or(BuffaBackendError::NotAMap {
                    field_number: head.field_number,
                })?
                .kind();
            let val_kind = entry_desc
                .get_field_by_number(2)
                .ok_or(BuffaBackendError::NotAMap {
                    field_number: head.field_number,
                })?
                .kind();
            let bk = map_key_for_kind(k, &key_kind, head.field_number)?;
            let BuffaValue::Map(entries) = msg.get_field_mut(&fd) else {
                return Err(BuffaBackendError::NotAMap {
                    field_number: head.field_number,
                });
            };
            let entry = entries.entry(bk).or_insert_with(|| match &val_kind {
                Kind::Message(sub) => BuffaValue::Message(DynamicMessage::new(sub.clone())),
                _ => BuffaValue::Bool(false),
            });
            let BuffaValue::Message(child) = entry else {
                return Err(BuffaBackendError::NotAMessage {
                    field_number: head.field_number,
                });
            };
            apply_steps_buffa(child, tail, op)
        }
        Some(s @ (Subscript::Wildcard | Subscript::Range(_))) => {
            Err(BuffaBackendError::InexactSubscript {
                field_number: head.field_number,
                kind: s.kind(),
            })
        }
    }
}
