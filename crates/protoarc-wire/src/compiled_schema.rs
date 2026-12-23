// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Precompiled descriptor lookup tables (`CompiledSchema`) and digest-keyed registry
//! (`CompiledSchemaRegistry`) for fast runtime protobuf wire decoding without repeated
//! `buffa_descriptor` descriptor walks.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use buffa::encoding::encode_varint;
use buffa_descriptor::{
    DescriptorPool, FieldDescriptor, FieldKind as DescFieldKind, MessageDescriptor, ScalarType,
    SingularKind,
};
use bytes::Bytes;
use protoarc_rule::{MapKey, RedactionMode, Scalar, UnknownField, WireType};
use protoarc_tree::{
    FieldKind, FieldKindTable, FieldValue, MessageId, NodeRef, ProtoArc, ProtoArcObserver,
    ProtoNode, ScalarKind, ValueKind,
};
use sha2::{Digest as _, Sha256};

use crate::wire::{
    MAX_WIRE_DEPTH, WireError, encode_tag, encode_unknown_fields, field_has_explicit_presence,
    is_canonical_default_value, parse_field_number, parse_wire_type, read_varint,
    read_wire_payload, zigzag32 as encode_zigzag32, zigzag64 as encode_zigzag64,
};

const FAST_FIELD_LIMIT: usize = 1024;

/// Primitive or message value kind stored inside a [`CompiledField`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompiledValueKind {
    Double,
    Float,
    Int64,
    Uint64,
    Int32,
    Fixed64,
    Fixed32,
    Bool,
    String,
    Bytes,
    Uint32,
    Sfixed32,
    Sfixed64,
    Sint32,
    Sint64,
    Enum,
    Message(usize),
}

impl CompiledValueKind {
    fn wire_type(self) -> WireType {
        match self {
            Self::Double | Self::Fixed64 | Self::Sfixed64 => WireType::Fixed64,
            Self::Float | Self::Fixed32 | Self::Sfixed32 => WireType::Fixed32,
            Self::Int64
            | Self::Uint64
            | Self::Int32
            | Self::Bool
            | Self::Uint32
            | Self::Sint32
            | Self::Sint64
            | Self::Enum => WireType::Varint,
            Self::String | Self::Bytes | Self::Message(_) => WireType::LengthDelimited,
        }
    }

    fn is_packable(self) -> bool {
        !matches!(self, Self::String | Self::Bytes | Self::Message(_))
    }

    fn default_field_value(self, mode: RedactionMode) -> FieldValue {
        match self {
            Self::Bool => FieldValue::Scalar(Scalar::Bool(false)),
            Self::Int32 | Self::Sfixed32 | Self::Sint32 => FieldValue::Scalar(Scalar::Int32(0)),
            Self::Int64 | Self::Sfixed64 | Self::Sint64 => FieldValue::Scalar(Scalar::Int64(0)),
            Self::Uint32 | Self::Fixed32 => FieldValue::Scalar(Scalar::Uint32(0)),
            Self::Uint64 | Self::Fixed64 => FieldValue::Scalar(Scalar::Uint64(0)),
            Self::Float => FieldValue::Scalar(Scalar::Float(0.0)),
            Self::Double => FieldValue::Scalar(Scalar::Double(0.0)),
            Self::Enum => FieldValue::Scalar(Scalar::Enum(0)),
            Self::String => FieldValue::String(Arc::from("")),
            Self::Bytes => FieldValue::Bytes(Bytes::new()),
            Self::Message(_) => FieldValue::Message(NodeRef::hot(ProtoNode::new(
                mode,
                BTreeMap::new(),
                Vec::new(),
            ))),
        }
    }

    fn to_value_kind(self, ids: &[MessageId]) -> ValueKind {
        match self {
            Self::Bool => ValueKind::Scalar(ScalarKind::Bool),
            Self::Int32 | Self::Sfixed32 | Self::Sint32 => ValueKind::Scalar(ScalarKind::Int32),
            Self::Int64 | Self::Sfixed64 | Self::Sint64 => ValueKind::Scalar(ScalarKind::Int64),
            Self::Uint32 | Self::Fixed32 => ValueKind::Scalar(ScalarKind::Uint32),
            Self::Uint64 | Self::Fixed64 => ValueKind::Scalar(ScalarKind::Uint64),
            Self::Float => ValueKind::Scalar(ScalarKind::Float),
            Self::Double => ValueKind::Scalar(ScalarKind::Double),
            Self::Enum => ValueKind::Scalar(ScalarKind::Enum),
            Self::String => ValueKind::String,
            Self::Bytes => ValueKind::Bytes,
            Self::Message(idx) => ValueKind::Message(ids[idx]),
        }
    }

    fn hash_tag(self) -> u8 {
        match self {
            Self::Double => 1,
            Self::Float => 2,
            Self::Int64 => 3,
            Self::Uint64 => 4,
            Self::Int32 => 5,
            Self::Fixed64 => 6,
            Self::Fixed32 => 7,
            Self::Bool => 8,
            Self::String => 9,
            Self::Bytes => 10,
            Self::Uint32 => 11,
            Self::Sfixed32 => 12,
            Self::Sfixed64 => 13,
            Self::Sint32 => 14,
            Self::Sint64 => 15,
            Self::Enum => 16,
            Self::Message(_) => 17,
        }
    }
}

/// Supported map key types in compiled schema descriptors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompiledMapKeyKind {
    Int32,
    Int64,
    Uint32,
    Uint64,
    Sint32,
    Sint64,
    Fixed32,
    Fixed64,
    Sfixed32,
    Sfixed64,
    Bool,
    String,
}

impl CompiledMapKeyKind {
    fn wire_type(self) -> WireType {
        match self {
            Self::Fixed64 | Self::Sfixed64 => WireType::Fixed64,
            Self::Fixed32 | Self::Sfixed32 => WireType::Fixed32,
            Self::String => WireType::LengthDelimited,
            _ => WireType::Varint,
        }
    }

    fn default_key(self) -> MapKey {
        match self {
            Self::Bool => MapKey::Bool(false),
            Self::Int32
            | Self::Sfixed32
            | Self::Sint32
            | Self::Int64
            | Self::Sfixed64
            | Self::Sint64 => MapKey::Int(0),
            Self::Uint32 | Self::Fixed32 | Self::Uint64 | Self::Fixed64 => MapKey::Uint(0),
            Self::String => MapKey::String(String::new()),
        }
    }

    fn hash_tag(self) -> u8 {
        match self {
            Self::Int32 => 1,
            Self::Int64 => 2,
            Self::Uint32 => 3,
            Self::Uint64 => 4,
            Self::Sint32 => 5,
            Self::Sint64 => 6,
            Self::Fixed32 => 7,
            Self::Fixed64 => 8,
            Self::Sfixed32 => 9,
            Self::Sfixed64 => 10,
            Self::Bool => 11,
            Self::String => 12,
        }
    }
}

/// Cardinality + type specification of a compiled protobuf field.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompiledFieldKind {
    Singular(CompiledValueKind),
    Repeated(CompiledValueKind),
    Map {
        key: CompiledMapKeyKind,
        value: CompiledValueKind,
    },
}

/// Single precompiled field descriptor inside a [`CompiledMessage`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CompiledField {
    pub number: u32,
    pub kind: CompiledFieldKind,
    pub explicit_presence: bool,
    pub is_packed: bool,
    pub oneof_group: Option<u32>,
}

/// Precompiled per-message table offering O(1) slice lookup for field numbers `<= 1024`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompiledMessage {
    pub full_name: String,
    fast_fields: Vec<Option<CompiledField>>,
    overflow_fields: BTreeMap<u32, CompiledField>,
}

impl CompiledMessage {
    /// Look up field metadata by protobuf field number.
    #[inline]
    pub fn get_field(&self, field_number: u32) -> Option<&CompiledField> {
        let idx = field_number as usize;
        if idx < self.fast_fields.len() {
            self.fast_fields[idx].as_ref()
        } else {
            self.overflow_fields.get(&field_number)
        }
    }

    fn iter_fields(&self) -> impl Iterator<Item = &CompiledField> {
        self.fast_fields
            .iter()
            .filter_map(|f| f.as_ref())
            .chain(self.overflow_fields.values())
    }
}

/// Flattened, digest-indexed protobuf message schema compiled once from a `MessageDescriptor`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompiledSchema {
    root_name: String,
    schema_digest: [u8; 32],
    messages: Vec<CompiledMessage>,
}

impl CompiledSchema {
    /// Compile `desc` and all transitively reachable nested message types into flat tables.
    pub fn from_descriptor(
        pool: &DescriptorPool,
        desc: &MessageDescriptor,
    ) -> Result<Self, WireError> {
        let mut messages = Vec::new();
        let mut by_name = HashMap::new();
        let root_id = compile_message_recursive(pool, desc, &mut messages, &mut by_name)?;
        debug_assert_eq!(root_id, 0);
        let schema_digest = compute_compiled_digest(&messages);
        Ok(Self {
            root_name: desc.full_name().to_owned(),
            schema_digest,
            messages,
        })
    }

    /// Root message protobuf full name.
    pub fn root_name(&self) -> &str {
        &self.root_name
    }

    /// Deterministic SHA-256 digest of the compiled schema tables.
    pub fn schema_digest(&self) -> [u8; 32] {
        self.schema_digest
    }

    /// All compiled messages (`messages()[0]` is the root message).
    pub fn messages(&self) -> &[CompiledMessage] {
        &self.messages
    }

    /// Build a [`FieldKindTable`] aligned with [`crate::field_kinds`] and `select` / `drop`
    /// from this compiled schema.
    pub fn to_field_kind_table(
        &self,
    ) -> Result<(FieldKindTable, MessageId), protoarc_tree::ArcError> {
        let mut table = FieldKindTable::new();
        if self.messages.is_empty() {
            let root = table.root();
            return Ok((table, root));
        }
        let mut ids = Vec::with_capacity(self.messages.len());
        ids.push(table.root());
        for _ in 1..self.messages.len() {
            ids.push(table.message());
        }
        for (idx, msg) in self.messages.iter().enumerate() {
            let msg_id = ids[idx];
            for field in msg.iter_fields() {
                let fk = match field.kind {
                    CompiledFieldKind::Singular(vk) => {
                        let value = vk.to_value_kind(&ids);
                        match field.oneof_group {
                            Some(group) => FieldKind::Oneof { group, value },
                            None => FieldKind::Singular(value),
                        }
                    }
                    CompiledFieldKind::Repeated(vk) => FieldKind::List(vk.to_value_kind(&ids)),
                    CompiledFieldKind::Map { value, .. } => {
                        FieldKind::Map(value.to_value_kind(&ids))
                    }
                };
                table.field(msg_id, field.number, fk)?;
            }
        }
        let root = ids[0];
        Ok((table, root))
    }
}

/// Registry storing [`CompiledSchema`]s by SHA-256 `schema_digest` and full message name,
/// supporting atomic hot schema replacement (`replace`).
#[derive(Debug, Default, Clone)]
pub struct CompiledSchemaRegistry {
    by_digest: HashMap<[u8; 32], Arc<CompiledSchema>>,
    by_name: HashMap<String, [u8; 32]>,
}

impl CompiledSchemaRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Register or replace a schema by its `root_name()` and return `(digest, previous_schema)`.
    pub fn replace(&mut self, schema: CompiledSchema) -> ([u8; 32], Option<Arc<CompiledSchema>>) {
        let digest = schema.schema_digest();
        let name = schema.root_name().to_owned();
        let arc = Arc::new(schema);
        let prev = if let Some(old_digest) = self.by_name.insert(name, digest) {
            if old_digest != digest {
                self.by_digest.remove(&old_digest)
            } else {
                self.by_digest.get(&old_digest).cloned()
            }
        } else {
            None
        };
        self.by_digest.insert(digest, arc);
        (digest, prev)
    }

    /// Register a schema and return its digest.
    pub fn register(&mut self, schema: CompiledSchema) -> [u8; 32] {
        self.replace(schema).0
    }

    /// Look up a compiled schema by its SHA-256 `schema_digest`.
    pub fn get_by_digest(&self, digest: &[u8; 32]) -> Option<&Arc<CompiledSchema>> {
        self.by_digest.get(digest)
    }

    /// Look up the active compiled schema registered for `full_name`.
    pub fn get_by_name(&self, full_name: &str) -> Option<&Arc<CompiledSchema>> {
        let digest = self.by_name.get(full_name)?;
        self.by_digest.get(digest)
    }
}

fn compile_value_kind(
    pool: &DescriptorPool,
    kind: SingularKind,
    messages: &mut Vec<CompiledMessage>,
    by_name: &mut HashMap<String, usize>,
) -> Result<CompiledValueKind, WireError> {
    match kind {
        SingularKind::Scalar(ScalarType::Double) => Ok(CompiledValueKind::Double),
        SingularKind::Scalar(ScalarType::Float) => Ok(CompiledValueKind::Float),
        SingularKind::Scalar(ScalarType::Int64) => Ok(CompiledValueKind::Int64),
        SingularKind::Scalar(ScalarType::Uint64) => Ok(CompiledValueKind::Uint64),
        SingularKind::Scalar(ScalarType::Int32) => Ok(CompiledValueKind::Int32),
        SingularKind::Scalar(ScalarType::Fixed64) => Ok(CompiledValueKind::Fixed64),
        SingularKind::Scalar(ScalarType::Fixed32) => Ok(CompiledValueKind::Fixed32),
        SingularKind::Scalar(ScalarType::Bool) => Ok(CompiledValueKind::Bool),
        SingularKind::Scalar(ScalarType::String) => Ok(CompiledValueKind::String),
        SingularKind::Scalar(ScalarType::Bytes) => Ok(CompiledValueKind::Bytes),
        SingularKind::Scalar(ScalarType::Uint32) => Ok(CompiledValueKind::Uint32),
        SingularKind::Scalar(ScalarType::Sfixed32) => Ok(CompiledValueKind::Sfixed32),
        SingularKind::Scalar(ScalarType::Sfixed64) => Ok(CompiledValueKind::Sfixed64),
        SingularKind::Scalar(ScalarType::Sint32) => Ok(CompiledValueKind::Sint32),
        SingularKind::Scalar(ScalarType::Sint64) => Ok(CompiledValueKind::Sint64),
        SingularKind::Enum(_) => Ok(CompiledValueKind::Enum),
        SingularKind::Message(sub_idx) => {
            let sub = pool.message(sub_idx);
            let sub_id = compile_message_recursive(pool, sub, messages, by_name)?;
            Ok(CompiledValueKind::Message(sub_id))
        }
    }
}

fn compile_map_key_kind(kind: ScalarType) -> Result<CompiledMapKeyKind, WireError> {
    match kind {
        ScalarType::Int32 => Ok(CompiledMapKeyKind::Int32),
        ScalarType::Int64 => Ok(CompiledMapKeyKind::Int64),
        ScalarType::Uint32 => Ok(CompiledMapKeyKind::Uint32),
        ScalarType::Uint64 => Ok(CompiledMapKeyKind::Uint64),
        ScalarType::Sint32 => Ok(CompiledMapKeyKind::Sint32),
        ScalarType::Sint64 => Ok(CompiledMapKeyKind::Sint64),
        ScalarType::Fixed32 => Ok(CompiledMapKeyKind::Fixed32),
        ScalarType::Fixed64 => Ok(CompiledMapKeyKind::Fixed64),
        ScalarType::Sfixed32 => Ok(CompiledMapKeyKind::Sfixed32),
        ScalarType::Sfixed64 => Ok(CompiledMapKeyKind::Sfixed64),
        ScalarType::Bool => Ok(CompiledMapKeyKind::Bool),
        ScalarType::String => Ok(CompiledMapKeyKind::String),
        other => Err(WireError::Malformed(format!(
            "unsupported map key kind: {other:?}"
        ))),
    }
}

fn compile_field(
    pool: &DescriptorPool,
    field: &FieldDescriptor,
    oneof_group: Option<u32>,
    messages: &mut Vec<CompiledMessage>,
    by_name: &mut HashMap<String, usize>,
) -> Result<CompiledField, WireError> {
    let explicit_presence = field_has_explicit_presence(field);
    let kind = match field.kind() {
        DescFieldKind::Map { key, value } => {
            let key = compile_map_key_kind(key)?;
            let value = compile_value_kind(pool, value, messages, by_name)?;
            CompiledFieldKind::Map { key, value }
        }
        DescFieldKind::List(elem) => {
            let elem = compile_value_kind(pool, elem, messages, by_name)?;
            CompiledFieldKind::Repeated(elem)
        }
        DescFieldKind::Singular(sk) => {
            let val = compile_value_kind(pool, sk, messages, by_name)?;
            CompiledFieldKind::Singular(val)
        }
    };

    Ok(CompiledField {
        number: field.number(),
        kind,
        explicit_presence,
        is_packed: field.is_packed(),
        oneof_group,
    })
}

fn compile_message_recursive(
    pool: &DescriptorPool,
    desc: &MessageDescriptor,
    messages: &mut Vec<CompiledMessage>,
    by_name: &mut HashMap<String, usize>,
) -> Result<usize, WireError> {
    if let Some(&idx) = by_name.get(desc.full_name()) {
        return Ok(idx);
    }
    let idx = messages.len();
    by_name.insert(desc.full_name().to_owned(), idx);
    messages.push(CompiledMessage {
        full_name: desc.full_name().to_owned(),
        fast_fields: Vec::new(),
        overflow_fields: BTreeMap::new(),
    });

    let mut oneof_ids: BTreeMap<u16, u32> = BTreeMap::new();
    let mut fields_to_place = Vec::new();
    let mut max_fast = 0usize;

    for f in desc.fields() {
        let oneof_group = f
            .oneof_index()
            .filter(|&o_idx| !desc.oneofs()[o_idx as usize].is_synthetic())
            .map(|o_idx| {
                let next_id = oneof_ids.len() as u32;
                *oneof_ids.entry(o_idx).or_insert(next_id)
            });
        let compiled = compile_field(pool, f, oneof_group, messages, by_name)?;
        let num = compiled.number as usize;
        if num <= FAST_FIELD_LIMIT {
            max_fast = max_fast.max(num);
        }
        fields_to_place.push(compiled);
    }

    let mut fast_fields = vec![None; max_fast + 1];
    let mut overflow_fields = BTreeMap::new();
    for cf in fields_to_place {
        let num = cf.number as usize;
        if num <= FAST_FIELD_LIMIT {
            fast_fields[num] = Some(cf);
        } else {
            overflow_fields.insert(cf.number, cf);
        }
    }

    messages[idx].fast_fields = fast_fields;
    messages[idx].overflow_fields = overflow_fields;
    Ok(idx)
}

fn compute_compiled_digest(messages: &[CompiledMessage]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"protoarc:compiled_schema:v1");
    hasher.update((messages.len() as u64).to_le_bytes());
    for msg in messages {
        hasher.update((msg.full_name.len() as u64).to_le_bytes());
        hasher.update(msg.full_name.as_bytes());
        let fields: Vec<&CompiledField> = msg.iter_fields().collect();
        hasher.update((fields.len() as u64).to_le_bytes());
        for cf in fields {
            hasher.update(cf.number.to_le_bytes());
            hasher.update([u8::from(cf.explicit_presence)]);
            match cf.oneof_group {
                Some(g) => {
                    hasher.update([1u8]);
                    hasher.update(g.to_le_bytes());
                }
                None => hasher.update([0u8]),
            }
            match cf.kind {
                CompiledFieldKind::Singular(vk) => {
                    hasher.update([1u8, vk.hash_tag()]);
                    if let CompiledValueKind::Message(id) = vk {
                        hasher.update((id as u64).to_le_bytes());
                    }
                }
                CompiledFieldKind::Repeated(vk) => {
                    hasher.update([2u8, vk.hash_tag()]);
                    if let CompiledValueKind::Message(id) = vk {
                        hasher.update((id as u64).to_le_bytes());
                    }
                }
                CompiledFieldKind::Map { key, value } => {
                    hasher.update([3u8, key.hash_tag(), value.hash_tag()]);
                    if let CompiledValueKind::Message(id) = value {
                        hasher.update((id as u64).to_le_bytes());
                    }
                }
            }
        }
    }
    hasher.finalize().into()
}

// ── Decoder using precompiled flat schema tables ─────────────────────────────

enum CompiledAccField {
    Value(FieldValue),
    Message(CompiledAcc),
    Repeated(Vec<FieldValue>),
    Map(BTreeMap<MapKey, FieldValue>),
}

struct CompiledAcc {
    msg_id: usize,
    fields: BTreeMap<u32, CompiledAccField>,
    unknown: Vec<UnknownField>,
    oneofs: BTreeMap<u32, u32>,
}

impl CompiledAcc {
    fn new(msg_id: usize) -> Self {
        Self {
            msg_id,
            fields: BTreeMap::new(),
            unknown: Vec::new(),
            oneofs: BTreeMap::new(),
        }
    }

    fn into_node(self, schema: &CompiledSchema, mode: RedactionMode) -> ProtoNode {
        let msg = &schema.messages[self.msg_id];
        let mut fields = BTreeMap::new();
        for (num, val) in self.fields {
            let Some(cf) = msg.get_field(num) else {
                continue;
            };
            match val {
                CompiledAccField::Value(fv) => {
                    if !cf.explicit_presence && is_canonical_default_value(&fv) {
                        continue;
                    }
                    fields.insert(num, fv);
                }
                CompiledAccField::Message(sub) => {
                    fields.insert(
                        num,
                        FieldValue::Message(NodeRef::hot(sub.into_node(schema, mode))),
                    );
                }
                CompiledAccField::Repeated(items) => {
                    if !items.is_empty() {
                        fields.insert(num, FieldValue::repeated(items));
                    }
                }
                CompiledAccField::Map(entries) => {
                    if !entries.is_empty() {
                        fields.insert(num, FieldValue::map(entries));
                    }
                }
            }
        }
        ProtoNode::new(mode, fields, self.unknown)
    }
}

/// Decode `bytes` according to a precompiled [`CompiledSchema`] into a [`ProtoArc`] in `mode`.
///
/// Produces bit-identical trees (and SHA-256 `TreeHash`es) to `from_wire` while replacing
/// per-field `MessageDescriptor` reflection lookups with `O(1)` precompiled table indexing.
///
/// Closed enums match `from_wire` in `crate::wire`: any decoded enum varint (including unknown
/// enum numbers) is stored directly as `Scalar::Enum(i)`, whereas typed generated `buffa` structs
/// route out-of-range closed enums into `__buffa_unknown_fields`.
pub fn from_wire_compiled(
    schema: &CompiledSchema,
    bytes: &[u8],
    mode: RedactionMode,
) -> Result<ProtoArc, WireError> {
    let mut acc = CompiledAcc::new(0);
    merge_compiled_bytes(&mut acc, schema, bytes, 0, mode)?;
    Ok(ProtoArc::from_node(Arc::new(acc.into_node(schema, mode))))
}

/// Observed variant of [`from_wire_compiled`].
pub fn from_wire_compiled_observed(
    schema: &CompiledSchema,
    bytes: &[u8],
    mode: RedactionMode,
    observer: &(impl ProtoArcObserver + ?Sized),
) -> Result<ProtoArc, WireError> {
    let arc = from_wire_compiled(schema, bytes, mode)?;
    observer.on_decode(bytes.len(), arc.root().unknown().len());
    Ok(arc)
}

#[inline]
fn next_varint(cursor: &mut &[u8]) -> Result<u64, WireError> {
    Ok(read_varint(cursor)?.0)
}

#[inline]
fn read_len_delimited<'a>(cursor: &mut &'a [u8]) -> Result<&'a [u8], WireError> {
    read_wire_payload(WireType::LengthDelimited, cursor)
}

#[inline]
fn read_fixed32(cursor: &mut &[u8]) -> Result<[u8; 4], WireError> {
    let bytes = read_wire_payload(WireType::Fixed32, cursor)?;
    Ok(bytes.try_into().expect("Fixed32 payload is 4 bytes"))
}

#[inline]
fn read_fixed64(cursor: &mut &[u8]) -> Result<[u8; 8], WireError> {
    let bytes = read_wire_payload(WireType::Fixed64, cursor)?;
    Ok(bytes.try_into().expect("Fixed64 payload is 8 bytes"))
}

#[inline]
fn decode_zigzag32(n: u32) -> i32 {
    ((n >> 1) as i32) ^ -((n & 1) as i32)
}

#[inline]
fn decode_zigzag64(n: u64) -> i64 {
    ((n >> 1) as i64) ^ -((n & 1) as i64)
}

fn decode_singular_value(
    kind: CompiledValueKind,
    schema: &CompiledSchema,
    cursor: &mut &[u8],
    depth: usize,
    mode: RedactionMode,
) -> Result<FieldValue, WireError> {
    match kind {
        CompiledValueKind::Bool => Ok(FieldValue::Scalar(Scalar::Bool(next_varint(cursor)? != 0))),
        CompiledValueKind::Int32 => Ok(FieldValue::Scalar(Scalar::Int32(
            next_varint(cursor)? as i32
        ))),
        CompiledValueKind::Uint32 => Ok(FieldValue::Scalar(Scalar::Uint32(
            next_varint(cursor)? as u32
        ))),
        CompiledValueKind::Sint32 => Ok(FieldValue::Scalar(Scalar::Int32(decode_zigzag32(
            next_varint(cursor)? as u32,
        )))),
        CompiledValueKind::Enum => Ok(FieldValue::Scalar(
            Scalar::Enum(next_varint(cursor)? as i32),
        )),
        CompiledValueKind::Int64 => Ok(FieldValue::Scalar(Scalar::Int64(
            next_varint(cursor)? as i64
        ))),
        CompiledValueKind::Uint64 => Ok(FieldValue::Scalar(Scalar::Uint64(next_varint(cursor)?))),
        CompiledValueKind::Sint64 => Ok(FieldValue::Scalar(Scalar::Int64(decode_zigzag64(
            next_varint(cursor)?,
        )))),
        CompiledValueKind::Fixed32 => Ok(FieldValue::Scalar(Scalar::Uint32(u32::from_le_bytes(
            read_fixed32(cursor)?,
        )))),
        CompiledValueKind::Sfixed32 => Ok(FieldValue::Scalar(Scalar::Int32(i32::from_le_bytes(
            read_fixed32(cursor)?,
        )))),
        CompiledValueKind::Float => Ok(FieldValue::Scalar(Scalar::Float(f32::from_le_bytes(
            read_fixed32(cursor)?,
        )))),
        CompiledValueKind::Fixed64 => Ok(FieldValue::Scalar(Scalar::Uint64(u64::from_le_bytes(
            read_fixed64(cursor)?,
        )))),
        CompiledValueKind::Sfixed64 => Ok(FieldValue::Scalar(Scalar::Int64(i64::from_le_bytes(
            read_fixed64(cursor)?,
        )))),
        CompiledValueKind::Double => Ok(FieldValue::Scalar(Scalar::Double(f64::from_le_bytes(
            read_fixed64(cursor)?,
        )))),
        CompiledValueKind::Bytes => {
            let b = read_len_delimited(cursor)?;
            Ok(FieldValue::Bytes(Bytes::copy_from_slice(b)))
        }
        CompiledValueKind::String => {
            let b = read_len_delimited(cursor)?;
            let s = std::str::from_utf8(b).map_err(|_| WireError::InvalidUtf8)?;
            Ok(FieldValue::String(Arc::from(s)))
        }
        CompiledValueKind::Message(sub_id) => {
            let payload = read_len_delimited(cursor)?;
            let mut sub = CompiledAcc::new(sub_id);
            merge_compiled_bytes(&mut sub, schema, payload, depth, mode)?;
            Ok(FieldValue::Message(NodeRef::hot(
                sub.into_node(schema, mode),
            )))
        }
    }
}

fn decode_map_key(kind: CompiledMapKeyKind, cursor: &mut &[u8]) -> Result<MapKey, WireError> {
    match kind {
        CompiledMapKeyKind::Bool => Ok(MapKey::Bool(next_varint(cursor)? != 0)),
        CompiledMapKeyKind::Int32 => Ok(MapKey::Int(i64::from(next_varint(cursor)? as i32))),
        CompiledMapKeyKind::Sint32 => Ok(MapKey::Int(i64::from(decode_zigzag32(
            next_varint(cursor)? as u32,
        )))),
        CompiledMapKeyKind::Sfixed32 => Ok(MapKey::Int(i64::from(i32::from_le_bytes(
            read_fixed32(cursor)?,
        )))),
        CompiledMapKeyKind::Int64 => Ok(MapKey::Int(next_varint(cursor)? as i64)),
        CompiledMapKeyKind::Sint64 => Ok(MapKey::Int(decode_zigzag64(next_varint(cursor)?))),
        CompiledMapKeyKind::Sfixed64 => Ok(MapKey::Int(i64::from_le_bytes(read_fixed64(cursor)?))),
        CompiledMapKeyKind::Uint32 => Ok(MapKey::Uint(u64::from(next_varint(cursor)? as u32))),
        CompiledMapKeyKind::Fixed32 => Ok(MapKey::Uint(u64::from(u32::from_le_bytes(
            read_fixed32(cursor)?,
        )))),
        CompiledMapKeyKind::Uint64 => Ok(MapKey::Uint(next_varint(cursor)?)),
        CompiledMapKeyKind::Fixed64 => Ok(MapKey::Uint(u64::from_le_bytes(read_fixed64(cursor)?))),
        CompiledMapKeyKind::String => {
            let b = read_len_delimited(cursor)?;
            let s = std::str::from_utf8(b).map_err(|_| WireError::InvalidUtf8)?;
            Ok(MapKey::String(s.to_owned()))
        }
    }
}

fn decode_map_entry(
    map_field_number: u32,
    key_kind: CompiledMapKeyKind,
    val_kind: CompiledValueKind,
    schema: &CompiledSchema,
    payload: &[u8],
    depth: usize,
    mode: RedactionMode,
) -> Result<(MapKey, FieldValue), WireError> {
    if depth > MAX_WIRE_DEPTH {
        return Err(WireError::MaxDepthExceeded(MAX_WIRE_DEPTH));
    }
    let mut cursor = payload;
    let mut key: Option<MapKey> = None;
    let mut val_msg: Option<CompiledAcc> = None;
    let mut val_other: Option<FieldValue> = None;

    while !cursor.is_empty() {
        let tag = next_varint(&mut cursor)?;
        let num = parse_field_number(tag)?;
        let wt = parse_wire_type(tag)?;

        match num {
            1 => {
                let expected = key_kind.wire_type();
                if wt != expected {
                    return Err(WireError::WireTypeMismatch {
                        field_number: 1,
                        expected,
                        actual: wt,
                    });
                }
                key = Some(decode_map_key(key_kind, &mut cursor)?);
            }
            2 => {
                let expected = val_kind.wire_type();
                if wt != expected {
                    return Err(WireError::WireTypeMismatch {
                        field_number: 2,
                        expected,
                        actual: wt,
                    });
                }
                if let CompiledValueKind::Message(sub_id) = val_kind {
                    let sub_payload = read_len_delimited(&mut cursor)?;
                    let acc = val_msg.get_or_insert_with(|| CompiledAcc::new(sub_id));
                    merge_compiled_bytes(acc, schema, sub_payload, depth + 1, mode)?;
                } else {
                    val_other = Some(decode_singular_value(
                        val_kind,
                        schema,
                        &mut cursor,
                        depth + 1,
                        mode,
                    )?);
                }
            }
            other => {
                return Err(WireError::UnknownFieldInMapEntry {
                    field_number: map_field_number,
                    entry_field_number: other,
                });
            }
        }
    }

    let key = key.unwrap_or_else(|| key_kind.default_key());
    let val = if let Some(acc) = val_msg {
        FieldValue::Message(NodeRef::hot(acc.into_node(schema, mode)))
    } else if let Some(fv) = val_other {
        fv
    } else {
        val_kind.default_field_value(mode)
    };
    Ok((key, val))
}

fn merge_compiled_bytes(
    acc: &mut CompiledAcc,
    schema: &CompiledSchema,
    bytes: &[u8],
    depth: usize,
    mode: RedactionMode,
) -> Result<(), WireError> {
    if depth > MAX_WIRE_DEPTH {
        return Err(WireError::MaxDepthExceeded(MAX_WIRE_DEPTH));
    }
    let msg = &schema.messages[acc.msg_id];
    let mut cursor = bytes;

    while !cursor.is_empty() {
        let tag = next_varint(&mut cursor)?;
        let field_number = parse_field_number(tag)?;
        let wire_type = parse_wire_type(tag)?;

        let Some(&field) = msg.get_field(field_number) else {
            let payload = read_wire_payload(wire_type, &mut cursor)?;
            acc.unknown.push(UnknownField {
                field_number,
                wire_type,
                raw_bytes: payload.to_vec(),
            });
            continue;
        };

        if let Some(group) = field.oneof_group {
            if let Some(&prev_member) = acc.oneofs.get(&group)
                && prev_member != field_number
            {
                acc.fields.remove(&prev_member);
            }
            acc.oneofs.insert(group, field_number);
        }

        match field.kind {
            CompiledFieldKind::Map { key, value } => {
                if wire_type != WireType::LengthDelimited {
                    return Err(WireError::WireTypeMismatch {
                        field_number,
                        expected: WireType::LengthDelimited,
                        actual: wire_type,
                    });
                }
                let payload = read_len_delimited(&mut cursor)?;
                let (k, v) =
                    decode_map_entry(field_number, key, value, schema, payload, depth + 1, mode)?;
                let entry = acc
                    .fields
                    .entry(field_number)
                    .or_insert_with(|| CompiledAccField::Map(BTreeMap::new()));
                let CompiledAccField::Map(map) = entry else {
                    unreachable!()
                };
                map.insert(k, v);
            }
            CompiledFieldKind::Repeated(elem_kind) => {
                if elem_kind.is_packable() && wire_type == WireType::LengthDelimited {
                    let payload = read_len_delimited(&mut cursor)?;
                    let entry = acc
                        .fields
                        .entry(field_number)
                        .or_insert_with(|| CompiledAccField::Repeated(Vec::new()));
                    let CompiledAccField::Repeated(list) = entry else {
                        unreachable!()
                    };
                    let mut pcur = payload;
                    while !pcur.is_empty() {
                        list.push(decode_singular_value(
                            elem_kind,
                            schema,
                            &mut pcur,
                            depth + 1,
                            mode,
                        )?);
                    }
                } else {
                    let expected = elem_kind.wire_type();
                    if wire_type != expected {
                        return Err(WireError::WireTypeMismatch {
                            field_number,
                            expected,
                            actual: wire_type,
                        });
                    }
                    let item =
                        decode_singular_value(elem_kind, schema, &mut cursor, depth + 1, mode)?;
                    let entry = acc
                        .fields
                        .entry(field_number)
                        .or_insert_with(|| CompiledAccField::Repeated(Vec::new()));
                    let CompiledAccField::Repeated(list) = entry else {
                        unreachable!()
                    };
                    list.push(item);
                }
            }
            CompiledFieldKind::Singular(val_kind) => {
                let expected = val_kind.wire_type();
                if wire_type != expected {
                    return Err(WireError::WireTypeMismatch {
                        field_number,
                        expected,
                        actual: wire_type,
                    });
                }
                if let CompiledValueKind::Message(sub_id) = val_kind {
                    let payload = read_len_delimited(&mut cursor)?;
                    match acc.fields.get_mut(&field_number) {
                        Some(CompiledAccField::Message(existing)) => {
                            merge_compiled_bytes(existing, schema, payload, depth + 1, mode)?;
                        }
                        _ => {
                            let mut sub = CompiledAcc::new(sub_id);
                            merge_compiled_bytes(&mut sub, schema, payload, depth + 1, mode)?;
                            acc.fields
                                .insert(field_number, CompiledAccField::Message(sub));
                        }
                    }
                } else {
                    let fv = decode_singular_value(val_kind, schema, &mut cursor, depth + 1, mode)?;
                    acc.fields.insert(field_number, CompiledAccField::Value(fv));
                }
            }
        }
    }

    Ok(())
}

// ── Encoder using precompiled flat schema tables ─────────────────────────────

/// Encode a [`ProtoArc`] back into protobuf wire bytes according to a precompiled [`CompiledSchema`].
///
/// Produces wire bytes whose structural decode and SHA-256 `TreeHash` match `ExactScheme`.
/// Redacted `Stub` values (field stubs, list element/chunk stubs, and map entry stubs) are omitted
/// on the wire identically to [`crate::scheme::to_wire_with_scheme`]. Cold nodes and cold
/// collections return `Err(WireError::ColdNodeCannotEncode)`.
pub fn to_wire_compiled(schema: &CompiledSchema, arc: &ProtoArc) -> Result<Vec<u8>, WireError> {
    let mut out = Vec::new();
    encode_compiled_node(schema, 0, arc.root(), false, &mut out)?;
    Ok(out)
}

/// Encode a [`ProtoArc`] using a [`CompiledSchema`], keeping unknown fields appended in order and
/// following each repeated field's declared packing (`cf.is_packed`).
///
/// Matches [`crate::scheme::DeclaredScheme::encode_node`] byte-for-byte.
pub fn to_wire_compiled_declared(
    schema: &CompiledSchema,
    arc: &ProtoArc,
) -> Result<Vec<u8>, WireError> {
    let mut out = Vec::new();
    encode_compiled_node(schema, 0, arc.root(), true, &mut out)?;
    Ok(out)
}

fn encode_compiled_node(
    schema: &CompiledSchema,
    msg_id: usize,
    node: &ProtoNode,
    declared_packing: bool,
    out: &mut Vec<u8>,
) -> Result<(), WireError> {
    let msg = &schema.messages[msg_id];
    for (&field_number, value) in node.fields() {
        let Some(&cf) = msg.get_field(field_number) else {
            return Err(WireError::Malformed(format!(
                "unknown field number {field_number} in {}",
                msg.full_name
            )));
        };
        encode_compiled_field(schema, msg, cf, value, declared_packing, out)?;
    }
    encode_unknown_fields(node.unknown(), out);
    Ok(())
}

fn encode_compiled_field(
    schema: &CompiledSchema,
    msg: &CompiledMessage,
    cf: CompiledField,
    value: &FieldValue,
    declared_packing: bool,
    out: &mut Vec<u8>,
) -> Result<(), WireError> {
    if matches!(value, FieldValue::Stub(_)) {
        return Ok(());
    }
    match cf.kind {
        CompiledFieldKind::Map {
            key: key_kind,
            value: val_kind,
        } => {
            let owned_entries;
            let entries: &BTreeMap<MapKey, FieldValue> = match value {
                FieldValue::Map(entries) => entries.as_ref(),
                FieldValue::MerkleMap(mm) => {
                    owned_entries = mm
                        .collect_entries_checked()
                        .map_err(|_| WireError::ColdNodeCannotEncode)?;
                    &owned_entries
                }
                _ => {
                    return Err(WireError::Malformed(format!(
                        "expected map value for field {} in {}",
                        cf.number, msg.full_name
                    )));
                }
            };
            let mut entry_buf = Vec::new();
            for (k, v) in entries
                .iter()
                .filter(|(_, v)| !matches!(v, FieldValue::Stub(_)))
            {
                entry_buf.clear();
                encode_compiled_map_key(key_kind, k, &mut entry_buf)?;
                encode_compiled_singular(schema, 2, val_kind, v, declared_packing, &mut entry_buf)?;
                encode_tag(cf.number, WireType::LengthDelimited, out);
                encode_varint(entry_buf.len() as u64, out);
                out.extend_from_slice(&entry_buf);
            }
            Ok(())
        }
        CompiledFieldKind::Repeated(elem_kind) => match value {
            FieldValue::ColdRepeated(_) => Err(WireError::ColdNodeCannotEncode),
            FieldValue::Repeated(items) => {
                let live_items: Vec<&FieldValue> = items
                    .iter()
                    .filter(|item| !matches!(item, FieldValue::Stub(_)))
                    .collect();
                if live_items.is_empty() {
                    return Ok(());
                }
                let should_pack = if declared_packing {
                    cf.is_packed && elem_kind.is_packable()
                } else {
                    elem_kind.is_packable()
                };
                if should_pack {
                    let mut packed = Vec::new();
                    for item in live_items {
                        let FieldValue::Scalar(s) = item else {
                            return Err(WireError::Malformed(format!(
                                "expected scalar element in packed field {}",
                                cf.number
                            )));
                        };
                        write_compiled_scalar(elem_kind, *s, &mut packed)?;
                    }
                    encode_tag(cf.number, WireType::LengthDelimited, out);
                    encode_varint(packed.len() as u64, out);
                    out.extend_from_slice(&packed);
                } else {
                    for item in live_items {
                        encode_compiled_singular(
                            schema,
                            cf.number,
                            elem_kind,
                            item,
                            declared_packing,
                            out,
                        )?;
                    }
                }
                Ok(())
            }
            _ => Err(WireError::Malformed(format!(
                "expected repeated value for field {} in {}",
                cf.number, msg.full_name
            ))),
        },
        CompiledFieldKind::Singular(val_kind) => {
            if !cf.explicit_presence && is_canonical_default_value(value) {
                return Ok(());
            }
            encode_compiled_singular(schema, cf.number, val_kind, value, declared_packing, out)
        }
    }
}

fn encode_compiled_singular(
    schema: &CompiledSchema,
    field_number: u32,
    kind: CompiledValueKind,
    value: &FieldValue,
    declared_packing: bool,
    out: &mut Vec<u8>,
) -> Result<(), WireError> {
    if let CompiledValueKind::Message(sub_id) = kind {
        return match value {
            FieldValue::Message(NodeRef::Hot(child)) => {
                let mut sub_buf = Vec::new();
                encode_compiled_node(schema, sub_id, child, declared_packing, &mut sub_buf)?;
                encode_tag(field_number, WireType::LengthDelimited, out);
                encode_varint(sub_buf.len() as u64, out);
                out.extend_from_slice(&sub_buf);
                Ok(())
            }
            FieldValue::Message(NodeRef::Cold(_)) => Err(WireError::ColdNodeCannotEncode),
            _ => Err(WireError::Malformed(format!(
                "value does not match field {field_number} kind {kind:?}"
            ))),
        };
    }
    encode_compiled_primitive(field_number, kind, value, out)
}

fn encode_compiled_primitive(
    field_number: u32,
    kind: CompiledValueKind,
    value: &FieldValue,
    out: &mut Vec<u8>,
) -> Result<(), WireError> {
    match (kind, value) {
        (CompiledValueKind::Bytes, FieldValue::ColdBytes(_))
        | (CompiledValueKind::String, FieldValue::ColdString(_)) => {
            Err(WireError::ColdNodeCannotEncode)
        }
        (CompiledValueKind::String, FieldValue::String(s)) => {
            encode_tag(field_number, WireType::LengthDelimited, out);
            encode_varint(s.len() as u64, out);
            out.extend_from_slice(s.as_bytes());
            Ok(())
        }
        (CompiledValueKind::Bytes, FieldValue::Bytes(b)) => {
            encode_tag(field_number, WireType::LengthDelimited, out);
            encode_varint(b.len() as u64, out);
            out.extend_from_slice(b);
            Ok(())
        }
        (_, FieldValue::Scalar(s)) => {
            encode_tag(field_number, kind.wire_type(), out);
            write_compiled_scalar(kind, *s, out)
        }
        _ => Err(WireError::Malformed(format!(
            "value does not match field {field_number} kind {kind:?}"
        ))),
    }
}

fn encode_compiled_map_key(
    kind: CompiledMapKeyKind,
    key: &MapKey,
    out: &mut Vec<u8>,
) -> Result<(), WireError> {
    let val = match (kind, key) {
        (CompiledMapKeyKind::Bool, MapKey::Bool(b)) => FieldValue::Scalar(Scalar::Bool(*b)),
        (
            CompiledMapKeyKind::Int32 | CompiledMapKeyKind::Sint32 | CompiledMapKeyKind::Sfixed32,
            MapKey::Int(i),
        ) => {
            let v = i32::try_from(*i)
                .map_err(|_| WireError::Malformed(format!("i32 map key out of range: {i}")))?;
            FieldValue::Scalar(Scalar::Int32(v))
        }
        (
            CompiledMapKeyKind::Int64 | CompiledMapKeyKind::Sint64 | CompiledMapKeyKind::Sfixed64,
            MapKey::Int(i),
        ) => FieldValue::Scalar(Scalar::Int64(*i)),
        (CompiledMapKeyKind::Uint32 | CompiledMapKeyKind::Fixed32, MapKey::Uint(u)) => {
            let v = u32::try_from(*u)
                .map_err(|_| WireError::Malformed(format!("u32 map key out of range: {u}")))?;
            FieldValue::Scalar(Scalar::Uint32(v))
        }
        (CompiledMapKeyKind::Uint64 | CompiledMapKeyKind::Fixed64, MapKey::Uint(u)) => {
            FieldValue::Scalar(Scalar::Uint64(*u))
        }
        (CompiledMapKeyKind::String, MapKey::String(s)) => FieldValue::string(s),
        _ => {
            return Err(WireError::Malformed(format!(
                "map key {key:?} does not match key kind {kind:?}"
            )));
        }
    };
    let val_kind = match kind {
        CompiledMapKeyKind::Bool => CompiledValueKind::Bool,
        CompiledMapKeyKind::Int32 => CompiledValueKind::Int32,
        CompiledMapKeyKind::Int64 => CompiledValueKind::Int64,
        CompiledMapKeyKind::Uint32 => CompiledValueKind::Uint32,
        CompiledMapKeyKind::Uint64 => CompiledValueKind::Uint64,
        CompiledMapKeyKind::Sint32 => CompiledValueKind::Sint32,
        CompiledMapKeyKind::Sint64 => CompiledValueKind::Sint64,
        CompiledMapKeyKind::Fixed32 => CompiledValueKind::Fixed32,
        CompiledMapKeyKind::Fixed64 => CompiledValueKind::Fixed64,
        CompiledMapKeyKind::Sfixed32 => CompiledValueKind::Sfixed32,
        CompiledMapKeyKind::Sfixed64 => CompiledValueKind::Sfixed64,
        CompiledMapKeyKind::String => CompiledValueKind::String,
    };
    encode_compiled_primitive(1, val_kind, &val, out)
}

fn write_compiled_scalar(
    kind: CompiledValueKind,
    scalar: Scalar,
    out: &mut Vec<u8>,
) -> Result<(), WireError> {
    match (kind, scalar) {
        (CompiledValueKind::Bool, Scalar::Bool(b)) => encode_varint(u64::from(b), out),
        (CompiledValueKind::Int32, Scalar::Int32(v)) => encode_varint(v as i64 as u64, out),
        (CompiledValueKind::Int64, Scalar::Int64(v)) => encode_varint(v as u64, out),
        (CompiledValueKind::Uint32, Scalar::Uint32(v)) => encode_varint(u64::from(v), out),
        (CompiledValueKind::Uint64, Scalar::Uint64(v)) => encode_varint(v, out),
        (CompiledValueKind::Sint32, Scalar::Int32(v)) => {
            encode_varint(u64::from(encode_zigzag32(v)), out)
        }
        (CompiledValueKind::Sint64, Scalar::Int64(v)) => encode_varint(encode_zigzag64(v), out),
        (CompiledValueKind::Enum, Scalar::Enum(v)) => encode_varint(v as i64 as u64, out),
        (CompiledValueKind::Fixed64, Scalar::Uint64(v)) => out.extend_from_slice(&v.to_le_bytes()),
        (CompiledValueKind::Sfixed64, Scalar::Int64(v)) => out.extend_from_slice(&v.to_le_bytes()),
        (CompiledValueKind::Double, Scalar::Double(v)) => {
            out.extend_from_slice(&v.to_bits().to_le_bytes())
        }
        (CompiledValueKind::Fixed32, Scalar::Uint32(v)) => out.extend_from_slice(&v.to_le_bytes()),
        (CompiledValueKind::Sfixed32, Scalar::Int32(v)) => out.extend_from_slice(&v.to_le_bytes()),
        (CompiledValueKind::Float, Scalar::Float(v)) => {
            out.extend_from_slice(&v.to_bits().to_le_bytes())
        }
        _ => {
            return Err(WireError::Malformed(format!(
                "scalar {scalar:?} does not match field kind {kind:?}"
            )));
        }
    }
    Ok(())
}
