// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Canonical byte encoding of a [`FieldDiff`].
//!
//! A `FieldDiff` crosses language and process boundaries as these bytes: a C or Python draft
//! produces them, and `ProtoArc::fork` on the other side decodes and applies them. The encoding
//! is deterministic (one byte string per `FieldDiff`) and decoding rejects every non-canonical
//! form, so two equal diffs always compare equal as bytes.
//!
//! ```text
//! diff      := "PAFD" | u8 version (1) | varint edit_count | edit*
//! edit      := path | u8 op (0 remove, 1 set) | value (set only)
//! path      := varint step_count (>= 1) | step*
//! step      := varint field_number (>= 1) | u8 subscript (0 none, 1 index, 2 key)
//!              | varint index (index) | map_key (key)
//!              (3 and 4 are reserved for a wildcard and a range, which an edit cannot carry:
//!              the encoder refuses them and the decoder refuses the tags by name)
//! map_key   := u8 tag (1 bool, 2 int, 3 uint, 4 string)
//!              | u8 0/1 | i64 LE | u64 LE | varint len + UTF-8
//! value     := u8 tag | payload
//!   1 bool u8 0/1     2 int32 LE      3 int64 LE     4 uint32 LE
//!   5 uint64 LE       6 float bits LE 7 double bits LE 8 enum LE
//!   16 bytes          varint len + bytes
//!   17 string         varint len + UTF-8
//!   18 cold bytes     cold_ref
//!   19 cold string    cold_ref
//!   20 cold message   cold_ref
//!   21 message        varint field_count | (varint field_number, value)* ascending
//!                     | varint unknown_count | (varint field_number, u8 wire_type,
//!                     varint len, bytes)*
//!   22 repeated       varint count | value*
//!   23 map            varint count | (map_key, value)* strictly ascending keys
//!   24 cold list      varint len (above the list collection threshold) | cold_ref
//!                     (a list collection by its root, format v3)
//!   25 stub           u8 0 | u8 value kind (`FieldKindTag`) | cold_ref    a hidden value
//!                     u8 1 | cold_ref                                    a hidden list chunk
//!                    
//! cold_ref  := varint count (>= 1) | (u8 algorithm_id, 32 bytes)* strictly ascending ids
//! ```
//!
//! Inline messages (tag 21) carry no chunk configuration or redaction mode: the decoder gives
//! each one the [`ChunkTreeConfig`] and [`RedactionMode`] it is called with, which must be
//! those of the tree the diff is applied to (`ProtoArc::fork` refuses a node of another mode).

use std::collections::BTreeMap;
use std::sync::Arc;

use bytes::Bytes;
use protoarc_rule::{
    AlgorithmId, ChunkTreeConfig, FieldKindTag, NodeKind, RedactionMode, RuleError, SubscriptKind,
    TreeHash, varint,
};
use thiserror::Error;

use crate::diff::{EditOp, FieldDiff, FieldEdit};
use crate::node::{ArcError, ColdRef, NodeRef, ProtoNode};
use crate::path::{FieldPath, PathStep, Subscript};
use crate::value::{
    ColdCollection, FieldValue, MapKey, Scalar, Stub, StubKind, UnknownField, WireType,
};

/// Encoding version for `PFD2` (`PatchTree` with sub-value byte patches).
pub const FIELD_DIFF_VERSION_V2: u8 = 2;

/// Leading magic of an encoded [`FieldDiff`] or [`crate::PatchTree`].
pub const FIELD_DIFF_MAGIC: &[u8; 4] = b"PAFD";
/// Encoding version written after [`FIELD_DIFF_MAGIC`].
pub const FIELD_DIFF_VERSION: u8 = 1;
/// Deepest value nesting the decoder accepts (messages, lists and maps inside one another).
pub const FIELD_DIFF_MAX_DEPTH: usize = 64;

/// Errors from encoding or decoding a [`FieldDiff`].
#[non_exhaustive]
#[derive(Debug, Error, PartialEq)]
pub enum DiffCodecError {
    #[error("field diff bytes end early")]
    UnexpectedEof,
    #[error("field diff has bad magic")]
    BadMagic,
    #[error("field diff version {0} is not supported")]
    UnsupportedVersion(u8),
    #[error("field diff has {0} trailing bytes")]
    TrailingBytes(usize),
    #[error("field diff contains an empty path")]
    EmptyPath,
    #[error("field number 0 is not valid")]
    ZeroFieldNumber,
    #[error("unknown {what} tag {tag}")]
    UnknownTag { what: &'static str, tag: u8 },
    #[error("bool byte {0} is not 0 or 1")]
    BadBool(u8),
    #[error("string is not UTF-8")]
    BadUtf8,
    #[error("{0} are not in strictly ascending order")]
    NotAscending(&'static str),
    /// A wildcard or range subscript in an edit path. Edits name exactly one target, so these
    /// have no field diff encoding; tags 3 and 4 are reserved so a decoder names the refusal.
    #[error(
        "field {field_number}: a {kind} subscript names a set of positions; an edit needs exactly one"
    )]
    InexactSubscript {
        field_number: u32,
        kind: SubscriptKind,
    },
    /// A sub-value `byte_range` in an edit path (field diffs address whole values only).
    #[error("field {field_number}: byte_range has no PFD1 field diff encoding")]
    ByteRangeNotSupported { field_number: u32 },
    #[error("{0} kind has no field diff encoding")]
    UnsupportedValue(&'static str),
    #[error("cold reference carries no hash")]
    EmptyColdRef,
    #[error("nesting deeper than {FIELD_DIFF_MAX_DEPTH}")]
    TooDeep,
    #[error("message node of kind {0:?} cannot travel in a field diff")]
    NotAMessageNode(NodeKind),
    #[error("{0}")]
    Rule(RuleError),
    #[error("{0}")]
    Arc(ArcError),
}

impl From<RuleError> for DiffCodecError {
    fn from(e: RuleError) -> Self {
        match e {
            RuleError::UnexpectedEof => Self::UnexpectedEof,
            other => Self::Rule(other),
        }
    }
}

impl From<ArcError> for DiffCodecError {
    fn from(e: ArcError) -> Self {
        Self::Arc(e)
    }
}

const OP_REMOVE: u8 = 0;
const OP_SET: u8 = 1;

const SUB_NONE: u8 = 0;
const SUB_INDEX: u8 = 1;
const SUB_KEY: u8 = 2;
/// Reserved: a wildcard. Never written; a decoder refuses it by name.
const SUB_WILDCARD_RESERVED: u8 = 3;
/// Reserved: an index range. Never written; a decoder refuses it by name.
const SUB_RANGE_RESERVED: u8 = 4;

const KEY_BOOL: u8 = 1;
const KEY_INT: u8 = 2;
const KEY_UINT: u8 = 3;
const KEY_STRING: u8 = 4;

const V_BOOL: u8 = 1;
const V_INT32: u8 = 2;
const V_INT64: u8 = 3;
const V_UINT32: u8 = 4;
const V_UINT64: u8 = 5;
const V_FLOAT: u8 = 6;
const V_DOUBLE: u8 = 7;
const V_ENUM: u8 = 8;
const V_BYTES: u8 = 16;
const V_STRING: u8 = 17;
const V_COLD_BYTES: u8 = 18;
const V_COLD_STRING: u8 = 19;
const V_COLD_MESSAGE: u8 = 20;
const V_MESSAGE: u8 = 21;
const V_REPEATED: u8 = 22;
const V_MAP: u8 = 23;
const V_COLD_LIST: u8 = 24;
const V_STUB: u8 = 25;
const STUB_VALUE: u8 = 0;
const STUB_CHUNK: u8 = 1;

impl FieldDiff {
    /// Encode this diff into its canonical bytes.
    ///
    /// Fails only for values that cannot travel: a hot message node whose kind is not
    /// `Message` (an internal Merkle bucket).
    pub fn encode(&self) -> Result<Vec<u8>, DiffCodecError> {
        let mut out = Vec::with_capacity(16);
        out.extend_from_slice(FIELD_DIFF_MAGIC);
        out.push(FIELD_DIFF_VERSION);
        put_varint(&mut out, self.edits().len() as u64);
        for edit in self.edits() {
            encode_path(&mut out, &edit.path)?;
            match &edit.op {
                EditOp::Remove => out.push(OP_REMOVE),
                EditOp::Set(v) => {
                    out.push(OP_SET);
                    encode_value(&mut out, v)?;
                }
            }
        }
        Ok(out)
    }

    /// Decode canonical diff bytes produced by [`FieldDiff::encode`].
    ///
    /// Inline messages in the diff are built with `chunk_config` and redaction `mode`. Every
    /// non-canonical form (non-minimal varints, unsorted fields or keys, trailing bytes) is
    /// refused.
    pub fn decode(
        bytes: &[u8],
        chunk_config: ChunkTreeConfig,
        mode: RedactionMode,
    ) -> Result<Self, DiffCodecError> {
        chunk_config.validate()?;
        let mut cur = bytes;
        let magic = take(&mut cur, 4)?;
        if magic != FIELD_DIFF_MAGIC {
            return Err(DiffCodecError::BadMagic);
        }
        let version = take_u8(&mut cur)?;
        if version != FIELD_DIFF_VERSION {
            return Err(DiffCodecError::UnsupportedVersion(version));
        }
        let count = varint::read_varint_usize(&mut cur)?;
        let mut edits = Vec::with_capacity(count.min(1024));
        for _ in 0..count {
            let path = decode_path(&mut cur)?;
            let op = match take_u8(&mut cur)? {
                OP_REMOVE => EditOp::Remove,
                OP_SET => EditOp::Set(decode_value(&mut cur, chunk_config, mode, 0)?),
                tag => return Err(DiffCodecError::UnknownTag { what: "op", tag }),
            };
            edits.push(FieldEdit { path, op });
        }
        if !cur.is_empty() {
            return Err(DiffCodecError::TrailingBytes(cur.len()));
        }
        Ok(FieldDiff::new(edits))
    }
}

/// Minimal unsigned LEB128, the form `varint::read_varint_u64` accepts.
pub(crate) fn put_varint(out: &mut Vec<u8>, mut v: u64) {
    while v >= 0x80 {
        out.push((v as u8) | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}

pub(crate) fn put_len_bytes(out: &mut Vec<u8>, b: &[u8]) {
    put_varint(out, b.len() as u64);
    out.extend_from_slice(b);
}

pub(crate) fn encode_path(out: &mut Vec<u8>, path: &FieldPath) -> Result<(), DiffCodecError> {
    if path.is_empty() {
        return Err(DiffCodecError::EmptyPath);
    }
    put_varint(out, path.steps().len() as u64);
    for step in path.steps() {
        if step.field_number == 0 {
            return Err(DiffCodecError::ZeroFieldNumber);
        }
        if step.byte_range.is_some() {
            return Err(DiffCodecError::ByteRangeNotSupported {
                field_number: step.field_number,
            });
        }
        put_varint(out, u64::from(step.field_number));
        match &step.subscript {
            None => out.push(SUB_NONE),
            Some(Subscript::Index(i)) => {
                out.push(SUB_INDEX);
                put_varint(out, *i as u64);
            }
            Some(Subscript::Key(k)) => {
                out.push(SUB_KEY);
                encode_map_key(out, k)?;
            }
            Some(s @ (Subscript::Wildcard | Subscript::Range(_))) => {
                return Err(DiffCodecError::InexactSubscript {
                    field_number: step.field_number,
                    kind: s.kind(),
                });
            }
        }
    }
    Ok(())
}

fn encode_map_key(out: &mut Vec<u8>, key: &MapKey) -> Result<(), DiffCodecError> {
    match key {
        MapKey::Bool(b) => {
            out.push(KEY_BOOL);
            out.push(u8::from(*b));
        }
        MapKey::Int(v) => {
            out.push(KEY_INT);
            out.extend_from_slice(&v.to_le_bytes());
        }
        MapKey::Uint(v) => {
            out.push(KEY_UINT);
            out.extend_from_slice(&v.to_le_bytes());
        }
        MapKey::String(s) => {
            out.push(KEY_STRING);
            put_len_bytes(out, s.as_bytes());
        }
        _ => return Err(DiffCodecError::UnsupportedValue("map key")),
    }
    Ok(())
}

fn encode_cold_ref(out: &mut Vec<u8>, cold: &ColdRef) {
    let hashes = cold.hashes();
    put_varint(out, hashes.len() as u64);
    for (alg, hash) in hashes {
        out.push(alg.as_u8());
        out.extend_from_slice(hash.as_bytes());
    }
}

pub(crate) fn encode_value(out: &mut Vec<u8>, value: &FieldValue) -> Result<(), DiffCodecError> {
    match value {
        FieldValue::Scalar(s) => match *s {
            Scalar::Bool(v) => {
                out.push(V_BOOL);
                out.push(u8::from(v));
            }
            Scalar::Int32(v) => {
                out.push(V_INT32);
                out.extend_from_slice(&v.to_le_bytes());
            }
            Scalar::Int64(v) => {
                out.push(V_INT64);
                out.extend_from_slice(&v.to_le_bytes());
            }
            Scalar::Uint32(v) => {
                out.push(V_UINT32);
                out.extend_from_slice(&v.to_le_bytes());
            }
            Scalar::Uint64(v) => {
                out.push(V_UINT64);
                out.extend_from_slice(&v.to_le_bytes());
            }
            Scalar::Float(v) => {
                out.push(V_FLOAT);
                out.extend_from_slice(&v.to_bits().to_le_bytes());
            }
            Scalar::Double(v) => {
                out.push(V_DOUBLE);
                out.extend_from_slice(&v.to_bits().to_le_bytes());
            }
            Scalar::Enum(v) => {
                out.push(V_ENUM);
                out.extend_from_slice(&v.to_le_bytes());
            }
            _ => return Err(DiffCodecError::UnsupportedValue("scalar")),
        },
        FieldValue::Bytes(b) => {
            out.push(V_BYTES);
            put_len_bytes(out, b);
        }
        FieldValue::String(s) => {
            out.push(V_STRING);
            put_len_bytes(out, s.as_bytes());
        }
        FieldValue::ColdBytes(c) => {
            out.push(V_COLD_BYTES);
            encode_cold_ref(out, c);
        }
        FieldValue::ColdString(c) => {
            out.push(V_COLD_STRING);
            encode_cold_ref(out, c);
        }
        FieldValue::Message(NodeRef::Cold(c)) => {
            out.push(V_COLD_MESSAGE);
            encode_cold_ref(out, c);
        }
        FieldValue::Message(NodeRef::Hot(node)) => {
            if node.kind() != NodeKind::Message {
                return Err(DiffCodecError::NotAMessageNode(node.kind()));
            }
            out.push(V_MESSAGE);
            put_varint(out, node.fields().len() as u64);
            for (&number, v) in node.fields() {
                put_varint(out, u64::from(number));
                encode_value(out, v)?;
            }
            put_varint(out, node.unknown().len() as u64);
            for u in node.unknown() {
                put_varint(out, u64::from(u.field_number));
                out.push(u.wire_type as u8);
                put_len_bytes(out, &u.raw_bytes);
            }
        }
        FieldValue::Repeated(items) => {
            out.push(V_REPEATED);
            put_varint(out, items.len() as u64);
            for item in items.iter() {
                encode_value(out, item)?;
            }
        }
        FieldValue::ColdRepeated(cold) => {
            out.push(V_COLD_LIST);
            put_varint(out, cold.len() as u64);
            encode_cold_ref(out, cold.root());
        }
        FieldValue::Map(entries) => {
            out.push(V_MAP);
            put_varint(out, entries.len() as u64);
            for (k, v) in entries.iter() {
                encode_map_key(out, k)?;
                encode_value(out, v)?;
            }
        }
        FieldValue::MerkleMap(mm) => {
            let entries = mm.collect_entries_checked()?;
            out.push(V_MAP);
            put_varint(out, entries.len() as u64);
            for (k, v) in &entries {
                encode_map_key(out, k)?;
                encode_value(out, v)?;
            }
        }
        FieldValue::Stub(stub) => {
            out.push(V_STUB);
            match stub.kind() {
                StubKind::Value(kind) => {
                    out.push(STUB_VALUE);
                    out.push(kind as u8);
                }
                StubKind::Chunk => out.push(STUB_CHUNK),
            }
            encode_cold_ref(out, stub.digest());
        }
    }
    Ok(())
}

pub(crate) fn take<'a>(cur: &mut &'a [u8], n: usize) -> Result<&'a [u8], DiffCodecError> {
    if cur.len() < n {
        return Err(DiffCodecError::UnexpectedEof);
    }
    let (head, rest) = cur.split_at(n);
    *cur = rest;
    Ok(head)
}

pub(crate) fn take_u8(cur: &mut &[u8]) -> Result<u8, DiffCodecError> {
    Ok(take(cur, 1)?[0])
}

fn take_arr<const N: usize>(cur: &mut &[u8]) -> Result<[u8; N], DiffCodecError> {
    let mut arr = [0u8; N];
    arr.copy_from_slice(take(cur, N)?);
    Ok(arr)
}

fn take_bool(cur: &mut &[u8]) -> Result<bool, DiffCodecError> {
    match take_u8(cur)? {
        0 => Ok(false),
        1 => Ok(true),
        b => Err(DiffCodecError::BadBool(b)),
    }
}

pub(crate) fn take_len_bytes<'a>(cur: &mut &'a [u8]) -> Result<&'a [u8], DiffCodecError> {
    let len = varint::read_varint_usize(cur)?;
    take(cur, len)
}

fn take_str<'a>(cur: &mut &'a [u8]) -> Result<&'a str, DiffCodecError> {
    std::str::from_utf8(take_len_bytes(cur)?).map_err(|_| DiffCodecError::BadUtf8)
}

fn take_field_number(cur: &mut &[u8]) -> Result<u32, DiffCodecError> {
    let n = varint::read_varint_u32(cur)?;
    if n == 0 {
        return Err(DiffCodecError::ZeroFieldNumber);
    }
    Ok(n)
}

pub(crate) fn decode_path(cur: &mut &[u8]) -> Result<FieldPath, DiffCodecError> {
    let count = varint::read_varint_usize(cur)?;
    if count == 0 {
        return Err(DiffCodecError::EmptyPath);
    }
    let mut steps = Vec::with_capacity(count.min(64));
    for _ in 0..count {
        let field_number = take_field_number(cur)?;
        let subscript = match take_u8(cur)? {
            SUB_NONE => None,
            SUB_INDEX => Some(Subscript::Index(varint::read_varint_usize(cur)?)),
            SUB_KEY => Some(Subscript::Key(decode_map_key(cur)?)),
            SUB_WILDCARD_RESERVED => {
                return Err(DiffCodecError::InexactSubscript {
                    field_number,
                    kind: SubscriptKind::Wildcard,
                });
            }
            SUB_RANGE_RESERVED => {
                return Err(DiffCodecError::InexactSubscript {
                    field_number,
                    kind: SubscriptKind::Range,
                });
            }
            tag => {
                return Err(DiffCodecError::UnknownTag {
                    what: "subscript",
                    tag,
                });
            }
        };
        steps.push(PathStep {
            field_number,
            subscript,
            byte_range: None,
        });
    }
    Ok(FieldPath::new(steps))
}

fn decode_map_key(cur: &mut &[u8]) -> Result<MapKey, DiffCodecError> {
    match take_u8(cur)? {
        KEY_BOOL => Ok(MapKey::Bool(take_bool(cur)?)),
        KEY_INT => Ok(MapKey::Int(i64::from_le_bytes(take_arr(cur)?))),
        KEY_UINT => Ok(MapKey::Uint(u64::from_le_bytes(take_arr(cur)?))),
        KEY_STRING => Ok(MapKey::String(take_str(cur)?.to_owned())),
        tag => Err(DiffCodecError::UnknownTag {
            what: "map key",
            tag,
        }),
    }
}

fn decode_cold_ref(cur: &mut &[u8]) -> Result<ColdRef, DiffCodecError> {
    let count = varint::read_varint_usize(cur)?;
    if count == 0 {
        return Err(DiffCodecError::EmptyColdRef);
    }
    let mut hashes = Vec::with_capacity(count.min(8));
    let mut prev: Option<u8> = None;
    for _ in 0..count {
        let raw = take_u8(cur)?;
        if prev.is_some_and(|p| p >= raw) {
            return Err(DiffCodecError::NotAscending("cold reference algorithms"));
        }
        prev = Some(raw);
        let alg = AlgorithmId::from_u8(raw)?;
        hashes.push(TreeHash::with_algorithm_id(alg, take_arr(cur)?));
    }
    Ok(ColdRef::multi(hashes)?)
}

pub(crate) fn decode_value(
    cur: &mut &[u8],
    chunk_config: ChunkTreeConfig,
    mode: RedactionMode,
    depth: usize,
) -> Result<FieldValue, DiffCodecError> {
    if depth >= FIELD_DIFF_MAX_DEPTH {
        return Err(DiffCodecError::TooDeep);
    }
    let tag = take_u8(cur)?;
    let value = match tag {
        V_BOOL => FieldValue::Scalar(Scalar::Bool(take_bool(cur)?)),
        V_INT32 => FieldValue::Scalar(Scalar::Int32(i32::from_le_bytes(take_arr(cur)?))),
        V_INT64 => FieldValue::Scalar(Scalar::Int64(i64::from_le_bytes(take_arr(cur)?))),
        V_UINT32 => FieldValue::Scalar(Scalar::Uint32(u32::from_le_bytes(take_arr(cur)?))),
        V_UINT64 => FieldValue::Scalar(Scalar::Uint64(u64::from_le_bytes(take_arr(cur)?))),
        V_FLOAT => FieldValue::Scalar(Scalar::Float(f32::from_bits(u32::from_le_bytes(take_arr(
            cur,
        )?)))),
        V_DOUBLE => FieldValue::Scalar(Scalar::Double(f64::from_bits(u64::from_le_bytes(
            take_arr(cur)?,
        )))),
        V_ENUM => FieldValue::Scalar(Scalar::Enum(i32::from_le_bytes(take_arr(cur)?))),
        V_BYTES => FieldValue::Bytes(Bytes::copy_from_slice(take_len_bytes(cur)?)),
        V_STRING => FieldValue::String(Arc::from(take_str(cur)?)),
        V_COLD_BYTES => FieldValue::ColdBytes(decode_cold_ref(cur)?),
        V_COLD_STRING => FieldValue::ColdString(decode_cold_ref(cur)?),
        V_COLD_MESSAGE => FieldValue::Message(NodeRef::Cold(decode_cold_ref(cur)?)),
        V_MESSAGE => {
            let count = varint::read_varint_usize(cur)?;
            let mut fields = BTreeMap::new();
            let mut prev = 0u32;
            for _ in 0..count {
                let number = take_field_number(cur)?;
                if number <= prev {
                    return Err(DiffCodecError::NotAscending("message fields"));
                }
                prev = number;
                fields.insert(number, decode_value(cur, chunk_config, mode, depth + 1)?);
            }
            let unknown_count = varint::read_varint_usize(cur)?;
            let mut unknown = Vec::with_capacity(unknown_count.min(64));
            for _ in 0..unknown_count {
                let field_number = take_field_number(cur)?;
                let wt = take_u8(cur)?;
                let wire_type = WireType::from_u8(wt).ok_or(DiffCodecError::UnknownTag {
                    what: "wire type",
                    tag: wt,
                })?;
                let raw = take_len_bytes(cur)?;
                unknown.push(UnknownField::new(field_number, wire_type, raw));
            }
            let node = ProtoNode::with_chunk_config(
                NodeKind::Message,
                mode,
                fields,
                unknown,
                chunk_config,
            )?;
            FieldValue::Message(NodeRef::hot(node))
        }
        V_REPEATED => {
            let count = varint::read_varint_usize(cur)?;
            let mut items = Vec::with_capacity(count.min(1024));
            for _ in 0..count {
                items.push(decode_value(cur, chunk_config, mode, depth + 1)?);
            }
            FieldValue::repeated(items)
        }
        V_MAP => {
            let count = varint::read_varint_usize(cur)?;
            let mut entries = BTreeMap::new();
            let mut prev: Option<MapKey> = None;
            for _ in 0..count {
                let key = decode_map_key(cur)?;
                if prev.as_ref().is_some_and(|p| *p >= key) {
                    return Err(DiffCodecError::NotAscending("map keys"));
                }
                prev = Some(key.clone());
                entries.insert(key, decode_value(cur, chunk_config, mode, depth + 1)?);
            }
            FieldValue::map(entries)
        }
        V_COLD_LIST => {
            let len = varint::read_varint_usize(cur)?;
            if len <= protoarc_rule::COLLECTION_THRESHOLD {
                return Err(DiffCodecError::UnsupportedValue(
                    "cold list at or below the list collection threshold",
                ));
            }
            FieldValue::ColdRepeated(ColdCollection::new(decode_cold_ref(cur)?, len))
        }
        V_STUB => {
            let kind = match take_u8(cur)? {
                STUB_VALUE => {
                    let raw = take_u8(cur)?;
                    let kind = FieldKindTag::from_u8(raw)?;
                    if kind == FieldKindTag::Stub {
                        return Err(DiffCodecError::UnknownTag {
                            what: "stub value kind",
                            tag: raw,
                        });
                    }
                    StubKind::Value(kind)
                }
                STUB_CHUNK => StubKind::Chunk,
                tag => {
                    return Err(DiffCodecError::UnknownTag {
                        what: "stub kind",
                        tag,
                    });
                }
            };
            FieldValue::Stub(Stub::new(kind, decode_cold_ref(cur)?))
        }
        tag => return Err(DiffCodecError::UnknownTag { what: "value", tag }),
    };
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::digest::provisional_chunk_config;

    fn sample() -> FieldDiff {
        let mut child = BTreeMap::new();
        child.insert(1, FieldValue::Scalar(Scalar::Int64(-7)));
        child.insert(2, FieldValue::string("nested"));
        let mut map = BTreeMap::new();
        map.insert(
            MapKey::String("a".into()),
            FieldValue::Scalar(Scalar::Bool(true)),
        );
        map.insert(MapKey::String("b".into()), FieldValue::bytes([1u8, 2, 3]));
        FieldDiff::new(vec![
            FieldEdit::set(
                FieldPath::fields(&[1]),
                FieldValue::Scalar(Scalar::Uint64(42)),
            ),
            FieldEdit::set(
                FieldPath::new(vec![PathStep::index(2, 3)]),
                FieldValue::Scalar(Scalar::Double(-0.0)),
            ),
            FieldEdit::remove(FieldPath::new(vec![
                PathStep::field(3),
                PathStep::key(4, MapKey::Int(-1)),
            ])),
            FieldEdit::set(
                FieldPath::fields(&[5]),
                FieldValue::Message(NodeRef::hot(ProtoNode::new(
                    RedactionMode::None,
                    child,
                    Vec::new(),
                ))),
            ),
            FieldEdit::set(
                FieldPath::fields(&[6]),
                FieldValue::repeated(vec![FieldValue::string("x"), FieldValue::string("y")]),
            ),
            FieldEdit::set(FieldPath::fields(&[7]), FieldValue::map(map)),
            FieldEdit::set(
                FieldPath::fields(&[8]),
                FieldValue::ColdBytes(ColdRef::single(TreeHash::sha256([9u8; 32]))),
            ),
        ])
    }

    #[test]
    fn field_diff_round_trips_canonically() {
        let diff = sample();
        let bytes = diff.encode().unwrap();
        let back =
            FieldDiff::decode(&bytes, provisional_chunk_config(), RedactionMode::None).unwrap();
        assert_eq!(back, diff);
        assert_eq!(back.encode().unwrap(), bytes);
    }

    #[test]
    fn empty_diff_is_never_zero_length() {
        let bytes = FieldDiff::default().encode().unwrap();
        assert_eq!(bytes, b"PAFD\x01\x00");
    }

    #[test]
    fn decode_refuses_non_canonical_forms() {
        let cfg = provisional_chunk_config();
        let mut bytes = sample().encode().unwrap();
        bytes.push(0);
        assert_eq!(
            FieldDiff::decode(&bytes, cfg, RedactionMode::None),
            Err(DiffCodecError::TrailingBytes(1))
        );
        assert_eq!(
            FieldDiff::decode(b"PAFX\x01\x00", cfg, RedactionMode::None),
            Err(DiffCodecError::BadMagic)
        );
        assert_eq!(
            FieldDiff::decode(b"PAFD\x02\x00", cfg, RedactionMode::None),
            Err(DiffCodecError::UnsupportedVersion(2))
        );
        // Non-minimal varint for the edit count.
        assert!(matches!(
            FieldDiff::decode(b"PAFD\x01\x80\x00", cfg, RedactionMode::None),
            Err(DiffCodecError::Rule(RuleError::NonCanonicalVarint))
        ));
        // Map with keys out of order: set field 1 to map {uint 2: bool, uint 1: bool}.
        let mut unsorted = b"PAFD\x01\x01\x01\x01\x00\x01\x17\x02".to_vec();
        unsorted.extend_from_slice(&[KEY_UINT, 2, 0, 0, 0, 0, 0, 0, 0, V_BOOL, 1]);
        unsorted.extend_from_slice(&[KEY_UINT, 1, 0, 0, 0, 0, 0, 0, 0, V_BOOL, 1]);
        assert_eq!(
            FieldDiff::decode(&unsorted, cfg, RedactionMode::None),
            Err(DiffCodecError::NotAscending("map keys"))
        );
        // Bool byte outside 0/1.
        assert_eq!(
            FieldDiff::decode(
                b"PAFD\x01\x01\x01\x01\x00\x01\x01\x02",
                cfg,
                RedactionMode::None
            ),
            Err(DiffCodecError::BadBool(2))
        );
    }

    #[test]
    fn decode_refuses_deep_nesting() {
        let cfg = provisional_chunk_config();
        let mut bytes = b"PAFD\x01\x01\x01\x01\x00\x01".to_vec();
        for _ in 0..=FIELD_DIFF_MAX_DEPTH {
            bytes.extend_from_slice(&[V_REPEATED, 1]);
        }
        bytes.extend_from_slice(&[V_BOOL, 1]);
        assert_eq!(
            FieldDiff::decode(&bytes, cfg, RedactionMode::None),
            Err(DiffCodecError::TooDeep)
        );
    }
}
