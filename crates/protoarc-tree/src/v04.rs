// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! ProtoArc v0.4 unified value & commitment traits, standardized `FieldDeltaV1`
//! (`PFD1`) wire envelope, and recursive `ProjectionMask`.
//!
//! ## PFD1 Wire Format Specification (`FIELD_DELTA_V1_MAGIC = "PFD1"`, version `1`)
//!
//! All integers in the framing envelope use unsigned LEB128 varints (max 10 bytes).
//!
//! ```text
//! Frame := "PFD1" (4B) || version=1 (1B) || Body
//! Body  := op_count:varint || Entry{op_count}
//! Entry := field_number:varint || op_tag:u8 || Payload(op_tag)
//! ```
//!
//! - `field_number == 0` is reserved for unknown fields (`OP_UNKNOWN_FIELDS` or `OP_CLEAR`).
//! - Duplicate `field_number` entries in a single `Body`, duplicate map keys, or trailing bytes
//!   after `Body` are **refused** on decode.
//! - Maximum recursion depth for `OP_NESTED` is `MAX_DELTA_DEPTH` (64).
//! - Value payload encodings (`SetBytes`, `MapPatch` keys/values, `RepeatedPatch` elements):
//!   - `bool`: 1 byte (`0` or `1`)
//!   - `int32` / `sint32` / `sfixed32` / `enum`: 4-byte little-endian two's-complement (`i32::to_le_bytes`)
//!   - `int64` / `sint64` / `sfixed64`: 8-byte little-endian two's-complement (`i64::to_le_bytes`)
//!   - `uint32` / `fixed32`: 4-byte little-endian (`u32::to_le_bytes`)
//!   - `uint64` / `fixed64`: 8-byte little-endian (`u64::to_le_bytes`)
//!   - `float`: 4-byte IEEE-754 little-endian (`f32::to_bits().to_le_bytes()`)
//!   - `double`: 8-byte IEEE-754 little-endian (`f64::to_bits().to_le_bytes()`)
//!   - `string`: raw UTF-8 bytes
//!   - `bytes`: raw bytes
//!   - `message`: standard Protobuf wire encoding
//!   - `unknown_fields`: standard Protobuf raw tag+value wire stream

use std::collections::{BTreeMap, BTreeSet};

use bytes::{Buf, BufMut, Bytes, BytesMut};
use protoarc_rule::TreeHash;
use thiserror::Error;

use crate::store::BlockStore;

/// Magic header for the standardized `FieldDeltaV1` wire format.
pub const FIELD_DELTA_V1_MAGIC: [u8; 4] = *b"PFD1";
/// Current wire format version for `FieldDeltaV1`.
pub const FIELD_DELTA_V1_VERSION: u8 = 1;
/// Maximum nested message recursion depth allowed when decoding `FieldDeltaV1`.
pub const MAX_DELTA_DEPTH: usize = 64;
/// Maximum operations or collection items allowed in a single `FieldDeltaV1` frame.
pub const MAX_DELTA_ITEMS: usize = 65_536;
/// Maximum total byte length of a single decoded field payload (64 MiB).
pub const MAX_DELTA_BYTES: usize = 64 * 1024 * 1024;

const OP_SET_BYTES: u8 = 1;
const OP_CLEAR: u8 = 2;
const OP_NESTED: u8 = 3;
const OP_MAP_PATCH: u8 = 4;
const OP_REPEATED_PATCH: u8 = 5;
const OP_UNKNOWN_FIELDS: u8 = 6;

/// Errors returned by `FieldDeltaV1` encoding/decoding or compiled `ProtoArcValue` operations.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum FieldDeltaError {
    #[error("truncated FieldDeltaV1 buffer")]
    Truncated,
    #[error("trailing bytes after FieldDeltaV1 frame")]
    TrailingBytes,
    #[error("invalid FieldDeltaV1 magic header")]
    BadMagic,
    #[error("unsupported FieldDeltaV1 version {0}")]
    UnsupportedVersion(u8),
    #[error("unknown FieldDeltaV1 op tag {0}")]
    UnknownOpTag(u8),
    #[error("duplicate field number {0} in FieldDeltaV1")]
    DuplicateField(u32),
    #[error("duplicate map key or repeated index in FieldDeltaV1")]
    DuplicateKey,
    #[error("FieldDeltaV1 nesting exceeded max depth {MAX_DELTA_DEPTH}")]
    DepthLimitExceeded,
    #[error("FieldDeltaV1 allocation limit exceeded ({0})")]
    LimitExceeded(String),
    #[error("unknown field number {0}")]
    UnknownField(u32),
    #[error("incompatible delta op for field {field}: {detail}")]
    IncompatibleOp { field: u32, detail: String },
    #[error("wire decode error on field {field}: {detail}")]
    Decode { field: u32, detail: String },
    #[error("index {index} out of bounds (len {len}) on field {field}")]
    IndexOutOfBounds {
        field: u32,
        index: usize,
        len: usize,
    },
}

/// Key-level incremental patch for a Protobuf `map<K, V>` field.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MapDeltaV1 {
    pub upserts: BTreeMap<Vec<u8>, Vec<u8>>,
    pub removes: Vec<Vec<u8>>,
}

impl MapDeltaV1 {
    pub fn is_empty(&self) -> bool {
        self.upserts.is_empty() && self.removes.is_empty()
    }
}

/// Element-level incremental patch for a Protobuf `repeated T` field.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RepeatedDeltaV1 {
    /// Full replacement of elements (used when length shrinks or structure shifts).
    pub replace: Option<Vec<Vec<u8>>>,
    /// In-place element updates at existing indices.
    pub index_sets: BTreeMap<u32, Vec<u8>>,
    /// Elements appended to the end of the repeated field.
    pub appends: Vec<Vec<u8>>,
}

impl RepeatedDeltaV1 {
    pub fn is_empty(&self) -> bool {
        self.replace.is_none() && self.index_sets.is_empty() && self.appends.is_empty()
    }
}

/// Single field-level operation inside a `FieldDeltaV1`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FieldDeltaOp {
    /// Set a scalar, enum, bytes, string, or whole message field using PFD1 value encoding.
    SetBytes(Vec<u8>),
    /// Clear a field (or reset an implicit-presence field to its default).
    Clear,
    /// Recursively patch a present nested message field.
    Nested(FieldDeltaV1),
    /// Key-level map patch (upserts + removes).
    MapPatch(MapDeltaV1),
    /// Element-level repeated field patch (replace / index sets / appends).
    RepeatedPatch(RepeatedDeltaV1),
    /// Replace unknown fields verbatim (raw protobuf wire bytes).
    UnknownFields(Vec<u8>),
}

/// Standardized, self-describing, cross-language field-level delta envelope (`PFD1`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FieldDeltaV1 {
    /// Deterministic map from Protobuf field number (`0` reserved for unknown fields) to op.
    pub ops: BTreeMap<u32, FieldDeltaOp>,
}

impl FieldDeltaV1 {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn is_empty(&self) -> bool {
        self.ops.is_empty()
    }

    pub fn insert(&mut self, field_number: u32, op: FieldDeltaOp) {
        self.ops.insert(field_number, op);
    }

    /// Encode this `FieldDeltaV1` into a deterministic binary wire buffer.
    pub fn encode(&self) -> Bytes {
        let mut buf = BytesMut::new();
        buf.put_slice(&FIELD_DELTA_V1_MAGIC);
        buf.put_u8(FIELD_DELTA_V1_VERSION);
        self.encode_body(&mut buf);
        buf.freeze()
    }

    fn encode_body(&self, buf: &mut BytesMut) {
        put_varint(buf, self.ops.len() as u64);
        for (&fnum, op) in &self.ops {
            put_varint(buf, fnum as u64);
            match op {
                FieldDeltaOp::SetBytes(bytes) => {
                    buf.put_u8(OP_SET_BYTES);
                    put_bytes(buf, bytes);
                }
                FieldDeltaOp::Clear => {
                    buf.put_u8(OP_CLEAR);
                }
                FieldDeltaOp::Nested(sub) => {
                    buf.put_u8(OP_NESTED);
                    let mut sub_buf = BytesMut::new();
                    sub.encode_body(&mut sub_buf);
                    put_bytes(buf, &sub_buf);
                }
                FieldDeltaOp::MapPatch(mp) => {
                    buf.put_u8(OP_MAP_PATCH);
                    put_varint(buf, mp.upserts.len() as u64);
                    for (k, v) in &mp.upserts {
                        put_bytes(buf, k);
                        put_bytes(buf, v);
                    }
                    put_varint(buf, mp.removes.len() as u64);
                    for k in &mp.removes {
                        put_bytes(buf, k);
                    }
                }
                FieldDeltaOp::RepeatedPatch(rp) => {
                    buf.put_u8(OP_REPEATED_PATCH);
                    match &rp.replace {
                        Some(items) => {
                            buf.put_u8(1);
                            put_varint(buf, items.len() as u64);
                            for item in items {
                                put_bytes(buf, item);
                            }
                        }
                        None => buf.put_u8(0),
                    }
                    put_varint(buf, rp.index_sets.len() as u64);
                    for (&idx, val) in &rp.index_sets {
                        put_varint(buf, idx as u64);
                        put_bytes(buf, val);
                    }
                    put_varint(buf, rp.appends.len() as u64);
                    for item in &rp.appends {
                        put_bytes(buf, item);
                    }
                }
                FieldDeltaOp::UnknownFields(raw) => {
                    buf.put_u8(OP_UNKNOWN_FIELDS);
                    put_bytes(buf, raw);
                }
            }
        }
    }

    /// Strictly decode a `FieldDeltaV1` frame, enforcing magic/version, recursion depth,
    /// allocation bounds, duplicate rejection, and zero trailing bytes.
    pub fn decode(mut bytes: &[u8]) -> Result<Self, FieldDeltaError> {
        if bytes.len() < 5 {
            return Err(FieldDeltaError::Truncated);
        }
        if bytes[..4] != FIELD_DELTA_V1_MAGIC {
            return Err(FieldDeltaError::BadMagic);
        }
        let ver = bytes[4];
        if ver != FIELD_DELTA_V1_VERSION {
            return Err(FieldDeltaError::UnsupportedVersion(ver));
        }
        bytes.advance(5);
        let delta = Self::decode_body(&mut bytes, 0)?;
        if !bytes.is_empty() {
            return Err(FieldDeltaError::TrailingBytes);
        }
        Ok(delta)
    }

    fn decode_body(buf: &mut &[u8], depth: usize) -> Result<Self, FieldDeltaError> {
        if depth > MAX_DELTA_DEPTH {
            return Err(FieldDeltaError::DepthLimitExceeded);
        }
        let count = get_bounded_count(buf, "ops")?;
        let mut ops = BTreeMap::new();
        for _ in 0..count {
            let fnum_u64 = get_varint(buf)?;
            let fnum = u32::try_from(fnum_u64).map_err(|_| FieldDeltaError::Decode {
                field: 0,
                detail: "field number overflow".into(),
            })?;
            if ops.contains_key(&fnum) {
                return Err(FieldDeltaError::DuplicateField(fnum));
            }
            let tag = get_u8(buf)?;
            let op = match tag {
                OP_SET_BYTES => FieldDeltaOp::SetBytes(get_bytes(buf)?),
                OP_CLEAR => FieldDeltaOp::Clear,
                OP_NESTED => {
                    let sub_bytes = get_bytes(buf)?;
                    let mut slice = sub_bytes.as_slice();
                    let sub = Self::decode_body(&mut slice, depth + 1)?;
                    if !slice.is_empty() {
                        return Err(FieldDeltaError::TrailingBytes);
                    }
                    FieldDeltaOp::Nested(sub)
                }
                OP_MAP_PATCH => {
                    let up_len = get_bounded_count(buf, "map upserts")?;
                    let mut upserts = BTreeMap::new();
                    for _ in 0..up_len {
                        let k = get_bytes(buf)?;
                        let v = get_bytes(buf)?;
                        if upserts.insert(k, v).is_some() {
                            return Err(FieldDeltaError::DuplicateKey);
                        }
                    }
                    let rm_len = get_bounded_count(buf, "map removes")?;
                    let mut seen_rm = BTreeSet::new();
                    let mut removes = Vec::with_capacity(rm_len.min(buf.len()));
                    for _ in 0..rm_len {
                        let k = get_bytes(buf)?;
                        if !seen_rm.insert(k.clone()) {
                            return Err(FieldDeltaError::DuplicateKey);
                        }
                        removes.push(k);
                    }
                    FieldDeltaOp::MapPatch(MapDeltaV1 { upserts, removes })
                }
                OP_REPEATED_PATCH => {
                    let has_replace_flag = get_u8(buf)?;
                    if has_replace_flag > 1 {
                        return Err(FieldDeltaError::Decode {
                            field: fnum,
                            detail: "invalid replace flag".into(),
                        });
                    }
                    let replace = if has_replace_flag == 1 {
                        let len = get_bounded_count(buf, "repeated replace")?;
                        let mut items = Vec::with_capacity(len.min(buf.len()));
                        for _ in 0..len {
                            items.push(get_bytes(buf)?);
                        }
                        Some(items)
                    } else {
                        None
                    };
                    let idx_len = get_bounded_count(buf, "repeated index_sets")?;
                    let mut index_sets = BTreeMap::new();
                    for _ in 0..idx_len {
                        let idx_u64 = get_varint(buf)?;
                        let idx = u32::try_from(idx_u64).map_err(|_| FieldDeltaError::Decode {
                            field: fnum,
                            detail: "repeated index overflow".into(),
                        })?;
                        let val = get_bytes(buf)?;
                        if index_sets.insert(idx, val).is_some() {
                            return Err(FieldDeltaError::DuplicateKey);
                        }
                    }
                    let app_len = get_bounded_count(buf, "repeated appends")?;
                    let mut appends = Vec::with_capacity(app_len.min(buf.len()));
                    for _ in 0..app_len {
                        appends.push(get_bytes(buf)?);
                    }
                    FieldDeltaOp::RepeatedPatch(RepeatedDeltaV1 {
                        replace,
                        index_sets,
                        appends,
                    })
                }
                OP_UNKNOWN_FIELDS => FieldDeltaOp::UnknownFields(get_bytes(buf)?),
                other => return Err(FieldDeltaError::UnknownOpTag(other)),
            };
            ops.insert(fnum, op);
        }
        Ok(Self { ops })
    }
}

/// Recursive field-number projection mask.
///
/// An entry `field_number -> None` includes the entire field verbatim;
/// `field_number -> Some(sub_mask)` recursively projects a singular message,
/// message-valued `oneof`, repeated message elements, or map message values.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProjectionMask {
    pub fields: BTreeMap<u32, Option<ProjectionMask>>,
}

impl ProjectionMask {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn include(mut self, field_number: u32) -> Self {
        self.fields.insert(field_number, None);
        self
    }

    pub fn include_nested(mut self, field_number: u32, sub: ProjectionMask) -> Self {
        self.fields.insert(field_number, Some(sub));
        self
    }

    pub fn from_fields(fields: impl IntoIterator<Item = u32>) -> Self {
        let mut mask = Self::new();
        for f in fields {
            mask.fields.insert(f, None);
        }
        mask
    }

    pub fn contains(&self, field_number: u32) -> bool {
        self.fields.contains_key(&field_number)
    }

    pub fn sub_mask(&self, field_number: u32) -> Option<&ProjectionMask> {
        self.fields.get(&field_number).and_then(|o| o.as_ref())
    }
}

/// Core ProtoArc v0.4 Rust `trait` implemented across all 5 configurations
/// (`[interpreted|compiled] × [flat|persistent|merkle]`).
pub trait ProtoArcValue: Clone + Send + Sync {
    type Edit;
    type Delta;
    type Projection;
    type View;
    type Error;

    /// Apply a known typed `Edit` in-place.
    fn apply(&mut self, edit: Self::Edit) -> Result<(), Self::Error>;

    /// Apply a known typed `Edit` in-place AND emit its exact minimal `Delta` in `O(1)`
    /// (without scanning unchanged fields or map entries).
    fn apply_recording(&mut self, edit: Self::Edit) -> Result<Self::Delta, Self::Error>;

    /// Discover changes between two independently obtained snapshots.
    fn diff(&self, other: &Self) -> Result<Self::Delta, Self::Error>;

    /// Transactionally apply a `Delta`. On any error, `self` MUST remain completely unmutated.
    fn apply_delta(&mut self, delta: &Self::Delta) -> Result<(), Self::Error>;

    /// Recursively project fields according to `Projection` (including repeated & map messages).
    fn project(&self, projection: &Self::Projection) -> Result<Self::View, Self::Error>;

    /// Incrementally project an unrestricted `Delta` through `Projection`, preserving the
    /// homomorphism `P(S ⊕ Δ) == P(S) ⊕ Δ_P` (restricted-only edits yield an empty delta).
    fn project_delta(
        &self,
        delta: &Self::Delta,
        projection: &Self::Projection,
    ) -> Result<Self::Delta, Self::Error>;

    /// Encode to canonical Protobuf wire bytes.
    fn encode(&self) -> Result<Bytes, Self::Error>;
}

/// Optional cryptographic commitment & witnessed projection `trait` (PARC3).
pub trait CommittedProtoArc: ProtoArcValue {
    type Witness;

    fn root(&self) -> Result<TreeHash, Self::Error>;
    fn dehydrate(&self, store: &(impl BlockStore + ?Sized)) -> Result<TreeHash, Self::Error>;
    fn dehydrate_session<S: BlockStore + ?Sized>(
        &self,
        session: &mut crate::store::Dehydrator<'_, S>,
    ) -> Result<TreeHash, Self::Error>;
    fn prove(&self, projection: &Self::Projection) -> Result<Self::Witness, Self::Error>;
}

fn put_varint(buf: &mut BytesMut, mut v: u64) {
    while v >= 0x80 {
        buf.put_u8(((v as u8) & 0x7f) | 0x80);
        v >>= 7;
    }
    buf.put_u8(v as u8);
}

fn get_varint(buf: &mut &[u8]) -> Result<u64, FieldDeltaError> {
    let mut res = 0u64;
    let mut shift = 0u32;
    loop {
        let b = get_u8(buf)?;
        if shift == 63 && b > 1 {
            return Err(FieldDeltaError::Truncated);
        }
        res |= ((b & 0x7f) as u64) << shift;
        if b & 0x80 == 0 {
            return Ok(res);
        }
        shift += 7;
        if shift >= 64 {
            return Err(FieldDeltaError::Truncated);
        }
    }
}

fn get_bounded_count(buf: &mut &[u8], label: &str) -> Result<usize, FieldDeltaError> {
    let n = get_varint(buf)?;
    let n = usize::try_from(n)
        .map_err(|_| FieldDeltaError::LimitExceeded(format!("{label} count overflow")))?;
    if n > MAX_DELTA_ITEMS {
        return Err(FieldDeltaError::LimitExceeded(format!(
            "{label} count {n} exceeds max {MAX_DELTA_ITEMS}"
        )));
    }
    Ok(n)
}

fn get_u8(buf: &mut &[u8]) -> Result<u8, FieldDeltaError> {
    if buf.is_empty() {
        return Err(FieldDeltaError::Truncated);
    }
    let b = buf[0];
    buf.advance(1);
    Ok(b)
}

fn put_bytes(buf: &mut BytesMut, data: &[u8]) {
    put_varint(buf, data.len() as u64);
    buf.put_slice(data);
}

fn get_bytes(buf: &mut &[u8]) -> Result<Vec<u8>, FieldDeltaError> {
    let len_u64 = get_varint(buf)?;
    let len = usize::try_from(len_u64)
        .map_err(|_| FieldDeltaError::LimitExceeded("byte length overflow".into()))?;
    if len > MAX_DELTA_BYTES {
        return Err(FieldDeltaError::LimitExceeded(format!(
            "payload length {len} exceeds max {MAX_DELTA_BYTES}"
        )));
    }
    if buf.len() < len {
        return Err(FieldDeltaError::Truncated);
    }
    let out = buf[..len].to_vec();
    buf.advance(len);
    Ok(out)
}
