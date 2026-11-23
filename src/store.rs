use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, RwLock};

use bytes::Bytes;

use crate::digest::{HashAlgorithm, NodeKind, TreeHash};
use crate::node::{ArcError, NodeRef, ProtoNode};
use crate::value::{FieldValue, MapKey, Scalar, UnknownField, WireType};

/// Boxed error returned by fallible [`BlockStore`] implementations.
pub type StoreError = Box<dyn std::error::Error + Send + Sync>;

/// Fallible, object-safe content-addressed block storage for dehydrated `ProtoNode`s.
pub trait BlockStore {
    /// Retrieve the encoded block bytes for `hash`, or `Ok(None)` if absent.
    fn get(&self, hash: &TreeHash) -> Result<Option<Arc<[u8]>>, StoreError>;

    /// Persist encoded block bytes under `hash`.
    fn put(&self, hash: TreeHash, bytes: Arc<[u8]>) -> Result<(), StoreError>;

    /// Return `Ok(true)` if `hash` is already present in this store.
    ///
    /// Implementations should override this when existence can be checked without
    /// cloning or reading the full block payload.
    fn contains(&self, hash: &TreeHash) -> Result<bool, StoreError> {
        Ok(self.get(hash)?.is_some())
    }
}

/// Thread-safe in-memory `BlockStore` backed by `RwLock<HashMap<TreeHash, Arc<[u8]>>>`.
#[derive(Debug, Default)]
pub struct MemStore {
    blocks: RwLock<HashMap<TreeHash, Arc<[u8]>>>,
}

impl MemStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> usize {
        self.blocks.read().expect("MemStore lock poisoned").len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn contains_key(&self, hash: &TreeHash) -> bool {
        self.blocks
            .read()
            .expect("MemStore lock poisoned")
            .contains_key(hash)
    }
}

impl BlockStore for MemStore {
    fn get(&self, hash: &TreeHash) -> Result<Option<Arc<[u8]>>, StoreError> {
        let guard = self.blocks.read().map_err(|_| "MemStore lock poisoned")?;
        Ok(guard.get(hash).cloned())
    }

    fn put(&self, hash: TreeHash, bytes: Arc<[u8]>) -> Result<(), StoreError> {
        let mut guard = self.blocks.write().map_err(|_| "MemStore lock poisoned")?;
        guard.insert(hash, bytes);
        Ok(())
    }

    fn contains(&self, hash: &TreeHash) -> Result<bool, StoreError> {
        let guard = self.blocks.read().map_err(|_| "MemStore lock poisoned")?;
        Ok(guard.contains_key(hash))
    }
}

// Binary block format magic + version tag (v3: NodeKind + v2 TreeHash layout).
const BLOCK_MAGIC: &[u8; 4] = b"PAB3";

const VAL_SCALAR: u8 = 0x01;
const VAL_BYTES: u8 = 0x02;
const VAL_STRING: u8 = 0x03;
const VAL_MESSAGE: u8 = 0x04;
const VAL_REPEATED: u8 = 0x05;
const VAL_MAP: u8 = 0x06;

const SCALAR_BOOL: u8 = 0x01;
const SCALAR_INT32: u8 = 0x02;
const SCALAR_INT64: u8 = 0x03;
const SCALAR_UINT32: u8 = 0x04;
const SCALAR_UINT64: u8 = 0x05;
const SCALAR_FLOAT: u8 = 0x06;
const SCALAR_DOUBLE: u8 = 0x07;
const SCALAR_ENUM: u8 = 0x08;

const KEY_BOOL: u8 = 0x01;
const KEY_INT: u8 = 0x02;
const KEY_UINT: u8 = 0x03;
const KEY_STRING: u8 = 0x04;

/// Default maximum nesting depth for `decode_node_block` / `DecodeOptions::untrusted`.
pub const DEFAULT_MAX_DECODE_DEPTH: usize = 64;

/// Configuration for block decoding and `BlockStore` hydration.
///
/// Length-vs-buffer bounds and structural ordering are **always** enforced regardless of
/// options so malformed inputs can never trigger an out-of-bounds allocation panic.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DecodeOptions {
    /// Maximum nested collection/value recursion depth (`None` disables the depth cap).
    pub max_depth: Option<usize>,
    /// Verify the decoded node's structural [`TreeHash`] against the requested hash when
    /// loading from a `BlockStore`. Set `true` for untrusted inputs; set `false` only for
    /// trusted local stores (which skips hashing and constructs the node with the requested
    /// hash directly).
    pub verify_hash: bool,
}

impl Default for DecodeOptions {
    fn default() -> Self {
        Self::untrusted()
    }
}

impl DecodeOptions {
    /// Safe defaults for untrusted inputs (`max_depth = Some(64)`, `verify_hash = true`).
    pub const fn untrusted() -> Self {
        Self {
            max_depth: Some(DEFAULT_MAX_DECODE_DEPTH),
            verify_hash: true,
        }
    }

    /// Fast path for trusted local stores (`max_depth = Some(64)`, `verify_hash = false`).
    /// Skips SHA-256 hashing during `from_cold_with` / `hydrate_path_with`, while keeping
    /// length-vs-buffer and structural ordering checks active.
    pub const fn trusted() -> Self {
        Self {
            max_depth: Some(DEFAULT_MAX_DECODE_DEPTH),
            verify_hash: false,
        }
    }

    /// Override the maximum nesting depth (`None` = unbounded).
    pub const fn with_max_depth(mut self, max_depth: Option<usize>) -> Self {
        self.max_depth = max_depth;
        self
    }
}

/// Persist `node` and all reachable `Hot` descendants into `store`, returning `node.tree_hash()`.
pub(crate) fn dehydrate_node(
    node: &ProtoNode,
    store: &(impl BlockStore + ?Sized),
) -> Result<TreeHash, ArcError> {
    let hash = node.tree_hash();
    if store
        .contains(&hash)
        .map_err(|e| ArcError::Store(e.to_string()))?
    {
        return Ok(hash);
    }

    for value in node.fields().values() {
        dehydrate_value(value, store)?;
    }

    let bytes = encode_node_block(node);
    store
        .put(hash, Arc::from(bytes))
        .map_err(|e| ArcError::Store(e.to_string()))?;
    Ok(hash)
}

fn dehydrate_value(value: &FieldValue, store: &(impl BlockStore + ?Sized)) -> Result<(), ArcError> {
    match value {
        FieldValue::Message(NodeRef::Hot(child)) => {
            dehydrate_node(child, store)?;
        }
        FieldValue::Repeated(items) => {
            for item in items.iter() {
                dehydrate_value(item, store)?;
            }
        }
        FieldValue::Map(entries) => {
            for v in entries.values() {
                dehydrate_value(v, store)?;
            }
        }
        FieldValue::Scalar(_)
        | FieldValue::Bytes(_)
        | FieldValue::String(_)
        | FieldValue::Message(NodeRef::Cold(_)) => {}
    }
    Ok(())
}

/// Load a single `ProtoNode` from `store` using explicit `DecodeOptions`.
pub(crate) fn load_node_with(
    hash: TreeHash,
    store: &(impl BlockStore + ?Sized),
    opts: &DecodeOptions,
) -> Result<ProtoNode, ArcError> {
    let bytes = store
        .get(&hash)
        .map_err(|e| ArcError::Store(e.to_string()))?
        .ok_or(ArcError::MissingBlock(hash))?;
    let (kind, fields, unknown) = decode_node_block_parts(&bytes, opts)?;
    if opts.verify_hash {
        let node = ProtoNode::new_with_kind(kind, fields, unknown);
        if node.tree_hash() != hash {
            return Err(ArcError::CorruptBlock {
                expected: hash,
                actual: node.tree_hash(),
            });
        }
        Ok(node)
    } else {
        Ok(ProtoNode::from_parts_unchecked(
            kind, hash, fields, unknown, None,
        ))
    }
}

/// Encode a `ProtoNode` into deterministic `PAB3` block bytes (child messages encoded as
/// algorithm-tagged [`TreeHash`]es).
pub fn encode_node_block(node: &ProtoNode) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(BLOCK_MAGIC);
    out.push(node.kind() as u8);
    write_u64(&mut out, node.fields().len() as u64);
    for (&field_number, value) in node.fields() {
        write_u32(&mut out, field_number);
        encode_value(value, &mut out);
    }
    write_u64(&mut out, node.unknown().len() as u64);
    for u in node.unknown() {
        write_u32(&mut out, u.field_number);
        out.push(u.wire_type as u8);
        write_bytes(&mut out, &u.raw_bytes);
    }
    out
}

/// Decode a `ProtoNode` from block bytes using safe untrusted defaults (`DecodeOptions::untrusted()`).
pub fn decode_node_block(input: &[u8]) -> Result<ProtoNode, ArcError> {
    decode_node_block_with(input, &DecodeOptions::untrusted())
}

/// Decode a `ProtoNode` from block bytes using explicit `DecodeOptions`.
/// Length-vs-buffer bounds and strict ascending ordering are always checked regardless of `opts`.
pub fn decode_node_block_with(input: &[u8], opts: &DecodeOptions) -> Result<ProtoNode, ArcError> {
    let (kind, fields, unknown) = decode_node_block_parts(input, opts)?;
    Ok(ProtoNode::new_with_kind(kind, fields, unknown))
}

#[allow(clippy::type_complexity)]
fn decode_node_block_parts(
    mut input: &[u8],
    opts: &DecodeOptions,
) -> Result<(NodeKind, BTreeMap<u32, FieldValue>, Vec<UnknownField>), ArcError> {
    let magic = take_exact(&mut input, 4)?;
    if magic != BLOCK_MAGIC {
        return Err(ArcError::DecodeBlock("invalid block magic".into()));
    }

    let kind_raw = read_u8(&mut input)?;
    let kind = NodeKind::from_u8(kind_raw)
        .ok_or_else(|| ArcError::DecodeBlock(format!("invalid node kind {kind_raw}")))?;

    let field_count = read_usize(&mut input)?;
    if field_count > input.len() {
        return Err(ArcError::DecodeBlock(format!(
            "field count {field_count} exceeds remaining bytes {}",
            input.len()
        )));
    }
    let mut fields = BTreeMap::new();
    let mut prev_field: Option<u32> = None;
    for _ in 0..field_count {
        let field_number = read_u32(&mut input)?;
        if field_number == 0 {
            return Err(ArcError::DecodeBlock("invalid field number 0".into()));
        }
        if let Some(prev) = prev_field
            && field_number <= prev
        {
            return Err(ArcError::DecodeBlock(format!(
                "field numbers must be strictly ascending (got {field_number} after {prev})"
            )));
        }
        prev_field = Some(field_number);
        let value = decode_value(&mut input, 0, opts.max_depth, false)?;
        fields.insert(field_number, value);
    }

    let unknown_count = read_usize(&mut input)?;
    if unknown_count > input.len() {
        return Err(ArcError::DecodeBlock(format!(
            "unknown count {unknown_count} exceeds remaining bytes {}",
            input.len()
        )));
    }
    let mut unknown = Vec::with_capacity(unknown_count.min(1024));
    for _ in 0..unknown_count {
        let field_number = read_u32(&mut input)?;
        if field_number == 0 {
            return Err(ArcError::DecodeBlock(
                "invalid unknown field number 0".into(),
            ));
        }
        let wt_raw = read_u8(&mut input)?;
        let wire_type = WireType::from_u8(wt_raw)
            .ok_or_else(|| ArcError::DecodeBlock(format!("invalid wire type {wt_raw}")))?;
        let raw_bytes = Arc::from(read_bytes(&mut input)?);
        unknown.push(UnknownField {
            field_number,
            wire_type,
            raw_bytes,
        });
    }

    if !input.is_empty() {
        return Err(ArcError::DecodeBlock("trailing bytes in block".into()));
    }

    Ok((kind, fields, unknown))
}

fn encode_value(value: &FieldValue, out: &mut Vec<u8>) {
    match value {
        FieldValue::Scalar(s) => {
            out.push(VAL_SCALAR);
            encode_scalar(*s, out);
        }
        FieldValue::Bytes(b) => {
            out.push(VAL_BYTES);
            write_bytes(out, b);
        }
        FieldValue::String(s) => {
            out.push(VAL_STRING);
            write_bytes(out, s.as_bytes());
        }
        FieldValue::Message(nref) => {
            let h = nref.tree_hash();
            out.push(VAL_MESSAGE);
            out.push(h.algorithm() as u8);
            out.extend_from_slice(h.as_bytes());
        }
        FieldValue::Repeated(items) => {
            out.push(VAL_REPEATED);
            write_u64(out, items.len() as u64);
            for item in items.iter() {
                encode_value(item, out);
            }
        }
        FieldValue::Map(entries) => {
            out.push(VAL_MAP);
            write_u64(out, entries.len() as u64);
            for (k, v) in entries.iter() {
                encode_map_key(k, out);
                encode_value(v, out);
            }
        }
    }
}

fn decode_value(
    input: &mut &[u8],
    depth: usize,
    max_depth: Option<usize>,
    in_collection: bool,
) -> Result<FieldValue, ArcError> {
    if let Some(limit) = max_depth
        && depth >= limit
    {
        return Err(ArcError::DecodeBlock(format!(
            "nesting depth exceeded limit ({limit})"
        )));
    }
    let tag = read_u8(input)?;
    match tag {
        VAL_SCALAR => Ok(FieldValue::Scalar(decode_scalar(input)?)),
        VAL_BYTES => Ok(FieldValue::Bytes(Bytes::copy_from_slice(read_bytes(
            input,
        )?))),
        VAL_STRING => {
            let bytes = read_bytes(input)?;
            let s = std::str::from_utf8(bytes)
                .map_err(|e| ArcError::DecodeBlock(format!("invalid utf-8: {e}")))?;
            Ok(FieldValue::string(s))
        }
        VAL_MESSAGE => {
            let alg_raw = read_u8(input)?;
            let alg = HashAlgorithm::from_u8(alg_raw).ok_or_else(|| {
                ArcError::DecodeBlock(format!("unknown hash algorithm {alg_raw}"))
            })?;
            let raw = take_exact(input, 32)?;
            let mut arr = [0u8; 32];
            arr.copy_from_slice(raw);
            Ok(FieldValue::Message(NodeRef::Cold(TreeHash::new(alg, arr))))
        }
        VAL_REPEATED => {
            if in_collection {
                return Err(ArcError::DecodeBlock(
                    "nested collections are not valid protobuf".into(),
                ));
            }
            let count = read_usize(input)?;
            if count > input.len() {
                return Err(ArcError::DecodeBlock(format!(
                    "repeated count {count} exceeds remaining bytes {}",
                    input.len()
                )));
            }
            let mut items = Vec::with_capacity(count.min(1024));
            for _ in 0..count {
                items.push(decode_value(input, depth + 1, max_depth, true)?);
            }
            Ok(FieldValue::repeated(items))
        }
        VAL_MAP => {
            if in_collection {
                return Err(ArcError::DecodeBlock(
                    "nested collections are not valid protobuf".into(),
                ));
            }
            let count = read_usize(input)?;
            if count > input.len() {
                return Err(ArcError::DecodeBlock(format!(
                    "map count {count} exceeds remaining bytes {}",
                    input.len()
                )));
            }
            let mut entries = BTreeMap::new();
            let mut prev_key: Option<MapKey> = None;
            for _ in 0..count {
                let k = decode_map_key(input)?;
                if let Some(ref prev) = prev_key {
                    if std::mem::discriminant(&k) != std::mem::discriminant(prev) {
                        return Err(ArcError::DecodeBlock(
                            "map keys must have a uniform key type".into(),
                        ));
                    }
                    if &k <= prev {
                        return Err(ArcError::DecodeBlock(
                            "map keys must be strictly ascending".into(),
                        ));
                    }
                }
                prev_key = Some(k.clone());
                let v = decode_value(input, depth + 1, max_depth, true)?;
                entries.insert(k, v);
            }
            Ok(FieldValue::map(entries))
        }
        other => Err(ArcError::DecodeBlock(format!("unknown value tag {other}"))),
    }
}

fn encode_scalar(s: Scalar, out: &mut Vec<u8>) {
    match s {
        Scalar::Bool(v) => {
            out.push(SCALAR_BOOL);
            out.push(u8::from(v));
        }
        Scalar::Int32(v) => {
            out.push(SCALAR_INT32);
            out.extend_from_slice(&v.to_le_bytes());
        }
        Scalar::Int64(v) => {
            out.push(SCALAR_INT64);
            out.extend_from_slice(&v.to_le_bytes());
        }
        Scalar::Uint32(v) => {
            out.push(SCALAR_UINT32);
            out.extend_from_slice(&v.to_le_bytes());
        }
        Scalar::Uint64(v) => {
            out.push(SCALAR_UINT64);
            out.extend_from_slice(&v.to_le_bytes());
        }
        Scalar::Float(v) => {
            out.push(SCALAR_FLOAT);
            out.extend_from_slice(&v.to_bits().to_le_bytes());
        }
        Scalar::Double(v) => {
            out.push(SCALAR_DOUBLE);
            out.extend_from_slice(&v.to_bits().to_le_bytes());
        }
        Scalar::Enum(v) => {
            out.push(SCALAR_ENUM);
            out.extend_from_slice(&v.to_le_bytes());
        }
    }
}

fn decode_scalar(input: &mut &[u8]) -> Result<Scalar, ArcError> {
    let tag = read_u8(input)?;
    match tag {
        SCALAR_BOOL => match read_u8(input)? {
            0 => Ok(Scalar::Bool(false)),
            1 => Ok(Scalar::Bool(true)),
            v => Err(ArcError::DecodeBlock(format!("invalid bool byte {v}"))),
        },
        SCALAR_INT32 => Ok(Scalar::Int32(i32::from_le_bytes(read_arr4(input)?))),
        SCALAR_INT64 => Ok(Scalar::Int64(i64::from_le_bytes(read_arr8(input)?))),
        SCALAR_UINT32 => Ok(Scalar::Uint32(u32::from_le_bytes(read_arr4(input)?))),
        SCALAR_UINT64 => Ok(Scalar::Uint64(u64::from_le_bytes(read_arr8(input)?))),
        SCALAR_FLOAT => Ok(Scalar::Float(f32::from_bits(u32::from_le_bytes(
            read_arr4(input)?,
        )))),
        SCALAR_DOUBLE => Ok(Scalar::Double(f64::from_bits(u64::from_le_bytes(
            read_arr8(input)?,
        )))),
        SCALAR_ENUM => Ok(Scalar::Enum(i32::from_le_bytes(read_arr4(input)?))),
        other => Err(ArcError::DecodeBlock(format!("unknown scalar tag {other}"))),
    }
}

fn encode_map_key(k: &MapKey, out: &mut Vec<u8>) {
    match k {
        MapKey::Bool(v) => {
            out.push(KEY_BOOL);
            out.push(u8::from(*v));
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
            write_bytes(out, s.as_bytes());
        }
    }
}

fn decode_map_key(input: &mut &[u8]) -> Result<MapKey, ArcError> {
    let tag = read_u8(input)?;
    match tag {
        KEY_BOOL => match read_u8(input)? {
            0 => Ok(MapKey::Bool(false)),
            1 => Ok(MapKey::Bool(true)),
            v => Err(ArcError::DecodeBlock(format!("invalid bool key byte {v}"))),
        },
        KEY_INT => Ok(MapKey::Int(i64::from_le_bytes(read_arr8(input)?))),
        KEY_UINT => Ok(MapKey::Uint(u64::from_le_bytes(read_arr8(input)?))),
        KEY_STRING => {
            let bytes = read_bytes(input)?;
            let s = std::str::from_utf8(bytes)
                .map_err(|e| ArcError::DecodeBlock(format!("invalid utf-8 key: {e}")))?;
            Ok(MapKey::String(s.to_owned()))
        }
        other => Err(ArcError::DecodeBlock(format!(
            "unknown map key tag {other}"
        ))),
    }
}

fn write_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn write_u64(out: &mut Vec<u8>, v: u64) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn write_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    write_u64(out, bytes.len() as u64);
    out.extend_from_slice(bytes);
}

fn take_exact<'a>(input: &mut &'a [u8], len: usize) -> Result<&'a [u8], ArcError> {
    if input.len() < len {
        return Err(ArcError::DecodeBlock("unexpected EOF in block".into()));
    }
    let (head, rest) = input.split_at(len);
    *input = rest;
    Ok(head)
}

fn read_u8(input: &mut &[u8]) -> Result<u8, ArcError> {
    Ok(take_exact(input, 1)?[0])
}

fn read_arr4(input: &mut &[u8]) -> Result<[u8; 4], ArcError> {
    let mut arr = [0u8; 4];
    arr.copy_from_slice(take_exact(input, 4)?);
    Ok(arr)
}

fn read_arr8(input: &mut &[u8]) -> Result<[u8; 8], ArcError> {
    let mut arr = [0u8; 8];
    arr.copy_from_slice(take_exact(input, 8)?);
    Ok(arr)
}

fn read_u32(input: &mut &[u8]) -> Result<u32, ArcError> {
    Ok(u32::from_le_bytes(read_arr4(input)?))
}

fn read_usize(input: &mut &[u8]) -> Result<usize, ArcError> {
    let v = u64::from_le_bytes(read_arr8(input)?);
    usize::try_from(v).map_err(|_| ArcError::DecodeBlock("length overflow".into()))
}

fn read_bytes<'a>(input: &mut &'a [u8]) -> Result<&'a [u8], ArcError> {
    let len = read_usize(input)?;
    take_exact(input, len)
}
