use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, RwLock};

use bytes::Bytes;

use protoarc_rule::{
    AlgorithmId, ByteSink, ChunkTreeConfig, DecodedNode, DecodedValue, HasherAlg, NodeKind,
    RuleError, Sha256Alg, TreeHash, VecSink, decode_node_block as rule_decode_node_block,
    encode_node_block_with as rule_encode_node_block_with, varint, verify_stored_block,
};

use crate::digest::provisional_chunk_config;
use crate::node::{ArcError, ColdRef, NodeRef, ProtoNode};
use crate::value::FieldValue;

pub use protoarc_rule::DEFAULT_MAX_DECODE_DEPTH;

/// Boxed error returned by fallible [`BlockStore`] implementations.
pub type StoreError = Box<dyn std::error::Error + Send + Sync>;

/// Fallible, object-safe content-addressed block storage for dehydrated `ProtoNode`s and chunk trees.
pub trait BlockStore {
    /// Retrieve the encoded block bytes for `hash`, or `Ok(None)` if absent.
    fn get(&self, hash: &TreeHash) -> Result<Option<Arc<[u8]>>, StoreError>;

    /// Persist encoded block bytes under `hash`.
    fn put(&self, hash: TreeHash, bytes: Arc<[u8]>) -> Result<(), StoreError>;

    /// Return `Ok(true)` if `hash` is already present in this store.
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

pub(crate) const CHUNK_LEAF_MAGIC: &[u8; 4] = b"PABL";
pub(crate) const CHUNK_NODE_MAGIC: &[u8; 4] = b"PABN";
pub(crate) const CHUNK_ROOT_MAGIC: &[u8; 4] = b"PABR";

/// Configuration for block decoding and `BlockStore` hydration.
///
/// Length-vs-buffer bounds, minimal varints, and structural ordering are **always** enforced
/// regardless of options.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DecodeOptions {
    /// Maximum nested collection/value recursion depth (`None` disables the depth cap).
    pub max_depth: Option<usize>,
    /// Verify the stored block body directly against the requested hash before decoding.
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

/// Persist `node`, all reachable `Hot` descendants, and any large chunked `Bytes`/`String`
/// trees into `store` under `alg`.
pub(crate) fn dehydrate_node_with(
    node: &ProtoNode,
    alg: &dyn HasherAlg,
    store: &(impl BlockStore + ?Sized),
) -> Result<TreeHash, ArcError> {
    let hash = node.hash_for(alg)?;
    if store
        .contains(&hash)
        .map_err(|e| ArcError::Store(e.to_string()))?
    {
        return Ok(hash);
    }

    let cfg = node.chunk_config();
    for value in node.fields().values() {
        dehydrate_value(value, cfg, alg, store)?;
    }

    let bytes = encode_node_block_with(alg, node)?;
    store
        .put(hash, Arc::from(bytes))
        .map_err(|e| ArcError::Store(e.to_string()))?;
    Ok(hash)
}

fn dehydrate_value(
    value: &FieldValue,
    cfg: &ChunkTreeConfig,
    alg: &dyn HasherAlg,
    store: &(impl BlockStore + ?Sized),
) -> Result<(), ArcError> {
    match value {
        FieldValue::Message(NodeRef::Hot(child)) => {
            dehydrate_node_with(child, alg, store)?;
        }
        FieldValue::Bytes(b) if b.len() > cfg.inline_bytes_threshold => {
            dehydrate_chunk_tree(b, false, cfg, alg, store)?;
        }
        FieldValue::String(s) if s.len() > cfg.inline_bytes_threshold => {
            dehydrate_chunk_tree(s.as_bytes(), true, cfg, alg, store)?;
        }
        FieldValue::Repeated(items) => {
            for item in items.iter() {
                dehydrate_value(item, cfg, alg, store)?;
            }
        }
        FieldValue::Map(entries) => {
            for v in entries.values() {
                dehydrate_value(v, cfg, alg, store)?;
            }
        }
        FieldValue::Scalar(_)
        | FieldValue::Bytes(_)
        | FieldValue::ColdBytes(_)
        | FieldValue::String(_)
        | FieldValue::ColdString(_)
        | FieldValue::Message(NodeRef::Cold(_)) => {}
    }
    Ok(())
}

fn dehydrate_chunk_tree(
    bytes: &[u8],
    is_string: bool,
    cfg: &ChunkTreeConfig,
    alg: &dyn HasherAlg,
    store: &(impl BlockStore + ?Sized),
) -> Result<TreeHash, ArcError> {
    cfg.validate()?;
    let mut level = Vec::new();
    if bytes.is_empty() {
        let leaf_h = alg.hash_chunk_leaf(is_string, &[]);
        put_chunk_leaf(leaf_h, &[], store)?;
        level.push(leaf_h);
    } else {
        for chunk in bytes.chunks(cfg.chunk_size) {
            let leaf_h = alg.hash_chunk_leaf(is_string, chunk);
            put_chunk_leaf(leaf_h, chunk, store)?;
            level.push(leaf_h);
        }
    }

    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len().div_ceil(cfg.arity));
        for group in level.chunks(cfg.arity) {
            let node_h = alg.hash_chunk_node(is_string, group);
            put_chunk_node(node_h, group, store)?;
            next.push(node_h);
        }
        level = next;
    }

    let inner_root = level[0];
    let root_h = alg.hash_chunk_root(is_string, bytes.len(), inner_root);
    put_chunk_root(root_h, bytes.len(), inner_root, store)?;
    Ok(root_h)
}

fn put_chunk_leaf(
    hash: TreeHash,
    chunk: &[u8],
    store: &(impl BlockStore + ?Sized),
) -> Result<(), ArcError> {
    if store
        .contains(&hash)
        .map_err(|e| ArcError::Store(e.to_string()))?
    {
        return Ok(());
    }
    let mut sink = VecSink(Vec::with_capacity(4 + 10 + chunk.len()));
    sink.write(CHUNK_LEAF_MAGIC)?;
    varint::write_varint_u64(chunk.len() as u64, &mut sink)?;
    sink.write(chunk)?;
    store
        .put(hash, Arc::from(sink.0))
        .map_err(|e| ArcError::Store(e.to_string()))
}

fn put_chunk_node(
    hash: TreeHash,
    children: &[TreeHash],
    store: &(impl BlockStore + ?Sized),
) -> Result<(), ArcError> {
    if store
        .contains(&hash)
        .map_err(|e| ArcError::Store(e.to_string()))?
    {
        return Ok(());
    }
    let mut sink = VecSink(Vec::with_capacity(4 + 10 + children.len() * 32));
    sink.write(CHUNK_NODE_MAGIC)?;
    varint::write_varint_u64(children.len() as u64, &mut sink)?;
    for c in children {
        sink.write(c.as_bytes())?;
    }
    store
        .put(hash, Arc::from(sink.0))
        .map_err(|e| ArcError::Store(e.to_string()))
}

fn put_chunk_root(
    hash: TreeHash,
    total_len: usize,
    inner_root: TreeHash,
    store: &(impl BlockStore + ?Sized),
) -> Result<(), ArcError> {
    if store
        .contains(&hash)
        .map_err(|e| ArcError::Store(e.to_string()))?
    {
        return Ok(());
    }
    let mut sink = VecSink(Vec::with_capacity(4 + 10 + 32));
    sink.write(CHUNK_ROOT_MAGIC)?;
    varint::write_varint_u64(total_len as u64, &mut sink)?;
    sink.write(inner_root.as_bytes())?;
    store
        .put(hash, Arc::from(sink.0))
        .map_err(|e| ArcError::Store(e.to_string()))
}

/// Load a single `ProtoNode` from `store` under `alg` using [`provisional_chunk_config`].
///
/// When `opts.verify_hash` is `true`, verifies `alg.hash_body(kind, &bytes[4..]) == hash`
/// **directly before decoding** (zero decoding allocations on corrupt blocks).
#[allow(dead_code)]
pub(crate) fn load_node_with_alg(
    hash: TreeHash,
    alg: &dyn HasherAlg,
    store: &(impl BlockStore + ?Sized),
    opts: &DecodeOptions,
) -> Result<ProtoNode, ArcError> {
    load_node_with_alg_and_config(hash, alg, store, opts, provisional_chunk_config())
}

/// Load a single `ProtoNode` from `store` under `alg` and explicit `chunk_config`.
///
/// When `opts.verify_hash` is `true`, verifies `alg.hash_body(kind, &bytes[4..]) == hash`
/// **directly before decoding** (zero decoding allocations on corrupt blocks).
pub(crate) fn load_node_with_alg_and_config(
    hash: TreeHash,
    alg: &dyn HasherAlg,
    store: &(impl BlockStore + ?Sized),
    opts: &DecodeOptions,
    chunk_config: ChunkTreeConfig,
) -> Result<ProtoNode, ArcError> {
    chunk_config.validate()?;
    if hash.algorithm_id() != alg.algorithm_id() {
        return Err(ArcError::MissingAlgorithmHash {
            algorithm: alg.algorithm_id(),
        });
    }
    let bytes = store
        .get(&hash)
        .map_err(|e| ArcError::Store(e.to_string()))?
        .ok_or(ArcError::MissingBlock(hash))?;

    if opts.verify_hash {
        match verify_stored_block(hash, &bytes, alg) {
            Ok(_) => {}
            Err(RuleError::BlockDigestMismatch) => {
                let kind = NodeKind::from_block_magic(&bytes[..4]).expect("magic checked");
                let actual = alg.hash_body(kind, &bytes[4..]);
                return Err(ArcError::CorruptBlock {
                    expected: hash,
                    actual,
                });
            }
            Err(e) => {
                return Err(ArcError::DecodeBlock(e.to_string()));
            }
        }
    }

    let decoded = rule_decode_node_block(&bytes, opts.max_depth)
        .map_err(|e| ArcError::DecodeBlock(e.to_string()))?;
    Ok(node_from_decoded(decoded, hash, chunk_config))
}

pub(crate) fn hydrate_bytes_from_store(
    target: TreeHash,
    alg: &dyn HasherAlg,
    store: &(impl BlockStore + ?Sized),
    opts: &DecodeOptions,
) -> Result<Bytes, ArcError> {
    let raw = load_chunk_tree(target, false, alg, store, opts)?;
    Ok(Bytes::from(raw))
}

pub(crate) fn hydrate_string_from_store(
    target: TreeHash,
    alg: &dyn HasherAlg,
    store: &(impl BlockStore + ?Sized),
    opts: &DecodeOptions,
) -> Result<Arc<str>, ArcError> {
    let raw = load_chunk_tree(target, true, alg, store, opts)?;
    let s = std::str::from_utf8(&raw)
        .map_err(|e| ArcError::DecodeBlock(format!("invalid utf-8 in chunked string: {e}")))?;
    Ok(Arc::from(s))
}

fn load_chunk_tree(
    target: TreeHash,
    is_string: bool,
    alg: &dyn HasherAlg,
    store: &(impl BlockStore + ?Sized),
    opts: &DecodeOptions,
) -> Result<Vec<u8>, ArcError> {
    let alg_id = alg.algorithm_id();
    if target.algorithm_id() != alg_id {
        return Err(ArcError::MissingAlgorithmHash { algorithm: alg_id });
    }
    let root_bytes = store
        .get(&target)
        .map_err(|e| ArcError::Store(e.to_string()))?
        .ok_or(ArcError::MissingBlock(target))?;
    if root_bytes.len() < 4 || &root_bytes[..4] != CHUNK_ROOT_MAGIC {
        return Err(ArcError::DecodeBlock("invalid chunk root magic".into()));
    }
    let mut cur = &root_bytes[4..];
    let total_len =
        varint::read_varint_usize(&mut cur).map_err(|e| ArcError::DecodeBlock(e.to_string()))?;
    if cur.len() != 32 {
        return Err(ArcError::DecodeBlock("invalid chunk root payload".into()));
    }
    let mut inner_arr = [0u8; 32];
    inner_arr.copy_from_slice(cur);
    let inner_root = TreeHash::with_algorithm_id(alg_id, inner_arr);
    if opts.verify_hash {
        let actual = alg.hash_chunk_root(is_string, total_len, inner_root);
        if actual != target {
            return Err(ArcError::CorruptBlock {
                expected: target,
                actual,
            });
        }
    }

    let mut out = Vec::with_capacity(total_len.min(1024 * 1024));
    load_chunk_subtree(inner_root, is_string, alg, store, opts, 0, &mut out)?;
    if out.len() != total_len {
        return Err(ArcError::DecodeBlock(format!(
            "chunk tree total length mismatch: expected {total_len}, got {}",
            out.len()
        )));
    }
    Ok(out)
}

fn load_chunk_subtree(
    hash: TreeHash,
    is_string: bool,
    alg: &dyn HasherAlg,
    store: &(impl BlockStore + ?Sized),
    opts: &DecodeOptions,
    depth: usize,
    out: &mut Vec<u8>,
) -> Result<(), ArcError> {
    if let Some(limit) = opts.max_depth
        && depth >= limit
    {
        return Err(ArcError::DecodeBlock(format!(
            "chunk tree depth exceeded limit ({limit})"
        )));
    }
    let bytes = store
        .get(&hash)
        .map_err(|e| ArcError::Store(e.to_string()))?
        .ok_or(ArcError::MissingBlock(hash))?;
    if bytes.len() < 4 {
        return Err(ArcError::DecodeBlock("truncated chunk block".into()));
    }
    let magic = &bytes[..4];
    let mut cur = &bytes[4..];
    if magic == CHUNK_LEAF_MAGIC {
        let len = varint::read_varint_usize(&mut cur)
            .map_err(|e| ArcError::DecodeBlock(e.to_string()))?;
        if cur.len() != len {
            return Err(ArcError::DecodeBlock("chunk leaf length mismatch".into()));
        }
        if opts.verify_hash {
            let actual = alg.hash_chunk_leaf(is_string, cur);
            if actual != hash {
                return Err(ArcError::CorruptBlock {
                    expected: hash,
                    actual,
                });
            }
        }
        out.extend_from_slice(cur);
        Ok(())
    } else if magic == CHUNK_NODE_MAGIC {
        let count = varint::read_varint_usize(&mut cur)
            .map_err(|e| ArcError::DecodeBlock(e.to_string()))?;
        if cur.len() != count.saturating_mul(32) {
            return Err(ArcError::DecodeBlock("chunk node length mismatch".into()));
        }
        let mut children = Vec::with_capacity(count.min(1024));
        for &arr in cur.as_chunks::<32>().0 {
            children.push(TreeHash::with_algorithm_id(hash.algorithm_id(), arr));
        }
        if opts.verify_hash {
            let actual = alg.hash_chunk_node(is_string, &children);
            if actual != hash {
                return Err(ArcError::CorruptBlock {
                    expected: hash,
                    actual,
                });
            }
        }
        for child in children {
            load_chunk_subtree(child, is_string, alg, store, opts, depth + 1, out)?;
        }
        Ok(())
    } else {
        Err(ArcError::DecodeBlock("invalid chunk block magic".into()))
    }
}

/// Encode a `ProtoNode` into deterministic `PAB3` / `PABB` block bytes under SHA-256.
pub fn encode_node_block(node: &ProtoNode) -> Vec<u8> {
    encode_node_block_with(&Sha256Alg::new(), node).expect("SHA-256 block encoding")
}

/// Encode a `ProtoNode` into deterministic `PAB3` / `PABB` block bytes under `alg`.
pub fn encode_node_block_with(alg: &dyn HasherAlg, node: &ProtoNode) -> Result<Vec<u8>, ArcError> {
    // Pre-populate cache/resolve child digests via `hash_for`, or build view directly.
    let _ = node.hash_for(alg)?;
    let mut leaf_digests = BTreeMap::new();
    let mut child_hashes = BTreeMap::new();
    collect_resolved(node, alg, &mut leaf_digests, &mut child_hashes)?;
    let view = node.as_rule_view(alg, &leaf_digests, &child_hashes);
    Ok(rule_encode_node_block_with(
        alg,
        &view,
        node.chunk_config(),
    )?)
}

fn collect_resolved(
    node: &ProtoNode,
    alg: &dyn HasherAlg,
    leaf_digests: &mut BTreeMap<u32, TreeHash>,
    child_hashes: &mut BTreeMap<usize, TreeHash>,
) -> Result<(), ArcError> {
    let alg_id = alg.algorithm_id();
    for (&field_number, val) in node.fields() {
        match val {
            FieldValue::Bytes(b) if b.len() > node.chunk_config().inline_bytes_threshold => {
                if let Some(d) = node.cached_leaf_digest(alg_id, field_number) {
                    leaf_digests.insert(field_number, d);
                }
            }
            FieldValue::ColdBytes(cold) => {
                let h = cold
                    .get(alg_id)
                    .ok_or(ArcError::MissingAlgorithmHash { algorithm: alg_id })?;
                leaf_digests.insert(field_number, h);
            }
            FieldValue::String(s) if s.len() > node.chunk_config().inline_bytes_threshold => {
                if let Some(d) = node.cached_leaf_digest(alg_id, field_number) {
                    leaf_digests.insert(field_number, d);
                }
            }
            FieldValue::ColdString(cold) => {
                let h = cold
                    .get(alg_id)
                    .ok_or(ArcError::MissingAlgorithmHash { algorithm: alg_id })?;
                leaf_digests.insert(field_number, h);
            }
            FieldValue::Message(nref) => {
                let ptr_key = (nref as *const NodeRef) as usize;
                child_hashes.insert(ptr_key, nref.hash_for(alg)?);
            }
            FieldValue::Repeated(items) => {
                for item in items.iter() {
                    if let FieldValue::Message(nref) = item {
                        let ptr_key = (nref as *const NodeRef) as usize;
                        child_hashes.insert(ptr_key, nref.hash_for(alg)?);
                    }
                }
            }
            FieldValue::Map(entries) => {
                for v in entries.values() {
                    if let FieldValue::Message(nref) = v {
                        let ptr_key = (nref as *const NodeRef) as usize;
                        child_hashes.insert(ptr_key, nref.hash_for(alg)?);
                    }
                }
            }
            _ => {}
        }
    }
    Ok(())
}

/// Decode a `ProtoNode` from block bytes using safe untrusted defaults (`DecodeOptions::untrusted()`).
pub fn decode_node_block(input: &[u8]) -> Result<ProtoNode, ArcError> {
    decode_node_block_with(input, &DecodeOptions::untrusted())
}

/// Decode a `ProtoNode` from block bytes using explicit `DecodeOptions` (SHA-256, [`provisional_chunk_config`]).
pub fn decode_node_block_with(input: &[u8], opts: &DecodeOptions) -> Result<ProtoNode, ArcError> {
    decode_node_block_with_config(input, opts, provisional_chunk_config())
}

/// Decode a `ProtoNode` from block bytes using explicit `DecodeOptions` and [`ChunkTreeConfig`].
pub fn decode_node_block_with_config(
    input: &[u8],
    opts: &DecodeOptions,
    chunk_config: ChunkTreeConfig,
) -> Result<ProtoNode, ArcError> {
    chunk_config.validate()?;
    let decoded = rule_decode_node_block(input, opts.max_depth)
        .map_err(|e| ArcError::DecodeBlock(e.to_string()))?;
    let mut fields = BTreeMap::new();
    for (k, v) in decoded.fields {
        fields.insert(k, field_value_from_decoded(v, AlgorithmId::SHA256));
    }
    ProtoNode::with_chunk_config(decoded.kind, fields, decoded.unknown, chunk_config)
}

fn node_from_decoded(
    decoded: DecodedNode,
    verified_hash: TreeHash,
    chunk_config: ChunkTreeConfig,
) -> ProtoNode {
    let alg_id = verified_hash.algorithm_id();
    let mut leaf_digests = BTreeMap::new();
    let mut fields = BTreeMap::new();
    for (k, v) in decoded.fields {
        match &v {
            DecodedValue::BytesTree(arr) | DecodedValue::StringTree(arr) => {
                leaf_digests.insert(k, TreeHash::with_algorithm_id(alg_id, *arr));
            }
            _ => {}
        }
        fields.insert(k, field_value_from_decoded(v, alg_id));
    }
    let leaves_opt = if leaf_digests.is_empty() {
        None
    } else {
        Some(Arc::new(leaf_digests))
    };
    ProtoNode::from_parts_unchecked(
        decoded.kind,
        chunk_config,
        verified_hash,
        fields,
        decoded.unknown,
        leaves_opt,
    )
}

fn field_value_from_decoded(v: DecodedValue, alg_id: AlgorithmId) -> FieldValue {
    match v {
        DecodedValue::Scalar(s) => FieldValue::Scalar(s),
        DecodedValue::BytesInline(b) => FieldValue::Bytes(Bytes::from(b)),
        DecodedValue::BytesTree(arr) => {
            FieldValue::ColdBytes(ColdRef::single(TreeHash::with_algorithm_id(alg_id, arr)))
        }
        DecodedValue::StringInline(s) => FieldValue::string(s),
        DecodedValue::StringTree(arr) => {
            FieldValue::ColdString(ColdRef::single(TreeHash::with_algorithm_id(alg_id, arr)))
        }
        DecodedValue::Message(arr) => {
            FieldValue::Message(NodeRef::cold(TreeHash::with_algorithm_id(alg_id, arr)))
        }
        DecodedValue::Repeated(items) => FieldValue::repeated(
            items
                .into_iter()
                .map(|item| field_value_from_decoded(item, alg_id))
                .collect(),
        ),
        DecodedValue::Map(entries) => FieldValue::map(
            entries
                .into_iter()
                .map(|(k, v)| (k, field_value_from_decoded(v, alg_id)))
                .collect(),
        ),
        other => unreachable!("unexpected DecodedValue variant: {other:?}"),
    }
}
