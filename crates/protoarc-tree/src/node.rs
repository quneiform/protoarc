// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::collections::BTreeMap;
use std::sync::{Arc, OnceLock, RwLock};

use thiserror::Error;

use protoarc_rule::{
    AlgorithmId, COLLECTION_CHUNK_SIZE, COLLECTION_THRESHOLD, ChunkTreeConfig, CollectionLevels,
    FieldKindTag, FieldProof, FieldVisitor, HasherAlg, LeafKind, MapEntryVisitor, MapKey, MapView,
    NodeKind, NodeView, RedactionMode, RepeatedView, RuleError, Scalar, Sha256Alg, SubscriptKind,
    TreeHash, UnknownField, UnknownVisitor, UpdateWitness, ValueVisitor, WitnessNode,
    collection_levels_dyn, encode_list_chunk_dyn,
    encode_node_block_with as rule_encode_node_block_with, hash_bytes_chunk_tree_dyn,
    hash_node_dyn, hash_string_chunk_tree_dyn,
};

use crate::diff::{EditOp, FieldDiff};
use crate::digest::provisional_chunk_config;
use crate::path::{FieldPath, PathStep, Subscript};
use crate::proof::{
    diff_nodes_to_witness, prove_map_field_absence, prove_path, witness_for_update,
};
use crate::store::{
    BlockStore, DecodeOptions, dehydrate_node_with, hydrate_bytes_from_store,
    hydrate_list_from_store, hydrate_string_from_store, load_arc_node_cached,
    load_node_with_alg_and_config,
};
use crate::value::{ColdCollection, FieldValue, Stub, StubKind};

/// Errors returned by `ProtoArc`, `MerkleCollection`, and `MerkleMap` operations.
#[non_exhaustive]
#[derive(Debug, Error, PartialEq, Eq)]
pub enum ArcError {
    #[error("empty field path")]
    EmptyPath,
    #[error("cannot descend into cold node {0} without hydration")]
    ColdNode(TreeHash),
    #[error("cannot read cold bytes {0} without hydration")]
    ColdBytes(TreeHash),
    /// An element read or edit reached a list collection that is still `Cold`.
    #[error("cannot read an element of cold list collection {0} without hydration")]
    ColdList(TreeHash),
    #[error("missing hash for algorithm {algorithm}")]
    MissingAlgorithmHash { algorithm: AlgorithmId },
    #[error("empty cold reference")]
    EmptyColdRef,
    #[error("conflicting hashes for algorithm {algorithm}")]
    ConflictingColdHashes { algorithm: AlgorithmId },
    #[error("field {field_number} not found")]
    FieldNotFound { field_number: u32 },
    #[error("field {field_number} is not a message")]
    NotAMessage { field_number: u32 },
    #[error("field {field_number} is not a repeated collection")]
    NotRepeated { field_number: u32 },
    #[error("field {field_number} is not a map")]
    NotAMap { field_number: u32 },
    #[error("repeated index {index} out of bounds (len {len})")]
    IndexOutOfBounds { index: usize, len: usize },
    #[error("map key {key:?} not found")]
    MissingMapKey { key: MapKey },
    #[error("block {0} not found in store")]
    MissingBlock(TreeHash),
    #[error("corrupt block: expected {expected}, got {actual}")]
    CorruptBlock {
        expected: TreeHash,
        actual: TreeHash,
    },
    #[error("failed to decode block: {0}")]
    DecodeBlock(String),
    #[error("block store error: {0}")]
    Store(String),
    #[error("rule error: {0}")]
    Rule(#[from] RuleError),
    /// A mask path names a field the caller's `FieldKindTable` does not declare.
    #[error("field {field_number} is not declared in the field-kind table")]
    FieldNotInKinds { field_number: u32 },
    /// A `drop` path names a field number that the node holds in its unknown-field section,
    /// which a drop cannot hide while keeping the rest of the node.
    #[error("field {field_number} is an unknown field; a drop cannot hide it")]
    DropOfUnknownField { field_number: u32 },
    /// A value's shape disagrees with the kind the `FieldKindTable` declares for its field.
    #[error("field {field_number} does not hold the kind its field-kind table declares")]
    FieldKindMismatch { field_number: u32 },
    /// A `MessageId` that the `FieldKindTable` in use did not hand out.
    #[error("message kind {id} is not in the field-kind table")]
    UnknownMessageKind { id: usize },
    /// A mask path puts a subscript on a singular or oneof field.
    #[error("field {field_number} is singular and takes no subscript")]
    SubscriptOnSingular { field_number: u32 },
    /// Two members of one `oneof` are present on the same node.
    #[error("fields {first} and {second} are members of the same oneof and both present")]
    OneofConflict { first: u32, second: u32 },
    /// A wildcard or range subscript reached an operation that resolves exactly one target
    /// (an edit, a draft, a proof, hydration or an element read). Those subscripts are for
    /// reading through a mask.
    #[error(
        "field {field_number}: a {kind} subscript names a set of positions; this operation needs exactly one"
    )]
    InexactSubscript {
        field_number: u32,
        kind: SubscriptKind,
    },
    /// A node, block or descriptor of one redaction mode met where the arc's mode was
    /// expected: a fork or draft that would place a node of one mode inside an
    /// arc of another, or a cold load whose root block names another mode than asked for.
    #[error("redaction mode mismatch: expected {expected}, found {found}")]
    RedactionModeMismatch {
        expected: RedactionMode,
        found: RedactionMode,
    },
    /// A stub was asked for or given where the arc's redaction mode cannot commit it: mode
    /// `NONE` keeps scalars and small values inline as plaintext, so their stubs, element
    /// stubs, map entry stubs and chunk stubs are refused. A message or a large
    /// `bytes`/`string` value (whose body payload is already a digest) can be a stub in
    /// every mode.
    #[error("field {field_number}: a stub of {kind:?} is refused under redaction mode {mode}")]
    StubRefused {
        mode: RedactionMode,
        field_number: u32,
        kind: StubKind,
    },
    /// A path reached a hidden value (a stub) and needed what it hides.
    #[error("field {field_number} is hidden (a stub); its value is not here")]
    HiddenValue { field_number: u32 },
    /// An operation not built for this redaction mode yet (update witnesses and map
    /// absence proofs are mode `NONE` only).
    #[error("{operation} is not supported under redaction mode {mode}")]
    UnsupportedInMode {
        mode: RedactionMode,
        operation: &'static str,
    },
    /// A `ProtoArcProfile` disagreed with the tree's mode, chunk config, or bare roots.
    #[error("profile mismatch: {0}")]
    ProfileMismatch(&'static str),
    /// A path carried a [`protoarc_rule::ByteRange`] on an operation that expects a whole-value
    /// path (use [`ProtoArc::prove_byte_range_path_with`] or [`crate::masked_map_values`] for
    /// byte-range operations).
    #[error("field {field_number}: byte_range path is not supported by this whole-value operation")]
    ByteRangeNotSupported { field_number: u32 },
}

impl ArcError {
    /// The refusal for a wildcard or range `subscript` on `field_number`.
    pub(crate) fn inexact(field_number: u32, subscript: &Subscript) -> Self {
        Self::InexactSubscript {
            field_number,
            kind: subscript.kind(),
        }
    }
}

/// Refuse `path` when any step names a set of positions (wildcard, range) or carries a
/// sub-value [`protoarc_rule::ByteRange`].
pub(crate) fn require_exact(path: &FieldPath) -> Result<(), ArcError> {
    if let Some((field_number, kind)) = path.first_inexact() {
        return Err(ArcError::InexactSubscript { field_number, kind });
    }
    if let Some(step) = path.steps().iter().find(|s| s.byte_range.is_some()) {
        return Err(ArcError::ByteRangeNotSupported {
            field_number: step.field_number,
        });
    }
    Ok(())
}

/// Content-addressed cold reference carrying one [`TreeHash`] per algorithm in use.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ColdRef {
    hashes: Arc<BTreeMap<AlgorithmId, TreeHash>>,
}

impl ColdRef {
    /// Construct a `ColdRef` with a single [`TreeHash`].
    pub fn single(hash: TreeHash) -> Self {
        let mut map = BTreeMap::new();
        map.insert(hash.algorithm_id(), hash);
        Self {
            hashes: Arc::new(map),
        }
    }

    /// Construct a `ColdRef` carrying multiple algorithm hashes for the same cut.
    pub fn multi(hashes: impl IntoIterator<Item = TreeHash>) -> Result<Self, ArcError> {
        let mut map = BTreeMap::new();
        for h in hashes {
            let id = h.algorithm_id();
            if let Some(prev) = map.insert(id, h)
                && prev != h
            {
                return Err(ArcError::ConflictingColdHashes { algorithm: id });
            }
        }
        if map.is_empty() {
            return Err(ArcError::EmptyColdRef);
        }
        Ok(Self {
            hashes: Arc::new(map),
        })
    }

    /// Look up the [`TreeHash`] for `alg`, if present.
    pub fn get(&self, alg: AlgorithmId) -> Option<TreeHash> {
        self.hashes.get(&alg).copied()
    }

    /// All algorithm hashes stored on this `ColdRef`.
    pub fn hashes(&self) -> &BTreeMap<AlgorithmId, TreeHash> {
        &self.hashes
    }

    /// Primary hash (prefers SHA-256 if present, otherwise the lowest `AlgorithmId`).
    pub fn primary(&self) -> TreeHash {
        self.hashes
            .get(&AlgorithmId::SHA256)
            .copied()
            .unwrap_or_else(|| {
                *self
                    .hashes
                    .values()
                    .next()
                    .expect("ColdRef invariant: non-empty")
            })
    }
}

/// Reference to a child `ProtoNode`: either in-memory (`Hot`) or content-addressed (`Cold`).
#[non_exhaustive]
#[derive(Debug, Clone)]
pub enum NodeRef {
    Hot(Arc<ProtoNode>),
    Cold(ColdRef),
}

impl NodeRef {
    pub fn hot(node: ProtoNode) -> Self {
        Self::Hot(Arc::new(node))
    }

    /// Construct a `Cold` reference carrying a single [`TreeHash`].
    pub fn cold(hash: TreeHash) -> Self {
        Self::Cold(ColdRef::single(hash))
    }

    /// Construct a `Cold` reference carrying one [`TreeHash`] per algorithm in `hashes`.
    pub fn cold_multi(hashes: impl IntoIterator<Item = TreeHash>) -> Result<Self, ArcError> {
        Ok(Self::Cold(ColdRef::multi(hashes)?))
    }

    /// Resolve the [`TreeHash`] under `alg` (computing on demand if `Hot`, looking up if `Cold`).
    pub fn hash_for(&self, alg: &dyn HasherAlg) -> Result<TreeHash, ArcError> {
        match self {
            Self::Hot(n) => n.hash_for(alg),
            Self::Cold(c) => c
                .get(alg.algorithm_id())
                .ok_or(ArcError::MissingAlgorithmHash {
                    algorithm: alg.algorithm_id(),
                }),
        }
    }

    /// Resolve the SHA-256 [`TreeHash`], returning an error if this `Cold` ref has no SHA-256 hash.
    pub fn try_tree_hash(&self) -> Result<TreeHash, ArcError> {
        self.hash_for(&Sha256Alg::new())
    }

    /// Structural SHA-256 [`TreeHash`] (or `primary()` if `Cold` carries only another algorithm).
    pub fn tree_hash(&self) -> TreeHash {
        match self {
            Self::Hot(n) => n.tree_hash(),
            Self::Cold(c) => c.primary(),
        }
    }

    pub fn as_hot(&self) -> Option<&Arc<ProtoNode>> {
        match self {
            Self::Hot(n) => Some(n),
            Self::Cold(_) => None,
        }
    }

    /// `O(1)` pointer equality when both are `Hot`, otherwise `false`.
    pub fn ptr_eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Hot(a), Self::Hot(b)) => Arc::ptr_eq(a, b),
            _ => false,
        }
    }

    /// Collapse a `Hot` node into a `Cold` commitment using all cached hashes (or SHA-256 on demand).
    pub fn dehydrate(&self) -> Self {
        match self {
            Self::Cold(c) => Self::Cold(c.clone()),
            Self::Hot(n) => {
                let mut hashes = n.cached_hashes();
                if hashes.is_empty() {
                    let h = n.tree_hash();
                    hashes.insert(h.algorithm_id(), h);
                }
                Self::Cold(ColdRef {
                    hashes: Arc::new(hashes),
                })
            }
        }
    }

    /// Collapse into a `Cold` commitment carrying one hash per algorithm in `algs`.
    pub fn dehydrate_with(&self, algs: &[&dyn HasherAlg]) -> Result<Self, ArcError> {
        if algs.is_empty() {
            return Err(ArcError::EmptyColdRef);
        }
        let mut hashes = Vec::with_capacity(algs.len());
        for &alg in algs {
            hashes.push(self.hash_for(alg)?);
        }
        Self::cold_multi(hashes)
    }
}

fn proto_nodes_eq(a: &ProtoNode, b: &ProtoNode) -> bool {
    if std::ptr::eq(a, b) {
        return true;
    }
    if let (Ok(ha), Ok(hb)) = (a.try_tree_hash(), b.try_tree_hash()) {
        return ha == hb;
    }
    let ca = a.cached_hashes();
    let cb = b.cached_hashes();
    for (alg_id, ha) in &ca {
        if let Some(hb) = cb.get(alg_id) {
            return *ha == *hb;
        }
    }
    a.kind == b.kind
        && a.chunk_config == b.chunk_config
        && a.unknown == b.unknown
        && a.fields == b.fields
}

impl PartialEq for NodeRef {
    fn eq(&self, other: &Self) -> bool {
        if self.ptr_eq(other) {
            return true;
        }
        match (self, other) {
            (Self::Hot(a), Self::Hot(b)) => proto_nodes_eq(a, b),
            (Self::Cold(a), Self::Cold(b)) => {
                for (alg_id, ha) in a.hashes() {
                    if let Some(hb) = b.get(*alg_id) {
                        return *ha == hb;
                    }
                }
                false
            }
            (Self::Hot(n), Self::Cold(c)) | (Self::Cold(c), Self::Hot(n)) => {
                if let Some(hc) = c.get(AlgorithmId::SHA256)
                    && let Ok(hn) = n.try_tree_hash()
                {
                    return hn == hc;
                }
                let cached = n.cached_hashes();
                for (alg_id, hc) in c.hashes() {
                    if let Some(hn) = cached.get(alg_id) {
                        return hn == hc;
                    }
                }
                false
            }
        }
    }
}

#[derive(Debug, Clone)]
struct AlgCacheEntry {
    node_hash: TreeHash,
    leaf_digests: Option<Arc<BTreeMap<u32, TreeHash>>>,
}

/// The list collection digests of one field before a fork, by algorithm, with the elements
/// they were computed over.
type ListSeed = (
    Arc<[FieldValue]>,
    BTreeMap<AlgorithmId, Arc<CollectionLevels>>,
);

#[derive(Debug, Default)]
struct NodeHashCache {
    sha256: OnceLock<AlgCacheEntry>,
    extra: RwLock<BTreeMap<AlgorithmId, AlgCacheEntry>>,
    /// Seeded leaf digests copied from an ancestor during `fork` for pointer-equal `Bytes`/`String` fields.
    seed_leaf_digests: BTreeMap<AlgorithmId, Arc<BTreeMap<u32, TreeHash>>>,
    /// Every digest of each list collection field (a list above the inline threshold), by
    /// algorithm and field number.
    lists: RwLock<BTreeMap<(AlgorithmId, u32), Arc<CollectionLevels>>>,
    /// List collection digests of the node this one was forked from, so a fork re-hashes only
    /// the leaves that changed and the nodes above them.
    seed_lists: BTreeMap<u32, ListSeed>,
}

impl Clone for NodeHashCache {
    fn clone(&self) -> Self {
        let sha256 = OnceLock::new();
        if let Some(entry) = self.sha256.get() {
            let _ = sha256.set(entry.clone());
        }
        let extra_map = self
            .extra
            .read()
            .expect("NodeHashCache lock poisoned")
            .clone();
        let lists = self
            .lists
            .read()
            .expect("NodeHashCache lock poisoned")
            .clone();
        Self {
            sha256,
            extra: RwLock::new(extra_map),
            seed_leaf_digests: self.seed_leaf_digests.clone(),
            lists: RwLock::new(lists),
            seed_lists: self.seed_lists.clone(),
        }
    }
}

/// Immutable, canonically hashed protobuf message node (or internal Merkle bucket node).
///
/// Hashes are computed **on demand** per algorithm and cached inside the node.
/// Field presence is explicit (aligned with Protobuf Edition 2023 / `proto3 optional`).
#[derive(Debug, Clone)]
pub struct ProtoNode {
    kind: NodeKind,
    /// The redaction mode, fixed for the arc this node belongs to.
    mode: RedactionMode,
    chunk_config: ChunkTreeConfig,
    /// Map commitment scheme (`PARC3` v1 `Inline` by default; `PARC3` v2 `Radix16V1`).
    map_scheme: protoarc_rule::MapScheme,
    fields: BTreeMap<u32, FieldValue>,
    unknown: Vec<UnknownField>,
    cache: NodeHashCache,
}

impl ProtoNode {
    /// Return every [`AlgorithmId`] currently cached on this node.
    pub fn cached_algorithms(&self) -> Vec<AlgorithmId> {
        let mut out = Vec::new();
        if self.cache.sha256.get().is_some() {
            out.push(AlgorithmId::SHA256);
        }
        let extra = self
            .cache
            .extra
            .read()
            .expect("NodeHashCache lock poisoned");
        for &alg_id in extra.keys() {
            if alg_id != AlgorithmId::SHA256 {
                out.push(alg_id);
            }
        }
        out
    }

    /// Evict a cached non-SHA256 algorithm in-place from this node's digest and list caches.
    /// Returns `true` if any cached entry for `alg_id` was removed.
    pub fn evict_cached_algorithm(&self, alg_id: AlgorithmId) -> bool {
        let mut removed = false;
        if alg_id != AlgorithmId::SHA256 {
            let mut extra = self
                .cache
                .extra
                .write()
                .expect("NodeHashCache lock poisoned");
            if extra.remove(&alg_id).is_some() {
                removed = true;
            }
        }
        let mut lists = self
            .cache
            .lists
            .write()
            .expect("NodeHashCache lock poisoned");
        let before = lists.len();
        lists.retain(|&(a, _), _| a != alg_id);
        if lists.len() != before {
            removed = true;
        }
        removed
    }

    /// Return a cloned `ProtoNode` with all cached entries for `alg_id` removed (including
    /// `AlgorithmId::SHA256` and seeded leaf digests), or `None` if `alg_id` was not cached.
    pub fn without_cached_algorithm(&self, alg_id: AlgorithmId) -> Option<Self> {
        let has_sha = alg_id == AlgorithmId::SHA256 && self.cache.sha256.get().is_some();
        let has_extra = alg_id != AlgorithmId::SHA256
            && self
                .cache
                .extra
                .read()
                .expect("NodeHashCache lock poisoned")
                .contains_key(&alg_id);
        let has_seed = self.cache.seed_leaf_digests.contains_key(&alg_id);
        let has_list = self
            .cache
            .lists
            .read()
            .expect("NodeHashCache lock poisoned")
            .keys()
            .any(|&(a, _)| a == alg_id);
        if !has_sha && !has_extra && !has_seed && !has_list {
            return None;
        }
        let sha256 = OnceLock::new();
        if alg_id != AlgorithmId::SHA256
            && let Some(entry) = self.cache.sha256.get()
        {
            let _ = sha256.set(entry.clone());
        }
        let mut extra_map = self
            .cache
            .extra
            .read()
            .expect("NodeHashCache lock poisoned")
            .clone();
        extra_map.remove(&alg_id);
        let mut seed_leaf_digests = self.cache.seed_leaf_digests.clone();
        seed_leaf_digests.remove(&alg_id);
        let mut lists = self
            .cache
            .lists
            .read()
            .expect("NodeHashCache lock poisoned")
            .clone();
        lists.retain(|&(a, _), _| a != alg_id);
        let mut seed_lists = self.cache.seed_lists.clone();
        for (_, by_alg) in seed_lists.values_mut() {
            by_alg.remove(&alg_id);
        }
        Some(Self {
            kind: self.kind,
            mode: self.mode,
            chunk_config: self.chunk_config,
            map_scheme: self.map_scheme,
            fields: self.fields.clone(),
            unknown: self.unknown.clone(),
            cache: NodeHashCache {
                sha256,
                extra: RwLock::new(extra_map),
                seed_leaf_digests,
                lists: RwLock::new(lists),
                seed_lists,
            },
        })
    }

    pub fn empty(mode: RedactionMode) -> Self {
        Self::new(mode, BTreeMap::new(), Vec::new())
    }

    /// Construct a message `ProtoNode` of redaction `mode` using [`provisional_chunk_config`],
    /// preserving all explicitly present fields. Hashes are computed lazily on demand.
    pub fn new(
        mode: RedactionMode,
        fields: BTreeMap<u32, FieldValue>,
        unknown: Vec<UnknownField>,
    ) -> Self {
        Self::new_with_kind(NodeKind::Message, mode, fields, unknown)
    }

    /// Construct a message `ProtoNode` of redaction `mode` whose direct `fields` already obey
    /// `map_scheme` (avoiding a second rewrite pass over pre-promoted `MerkleMap` entries).
    pub fn new_with_map_scheme(
        mode: RedactionMode,
        map_scheme: protoarc_rule::MapScheme,
        fields: BTreeMap<u32, FieldValue>,
        unknown: Vec<UnknownField>,
    ) -> Self {
        Self {
            kind: NodeKind::Message,
            mode,
            chunk_config: provisional_chunk_config(),
            map_scheme,
            fields,
            unknown,
            cache: NodeHashCache::default(),
        }
    }

    /// Construct a `ProtoNode` with an explicit [`NodeKind`], redaction mode,
    /// [`protoarc_rule::MapScheme`], and [`ChunkTreeConfig`].
    pub fn with_config_and_scheme(
        kind: NodeKind,
        mode: RedactionMode,
        map_scheme: protoarc_rule::MapScheme,
        fields: BTreeMap<u32, FieldValue>,
        unknown: Vec<UnknownField>,
        chunk_config: ChunkTreeConfig,
    ) -> Result<Self, ArcError> {
        chunk_config.validate()?;
        Ok(Self {
            kind,
            mode,
            chunk_config,
            map_scheme,
            fields,
            unknown,
            cache: NodeHashCache::default(),
        })
    }

    /// Construct a `ProtoNode` with an explicit [`NodeKind`], redaction mode and
    /// [`ChunkTreeConfig`].
    pub fn with_chunk_config(
        kind: NodeKind,
        mode: RedactionMode,
        fields: BTreeMap<u32, FieldValue>,
        unknown: Vec<UnknownField>,
        chunk_config: ChunkTreeConfig,
    ) -> Result<Self, ArcError> {
        chunk_config.validate()?;
        Ok(Self {
            kind,
            mode,
            chunk_config,
            map_scheme: protoarc_rule::MapScheme::Inline,
            fields,
            unknown,
            cache: NodeHashCache::default(),
        })
    }

    /// Map commitment scheme active for this node (`MapScheme::Inline` under `PARC3` v1).
    #[inline]
    pub const fn map_scheme(&self) -> protoarc_rule::MapScheme {
        self.map_scheme
    }

    /// Recursively rewrite this node and its hot descendants to obey `map_scheme`, promoting
    /// maps with `len > threshold` into `FieldValue::MerkleMap` under `MapScheme::Radix16V1`
    /// and demoting maps with `len <= threshold` (or all maps under `MapScheme::Inline`) to
    /// inline `FieldValue::Map`.
    pub fn with_map_scheme(&self, map_scheme: protoarc_rule::MapScheme) -> Result<Self, ArcError> {
        let mut fields = BTreeMap::new();
        for (&fnum, val) in &self.fields {
            fields.insert(
                fnum,
                rewrite_value_for_map_scheme(val, map_scheme, self.chunk_config)?,
            );
        }
        Ok(Self {
            kind: self.kind,
            mode: self.mode,
            chunk_config: self.chunk_config,
            map_scheme,
            fields,
            unknown: self.unknown.clone(),
            cache: NodeHashCache::default(),
        })
    }

    /// Construct an internal Merkle bucket `ProtoNode` (`NodeKind::Bucket`).
    pub fn new_bucket(mode: RedactionMode, fields: BTreeMap<u32, FieldValue>) -> Self {
        Self::new_with_kind(NodeKind::Bucket, mode, fields, Vec::new())
    }

    pub fn new_with_kind(
        kind: NodeKind,
        mode: RedactionMode,
        fields: BTreeMap<u32, FieldValue>,
        unknown: Vec<UnknownField>,
    ) -> Self {
        Self {
            kind,
            mode,
            chunk_config: provisional_chunk_config(),
            map_scheme: protoarc_rule::MapScheme::Inline,
            fields,
            unknown,
            cache: NodeHashCache::default(),
        }
    }

    /// A node like `prev` (same redaction mode) with new fields, reusing `prev`'s cached
    /// digests for unchanged values when the chunk configuration matches.
    fn new_reusing_cache(
        kind: NodeKind,
        chunk_config: ChunkTreeConfig,
        fields: BTreeMap<u32, FieldValue>,
        unknown: Vec<UnknownField>,
        prev: &ProtoNode,
    ) -> Self {
        let mode = prev.mode;
        let mut seed_leaf_digests = BTreeMap::new();
        if prev.chunk_config == chunk_config {
            for (alg_id, prev_leaves) in prev.all_leaf_digest_maps() {
                let mut reused = BTreeMap::new();
                for (&field_number, new_val) in &fields {
                    let Some(&digest) = prev_leaves.get(&field_number) else {
                        continue;
                    };
                    let Some(old_val) = prev.fields.get(&field_number) else {
                        continue;
                    };
                    let ptr_equal = match (old_val, new_val) {
                        (FieldValue::Bytes(a), FieldValue::Bytes(b)) => {
                            a.as_ptr() == b.as_ptr() && a.len() == b.len()
                        }
                        (FieldValue::String(a), FieldValue::String(b)) => Arc::ptr_eq(a, b),
                        (FieldValue::ColdBytes(a), FieldValue::ColdBytes(b)) => a == b,
                        (FieldValue::ColdString(a), FieldValue::ColdString(b)) => a == b,
                        _ => false,
                    };
                    if ptr_equal {
                        reused.insert(field_number, digest);
                    }
                }
                if !reused.is_empty() {
                    seed_leaf_digests.insert(alg_id, Arc::new(reused));
                }
            }
        }
        let mut seed_lists = BTreeMap::new();
        if prev.chunk_config == chunk_config {
            let prev_lists = prev
                .cache
                .lists
                .read()
                .expect("NodeHashCache lock poisoned");
            for (&field_number, new_val) in &fields {
                let (FieldValue::Repeated(_), Some(FieldValue::Repeated(old_items))) =
                    (new_val, prev.fields.get(&field_number))
                else {
                    continue;
                };
                let by_alg: BTreeMap<AlgorithmId, Arc<CollectionLevels>> = prev_lists
                    .iter()
                    .filter(|((_, f), _)| *f == field_number)
                    .map(|((alg_id, _), levels)| (*alg_id, Arc::clone(levels)))
                    .collect();
                if !by_alg.is_empty() {
                    seed_lists.insert(field_number, (Arc::clone(old_items), by_alg));
                }
            }
        }
        Self {
            kind,
            mode,
            chunk_config,
            map_scheme: prev.map_scheme,
            fields,
            unknown,
            cache: NodeHashCache {
                sha256: OnceLock::new(),
                extra: RwLock::new(BTreeMap::new()),
                seed_leaf_digests,
                lists: RwLock::new(BTreeMap::new()),
                seed_lists,
            },
        }
    }

    /// Construct a `ProtoNode` with a caller-supplied verified/trusted `node_hash`, skipping hashing.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn from_parts_unchecked(
        kind: NodeKind,
        mode: RedactionMode,
        chunk_config: ChunkTreeConfig,
        map_scheme: protoarc_rule::MapScheme,
        node_hash: TreeHash,
        fields: BTreeMap<u32, FieldValue>,
        unknown: Vec<UnknownField>,
        leaf_digests: Option<Arc<BTreeMap<u32, TreeHash>>>,
    ) -> Self {
        let cache = NodeHashCache::default();
        let entry = AlgCacheEntry {
            node_hash,
            leaf_digests,
        };
        if node_hash.algorithm_id() == AlgorithmId::SHA256 {
            let _ = cache.sha256.set(entry);
        } else {
            cache
                .extra
                .write()
                .expect("NodeHashCache lock poisoned")
                .insert(node_hash.algorithm_id(), entry);
        }
        Self {
            kind,
            mode,
            chunk_config,
            map_scheme,
            fields,
            unknown,
            cache,
        }
    }

    /// Structural kind of this node (`Message` or `Bucket`).
    pub fn kind(&self) -> NodeKind {
        self.kind
    }

    /// The redaction mode this node is committed under.
    pub fn mode(&self) -> RedactionMode {
        self.mode
    }

    /// Chunk-tree configuration attached to this node.
    pub fn chunk_config(&self) -> &ChunkTreeConfig {
        &self.chunk_config
    }

    /// Structural SHA-256 [`TreeHash`] of this node (computed lazily on first access),
    /// returning an error if a `Cold` ref lacks SHA-256.
    pub fn try_tree_hash(&self) -> Result<TreeHash, ArcError> {
        self.hash_for(&Sha256Alg::new())
    }

    /// Structural SHA-256 [`TreeHash`] of this node (computed lazily on first access).
    pub fn tree_hash(&self) -> TreeHash {
        self.try_tree_hash()
            .expect("SHA-256 tree_hash on ProtoNode")
    }

    /// Compute (or return cached) structural [`TreeHash`] under `alg`.
    pub fn hash_for(&self, alg: &dyn HasherAlg) -> Result<TreeHash, ArcError> {
        let alg_id = alg.algorithm_id();
        if alg_id == AlgorithmId::SHA256
            && let Some(entry) = self.cache.sha256.get()
        {
            return Ok(entry.node_hash);
        }
        if alg_id != AlgorithmId::SHA256
            && let Some(entry) = self
                .cache
                .extra
                .read()
                .expect("NodeHashCache lock poisoned")
                .get(&alg_id)
        {
            return Ok(entry.node_hash);
        }

        let parts = self.resolve_parts(alg)?;
        let node_hash = hash_node_dyn(alg, &self.chunk_config, self.mode, &parts.view(self, alg))?;
        let leaf_digests = parts.leaf_digests;
        let entry = AlgCacheEntry {
            node_hash,
            leaf_digests: if leaf_digests.is_empty() {
                None
            } else {
                Some(Arc::new(leaf_digests))
            },
        };

        if alg_id == AlgorithmId::SHA256 {
            let _ = self.cache.sha256.set(entry);
        } else {
            self.cache
                .extra
                .write()
                .expect("NodeHashCache lock poisoned")
                .insert(alg_id, entry);
        }

        Ok(node_hash)
    }

    /// Resolve, under `alg`, every digest this node's body holds by reference: large
    /// `bytes`/`string` values (reusing cached and seeded digests), child messages and list
    /// collections.
    fn resolve_parts(&self, alg: &dyn HasherAlg) -> Result<ResolvedParts, ArcError> {
        let alg_id = alg.algorithm_id();
        let seed = self.cache.seed_leaf_digests.get(&alg_id).map(Arc::as_ref);
        let mut parts = ResolvedParts::default();
        for (&field_number, val) in &self.fields {
            match val {
                FieldValue::Scalar(_) => {}
                FieldValue::Bytes(b) => {
                    if b.len() > self.chunk_config.inline_bytes_threshold {
                        let h = match self
                            .cached_leaf_digest(alg_id, field_number)
                            .or_else(|| seed.and_then(|s| s.get(&field_number).copied()))
                        {
                            Some(h) => h,
                            None => hash_bytes_chunk_tree_dyn(alg, b, &self.chunk_config)?,
                        };
                        parts.leaf_digests.insert(field_number, h);
                    }
                }
                FieldValue::String(s) => {
                    if s.len() > self.chunk_config.inline_bytes_threshold {
                        let h = match self
                            .cached_leaf_digest(alg_id, field_number)
                            .or_else(|| seed.and_then(|m| m.get(&field_number).copied()))
                        {
                            Some(h) => h,
                            None => hash_string_chunk_tree_dyn(alg, s, &self.chunk_config)?,
                        };
                        parts.leaf_digests.insert(field_number, h);
                    }
                }
                FieldValue::ColdBytes(cold) | FieldValue::ColdString(cold) => {
                    let h = cold
                        .get(alg_id)
                        .ok_or(ArcError::MissingAlgorithmHash { algorithm: alg_id })?;
                    parts.leaf_digests.insert(field_number, h);
                }
                FieldValue::Message(nref) => {
                    self.require_same_mode(nref)?;
                    let ptr_key = (nref as *const NodeRef) as usize;
                    parts.child_hashes.insert(ptr_key, nref.hash_for(alg)?);
                }
                FieldValue::Stub(stub) => {
                    stub_digest(stub, alg)?;
                }
                FieldValue::Repeated(items) if items.len() > COLLECTION_THRESHOLD => {
                    let levels = self.list_levels_for(alg, field_number, items)?;
                    parts.lists.insert(field_number, levels.root());
                }
                FieldValue::ColdRepeated(cold) => {
                    let h = cold
                        .get(alg_id)
                        .ok_or(ArcError::MissingAlgorithmHash { algorithm: alg_id })?;
                    parts.lists.insert(field_number, h);
                }
                FieldValue::Repeated(items) => {
                    for item in items.iter() {
                        self.resolve_element(item, alg, &mut parts.child_hashes)?;
                    }
                }
                FieldValue::Map(entries) => {
                    for v in entries.values() {
                        self.resolve_element(v, alg, &mut parts.child_hashes)?;
                    }
                }
                FieldValue::MerkleMap(mm) => {
                    parts
                        .lists
                        .insert(field_number, mm.promoted_root_hash(alg)?);
                }
            }
        }
        Ok(parts)
    }

    /// Refuse a hot child of another redaction mode: a node's mode is part of its digest, so
    /// a child of another mode would put two formats under one root.
    pub(crate) fn require_same_mode(&self, nref: &NodeRef) -> Result<(), ArcError> {
        if let NodeRef::Hot(child) = nref
            && child.mode != self.mode
        {
            return Err(ArcError::RedactionModeMismatch {
                expected: self.mode,
                found: child.mode,
            });
        }
        Ok(())
    }

    /// Resolve the child message digest of one list element or map value under `alg`.
    fn resolve_element(
        &self,
        val: &FieldValue,
        alg: &dyn HasherAlg,
        child_hashes: &mut BTreeMap<usize, TreeHash>,
    ) -> Result<(), ArcError> {
        let alg_id = alg.algorithm_id();
        match val {
            FieldValue::Message(nref) => {
                self.require_same_mode(nref)?;
                let ptr_key = (nref as *const NodeRef) as usize;
                child_hashes.insert(ptr_key, nref.hash_for(alg)?);
            }
            FieldValue::ColdBytes(cold) | FieldValue::ColdString(cold)
                if cold.get(alg_id).is_none() =>
            {
                return Err(ArcError::MissingAlgorithmHash { algorithm: alg_id });
            }
            FieldValue::Stub(stub) => {
                stub_digest(stub, alg)?;
            }
            _ => {}
        }
        Ok(())
    }

    /// Encode this node's stored block under `alg`.
    pub(crate) fn encode_block_with(&self, alg: &dyn HasherAlg) -> Result<Vec<u8>, ArcError> {
        let parts = self.resolve_parts(alg)?;
        Ok(rule_encode_node_block_with(
            alg,
            &parts.view(self, alg),
            &self.chunk_config,
            self.mode,
        )?)
    }

    /// Every digest of the list collection at `field_number` under `alg`, when that field is
    /// a hot list above the inline threshold. Cached per algorithm; a node made by `fork`
    /// re-hashes only the leaves that changed and the nodes above them.
    pub fn list_levels(
        &self,
        alg: &dyn HasherAlg,
        field_number: u32,
    ) -> Result<Option<Arc<CollectionLevels>>, ArcError> {
        match self.fields.get(&field_number) {
            Some(FieldValue::Repeated(items)) if items.len() > COLLECTION_THRESHOLD => {
                Ok(Some(self.list_levels_for(alg, field_number, items)?))
            }
            _ => Ok(None),
        }
    }

    pub(crate) fn list_levels_for(
        &self,
        alg: &dyn HasherAlg,
        field_number: u32,
        items: &Arc<[FieldValue]>,
    ) -> Result<Arc<CollectionLevels>, ArcError> {
        let alg_id = alg.algorithm_id();
        let key = (alg_id, field_number);
        if let Some(levels) = self
            .cache
            .lists
            .read()
            .expect("NodeHashCache lock poisoned")
            .get(&key)
        {
            return Ok(Arc::clone(levels));
        }
        let seeded = self
            .cache
            .seed_lists
            .get(&field_number)
            .and_then(|(old_items, by_alg)| by_alg.get(&alg_id).map(|l| (old_items, l)))
            .filter(|(old_items, _)| old_items.len() == items.len());
        let levels = match seeded {
            Some((old_items, old)) => self.list_levels_incremental(alg, items, old_items, old)?,
            None => self.list_levels_full(alg, items)?,
        };
        let levels = Arc::new(levels);
        self.cache
            .lists
            .write()
            .expect("NodeHashCache lock poisoned")
            .insert(key, Arc::clone(&levels));
        Ok(levels)
    }

    fn list_levels_full(
        &self,
        alg: &dyn HasherAlg,
        items: &[FieldValue],
    ) -> Result<CollectionLevels, ArcError> {
        for item in items {
            if let FieldValue::Message(nref) = item {
                self.require_same_mode(nref)?;
            }
        }
        let view = ProtoRepeatedView {
            items,
            alg,
            child_hashes: None,
            digest: None,
        };
        Ok(collection_levels_dyn(
            alg,
            &self.chunk_config,
            self.mode,
            &view,
        )?)
    }

    /// The list's digests after a fork kept its length: unchanged leaves are reused
    /// (message leaves come from each element's own cache), and only the nodes above changed
    /// leaves are re-hashed.
    fn list_levels_incremental(
        &self,
        alg: &dyn HasherAlg,
        items: &[FieldValue],
        old_items: &[FieldValue],
        old: &CollectionLevels,
    ) -> Result<CollectionLevels, ArcError> {
        let shape = old.shape();
        let mut leaves = Vec::with_capacity(shape.leaf_count());
        match shape.kind {
            LeafKind::Message => {
                for item in items {
                    let leaf = match item {
                        FieldValue::Message(nref) => {
                            self.require_same_mode(nref)?;
                            nref.hash_for(alg)?
                        }
                        FieldValue::Stub(stub)
                            if stub.kind() == StubKind::Value(FieldKindTag::Message) =>
                        {
                            stub_digest(stub, alg)?
                        }
                        // The new list is mixed or of another kind; the full build reports it.
                        _ => return self.list_levels_full(alg, items),
                    };
                    leaves.push(leaf);
                }
            }
            LeafKind::Values => {
                if items.iter().any(is_message_element) {
                    // The new list is mixed or all messages; the full build commits or
                    // refuses it as a fresh node would.
                    return self.list_levels_full(alg, items);
                }
                for leaf in 0..shape.leaf_count() {
                    let (start, count) = shape.leaf_elements(leaf);
                    let new = &items[start..start + count];
                    if same_chunk_encoding(new, &old_items[start..start + count]) {
                        leaves.push(old.leaves()[leaf]);
                    } else {
                        leaves.push(self.chunk_leaf(alg, new)?);
                    }
                }
            }
        }
        Ok(old.with_leaves(alg, leaves)?)
    }

    /// The leaf digest of one list collection chunk holding `chunk`'s elements: a chunk stub's
    /// digest when the chunk is hidden, else the chunk hashed from its elements.
    pub(crate) fn chunk_leaf(
        &self,
        alg: &dyn HasherAlg,
        chunk: &[FieldValue],
    ) -> Result<TreeHash, ArcError> {
        if let Some(stub) = whole_chunk_stub(chunk)? {
            if self.mode != RedactionMode::PlainHash {
                return Err(ArcError::Rule(RuleError::InvalidChunkStub));
            }
            return stub_digest(stub, alg);
        }
        let view = ProtoRepeatedView {
            items: chunk,
            alg,
            child_hashes: None,
            digest: None,
        };
        let (digest, _) = encode_list_chunk_dyn(alg, &self.chunk_config, self.mode, &view)?;
        Ok(digest)
    }

    /// Every field entry of this node with its mode `PLAIN_HASH` digests under `alg`: the
    /// entry's kind and value digest, and the digests inside an inline list or a map. What a
    /// stub of each needs.
    pub(crate) fn entry_digests(
        &self,
        alg: &dyn HasherAlg,
    ) -> Result<Vec<protoarc_rule::EntryDigests>, ArcError> {
        let block = self.encode_block_with(alg)?;
        Ok(protoarc_rule::plain_hash_entry_digests(alg, &block[4..])?)
    }

    /// The kind and mode `PLAIN_HASH` value digest under `alg` of each element of `chunk`, one
    /// chunk of a list collection of scalar or small values held by this node.
    pub(crate) fn chunk_element_digests(
        &self,
        alg: &dyn HasherAlg,
        chunk: &[FieldValue],
    ) -> Result<Vec<(FieldKindTag, TreeHash)>, ArcError> {
        let view = ProtoRepeatedView {
            items: chunk,
            alg,
            child_hashes: None,
            digest: None,
        };
        let (_, chunk_block) = encode_list_chunk_dyn(alg, &self.chunk_config, self.mode, &view)?;
        Ok(protoarc_rule::plain_hash_chunk_digests(
            alg,
            &chunk_block[4..],
        )?)
    }

    /// Keep list digests already verified elsewhere (hydration from a store).
    pub(crate) fn seed_list_levels(&self, field_number: u32, levels: Arc<CollectionLevels>) {
        let alg_id = levels.root().algorithm_id();
        self.cache
            .lists
            .write()
            .expect("NodeHashCache lock poisoned")
            .insert((alg_id, field_number), levels);
    }

    pub fn fields(&self) -> &BTreeMap<u32, FieldValue> {
        &self.fields
    }

    pub fn unknown(&self) -> &[UnknownField] {
        &self.unknown
    }

    pub fn get_field(&self, field_number: u32) -> Option<&FieldValue> {
        self.fields.get(&field_number)
    }

    /// Return the cached SHA-256 node hash without triggering new hashing.
    pub fn cached_tree_hash(&self) -> Option<TreeHash> {
        self.cache.sha256.get().map(|entry| entry.node_hash)
    }

    /// Return the cached node hash for `alg_id` without triggering new hashing.
    pub fn cached_hash_for(&self, alg_id: AlgorithmId) -> Option<TreeHash> {
        if alg_id == AlgorithmId::SHA256 {
            return self.cached_tree_hash();
        }
        self.cache
            .extra
            .read()
            .expect("NodeHashCache lock poisoned")
            .get(&alg_id)
            .map(|entry| entry.node_hash)
    }

    /// Return all currently cached node hashes across algorithms (without triggering new hashing).
    pub fn cached_hashes(&self) -> BTreeMap<AlgorithmId, TreeHash> {
        let mut out = BTreeMap::new();
        if let Some(entry) = self.cache.sha256.get() {
            out.insert(AlgorithmId::SHA256, entry.node_hash);
        }
        let guard = self
            .cache
            .extra
            .read()
            .expect("NodeHashCache lock poisoned");
        for (&id, entry) in guard.iter() {
            out.insert(id, entry.node_hash);
        }
        out
    }

    pub(crate) fn cached_leaf_digest(
        &self,
        alg_id: AlgorithmId,
        field_number: u32,
    ) -> Option<TreeHash> {
        if alg_id == AlgorithmId::SHA256
            && let Some(entry) = self.cache.sha256.get()
        {
            return entry
                .leaf_digests
                .as_deref()
                .and_then(|d| d.get(&field_number).copied());
        }
        if alg_id != AlgorithmId::SHA256
            && let Some(entry) = self
                .cache
                .extra
                .read()
                .expect("NodeHashCache lock poisoned")
                .get(&alg_id)
        {
            return entry
                .leaf_digests
                .as_deref()
                .and_then(|d| d.get(&field_number).copied());
        }
        self.cache
            .seed_leaf_digests
            .get(&alg_id)
            .and_then(|d| d.get(&field_number).copied())
    }

    pub(crate) fn cached_leaf_digests_for(
        &self,
        alg_id: AlgorithmId,
    ) -> Option<Arc<BTreeMap<u32, TreeHash>>> {
        if alg_id == AlgorithmId::SHA256 {
            return self
                .cache
                .sha256
                .get()
                .and_then(|e| e.leaf_digests.clone())
                .or_else(|| self.cache.seed_leaf_digests.get(&alg_id).cloned());
        }
        self.cache
            .extra
            .read()
            .expect("NodeHashCache lock poisoned")
            .get(&alg_id)
            .and_then(|e| e.leaf_digests.clone())
            .or_else(|| self.cache.seed_leaf_digests.get(&alg_id).cloned())
    }

    fn all_leaf_digest_maps(&self) -> Vec<(AlgorithmId, Arc<BTreeMap<u32, TreeHash>>)> {
        let mut out = Vec::new();
        if let Some(entry) = self.cache.sha256.get()
            && let Some(ref map) = entry.leaf_digests
        {
            out.push((AlgorithmId::SHA256, Arc::clone(map)));
        }
        let guard = self
            .cache
            .extra
            .read()
            .expect("NodeHashCache lock poisoned");
        for (&id, entry) in guard.iter() {
            if let Some(ref map) = entry.leaf_digests {
                out.push((id, Arc::clone(map)));
            }
        }
        for (&id, map) in &self.cache.seed_leaf_digests {
            if !out.iter().any(|(existing, _)| *existing == id) {
                out.push((id, Arc::clone(map)));
            }
        }
        out
    }
}

/// Digests a node body holds by reference, resolved under one algorithm.
#[derive(Default)]
struct ResolvedParts {
    leaf_digests: BTreeMap<u32, TreeHash>,
    child_hashes: BTreeMap<usize, TreeHash>,
    lists: BTreeMap<u32, TreeHash>,
}

impl ResolvedParts {
    fn view<'a>(&'a self, node: &'a ProtoNode, alg: &'a dyn HasherAlg) -> ProtoNodeView<'a> {
        ProtoNodeView {
            node,
            alg,
            leaf_digests: &self.leaf_digests,
            child_hashes: &self.child_hashes,
            lists: &self.lists,
        }
    }
}

/// A stub's digest under `alg`.
pub(crate) fn stub_digest(stub: &Stub, alg: &dyn HasherAlg) -> Result<TreeHash, ArcError> {
    let alg_id = alg.algorithm_id();
    stub.get(alg_id)
        .ok_or(ArcError::MissingAlgorithmHash { algorithm: alg_id })
}

/// `true` for a message list element or a stub of one.
pub(crate) fn is_message_element(item: &FieldValue) -> bool {
    match item {
        FieldValue::Message(_) => true,
        FieldValue::Stub(stub) => stub.kind() == StubKind::Value(FieldKindTag::Message),
        _ => false,
    }
}

/// The chunk stub standing for the whole of `chunk` (one list collection chunk), if the
/// chunk is hidden. Every position of a hidden chunk holds the same chunk stub; a chunk with
/// a chunk stub at some positions and not others, or two different chunk stubs, is refused.
pub(crate) fn whole_chunk_stub(chunk: &[FieldValue]) -> Result<Option<&Stub>, ArcError> {
    let is_chunk =
        |v: &FieldValue| matches!(v, FieldValue::Stub(stub) if stub.kind() == StubKind::Chunk);
    let Some(FieldValue::Stub(first)) = chunk.first().filter(|v| is_chunk(v)) else {
        if chunk.iter().any(is_chunk) {
            return Err(ArcError::Rule(RuleError::InvalidChunkStub));
        }
        return Ok(None);
    };
    if chunk
        .iter()
        .all(|v| matches!(v, FieldValue::Stub(stub) if stub == first))
    {
        Ok(Some(first))
    } else {
        Err(ArcError::Rule(RuleError::InvalidChunkStub))
    }
}

/// [`NodeView`] implementation over [`ProtoNode`] for any active [`HasherAlg`].
pub(crate) struct ProtoNodeView<'a> {
    node: &'a ProtoNode,
    alg: &'a dyn HasherAlg,
    leaf_digests: &'a BTreeMap<u32, TreeHash>,
    child_hashes: &'a BTreeMap<usize, TreeHash>,
    /// List collection roots, for lists above the inline threshold (hot or cold).
    lists: &'a BTreeMap<u32, TreeHash>,
}

impl NodeView<TreeHash> for ProtoNode {
    fn kind(&self) -> NodeKind {
        self.kind
    }

    fn field_count(&self) -> usize {
        self.fields.len()
    }

    fn visit_fields<V: FieldVisitor<TreeHash>>(&self, visitor: &mut V) -> Result<(), V::Error> {
        let sha = Sha256Alg::new();
        for (&field_number, value) in &self.fields {
            match value {
                FieldValue::Scalar(s) => visitor.visit_scalar(field_number, *s)?,
                FieldValue::Bytes(b) => visitor.visit_bytes(field_number, b)?,
                FieldValue::ColdBytes(cold) => {
                    let h = cold
                        .get(AlgorithmId::SHA256)
                        .ok_or(RuleError::InvalidAlgorithmId(AlgorithmId::SHA256.as_u8()))?;
                    visitor.visit_bytes_digest(field_number, h)?;
                }
                FieldValue::String(s) => visitor.visit_string(field_number, s)?,
                FieldValue::ColdString(cold) => {
                    let h = cold
                        .get(AlgorithmId::SHA256)
                        .ok_or(RuleError::InvalidAlgorithmId(AlgorithmId::SHA256.as_u8()))?;
                    visitor.visit_string_digest(field_number, h)?;
                }
                FieldValue::Message(nref) => {
                    let h = nref
                        .hash_for(&sha)
                        .map_err(|_| RuleError::InvalidAlgorithmId(AlgorithmId::SHA256.as_u8()))?;
                    visitor.visit_message_digest(field_number, h)?;
                }
                FieldValue::Repeated(items) => {
                    visitor.visit_repeated(
                        field_number,
                        &ProtoRepeatedView {
                            items,
                            alg: &sha,
                            child_hashes: None,
                            digest: None,
                        },
                    )?;
                }
                FieldValue::ColdRepeated(cold) => {
                    let digest = cold
                        .get(AlgorithmId::SHA256)
                        .ok_or(RuleError::InvalidAlgorithmId(AlgorithmId::SHA256.as_u8()))?;
                    visitor.visit_repeated(
                        field_number,
                        &ColdListView {
                            len: cold.len(),
                            digest,
                        },
                    )?;
                }
                FieldValue::Map(entries) => {
                    visitor.visit_map(
                        field_number,
                        &ProtoMapView {
                            entries,
                            alg: &sha,
                            child_hashes: None,
                        },
                    )?;
                }
                FieldValue::MerkleMap(mm) => {
                    let digest = mm
                        .promoted_root_hash(&sha)
                        .map_err(|_| RuleError::InvalidAlgorithmId(AlgorithmId::SHA256.as_u8()))?;
                    visitor.visit_map_collection(field_number, mm.len(), digest)?;
                }
                FieldValue::Stub(stub) => visit_field_stub(visitor, field_number, stub, &sha)?,
            }
        }
        Ok(())
    }

    fn unknown_count(&self) -> usize {
        self.unknown.len()
    }

    fn visit_unknown<V: UnknownVisitor>(&self, visitor: &mut V) -> Result<(), V::Error> {
        for u in &self.unknown {
            visitor.visit_unknown(u.field_number, u.wire_type, &u.raw_bytes)?;
        }
        Ok(())
    }
}

impl NodeView<TreeHash> for ProtoNodeView<'_> {
    fn kind(&self) -> NodeKind {
        self.node.kind
    }

    fn field_count(&self) -> usize {
        self.node.fields.len()
    }

    fn visit_fields<V: FieldVisitor<TreeHash>>(&self, visitor: &mut V) -> Result<(), V::Error> {
        for (&field_number, value) in &self.node.fields {
            match value {
                FieldValue::Scalar(s) => visitor.visit_scalar(field_number, *s)?,
                FieldValue::Bytes(b) => {
                    if let Some(&d) = self.leaf_digests.get(&field_number) {
                        visitor.visit_bytes_digest(field_number, d)?;
                    } else {
                        visitor.visit_bytes(field_number, b)?;
                    }
                }
                FieldValue::ColdBytes(_) => {
                    let d = self
                        .leaf_digests
                        .get(&field_number)
                        .copied()
                        .ok_or(RuleError::InvalidAlgorithmId(0))?;
                    visitor.visit_bytes_digest(field_number, d)?;
                }
                FieldValue::String(s) => {
                    if let Some(&d) = self.leaf_digests.get(&field_number) {
                        visitor.visit_string_digest(field_number, d)?;
                    } else {
                        visitor.visit_string(field_number, s)?;
                    }
                }
                FieldValue::ColdString(_) => {
                    let d = self
                        .leaf_digests
                        .get(&field_number)
                        .copied()
                        .ok_or(RuleError::InvalidAlgorithmId(0))?;
                    visitor.visit_string_digest(field_number, d)?;
                }
                FieldValue::Message(nref) => {
                    let ptr_key = (nref as *const NodeRef) as usize;
                    let d = self
                        .child_hashes
                        .get(&ptr_key)
                        .copied()
                        .ok_or(RuleError::InvalidAlgorithmId(0))?;
                    visitor.visit_message_digest(field_number, d)?;
                }
                FieldValue::Repeated(items) => {
                    visitor.visit_repeated(
                        field_number,
                        &ProtoRepeatedView {
                            items,
                            alg: self.alg,
                            child_hashes: Some(self.child_hashes),
                            digest: self.lists.get(&field_number).copied(),
                        },
                    )?;
                }
                FieldValue::ColdRepeated(cold) => {
                    let digest = self
                        .lists
                        .get(&field_number)
                        .copied()
                        .ok_or(RuleError::InvalidAlgorithmId(0))?;
                    visitor.visit_repeated(
                        field_number,
                        &ColdListView {
                            len: cold.len(),
                            digest,
                        },
                    )?;
                }
                FieldValue::Map(entries) => {
                    visitor.visit_map(
                        field_number,
                        &ProtoMapView {
                            entries,
                            alg: self.alg,
                            child_hashes: Some(self.child_hashes),
                        },
                    )?;
                }
                FieldValue::MerkleMap(mm) => {
                    let digest = self
                        .lists
                        .get(&field_number)
                        .copied()
                        .ok_or(RuleError::InvalidAlgorithmId(0))?;
                    visitor.visit_map_collection(field_number, mm.len(), digest)?;
                }
                FieldValue::Stub(stub) => {
                    visit_field_stub(visitor, field_number, stub, self.alg)?;
                }
            }
        }
        Ok(())
    }

    fn unknown_count(&self) -> usize {
        self.node.unknown.len()
    }

    fn visit_unknown<V: UnknownVisitor>(&self, visitor: &mut V) -> Result<(), V::Error> {
        for u in &self.node.unknown {
            visitor.visit_unknown(u.field_number, u.wire_type, &u.raw_bytes)?;
        }
        Ok(())
    }
}

pub(crate) struct ProtoRepeatedView<'a> {
    pub(crate) items: &'a [FieldValue],
    pub(crate) alg: &'a dyn HasherAlg,
    pub(crate) child_hashes: Option<&'a BTreeMap<usize, TreeHash>>,
    /// The list collection root, when already computed (lists above the threshold).
    pub(crate) digest: Option<TreeHash>,
}

/// A cold list collection, known by its root: the encoder takes the digest as is.
struct ColdListView {
    len: usize,
    digest: TreeHash,
}

impl RepeatedView<TreeHash> for ColdListView {
    fn len(&self) -> usize {
        self.len
    }

    fn visit_items<V: ValueVisitor<TreeHash>>(&self, _visitor: &mut V) -> Result<(), V::Error> {
        Err(RuleError::InvalidCollectionShape.into())
    }

    fn collection_digest(&self) -> Option<TreeHash> {
        Some(self.digest)
    }
}

struct ProtoMapView<'a> {
    entries: &'a BTreeMap<MapKey, FieldValue>,
    alg: &'a dyn HasherAlg,
    child_hashes: Option<&'a BTreeMap<usize, TreeHash>>,
}

impl RepeatedView<TreeHash> for ProtoRepeatedView<'_> {
    fn len(&self) -> usize {
        self.items.len()
    }

    fn visit_items<V: ValueVisitor<TreeHash>>(&self, visitor: &mut V) -> Result<(), V::Error> {
        let mut i = 0;
        while i < self.items.len() {
            let item = &self.items[i];
            if let FieldValue::Stub(stub) = item
                && stub.kind() == StubKind::Chunk
            {
                // A hidden chunk: one digest for the positions of the chunk starting here.
                let end = (i + COLLECTION_CHUNK_SIZE).min(self.items.len());
                let whole = whole_chunk_stub(&self.items[i..end])
                    .map_err(|_| RuleError::InvalidChunkStub)?;
                if i % COLLECTION_CHUNK_SIZE != 0 || whole != Some(stub) {
                    return Err(RuleError::InvalidChunkStub.into());
                }
                let digest =
                    stub.get(self.alg.algorithm_id())
                        .ok_or(RuleError::InvalidAlgorithmId(
                            self.alg.algorithm_id().as_u8(),
                        ))?;
                visitor.visit_chunk_stub(end - i, digest)?;
                i = end;
                continue;
            }
            visit_tree_value(item, self.alg, self.child_hashes, visitor)?;
            i += 1;
        }
        Ok(())
    }

    fn collection_digest(&self) -> Option<TreeHash> {
        self.digest
    }
}

impl MapView<TreeHash> for ProtoMapView<'_> {
    fn len(&self) -> usize {
        self.entries.len()
    }

    fn visit_entries<V: MapEntryVisitor<TreeHash>>(&self, visitor: &mut V) -> Result<(), V::Error> {
        for (k, v) in self.entries {
            visitor.begin_entry(k.as_ref())?;
            visit_tree_value(v, self.alg, self.child_hashes, visitor)?;
        }
        Ok(())
    }
}

pub(crate) fn visit_tree_value<V: ValueVisitor<TreeHash>>(
    val: &FieldValue,
    alg: &dyn HasherAlg,
    child_hashes: Option<&BTreeMap<usize, TreeHash>>,
    visitor: &mut V,
) -> Result<(), V::Error> {
    match val {
        FieldValue::Scalar(s) => visitor.visit_scalar(*s),
        FieldValue::Bytes(b) => visitor.visit_bytes(b),
        FieldValue::ColdBytes(cold) => {
            let h = cold
                .get(alg.algorithm_id())
                .ok_or(RuleError::InvalidAlgorithmId(alg.algorithm_id().as_u8()))?;
            visitor.visit_bytes_digest(h)
        }
        FieldValue::String(s) => visitor.visit_string(s),
        FieldValue::ColdString(cold) => {
            let h = cold
                .get(alg.algorithm_id())
                .ok_or(RuleError::InvalidAlgorithmId(alg.algorithm_id().as_u8()))?;
            visitor.visit_string_digest(h)
        }
        FieldValue::Message(nref) => {
            let h = if let Some(map) = child_hashes {
                let ptr_key = (nref as *const NodeRef) as usize;
                map.get(&ptr_key)
                    .copied()
                    .ok_or(RuleError::InvalidAlgorithmId(alg.algorithm_id().as_u8()))?
            } else {
                nref.hash_for(alg)
                    .map_err(|_| RuleError::InvalidAlgorithmId(alg.algorithm_id().as_u8()))?
            };
            visitor.visit_message_digest(h)
        }
        FieldValue::Stub(stub) => match stub.kind() {
            StubKind::Value(kind) => {
                let h = stub
                    .get(alg.algorithm_id())
                    .ok_or(RuleError::InvalidAlgorithmId(alg.algorithm_id().as_u8()))?;
                visitor.visit_stub(kind, h)
            }
            StubKind::Chunk => Err(RuleError::InvalidChunkStub.into()),
        },
        FieldValue::Repeated(_)
        | FieldValue::Map(_)
        | FieldValue::MerkleMap(_)
        | FieldValue::ColdRepeated(_) => Err(RuleError::NestedCollection.into()),
    }
}

/// Hand a field entry's stub to `visitor` under `alg` (a chunk stub is not a field entry).
fn visit_field_stub<V: FieldVisitor<TreeHash>>(
    visitor: &mut V,
    field_number: u32,
    stub: &Stub,
    alg: &dyn HasherAlg,
) -> Result<(), V::Error> {
    let StubKind::Value(kind) = stub.kind() else {
        return Err(RuleError::InvalidChunkStub.into());
    };
    let h = stub
        .get(alg.algorithm_id())
        .ok_or(RuleError::InvalidAlgorithmId(alg.algorithm_id().as_u8()))?;
    visitor.visit_stub(field_number, kind, h)
}

/// Persistent, `O(1)`-cloneable handle to an immutable `ProtoNode` tree.
#[derive(Debug, Clone)]
pub struct ProtoArc {
    root: Arc<ProtoNode>,
}

impl PartialEq for ProtoArc {
    fn eq(&self, other: &Self) -> bool {
        self.ptr_eq(other) || proto_nodes_eq(&self.root, &other.root)
    }
}

impl ProtoArc {
    /// An empty arc of redaction `mode`. The mode is fixed for the arc's life.
    pub fn empty(mode: RedactionMode) -> Self {
        Self {
            root: Arc::new(ProtoNode::empty(mode)),
        }
    }

    /// An arc of redaction `mode` over `fields`.
    pub fn new(
        mode: RedactionMode,
        fields: BTreeMap<u32, FieldValue>,
        unknown: Vec<UnknownField>,
    ) -> Self {
        Self {
            root: Arc::new(ProtoNode::new(mode, fields, unknown)),
        }
    }

    /// An arc over `node`, in the redaction mode `node` was built with.
    pub fn from_node(node: Arc<ProtoNode>) -> Self {
        Self { root: node }
    }

    pub fn root(&self) -> &Arc<ProtoNode> {
        &self.root
    }

    /// The redaction mode this arc was created with.
    pub fn mode(&self) -> RedactionMode {
        self.root.mode
    }

    /// Return the cached SHA-256 root hash without triggering new hashing.
    pub fn cached_tree_hash(&self) -> Option<TreeHash> {
        self.root.cached_tree_hash()
    }

    /// Return the cached root hash for `alg_id` without triggering new hashing.
    pub fn cached_hash_for(&self, alg_id: AlgorithmId) -> Option<TreeHash> {
        self.root.cached_hash_for(alg_id)
    }

    /// Structural SHA-256 [`TreeHash`] of the root node (computed lazily on demand),
    /// returning an error if a `Cold` ref lacks SHA-256.
    pub fn try_tree_hash(&self) -> Result<TreeHash, ArcError> {
        self.root.try_tree_hash()
    }

    /// Structural SHA-256 [`TreeHash`] of the root node (computed lazily on demand).
    pub fn tree_hash(&self) -> TreeHash {
        self.root.tree_hash()
    }

    /// Structural [`TreeHash`] of the root node under `alg` (computed lazily on demand).
    pub fn root_hash(&self, alg: &dyn HasherAlg) -> Result<TreeHash, ArcError> {
        self.root.hash_for(alg)
    }

    /// Compute one root [`TreeHash`] per algorithm in `algs` for this cut.
    pub fn roots(
        &self,
        algs: &[&dyn HasherAlg],
    ) -> Result<BTreeMap<AlgorithmId, TreeHash>, ArcError> {
        let mut out = BTreeMap::new();
        for &alg in algs {
            out.insert(alg.algorithm_id(), self.root.hash_for(alg)?);
        }
        Ok(out)
    }

    /// `O(1)` pointer equality check between two `ProtoArc` roots.
    pub fn ptr_eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.root, &other.root)
    }

    /// `O(depth)` lookup of a `FieldValue` by numbered `FieldPath`.
    ///
    /// A wildcard or range subscript is refused with [`ArcError::InexactSubscript`], whether
    /// or not the fields along the path are present.
    pub fn get(&self, path: &FieldPath) -> Result<Option<&FieldValue>, ArcError> {
        if path.is_empty() {
            return Err(ArcError::EmptyPath);
        }
        require_exact(path)?;
        get_in_node(&self.root, path.steps())
    }

    /// Read a byte slice from an in-memory `bytes` or `string` leaf addressed by `path`.
    ///
    /// `path`'s terminal step may optionally carry a [`protoarc_rule::ByteRange`] (defaulting to
    /// the whole leaf when `None`). Fails closed with [`ArcError::ByteRangeNotSupported`] if any
    /// non-terminal step carries a `byte_range`, [`ArcError::InexactSubscript`] on wildcards or
    /// index ranges, and [`ArcError::ColdBytes`] / [`ArcError::ColdNode`] if the path reaches
    /// dehydrated storage.
    pub fn get_bytes_slice(&self, path: &FieldPath) -> Result<Option<bytes::Bytes>, ArcError> {
        let (base_path, range_opt, terminal_field) = split_terminal_byte_range_path(path)?;
        let range = range_opt.unwrap_or_else(|| protoarc_rule::ByteRange::from(0));
        let Some(val) = get_in_node(&self.root, base_path.steps())? else {
            return Ok(None);
        };
        match val {
            FieldValue::Bytes(b) => {
                let r = range.resolve(b.len());
                Ok(Some(b.slice(r)))
            }
            FieldValue::String(s) => {
                let r = range.resolve(s.len());
                Ok(Some(bytes::Bytes::copy_from_slice(&s.as_bytes()[r])))
            }
            FieldValue::ColdBytes(c) | FieldValue::ColdString(c) => {
                Err(ArcError::ColdBytes(c.primary()))
            }
            FieldValue::Stub(_) => Err(ArcError::HiddenValue {
                field_number: terminal_field,
            }),
            _ => Err(ArcError::DecodeBlock(format!(
                "field {terminal_field} does not hold a bytes or string value"
            ))),
        }
    }

    /// Read a byte slice from a `bytes` or `string` leaf addressed by `path` (which may carry a
    /// terminal [`protoarc_rule::ByteRange`]), hydrating only the ancestor spine and overlapping
    /// 4 KiB chunks from `store` (`O(depth + log_arity(N) + |covered_chunks|)` block reads).
    pub fn get_bytes_slice_hydrating(
        &self,
        path: &FieldPath,
        store: &(impl BlockStore + ?Sized),
    ) -> Result<Option<bytes::Bytes>, ArcError> {
        let opts = DecodeOptions::untrusted().with_map_scheme(self.map_scheme());
        self.get_bytes_slice_hydrating_with(path, &Sha256Alg::new(), store, &opts)
    }

    /// Read a byte slice from a `bytes` or `string` leaf addressed by `path`, verifying cold
    /// blocks under explicit `alg` and `opts`.
    pub fn get_bytes_slice_hydrating_with(
        &self,
        path: &FieldPath,
        alg: &dyn HasherAlg,
        store: &(impl BlockStore + ?Sized),
        opts: &DecodeOptions,
    ) -> Result<Option<bytes::Bytes>, ArcError> {
        let (base_path, range_opt, terminal_field) = split_terminal_byte_range_path(path)?;
        let range = range_opt.unwrap_or_else(|| protoarc_rule::ByteRange::from(0));
        let spine_root = hydrate_spine_to_target(
            &self.root,
            base_path.steps(),
            false,
            alg,
            store,
            opts,
            self.root.chunk_config,
        )?;
        let Some(val) = get_in_node(&spine_root, base_path.steps())? else {
            return Ok(None);
        };
        let alg_id = alg.algorithm_id();
        match val {
            FieldValue::Bytes(b) => {
                let r = range.resolve(b.len());
                Ok(Some(b.slice(r)))
            }
            FieldValue::String(s) => {
                let r = range.resolve(s.len());
                Ok(Some(bytes::Bytes::copy_from_slice(&s.as_bytes()[r])))
            }
            FieldValue::ColdBytes(cold) => {
                let target = cold
                    .get(alg_id)
                    .ok_or(ArcError::MissingAlgorithmHash { algorithm: alg_id })?;
                let mut slices = crate::region_hash::read_cold_chunk_ranges(
                    target,
                    false,
                    alg,
                    store,
                    opts,
                    &self.root.chunk_config,
                    &[range],
                )?;
                Ok(Some(
                    slices
                        .pop()
                        .map(|(_, data)| bytes::Bytes::from(data))
                        .unwrap_or_default(),
                ))
            }
            FieldValue::ColdString(cold) => {
                let target = cold
                    .get(alg_id)
                    .ok_or(ArcError::MissingAlgorithmHash { algorithm: alg_id })?;
                let mut slices = crate::region_hash::read_cold_chunk_ranges(
                    target,
                    true,
                    alg,
                    store,
                    opts,
                    &self.root.chunk_config,
                    &[range],
                )?;
                Ok(Some(
                    slices
                        .pop()
                        .map(|(_, data)| bytes::Bytes::from(data))
                        .unwrap_or_default(),
                ))
            }
            FieldValue::Stub(_) => Err(ArcError::HiddenValue {
                field_number: terminal_field,
            }),
            _ => Err(ArcError::DecodeBlock(format!(
                "field {terminal_field} does not hold a bytes or string value"
            ))),
        }
    }

    /// Return the total byte length of a `bytes` or `string` leaf at `path`, reading at most the
    /// ancestor spine plus the 1-block `ByteChunkRoot` header when the leaf is cold.
    pub fn get_bytes_len_hydrating(
        &self,
        path: &FieldPath,
        store: &(impl BlockStore + ?Sized),
    ) -> Result<Option<u64>, ArcError> {
        let opts = DecodeOptions::untrusted().with_map_scheme(self.map_scheme());
        self.get_bytes_len_hydrating_with(path, &Sha256Alg::new(), store, &opts)
    }

    /// Return the total byte length of a `bytes` or `string` leaf at `path` under explicit `alg`
    /// and `opts`.
    pub fn get_bytes_len_hydrating_with(
        &self,
        path: &FieldPath,
        alg: &dyn HasherAlg,
        store: &(impl BlockStore + ?Sized),
        opts: &DecodeOptions,
    ) -> Result<Option<u64>, ArcError> {
        if path.is_empty() {
            return Err(ArcError::EmptyPath);
        }
        require_exact(path)?;
        let terminal_field = path.steps().last().expect("non-empty").field_number;
        let spine_root = hydrate_spine_to_target(
            &self.root,
            path.steps(),
            false,
            alg,
            store,
            opts,
            self.root.chunk_config,
        )?;
        let Some(val) = get_in_node(&spine_root, path.steps())? else {
            return Ok(None);
        };
        let alg_id = alg.algorithm_id();
        match val {
            FieldValue::Bytes(b) => Ok(Some(b.len() as u64)),
            FieldValue::String(s) => Ok(Some(s.len() as u64)),
            FieldValue::ColdBytes(cold) => {
                let target = cold
                    .get(alg_id)
                    .ok_or(ArcError::MissingAlgorithmHash { algorithm: alg_id })?;
                let (total_len, _) = crate::region_hash::read_cold_chunk_root_header(
                    target, false, alg, store, opts,
                )?;
                Ok(Some(total_len as u64))
            }
            FieldValue::ColdString(cold) => {
                let target = cold
                    .get(alg_id)
                    .ok_or(ArcError::MissingAlgorithmHash { algorithm: alg_id })?;
                let (total_len, _) = crate::region_hash::read_cold_chunk_root_header(
                    target, true, alg, store, opts,
                )?;
                Ok(Some(total_len as u64))
            }
            FieldValue::Stub(_) => Err(ArcError::HiddenValue {
                field_number: terminal_field,
            }),
            _ => Err(ArcError::DecodeBlock(format!(
                "field {terminal_field} does not hold a bytes or string value"
            ))),
        }
    }

    /// Observed variant of [`ProtoArc::get`] notifying `observer` without altering tree state.
    #[inline]
    pub fn get_observed(
        &self,
        path: &FieldPath,
        observer: &(impl crate::observer::ProtoArcObserver + ?Sized),
    ) -> Result<Option<&FieldValue>, ArcError> {
        let out = self.get(path)?;
        observer.on_get(path, out.is_some());
        Ok(out)
    }

    /// Map commitment scheme active for this tree (`MapScheme::Inline` under `PARC3` v1).
    #[inline]
    pub fn map_scheme(&self) -> protoarc_rule::MapScheme {
        self.root.map_scheme()
    }

    /// Rewrite this tree to obey `map_scheme`, promoting maps with `len > threshold` into
    /// 16-way radix `MerkleMap`s (`PARC3` v2) or demoting all maps back to inline (`PARC3` v1).
    pub fn with_map_scheme(&self, map_scheme: protoarc_rule::MapScheme) -> Result<Self, ArcError> {
        Ok(Self {
            root: Arc::new(self.root.with_map_scheme(map_scheme)?),
        })
    }

    /// Copy-on-write fork: applies all edits in `diff` as a single batch, rebuilding each touched
    /// node **once** while sharing untouched siblings via `Arc`.
    ///
    /// An edit whose path has a wildcard or range subscript is refused with
    /// [`ArcError::InexactSubscript`].
    pub fn fork(&self, diff: &FieldDiff) -> Result<Self, ArcError> {
        if diff.is_empty() {
            return Ok(self.clone());
        }
        let mut draft = NodeDraft::from_existing(Arc::clone(&self.root));
        for edit in diff.edits() {
            if edit.path.is_empty() {
                return Err(ArcError::EmptyPath);
            }
            require_exact(&edit.path)?;
            draft.apply(edit.path.steps(), &edit.op)?;
        }
        Ok(Self {
            root: draft.finalize()?,
        })
    }

    /// Apply a canonical [`crate::PatchTree`] (`PFD2`) supporting whole-field edits and sub-value
    /// byte overwrites/splices.
    pub fn fork_patch(
        &self,
        patch: &crate::patch_tree::PatchTree,
    ) -> Result<Self, crate::patch_tree::PatchError> {
        patch.apply_to(self)
    }

    /// Apply a canonical [`crate::PatchTree`] and return `(forked_arc, inverse_patch)` where
    /// `forked_arc.fork_patch(&inverse_patch)` restores the exact original tree and `TreeHash`.
    pub fn fork_patch_with_inverse(
        &self,
        patch: &crate::patch_tree::PatchTree,
    ) -> Result<(Self, crate::patch_tree::PatchTree), crate::patch_tree::PatchError> {
        patch.apply_with_inverse(self)
    }

    /// Apply a [`crate::PatchTree`] against a cold or partially hydrated tree backed by `store`,
    /// hydrating only the touched routing spines and updating cold 4 KiB chunk trees in
    /// `O(log_arity(N) + |touched_chunks|)` block reads and writes on same-length overwrites.
    pub fn fork_patch_hydrating(
        &self,
        patch: &crate::patch_tree::PatchTree,
        store: &(impl BlockStore + ?Sized),
    ) -> Result<Self, crate::patch_tree::PatchError> {
        let opts = DecodeOptions::untrusted().with_map_scheme(self.map_scheme());
        patch.apply_to_hydrating_with(self, &Sha256Alg::new(), store, &opts)
    }

    /// Apply a [`crate::PatchTree`] against a cold or partially hydrated tree under explicit
    /// `alg` and `opts`.
    pub fn fork_patch_hydrating_with(
        &self,
        patch: &crate::patch_tree::PatchTree,
        alg: &dyn HasherAlg,
        store: &(impl BlockStore + ?Sized),
        opts: &DecodeOptions,
    ) -> Result<Self, crate::patch_tree::PatchError> {
        patch.apply_to_hydrating_with(self, alg, store, opts)
    }

    /// Apply a [`crate::PatchTree`] against a cold or partially hydrated tree backed by `store`,
    /// returning `(forked_arc, inverse_patch)`.
    pub fn fork_patch_with_inverse_hydrating(
        &self,
        patch: &crate::patch_tree::PatchTree,
        store: &(impl BlockStore + ?Sized),
    ) -> Result<(Self, crate::patch_tree::PatchTree), crate::patch_tree::PatchError> {
        let opts = DecodeOptions::untrusted().with_map_scheme(self.map_scheme());
        patch.apply_with_inverse_hydrating_with(self, &Sha256Alg::new(), store, &opts)
    }

    /// Apply a [`crate::PatchTree`] against a cold or partially hydrated tree under explicit
    /// `alg` and `opts`, returning `(forked_arc, inverse_patch)`.
    pub fn fork_patch_with_inverse_hydrating_with(
        &self,
        patch: &crate::patch_tree::PatchTree,
        alg: &dyn HasherAlg,
        store: &(impl BlockStore + ?Sized),
        opts: &DecodeOptions,
    ) -> Result<(Self, crate::patch_tree::PatchTree), crate::patch_tree::PatchError> {
        patch.apply_with_inverse_hydrating_with(self, alg, store, opts)
    }

    /// Observed variant of [`ProtoArc::fork`] notifying `observer` without altering tree state.
    #[inline]
    pub fn fork_observed(
        &self,
        diff: &FieldDiff,
        observer: &(impl crate::observer::ProtoArcObserver + ?Sized),
    ) -> Result<Self, ArcError> {
        let forked = self.fork(diff)?;
        observer.on_fork(diff.edits().len());
        Ok(forked)
    }

    /// Persist all reachable `Hot` nodes (and large chunked `Bytes`/`String` trees) into `store`
    /// under SHA-256 and return the structural root [`TreeHash`].
    pub fn dehydrate(&self, store: &(impl BlockStore + ?Sized)) -> Result<TreeHash, ArcError> {
        dehydrate_node_with(&self.root, &Sha256Alg::new(), store)
    }

    /// Persist all reachable `Hot` nodes into `store` under each algorithm in `algs`.
    pub fn dehydrate_with(
        &self,
        algs: &[&dyn HasherAlg],
        store: &(impl BlockStore + ?Sized),
    ) -> Result<BTreeMap<AlgorithmId, TreeHash>, ArcError> {
        let mut roots = BTreeMap::new();
        for &alg in algs {
            roots.insert(
                alg.algorithm_id(),
                dehydrate_node_with(&self.root, alg, store)?,
            );
        }
        Ok(roots)
    }

    /// Load a root `ProtoNode` of redaction `mode` from `store` with default (untrusted)
    /// SHA-256 options.
    ///
    /// Every cold load takes the mode the caller expects: the root block's magic names the
    /// mode it was written in, and a block of another mode is refused with
    /// [`ArcError::RedactionModeMismatch`].
    pub fn from_cold(
        root: TreeHash,
        store: &(impl BlockStore + ?Sized),
        mode: RedactionMode,
    ) -> Result<Self, ArcError> {
        Self::from_cold_with(root, store, &DecodeOptions::untrusted(), mode)
    }

    /// Load a root `ProtoNode` of redaction `mode` from `store` using explicit
    /// `DecodeOptions` (SHA-256).
    pub fn from_cold_with(
        root: TreeHash,
        store: &(impl BlockStore + ?Sized),
        opts: &DecodeOptions,
        mode: RedactionMode,
    ) -> Result<Self, ArcError> {
        Self::from_cold_with_alg(root, &Sha256Alg::new(), store, opts, mode)
    }

    /// Load a root `ProtoNode` of redaction `mode` from `store` verifying/decoding under
    /// `alg` (`provisional_chunk_config`).
    pub fn from_cold_with_alg(
        root: TreeHash,
        alg: &dyn HasherAlg,
        store: &(impl BlockStore + ?Sized),
        opts: &DecodeOptions,
        mode: RedactionMode,
    ) -> Result<Self, ArcError> {
        Self::from_cold_with_alg_and_config(
            root,
            alg,
            store,
            opts,
            provisional_chunk_config(),
            mode,
        )
    }

    /// Load a root `ProtoNode` of redaction `mode` from `store` using explicit
    /// `DecodeOptions` and `chunk_config` (SHA-256).
    pub fn from_cold_with_config(
        root: TreeHash,
        store: &(impl BlockStore + ?Sized),
        opts: &DecodeOptions,
        chunk_config: ChunkTreeConfig,
        mode: RedactionMode,
    ) -> Result<Self, ArcError> {
        Self::from_cold_with_alg_and_config(
            root,
            &Sha256Alg::new(),
            store,
            opts,
            chunk_config,
            mode,
        )
    }

    /// Load a root `ProtoNode` of redaction `mode` from `store` verifying/decoding under
    /// `alg` and explicit `chunk_config`.
    pub fn from_cold_with_alg_and_config(
        root: TreeHash,
        alg: &dyn HasherAlg,
        store: &(impl BlockStore + ?Sized),
        opts: &DecodeOptions,
        chunk_config: ChunkTreeConfig,
        mode: RedactionMode,
    ) -> Result<Self, ArcError> {
        let node = load_node_with_alg_and_config(root, alg, store, opts, chunk_config, mode)?;
        Ok(Self {
            root: Arc::new(node),
        })
    }

    /// Hydrate only the `Cold` nodes/bytes along `path` from `store` (untrusted SHA-256).
    pub fn hydrate_path(
        &self,
        path: &FieldPath,
        store: &(impl BlockStore + ?Sized),
    ) -> Result<Self, ArcError> {
        self.hydrate_path_with(path, store, &DecodeOptions::untrusted())
    }

    /// Hydrate only the `Cold` nodes/bytes along `path` from `store` using explicit `DecodeOptions`.
    pub fn hydrate_path_with(
        &self,
        path: &FieldPath,
        store: &(impl BlockStore + ?Sized),
        opts: &DecodeOptions,
    ) -> Result<Self, ArcError> {
        self.hydrate_path_with_alg(path, &Sha256Alg::new(), store, opts)
    }

    /// Hydrate only the `Cold` nodes/bytes along `path` from `store` verifying under `alg`,
    /// preserving `self.root().chunk_config()`.
    pub fn hydrate_path_with_alg(
        &self,
        path: &FieldPath,
        alg: &dyn HasherAlg,
        store: &(impl BlockStore + ?Sized),
        opts: &DecodeOptions,
    ) -> Result<Self, ArcError> {
        self.hydrate_path_with_alg_and_config(path, alg, store, opts, self.root.chunk_config)
    }

    /// Hydrate only the `Cold` nodes/bytes along `path` from `store` using explicit `DecodeOptions`
    /// and `chunk_config` (SHA-256).
    pub fn hydrate_path_with_config(
        &self,
        path: &FieldPath,
        store: &(impl BlockStore + ?Sized),
        opts: &DecodeOptions,
        chunk_config: ChunkTreeConfig,
    ) -> Result<Self, ArcError> {
        self.hydrate_path_with_alg_and_config(path, &Sha256Alg::new(), store, opts, chunk_config)
    }

    /// Hydrate only the `Cold` nodes/bytes along `path` from `store` verifying under `alg`
    /// and explicit `chunk_config`.
    pub fn hydrate_path_with_alg_and_config(
        &self,
        path: &FieldPath,
        alg: &dyn HasherAlg,
        store: &(impl BlockStore + ?Sized),
        opts: &DecodeOptions,
        chunk_config: ChunkTreeConfig,
    ) -> Result<Self, ArcError> {
        chunk_config.validate()?;
        if path.is_empty() {
            return Err(ArcError::EmptyPath);
        }
        require_exact(path)?;
        let root = hydrate_node_path(&self.root, path.steps(), alg, store, opts, chunk_config)?;
        Ok(Self { root })
    }

    /// Construct a self-contained SHA-256 Merkle inclusion proof for the field value at `path`.
    pub fn prove(&self, path: &FieldPath) -> Result<FieldProof<TreeHash>, ArcError> {
        self.prove_with(path, &Sha256Alg::new())
    }

    /// Construct a self-contained Merkle inclusion proof under `alg`.
    pub fn prove_with(
        &self,
        path: &FieldPath,
        alg: &dyn HasherAlg,
    ) -> Result<FieldProof<TreeHash>, ArcError> {
        require_exact(path)?;
        prove_path(&self.root, path, alg)
    }

    /// Construct a composed SHA-256 [`protoarc_rule::FieldByteRangeProof`] for `range` inside
    /// the `bytes` or `string` value addressed by `value_path` (which may traverse messages,
    /// lists, and promoted `Radix16V1` `MerkleMap` fields).
    pub fn prove_byte_range(
        &self,
        value_path: &FieldPath,
        range: protoarc_rule::ByteRange,
    ) -> Result<protoarc_rule::FieldByteRangeProof<TreeHash>, ArcError> {
        self.prove_byte_range_with(value_path, range, &Sha256Alg::new())
    }

    /// Construct a composed [`protoarc_rule::FieldByteRangeProof`] under `alg`.
    pub fn prove_byte_range_with(
        &self,
        value_path: &FieldPath,
        range: protoarc_rule::ByteRange,
        alg: &dyn HasherAlg,
    ) -> Result<protoarc_rule::FieldByteRangeProof<TreeHash>, ArcError> {
        require_exact(value_path)?;
        crate::proof::prove_field_byte_range(&self.root, value_path, range, alg)
    }

    /// Construct a composed SHA-256 [`protoarc_rule::FieldByteRangeProof`] over a cold or
    /// partially hydrated tree backed by `store`, reading only the ancestor spine and the
    /// `O(log_arity(N) + |opened_chunks|)` chunk blocks needed for `range`.
    pub fn prove_byte_range_hydrating(
        &self,
        value_path: &FieldPath,
        range: protoarc_rule::ByteRange,
        store: &(impl BlockStore + ?Sized),
    ) -> Result<protoarc_rule::FieldByteRangeProof<TreeHash>, ArcError> {
        let opts = DecodeOptions::untrusted().with_map_scheme(self.map_scheme());
        self.prove_byte_range_hydrating_with(value_path, range, &Sha256Alg::new(), store, &opts)
    }

    /// Construct a composed [`protoarc_rule::FieldByteRangeProof`] over a cold or partially
    /// hydrated tree under explicit `alg` and `opts`.
    pub fn prove_byte_range_hydrating_with(
        &self,
        value_path: &FieldPath,
        range: protoarc_rule::ByteRange,
        alg: &dyn HasherAlg,
        store: &(impl BlockStore + ?Sized),
        opts: &DecodeOptions,
    ) -> Result<protoarc_rule::FieldByteRangeProof<TreeHash>, ArcError> {
        if value_path.is_empty() {
            return Err(ArcError::EmptyPath);
        }
        require_exact(value_path)?;
        let spine_root = hydrate_spine_to_target(
            &self.root,
            value_path.steps(),
            false,
            alg,
            store,
            opts,
            self.root.chunk_config,
        )?;
        let target_val = get_in_node(&spine_root, value_path.steps())?;
        let alg_id = alg.algorithm_id();
        match target_val {
            Some(FieldValue::ColdBytes(cold)) => {
                let target = cold
                    .get(alg_id)
                    .ok_or(ArcError::MissingAlgorithmHash { algorithm: alg_id })?;
                let field_proof = prove_path(&spine_root, value_path, alg)?;
                let range_proof = crate::region_hash::prove_cold_chunk_range(
                    target,
                    false,
                    range,
                    alg,
                    store,
                    opts,
                    &self.root.chunk_config,
                )?;
                Ok(protoarc_rule::FieldByteRangeProof {
                    field_proof,
                    range_proof,
                })
            }
            Some(FieldValue::ColdString(cold)) => {
                let target = cold
                    .get(alg_id)
                    .ok_or(ArcError::MissingAlgorithmHash { algorithm: alg_id })?;
                let field_proof = prove_path(&spine_root, value_path, alg)?;
                let range_proof = crate::region_hash::prove_cold_chunk_range(
                    target,
                    true,
                    range,
                    alg,
                    store,
                    opts,
                    &self.root.chunk_config,
                )?;
                Ok(protoarc_rule::FieldByteRangeProof {
                    field_proof,
                    range_proof,
                })
            }
            _ => crate::proof::prove_field_byte_range(&spine_root, value_path, range, alg),
        }
    }

    /// Construct a `#![no_std]`-verifiable [`protoarc_rule::FieldByteRangeUpdateWitness`] (SHA-256)
    /// for overwriting `[start .. start + new_bytes.len())` inside the `bytes` or `string` leaf
    /// at `value_path`.
    pub fn witness_byte_range_overwrite(
        &self,
        value_path: &FieldPath,
        start: u64,
        new_bytes: bytes::Bytes,
    ) -> Result<protoarc_rule::FieldByteRangeUpdateWitness<TreeHash>, ArcError> {
        self.witness_byte_range_overwrite_with(value_path, start, new_bytes, &Sha256Alg::new())
    }

    /// Construct a `#![no_std]`-verifiable [`protoarc_rule::FieldByteRangeUpdateWitness`] under
    /// `alg` for overwriting `[start .. start + new_bytes.len())` at `value_path`.
    pub fn witness_byte_range_overwrite_with(
        &self,
        value_path: &FieldPath,
        start: u64,
        new_bytes: bytes::Bytes,
        alg: &dyn HasherAlg,
    ) -> Result<protoarc_rule::FieldByteRangeUpdateWitness<TreeHash>, ArcError> {
        require_exact(value_path)?;
        let end = start.checked_add(new_bytes.len() as u64).ok_or_else(|| {
            ArcError::DecodeBlock("byte-range overwrite offset overflow".to_string())
        })?;
        let mut proof = self.prove_byte_range_with(
            value_path,
            protoarc_rule::ByteRange::bounded(start, end),
            alg,
        )?;
        if end > proof.range_proof.total_len {
            return Err(ArcError::DecodeBlock(format!(
                "byte-range overwrite {start}..{end} exceeds value length {}",
                proof.range_proof.total_len
            )));
        }
        let mut witness = protoarc_rule::FieldByteRangeUpdateWitness {
            proof: proof.clone(),
            overwrite_start: start,
            new_bytes: new_bytes.to_vec(),
        };
        let old_root = self.root_hash(alg)?;
        if proof.range_proof.is_string
            && !proof.range_proof.inline
            && protoarc_rule::verify_and_update_field_byte_range(
                old_root,
                &witness,
                &self.root.chunk_config,
                self.mode(),
            )
            .is_err()
        {
            let wide_lo = start.saturating_sub(3);
            let wide_hi = end.saturating_add(3).min(proof.range_proof.total_len);
            proof = self.prove_byte_range_with(
                value_path,
                protoarc_rule::ByteRange::bounded(wide_lo, wide_hi),
                alg,
            )?;
            witness.proof = proof;
        }
        let _ = protoarc_rule::verify_and_update_field_byte_range(
            old_root,
            &witness,
            &self.root.chunk_config,
            self.mode(),
        )?;
        Ok(witness)
    }

    /// Construct a `#![no_std]`-verifiable [`protoarc_rule::FieldByteRangeUpdateWitness`] (SHA-256)
    /// over a cold or partially hydrated tree backed by `store` without hydrating untouched chunks.
    pub fn witness_byte_range_overwrite_hydrating(
        &self,
        value_path: &FieldPath,
        start: u64,
        new_bytes: bytes::Bytes,
        store: &(impl BlockStore + ?Sized),
    ) -> Result<protoarc_rule::FieldByteRangeUpdateWitness<TreeHash>, ArcError> {
        let opts = DecodeOptions::untrusted().with_map_scheme(self.map_scheme());
        self.witness_byte_range_overwrite_hydrating_with(
            value_path,
            start,
            new_bytes,
            &Sha256Alg::new(),
            store,
            &opts,
        )
    }

    /// Construct a `#![no_std]`-verifiable [`protoarc_rule::FieldByteRangeUpdateWitness`] under
    /// explicit `alg` and `opts` over a cold or partially hydrated tree backed by `store`.
    pub fn witness_byte_range_overwrite_hydrating_with(
        &self,
        value_path: &FieldPath,
        start: u64,
        new_bytes: bytes::Bytes,
        alg: &dyn HasherAlg,
        store: &(impl BlockStore + ?Sized),
        opts: &DecodeOptions,
    ) -> Result<protoarc_rule::FieldByteRangeUpdateWitness<TreeHash>, ArcError> {
        require_exact(value_path)?;
        let end = start.checked_add(new_bytes.len() as u64).ok_or_else(|| {
            ArcError::DecodeBlock("byte-range overwrite offset overflow".to_string())
        })?;
        let mut proof = self.prove_byte_range_hydrating_with(
            value_path,
            protoarc_rule::ByteRange::bounded(start, end),
            alg,
            store,
            opts,
        )?;
        if end > proof.range_proof.total_len {
            return Err(ArcError::DecodeBlock(format!(
                "byte-range overwrite {start}..{end} exceeds value length {}",
                proof.range_proof.total_len
            )));
        }
        let mut witness = protoarc_rule::FieldByteRangeUpdateWitness {
            proof: proof.clone(),
            overwrite_start: start,
            new_bytes: new_bytes.to_vec(),
        };
        let old_root = self.root_hash(alg)?;
        if proof.range_proof.is_string
            && !proof.range_proof.inline
            && protoarc_rule::verify_and_update_field_byte_range(
                old_root,
                &witness,
                &self.root.chunk_config,
                self.mode(),
            )
            .is_err()
        {
            // A valid multi-byte UTF-8 overwrite may straddle a chunk boundary; widen the
            // requested range by 3 bytes on each side so both straddling chunks are opened.
            let wide_lo = start.saturating_sub(3);
            let wide_hi = end.saturating_add(3).min(proof.range_proof.total_len);
            proof = self.prove_byte_range_hydrating_with(
                value_path,
                protoarc_rule::ByteRange::bounded(wide_lo, wide_hi),
                alg,
                store,
                opts,
            )?;
            witness.proof = proof;
        }
        let _ = protoarc_rule::verify_and_update_field_byte_range(
            old_root,
            &witness,
            &self.root.chunk_config,
            self.mode(),
        )?;
        Ok(witness)
    }

    /// Construct a composed [`protoarc_rule::FieldByteRangeProof`] from a [`FieldPath`] whose
    /// terminal step carries a [`protoarc_rule::ByteRange`].
    ///
    /// Fails closed with [`ArcError::ByteRangeNotSupported`] if any non-terminal (ancestor)
    /// step carries a `byte_range`.
    pub fn prove_byte_range_path_with(
        &self,
        path: &FieldPath,
        alg: &dyn HasherAlg,
    ) -> Result<protoarc_rule::FieldByteRangeProof<TreeHash>, ArcError> {
        let steps = path.steps();
        if steps.is_empty() {
            return Err(ArcError::EmptyPath);
        }
        for step in &steps[..steps.len() - 1] {
            if step.byte_range.is_some() {
                return Err(ArcError::ByteRangeNotSupported {
                    field_number: step.field_number,
                });
            }
        }
        let range = steps.last().and_then(|s| s.byte_range).ok_or_else(|| {
            ArcError::DecodeBlock(
                "prove_byte_range_path_with requires a terminal byte_range on FieldPath"
                    .to_string(),
            )
        })?;
        let base = path.without_byte_range();
        self.prove_byte_range_with(&base, range, alg)
    }

    /// Construct a key-absence proof for a protobuf `map<K, V>` field at `path_to_map`.
    ///
    /// Mode `NONE` only ([`ArcError::UnsupportedInMode`] otherwise): the proof carries every
    /// entry of the map, which a `PLAIN_HASH` proof would have to carry as digests.
    pub fn prove_map_absence(
        &self,
        path_to_map: &FieldPath,
        target_key: &MapKey,
        alg: &dyn HasherAlg,
    ) -> Result<protoarc_rule::MapFieldAbsenceProof<TreeHash>, ArcError> {
        self.require_none_mode("map absence proofs")?;
        require_exact(path_to_map)?;
        prove_map_field_absence(&self.root, path_to_map, target_key, alg)
    }

    /// Construct a SHA-256 key-absence proof for a protobuf `map<K, V>` field at `path_to_map`
    /// over a cold or partially hydrated tree backed by `store`, reading only the ancestor spine
    /// and the single `O(log_arity(N))` path to `target_key` in a `Radix16V1` `MerkleMap`.
    pub fn prove_map_absence_hydrating(
        &self,
        path_to_map: &FieldPath,
        target_key: &MapKey,
        store: &(impl BlockStore + ?Sized),
    ) -> Result<protoarc_rule::MapFieldAbsenceProof<TreeHash>, ArcError> {
        let opts = DecodeOptions::untrusted().with_map_scheme(self.map_scheme());
        self.prove_map_absence_hydrating_with(
            path_to_map,
            target_key,
            &Sha256Alg::new(),
            store,
            &opts,
        )
    }

    /// Construct a key-absence proof over a cold or partially hydrated tree under explicit `alg`
    /// and `opts`, hydrating only the spine to `path_to_map` and the path to `target_key`.
    pub fn prove_map_absence_hydrating_with(
        &self,
        path_to_map: &FieldPath,
        target_key: &MapKey,
        alg: &dyn HasherAlg,
        store: &(impl BlockStore + ?Sized),
        opts: &DecodeOptions,
    ) -> Result<protoarc_rule::MapFieldAbsenceProof<TreeHash>, ArcError> {
        self.require_none_mode("map absence proofs")?;
        require_exact(path_to_map)?;
        let Some((last, parent_steps)) = path_to_map.steps().split_last() else {
            return Err(ArcError::EmptyPath);
        };
        if last.subscript.is_some() {
            return Err(ArcError::NotAMap {
                field_number: last.field_number,
            });
        }
        let mut key_steps = Vec::with_capacity(parent_steps.len() + 1);
        key_steps.extend_from_slice(parent_steps);
        key_steps.push(PathStep::key(last.field_number, target_key.clone()));
        let spine_root = hydrate_spine_to_target(
            &self.root,
            &key_steps,
            false,
            alg,
            store,
            opts,
            self.root.chunk_config,
        )?;
        prove_map_field_absence(&spine_root, path_to_map, target_key, alg)
    }

    /// Construct a single-path update witness for applying `(path, op)` to this tree.
    ///
    /// Mode `NONE` only ([`ArcError::UnsupportedInMode`] otherwise).
    pub fn witness_update(
        &self,
        path: &FieldPath,
        op: &EditOp,
        alg: &dyn HasherAlg,
    ) -> Result<UpdateWitness<TreeHash>, ArcError> {
        self.require_none_mode("update witnesses")?;
        require_exact(path)?;
        witness_for_update(&self.root, path, op, alg)
    }

    /// Construct a batched sparse update witness for applying `diff` to this tree.
    ///
    /// Mode `NONE` only ([`ArcError::UnsupportedInMode`] otherwise).
    pub fn witness_batch(
        &self,
        diff: &FieldDiff,
        alg: &dyn HasherAlg,
    ) -> Result<WitnessNode<TreeHash>, ArcError> {
        self.require_none_mode("update witnesses")?;
        let next = self.fork(diff)?;
        diff_nodes_to_witness(&self.root, &next.root, alg)
    }

    /// Construct a sparse batched [`WitnessNode`] explaining the structural transition from
    /// `self` to `next` under `alg` (including sparse `Radix16V1` `MerkleMap` updates).
    ///
    /// Mode `NONE` only ([`ArcError::UnsupportedInMode`] otherwise).
    pub fn build_transition_witness(
        &self,
        next: &ProtoArc,
        alg: &dyn HasherAlg,
    ) -> Result<WitnessNode<TreeHash>, ArcError> {
        self.require_none_mode("update witnesses")?;
        next.require_none_mode("update witnesses")?;
        if self.root.chunk_config() != next.root.chunk_config() {
            return Err(ArcError::DecodeBlock(
                "transition witness requires matching ChunkTreeConfig on prev and next trees"
                    .into(),
            ));
        }
        diff_nodes_to_witness(&self.root, &next.root, alg)
    }

    fn require_none_mode(&self, operation: &'static str) -> Result<(), ArcError> {
        match self.mode() {
            RedactionMode::None => Ok(()),
            mode => Err(ArcError::UnsupportedInMode { mode, operation }),
        }
    }

    /// The stub of the value at `path`: its kind and value digest under each of `algs`
    ///. `path` names a field entry, a list element (`[i]`) or a map entry
    /// (`["k"]`; the key stays and its value becomes the stub).
    ///
    /// Under mode `PLAIN_HASH` any value can be stubbed. Under mode `NONE` only a value whose
    /// body payload is already a digest (a message, a large `bytes`/`string`) can be, and
    /// anything else is refused with [`ArcError::StubRefused`]. A `Cold` message reference is
    /// storage, not redaction, and works in every mode as before.
    pub fn stub_of(&self, path: &FieldPath, algs: &[&dyn HasherAlg]) -> Result<Stub, ArcError> {
        if path.is_empty() {
            return Err(ArcError::EmptyPath);
        }
        require_exact(path)?;
        if algs.is_empty() {
            return Err(ArcError::EmptyColdRef);
        }
        let (last, parents) = path.steps().split_last().expect("non-empty path");
        let parent = node_at(&self.root, parents)?;
        let value = parent
            .fields
            .get(&last.field_number)
            .ok_or(ArcError::FieldNotFound {
                field_number: last.field_number,
            })?;
        let mut kind = None;
        let mut digests = Vec::with_capacity(algs.len());
        for &alg in algs {
            let (k, d) = parent.value_digest(alg, last, value)?;
            kind = Some(k);
            digests.push(d);
        }
        let kind = kind.expect("at least one algorithm");
        let stub = Stub::new(StubKind::Value(kind), ColdRef::multi(digests)?);
        check_stub_mode(self.mode(), last.field_number, &stub)?;
        Ok(stub)
    }

    /// This arc with the value at `path` replaced by its stub ([`ProtoArc::stub_of`]), with
    /// digests under each of `algs`. The root under each of `algs` is unchanged.
    pub fn stub(&self, path: &FieldPath, algs: &[&dyn HasherAlg]) -> Result<Self, ArcError> {
        let stub = self.stub_of(path, algs)?;
        self.fork(&FieldDiff::new(vec![crate::diff::FieldEdit::set(
            path.clone(),
            FieldValue::Stub(stub),
        )]))
    }

    /// This arc with chunk `chunk` of the list collection at `path` (a list of scalar or
    /// small values above the inline threshold) replaced by one chunk stub, with digests under
    /// each of `algs`. Every position of the chunk then holds that stub, so the list keeps its
    /// length. Mode `PLAIN_HASH` only; mode `NONE` refuses with [`ArcError::StubRefused`].
    pub fn stub_chunk(
        &self,
        path: &FieldPath,
        chunk: usize,
        algs: &[&dyn HasherAlg],
    ) -> Result<Self, ArcError> {
        if path.is_empty() {
            return Err(ArcError::EmptyPath);
        }
        require_exact(path)?;
        let (last, parents) = path.steps().split_last().expect("non-empty path");
        if last.subscript.is_some() {
            return Err(ArcError::NotRepeated {
                field_number: last.field_number,
            });
        }
        if self.mode() != RedactionMode::PlainHash {
            return Err(ArcError::StubRefused {
                mode: self.mode(),
                field_number: last.field_number,
                kind: StubKind::Chunk,
            });
        }
        let parent = node_at(&self.root, parents)?;
        let items = match parent.fields.get(&last.field_number) {
            Some(FieldValue::Repeated(items)) => Arc::clone(items),
            Some(FieldValue::ColdRepeated(cold)) => {
                return Err(ArcError::ColdList(cold.root().primary()));
            }
            Some(FieldValue::Stub(_)) => {
                return Err(ArcError::HiddenValue {
                    field_number: last.field_number,
                });
            }
            Some(_) => {
                return Err(ArcError::NotRepeated {
                    field_number: last.field_number,
                });
            }
            None => {
                return Err(ArcError::FieldNotFound {
                    field_number: last.field_number,
                });
            }
        };
        let mut digests = Vec::with_capacity(algs.len());
        let mut range = None;
        for &alg in algs {
            let levels =
                parent
                    .list_levels(alg, last.field_number)?
                    .ok_or(ArcError::NotRepeated {
                        field_number: last.field_number,
                    })?;
            let shape = levels.shape();
            if shape.kind != LeafKind::Values {
                return Err(ArcError::Rule(RuleError::InvalidChunkStub));
            }
            let leaf = *levels
                .leaves()
                .get(chunk)
                .ok_or(ArcError::IndexOutOfBounds {
                    index: chunk,
                    len: shape.leaf_count(),
                })?;
            range = Some(shape.leaf_elements(chunk));
            digests.push(leaf);
        }
        let (start, count) = range.ok_or(ArcError::EmptyColdRef)?;
        let stub = FieldValue::Stub(Stub::new(StubKind::Chunk, ColdRef::multi(digests)?));
        let mut new_items = items.to_vec();
        for item in &mut new_items[start..start + count] {
            *item = stub.clone();
        }
        self.fork(&FieldDiff::new(vec![crate::diff::FieldEdit::set(
            path.clone(),
            FieldValue::repeated(new_items),
        )]))
    }
}

impl ProtoArc {
    /// A new arc of redaction `mode` holding the same values: every node is rebuilt in
    /// `mode`, so the new arc has its own roots. This is how a value moves
    /// between modes; an arc never changes its own. Only values held in the tree can be
    /// rebuilt: a `Cold` message or list collection (whose digests belong to this arc's mode)
    /// is refused with [`ArcError::ColdNode`] / [`ArcError::ColdList`], and a stub with
    /// [`ArcError::HiddenValue`]. A `Cold` large `bytes`/`string` value is kept, since a chunk
    /// tree is the same in every mode.
    pub fn rebuilt_in(&self, mode: RedactionMode) -> Result<Self, ArcError> {
        if mode == self.mode() {
            return Ok(self.clone());
        }
        Ok(Self {
            root: rebuild_node(&self.root, mode)?,
        })
    }
}

fn rebuild_node(node: &ProtoNode, mode: RedactionMode) -> Result<Arc<ProtoNode>, ArcError> {
    let mut fields = BTreeMap::new();
    for (&field_number, value) in &node.fields {
        fields.insert(field_number, rebuild_value(field_number, value, mode)?);
    }
    Ok(Arc::new(ProtoNode::with_chunk_config(
        node.kind,
        mode,
        fields,
        node.unknown.clone(),
        node.chunk_config,
    )?))
}

fn rebuild_value(
    field_number: u32,
    value: &FieldValue,
    mode: RedactionMode,
) -> Result<FieldValue, ArcError> {
    Ok(match value {
        FieldValue::Message(NodeRef::Hot(child)) => {
            FieldValue::Message(NodeRef::Hot(rebuild_node(child, mode)?))
        }
        FieldValue::Message(NodeRef::Cold(cold)) => {
            return Err(ArcError::ColdNode(cold.primary()));
        }
        FieldValue::ColdRepeated(cold) => return Err(ArcError::ColdList(cold.root().primary())),
        FieldValue::Stub(_) => return Err(ArcError::HiddenValue { field_number }),
        FieldValue::Repeated(items) => FieldValue::repeated(
            items
                .iter()
                .map(|item| rebuild_value(field_number, item, mode))
                .collect::<Result<_, _>>()?,
        ),
        FieldValue::Map(entries) => FieldValue::map(
            entries
                .iter()
                .map(|(k, v)| Ok((k.clone(), rebuild_value(field_number, v, mode)?)))
                .collect::<Result<_, ArcError>>()?,
        ),
        other => other.clone(),
    })
}

/// The hot node reached by following `steps` (each naming a message) from `node`.
fn node_at<'a>(node: &'a ProtoNode, steps: &[PathStep]) -> Result<&'a ProtoNode, ArcError> {
    let Some((head, tail)) = steps.split_first() else {
        return Ok(node);
    };
    match get_in_node(node, std::slice::from_ref(head))? {
        Some(FieldValue::Message(NodeRef::Hot(child))) => node_at(child, tail),
        Some(FieldValue::Message(NodeRef::Cold(cold))) => Err(ArcError::ColdNode(cold.primary())),
        Some(FieldValue::Stub(_)) => Err(ArcError::HiddenValue {
            field_number: head.field_number,
        }),
        Some(_) => Err(ArcError::NotAMessage {
            field_number: head.field_number,
        }),
        None => Err(ArcError::FieldNotFound {
            field_number: head.field_number,
        }),
    }
}

impl ProtoNode {
    /// The kind and value digest under `alg` of the value `step` names in this node: the
    /// field entry, one list element or one map value.
    fn value_digest(
        &self,
        alg: &dyn HasherAlg,
        step: &PathStep,
        value: &FieldValue,
    ) -> Result<(FieldKindTag, TreeHash), ArcError> {
        let block = self.encode_block_with(alg)?;
        let entries = protoarc_rule::plain_hash_entry_digests(alg, &block[4..])?;
        let entry = entries
            .into_iter()
            .find(|e| e.field_number == step.field_number)
            .ok_or(ArcError::FieldNotFound {
                field_number: step.field_number,
            })?;
        match (&step.subscript, value) {
            (None, _) => Ok((entry.kind, entry.digest)),
            (Some(_), FieldValue::Stub(_)) => Err(ArcError::HiddenValue {
                field_number: step.field_number,
            }),
            (Some(Subscript::Index(idx)), FieldValue::Repeated(items))
                if items.len() <= COLLECTION_THRESHOLD =>
            {
                entry
                    .elements
                    .get(*idx)
                    .copied()
                    .ok_or(ArcError::IndexOutOfBounds {
                        index: *idx,
                        len: items.len(),
                    })
            }
            (Some(Subscript::Index(idx)), FieldValue::Repeated(items)) => {
                let item = items.get(*idx).ok_or(ArcError::IndexOutOfBounds {
                    index: *idx,
                    len: items.len(),
                })?;
                if let FieldValue::Message(nref) = item {
                    return Ok((FieldKindTag::Message, nref.hash_for(alg)?));
                }
                if let FieldValue::Stub(stub) = item {
                    return match stub.kind() {
                        StubKind::Value(kind) => Ok((kind, stub_digest(stub, alg)?)),
                        StubKind::Chunk => Err(ArcError::HiddenValue {
                            field_number: step.field_number,
                        }),
                    };
                }
                let levels =
                    self.list_levels(alg, step.field_number)?
                        .ok_or(ArcError::NotRepeated {
                            field_number: step.field_number,
                        })?;
                let shape = levels.shape();
                let (leaf, offset) = shape.locate(*idx);
                let (start, count) = shape.leaf_elements(leaf);
                let view = ProtoRepeatedView {
                    items: &items[start..start + count],
                    alg,
                    child_hashes: None,
                    digest: None,
                };
                let (_, chunk_block) =
                    encode_list_chunk_dyn(alg, &self.chunk_config, self.mode, &view)?;
                let digests = protoarc_rule::plain_hash_chunk_digests(alg, &chunk_block[4..])?;
                Ok(digests[offset])
            }
            (Some(Subscript::Index(_)), FieldValue::ColdRepeated(cold)) => {
                Err(ArcError::ColdList(cold.root().primary()))
            }
            (Some(Subscript::Key(k)), FieldValue::Map(_)) => entry
                .map_entries
                .iter()
                .find(|e| &e.key == k)
                .map(|e| (e.kind, e.value_digest))
                .ok_or_else(|| ArcError::MissingMapKey { key: k.clone() }),
            (Some(Subscript::Index(_)), _) => Err(ArcError::NotRepeated {
                field_number: step.field_number,
            }),
            (Some(Subscript::Key(_)), _) => Err(ArcError::NotAMap {
                field_number: step.field_number,
            }),
            (Some(s @ (Subscript::Wildcard | Subscript::Range(_))), _) => {
                Err(ArcError::inexact(step.field_number, s))
            }
        }
    }
}

fn get_in_node<'a>(
    node: &'a ProtoNode,
    steps: &[PathStep],
) -> Result<Option<&'a FieldValue>, ArcError> {
    let (head, tail) = steps.split_first().ok_or(ArcError::EmptyPath)?;
    let Some(val) = node.fields.get(&head.field_number) else {
        return Ok(None);
    };
    let selected = match &head.subscript {
        None => val,
        Some(Subscript::Index(idx)) => match val {
            FieldValue::Repeated(items) => match items.get(*idx) {
                Some(item) => item,
                None => return Ok(None),
            },
            FieldValue::ColdRepeated(cold) => {
                return Err(ArcError::ColdList(cold.root().primary()));
            }
            FieldValue::Stub(_) => {
                return Err(ArcError::HiddenValue {
                    field_number: head.field_number,
                });
            }
            _ => {
                return Err(ArcError::NotRepeated {
                    field_number: head.field_number,
                });
            }
        },
        Some(Subscript::Key(k)) => match val {
            FieldValue::Map(entries) => match entries.get(k) {
                Some(v) => v,
                None => return Ok(None),
            },
            FieldValue::MerkleMap(mm) => match mm.get_checked(k)? {
                Some(v) => v,
                None => return Ok(None),
            },
            FieldValue::Stub(_) => {
                return Err(ArcError::HiddenValue {
                    field_number: head.field_number,
                });
            }
            _ => {
                return Err(ArcError::NotAMap {
                    field_number: head.field_number,
                });
            }
        },
        Some(s @ (Subscript::Wildcard | Subscript::Range(_))) => {
            return Err(ArcError::inexact(head.field_number, s));
        }
    };

    if tail.is_empty() {
        return Ok(Some(selected));
    }

    match selected {
        FieldValue::Message(NodeRef::Hot(child)) => get_in_node(child, tail),
        FieldValue::Message(NodeRef::Cold(cold)) => Err(ArcError::ColdNode(cold.primary())),
        FieldValue::Stub(_) => Err(ArcError::HiddenValue {
            field_number: head.field_number,
        }),
        _ => Err(ArcError::NotAMessage {
            field_number: head.field_number,
        }),
    }
}

// ── Batched COW fork draft ──────────────────────────────────────────────────

struct NodeDraft {
    original: Option<Arc<ProtoNode>>,
    kind: NodeKind,
    mode: RedactionMode,
    chunk_config: ChunkTreeConfig,
    map_scheme: protoarc_rule::MapScheme,
    fields: BTreeMap<u32, ValueDraft>,
    unknown: Vec<UnknownField>,
    dirty: bool,
}

enum ValueDraft {
    Ready(FieldValue),
    Message(Box<NodeDraft>),
    Repeated(Vec<ValueDraft>),
    Map(BTreeMap<MapKey, ValueDraft>),
    MerkleMap {
        base: Arc<crate::merkle_collection::MerkleMap>,
        overlay: BTreeMap<MapKey, Option<ValueDraft>>,
    },
}

impl ValueDraft {
    fn into_field_value(
        self,
        map_scheme: protoarc_rule::MapScheme,
        chunk_config: ChunkTreeConfig,
    ) -> Result<FieldValue, ArcError> {
        match self {
            Self::Ready(v) => Ok(v),
            Self::Message(draft) => Ok(FieldValue::Message(NodeRef::Hot(draft.finalize()?))),
            Self::Repeated(items) => {
                let mut out = Vec::with_capacity(items.len());
                for item in items {
                    out.push(item.into_field_value(map_scheme, chunk_config)?);
                }
                Ok(FieldValue::repeated(out))
            }
            Self::Map(entries) => {
                let mut collected = BTreeMap::new();
                for (k, v) in entries {
                    collected.insert(k, v.into_field_value(map_scheme, chunk_config)?);
                }
                if let protoarc_rule::MapScheme::Radix16V1 { threshold } = map_scheme
                    && collected.len() > threshold as usize
                    && let Ok(mm) =
                        crate::merkle_collection::MerkleMap::from_entries_with_chunk_config(
                            collected.clone(),
                            chunk_config,
                        )
                {
                    return Ok(FieldValue::MerkleMap(Arc::new(mm)));
                }
                Ok(FieldValue::map(collected))
            }
            Self::MerkleMap { base, overlay } => {
                let mut edits = Vec::with_capacity(overlay.len());
                for (k, v) in overlay {
                    let val = match v {
                        Some(vd) => Some(vd.into_field_value(map_scheme, chunk_config)?),
                        None => None,
                    };
                    edits.push((k, val));
                }
                let next = base.fork_batch(&edits)?;
                match map_scheme {
                    protoarc_rule::MapScheme::Inline => {
                        Ok(FieldValue::map(next.collect_entries_checked()?))
                    }
                    protoarc_rule::MapScheme::Radix16V1 { threshold }
                        if next.len() <= threshold as usize =>
                    {
                        Ok(FieldValue::map(next.collect_entries_checked()?))
                    }
                    _ => Ok(FieldValue::MerkleMap(Arc::new(next))),
                }
            }
        }
    }

    fn as_repeated_mut(&mut self, field_number: u32) -> Result<&mut Vec<ValueDraft>, ArcError> {
        if let Self::Ready(FieldValue::ColdRepeated(cold)) = self {
            return Err(ArcError::ColdList(cold.root().primary()));
        }
        if let Self::Ready(FieldValue::Repeated(items)) = self {
            let vec = items.iter().cloned().map(ValueDraft::Ready).collect();
            *self = Self::Repeated(vec);
        }
        match self {
            Self::Repeated(vec) => Ok(vec),
            _ => Err(ArcError::NotRepeated { field_number }),
        }
    }

    fn as_map_mut(
        &mut self,
        field_number: u32,
    ) -> Result<&mut BTreeMap<MapKey, ValueDraft>, ArcError> {
        if let Self::Ready(FieldValue::Map(entries)) = self {
            let map = entries
                .iter()
                .map(|(k, v)| (k.clone(), ValueDraft::Ready(v.clone())))
                .collect();
            *self = Self::Map(map);
        }
        match self {
            Self::Map(map) => Ok(map),
            _ => Err(ArcError::NotAMap { field_number }),
        }
    }

    fn as_message_mut(&mut self, field_number: u32) -> Result<&mut NodeDraft, ArcError> {
        match self {
            Self::Message(draft) => Ok(draft),
            Self::Ready(FieldValue::Message(NodeRef::Hot(c))) => {
                let draft = NodeDraft::from_existing(Arc::clone(c));
                *self = Self::Message(Box::new(draft));
                let Self::Message(d) = self else {
                    unreachable!()
                };
                Ok(d)
            }
            Self::Ready(FieldValue::Message(NodeRef::Cold(c))) => {
                Err(ArcError::ColdNode(c.primary()))
            }
            _ => Err(ArcError::NotAMessage { field_number }),
        }
    }
}

/// Refuse a value an arc of redaction `mode` cannot hold: a hot message of another mode, or
/// a stub `mode` cannot commit (under `NONE`, a stub of anything but a message or a large
/// `bytes`/`string` value). List elements and map values are checked as well.
pub(crate) fn check_value_mode(
    mode: RedactionMode,
    field_number: u32,
    value: &FieldValue,
) -> Result<(), ArcError> {
    match value {
        FieldValue::Message(NodeRef::Hot(child)) if child.mode != mode => {
            Err(ArcError::RedactionModeMismatch {
                expected: mode,
                found: child.mode,
            })
        }
        FieldValue::Stub(stub) => check_stub_mode(mode, field_number, stub),
        FieldValue::Repeated(items) => items
            .iter()
            .try_for_each(|item| check_value_mode(mode, field_number, item)),
        FieldValue::Map(entries) => entries
            .values()
            .try_for_each(|item| check_value_mode(mode, field_number, item)),
        _ => Ok(()),
    }
}

/// Refuse a stub `mode` cannot commit.
pub(crate) fn check_stub_mode(
    mode: RedactionMode,
    field_number: u32,
    stub: &Stub,
) -> Result<(), ArcError> {
    let allowed = match (mode, stub.kind()) {
        (RedactionMode::PlainHash, StubKind::Value(kind)) => kind != FieldKindTag::Stub,
        (RedactionMode::PlainHash, StubKind::Chunk) => true,
        (RedactionMode::None, StubKind::Value(kind)) => kind.is_digest_kind(),
        (RedactionMode::None, StubKind::Chunk) => false,
        (other, _) => {
            return Err(ArcError::UnsupportedInMode {
                mode: other,
                operation: "stubs",
            });
        }
    };
    if allowed {
        Ok(())
    } else {
        Err(ArcError::StubRefused {
            mode,
            field_number,
            kind: stub.kind(),
        })
    }
}

fn rewrite_value_for_map_scheme(
    val: &FieldValue,
    map_scheme: protoarc_rule::MapScheme,
    chunk_config: ChunkTreeConfig,
) -> Result<FieldValue, ArcError> {
    match val {
        FieldValue::Message(NodeRef::Hot(child)) => Ok(FieldValue::Message(NodeRef::Hot(
            Arc::new(child.with_map_scheme(map_scheme)?),
        ))),
        FieldValue::Repeated(items) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items.iter() {
                out.push(rewrite_value_for_map_scheme(
                    item,
                    map_scheme,
                    chunk_config,
                )?);
            }
            Ok(FieldValue::repeated(out))
        }
        FieldValue::Map(entries) => {
            let mut rewritten = BTreeMap::new();
            for (k, v) in entries.iter() {
                rewritten.insert(
                    k.clone(),
                    rewrite_value_for_map_scheme(v, map_scheme, chunk_config)?,
                );
            }
            if let protoarc_rule::MapScheme::Radix16V1 { threshold } = map_scheme
                && rewritten.len() > threshold as usize
            {
                let mm = crate::merkle_collection::MerkleMap::from_entries_with_chunk_config(
                    rewritten,
                    chunk_config,
                )?;
                return Ok(FieldValue::MerkleMap(Arc::new(mm)));
            }
            Ok(FieldValue::map(rewritten))
        }
        FieldValue::MerkleMap(mm) => {
            let entries = mm.collect_entries_checked()?;
            let mut rewritten = BTreeMap::new();
            for (k, v) in entries {
                rewritten.insert(
                    k,
                    rewrite_value_for_map_scheme(&v, map_scheme, chunk_config)?,
                );
            }
            if let protoarc_rule::MapScheme::Radix16V1 { threshold } = map_scheme
                && rewritten.len() > threshold as usize
            {
                let next = crate::merkle_collection::MerkleMap::from_entries_with_chunk_config(
                    rewritten,
                    chunk_config,
                )?;
                return Ok(FieldValue::MerkleMap(Arc::new(next)));
            }
            Ok(FieldValue::map(rewritten))
        }
        other => Ok(other.clone()),
    }
}

fn is_empty_collection(v: &FieldValue) -> bool {
    match v {
        FieldValue::Repeated(items) => items.is_empty(),
        FieldValue::Map(entries) => entries.is_empty(),
        FieldValue::MerkleMap(mm) => mm.is_empty(),
        _ => false,
    }
}

impl NodeDraft {
    fn from_existing(node: Arc<ProtoNode>) -> Self {
        let fields = node
            .fields
            .iter()
            .map(|(&k, v)| (k, ValueDraft::Ready(v.clone())))
            .collect();
        let kind = node.kind;
        let mode = node.mode;
        let chunk_config = node.chunk_config;
        let map_scheme = node.map_scheme;
        let unknown = node.unknown.clone();
        Self {
            original: Some(node),
            kind,
            mode,
            chunk_config,
            map_scheme,
            fields,
            unknown,
            dirty: false,
        }
    }

    fn empty_message(
        mode: RedactionMode,
        chunk_config: ChunkTreeConfig,
        map_scheme: protoarc_rule::MapScheme,
    ) -> Self {
        Self {
            original: None,
            kind: NodeKind::Message,
            mode,
            chunk_config,
            map_scheme,
            fields: BTreeMap::new(),
            unknown: Vec::new(),
            dirty: false,
        }
    }

    fn apply(&mut self, steps: &[PathStep], op: &EditOp) -> Result<(), ArcError> {
        let (head, tail) = steps.split_first().ok_or(ArcError::EmptyPath)?;

        if tail.is_empty() {
            if let EditOp::Set(v) = op {
                check_value_mode(self.mode, head.field_number, v)?;
            }
            match &head.subscript {
                None => match op {
                    EditOp::Set(v) => {
                        if is_empty_collection(v) {
                            if self.fields.remove(&head.field_number).is_some() {
                                self.dirty = true;
                            }
                        } else {
                            self.fields
                                .insert(head.field_number, ValueDraft::Ready(v.clone()));
                            self.dirty = true;
                        }
                    }
                    EditOp::Remove => {
                        if self.fields.remove(&head.field_number).is_some() {
                            self.dirty = true;
                        }
                    }
                },
                Some(Subscript::Index(idx)) => {
                    let Some(entry) = self.fields.get_mut(&head.field_number) else {
                        return Err(ArcError::NotRepeated {
                            field_number: head.field_number,
                        });
                    };
                    let vec = entry.as_repeated_mut(head.field_number)?;
                    if *idx >= vec.len() {
                        return Err(ArcError::IndexOutOfBounds {
                            index: *idx,
                            len: vec.len(),
                        });
                    }
                    match op {
                        EditOp::Set(v) => {
                            vec[*idx] = ValueDraft::Ready(v.clone());
                            self.dirty = true;
                        }
                        EditOp::Remove => {
                            vec.remove(*idx);
                            if vec.is_empty() {
                                self.fields.remove(&head.field_number);
                            }
                            self.dirty = true;
                        }
                    }
                }
                Some(Subscript::Key(k)) => {
                    if matches!(op, EditOp::Remove) {
                        let Some(entry) = self.fields.get_mut(&head.field_number) else {
                            return Ok(());
                        };
                        if let ValueDraft::Ready(FieldValue::MerkleMap(mm)) = entry {
                            *entry = ValueDraft::MerkleMap {
                                base: Arc::clone(mm),
                                overlay: BTreeMap::new(),
                            };
                        }
                        if let ValueDraft::MerkleMap { base, overlay } = entry {
                            let existed = match overlay.get(k) {
                                Some(Some(_)) => true,
                                Some(None) => false,
                                None => base.get_checked(k)?.is_some(),
                            };
                            if existed {
                                overlay.insert(k.clone(), None);
                                self.dirty = true;
                            }
                        } else {
                            let map = entry.as_map_mut(head.field_number)?;
                            if map.remove(k).is_some() {
                                if map.is_empty() {
                                    self.fields.remove(&head.field_number);
                                }
                                self.dirty = true;
                            }
                        }
                    } else if let EditOp::Set(v) = op {
                        let entry = self
                            .fields
                            .entry(head.field_number)
                            .or_insert_with(|| ValueDraft::Map(BTreeMap::new()));
                        if let ValueDraft::Ready(FieldValue::MerkleMap(mm)) = entry {
                            *entry = ValueDraft::MerkleMap {
                                base: Arc::clone(mm),
                                overlay: BTreeMap::new(),
                            };
                        }
                        if let ValueDraft::MerkleMap { overlay, .. } = entry {
                            overlay.insert(k.clone(), Some(ValueDraft::Ready(v.clone())));
                            self.dirty = true;
                        } else {
                            let map = entry.as_map_mut(head.field_number)?;
                            map.insert(k.clone(), ValueDraft::Ready(v.clone()));
                            self.dirty = true;
                        }
                    }
                }
                Some(s @ (Subscript::Wildcard | Subscript::Range(_))) => {
                    return Err(ArcError::inexact(head.field_number, s));
                }
            }
            return Ok(());
        }

        // Descend through a nested message (possibly inside a repeated/map element).
        match &head.subscript {
            None => match self.fields.entry(head.field_number) {
                std::collections::btree_map::Entry::Vacant(vacant) => {
                    if matches!(op, EditOp::Remove) {
                        return Ok(());
                    }
                    let mut child =
                        NodeDraft::empty_message(self.mode, self.chunk_config, self.map_scheme);
                    child.apply(tail, op)?;
                    if child.dirty {
                        vacant.insert(ValueDraft::Message(Box::new(child)));
                        self.dirty = true;
                    }
                }
                std::collections::btree_map::Entry::Occupied(mut occupied) => {
                    let child = occupied.get_mut().as_message_mut(head.field_number)?;
                    child.apply(tail, op)?;
                    if child.dirty {
                        self.dirty = true;
                    }
                }
            },
            Some(Subscript::Index(idx)) => {
                let Some(entry) = self.fields.get_mut(&head.field_number) else {
                    return Err(ArcError::NotRepeated {
                        field_number: head.field_number,
                    });
                };
                let vec = entry.as_repeated_mut(head.field_number)?;
                let len = vec.len();
                let item = vec
                    .get_mut(*idx)
                    .ok_or(ArcError::IndexOutOfBounds { index: *idx, len })?;
                let child = item.as_message_mut(head.field_number)?;
                child.apply(tail, op)?;
                if child.dirty {
                    self.dirty = true;
                }
            }
            Some(Subscript::Key(k)) => {
                let Some(entry) = self.fields.get_mut(&head.field_number) else {
                    if matches!(op, EditOp::Remove) {
                        return Ok(());
                    }
                    return Err(ArcError::NotAMap {
                        field_number: head.field_number,
                    });
                };
                if let ValueDraft::Ready(FieldValue::MerkleMap(mm)) = entry {
                    *entry = ValueDraft::MerkleMap {
                        base: Arc::clone(mm),
                        overlay: BTreeMap::new(),
                    };
                }
                if let ValueDraft::MerkleMap { base, overlay } = entry {
                    if !overlay.contains_key(k) {
                        if let Some(existing) = base.get_checked(k)? {
                            overlay.insert(k.clone(), Some(ValueDraft::Ready(existing.clone())));
                        } else {
                            if matches!(op, EditOp::Remove) {
                                return Ok(());
                            }
                            return Err(ArcError::MissingMapKey { key: k.clone() });
                        }
                    }
                    let Some(Some(item)) = overlay.get_mut(k) else {
                        if matches!(op, EditOp::Remove) {
                            return Ok(());
                        }
                        return Err(ArcError::MissingMapKey { key: k.clone() });
                    };
                    let child = item.as_message_mut(head.field_number)?;
                    child.apply(tail, op)?;
                    if child.dirty {
                        self.dirty = true;
                    }
                } else {
                    let map = entry.as_map_mut(head.field_number)?;
                    let Some(item) = map.get_mut(k) else {
                        if matches!(op, EditOp::Remove) {
                            return Ok(());
                        }
                        return Err(ArcError::MissingMapKey { key: k.clone() });
                    };
                    let child = item.as_message_mut(head.field_number)?;
                    child.apply(tail, op)?;
                    if child.dirty {
                        self.dirty = true;
                    }
                }
            }
            Some(s @ (Subscript::Wildcard | Subscript::Range(_))) => {
                return Err(ArcError::inexact(head.field_number, s));
            }
        }
        Ok(())
    }

    fn finalize(self) -> Result<Arc<ProtoNode>, ArcError> {
        if !self.dirty
            && let Some(orig) = self.original
        {
            return Ok(orig);
        }
        let map_scheme = self.map_scheme;
        let chunk_config = self.chunk_config;
        let mut fields = BTreeMap::new();
        for (k, v) in self.fields {
            let was_merkle_map = matches!(v, ValueDraft::MerkleMap { .. });
            let fv = v.into_field_value(map_scheme, chunk_config)?;
            if !(was_merkle_map && is_empty_collection(&fv)) {
                fields.insert(k, fv);
            }
        }
        let node = match self.original {
            Some(orig) => ProtoNode::new_reusing_cache(
                self.kind,
                self.chunk_config,
                fields,
                self.unknown,
                &orig,
            ),
            None => ProtoNode {
                kind: self.kind,
                mode: self.mode,
                chunk_config: self.chunk_config,
                map_scheme: self.map_scheme,
                fields,
                unknown: self.unknown,
                cache: NodeHashCache::default(),
            },
        };
        Ok(Arc::new(node))
    }
}

pub(crate) fn hydrate_map_key_structure(
    node: &Arc<ProtoNode>,
    steps: &[PathStep],
    for_remove: bool,
    alg: &dyn HasherAlg,
    store: &(impl BlockStore + ?Sized),
    opts: &DecodeOptions,
    chunk_config: ChunkTreeConfig,
) -> Result<Arc<ProtoNode>, ArcError> {
    let (head, tail) = steps.split_first().ok_or(ArcError::EmptyPath)?;
    let Some(val) = node.fields.get(&head.field_number) else {
        return Ok(Arc::clone(node));
    };

    let mut fields = node.fields.clone();
    if tail.is_empty() {
        if let (Some(Subscript::Key(k)), FieldValue::MerkleMap(mm)) = (&head.subscript, val) {
            let hydrated_mm = if for_remove {
                mm.hydrate_remove_path(k, alg, store, opts)?
            } else {
                mm.hydrate_key_path(k, alg, store, opts)?
            };
            fields.insert(
                head.field_number,
                FieldValue::MerkleMap(Arc::new(hydrated_mm)),
            );
            return Ok(rebuilt_after_hydration(
                node,
                fields,
                Vec::new(),
                alg,
                chunk_config,
            ));
        }
        return Ok(Arc::clone(node));
    }

    match (&head.subscript, val) {
        (None, FieldValue::Message(NodeRef::Hot(child))) => {
            let updated =
                hydrate_map_key_structure(child, tail, for_remove, alg, store, opts, chunk_config)?;
            fields.insert(
                head.field_number,
                FieldValue::Message(NodeRef::Hot(updated)),
            );
        }
        (Some(Subscript::Index(idx)), FieldValue::Repeated(items)) => {
            if let Some(FieldValue::Message(NodeRef::Hot(child))) = items.get(*idx) {
                let updated = hydrate_map_key_structure(
                    child,
                    tail,
                    for_remove,
                    alg,
                    store,
                    opts,
                    chunk_config,
                )?;
                let mut vec = items.to_vec();
                vec[*idx] = FieldValue::Message(NodeRef::Hot(updated));
                fields.insert(head.field_number, FieldValue::repeated(vec));
            }
        }
        (Some(Subscript::Key(k)), FieldValue::Map(entries)) => {
            if let Some(FieldValue::Message(NodeRef::Hot(child))) = entries.get(k) {
                let updated = hydrate_map_key_structure(
                    child,
                    tail,
                    for_remove,
                    alg,
                    store,
                    opts,
                    chunk_config,
                )?;
                let mut map = entries.as_ref().clone();
                map.insert(k.clone(), FieldValue::Message(NodeRef::Hot(updated)));
                fields.insert(head.field_number, FieldValue::map(map));
            }
        }
        (Some(Subscript::Key(k)), FieldValue::MerkleMap(mm)) => {
            if let Some(FieldValue::Message(NodeRef::Hot(child))) = mm.get_checked(k)? {
                let updated = hydrate_map_key_structure(
                    child,
                    tail,
                    for_remove,
                    alg,
                    store,
                    opts,
                    chunk_config,
                )?;
                let updated_mm =
                    mm.insert(k.clone(), FieldValue::Message(NodeRef::Hot(updated)))?;
                fields.insert(
                    head.field_number,
                    FieldValue::MerkleMap(Arc::new(updated_mm)),
                );
            }
        }
        _ => return Ok(Arc::clone(node)),
    }

    Ok(rebuilt_after_hydration(
        node,
        fields,
        Vec::new(),
        alg,
        chunk_config,
    ))
}

fn split_terminal_byte_range_path(
    path: &FieldPath,
) -> Result<(FieldPath, Option<protoarc_rule::ByteRange>, u32), ArcError> {
    let steps = path.steps();
    if steps.is_empty() {
        return Err(ArcError::EmptyPath);
    }
    if let Some((field_number, kind)) = path.first_inexact() {
        return Err(ArcError::InexactSubscript { field_number, kind });
    }
    for step in &steps[..steps.len() - 1] {
        if step.byte_range.is_some() {
            return Err(ArcError::ByteRangeNotSupported {
                field_number: step.field_number,
            });
        }
    }
    let last = steps.last().expect("non-empty steps");
    Ok((
        path.without_byte_range(),
        last.byte_range,
        last.field_number,
    ))
}

/// Hydrate ONLY the ancestor routing spine (cold messages, cold repeated list structure, and
/// `Radix16V1` `MerkleMap` key/remove paths) down to `steps`, leaving the terminal leaf value
/// (such as `ColdBytes`, `ColdString`, or a replaced/removed `Cold` message) dehydrated.
pub(crate) fn hydrate_spine_to_target(
    node: &Arc<ProtoNode>,
    steps: &[PathStep],
    for_remove: bool,
    alg: &dyn HasherAlg,
    store: &(impl BlockStore + ?Sized),
    opts: &DecodeOptions,
    chunk_config: ChunkTreeConfig,
) -> Result<Arc<ProtoNode>, ArcError> {
    let (head, tail) = steps.split_first().ok_or(ArcError::EmptyPath)?;
    let Some(val) = node.fields.get(&head.field_number) else {
        return Ok(Arc::clone(node));
    };

    if tail.is_empty() {
        let mut fields = node.fields.clone();
        let mut hydrated_levels = Vec::new();
        match (&head.subscript, val) {
            (None, _) => return Ok(Arc::clone(node)),
            (Some(Subscript::Index(_)), FieldValue::ColdRepeated(cold)) => {
                let (items, levels) = hydrate_list(cold, alg, store, opts, node.mode)?;
                hydrated_levels.push((head.field_number, levels));
                fields.insert(head.field_number, FieldValue::Repeated(items));
                return Ok(rebuilt_after_hydration(
                    node,
                    fields,
                    hydrated_levels,
                    alg,
                    chunk_config,
                ));
            }
            (Some(Subscript::Key(k)), FieldValue::MerkleMap(mm)) => {
                let hydrated_mm = if for_remove {
                    mm.hydrate_remove_path(k, alg, store, opts)?
                } else {
                    mm.hydrate_key_path(k, alg, store, opts)?
                };
                fields.insert(
                    head.field_number,
                    FieldValue::MerkleMap(Arc::new(hydrated_mm)),
                );
                return Ok(rebuilt_after_hydration(
                    node,
                    fields,
                    hydrated_levels,
                    alg,
                    chunk_config,
                ));
            }
            (Some(s @ (Subscript::Wildcard | Subscript::Range(_))), _) => {
                return Err(ArcError::inexact(head.field_number, s));
            }
            _ => return Ok(Arc::clone(node)),
        }
    }

    let alg_id = alg.algorithm_id();
    let hydrate_child_msg = |item: &FieldValue| -> Result<Option<Arc<ProtoNode>>, ArcError> {
        match item {
            FieldValue::Message(NodeRef::Hot(child)) => Ok(Some(hydrate_spine_to_target(
                child,
                tail,
                for_remove,
                alg,
                store,
                opts,
                chunk_config,
            )?)),
            FieldValue::Message(NodeRef::Cold(cold)) => {
                let target = cold
                    .get(alg_id)
                    .ok_or(ArcError::MissingAlgorithmHash { algorithm: alg_id })?;
                let loaded =
                    load_arc_node_cached(target, alg, store, opts, chunk_config, node.mode, None)?;
                Ok(Some(hydrate_spine_to_target(
                    &loaded,
                    tail,
                    for_remove,
                    alg,
                    store,
                    opts,
                    chunk_config,
                )?))
            }
            _ => Ok(None),
        }
    };

    let mut fields = node.fields.clone();
    let mut hydrated_levels = Vec::new();
    match &head.subscript {
        None => {
            if let Some(updated) = hydrate_child_msg(val)? {
                fields.insert(
                    head.field_number,
                    FieldValue::Message(NodeRef::Hot(updated)),
                );
            } else {
                return Ok(Arc::clone(node));
            }
        }
        Some(Subscript::Index(idx)) => {
            let hydrated_list;
            let items = match val {
                FieldValue::Repeated(items) => items,
                FieldValue::ColdRepeated(cold) => {
                    let (items, levels) = hydrate_list(cold, alg, store, opts, node.mode)?;
                    hydrated_levels.push((head.field_number, levels));
                    hydrated_list = items;
                    &hydrated_list
                }
                _ => return Ok(Arc::clone(node)),
            };
            let mut vec = items.to_vec();
            if let Some(item) = vec.get(*idx)
                && let Some(updated) = hydrate_child_msg(item)?
            {
                vec[*idx] = FieldValue::Message(NodeRef::Hot(updated));
            }
            fields.insert(head.field_number, FieldValue::repeated(vec));
        }
        Some(Subscript::Key(k)) => match val {
            FieldValue::Map(entries) => {
                if let Some(item) = entries.get(k)
                    && let Some(updated) = hydrate_child_msg(item)?
                {
                    let mut map = entries.as_ref().clone();
                    map.insert(k.clone(), FieldValue::Message(NodeRef::Hot(updated)));
                    fields.insert(head.field_number, FieldValue::map(map));
                } else {
                    return Ok(Arc::clone(node));
                }
            }
            FieldValue::MerkleMap(mm) => {
                let hydrated_mm = mm.hydrate_key_path(k, alg, store, opts)?;
                let final_mm = if let Some(item) = hydrated_mm.get_checked(k)?
                    && let Some(updated) = hydrate_child_msg(item)?
                {
                    hydrated_mm.insert(k.clone(), FieldValue::Message(NodeRef::Hot(updated)))?
                } else {
                    hydrated_mm
                };
                fields.insert(head.field_number, FieldValue::MerkleMap(Arc::new(final_mm)));
            }
            _ => return Ok(Arc::clone(node)),
        },
        Some(s @ (Subscript::Wildcard | Subscript::Range(_))) => {
            return Err(ArcError::inexact(head.field_number, s));
        }
    }

    Ok(rebuilt_after_hydration(
        node,
        fields,
        hydrated_levels,
        alg,
        chunk_config,
    ))
}

fn hydrate_node_path(
    node: &Arc<ProtoNode>,
    steps: &[PathStep],
    alg: &dyn HasherAlg,
    store: &(impl BlockStore + ?Sized),
    opts: &DecodeOptions,
    chunk_config: ChunkTreeConfig,
) -> Result<Arc<ProtoNode>, ArcError> {
    hydrate_node_path_with_cache(node, steps, alg, store, opts, chunk_config, None)
}

pub(crate) fn hydrate_node_path_with_cache(
    node: &Arc<ProtoNode>,
    steps: &[PathStep],
    alg: &dyn HasherAlg,
    store: &(impl BlockStore + ?Sized),
    opts: &DecodeOptions,
    chunk_config: ChunkTreeConfig,
    node_cache: Option<&crate::cache::NodeCache>,
) -> Result<Arc<ProtoNode>, ArcError> {
    let (head, tail) = steps.split_first().ok_or(ArcError::EmptyPath)?;
    let Some(val) = node.fields.get(&head.field_number) else {
        return Ok(Arc::clone(node));
    };

    let mut fields = node.fields.clone();
    let mut hydrated_levels = Vec::new();
    match &head.subscript {
        None => {
            let (hydrated, levels) = hydrate_value(
                val,
                head.field_number,
                tail,
                alg,
                store,
                opts,
                chunk_config,
                node.mode,
                node_cache,
            )?;
            if let Some(levels) = levels {
                hydrated_levels.push((head.field_number, levels));
            }
            fields.insert(head.field_number, hydrated);
        }
        Some(Subscript::Index(idx)) => {
            let hydrated_list;
            let items = match val {
                FieldValue::Repeated(items) => items,
                FieldValue::ColdRepeated(cold) => {
                    let (items, levels) = hydrate_list(cold, alg, store, opts, node.mode)?;
                    hydrated_levels.push((head.field_number, levels));
                    hydrated_list = items;
                    &hydrated_list
                }
                _ => {
                    return Err(ArcError::NotRepeated {
                        field_number: head.field_number,
                    });
                }
            };
            let Some(item) = items.get(*idx) else {
                fields.insert(head.field_number, FieldValue::Repeated(Arc::clone(items)));
                return Ok(rebuilt_after_hydration(
                    node,
                    fields,
                    hydrated_levels,
                    alg,
                    chunk_config,
                ));
            };
            let (hydrated_item, _) = hydrate_value(
                item,
                head.field_number,
                tail,
                alg,
                store,
                opts,
                chunk_config,
                node.mode,
                node_cache,
            )?;
            let mut vec = items.to_vec();
            vec[*idx] = hydrated_item;
            fields.insert(head.field_number, FieldValue::repeated(vec));
        }
        Some(Subscript::Key(k)) => match val {
            FieldValue::Map(entries) => {
                let Some(item) = entries.get(k) else {
                    return Ok(Arc::clone(node));
                };
                let (hydrated_item, _) = hydrate_value(
                    item,
                    head.field_number,
                    tail,
                    alg,
                    store,
                    opts,
                    chunk_config,
                    node.mode,
                    node_cache,
                )?;
                let mut map = entries.as_ref().clone();
                map.insert(k.clone(), hydrated_item);
                fields.insert(head.field_number, FieldValue::map(map));
            }
            FieldValue::MerkleMap(mm) => {
                let hydrated_mm = mm.hydrate_key_path(k, alg, store, opts)?;
                let final_mm = if let Some(item) = hydrated_mm.get_checked(k)? {
                    let needs_value_hydrate = !tail.is_empty()
                        || matches!(
                            item,
                            FieldValue::Message(NodeRef::Cold(_))
                                | FieldValue::ColdBytes(_)
                                | FieldValue::ColdString(_)
                                | FieldValue::ColdRepeated(_)
                        );
                    if needs_value_hydrate {
                        let (hydrated_item, _) = hydrate_value(
                            item,
                            head.field_number,
                            tail,
                            alg,
                            store,
                            opts,
                            chunk_config,
                            node.mode,
                            node_cache,
                        )?;
                        hydrated_mm.insert(k.clone(), hydrated_item)?
                    } else {
                        hydrated_mm
                    }
                } else {
                    hydrated_mm
                };
                fields.insert(head.field_number, FieldValue::MerkleMap(Arc::new(final_mm)));
            }
            _ => {
                return Err(ArcError::NotAMap {
                    field_number: head.field_number,
                });
            }
        },
        Some(s @ (Subscript::Wildcard | Subscript::Range(_))) => {
            return Err(ArcError::inexact(head.field_number, s));
        }
    }

    Ok(rebuilt_after_hydration(
        node,
        fields,
        hydrated_levels,
        alg,
        chunk_config,
    ))
}

/// `node` with hydrated `fields`, keeping its verified hash and any list digests read while
/// hydrating.
fn rebuilt_after_hydration(
    node: &Arc<ProtoNode>,
    fields: BTreeMap<u32, FieldValue>,
    hydrated_levels: Vec<(u32, Arc<CollectionLevels>)>,
    alg: &dyn HasherAlg,
    chunk_config: ChunkTreeConfig,
) -> Arc<ProtoNode> {
    // Hydrating Cold(h) -> Hot(node with hash h) preserves the parent's verified TreeHash for `alg`
    // when `chunk_config` matches `node.chunk_config`.
    let alg_id = alg.algorithm_id();
    let rebuilt = if node.chunk_config == chunk_config
        && let Some(&cached) = node.cached_hashes().get(&alg_id)
    {
        ProtoNode::from_parts_unchecked(
            node.kind,
            node.mode,
            chunk_config,
            node.map_scheme,
            cached,
            fields,
            node.unknown.clone(),
            node.cached_leaf_digests_for(alg_id),
        )
    } else {
        ProtoNode::new_reusing_cache(node.kind, chunk_config, fields, node.unknown.clone(), node)
    };
    for (field_number, levels) in hydrated_levels {
        rebuilt.seed_list_levels(field_number, levels);
    }
    Arc::new(rebuilt)
}

/// Whether two runs of chunk elements encode to the same bytes. Derived `PartialEq` treats
/// `+0.0` and `-0.0` as equal, but the format commits to a float's exact bits, so floats are
/// compared by bits here.
fn same_chunk_encoding(a: &[FieldValue], b: &[FieldValue]) -> bool {
    a.len() == b.len()
        && a.iter().zip(b).all(|pair| match pair {
            (FieldValue::Scalar(Scalar::Float(x)), FieldValue::Scalar(Scalar::Float(y))) => {
                x.to_bits() == y.to_bits()
            }
            (FieldValue::Scalar(Scalar::Double(x)), FieldValue::Scalar(Scalar::Double(y))) => {
                x.to_bits() == y.to_bits()
            }
            (x, y) => x == y,
        })
}

/// Load a cold list collection's elements from `store`, verified under `alg`.
fn hydrate_list(
    cold: &ColdCollection,
    alg: &dyn HasherAlg,
    store: &(impl BlockStore + ?Sized),
    opts: &DecodeOptions,
    mode: RedactionMode,
) -> Result<(Arc<[FieldValue]>, Arc<CollectionLevels>), ArcError> {
    let (items, levels) = hydrate_list_from_store(cold, alg, store, opts, mode)?;
    Ok((Arc::from(items), Arc::new(levels)))
}

#[allow(clippy::too_many_arguments)]
fn hydrate_value(
    val: &FieldValue,
    field_number: u32,
    tail: &[PathStep],
    alg: &dyn HasherAlg,
    store: &(impl BlockStore + ?Sized),
    opts: &DecodeOptions,
    chunk_config: ChunkTreeConfig,
    mode: RedactionMode,
    node_cache: Option<&crate::cache::NodeCache>,
) -> Result<(FieldValue, Option<Arc<CollectionLevels>>), ArcError> {
    let alg_id = alg.algorithm_id();
    match val {
        FieldValue::Message(NodeRef::Cold(cold)) => {
            let target = cold
                .get(alg_id)
                .ok_or(ArcError::MissingAlgorithmHash { algorithm: alg_id })?;
            let loaded =
                load_arc_node_cached(target, alg, store, opts, chunk_config, mode, node_cache)?;
            let child = if tail.is_empty() {
                loaded
            } else {
                hydrate_node_path_with_cache(
                    &loaded,
                    tail,
                    alg,
                    store,
                    opts,
                    chunk_config,
                    node_cache,
                )?
            };
            Ok((FieldValue::Message(NodeRef::Hot(child)), None))
        }
        FieldValue::Message(NodeRef::Hot(child)) => {
            let updated = if tail.is_empty() {
                Arc::clone(child)
            } else {
                hydrate_node_path_with_cache(
                    child,
                    tail,
                    alg,
                    store,
                    opts,
                    chunk_config,
                    node_cache,
                )?
            };
            Ok((FieldValue::Message(NodeRef::Hot(updated)), None))
        }
        FieldValue::ColdBytes(cold) => {
            if !tail.is_empty() {
                return Err(ArcError::NotAMessage { field_number });
            }
            let target = cold
                .get(alg_id)
                .ok_or(ArcError::MissingAlgorithmHash { algorithm: alg_id })?;
            let bytes = hydrate_bytes_from_store(target, alg, store, opts)?;
            Ok((FieldValue::Bytes(bytes), None))
        }
        FieldValue::ColdString(cold) => {
            if !tail.is_empty() {
                return Err(ArcError::NotAMessage { field_number });
            }
            let target = cold
                .get(alg_id)
                .ok_or(ArcError::MissingAlgorithmHash { algorithm: alg_id })?;
            let s = hydrate_string_from_store(target, alg, store, opts)?;
            Ok((FieldValue::String(s), None))
        }
        FieldValue::ColdRepeated(cold) => {
            if !tail.is_empty() {
                return Err(ArcError::NotAMessage { field_number });
            }
            let (items, levels) = hydrate_list(cold, alg, store, opts, mode)?;
            Ok((FieldValue::Repeated(items), Some(levels)))
        }
        FieldValue::MerkleMap(mm) => {
            if !tail.is_empty() {
                return Err(ArcError::NotAMessage { field_number });
            }
            let hydrated = mm.hydrate_all(alg, store, opts)?;
            Ok((FieldValue::MerkleMap(Arc::new(hydrated)), None))
        }
        other => {
            if tail.is_empty() {
                Ok((other.clone(), None))
            } else {
                Err(ArcError::NotAMessage { field_number })
            }
        }
    }
}

impl crate::traits::ProtoTree for ProtoArc {
    type Error = ArcError;

    fn get(&self, path: &FieldPath) -> Result<Option<crate::traits::ValueView<'_>>, ArcError> {
        Ok(ProtoArc::get(self, path)?.map(crate::traits::ValueView::from_field_value))
    }

    fn fork(&self, diff: &FieldDiff) -> Result<Self, ArcError> {
        ProtoArc::fork(self, diff)
    }
}

impl crate::observer::ObservableTree for ProtoArc {
    #[inline]
    fn get_observed(
        &self,
        path: &FieldPath,
        observer: &(impl crate::observer::ProtoArcObserver + ?Sized),
    ) -> Result<Option<crate::traits::ValueView<'_>>, ArcError> {
        Ok(ProtoArc::get_observed(self, path, observer)?
            .map(crate::traits::ValueView::from_field_value))
    }

    #[inline]
    fn fork_observed(
        &self,
        diff: &FieldDiff,
        observer: &(impl crate::observer::ProtoArcObserver + ?Sized),
    ) -> Result<Self, ArcError> {
        ProtoArc::fork_observed(self, diff, observer)
    }
}

impl crate::traits::RootedTree for ProtoArc {
    type Error = ArcError;

    fn root_hash(&self, alg: &dyn HasherAlg) -> Result<TreeHash, ArcError> {
        ProtoArc::root_hash(self, alg)
    }
}

impl crate::traits::ProvableTree for ProtoArc {
    fn prove_with(
        &self,
        path: &FieldPath,
        alg: &dyn HasherAlg,
    ) -> Result<FieldProof<TreeHash>, ArcError> {
        ProtoArc::prove_with(self, path, alg)
    }

    fn prove_map_absence(
        &self,
        path_to_map: &FieldPath,
        target_key: &MapKey,
        alg: &dyn HasherAlg,
    ) -> Result<protoarc_rule::MapFieldAbsenceProof<TreeHash>, ArcError> {
        ProtoArc::prove_map_absence(self, path_to_map, target_key, alg)
    }

    fn witness_update(
        &self,
        path: &FieldPath,
        op: &EditOp,
        alg: &dyn HasherAlg,
    ) -> Result<UpdateWitness<TreeHash>, ArcError> {
        ProtoArc::witness_update(self, path, op, alg)
    }

    fn witness_batch(
        &self,
        diff: &FieldDiff,
        alg: &dyn HasherAlg,
    ) -> Result<WitnessNode<TreeHash>, ArcError> {
        ProtoArc::witness_batch(self, diff, alg)
    }
}

impl crate::traits::ColdTree for ProtoArc {
    fn dehydrate_with(
        &self,
        algs: &[&dyn HasherAlg],
        store: &(impl BlockStore + ?Sized),
    ) -> Result<BTreeMap<AlgorithmId, TreeHash>, ArcError> {
        ProtoArc::dehydrate_with(self, algs, store)
    }

    fn from_cold_with_alg_and_config(
        root: TreeHash,
        alg: &dyn HasherAlg,
        store: &(impl BlockStore + ?Sized),
        opts: &DecodeOptions,
        chunk_config: ChunkTreeConfig,
        mode: RedactionMode,
    ) -> Result<Self, ArcError> {
        ProtoArc::from_cold_with_alg_and_config(root, alg, store, opts, chunk_config, mode)
    }

    fn hydrate_path_with_alg_and_config(
        &self,
        path: &FieldPath,
        alg: &dyn HasherAlg,
        store: &(impl BlockStore + ?Sized),
        opts: &DecodeOptions,
        chunk_config: ChunkTreeConfig,
    ) -> Result<Self, ArcError> {
        ProtoArc::hydrate_path_with_alg_and_config(self, path, alg, store, opts, chunk_config)
    }
}
