// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};

use bytes::Bytes;

use protoarc_rule::{
    AlgorithmId, BlockKind, ByteSink, COLLECTION_THRESHOLD, ChunkTreeConfig, CollectionLevels,
    CollectionShape, DecodedNode, DecodedValue, HasherAlg, LeafKind, MapScheme, NodeKind,
    RedactionMode, RuleError, Sha256Alg, TreeHash, VecSink, decode_hidden_chunk_body,
    decode_list_chunk_body, decode_list_node_body, decode_list_root_body,
    decode_node_block as rule_decode_node_block,
    decode_node_block_for_profile as rule_decode_node_block_for_profile, encode_hidden_chunk_block,
    encode_list_chunk_dyn, encode_list_node_block, encode_list_root_block, hash_list_chunk_body,
    hash_node_block_body, hidden_chunk_key, varint, verify_stored_block,
};

use crate::digest::provisional_chunk_config;
use crate::node::{ArcError, ColdRef, NodeRef, ProtoNode, ProtoRepeatedView, whole_chunk_stub};
use crate::value::{ColdCollection, FieldValue, Stub, StubKind};

pub use protoarc_rule::DEFAULT_MAX_DECODE_DEPTH;

/// Boxed error returned by fallible [`BlockStore`] implementations.
pub type StoreError = Box<dyn std::error::Error + Send + Sync>;

/// Default shard count for [`ShardedBlockStore::in_memory_default`] and [`crate::SharedBlockPool::new`].
pub const DEFAULT_SHARD_COUNT: usize = 64;

/// Fallible, object-safe content-addressed block storage for dehydrated `ProtoNode`s and chunk trees.
///
/// Uses [`bytes::Bytes`] for O(1) ref-counted cloning and zero-copy ownership of mmap slabs,
/// LSM guards (`FjallBlockGuard`), and network buffers via `Bytes::from_owner`.
pub trait BlockStore {
    /// Retrieve the encoded block bytes for `hash`, or `Ok(None)` if absent.
    fn get(&self, hash: &TreeHash) -> Result<Option<Bytes>, StoreError>;

    /// Persist encoded block bytes under `hash`.
    fn put(&self, hash: TreeHash, bytes: Bytes) -> Result<(), StoreError>;

    /// Return `Ok(true)` if `hash` is already present in this store.
    fn contains(&self, hash: &TreeHash) -> Result<bool, StoreError> {
        Ok(self.get(hash)?.is_some())
    }

    /// Retrieve multiple blocks in one batch (overridable for KV/Spanner/RPC scatter-gather).
    fn get_many(&self, hashes: &[TreeHash]) -> Result<Vec<Option<Bytes>>, StoreError> {
        hashes.iter().map(|h| self.get(h)).collect()
    }

    /// Persist multiple blocks in one batch (overridable for atomic KV/Spanner mutations).
    fn put_many(&self, blocks: &[(TreeHash, Bytes)]) -> Result<(), StoreError> {
        for (h, b) in blocks {
            self.put(*h, b.clone())?;
        }
        Ok(())
    }

    /// Check existence of multiple blocks in one batch.
    fn contains_many(&self, hashes: &[TreeHash]) -> Result<Vec<bool>, StoreError> {
        hashes.iter().map(|h| self.contains(h)).collect()
    }
}

#[derive(Clone, Debug)]
pub(crate) struct MemBlockEntry {
    pub(crate) bytes: Bytes,
    pub(crate) edges: Vec<TreeHash>,
}

/// Thread-safe in-memory `BlockStore` backed by `RwLock<HashMap<TreeHash, Bytes>>` with optional
/// explicit child edge tracking, buffer interning, and retention sweeps.
#[derive(Debug, Default)]
pub struct MemStore {
    blocks: RwLock<HashMap<TreeHash, MemBlockEntry>>,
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

    /// Total payload bytes stored across all unique entries in this shard.
    pub fn total_bytes(&self) -> u64 {
        self.blocks
            .read()
            .expect("MemStore lock poisoned")
            .values()
            .map(|e| e.bytes.len() as u64)
            .sum()
    }

    /// Insert `(hash, bytes, edges)` if absent, or return the existing interned `Bytes` (merging
    /// any new explicit `edges`). Returns `(interned_bytes, was_dedup_hit)`.
    pub fn intern_block(
        &self,
        hash: TreeHash,
        bytes: Bytes,
        edges: &[TreeHash],
    ) -> Result<(Bytes, bool), StoreError> {
        if edges.is_empty()
            && let Some(existing) = self
                .blocks
                .read()
                .map_err(|_| "MemStore lock poisoned")?
                .get(&hash)
                .map(|e| e.bytes.clone())
        {
            return Ok((existing, true));
        }
        let mut guard = self.blocks.write().map_err(|_| "MemStore lock poisoned")?;
        match guard.entry(hash) {
            std::collections::hash_map::Entry::Occupied(mut occ) => {
                if !edges.is_empty() {
                    for &c in edges {
                        if !occ.get().edges.contains(&c) {
                            occ.get_mut().edges.push(c);
                        }
                    }
                }
                Ok((occ.get().bytes.clone(), true))
            }
            std::collections::hash_map::Entry::Vacant(vac) => {
                let out = bytes.clone();
                vac.insert(MemBlockEntry {
                    bytes,
                    edges: edges.to_vec(),
                });
                Ok((out, false))
            }
        }
    }

    pub(crate) fn get_entry(&self, hash: &TreeHash) -> Result<Option<MemBlockEntry>, StoreError> {
        let guard = self.blocks.read().map_err(|_| "MemStore lock poisoned")?;
        Ok(guard.get(hash).cloned())
    }

    /// Retain only entries for which `keep(hash)` returns `true`, returning
    /// `(retained_blocks, reclaimed_blocks, reclaimed_bytes)`.
    pub fn retain_blocks(
        &self,
        mut keep: impl FnMut(&TreeHash) -> bool,
    ) -> Result<(usize, usize, u64), StoreError> {
        let mut retained = 0usize;
        let mut reclaimed = 0usize;
        let mut reclaimed_bytes = 0u64;
        let mut guard = self.blocks.write().map_err(|_| "MemStore lock poisoned")?;
        guard.retain(|h, e| {
            if keep(h) {
                retained += 1;
                true
            } else {
                reclaimed += 1;
                reclaimed_bytes += e.bytes.len() as u64;
                false
            }
        });
        Ok((retained, reclaimed, reclaimed_bytes))
    }
}

impl BlockStore for MemStore {
    fn get(&self, hash: &TreeHash) -> Result<Option<Bytes>, StoreError> {
        let guard = self.blocks.read().map_err(|_| "MemStore lock poisoned")?;
        Ok(guard.get(hash).map(|e| e.bytes.clone()))
    }

    fn put(&self, hash: TreeHash, bytes: Bytes) -> Result<(), StoreError> {
        let mut guard = self.blocks.write().map_err(|_| "MemStore lock poisoned")?;
        match guard.entry(hash) {
            std::collections::hash_map::Entry::Occupied(mut occ) => {
                occ.get_mut().bytes = bytes;
            }
            std::collections::hash_map::Entry::Vacant(vac) => {
                vac.insert(MemBlockEntry {
                    bytes,
                    edges: Vec::new(),
                });
            }
        }
        Ok(())
    }

    fn contains(&self, hash: &TreeHash) -> Result<bool, StoreError> {
        let guard = self.blocks.read().map_err(|_| "MemStore lock poisoned")?;
        Ok(guard.contains_key(hash))
    }

    fn get_many(&self, hashes: &[TreeHash]) -> Result<Vec<Option<Bytes>>, StoreError> {
        let guard = self.blocks.read().map_err(|_| "MemStore lock poisoned")?;
        Ok(hashes
            .iter()
            .map(|h| guard.get(h).map(|e| e.bytes.clone()))
            .collect())
    }

    fn put_many(&self, blocks: &[(TreeHash, Bytes)]) -> Result<(), StoreError> {
        let mut guard = self.blocks.write().map_err(|_| "MemStore lock poisoned")?;
        for (h, b) in blocks {
            match guard.entry(*h) {
                std::collections::hash_map::Entry::Occupied(mut occ) => {
                    occ.get_mut().bytes = b.clone();
                }
                std::collections::hash_map::Entry::Vacant(vac) => {
                    vac.insert(MemBlockEntry {
                        bytes: b.clone(),
                        edges: Vec::new(),
                    });
                }
            }
        }
        Ok(())
    }

    fn contains_many(&self, hashes: &[TreeHash]) -> Result<Vec<bool>, StoreError> {
        let guard = self.blocks.read().map_err(|_| "MemStore lock poisoned")?;
        Ok(hashes.iter().map(|h| guard.contains_key(h)).collect())
    }
}

/// Content-addressed [`BlockStore`] sharded across `N` independent backing stores by digest prefix.
///
/// Works with any storage adapter `S` (in-memory [`MemStore`] shards, mmap slabs, disk KV
/// partitions, or remote HTTP/object-store partitions). Groups batched [`BlockStore::get_many`],
/// [`BlockStore::put_many`], and [`BlockStore::contains_many`] calls per shard so partitions
/// receive one batch per touched shard. Shard routing is store-local configuration outside
/// [`TreeHash`]: readers sharing one sharded backing store must agree on the shard count/layout,
/// while switching shard layouts preserves all content hashes.
#[derive(Debug)]
pub struct ShardedBlockStore<S> {
    shards: Vec<S>,
    power_of_two_mask: Option<usize>,
}

impl<S> ShardedBlockStore<S> {
    /// Construct a sharded store over `shards` (panics if `shards` is empty).
    pub fn new(shards: Vec<S>) -> Self {
        assert!(
            !shards.is_empty(),
            "ShardedBlockStore requires at least one shard"
        );
        let power_of_two_mask = shards.len().is_power_of_two().then_some(shards.len() - 1);
        Self {
            shards,
            power_of_two_mask,
        }
    }

    /// Construct a sharded store of `shard_count` shards built by `make(shard_index)`.
    pub fn with_shards(shard_count: usize, make: impl FnMut(usize) -> S) -> Self {
        assert!(shard_count > 0, "shard_count must be > 0");
        Self::new((0..shard_count).map(make).collect())
    }

    pub fn shard_count(&self) -> usize {
        self.shards.len()
    }

    #[inline]
    pub fn shard_index(&self, hash: &TreeHash) -> usize {
        let b = hash.as_bytes();
        let prefix = u16::from_be_bytes([b[0], b[1]]) as usize;
        match self.power_of_two_mask {
            Some(mask) => prefix & mask,
            None => prefix % self.shards.len(),
        }
    }

    pub fn shard(&self, index: usize) -> &S {
        &self.shards[index]
    }

    pub fn shard_for(&self, hash: &TreeHash) -> &S {
        &self.shards[self.shard_index(hash)]
    }

    pub fn shards(&self) -> &[S] {
        &self.shards
    }
}

impl ShardedBlockStore<MemStore> {
    /// Convenience constructor creating `shard_count` independent in-memory shards.
    pub fn in_memory(shard_count: usize) -> Self {
        Self::with_shards(shard_count, |_| MemStore::new())
    }

    /// Convenience constructor creating [`DEFAULT_SHARD_COUNT`] (64) independent in-memory shards.
    pub fn in_memory_default() -> Self {
        Self::in_memory(DEFAULT_SHARD_COUNT)
    }

    /// Total stored blocks across all shards.
    pub fn total_blocks(&self) -> usize {
        self.shards.iter().map(MemStore::len).sum()
    }

    /// Total payload bytes across all shards.
    pub fn total_bytes(&self) -> u64 {
        self.shards.iter().map(MemStore::total_bytes).sum()
    }
}

impl<S: BlockStore> BlockStore for ShardedBlockStore<S> {
    fn get(&self, hash: &TreeHash) -> Result<Option<Bytes>, StoreError> {
        self.shards[self.shard_index(hash)].get(hash)
    }

    fn put(&self, hash: TreeHash, bytes: Bytes) -> Result<(), StoreError> {
        self.shards[self.shard_index(&hash)].put(hash, bytes)
    }

    fn contains(&self, hash: &TreeHash) -> Result<bool, StoreError> {
        self.shards[self.shard_index(hash)].contains(hash)
    }

    fn get_many(&self, hashes: &[TreeHash]) -> Result<Vec<Option<Bytes>>, StoreError> {
        let mut by_shard: Vec<Vec<(usize, TreeHash)>> = vec![Vec::new(); self.shards.len()];
        for (pos, &h) in hashes.iter().enumerate() {
            by_shard[self.shard_index(&h)].push((pos, h));
        }
        let mut out = vec![None; hashes.len()];
        for (shard_idx, entries) in by_shard.into_iter().enumerate() {
            if entries.is_empty() {
                continue;
            }
            let keys: Vec<TreeHash> = entries.iter().map(|(_, h)| *h).collect();
            let vals = self.shards[shard_idx].get_many(&keys)?;
            for ((pos, _), val) in entries.into_iter().zip(vals) {
                out[pos] = val;
            }
        }
        Ok(out)
    }

    fn put_many(&self, blocks: &[(TreeHash, Bytes)]) -> Result<(), StoreError> {
        let mut by_shard: Vec<Vec<(TreeHash, Bytes)>> = vec![Vec::new(); self.shards.len()];
        for (h, b) in blocks {
            by_shard[self.shard_index(h)].push((*h, b.clone()));
        }
        for (shard_idx, batch) in by_shard.into_iter().enumerate() {
            if !batch.is_empty() {
                self.shards[shard_idx].put_many(&batch)?;
            }
        }
        Ok(())
    }

    fn contains_many(&self, hashes: &[TreeHash]) -> Result<Vec<bool>, StoreError> {
        let mut by_shard: Vec<Vec<(usize, TreeHash)>> = vec![Vec::new(); self.shards.len()];
        for (pos, &h) in hashes.iter().enumerate() {
            by_shard[self.shard_index(&h)].push((pos, h));
        }
        let mut out = vec![false; hashes.len()];
        for (shard_idx, entries) in by_shard.into_iter().enumerate() {
            if entries.is_empty() {
                continue;
            }
            let keys: Vec<TreeHash> = entries.iter().map(|(_, h)| *h).collect();
            let flags = self.shards[shard_idx].contains_many(&keys)?;
            for ((pos, _), flag) in entries.into_iter().zip(flags) {
                out[pos] = flag;
            }
        }
        Ok(out)
    }
}

/// Snapshot of I/O counters observed by [`CountingBlockStore`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BlockStoreCounters {
    pub gets: u64,
    pub puts: u64,
    pub contains: u64,
    pub bytes_read: u64,
    pub bytes_written: u64,
}

/// Instrumentation wrapper recording block read/write counts and byte volume over any [`BlockStore`].
#[derive(Debug)]
pub struct CountingBlockStore<S> {
    inner: S,
    gets: AtomicU64,
    puts: AtomicU64,
    contains: AtomicU64,
    bytes_read: AtomicU64,
    bytes_written: AtomicU64,
}

impl<S> CountingBlockStore<S> {
    pub fn new(inner: S) -> Self {
        Self {
            inner,
            gets: AtomicU64::new(0),
            puts: AtomicU64::new(0),
            contains: AtomicU64::new(0),
            bytes_read: AtomicU64::new(0),
            bytes_written: AtomicU64::new(0),
        }
    }

    pub fn inner(&self) -> &S {
        &self.inner
    }

    pub fn counters(&self) -> BlockStoreCounters {
        BlockStoreCounters {
            gets: self.gets.load(Ordering::Relaxed),
            puts: self.puts.load(Ordering::Relaxed),
            contains: self.contains.load(Ordering::Relaxed),
            bytes_read: self.bytes_read.load(Ordering::Relaxed),
            bytes_written: self.bytes_written.load(Ordering::Relaxed),
        }
    }

    pub fn reset_counters(&self) {
        self.gets.store(0, Ordering::Relaxed);
        self.puts.store(0, Ordering::Relaxed);
        self.contains.store(0, Ordering::Relaxed);
        self.bytes_read.store(0, Ordering::Relaxed);
        self.bytes_written.store(0, Ordering::Relaxed);
    }
}

impl<S: BlockStore> BlockStore for CountingBlockStore<S> {
    fn get(&self, hash: &TreeHash) -> Result<Option<Bytes>, StoreError> {
        self.gets.fetch_add(1, Ordering::Relaxed);
        let res = self.inner.get(hash)?;
        if let Some(ref b) = res {
            self.bytes_read.fetch_add(b.len() as u64, Ordering::Relaxed);
        }
        Ok(res)
    }

    fn put(&self, hash: TreeHash, bytes: Bytes) -> Result<(), StoreError> {
        self.puts.fetch_add(1, Ordering::Relaxed);
        self.bytes_written
            .fetch_add(bytes.len() as u64, Ordering::Relaxed);
        self.inner.put(hash, bytes)
    }

    fn contains(&self, hash: &TreeHash) -> Result<bool, StoreError> {
        self.contains.fetch_add(1, Ordering::Relaxed);
        self.inner.contains(hash)
    }

    fn get_many(&self, hashes: &[TreeHash]) -> Result<Vec<Option<Bytes>>, StoreError> {
        self.gets.fetch_add(hashes.len() as u64, Ordering::Relaxed);
        let res = self.inner.get_many(hashes)?;
        let total: u64 = res
            .iter()
            .filter_map(|opt| opt.as_ref().map(|b| b.len() as u64))
            .sum();
        self.bytes_read.fetch_add(total, Ordering::Relaxed);
        Ok(res)
    }

    fn put_many(&self, blocks: &[(TreeHash, Bytes)]) -> Result<(), StoreError> {
        self.puts.fetch_add(blocks.len() as u64, Ordering::Relaxed);
        let total: u64 = blocks.iter().map(|(_, b)| b.len() as u64).sum();
        self.bytes_written.fetch_add(total, Ordering::Relaxed);
        self.inner.put_many(blocks)
    }

    fn contains_many(&self, hashes: &[TreeHash]) -> Result<Vec<bool>, StoreError> {
        self.contains
            .fetch_add(hashes.len() as u64, Ordering::Relaxed);
        self.inner.contains_many(hashes)
    }
}

pub(crate) const CHUNK_LEAF_MAGIC: &[u8; 4] = BlockKind::ByteChunkLeaf.magic();
pub(crate) const CHUNK_NODE_MAGIC: &[u8; 4] = BlockKind::ByteChunkNode.magic();
pub(crate) const CHUNK_ROOT_MAGIC: &[u8; 4] = BlockKind::ByteChunkRoot.magic();

/// A block decoding error as an [`ArcError`]: a block of another commitment format keeps its
/// [`RuleError::UnsupportedFormatVersion`] so the caller sees the version; any other
/// malformation is [`ArcError::DecodeBlock`].
pub(crate) fn decode_error(e: RuleError) -> ArcError {
    match e {
        RuleError::UnsupportedFormatVersion { .. } => ArcError::Rule(e),
        RuleError::RedactionModeMismatch { expected, found } => {
            ArcError::RedactionModeMismatch { expected, found }
        }
        other => ArcError::DecodeBlock(other.to_string()),
    }
}

/// Check that `block` is a v3 block of `kind` and return the bytes after its magic.
pub(crate) fn expect_block(block: &[u8], kind: BlockKind) -> Result<&[u8], ArcError> {
    let (found, body) = BlockKind::split(block).map_err(decode_error)?;
    if found != kind {
        return Err(ArcError::DecodeBlock(format!(
            "expected a {kind:?} block, found a {found:?} block"
        )));
    }
    Ok(body)
}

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
    /// Map commitment profile enforced when decoding node blocks (`MapScheme::Inline` = `PARC3` v1,
    /// `MapScheme::Radix16V1` = `PARC3` v2).
    pub map_scheme: MapScheme,
}

impl Default for DecodeOptions {
    fn default() -> Self {
        Self::untrusted()
    }
}

impl DecodeOptions {
    /// Safe defaults for untrusted inputs (`max_depth = Some(64)`, `verify_hash = true`, `PARC3` v1).
    pub const fn untrusted() -> Self {
        Self {
            max_depth: Some(DEFAULT_MAX_DECODE_DEPTH),
            verify_hash: true,
            map_scheme: MapScheme::Inline,
        }
    }

    /// Fast path for trusted local stores (`max_depth = Some(64)`, `verify_hash = false`, `PARC3` v1).
    pub const fn trusted() -> Self {
        Self {
            max_depth: Some(DEFAULT_MAX_DECODE_DEPTH),
            verify_hash: false,
            map_scheme: MapScheme::Inline,
        }
    }

    /// Override the maximum nesting depth (`None` = unbounded).
    pub const fn with_max_depth(mut self, max_depth: Option<usize>) -> Self {
        self.max_depth = max_depth;
        self
    }

    /// Override the map commitment profile (`MapScheme::Inline` or `MapScheme::Radix16V1`).
    pub const fn with_map_scheme(mut self, map_scheme: MapScheme) -> Self {
        self.map_scheme = map_scheme;
        self
    }
}

/// Borrowed dehydration session scoped to a single [`BlockStore`].
///
/// Remembers which subtree [`TreeHash`]es (including their [`AlgorithmId`]) have been
/// confirmed persisted in `store` during this session, so repeated incremental dehydrations
/// skip unchanged subtrees without `store.contains()` lookups — while keeping immutable
/// [`ProtoNode`] and [`MerkleMap`](crate::MerkleMap) representations completely oblivious to
/// storage.
///
/// The `'store` lifetime guarantees `store` outlives the session. Newly written hashes are
/// recorded in `persisted` only after [`BlockStore::put_many`] succeeds. Call [`Self::clear`]
/// or [`Self::invalidate`] if the backing store can evict or garbage-collect blocks.
#[derive(Debug)]
pub struct Dehydrator<'store, S: BlockStore + ?Sized> {
    store: &'store S,
    persisted: HashSet<TreeHash>,
}

impl<'store, S: BlockStore + ?Sized> Dehydrator<'store, S> {
    /// Start a new dehydration session borrowing `store`.
    pub fn new(store: &'store S) -> Self {
        Self {
            store,
            persisted: HashSet::new(),
        }
    }

    /// Borrow the underlying [`BlockStore`].
    pub fn store(&self) -> &'store S {
        self.store
    }

    /// Number of confirmed persisted block hashes cached in this session.
    pub fn persisted_len(&self) -> usize {
        self.persisted.len()
    }

    /// Drop all cached residency entries (e.g. after store GC or to bound session memory).
    pub fn clear(&mut self) {
        self.persisted.clear();
    }

    /// Remove a single hash from the session's residency cache.
    pub fn invalidate(&mut self, hash: &TreeHash) -> bool {
        self.persisted.remove(hash)
    }

    /// Dehydrate `arc` under SHA-256 into the borrowed store, skipping any subtrees already
    /// confirmed persisted in this session.
    pub fn dehydrate(&mut self, arc: &crate::node::ProtoArc) -> Result<TreeHash, ArcError> {
        self.dehydrate_node(arc.root(), &Sha256Alg::default())
    }

    /// Dehydrate `arc` under `alg` into the borrowed store, skipping any subtrees already
    /// confirmed persisted in this session under `alg`.
    pub fn dehydrate_with(
        &mut self,
        arc: &crate::node::ProtoArc,
        alg: &dyn HasherAlg,
    ) -> Result<TreeHash, ArcError> {
        self.dehydrate_node(arc.root(), alg)
    }

    /// Dehydrate a [`ProtoNode`] under `alg` into the borrowed store within this session.
    pub fn dehydrate_node(
        &mut self,
        node: &ProtoNode,
        alg: &dyn HasherAlg,
    ) -> Result<TreeHash, ArcError> {
        let mut batch = DehydrateBatch::with_session(self.store, &self.persisted);
        let hash = dehydrate_node_into(node, alg, &mut batch)?;
        let confirmed = batch.flush()?;
        self.persisted.extend(confirmed);
        Ok(hash)
    }
}

/// Collects newly dehydrated blocks across a tree walk and flushes them in a single
/// [`BlockStore::put_many`] call, deduplicating in-flight hashes.
pub(crate) struct DehydrateBatch<'a, S: BlockStore + ?Sized> {
    store: &'a S,
    session_persisted: Option<&'a HashSet<TreeHash>>,
    queued: HashSet<TreeHash>,
    confirmed_present: Vec<TreeHash>,
    blocks: Vec<(TreeHash, Bytes)>,
}

impl<'a, S: BlockStore + ?Sized> DehydrateBatch<'a, S> {
    pub(crate) fn new(store: &'a S) -> Self {
        Self {
            store,
            session_persisted: None,
            queued: HashSet::new(),
            confirmed_present: Vec::new(),
            blocks: Vec::new(),
        }
    }

    pub(crate) fn with_session(store: &'a S, persisted: &'a HashSet<TreeHash>) -> Self {
        Self {
            store,
            session_persisted: Some(persisted),
            queued: HashSet::new(),
            confirmed_present: Vec::new(),
            blocks: Vec::new(),
        }
    }

    pub(crate) fn contains(&mut self, hash: &TreeHash) -> Result<bool, ArcError> {
        if self.queued.contains(hash)
            || self
                .session_persisted
                .is_some_and(|persisted| persisted.contains(hash))
        {
            return Ok(true);
        }
        let present = self
            .store
            .contains(hash)
            .map_err(|e| ArcError::Store(e.to_string()))?;
        if present && self.session_persisted.is_some() {
            self.confirmed_present.push(*hash);
        }
        Ok(present)
    }

    pub(crate) fn push(&mut self, hash: TreeHash, block: Vec<u8>) -> Result<(), ArcError> {
        if self.contains(&hash)? {
            return Ok(());
        }
        self.push_new(hash, block);
        Ok(())
    }

    /// Queue a block whose absence in `self.store` was already verified by the caller.
    pub(crate) fn push_new(&mut self, hash: TreeHash, block: Vec<u8>) {
        if self.queued.insert(hash) {
            self.blocks.push((hash, Bytes::from(block)));
        }
    }

    pub(crate) fn flush(self) -> Result<Vec<TreeHash>, ArcError> {
        if !self.blocks.is_empty() {
            self.store
                .put_many(&self.blocks)
                .map_err(|e| ArcError::Store(e.to_string()))?;
        }
        let mut confirmed = self.confirmed_present;
        confirmed.extend(self.queued);
        Ok(confirmed)
    }
}

/// Persist `node`, all reachable `Hot` descendants, and any large chunked `Bytes`/`String`
/// trees into `store` under `alg` in a single [`BlockStore::put_many`] batch.
pub(crate) fn dehydrate_node_with(
    node: &ProtoNode,
    alg: &dyn HasherAlg,
    store: &(impl BlockStore + ?Sized),
) -> Result<TreeHash, ArcError> {
    let mut batch = DehydrateBatch::new(store);
    let hash = dehydrate_node_into(node, alg, &mut batch)?;
    let _ = batch.flush()?;
    Ok(hash)
}

pub(crate) fn dehydrate_node_into<S: BlockStore + ?Sized>(
    node: &ProtoNode,
    alg: &dyn HasherAlg,
    batch: &mut DehydrateBatch<'_, S>,
) -> Result<TreeHash, ArcError> {
    let hash = node.hash_for(alg)?;
    if batch.contains(&hash)? {
        return Ok(hash);
    }

    let cfg = node.chunk_config();
    let cached_leaves = node.cached_leaf_digests_for(alg.algorithm_id());
    for (&field_number, value) in node.fields() {
        if let FieldValue::Repeated(items) = value
            && items.len() > COLLECTION_THRESHOLD
        {
            let levels = node
                .list_levels(alg, field_number)?
                .expect("a hot list above the threshold has list levels");
            dehydrate_list_into(node, items, &levels, alg, batch)?;
        }
        let is_chunked_leaf = matches!(
            value,
            FieldValue::Bytes(b) if b.len() > cfg.inline_bytes_threshold
        ) || matches!(
            value,
            FieldValue::String(s) if s.len() > cfg.inline_bytes_threshold
        );
        if is_chunked_leaf
            && let Some(&leaf_root) = cached_leaves.as_deref().and_then(|m| m.get(&field_number))
            && batch.contains(&leaf_root)?
        {
            continue;
        }
        dehydrate_value_into(value, cfg, alg, batch)?;
    }

    let bytes = encode_node_block_with(alg, node)?;
    batch.push_new(hash, bytes);
    Ok(hash)
}

pub(crate) fn dehydrate_value_into<S: BlockStore + ?Sized>(
    value: &FieldValue,
    cfg: &ChunkTreeConfig,
    alg: &dyn HasherAlg,
    batch: &mut DehydrateBatch<'_, S>,
) -> Result<(), ArcError> {
    match value {
        FieldValue::Message(NodeRef::Hot(child)) => {
            dehydrate_node_into(child, alg, batch)?;
        }
        FieldValue::Bytes(b) if b.len() > cfg.inline_bytes_threshold => {
            dehydrate_chunk_tree_into(b, false, cfg, alg, batch)?;
        }
        FieldValue::String(s) if s.len() > cfg.inline_bytes_threshold => {
            dehydrate_chunk_tree_into(s.as_bytes(), true, cfg, alg, batch)?;
        }
        FieldValue::Repeated(items) => {
            for item in items.iter() {
                dehydrate_value_into(item, cfg, alg, batch)?;
            }
        }
        FieldValue::Map(entries) => {
            for v in entries.values() {
                dehydrate_value_into(v, cfg, alg, batch)?;
            }
        }
        FieldValue::MerkleMap(mm) => {
            mm.dehydrate_into(alg, batch)?;
        }
        // A stub has nothing to store: what it hides is not in the arc.
        FieldValue::Scalar(_)
        | FieldValue::Bytes(_)
        | FieldValue::ColdBytes(_)
        | FieldValue::String(_)
        | FieldValue::ColdString(_)
        | FieldValue::ColdRepeated(_)
        | FieldValue::Stub(_)
        | FieldValue::Message(NodeRef::Cold(_)) => {}
    }
    Ok(())
}

/// Persist a hot list collection's root, node and chunk leaf blocks (message leaves are
/// node blocks, written by the caller's walk over the elements). A hidden chunk (a chunk
/// stub) has no block: the node above it holds its digest, and the store holds only a hidden
/// chunk marker (`PH3H || digest`, under `H(TAG_PH_HIDDEN_CHUNK || digest)`), so a reader
/// can tell the hidden chunk from a lost block (SPEC §4.4).
fn dehydrate_list_into<S: BlockStore + ?Sized>(
    node: &ProtoNode,
    items: &[FieldValue],
    levels: &CollectionLevels,
    alg: &dyn HasherAlg,
    batch: &mut DehydrateBatch<'_, S>,
) -> Result<(), ArcError> {
    let shape = levels.shape();
    let cfg = node.chunk_config();
    batch.push(
        levels.root(),
        encode_list_root_block(shape.mode, shape.kind, shape.len, &levels.inner_root()),
    )?;
    for (lvl, level) in levels.levels().iter().enumerate().skip(1) {
        for (i, &node_hash) in level.iter().enumerate() {
            let below = &levels.levels()[lvl - 1];
            let start = i * protoarc_rule::COLLECTION_ARITY;
            let end = (start + protoarc_rule::COLLECTION_ARITY).min(below.len());
            batch.push(
                node_hash,
                encode_list_node_block(shape.mode, &below[start..end]),
            )?;
        }
    }
    if shape.kind == LeafKind::Values {
        for (leaf, &leaf_hash) in levels.leaves().iter().enumerate() {
            if batch.contains(&leaf_hash)? {
                continue;
            }
            let (start, count) = shape.leaf_elements(leaf);
            let chunk = &items[start..start + count];
            if whole_chunk_stub(chunk)?.is_some() {
                batch.push(
                    hidden_chunk_key(alg, &leaf_hash),
                    encode_hidden_chunk_block(&leaf_hash),
                )?;
                continue;
            }
            let view = ProtoRepeatedView {
                items: chunk,
                alg,
                child_hashes: None,
                digest: None,
            };
            let (digest, block) = encode_list_chunk_dyn(alg, cfg, node.mode(), &view)?;
            if digest != leaf_hash {
                return Err(ArcError::CorruptBlock {
                    expected: leaf_hash,
                    actual: digest,
                });
            }
            batch.push(leaf_hash, block)?;
        }
    }
    Ok(())
}

fn dehydrate_chunk_tree_into<S: BlockStore + ?Sized>(
    bytes: &[u8],
    is_string: bool,
    cfg: &ChunkTreeConfig,
    alg: &dyn HasherAlg,
    batch: &mut DehydrateBatch<'_, S>,
) -> Result<TreeHash, ArcError> {
    cfg.validate()?;
    let mut level = Vec::new();
    if bytes.is_empty() {
        let leaf_h = alg.hash_chunk_leaf(is_string, &[]);
        put_chunk_leaf(leaf_h, &[], batch)?;
        level.push(leaf_h);
    } else {
        for chunk in bytes.chunks(cfg.chunk_size) {
            let leaf_h = alg.hash_chunk_leaf(is_string, chunk);
            put_chunk_leaf(leaf_h, chunk, batch)?;
            level.push(leaf_h);
        }
    }

    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len().div_ceil(cfg.arity));
        for group in level.chunks(cfg.arity) {
            let node_h = alg.hash_chunk_node(is_string, group);
            put_chunk_node(node_h, group, batch)?;
            next.push(node_h);
        }
        level = next;
    }

    let inner_root = level[0];
    let root_h = alg.hash_chunk_root(is_string, bytes.len(), inner_root);
    put_chunk_root(root_h, bytes.len(), inner_root, batch)?;
    Ok(root_h)
}

fn put_chunk_leaf<S: BlockStore + ?Sized>(
    hash: TreeHash,
    chunk: &[u8],
    batch: &mut DehydrateBatch<'_, S>,
) -> Result<(), ArcError> {
    if batch.contains(&hash)? {
        return Ok(());
    }
    let mut sink = VecSink(Vec::with_capacity(4 + 10 + chunk.len()));
    sink.write(CHUNK_LEAF_MAGIC)?;
    varint::write_varint_u64(chunk.len() as u64, &mut sink)?;
    sink.write(chunk)?;
    batch.push(hash, sink.0)
}

fn put_chunk_node<S: BlockStore + ?Sized>(
    hash: TreeHash,
    children: &[TreeHash],
    batch: &mut DehydrateBatch<'_, S>,
) -> Result<(), ArcError> {
    if batch.contains(&hash)? {
        return Ok(());
    }
    let mut sink = VecSink(Vec::with_capacity(4 + 10 + children.len() * 32));
    sink.write(CHUNK_NODE_MAGIC)?;
    varint::write_varint_u64(children.len() as u64, &mut sink)?;
    for c in children {
        sink.write(c.as_bytes())?;
    }
    batch.push(hash, sink.0)
}

fn put_chunk_root<S: BlockStore + ?Sized>(
    hash: TreeHash,
    total_len: usize,
    inner_root: TreeHash,
    batch: &mut DehydrateBatch<'_, S>,
) -> Result<(), ArcError> {
    if batch.contains(&hash)? {
        return Ok(());
    }
    let mut sink = VecSink(Vec::with_capacity(4 + 10 + 32));
    sink.write(CHUNK_ROOT_MAGIC)?;
    varint::write_varint_u64(total_len as u64, &mut sink)?;
    sink.write(inner_root.as_bytes())?;
    batch.push(hash, sink.0)
}

/// Persist a chunked `bytes` or `string` value directly into `store` and return its root [`TreeHash`].
pub(crate) fn dehydrate_chunk_value_to_store<S: BlockStore + ?Sized>(
    bytes: &[u8],
    is_string: bool,
    cfg: &ChunkTreeConfig,
    alg: &dyn HasherAlg,
    store: &S,
) -> Result<TreeHash, ArcError> {
    let mut batch = DehydrateBatch::new(store);
    let root = dehydrate_chunk_tree_into(bytes, is_string, cfg, alg, &mut batch)?;
    let _ = batch.flush()?;
    Ok(root)
}

pub(crate) enum ColdChunkPatchOutcome {
    Patched {
        new_root: TreeHash,
        old_slices: Vec<Vec<u8>>,
    },
    OutOfBounds {
        len: u64,
        start: u64,
        end: u64,
    },
    InvalidUtf8,
    /// A UTF-8 overwrite touched a multi-byte scalar straddling a chunk boundary; caller
    /// should hydrate the string leaf to validate cross-chunk UTF-8.
    NeedsFullStringHydration,
}

/// Apply sorted disjoint same-length `(start, bytes)` overwrites directly to a cold
/// `ByteChunkRoot` tree in `store` in `O(log_arity(N) + |touched_chunks|)` block reads and
/// writes, leaving untouched sibling subtrees and 4 KiB leaf chunks unread.
#[allow(clippy::too_many_arguments)]
pub(crate) fn patch_cold_chunk_overwrites<S: BlockStore + ?Sized>(
    target: TreeHash,
    is_string: bool,
    overwrites: &[(u64, &[u8])],
    build_inverse: bool,
    alg: &dyn HasherAlg,
    store: &S,
    opts: &DecodeOptions,
    chunk_config: &ChunkTreeConfig,
) -> Result<ColdChunkPatchOutcome, ArcError> {
    chunk_config.validate()?;
    let (total_len, inner_root) =
        crate::region_hash::read_cold_chunk_root_header(target, is_string, alg, store, opts)?;
    let total_u64 = total_len as u64;

    for &(start, rep) in overwrites {
        let end = start.saturating_add(rep.len() as u64);
        if start.checked_add(rep.len() as u64).is_none() || end > total_u64 {
            return Ok(ColdChunkPatchOutcome::OutOfBounds {
                len: total_u64,
                start,
                end,
            });
        }
    }
    if overwrites.is_empty() {
        return Ok(ColdChunkPatchOutcome::Patched {
            new_root: target,
            old_slices: Vec::new(),
        });
    }

    let num_chunks = if total_len == 0 {
        1usize
    } else {
        total_len.div_ceil(chunk_config.chunk_size)
    };
    let mut height = 0usize;
    let mut capacity = 1usize;
    while capacity < num_chunks {
        capacity = capacity.saturating_mul(chunk_config.arity);
        height += 1;
    }

    let mut inv_buffers = if build_inverse {
        overwrites
            .iter()
            .map(|(_, rep)| vec![0u8; rep.len()])
            .collect()
    } else {
        Vec::new()
    };
    let mut batch = DehydrateBatch::new(store);
    let sub = patch_cold_chunk_subtree(
        inner_root,
        is_string,
        alg,
        store,
        opts,
        chunk_config,
        total_len,
        height,
        0,
        0,
        overwrites,
        build_inverse,
        &mut inv_buffers,
        &mut batch,
    )?;

    let new_inner_root = match sub {
        SubtreePatchRes::Hash(h) => h,
        SubtreePatchRes::InvalidUtf8 => return Ok(ColdChunkPatchOutcome::InvalidUtf8),
        SubtreePatchRes::NeedsFullStringHydration => {
            return Ok(ColdChunkPatchOutcome::NeedsFullStringHydration);
        }
    };

    let new_root = alg.hash_chunk_root(is_string, total_len, new_inner_root);
    put_chunk_root(new_root, total_len, new_inner_root, &mut batch)?;
    let _ = batch.flush()?;
    Ok(ColdChunkPatchOutcome::Patched {
        new_root,
        old_slices: inv_buffers,
    })
}

enum SubtreePatchRes {
    Hash(TreeHash),
    InvalidUtf8,
    NeedsFullStringHydration,
}

#[allow(clippy::too_many_arguments)]
fn patch_cold_chunk_subtree<S: BlockStore + ?Sized>(
    hash: TreeHash,
    is_string: bool,
    alg: &dyn HasherAlg,
    store: &S,
    opts: &DecodeOptions,
    chunk_config: &ChunkTreeConfig,
    total_len: usize,
    level: usize,
    node_index: usize,
    depth: usize,
    overwrites: &[(u64, &[u8])],
    build_inverse: bool,
    inv_buffers: &mut [Vec<u8>],
    batch: &mut DehydrateBatch<'_, S>,
) -> Result<SubtreePatchRes, ArcError> {
    if let Some(limit) = opts.max_depth
        && depth >= limit
    {
        return Err(ArcError::DecodeBlock(format!(
            "chunk tree depth exceeded limit ({limit})"
        )));
    }

    let chunks_per_node = (chunk_config.arity as u128).saturating_pow(level as u32);
    let span = chunks_per_node.saturating_mul(chunk_config.chunk_size as u128);
    let byte_start_u128 = (node_index as u128).saturating_mul(span);
    if byte_start_u128 >= total_len as u128 {
        return Ok(SubtreePatchRes::Hash(hash));
    }
    let byte_start = byte_start_u128 as usize;
    let byte_end = byte_start_u128.saturating_add(span).min(total_len as u128) as usize;

    let overlaps = overwrites.iter().any(|&(s, rep)| {
        let s = s as usize;
        let e = s + rep.len();
        s < byte_end && byte_start < e
    });
    if !overlaps {
        return Ok(SubtreePatchRes::Hash(hash));
    }

    let bytes = store
        .get(&hash)
        .map_err(|e| ArcError::Store(e.to_string()))?
        .ok_or(ArcError::MissingBlock(hash))?;
    let (kind, mut cur) = BlockKind::split(&bytes).map_err(decode_error)?;

    match kind {
        BlockKind::ByteChunkLeaf => {
            if level != 0 {
                return Err(ArcError::DecodeBlock(
                    "unexpected chunk leaf at non-zero chunk-tree level".into(),
                ));
            }
            let len = varint::read_varint_usize(&mut cur)
                .map_err(|e| ArcError::DecodeBlock(e.to_string()))?;
            if cur.len() != len || len != byte_end - byte_start {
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

            let mut new_buf = cur.to_vec();
            for (op_idx, &(s_u64, rep)) in overwrites.iter().enumerate() {
                let s = s_u64 as usize;
                let e = s + rep.len();
                let ov_lo = s.max(byte_start);
                let ov_hi = e.min(byte_end);
                if ov_lo < ov_hi {
                    if build_inverse {
                        inv_buffers[op_idx][(ov_lo - s)..(ov_hi - s)]
                            .copy_from_slice(&cur[(ov_lo - byte_start)..(ov_hi - byte_start)]);
                    }
                    new_buf[(ov_lo - byte_start)..(ov_hi - byte_start)]
                        .copy_from_slice(&rep[(ov_lo - s)..(ov_hi - s)]);
                }
            }

            if is_string {
                let k = if byte_start == 0 {
                    0
                } else {
                    cur.iter()
                        .take(3)
                        .take_while(|&&b| (b & 0xC0) == 0x80)
                        .count()
                };
                let valid_end = match std::str::from_utf8(&cur[k..]) {
                    Ok(_) => cur.len(),
                    Err(e) if byte_end < total_len && e.error_len().is_none() => {
                        k + e.valid_up_to()
                    }
                    Err(e) => {
                        return Err(ArcError::DecodeBlock(format!(
                            "invalid utf-8 in chunked string leaf: {e}"
                        )));
                    }
                };
                if new_buf[..k] != cur[..k] || new_buf[valid_end..] != cur[valid_end..] {
                    return Ok(SubtreePatchRes::NeedsFullStringHydration);
                }
                if std::str::from_utf8(&new_buf[k..valid_end]).is_err() {
                    return Ok(SubtreePatchRes::InvalidUtf8);
                }
            }

            let new_leaf_hash = alg.hash_chunk_leaf(is_string, &new_buf);
            put_chunk_leaf(new_leaf_hash, &new_buf, batch)?;
            Ok(SubtreePatchRes::Hash(new_leaf_hash))
        }
        BlockKind::ByteChunkNode => {
            if level == 0 {
                return Err(ArcError::DecodeBlock(
                    "unexpected internal chunk node at leaf level".into(),
                ));
            }
            let count = varint::read_varint_usize(&mut cur)
                .map_err(|e| ArcError::DecodeBlock(e.to_string()))?;
            let min_children = if depth == 0 { 2 } else { 1 };
            if cur.len() != count.saturating_mul(32)
                || count > chunk_config.arity
                || count < min_children
            {
                return Err(ArcError::DecodeBlock("chunk node length mismatch".into()));
            }
            let mut children = Vec::with_capacity(count);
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
            let mut new_children = Vec::with_capacity(count);
            for (offset, child_hash) in children.into_iter().enumerate() {
                let child_index = node_index * chunk_config.arity + offset;
                match patch_cold_chunk_subtree(
                    child_hash,
                    is_string,
                    alg,
                    store,
                    opts,
                    chunk_config,
                    total_len,
                    level - 1,
                    child_index,
                    depth + 1,
                    overwrites,
                    build_inverse,
                    inv_buffers,
                    batch,
                )? {
                    SubtreePatchRes::Hash(h) => new_children.push(h),
                    other => return Ok(other),
                }
            }
            let new_node_hash = alg.hash_chunk_node(is_string, &new_children);
            put_chunk_node(new_node_hash, &new_children, batch)?;
            Ok(SubtreePatchRes::Hash(new_node_hash))
        }
        other => Err(ArcError::DecodeBlock(format!(
            "unexpected block kind {other:?} inside byte chunk tree"
        ))),
    }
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
    mode: RedactionMode,
) -> Result<ProtoNode, ArcError> {
    load_node_with_alg_and_config(hash, alg, store, opts, provisional_chunk_config(), mode)
}

/// Load a single `ProtoNode` of redaction `mode` from `store` under `alg` and explicit
/// `chunk_config`.
///
/// The block's magic names its mode; a block of another mode is refused with
/// [`ArcError::RedactionModeMismatch`] whether or not hashes are verified. When
/// `opts.verify_hash` is `true`, the block is verified **before decoding**: under mode `NONE`
/// `alg.hash_body(kind, &bytes[4..]) == hash` with zero decoding allocations, under mode
/// `PLAIN_HASH` the digest form of the body.
pub(crate) fn load_node_and_len_with_alg_and_config(
    hash: TreeHash,
    alg: &dyn HasherAlg,
    store: &(impl BlockStore + ?Sized),
    opts: &DecodeOptions,
    chunk_config: ChunkTreeConfig,
    mode: RedactionMode,
) -> Result<(ProtoNode, usize), ArcError> {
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

    if bytes.len() < 4 {
        return Err(decode_error(RuleError::UnexpectedEof));
    }
    let (kind, found) =
        NodeKind::from_node_block_magic_with_mode(&bytes[..4]).map_err(decode_error)?;
    if found != mode {
        return Err(ArcError::RedactionModeMismatch {
            expected: mode,
            found,
        });
    }
    if opts.verify_hash {
        match verify_stored_block(hash, &bytes, alg, mode) {
            Ok(_) => {}
            Err(RuleError::BlockDigestMismatch) => {
                let actual =
                    hash_node_block_body(alg, kind, mode, &bytes[4..]).map_err(decode_error)?;
                return Err(ArcError::CorruptBlock {
                    expected: hash,
                    actual,
                });
            }
            Err(e) => {
                return Err(decode_error(e));
            }
        }
    }

    let len = bytes.len();
    let decoded = rule_decode_node_block_for_profile(&bytes, opts.max_depth, opts.map_scheme)
        .map_err(decode_error)?;
    Ok((
        node_from_decoded(decoded, hash, chunk_config, alg, opts)?,
        len,
    ))
}

pub(crate) fn load_node_with_alg_and_config(
    hash: TreeHash,
    alg: &dyn HasherAlg,
    store: &(impl BlockStore + ?Sized),
    opts: &DecodeOptions,
    chunk_config: ChunkTreeConfig,
    mode: RedactionMode,
) -> Result<ProtoNode, ArcError> {
    Ok(load_node_and_len_with_alg_and_config(hash, alg, store, opts, chunk_config, mode)?.0)
}

/// Load a single `ProtoNode` using an optional mode-scoped [`NodeCache`] before hitting `store`.
pub(crate) fn load_arc_node_cached(
    hash: TreeHash,
    alg: &dyn HasherAlg,
    store: &(impl BlockStore + ?Sized),
    opts: &DecodeOptions,
    chunk_config: ChunkTreeConfig,
    mode: RedactionMode,
    node_cache: Option<&crate::cache::NodeCache>,
) -> Result<Arc<ProtoNode>, ArcError> {
    chunk_config.validate()?;
    if let Some(cache) = node_cache
        && let Some(hit) = cache.get(hash, chunk_config, mode, opts.verify_hash)
    {
        return Ok(hit);
    }
    let (node, len) =
        load_node_and_len_with_alg_and_config(hash, alg, store, opts, chunk_config, mode)?;
    let arc = Arc::new(node);
    if let Some(cache) = node_cache {
        cache.insert(
            hash,
            chunk_config,
            mode,
            Arc::clone(&arc),
            len,
            opts.verify_hash,
        );
    }
    Ok(arc)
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
    let mut cur = expect_block(&root_bytes, BlockKind::ByteChunkRoot)?;
    let total_len =
        varint::read_varint_usize(&mut cur).map_err(|e| ArcError::DecodeBlock(e.to_string()))?;
    const MAX_CHUNK_TREE_BYTES: usize = 256 * 1024 * 1024;
    if total_len > MAX_CHUNK_TREE_BYTES {
        return Err(ArcError::DecodeBlock(format!(
            "chunk tree total length ({total_len}) exceeds limit ({MAX_CHUNK_TREE_BYTES})"
        )));
    }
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
    let mut remaining_blocks = total_len.saturating_mul(2).saturating_add(64);
    load_chunk_subtree(
        inner_root,
        is_string,
        alg,
        store,
        opts,
        0,
        total_len,
        &mut remaining_blocks,
        &mut out,
    )?;
    if out.len() != total_len {
        return Err(ArcError::DecodeBlock(format!(
            "chunk tree total length mismatch: expected {total_len}, got {}",
            out.len()
        )));
    }
    Ok(out)
}

#[allow(clippy::too_many_arguments)]
fn load_chunk_subtree(
    hash: TreeHash,
    is_string: bool,
    alg: &dyn HasherAlg,
    store: &(impl BlockStore + ?Sized),
    opts: &DecodeOptions,
    depth: usize,
    max_total_len: usize,
    remaining_blocks: &mut usize,
    out: &mut Vec<u8>,
) -> Result<(), ArcError> {
    if *remaining_blocks == 0 {
        return Err(ArcError::DecodeBlock(
            "chunk tree block visitation budget exceeded (non-canonical DAG or zero-byte leaves)"
                .into(),
        ));
    }
    *remaining_blocks -= 1;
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
    let (kind, mut cur) = BlockKind::split(&bytes).map_err(decode_error)?;
    if kind == BlockKind::ByteChunkLeaf {
        let len = varint::read_varint_usize(&mut cur)
            .map_err(|e| ArcError::DecodeBlock(e.to_string()))?;
        if cur.len() != len {
            return Err(ArcError::DecodeBlock("chunk leaf length mismatch".into()));
        }
        if len == 0 && (depth > 0 || max_total_len > 0) {
            return Err(ArcError::DecodeBlock(
                "non-canonical zero-length ByteChunkLeaf inside non-empty chunk tree".into(),
            ));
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
        if out.len().saturating_add(cur.len()) > max_total_len {
            return Err(ArcError::DecodeBlock(format!(
                "chunk tree leaf payload exceeds declared total length ({max_total_len})"
            )));
        }
        out.extend_from_slice(cur);
        Ok(())
    } else if kind == BlockKind::ByteChunkNode {
        if max_total_len == 0 {
            return Err(ArcError::DecodeBlock(
                "non-canonical ByteChunkNode inside empty chunk tree".into(),
            ));
        }
        let count = varint::read_varint_usize(&mut cur)
            .map_err(|e| ArcError::DecodeBlock(e.to_string()))?;
        const MAX_CHUNK_NODE_ARITY: usize = 1024;
        // Root `ByteChunkNode` (`depth == 0`) always has `>= 2` children (a 1-chunk value's
        // `inner_root` is directly a `ByteChunkLeaf`), whereas non-root trailing sibling nodes
        // (`depth > 0`) have `1..=arity` children when `level_len % arity == 1` (e.g. 5 chunks
        // under `arity = 4`).
        let min_children = if depth == 0 { 2 } else { 1 };
        if !(min_children..=MAX_CHUNK_NODE_ARITY).contains(&count) {
            return Err(ArcError::DecodeBlock(format!(
                "non-canonical ByteChunkNode child count ({count}); expected {min_children}..={MAX_CHUNK_NODE_ARITY}"
            )));
        }
        if cur.len() != count.saturating_mul(32) {
            return Err(ArcError::DecodeBlock("chunk node length mismatch".into()));
        }
        let mut children = Vec::with_capacity(count);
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
            load_chunk_subtree(
                child,
                is_string,
                alg,
                store,
                opts,
                depth + 1,
                max_total_len,
                remaining_blocks,
                out,
            )?;
        }
        Ok(())
    } else {
        Err(ArcError::DecodeBlock("invalid chunk block magic".into()))
    }
}

/// Encode a `ProtoNode` into deterministic `PA3M` / `PA3B` block bytes under SHA-256.
pub fn encode_node_block(node: &ProtoNode) -> Vec<u8> {
    encode_node_block_with(&Sha256Alg::new(), node).expect("SHA-256 block encoding")
}

/// Encode a `ProtoNode` into deterministic `PA3M` / `PA3B` block bytes under `alg`.
pub fn encode_node_block_with(alg: &dyn HasherAlg, node: &ProtoNode) -> Result<Vec<u8>, ArcError> {
    node.encode_block_with(alg)
}

/// Load the elements of the cold list collection `cold` from `store`, verifying every block
/// under `alg` when `opts.verify_hash` is set and always checking the shape its length and
/// leaf kind fix. The length the root block commits to must be the length its parent gives
/// (`cold.len()`): the parent and the root each commit a length, and a writer could make
/// them disagree. Message elements come back `Cold`; value chunks are decoded. Returns the
/// elements with every digest of the collection.
pub(crate) fn hydrate_list_from_store(
    cold: &ColdCollection,
    alg: &dyn HasherAlg,
    store: &(impl BlockStore + ?Sized),
    opts: &DecodeOptions,
    mode: RedactionMode,
) -> Result<(Vec<FieldValue>, CollectionLevels), ArcError> {
    let alg_id = alg.algorithm_id();
    let target = cold
        .get(alg_id)
        .ok_or(ArcError::MissingAlgorithmHash { algorithm: alg_id })?;
    let get = |hash: TreeHash| -> Result<Bytes, ArcError> {
        store
            .get(&hash)
            .map_err(|e| ArcError::Store(e.to_string()))?
            .ok_or(ArcError::MissingBlock(hash))
    };
    let root_block = get(target)?;
    let (kind, len, inner) = decode_list_root_body(expect_block(
        &root_block,
        BlockKind::collection_root_in(mode),
    )?)
    .map_err(decode_error)?;
    let inner = TreeHash::with_algorithm_id(alg_id, inner);
    let shape = CollectionShape::v3(kind, len, mode).map_err(decode_error)?;
    if opts.verify_hash {
        let actual = alg.hash_list_root(mode, kind, len, inner)?;
        if actual != target {
            return Err(ArcError::CorruptBlock {
                expected: target,
                actual,
            });
        }
    }
    if len != cold.len() {
        return Err(ArcError::DecodeBlock(format!(
            "list collection {target} holds {len} elements; its parent says {}",
            cold.len()
        )));
    }

    // Walk down level by level; every node must have the children count the shape fixes.
    let height = shape.height();
    let mut levels_top_down: Vec<Vec<TreeHash>> = vec![vec![inner]];
    for level in (1..=height).rev() {
        let parents = levels_top_down.last().expect("non-empty");
        let mut below = Vec::with_capacity(shape.level_len(level - 1));
        for (i, &node_hash) in parents.iter().enumerate() {
            let block = get(node_hash)?;
            let children =
                decode_list_node_body(expect_block(&block, BlockKind::collection_node_in(mode))?)
                    .map_err(decode_error)?;
            if children.len() != shape.node_children(level, i) {
                return Err(decode_error(RuleError::InvalidCollectionShape));
            }
            let children: Vec<TreeHash> = children
                .into_iter()
                .map(|c| TreeHash::with_algorithm_id(alg_id, c))
                .collect();
            if opts.verify_hash {
                let actual = alg.hash_list_node(mode, &children);
                if actual != node_hash {
                    return Err(ArcError::CorruptBlock {
                        expected: node_hash,
                        actual,
                    });
                }
            }
            below.extend(children);
        }
        levels_top_down.push(below);
    }
    let leaves = levels_top_down.pop().expect("leaf level");
    if leaves.len() != shape.leaf_count() {
        return Err(decode_error(RuleError::InvalidCollectionShape));
    }

    let mut items = Vec::with_capacity(len);
    match kind {
        LeafKind::Message => {
            items.extend(
                leaves
                    .iter()
                    .map(|&h| FieldValue::Message(NodeRef::cold(h))),
            );
        }
        LeafKind::Values => {
            for (leaf, &leaf_hash) in leaves.iter().enumerate() {
                let block = match store
                    .get(&leaf_hash)
                    .map_err(|e| ArcError::Store(e.to_string()))?
                {
                    Some(block) => block,
                    None => {
                        let stub = hidden_chunk(alg, store, mode, leaf_hash)?;
                        let count = shape.leaf_elements(leaf).1;
                        items.extend(std::iter::repeat_n(FieldValue::Stub(stub), count));
                        continue;
                    }
                };
                let body = expect_block(&block, BlockKind::collection_chunk_in(mode))?;
                if opts.verify_hash {
                    let actual = hash_list_chunk_body(alg, mode, body).map_err(decode_error)?;
                    if actual != leaf_hash {
                        return Err(ArcError::CorruptBlock {
                            expected: leaf_hash,
                            actual,
                        });
                    }
                }
                let values =
                    decode_list_chunk_body(body, opts.max_depth, mode).map_err(decode_error)?;
                if values.len() != shape.leaf_elements(leaf).1 {
                    return Err(decode_error(RuleError::InvalidCollectionShape));
                }
                items.extend(
                    values
                        .into_iter()
                        .map(|v| field_value_from_decoded(v, alg_id)),
                );
            }
        }
    }
    let levels = CollectionLevels::from_leaves(alg, shape, leaves)?;
    if levels.root() != target && opts.verify_hash {
        return Err(ArcError::CorruptBlock {
            expected: target,
            actual: levels.root(),
        });
    }
    Ok((items, levels))
}

/// The chunk stub standing for the value chunk leaf `leaf_hash` of a mode `PLAIN_HASH` list
/// collection whose block the store does not hold: found by its hidden chunk marker, which
/// must name `leaf_hash` (SPEC §4.4). Without a marker (or under mode `NONE`, which has no
/// hidden chunks) the block is missing: [`ArcError::MissingBlock`] naming the leaf.
pub(crate) fn hidden_chunk(
    alg: &dyn HasherAlg,
    store: &(impl BlockStore + ?Sized),
    mode: RedactionMode,
    leaf_hash: TreeHash,
) -> Result<Stub, ArcError> {
    if mode != RedactionMode::PlainHash {
        return Err(ArcError::MissingBlock(leaf_hash));
    }
    let marker = store
        .get(&hidden_chunk_key(alg, &leaf_hash))
        .map_err(|e| ArcError::Store(e.to_string()))?
        .ok_or(ArcError::MissingBlock(leaf_hash))?;
    let named = decode_hidden_chunk_body(expect_block(&marker, BlockKind::PlainHashHiddenChunk)?)
        .map_err(decode_error)?;
    let named = TreeHash::with_algorithm_id(alg.algorithm_id(), named);
    if named != leaf_hash {
        return Err(ArcError::CorruptBlock {
            expected: leaf_hash,
            actual: named,
        });
    }
    Ok(Stub::new(StubKind::Chunk, ColdRef::single(leaf_hash)))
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
    let decoded = rule_decode_node_block(input, opts.max_depth).map_err(decode_error)?;
    let mut fields = BTreeMap::new();
    for (k, v) in decoded.fields {
        fields.insert(k, field_value_from_decoded(v, AlgorithmId::SHA256));
    }
    ProtoNode::with_chunk_config(
        decoded.kind,
        decoded.mode,
        fields,
        decoded.unknown,
        chunk_config,
    )
}

fn node_from_decoded(
    decoded: DecodedNode,
    verified_hash: TreeHash,
    chunk_config: ChunkTreeConfig,
    alg: &dyn HasherAlg,
    opts: &DecodeOptions,
) -> Result<ProtoNode, ArcError> {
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
        let fv = match v {
            DecodedValue::MapCollection { len, digest } => {
                let target = TreeHash::with_algorithm_id(alg_id, digest);
                let mm = crate::merkle_collection::MerkleMap::from_cold_root(
                    target,
                    len,
                    alg,
                    chunk_config,
                )?;
                FieldValue::MerkleMap(Arc::new(mm))
            }
            other => field_value_from_decoded(other, alg_id),
        };
        fields.insert(k, fv);
    }
    let leaves_opt = if leaf_digests.is_empty() {
        None
    } else {
        Some(Arc::new(leaf_digests))
    };
    Ok(ProtoNode::from_parts_unchecked(
        decoded.kind,
        decoded.mode,
        chunk_config,
        opts.map_scheme,
        verified_hash,
        fields,
        decoded.unknown,
        leaves_opt,
    ))
}

pub(crate) fn field_value_from_decoded(v: DecodedValue, alg_id: AlgorithmId) -> FieldValue {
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
        DecodedValue::Collection { len, digest } => FieldValue::ColdRepeated(
            ColdCollection::single(TreeHash::with_algorithm_id(alg_id, digest), len),
        ),
        DecodedValue::Stub { kind, digest } => FieldValue::Stub(Stub::new(
            StubKind::Value(kind),
            ColdRef::single(TreeHash::with_algorithm_id(alg_id, digest)),
        )),
        other => unreachable!("unexpected DecodedValue variant: {other:?}"),
    }
}
