// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use protoarc_rule::{ChunkTreeConfig, RedactionMode, TreeHash};

use crate::node::ProtoNode;
use crate::store::{BlockStore, StoreError};

const DEFAULT_CACHE_SHARDS: usize = 16;

/// Deterministic shard key extractor avoiding randomized `RandomState` hashing
/// so shard routing and eviction stats are reproducible across processes and zkVM runs.
trait ShardKey: Ord + Clone {
    fn shard_seed(&self) -> u64;
}

impl ShardKey for TreeHash {
    #[inline]
    fn shard_seed(&self) -> u64 {
        let b = self.as_bytes();
        u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
    }
}

/// Runtime hit, miss, eviction, and residency telemetry for [`CachedBlockStore`] and [`NodeCache`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CacheStats {
    pub hits: u64,
    pub misses: u64,
    pub inserts: u64,
    pub evictions: u64,
    pub bytes_used: usize,
    pub entries: usize,
}

impl CacheStats {
    /// Fraction of cache lookups satisfied without hitting the backing store (`0.0..=1.0`).
    pub fn hit_rate(&self) -> f64 {
        let total = self.hits.saturating_add(self.misses);
        if total == 0 {
            0.0
        } else {
            self.hits as f64 / total as f64
        }
    }
}

struct ShardEntry<V> {
    value: V,
    bytes: usize,
    stamp: u64,
}

struct LruShard<K, V> {
    map: BTreeMap<K, ShardEntry<V>>,
    order: VecDeque<(K, u64)>,
    next_stamp: u64,
    bytes_used: usize,
    max_bytes: usize,
}

impl<K: Ord + Clone, V: Clone> LruShard<K, V> {
    fn new(max_bytes: usize) -> Self {
        Self {
            map: BTreeMap::new(),
            order: VecDeque::new(),
            next_stamp: 1,
            bytes_used: 0,
            max_bytes,
        }
    }

    #[inline]
    fn alloc_stamp(&mut self) -> u64 {
        let g = self.next_stamp;
        self.next_stamp = self.next_stamp.wrapping_add(1).max(1);
        g
    }

    fn compact_if_needed(&mut self) {
        if self.order.len() <= self.map.len().saturating_mul(4).saturating_add(64) {
            return;
        }
        let mut live: Vec<(K, u64)> = self.map.iter().map(|(k, e)| (k.clone(), e.stamp)).collect();
        live.sort_unstable_by_key(|(_, g)| *g);
        self.order.clear();
        self.order.extend(live);
    }

    fn get(&mut self, key: &K) -> Option<V> {
        let stamp = self.alloc_stamp();
        let val = {
            let entry = self.map.get_mut(key)?;
            entry.stamp = stamp;
            entry.value.clone()
        };
        self.order.push_back((key.clone(), stamp));
        self.compact_if_needed();
        Some(val)
    }

    fn peek(&self, key: &K) -> bool {
        self.map.contains_key(key)
    }

    /// Returns `(inserted_new, evicted_count, added_bytes, removed_bytes)`.
    fn insert(&mut self, key: K, value: V, bytes: usize) -> (bool, u64, usize, usize) {
        if self.max_bytes == 0 || bytes > self.max_bytes {
            return (false, 0, 0, 0);
        }

        let stamp = self.alloc_stamp();
        if let Some(existing) = self.map.get_mut(&key) {
            let old_bytes = existing.bytes;
            existing.value = value;
            existing.bytes = bytes;
            existing.stamp = stamp;
            self.bytes_used = self
                .bytes_used
                .saturating_sub(old_bytes)
                .saturating_add(bytes);
            self.order.push_back((key, stamp));
            let (ev_cnt, ev_bytes) = self.evict_to_budget();
            self.compact_if_needed();
            return (false, ev_cnt, bytes, old_bytes.saturating_add(ev_bytes));
        }

        let (mut ev_cnt, mut ev_bytes) = self.evict_for_additional(bytes);
        self.map.insert(
            key.clone(),
            ShardEntry {
                value,
                bytes,
                stamp,
            },
        );
        self.order.push_back((key, stamp));
        self.bytes_used = self.bytes_used.saturating_add(bytes);
        let (post_cnt, post_bytes) = self.evict_to_budget();
        ev_cnt += post_cnt;
        ev_bytes = ev_bytes.saturating_add(post_bytes);
        self.compact_if_needed();
        (true, ev_cnt, bytes, ev_bytes)
    }

    fn evict_for_additional(&mut self, additional: usize) -> (u64, usize) {
        let target = self.max_bytes.saturating_sub(additional);
        self.evict_while(|used| used > target)
    }

    fn evict_to_budget(&mut self) -> (u64, usize) {
        let max_bytes = self.max_bytes;
        self.evict_while(|used| used > max_bytes)
    }

    fn evict_while(&mut self, mut pred: impl FnMut(usize) -> bool) -> (u64, usize) {
        let mut evicted_count = 0u64;
        let mut evicted_bytes = 0usize;
        while pred(self.bytes_used) {
            let Some((k, stamp)) = self.order.pop_front() else {
                break;
            };
            let is_live = self.map.get(&k).is_some_and(|e| e.stamp == stamp);
            if is_live && let Some(removed) = self.map.remove(&k) {
                self.bytes_used = self.bytes_used.saturating_sub(removed.bytes);
                evicted_count += 1;
                evicted_bytes = evicted_bytes.saturating_add(removed.bytes);
            }
        }
        (evicted_count, evicted_bytes)
    }

    fn clear(&mut self) {
        self.map.clear();
        self.order.clear();
        self.bytes_used = 0;
    }
}

struct ShardedLru<K, V> {
    shards: Vec<Mutex<LruShard<K, V>>>,
    canary_instance_salt: u64,
    hits: AtomicU64,
    misses: AtomicU64,
    inserts: AtomicU64,
    evictions: AtomicU64,
    bytes_used: AtomicUsize,
    entries: AtomicUsize,
}

impl<K: ShardKey, V: Clone> ShardedLru<K, V> {
    fn new(max_bytes: usize, num_shards: usize) -> Self {
        static INSTANCE_SEQ: AtomicU64 = AtomicU64::new(0);
        let n = num_shards.max(1);
        let base_cap = max_bytes / n;
        let rem = max_bytes % n;
        let shards = (0..n)
            .map(|i| {
                let cap = base_cap + usize::from(i < rem);
                Mutex::new(LruShard::new(cap))
            })
            .collect();
        Self {
            shards,
            canary_instance_salt: INSTANCE_SEQ.fetch_add(1, Ordering::Relaxed),
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
            inserts: AtomicU64::new(0),
            evictions: AtomicU64::new(0),
            bytes_used: AtomicUsize::new(0),
            entries: AtomicUsize::new(0),
        }
    }

    #[inline]
    fn shard_idx(&self, key: &K) -> usize {
        let base = key.shard_seed();
        if protoarc_rule::sim::mutated(protoarc_rule::sim::Canary::SkipDeterministicCacheSharding) {
            // Simulate non-deterministic per-instance RandomState sharding causing different
            // shard-collision/eviction profiles across identical runs.
            if self.canary_instance_salt % 2 == 1 {
                return 0;
            }
        }
        (base % (self.shards.len() as u64)) as usize
    }

    #[inline]
    fn get_matching(&self, key: &K, accept: impl FnOnce(&V) -> bool) -> Option<V> {
        let idx = self.shard_idx(key);
        let mut guard = self.shards[idx].lock().expect("cache shard poisoned");
        if let Some(val) = guard.get(key)
            && accept(&val)
        {
            self.hits.fetch_add(1, Ordering::Relaxed);
            return Some(val);
        }
        self.misses.fetch_add(1, Ordering::Relaxed);
        None
    }

    #[inline]
    fn peek(&self, key: &K) -> bool {
        let idx = self.shard_idx(key);
        self.shards[idx]
            .lock()
            .expect("cache shard poisoned")
            .peek(key)
    }

    fn insert(&self, key: K, value: V, bytes: usize) {
        let idx = self.shard_idx(&key);
        let (inserted_new, ev_cnt, added_bytes, removed_bytes) = {
            let mut guard = self.shards[idx].lock().expect("cache shard poisoned");
            guard.insert(key, value, bytes)
        };
        if inserted_new {
            self.inserts.fetch_add(1, Ordering::Relaxed);
        }
        if ev_cnt > 0 {
            self.evictions.fetch_add(ev_cnt, Ordering::Relaxed);
        }
        let added_entries = usize::from(inserted_new);
        let removed_entries = usize::try_from(ev_cnt).unwrap_or(usize::MAX);
        if added_entries > removed_entries {
            self.entries
                .fetch_add(added_entries - removed_entries, Ordering::Relaxed);
        } else if removed_entries > added_entries {
            self.entries
                .fetch_sub(removed_entries - added_entries, Ordering::Relaxed);
        }
        if added_bytes > removed_bytes {
            self.bytes_used
                .fetch_add(added_bytes - removed_bytes, Ordering::Relaxed);
        } else if removed_bytes > added_bytes {
            self.bytes_used
                .fetch_sub(removed_bytes - added_bytes, Ordering::Relaxed);
        }
    }

    fn stats(&self) -> CacheStats {
        CacheStats {
            hits: self.hits.load(Ordering::Relaxed),
            misses: self.misses.load(Ordering::Relaxed),
            inserts: self.inserts.load(Ordering::Relaxed),
            evictions: self.evictions.load(Ordering::Relaxed),
            bytes_used: self.bytes_used.load(Ordering::Relaxed),
            entries: self.entries.load(Ordering::Relaxed),
        }
    }

    fn clear(&self) {
        for shard in &self.shards {
            shard.lock().expect("cache shard poisoned").clear();
        }
        self.bytes_used.store(0, Ordering::Relaxed);
        self.entries.store(0, Ordering::Relaxed);
    }
}

/// Bounded, sharded memcached-style read-through / write-through cache wrapping any [`BlockStore`].
///
/// Content-addressed [`TreeHash`] keys are immutable, so cached entries never require invalidation.
pub struct CachedBlockStore<S: BlockStore + ?Sized> {
    inner: Arc<S>,
    lru: ShardedLru<TreeHash, Arc<[u8]>>,
}

impl<S: BlockStore + ?Sized> std::fmt::Debug for CachedBlockStore<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CachedBlockStore")
            .field("stats", &self.stats())
            .finish_non_exhaustive()
    }
}

impl<S: BlockStore + ?Sized> CachedBlockStore<S> {
    /// Wrap `inner` with an in-memory 16-shard byte-budget LRU block cache.
    pub fn new(inner: Arc<S>, max_bytes: usize) -> Self {
        Self::with_shards(inner, max_bytes, DEFAULT_CACHE_SHARDS)
    }

    /// Wrap `inner` with an explicit shard count and byte budget.
    pub fn with_shards(inner: Arc<S>, max_bytes: usize, num_shards: usize) -> Self {
        Self {
            inner,
            lru: ShardedLru::new(max_bytes, num_shards),
        }
    }

    /// Underlying backing [`BlockStore`].
    pub fn inner(&self) -> &Arc<S> {
        &self.inner
    }

    /// Current cache statistics.
    pub fn stats(&self) -> CacheStats {
        self.lru.stats()
    }

    /// Evict all cached blocks (leaving backing store intact).
    pub fn clear(&self) {
        self.lru.clear();
    }
}

impl<S: BlockStore + ?Sized> BlockStore for CachedBlockStore<S> {
    fn get(&self, hash: &TreeHash) -> Result<Option<Arc<[u8]>>, StoreError> {
        if let Some(hit) = self.lru.get_matching(hash, |_| true) {
            return Ok(Some(hit));
        }
        let fetched = self.inner.get(hash)?;
        if let Some(ref bytes) = fetched {
            self.lru.insert(*hash, Arc::clone(bytes), bytes.len());
        }
        Ok(fetched)
    }

    fn put(&self, hash: TreeHash, bytes: Arc<[u8]>) -> Result<(), StoreError> {
        self.inner.put(hash, Arc::clone(&bytes))?;
        let len = bytes.len();
        self.lru.insert(hash, bytes, len);
        Ok(())
    }

    fn contains(&self, hash: &TreeHash) -> Result<bool, StoreError> {
        if self.lru.peek(hash) {
            return Ok(true);
        }
        self.inner.contains(hash)
    }

    fn get_many(&self, hashes: &[TreeHash]) -> Result<Vec<Option<Arc<[u8]>>>, StoreError> {
        let mut results: Vec<Option<Arc<[u8]>>> = vec![None; hashes.len()];
        let mut miss_indices = Vec::new();
        let mut miss_hashes = Vec::new();
        for (i, h) in hashes.iter().enumerate() {
            if let Some(hit) = self.lru.get_matching(h, |_| true) {
                results[i] = Some(hit);
            } else {
                miss_indices.push(i);
                miss_hashes.push(*h);
            }
        }
        if !miss_hashes.is_empty() {
            let fetched = self.inner.get_many(&miss_hashes)?;
            for ((idx, hash), block) in miss_indices.into_iter().zip(miss_hashes).zip(fetched) {
                if let Some(ref bytes) = block {
                    self.lru.insert(hash, Arc::clone(bytes), bytes.len());
                }
                results[idx] = block;
            }
        }
        Ok(results)
    }

    fn put_many(&self, blocks: &[(TreeHash, Arc<[u8]>)]) -> Result<(), StoreError> {
        self.inner.put_many(blocks)?;
        for (hash, bytes) in blocks {
            self.lru.insert(*hash, Arc::clone(bytes), bytes.len());
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct NodeCacheKey {
    hash: TreeHash,
    chunk_config: ChunkTreeConfig,
    mode: RedactionMode,
}

impl ShardKey for NodeCacheKey {
    #[inline]
    fn shard_seed(&self) -> u64 {
        self.hash
            .shard_seed()
            .wrapping_add((self.mode.as_u8() as u64).rotate_left(7))
            .wrapping_add((self.chunk_config.chunk_size as u64).rotate_left(13))
    }
}

#[derive(Clone)]
struct CachedProtoNode {
    node: Arc<ProtoNode>,
    verified: bool,
}

/// Bounded, sharded decoded-`ProtoNode` cache (`(TreeHash, ChunkTreeConfig, RedactionMode) -> Arc<ProtoNode>`).
///
/// Tracks whether each cached node passed block-digest verification so untrusted callers never
/// reuse an unverified entry, and includes [`RedactionMode`] in the cache key so `NONE` and
/// `PLAIN_HASH` views stay isolated.
pub struct NodeCache {
    lru: ShardedLru<NodeCacheKey, CachedProtoNode>,
}

impl std::fmt::Debug for NodeCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NodeCache")
            .field("stats", &self.stats())
            .finish_non_exhaustive()
    }
}

impl NodeCache {
    /// Construct a 16-shard [`NodeCache`] bounded by `max_bytes`.
    pub fn new(max_bytes: usize) -> Self {
        Self::with_shards(max_bytes, DEFAULT_CACHE_SHARDS)
    }

    /// Construct a [`NodeCache`] with explicit shard count and byte budget.
    pub fn with_shards(max_bytes: usize, num_shards: usize) -> Self {
        Self {
            lru: ShardedLru::new(max_bytes, num_shards),
        }
    }

    /// Look up a cached decoded node. If `require_verified` is `true`, entries inserted with
    /// `verified == false` are skipped as cache misses.
    pub fn get(
        &self,
        hash: TreeHash,
        chunk_config: ChunkTreeConfig,
        mode: RedactionMode,
        require_verified: bool,
    ) -> Option<Arc<ProtoNode>> {
        let lookup_mode = if protoarc_rule::sim::mutated(
            protoarc_rule::sim::Canary::SkipNodeCacheModeIsolation,
        ) {
            RedactionMode::None
        } else {
            mode
        };
        let key = NodeCacheKey {
            hash,
            chunk_config,
            mode: lookup_mode,
        };
        let enforce_verified = require_verified
            && !protoarc_rule::sim::mutated(protoarc_rule::sim::Canary::SkipNodeCacheVerifiedCheck);
        self.lru
            .get_matching(&key, |entry| !enforce_verified || entry.verified)
            .map(|entry| entry.node)
    }

    /// Insert a decoded node weighted by `encoded_bytes`.
    pub fn insert(
        &self,
        hash: TreeHash,
        chunk_config: ChunkTreeConfig,
        mode: RedactionMode,
        node: Arc<ProtoNode>,
        encoded_bytes: usize,
        verified: bool,
    ) {
        let key = NodeCacheKey {
            hash,
            chunk_config,
            mode,
        };
        self.lru
            .insert(key, CachedProtoNode { node, verified }, encoded_bytes);
    }

    /// Current cache statistics.
    pub fn stats(&self) -> CacheStats {
        self.lru.stats()
    }

    /// Clear all cached decoded nodes.
    pub fn clear(&self) {
        self.lru.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::MemStore;

    #[test]
    fn sharded_cache_eviction_is_deterministic_across_instances() {
        let run = || {
            let store = Arc::new(MemStore::new());
            let cache = CachedBlockStore::with_shards(store, 256, 4);
            for i in 0u8..48 {
                let mut bytes = [0u8; 32];
                bytes[0] = i;
                bytes[1] = i.wrapping_mul(37);
                let h = TreeHash::sha256(bytes);
                let payload: Arc<[u8]> = Arc::from(vec![i; 24].into_boxed_slice());
                cache.put(h, payload).unwrap();
            }
            for i in 0u8..48 {
                let mut bytes = [0u8; 32];
                bytes[0] = i;
                bytes[1] = i.wrapping_mul(37);
                let _ = cache.get(&TreeHash::sha256(bytes)).unwrap();
            }
            cache.stats()
        };
        let s1 = run();
        let s2 = run();
        assert_eq!(s1, s2);
        assert!(s1.evictions > 0);
    }
}
