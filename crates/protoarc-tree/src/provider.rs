// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! ProtoArc 0.5 pluggable storage provider traits, atomic manifests, and in-memory provider.
//!
//! Splits immutable reads ([`BlockReader`], [`DynBorrowedBlockReader`], [`BorrowedBlockReader`],
//! [`SnapshotView`]) from writes ([`BlockWriter`], [`WriteTransaction`], [`BulkIngestWriter`])
//! and lifecycle/retention ([`StorageProvider`]).
//!
//! # Hold & Durable Retention
//!
//! Reachability protection is unified under two explicit holds:
//! - **Volatile holds**: active [`SnapshotView`] handles pin the transitive DAG closure of every
//!   manifest visible when the snapshot was taken until the view is dropped.
//! - **Durable holds**: [`PublishedManifest::pinned_roots`] and
//!   [`PublishedManifest::delivery_roots`] survive crash/reopen and protect their transitive DAG
//!   closures across [`StorageProvider::reclaim_unreachable`] until superseded or acknowledged.
//!
//! # Closed-Index Reclamation
//!
//! [`StorageProvider::reclaim_unreachable`] atomically removes every unreachable block from the
//! logical index so that unreachable parent blocks cannot survive as zombies whose children were
//! already reclaimed.

#[cfg(any(feature = "mmap-protected-slab", test))]
use std::collections::BTreeSet;
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};

use bytes::Bytes;
use thiserror::Error;

#[cfg(any(feature = "mmap-protected-slab", test))]
use protoarc_rule::RuleError;
use protoarc_rule::{
    AlgorithmId, BlockKind, DEFAULT_MAX_DECODE_DEPTH, DecodedValue, HasherAlg, LeafKind,
    RedactionMode, TreeHash, decode_hidden_chunk_body, decode_list_chunk_body,
    decode_list_node_body, decode_list_root_body, decode_map_root_body,
    decode_node_block_any_map_scheme, hash_list_chunk_body, hash_map_radix16_root_dyn,
    hidden_chunk_key, varint, verify_stored_block,
};

use crate::cache::CachedBlockStore;
use crate::node::{ArcError, ProtoArc};
use crate::profile::builtin_hasher;
use crate::store::{
    BlockStore, CountingBlockStore, DEFAULT_SHARD_COUNT, MemBlockEntry, MemStore,
    ShardedBlockStore, StoreError, dehydrate_node_with,
};

// ---------------------------------------------------------------------------
// Core Split Read / Write Capability Traits
// ---------------------------------------------------------------------------

/// Core immutable read interface (object-safe; zero mutation surface).
///
/// Returns [`bytes::Bytes`] for O(1) ref-counted cloning and zero-copy ownership of mmap slabs
/// (`FrozenLeaf`), LSM slices (`fjall::UserValue`), and network buffers.
pub trait BlockReader: Send + Sync {
    /// Retrieve the encoded block bytes for `hash`, or `Ok(None)` if absent.
    fn get(&self, hash: &TreeHash) -> Result<Option<Bytes>, StoreError>;

    /// Return `Ok(true)` if `hash` is present in this reader's logical view.
    fn contains(&self, hash: &TreeHash) -> Result<bool, StoreError> {
        Ok(self.get(hash)?.is_some())
    }

    /// Retrieve multiple blocks in one batch.
    fn get_many(&self, hashes: &[TreeHash]) -> Result<Vec<Option<Bytes>>, StoreError> {
        hashes.iter().map(|h| self.get(h)).collect()
    }

    /// Check existence of multiple blocks in one batch.
    fn contains_many(&self, hashes: &[TreeHash]) -> Result<Vec<bool>, StoreError> {
        hashes.iter().map(|h| self.contains(h)).collect()
    }
}

/// Dyn-compatible borrowed read interface (erased callback; zero GATs, zero generic methods).
///
/// Allows zero-copy access to `MmapProtectedSlab`, `redb`, `CasArena`, and in-memory slabs through
/// `&dyn DynBorrowedBlockReader`.
pub trait DynBorrowedBlockReader: BlockReader {
    /// Invoke `f` with borrowed block bytes if present; returns `Ok(true)` if found.
    fn get_with(&self, hash: &TreeHash, f: &mut dyn FnMut(&[u8])) -> Result<bool, StoreError>;
}

/// Statically dispatched borrowed read interface (typed guard + generic return value).
pub trait BorrowedBlockReader: BlockReader {
    type Guard<'a>: AsRef<[u8]>
    where
        Self: 'a;

    /// Borrow the block bytes for `hash` behind a provider guard.
    fn get_borrowed<'a>(&'a self, hash: &TreeHash) -> Result<Option<Self::Guard<'a>>, StoreError>;

    /// Run `f` on the borrowed bytes for `hash`, if present.
    fn with_block<R>(
        &self,
        hash: &TreeHash,
        f: impl FnOnce(&[u8]) -> R,
    ) -> Result<Option<R>, StoreError> {
        Ok(self.get_borrowed(hash)?.map(|g| f(g.as_ref())))
    }
}

/// Provider-optional locality metadata passed on writes.
///
/// Pure physical optimization: the canonical ProtoArc `TreeHash` remains authoritative because a
/// shared subtree may appear at multiple logical locations.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct LocalityHint {
    pub namespace_id: u64,
    pub depth: u8,
    pub key_prefix: [u8; 8],
}

/// Borrowed block descriptor for zero-allocation batch writes and `CasArena` promotion.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BorrowedBlock<'a> {
    pub hash: TreeHash,
    pub bytes: &'a [u8],
    /// Optional explicit child hashes for DAG reachability when `bytes` is not self-describing
    /// (ProtoArc `PA3*`/`PH3*` blocks are also parsed automatically during GC).
    pub children: &'a [TreeHash],
    pub hint: LocalityHint,
}

impl<'a> BorrowedBlock<'a> {
    /// Construct a `BorrowedBlock` with empty explicit children and default locality hint.
    pub const fn new(hash: TreeHash, bytes: &'a [u8]) -> Self {
        Self {
            hash,
            bytes,
            children: &[],
            hint: LocalityHint {
                namespace_id: 0,
                depth: 0,
                key_prefix: [0u8; 8],
            },
        }
    }

    /// Attach explicit child edges for reachability tracing.
    pub const fn with_children(mut self, children: &'a [TreeHash]) -> Self {
        self.children = children;
        self
    }

    /// Attach a physical locality hint.
    pub const fn with_hint(mut self, hint: LocalityHint) -> Self {
        self.hint = hint;
        self
    }
}

/// Core mutable write interface (object-safe; separate from [`BlockReader`]).
pub trait BlockWriter: Send + Sync {
    /// Persist a single borrowed block.
    fn put_borrowed(&self, block: BorrowedBlock<'_>) -> Result<(), StoreError>;

    /// Persist a batch of borrowed blocks.
    fn put_many_borrowed(&self, blocks: &[BorrowedBlock<'_>]) -> Result<(), StoreError> {
        for b in blocks {
            self.put_borrowed(*b)?;
        }
        Ok(())
    }

    /// Dehydration short-circuit (fail-closed default: returns `Ok(false)`).
    ///
    /// Returns `Ok(true)` ONLY when `hash` AND its entire transitive closure are guaranteed to
    /// stay live for the lifetime of this writer/handle. A generic or reclaimable store must NOT
    /// default this to raw `contains()`.
    fn try_retain(&self, _hash: &TreeHash) -> Result<bool, StoreError> {
        Ok(false)
    }
}

// ---------------------------------------------------------------------------
// Durability, Verification, Manifests, Snapshots, Transactions, and Provider
// ---------------------------------------------------------------------------

/// Explicit commit durability policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SyncMode {
    /// Committed atomically in process memory / unsealed buffers; crash recovers last `Synced`.
    Buffered,
    /// `fsync` / `sync_all` completed before returning; crash recovers this generation.
    Synced,
}

/// Integrity verification policy on reopen or explicit audit.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum VerifyMode {
    /// Check structural index/file metadata only (fast reopen, no block hashing).
    #[default]
    TrustedMetadata,
    /// Check structural metadata on open and verify each block's digest when read.
    OnRead,
    /// Hash and verify every live block in the store against its `TreeHash`.
    FullScan,
}

/// Opaque identifier of a pinned point-in-time [`SnapshotView`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SnapshotId(pub u64);

/// Receipt returned by a successful [`WriteTransaction::commit`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct CommitReceipt {
    /// Monotonically increasing logical commit sequence number.
    pub commit_seq: u64,
    /// Durability mode satisfied by this commit.
    pub sync: SyncMode,
    /// Number of blocks written in this transaction.
    pub blocks_written: usize,
    /// Number of manifests published or deleted in this transaction.
    pub manifests_changed: usize,
}

/// Atomic, provider-opaque root manifest published inside a [`WriteTransaction`].
///
/// ProtoArc stays agnostic to consumer schemas (such as database checkpoints or simulation state),
/// while [`Self::pinned_roots`] and [`Self::delivery_roots`] tell the storage provider which
/// top-level DAG roots must remain reachable across crashes and reclamation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublishedManifest {
    /// Caller-managed monotonic generation for optimistic CAS updates.
    pub generation: u64,
    /// Opaque schema/format tag owned by the caller (e.g. `"app-state-checkpoint/1"`).
    pub format_tag: String,
    /// Top-level ProtoArc roots anchored by this manifest (durable hold).
    pub pinned_roots: Vec<TreeHash>,
    /// Outstanding cross-Frontier / outbox delivery dependency roots (durable hold).
    ///
    /// A volatile [`SnapshotView`] alone cannot protect a durable outbox across crash +
    /// compaction; anchoring pending delivery dependencies here guarantees their full DAG
    /// closure survives until acknowledged and cleared in a subsequent transaction.
    pub delivery_roots: Vec<TreeHash>,
    /// Opaque caller-defined manifest payload.
    pub payload: Bytes,
}

impl PublishedManifest {
    /// Construct a new `PublishedManifest` with empty `delivery_roots`.
    pub fn new(
        generation: u64,
        format_tag: impl Into<String>,
        pinned_roots: Vec<TreeHash>,
        payload: impl Into<Bytes>,
    ) -> Self {
        Self {
            generation,
            format_tag: format_tag.into(),
            pinned_roots,
            delivery_roots: Vec::new(),
            payload: payload.into(),
        }
    }

    /// Attach durable outstanding delivery dependency roots to this manifest.
    pub fn with_delivery_roots(mut self, delivery_roots: Vec<TreeHash>) -> Self {
        self.delivery_roots = delivery_roots;
        self
    }

    /// Iterator over every root durably held by this manifest (`pinned_roots` + `delivery_roots`).
    pub fn all_held_roots(&self) -> impl Iterator<Item = TreeHash> + '_ {
        self.pinned_roots
            .iter()
            .chain(self.delivery_roots.iter())
            .copied()
    }

    /// Encode this manifest into deterministic binary format (`PAM1` v1, zero `serde`).
    pub fn encode_v1(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(
            4 + 8
                + 4
                + self.format_tag.len()
                + 4
                + self.pinned_roots.len() * 33
                + 4
                + self.delivery_roots.len() * 33
                + 4
                + self.payload.len(),
        );
        buf.extend_from_slice(b"PAM1");
        buf.extend_from_slice(&self.generation.to_le_bytes());
        write_len_bytes_pub(&mut buf, self.format_tag.as_bytes());
        write_hash_vec_pub(&mut buf, &self.pinned_roots);
        write_hash_vec_pub(&mut buf, &self.delivery_roots);
        write_len_bytes_pub(&mut buf, &self.payload);
        buf
    }

    /// Decode a [`PublishedManifest`] previously encoded with [`Self::encode_v1`].
    pub fn decode_v1(mut input: &[u8]) -> Result<Self, ProviderError> {
        if input.len() < 4 || &input[..4] != b"PAM1" {
            return Err(ProviderError::CorruptManifestStore(
                "bad PAM1 manifest magic".into(),
            ));
        }
        input = &input[4..];
        let generation = read_u64_pub(&mut input)?;
        let format_tag = String::from_utf8(read_len_bytes_pub(&mut input)?.to_vec())
            .map_err(|_| ProviderError::CorruptManifestStore("invalid utf-8 format_tag".into()))?;
        let pinned_roots = read_hash_vec_pub(&mut input)?;
        let delivery_roots = read_hash_vec_pub(&mut input)?;
        let payload = Bytes::copy_from_slice(read_len_bytes_pub(&mut input)?);
        if !input.is_empty() {
            return Err(ProviderError::CorruptManifestStore(
                "trailing bytes after PAM1 manifest".into(),
            ));
        }
        Ok(Self {
            generation,
            format_tag,
            pinned_roots,
            delivery_roots,
            payload,
        })
    }
}

/// Encode a `TreeHash` list into deterministic binary format (for provider `EDGES` tables).
pub fn encode_hash_vec(hashes: &[TreeHash]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(4 + hashes.len() * 33);
    write_hash_vec_pub(&mut buf, hashes);
    buf
}

/// Decode a `TreeHash` list previously encoded with [`encode_hash_vec`].
pub fn decode_hash_vec(mut input: &[u8]) -> Result<Vec<TreeHash>, ProviderError> {
    let out = read_hash_vec_pub(&mut input)?;
    if !input.is_empty() {
        return Err(ProviderError::CorruptManifestStore(
            "trailing bytes after hash vec".into(),
        ));
    }
    Ok(out)
}

fn write_len_bytes_pub(buf: &mut Vec<u8>, bytes: &[u8]) {
    buf.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
    buf.extend_from_slice(bytes);
}

fn write_hash_pub(buf: &mut Vec<u8>, h: TreeHash) {
    buf.push(h.algorithm_id().as_u8());
    buf.extend_from_slice(h.as_bytes());
}

fn write_hash_vec_pub(buf: &mut Vec<u8>, hashes: &[TreeHash]) {
    buf.extend_from_slice(&(hashes.len() as u32).to_le_bytes());
    for &h in hashes {
        write_hash_pub(buf, h);
    }
}

fn read_u32_pub(cur: &mut &[u8]) -> Result<u32, ProviderError> {
    if cur.len() < 4 {
        return Err(ProviderError::CorruptManifestStore(
            "unexpected eof (u32)".into(),
        ));
    }
    let v = u32::from_le_bytes(cur[..4].try_into().expect("4 bytes"));
    *cur = &cur[4..];
    Ok(v)
}

fn read_u64_pub(cur: &mut &[u8]) -> Result<u64, ProviderError> {
    if cur.len() < 8 {
        return Err(ProviderError::CorruptManifestStore(
            "unexpected eof (u64)".into(),
        ));
    }
    let v = u64::from_le_bytes(cur[..8].try_into().expect("8 bytes"));
    *cur = &cur[8..];
    Ok(v)
}

fn read_len_bytes_pub<'a>(cur: &mut &'a [u8]) -> Result<&'a [u8], ProviderError> {
    let len = read_u32_pub(cur)? as usize;
    if cur.len() < len {
        return Err(ProviderError::CorruptManifestStore(
            "unexpected eof (bytes)".into(),
        ));
    }
    let (head, tail) = cur.split_at(len);
    *cur = tail;
    Ok(head)
}

fn read_hash_pub(cur: &mut &[u8]) -> Result<TreeHash, ProviderError> {
    if cur.len() < 33 {
        return Err(ProviderError::CorruptManifestStore(
            "unexpected eof (hash)".into(),
        ));
    }
    let alg = AlgorithmId::from_u8(cur[0])
        .map_err(|e| ProviderError::CorruptManifestStore(format!("invalid algorithm id: {e}")))?;
    let mut bytes = [0u8; 32];
    bytes.copy_from_slice(&cur[1..33]);
    *cur = &cur[33..];
    Ok(TreeHash::with_algorithm_id(alg, bytes))
}

fn read_hash_vec_pub(cur: &mut &[u8]) -> Result<Vec<TreeHash>, ProviderError> {
    let count = read_u32_pub(cur)? as usize;
    let mut out = Vec::with_capacity(count.min(4096));
    for _ in 0..count {
        out.push(read_hash_pub(cur)?);
    }
    Ok(out)
}

/// Options controlling [`StorageProvider::reclaim_unreachable`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReclaimOptions {
    /// Additional roots to keep live for this reclamation pass (e.g. in-flight transfers).
    pub extra_retained_roots: Vec<TreeHash>,
    /// Durability mode for persisting closed-index reclamation updates.
    pub sync: Option<SyncMode>,
}

/// Summary reported by [`StorageProvider::reclaim_unreachable`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ReclaimReport {
    /// Number of blocks retained as reachable from manifests, delivery holds, active snapshots,
    /// or `extra_retained_roots`.
    pub blocks_retained: usize,
    /// Number of unreachable blocks logically removed from the index in this pass.
    pub blocks_reclaimed: usize,
    /// Estimated payload bytes reclaimed in this pass.
    pub bytes_reclaimed: u64,
}

/// Summary reported by [`StorageProvider::verify`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VerifyReport {
    pub mode: VerifyMode,
    pub blocks_checked: usize,
    pub manifests_checked: usize,
}

/// Errors specific to storage provider validation, integrity, and manifest encoding.
#[non_exhaustive]
#[derive(Debug, Error)]
pub enum ProviderError {
    #[error("storage provider lock poisoned")]
    Poisoned,
    #[error("immutable snapshot view does not permit writes")]
    ReadOnlySnapshot,
    #[error("missing block {0} in closure")]
    MissingBlock(TreeHash),
    #[error("corrupt stored block {hash}: {reason}")]
    CorruptBlock { hash: TreeHash, reason: String },
    #[error("corrupt manifest store: {0}")]
    CorruptManifestStore(String),
    #[error("unsupported hash algorithm {0} during block verification")]
    UnsupportedAlgorithm(AlgorithmId),
}

/// Immutable, pinned point-in-time view over blocks and published manifests.
///
/// Inherits ONLY [`BlockReader`] (zero mutation surface). Dropping a `SnapshotView` releases its
/// volatile reachability hold on the provider.
pub trait SnapshotView: BlockReader {
    fn snapshot_id(&self) -> SnapshotId;
    fn get_manifest(&self, name: &str) -> Result<Option<PublishedManifest>, StoreError>;
    fn list_manifests(&self, prefix: &str) -> Result<Vec<(String, PublishedManifest)>, StoreError>;

    /// Optional native ordered secondary-index capability (Layout 3 acceleration).
    ///
    /// Providers without a native ordered B-tree index return `None`, and callers using
    /// [`SnapshotOrderedView`](crate::ordered::SnapshotOrderedView) transparently fall back to
    /// lazy `ColdOrderedView` traversal over canonical `PA3B` blocks.
    fn as_ordered_reader(&self) -> Option<&dyn crate::ordered::OrderedReader> {
        None
    }
}

/// Atomic multi-block + multi-manifest write transaction.
///
/// Dropping a `WriteTransaction` without calling [`Self::commit`] aborts all staged blocks and
/// manifest updates cleanly.
pub trait WriteTransaction {
    fn put_block(&mut self, block: BorrowedBlock<'_>) -> Result<(), StoreError>;

    fn put_blocks(&mut self, blocks: &[BorrowedBlock<'_>]) -> Result<(), StoreError> {
        for b in blocks {
            self.put_block(*b)?;
        }
        Ok(())
    }

    fn publish_manifest(
        &mut self,
        name: &str,
        manifest: &PublishedManifest,
    ) -> Result<(), StoreError>;

    /// Optimistic compare-and-swap manifest publication.
    ///
    /// Returns `Ok(true)` and stages `manifest` if the current manifest's `generation` equals
    /// `expected_gen` (`None` requires absence); returns `Ok(false)` without modifying staged
    /// state otherwise.
    fn cas_manifest(
        &mut self,
        name: &str,
        expected_gen: Option<u64>,
        manifest: &PublishedManifest,
    ) -> Result<bool, StoreError>;

    fn delete_manifest(&mut self, name: &str) -> Result<(), StoreError>;

    /// Optional native ordered secondary-index writer committed atomically with this transaction.
    ///
    /// Providers without a native ordered index return `None`.
    fn as_ordered_writer(&mut self) -> Option<&mut dyn crate::ordered::OrderedWriter> {
        None
    }

    fn commit(self, sync: SyncMode) -> Result<CommitReceipt, StoreError>;
}

/// First-class bulk ingestion writer for multi-GiB imports.
pub trait BulkIngestWriter {
    fn ingest_batch(&mut self, blocks: &[BorrowedBlock<'_>]) -> Result<(), StoreError>;
    fn finish(
        self,
        manifests: &[(&str, PublishedManifest)],
        sync: SyncMode,
    ) -> Result<CommitReceipt, StoreError>;
}

/// Pluggable physical storage provider with snapshots, atomic manifest publication,
/// provider-managed holds, closed-index reclamation, and integrity verification.
pub trait StorageProvider: Send + Sync {
    type Snapshot: SnapshotView + DynBorrowedBlockReader + BorrowedBlockReader;
    type WriteTx<'a>: WriteTransaction
    where
        Self: 'a;

    /// Capture an immutable, pinned point-in-time [`SnapshotView`].
    fn snapshot(&self) -> Result<Self::Snapshot, StoreError>;

    /// Begin an atomic multi-block + multi-manifest [`WriteTransaction`].
    fn begin_write(&self) -> Result<Self::WriteTx<'_>, StoreError>;

    /// Atomically remove all blocks not reachable from:
    /// 1. Published manifests' `pinned_roots` and `delivery_roots`,
    /// 2. Active [`SnapshotView`] handles' manifests (`pinned_roots` and `delivery_roots`),
    /// 3. `options.extra_retained_roots`.
    fn reclaim_unreachable(&self, options: ReclaimOptions) -> Result<ReclaimReport, StoreError>;

    /// Verify provider integrity according to `mode`.
    fn verify(&self, mode: VerifyMode) -> Result<VerifyReport, StoreError>;

    /// Promote all previously committed [`SyncMode::Buffered`] transactions to durable storage.
    fn sync(&self) -> Result<(), StoreError> {
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Forwarding Impls & v0.4 BlockStore Bridges
// ---------------------------------------------------------------------------

impl<T: BlockReader + ?Sized> BlockReader for &T {
    fn get(&self, hash: &TreeHash) -> Result<Option<Bytes>, StoreError> {
        (**self).get(hash)
    }

    fn contains(&self, hash: &TreeHash) -> Result<bool, StoreError> {
        (**self).contains(hash)
    }

    fn get_many(&self, hashes: &[TreeHash]) -> Result<Vec<Option<Bytes>>, StoreError> {
        (**self).get_many(hashes)
    }

    fn contains_many(&self, hashes: &[TreeHash]) -> Result<Vec<bool>, StoreError> {
        (**self).contains_many(hashes)
    }
}

impl<T: DynBorrowedBlockReader + ?Sized> DynBorrowedBlockReader for &T {
    fn get_with(&self, hash: &TreeHash, f: &mut dyn FnMut(&[u8])) -> Result<bool, StoreError> {
        (**self).get_with(hash, f)
    }
}

impl<T: BlockReader + ?Sized> BlockReader for Arc<T> {
    fn get(&self, hash: &TreeHash) -> Result<Option<Bytes>, StoreError> {
        (**self).get(hash)
    }

    fn contains(&self, hash: &TreeHash) -> Result<bool, StoreError> {
        (**self).contains(hash)
    }

    fn get_many(&self, hashes: &[TreeHash]) -> Result<Vec<Option<Bytes>>, StoreError> {
        (**self).get_many(hashes)
    }

    fn contains_many(&self, hashes: &[TreeHash]) -> Result<Vec<bool>, StoreError> {
        (**self).contains_many(hashes)
    }
}

impl<T: DynBorrowedBlockReader + ?Sized> DynBorrowedBlockReader for Arc<T> {
    fn get_with(&self, hash: &TreeHash, f: &mut dyn FnMut(&[u8])) -> Result<bool, StoreError> {
        (**self).get_with(hash, f)
    }
}

impl<T: BlockReader + ?Sized> BlockReader for Box<T> {
    fn get(&self, hash: &TreeHash) -> Result<Option<Bytes>, StoreError> {
        (**self).get(hash)
    }

    fn contains(&self, hash: &TreeHash) -> Result<bool, StoreError> {
        (**self).contains(hash)
    }

    fn get_many(&self, hashes: &[TreeHash]) -> Result<Vec<Option<Bytes>>, StoreError> {
        (**self).get_many(hashes)
    }

    fn contains_many(&self, hashes: &[TreeHash]) -> Result<Vec<bool>, StoreError> {
        (**self).contains_many(hashes)
    }
}

impl<T: DynBorrowedBlockReader + ?Sized> DynBorrowedBlockReader for Box<T> {
    fn get_with(&self, hash: &TreeHash, f: &mut dyn FnMut(&[u8])) -> Result<bool, StoreError> {
        (**self).get_with(hash, f)
    }
}

impl<T: BlockWriter + ?Sized> BlockWriter for &T {
    fn put_borrowed(&self, block: BorrowedBlock<'_>) -> Result<(), StoreError> {
        (**self).put_borrowed(block)
    }

    fn put_many_borrowed(&self, blocks: &[BorrowedBlock<'_>]) -> Result<(), StoreError> {
        (**self).put_many_borrowed(blocks)
    }

    fn try_retain(&self, hash: &TreeHash) -> Result<bool, StoreError> {
        (**self).try_retain(hash)
    }
}

impl<T: BlockWriter + ?Sized> BlockWriter for Arc<T> {
    fn put_borrowed(&self, block: BorrowedBlock<'_>) -> Result<(), StoreError> {
        (**self).put_borrowed(block)
    }

    fn put_many_borrowed(&self, blocks: &[BorrowedBlock<'_>]) -> Result<(), StoreError> {
        (**self).put_many_borrowed(blocks)
    }

    fn try_retain(&self, hash: &TreeHash) -> Result<bool, StoreError> {
        (**self).try_retain(hash)
    }
}

/// Bridge exposing any v0.4 [`BlockStore`] through the split [`BlockReader`] and [`BlockWriter`]
/// traits, with fail-closed [`BlockWriter::try_retain`] (`Ok(false)`).
#[derive(Debug, Clone, Copy)]
pub struct BlockStoreBridge<S>(pub S);

impl<S: BlockStore + Send + Sync> BlockReader for BlockStoreBridge<S> {
    fn get(&self, hash: &TreeHash) -> Result<Option<Bytes>, StoreError> {
        self.0.get(hash)
    }

    fn contains(&self, hash: &TreeHash) -> Result<bool, StoreError> {
        self.0.contains(hash)
    }

    fn get_many(&self, hashes: &[TreeHash]) -> Result<Vec<Option<Bytes>>, StoreError> {
        self.0.get_many(hashes)
    }

    fn contains_many(&self, hashes: &[TreeHash]) -> Result<Vec<bool>, StoreError> {
        self.0.contains_many(hashes)
    }
}

impl<S: BlockStore + Send + Sync> BlockWriter for BlockStoreBridge<S> {
    fn put_borrowed(&self, block: BorrowedBlock<'_>) -> Result<(), StoreError> {
        self.0.put(block.hash, Bytes::copy_from_slice(block.bytes))
    }

    fn put_many_borrowed(&self, blocks: &[BorrowedBlock<'_>]) -> Result<(), StoreError> {
        let owned: Vec<(TreeHash, Bytes)> = blocks
            .iter()
            .map(|b| (b.hash, Bytes::copy_from_slice(b.bytes)))
            .collect();
        self.0.put_many(&owned)
    }
}

/// Read-only adapter exposing any [`BlockReader`] (including a [`SnapshotView`]) as a legacy
/// [`BlockStore`] for hydration APIs; any write attempt fails with [`ProviderError::ReadOnlySnapshot`].
#[derive(Debug, Clone, Copy)]
pub struct ReaderAsBlockStore<'a, R: BlockReader + ?Sized>(pub &'a R);

impl<R: BlockReader + ?Sized> BlockStore for ReaderAsBlockStore<'_, R> {
    fn get(&self, hash: &TreeHash) -> Result<Option<Bytes>, StoreError> {
        self.0.get(hash)
    }

    fn put(&self, _hash: TreeHash, _bytes: Bytes) -> Result<(), StoreError> {
        Err(Box::new(ProviderError::ReadOnlySnapshot))
    }

    fn contains(&self, hash: &TreeHash) -> Result<bool, StoreError> {
        self.0.contains(hash)
    }

    fn get_many(&self, hashes: &[TreeHash]) -> Result<Vec<Option<Bytes>>, StoreError> {
        self.0.get_many(hashes)
    }

    fn contains_many(&self, hashes: &[TreeHash]) -> Result<Vec<bool>, StoreError> {
        self.0.contains_many(hashes)
    }
}

/// Dehydrate `arc` under `alg` directly into an open [`WriteTransaction`], using `reader` to
/// skip subtrees already present in the current snapshot.
pub fn dehydrate_into_tx<R, Tx>(
    arc: &ProtoArc,
    alg: &dyn HasherAlg,
    reader: &R,
    tx: &mut Tx,
) -> Result<TreeHash, ArcError>
where
    R: BlockReader + ?Sized,
    Tx: WriteTransaction + ?Sized,
{
    struct StagedCapture<'r, R: BlockReader + ?Sized> {
        reader: &'r R,
        staged: Mutex<Vec<(TreeHash, Bytes)>>,
        staged_set: Mutex<HashSet<TreeHash>>,
    }

    impl<R: BlockReader + ?Sized> BlockStore for StagedCapture<'_, R> {
        fn get(&self, hash: &TreeHash) -> Result<Option<Bytes>, StoreError> {
            self.reader.get(hash)
        }

        fn put(&self, hash: TreeHash, bytes: Bytes) -> Result<(), StoreError> {
            let mut set = self
                .staged_set
                .lock()
                .map_err(|_| ProviderError::Poisoned)?;
            if set.insert(hash) {
                let mut list = self.staged.lock().map_err(|_| ProviderError::Poisoned)?;
                list.push((hash, bytes));
            }
            Ok(())
        }

        fn contains(&self, hash: &TreeHash) -> Result<bool, StoreError> {
            if self
                .staged_set
                .lock()
                .map_err(|_| ProviderError::Poisoned)?
                .contains(hash)
            {
                return Ok(true);
            }
            self.reader.contains(hash)
        }
    }

    let capture = StagedCapture {
        reader,
        staged: Mutex::new(Vec::new()),
        staged_set: Mutex::new(HashSet::new()),
    };
    let root = dehydrate_node_with(arc.root(), alg, &capture)?;
    let staged = capture
        .staged
        .into_inner()
        .map_err(|_| ArcError::Store("staged capture lock poisoned".into()))?;
    for (hash, bytes) in &staged {
        tx.put_block(BorrowedBlock::new(*hash, bytes.as_ref()))
            .map_err(|e| ArcError::Store(e.to_string()))?;
    }
    Ok(root)
}

// Built-in v0.4 stores implement split BlockReader + BlockWriter (fail-closed try_retain).
impl BlockReader for MemStore {
    fn get(&self, hash: &TreeHash) -> Result<Option<Bytes>, StoreError> {
        BlockStore::get(self, hash)
    }
    fn contains(&self, hash: &TreeHash) -> Result<bool, StoreError> {
        BlockStore::contains(self, hash)
    }
    fn get_many(&self, hashes: &[TreeHash]) -> Result<Vec<Option<Bytes>>, StoreError> {
        BlockStore::get_many(self, hashes)
    }
    fn contains_many(&self, hashes: &[TreeHash]) -> Result<Vec<bool>, StoreError> {
        BlockStore::contains_many(self, hashes)
    }
}

impl DynBorrowedBlockReader for MemStore {
    fn get_with(&self, hash: &TreeHash, f: &mut dyn FnMut(&[u8])) -> Result<bool, StoreError> {
        match BlockStore::get(self, hash)? {
            Some(buf) => {
                f(&buf);
                Ok(true)
            }
            None => Ok(false),
        }
    }
}

impl BorrowedBlockReader for MemStore {
    type Guard<'a> = MemBlockGuard;

    fn get_borrowed<'a>(&'a self, hash: &TreeHash) -> Result<Option<Self::Guard<'a>>, StoreError> {
        Ok(BlockStore::get(self, hash)?.map(MemBlockGuard))
    }
}

impl BlockWriter for MemStore {
    fn put_borrowed(&self, block: BorrowedBlock<'_>) -> Result<(), StoreError> {
        let _ = self.intern_block(
            block.hash,
            Bytes::copy_from_slice(block.bytes),
            block.children,
        )?;
        Ok(())
    }

    fn put_many_borrowed(&self, blocks: &[BorrowedBlock<'_>]) -> Result<(), StoreError> {
        for b in blocks {
            self.put_borrowed(*b)?;
        }
        Ok(())
    }
}

impl<S: BlockStore + Send + Sync> BlockReader for ShardedBlockStore<S> {
    fn get(&self, hash: &TreeHash) -> Result<Option<Bytes>, StoreError> {
        BlockStore::get(self, hash)
    }
    fn contains(&self, hash: &TreeHash) -> Result<bool, StoreError> {
        BlockStore::contains(self, hash)
    }
    fn get_many(&self, hashes: &[TreeHash]) -> Result<Vec<Option<Bytes>>, StoreError> {
        BlockStore::get_many(self, hashes)
    }
    fn contains_many(&self, hashes: &[TreeHash]) -> Result<Vec<bool>, StoreError> {
        BlockStore::contains_many(self, hashes)
    }
}

impl<S: BlockStore + DynBorrowedBlockReader + Send + Sync> DynBorrowedBlockReader
    for ShardedBlockStore<S>
{
    fn get_with(&self, hash: &TreeHash, f: &mut dyn FnMut(&[u8])) -> Result<bool, StoreError> {
        self.shard_for(hash).get_with(hash, f)
    }
}

impl<S: BlockStore + BorrowedBlockReader + Send + Sync> BorrowedBlockReader
    for ShardedBlockStore<S>
{
    type Guard<'a>
        = S::Guard<'a>
    where
        Self: 'a;

    fn get_borrowed<'a>(&'a self, hash: &TreeHash) -> Result<Option<Self::Guard<'a>>, StoreError> {
        self.shard_for(hash).get_borrowed(hash)
    }
}

impl<S: BlockStore + Send + Sync> BlockWriter for ShardedBlockStore<S> {
    fn put_borrowed(&self, block: BorrowedBlock<'_>) -> Result<(), StoreError> {
        BlockStore::put(self, block.hash, Bytes::copy_from_slice(block.bytes))
    }
}

impl<S: BlockStore + Send + Sync> BlockReader for CountingBlockStore<S> {
    fn get(&self, hash: &TreeHash) -> Result<Option<Bytes>, StoreError> {
        BlockStore::get(self, hash)
    }
    fn contains(&self, hash: &TreeHash) -> Result<bool, StoreError> {
        BlockStore::contains(self, hash)
    }
    fn get_many(&self, hashes: &[TreeHash]) -> Result<Vec<Option<Bytes>>, StoreError> {
        BlockStore::get_many(self, hashes)
    }
    fn contains_many(&self, hashes: &[TreeHash]) -> Result<Vec<bool>, StoreError> {
        BlockStore::contains_many(self, hashes)
    }
}

impl<S: BlockStore + Send + Sync> BlockWriter for CountingBlockStore<S> {
    fn put_borrowed(&self, block: BorrowedBlock<'_>) -> Result<(), StoreError> {
        BlockStore::put(self, block.hash, Bytes::copy_from_slice(block.bytes))
    }
}

impl<S: BlockStore + Send + Sync> BlockReader for CachedBlockStore<S> {
    fn get(&self, hash: &TreeHash) -> Result<Option<Bytes>, StoreError> {
        BlockStore::get(self, hash)
    }
    fn contains(&self, hash: &TreeHash) -> Result<bool, StoreError> {
        BlockStore::contains(self, hash)
    }
    fn get_many(&self, hashes: &[TreeHash]) -> Result<Vec<Option<Bytes>>, StoreError> {
        BlockStore::get_many(self, hashes)
    }
    fn contains_many(&self, hashes: &[TreeHash]) -> Result<Vec<bool>, StoreError> {
        BlockStore::contains_many(self, hashes)
    }
}

impl<S: BlockStore + Send + Sync> BlockWriter for CachedBlockStore<S> {
    fn put_borrowed(&self, block: BorrowedBlock<'_>) -> Result<(), StoreError> {
        BlockStore::put(self, block.hash, Bytes::copy_from_slice(block.bytes))
    }
}

// ---------------------------------------------------------------------------
// Shared ProtoArc Block Verification & DAG Reachability Helpers
// ---------------------------------------------------------------------------

/// Verify a stored block's content digest against `hash` under its built-in algorithm.
///
/// Recognizes every ProtoArc v3/v3.1 block kind (`PA3*` / `PH3*`); for non-ProtoArc opaque CAS
/// payloads, verifies the raw digest `alg.hash_parts(&[bytes]) == hash`.
pub fn verify_block_digest(hash: TreeHash, bytes: &[u8]) -> Result<(), ProviderError> {
    let alg = builtin_hasher(hash.algorithm_id())
        .map_err(|_| ProviderError::UnsupportedAlgorithm(hash.algorithm_id()))?;
    let alg_id = alg.algorithm_id();

    let Ok((kind, body)) = BlockKind::split(bytes) else {
        let actual = alg.hash_parts(&[bytes]);
        if actual == hash {
            return Ok(());
        }
        return Err(ProviderError::CorruptBlock {
            hash,
            reason: format!("raw digest mismatch: actual {actual}"),
        });
    };

    let matched = match kind {
        BlockKind::Message | BlockKind::Bucket => {
            verify_stored_block(hash, bytes, alg, RedactionMode::None).is_ok()
        }
        BlockKind::PlainHashMessage | BlockKind::PlainHashBucket => {
            verify_stored_block(hash, bytes, alg, RedactionMode::PlainHash).is_ok()
        }
        BlockKind::CollectionRoot | BlockKind::PlainHashCollectionRoot => {
            let mode = kind.mode().unwrap_or(RedactionMode::None);
            decode_list_root_body(body)
                .and_then(|(leaf_kind, len, inner)| {
                    alg.hash_list_root(
                        mode,
                        leaf_kind,
                        len,
                        TreeHash::with_algorithm_id(alg_id, inner),
                    )
                })
                .is_ok_and(|actual| actual == hash)
        }
        BlockKind::CollectionNode | BlockKind::PlainHashCollectionNode => {
            let mode = kind.mode().unwrap_or(RedactionMode::None);
            decode_list_node_body(body).is_ok_and(|children| {
                let hashes: Vec<TreeHash> = children
                    .into_iter()
                    .map(|c| TreeHash::with_algorithm_id(alg_id, c))
                    .collect();
                alg.hash_list_node(mode, &hashes) == hash
            })
        }
        BlockKind::CollectionChunk | BlockKind::PlainHashCollectionChunk => {
            let mode = kind.mode().unwrap_or(RedactionMode::None);
            hash_list_chunk_body(alg, mode, body).is_ok_and(|actual| actual == hash)
        }
        BlockKind::PlainHashHiddenChunk => decode_hidden_chunk_body(body).is_ok_and(|leaf| {
            let leaf_hash = TreeHash::with_algorithm_id(alg_id, leaf);
            hidden_chunk_key(alg, &leaf_hash) == hash
        }),
        BlockKind::ByteChunkRoot => {
            let mut cur = body;
            varint::read_varint_usize(&mut cur).is_ok_and(|total_len| {
                if cur.len() != 32 {
                    return false;
                }
                let mut inner = [0u8; 32];
                inner.copy_from_slice(cur);
                let inner_hash = TreeHash::with_algorithm_id(alg_id, inner);
                alg.hash_chunk_root(false, total_len, inner_hash) == hash
                    || alg.hash_chunk_root(true, total_len, inner_hash) == hash
            })
        }
        BlockKind::ByteChunkNode => {
            let mut cur = body;
            varint::read_varint_usize(&mut cur).is_ok_and(|count| {
                if cur.len() != count.saturating_mul(32) {
                    return false;
                }
                let children: Vec<TreeHash> = cur
                    .as_chunks::<32>()
                    .0
                    .iter()
                    .map(|&arr| TreeHash::with_algorithm_id(alg_id, arr))
                    .collect();
                alg.hash_chunk_node(false, &children) == hash
                    || alg.hash_chunk_node(true, &children) == hash
            })
        }
        BlockKind::ByteChunkLeaf => {
            let mut cur = body;
            varint::read_varint_usize(&mut cur).is_ok_and(|len| {
                if cur.len() != len {
                    return false;
                }
                alg.hash_chunk_leaf(false, cur) == hash || alg.hash_chunk_leaf(true, cur) == hash
            })
        }
        BlockKind::MapRoot => decode_map_root_body(body)
            .and_then(|(len, inner)| {
                let inner_opt = if len == 0 {
                    None
                } else {
                    Some(TreeHash::with_algorithm_id(alg_id, inner))
                };
                hash_map_radix16_root_dyn(alg, len, inner_opt)
            })
            .is_ok_and(|actual| actual == hash),
        _ => false,
    };

    if matched {
        Ok(())
    } else {
        Err(ProviderError::CorruptBlock {
            hash,
            reason: format!("block digest mismatch for {kind:?}"),
        })
    }
}

/// Extract all child [`TreeHash`] references embedded inside a ProtoArc block, if `bytes` is a
/// recognized ProtoArc block.
pub fn extract_protoarc_children(hash: TreeHash, bytes: &[u8], out: &mut Vec<TreeHash>) {
    let alg_id = hash.algorithm_id();
    let Ok((kind, body)) = BlockKind::split(bytes) else {
        return;
    };

    match kind {
        BlockKind::Message
        | BlockKind::Bucket
        | BlockKind::PlainHashMessage
        | BlockKind::PlainHashBucket => {
            // Threshold-agnostic decode: a single StorageProvider may hold roots committed under
            // any MapScheme (Inline, Radix16V1 { threshold: 0 }, Radix16V1 { threshold: 16 }, etc.).
            // Tracing with a hardcoded threshold would silently drop promoted MapCollection
            // children whose entry count is <= MAP_COLLECTION_THRESHOLD.
            if let Ok(node) = decode_node_block_any_map_scheme(bytes, None) {
                for val in node.fields.values() {
                    collect_decoded_value_children(val, alg_id, out);
                }
            }
        }
        BlockKind::CollectionRoot | BlockKind::PlainHashCollectionRoot => {
            if let Ok((_leaf_kind, _len, inner)) = decode_list_root_body(body) {
                out.push(TreeHash::with_algorithm_id(alg_id, inner));
            }
        }
        BlockKind::CollectionNode | BlockKind::PlainHashCollectionNode => {
            let is_plain_hash = matches!(kind, BlockKind::PlainHashCollectionNode);
            if let Ok(children) = decode_list_node_body(body) {
                let alg = if is_plain_hash {
                    builtin_hasher(alg_id).ok()
                } else {
                    None
                };
                for c in children {
                    let child = TreeHash::with_algorithm_id(alg_id, c);
                    out.push(child);
                    if let Some(a) = alg {
                        out.push(hidden_chunk_key(a, &child));
                    }
                }
            }
        }
        BlockKind::CollectionChunk | BlockKind::PlainHashCollectionChunk => {
            let mode = kind.mode().unwrap_or(RedactionMode::None);
            if let Ok(values) = decode_list_chunk_body(body, None, mode) {
                for v in &values {
                    collect_decoded_value_children(v, alg_id, out);
                }
            }
        }
        BlockKind::ByteChunkRoot => {
            let mut cur = body;
            if varint::read_varint_usize(&mut cur).is_ok() && cur.len() == 32 {
                let mut inner = [0u8; 32];
                inner.copy_from_slice(cur);
                out.push(TreeHash::with_algorithm_id(alg_id, inner));
            }
        }
        BlockKind::ByteChunkNode => {
            let mut cur = body;
            if let Ok(count) = varint::read_varint_usize(&mut cur)
                && cur.len() == count.saturating_mul(32)
            {
                for &arr in cur.as_chunks::<32>().0 {
                    out.push(TreeHash::with_algorithm_id(alg_id, arr));
                }
            }
        }
        BlockKind::MapRoot => {
            if let Ok((len, inner)) = decode_map_root_body(body)
                && len > 0
            {
                out.push(TreeHash::with_algorithm_id(alg_id, inner));
            }
        }
        BlockKind::ByteChunkLeaf | BlockKind::PlainHashHiddenChunk | _ => {}
    }
}

fn collect_decoded_value_children(
    val: &DecodedValue,
    alg_id: AlgorithmId,
    out: &mut Vec<TreeHash>,
) {
    match val {
        DecodedValue::BytesTree(arr)
        | DecodedValue::StringTree(arr)
        | DecodedValue::Message(arr) => {
            out.push(TreeHash::with_algorithm_id(alg_id, *arr));
        }
        DecodedValue::Collection { digest, .. } | DecodedValue::MapCollection { digest, .. } => {
            out.push(TreeHash::with_algorithm_id(alg_id, *digest));
        }
        DecodedValue::Repeated(items) => {
            for item in items {
                collect_decoded_value_children(item, alg_id, out);
            }
        }
        DecodedValue::Map(entries) => {
            for v in entries.values() {
                collect_decoded_value_children(v, alg_id, out);
            }
        }
        DecodedValue::Scalar(_)
        | DecodedValue::BytesInline(_)
        | DecodedValue::StringInline(_)
        | DecodedValue::Stub { .. }
        | _ => {}
    }
}

/// Structural block expectation enforced by [`verify_protoarc_block`] and [`verify_closure_with`].
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ExpectedBlockKind {
    /// Any recognized ProtoArc v3/v3.1 block (`PA3*` or `PH3*`).
    /// Rejects format v2 blocks (`PAB*`) and opaque non-ProtoArc bytes.
    Any,
    /// A protobuf message node (`PA3M` / `PH3M`).
    Message,
    /// An internal Merkle bucket node (`PA3B` / `PH3B`).
    Bucket,
    /// Either a message or bucket node (`PA3M`, `PA3B`, `PH3M`, `PH3B`).
    Node,
    /// A chunked `bytes` (`is_string: false`) or `string` (`is_string: true`) root (`PA3R`).
    ByteChunkRoot { is_string: bool },
    /// An interior node (`PA3I`) or leaf (`PA3L`) inside a `bytes`/`string` chunk tree.
    ByteChunkSubtree { is_string: bool },
    /// A promoted list collection root (`PA3C` / `PH3C`).
    CollectionRoot,
    /// An interior node (`PA3N` / `PH3N`) or leaf (`PA3M`/`PH3M` for `LeafKind::Message`,
    /// `PA3S`/`PH3S` for `LeafKind::Values`) inside a list collection.
    CollectionSubtree { leaf_kind: Option<LeafKind> },
    /// A promoted `MapScheme::Radix16V1` map root (`PA3X`).
    MapRoot,
    /// A `PLAIN_HASH` hidden chunk marker (`PH3H`) stored under `hidden_chunk_key(alg, &chunk)`.
    PlainHashHiddenChunk,
}

/// Checked structural classification and typed child references produced by
/// [`verify_protoarc_block`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedBlock {
    /// Exact recognized ProtoArc stored-block kind (`PA3*` / `PH3*`).
    pub kind: BlockKind,
    /// Redaction mode carried by the block magic (`None` for mode-agnostic `PA3R`/`PA3I`/`PA3L`
    /// byte chunk blocks).
    pub mode: Option<RedactionMode>,
    /// For `ByteChunkRoot`/`ByteChunkNode`/`ByteChunkLeaf`, distinguishes `string` (`Some(true)`)
    /// from `bytes` (`Some(false)`). `None` for all other block kinds.
    pub is_string: Option<bool>,
    /// For `CollectionRoot`/`PlainHashCollectionRoot`, the declared [`LeafKind`].
    pub leaf_kind: Option<LeafKind>,
    /// For `CollectionRoot`, `PlainHashCollectionRoot`, `MapRoot`, or `ByteChunkRoot`, the
    /// committed logical element or byte length.
    pub collection_len: Option<usize>,
    /// Typed direct child references required to complete this block's DAG closure.
    ///
    /// For `PlainHashCollectionNode`, each entry is `(child_digest, CollectionSubtree { .. })`;
    /// closure walkers such as [`verify_closure_with`] additionally accept a
    /// `PlainHashHiddenChunk` marker stored under `hidden_chunk_key(alg, &child_digest)` when
    /// `leaf_kind != Some(LeafKind::Message)`.
    pub children: Vec<(TreeHash, ExpectedBlockKind)>,
}

impl VerifiedBlock {
    /// Returns `true` if this verified block's classification satisfies `expected`.
    pub fn satisfies(&self, expected: ExpectedBlockKind) -> bool {
        block_satisfies(self.kind, self.is_string, expected)
    }
}

fn block_satisfies(kind: BlockKind, is_string: Option<bool>, expected: ExpectedBlockKind) -> bool {
    match expected {
        ExpectedBlockKind::Any => true,
        ExpectedBlockKind::Message => {
            matches!(kind, BlockKind::Message | BlockKind::PlainHashMessage)
        }
        ExpectedBlockKind::Bucket => {
            matches!(kind, BlockKind::Bucket | BlockKind::PlainHashBucket)
        }
        ExpectedBlockKind::Node => matches!(
            kind,
            BlockKind::Message
                | BlockKind::Bucket
                | BlockKind::PlainHashMessage
                | BlockKind::PlainHashBucket
        ),
        ExpectedBlockKind::ByteChunkRoot { is_string: exp } => {
            kind == BlockKind::ByteChunkRoot && is_string == Some(exp)
        }
        ExpectedBlockKind::ByteChunkSubtree { is_string: exp } => {
            matches!(kind, BlockKind::ByteChunkNode | BlockKind::ByteChunkLeaf)
                && is_string == Some(exp)
        }
        ExpectedBlockKind::CollectionRoot => matches!(
            kind,
            BlockKind::CollectionRoot | BlockKind::PlainHashCollectionRoot
        ),
        ExpectedBlockKind::CollectionSubtree { leaf_kind } => match kind {
            BlockKind::CollectionNode | BlockKind::PlainHashCollectionNode => true,
            BlockKind::Message | BlockKind::PlainHashMessage => {
                matches!(leaf_kind, None | Some(LeafKind::Message))
            }
            BlockKind::CollectionChunk | BlockKind::PlainHashCollectionChunk => {
                matches!(leaf_kind, None | Some(LeafKind::Values))
            }
            _ => false,
        },
        ExpectedBlockKind::MapRoot => kind == BlockKind::MapRoot,
        ExpectedBlockKind::PlainHashHiddenChunk => kind == BlockKind::PlainHashHiddenChunk,
    }
}

fn collect_typed_value_children(
    val: &DecodedValue,
    alg_id: AlgorithmId,
    in_bucket_top_level: bool,
    out: &mut Vec<(TreeHash, ExpectedBlockKind)>,
) {
    match val {
        DecodedValue::Message(arr) => {
            let child_kind = if in_bucket_top_level {
                ExpectedBlockKind::Node
            } else {
                ExpectedBlockKind::Message
            };
            out.push((TreeHash::with_algorithm_id(alg_id, *arr), child_kind));
        }
        DecodedValue::BytesTree(arr) => {
            out.push((
                TreeHash::with_algorithm_id(alg_id, *arr),
                ExpectedBlockKind::ByteChunkRoot { is_string: false },
            ));
        }
        DecodedValue::StringTree(arr) => {
            out.push((
                TreeHash::with_algorithm_id(alg_id, *arr),
                ExpectedBlockKind::ByteChunkRoot { is_string: true },
            ));
        }
        DecodedValue::Collection { digest, .. } => {
            out.push((
                TreeHash::with_algorithm_id(alg_id, *digest),
                ExpectedBlockKind::CollectionRoot,
            ));
        }
        DecodedValue::MapCollection { digest, .. } => {
            out.push((
                TreeHash::with_algorithm_id(alg_id, *digest),
                ExpectedBlockKind::MapRoot,
            ));
        }
        DecodedValue::Repeated(items) => {
            for item in items {
                collect_typed_value_children(item, alg_id, false, out);
            }
        }
        DecodedValue::Map(entries) => {
            for v in entries.values() {
                collect_typed_value_children(v, alg_id, false, out);
            }
        }
        DecodedValue::Scalar(_)
        | DecodedValue::BytesInline(_)
        | DecodedValue::StringInline(_)
        | DecodedValue::Stub { .. }
        | _ => {}
    }
}

/// Strictly verify a stored ProtoArc v3/v3.1 block in one operation: validate its 4-byte magic,
/// enforce `allowed_mode` and `expected` structural kind, parse and validate the block body
/// fail-closed, verify the cryptographic content digest under `hash.algorithm_id()`, and return
/// its checked classification and typed child references.
///
/// Unlike [`verify_block_digest`], this function fails closed on opaque non-ProtoArc blobs,
/// legacy format v2 blocks (`PAB*`), malformed bodies, mode mismatches, and structural kind
/// confusion (such as `Bytes` vs `String` chunk trees or `MapRoot` vs `CollectionRoot`).
pub fn verify_protoarc_block(
    hash: TreeHash,
    bytes: &[u8],
    expected: ExpectedBlockKind,
    allowed_mode: Option<RedactionMode>,
) -> Result<VerifiedBlock, ProviderError> {
    let alg = builtin_hasher(hash.algorithm_id())
        .map_err(|_| ProviderError::UnsupportedAlgorithm(hash.algorithm_id()))?;
    let alg_id = alg.algorithm_id();
    let corrupt = |reason: String| ProviderError::CorruptBlock { hash, reason };

    let (kind, body) = BlockKind::split(bytes).map_err(|e| {
        corrupt(format!(
            "unrecognized or unsupported ProtoArc block magic: {e}"
        ))
    })?;
    let mode = kind.mode();

    if let (Some(allowed), Some(found)) = (allowed_mode, mode)
        && allowed != found
    {
        return Err(corrupt(format!(
            "redaction mode mismatch: expected {allowed}, found {found} ({kind:?})"
        )));
    }

    match kind {
        BlockKind::Message
        | BlockKind::Bucket
        | BlockKind::PlainHashMessage
        | BlockKind::PlainHashBucket => {
            if !block_satisfies(kind, None, expected) {
                return Err(corrupt(format!(
                    "unexpected block kind {kind:?}: expected {expected:?}"
                )));
            }
            let block_mode = mode.expect("node blocks always carry a redaction mode");
            verify_stored_block(hash, bytes, alg, block_mode)
                .map_err(|e| corrupt(format!("node block digest verification failed: {e}")))?;
            let decoded = decode_node_block_any_map_scheme(bytes, Some(DEFAULT_MAX_DECODE_DEPTH))
                .map_err(|e| corrupt(format!("malformed {kind:?} body: {e}")))?;
            let in_bucket = matches!(kind, BlockKind::Bucket | BlockKind::PlainHashBucket);
            let mut children = Vec::new();
            for val in decoded.fields.values() {
                collect_typed_value_children(val, alg_id, in_bucket, &mut children);
            }
            Ok(VerifiedBlock {
                kind,
                mode,
                is_string: None,
                leaf_kind: None,
                collection_len: None,
                children,
            })
        }
        BlockKind::CollectionRoot | BlockKind::PlainHashCollectionRoot => {
            if !block_satisfies(kind, None, expected) {
                return Err(corrupt(format!(
                    "unexpected block kind {kind:?}: expected {expected:?}"
                )));
            }
            let block_mode = mode.expect("collection root carries a redaction mode");
            let (leaf_kind, len, inner) = decode_list_root_body(body)
                .map_err(|e| corrupt(format!("malformed {kind:?} body: {e}")))?;
            let inner_hash = TreeHash::with_algorithm_id(alg_id, inner);
            let actual = alg
                .hash_list_root(block_mode, leaf_kind, len, inner_hash)
                .map_err(|e| corrupt(format!("collection root hash error: {e}")))?;
            if actual != hash {
                return Err(corrupt(format!(
                    "block digest mismatch for {kind:?}: actual {actual}"
                )));
            }
            Ok(VerifiedBlock {
                kind,
                mode,
                is_string: None,
                leaf_kind: Some(leaf_kind),
                collection_len: Some(len),
                children: vec![(
                    inner_hash,
                    ExpectedBlockKind::CollectionSubtree {
                        leaf_kind: Some(leaf_kind),
                    },
                )],
            })
        }
        BlockKind::CollectionNode | BlockKind::PlainHashCollectionNode => {
            if !block_satisfies(kind, None, expected) {
                return Err(corrupt(format!(
                    "unexpected block kind {kind:?}: expected {expected:?}"
                )));
            }
            let block_mode = mode.expect("collection node carries a redaction mode");
            let raw_children = decode_list_node_body(body)
                .map_err(|e| corrupt(format!("malformed {kind:?} body: {e}")))?;
            let hashes: Vec<TreeHash> = raw_children
                .into_iter()
                .map(|c| TreeHash::with_algorithm_id(alg_id, c))
                .collect();
            let actual = alg.hash_list_node(block_mode, &hashes);
            if actual != hash {
                return Err(corrupt(format!(
                    "block digest mismatch for {kind:?}: actual {actual}"
                )));
            }
            let propagated_leaf_kind = match expected {
                ExpectedBlockKind::CollectionSubtree { leaf_kind } => leaf_kind,
                _ => None,
            };
            let child_expected = ExpectedBlockKind::CollectionSubtree {
                leaf_kind: propagated_leaf_kind,
            };
            let children = hashes.into_iter().map(|h| (h, child_expected)).collect();
            Ok(VerifiedBlock {
                kind,
                mode,
                is_string: None,
                leaf_kind: propagated_leaf_kind,
                collection_len: None,
                children,
            })
        }
        BlockKind::CollectionChunk | BlockKind::PlainHashCollectionChunk => {
            if !block_satisfies(kind, None, expected) {
                return Err(corrupt(format!(
                    "unexpected block kind {kind:?}: expected {expected:?}"
                )));
            }
            let block_mode = mode.expect("collection chunk carries a redaction mode");
            let values = decode_list_chunk_body(body, Some(DEFAULT_MAX_DECODE_DEPTH), block_mode)
                .map_err(|e| corrupt(format!("malformed {kind:?} body: {e}")))?;
            let actual = hash_list_chunk_body(alg, block_mode, body)
                .map_err(|e| corrupt(format!("collection chunk hash error: {e}")))?;
            if actual != hash {
                return Err(corrupt(format!(
                    "block digest mismatch for {kind:?}: actual {actual}"
                )));
            }
            let mut children = Vec::new();
            for v in &values {
                collect_typed_value_children(v, alg_id, false, &mut children);
            }
            Ok(VerifiedBlock {
                kind,
                mode,
                is_string: None,
                leaf_kind: Some(LeafKind::Values),
                collection_len: None,
                children,
            })
        }
        BlockKind::PlainHashHiddenChunk => {
            if !block_satisfies(kind, None, expected) {
                return Err(corrupt(format!(
                    "unexpected block kind {kind:?}: expected {expected:?}"
                )));
            }
            let leaf = decode_hidden_chunk_body(body)
                .map_err(|e| corrupt(format!("malformed {kind:?} body: {e}")))?;
            let leaf_hash = TreeHash::with_algorithm_id(alg_id, leaf);
            let actual = hidden_chunk_key(alg, &leaf_hash);
            if actual != hash {
                return Err(corrupt(format!(
                    "hidden chunk marker digest mismatch: actual {actual}"
                )));
            }
            Ok(VerifiedBlock {
                kind,
                mode,
                is_string: None,
                leaf_kind: None,
                collection_len: None,
                children: Vec::new(),
            })
        }
        BlockKind::ByteChunkRoot => {
            let expected_is_string = match expected {
                ExpectedBlockKind::Any => None,
                ExpectedBlockKind::ByteChunkRoot { is_string } => Some(is_string),
                _ => {
                    return Err(corrupt(format!(
                        "unexpected block kind {kind:?}: expected {expected:?}"
                    )));
                }
            };
            let mut cur = body;
            let total_len = varint::read_varint_usize(&mut cur)
                .map_err(|e| corrupt(format!("malformed ByteChunkRoot length: {e}")))?;
            if cur.len() != 32 {
                return Err(corrupt(format!(
                    "malformed ByteChunkRoot body: expected 32-byte inner root, got {} bytes",
                    cur.len()
                )));
            }
            let mut inner = [0u8; 32];
            inner.copy_from_slice(cur);
            let inner_hash = TreeHash::with_algorithm_id(alg_id, inner);
            let is_string = match expected_is_string {
                Some(s) => {
                    let actual = alg.hash_chunk_root(s, total_len, inner_hash);
                    if actual != hash {
                        return Err(corrupt(format!(
                            "ByteChunkRoot(is_string={s}) digest mismatch: actual {actual}"
                        )));
                    }
                    s
                }
                None => {
                    if alg.hash_chunk_root(false, total_len, inner_hash) == hash {
                        false
                    } else if alg.hash_chunk_root(true, total_len, inner_hash) == hash {
                        true
                    } else {
                        return Err(corrupt(
                            "ByteChunkRoot digest matched neither bytes nor string domain tag"
                                .into(),
                        ));
                    }
                }
            };
            Ok(VerifiedBlock {
                kind,
                mode: None,
                is_string: Some(is_string),
                leaf_kind: None,
                collection_len: Some(total_len),
                children: vec![(
                    inner_hash,
                    ExpectedBlockKind::ByteChunkSubtree { is_string },
                )],
            })
        }
        BlockKind::ByteChunkNode => {
            let expected_is_string = match expected {
                ExpectedBlockKind::Any => None,
                ExpectedBlockKind::ByteChunkSubtree { is_string } => Some(is_string),
                _ => {
                    return Err(corrupt(format!(
                        "unexpected block kind {kind:?}: expected {expected:?}"
                    )));
                }
            };
            let mut cur = body;
            let count = varint::read_varint_usize(&mut cur)
                .map_err(|e| corrupt(format!("malformed ByteChunkNode count: {e}")))?;
            if count == 0 || cur.len() != count.saturating_mul(32) {
                return Err(corrupt(format!(
                    "malformed ByteChunkNode body: count={count}, trailing_bytes={}",
                    cur.len()
                )));
            }
            let hashes: Vec<TreeHash> = cur
                .as_chunks::<32>()
                .0
                .iter()
                .map(|&arr| TreeHash::with_algorithm_id(alg_id, arr))
                .collect();
            let is_string = match expected_is_string {
                Some(s) => {
                    let actual = alg.hash_chunk_node(s, &hashes);
                    if actual != hash {
                        return Err(corrupt(format!(
                            "ByteChunkNode(is_string={s}) digest mismatch: actual {actual}"
                        )));
                    }
                    s
                }
                None => {
                    if alg.hash_chunk_node(false, &hashes) == hash {
                        false
                    } else if alg.hash_chunk_node(true, &hashes) == hash {
                        true
                    } else {
                        return Err(corrupt(
                            "ByteChunkNode digest matched neither bytes nor string domain tag"
                                .into(),
                        ));
                    }
                }
            };
            let child_expected = ExpectedBlockKind::ByteChunkSubtree { is_string };
            let children = hashes.into_iter().map(|h| (h, child_expected)).collect();
            Ok(VerifiedBlock {
                kind,
                mode: None,
                is_string: Some(is_string),
                leaf_kind: None,
                collection_len: None,
                children,
            })
        }
        BlockKind::ByteChunkLeaf => {
            let expected_is_string = match expected {
                ExpectedBlockKind::Any => None,
                ExpectedBlockKind::ByteChunkSubtree { is_string } => Some(is_string),
                _ => {
                    return Err(corrupt(format!(
                        "unexpected block kind {kind:?}: expected {expected:?}"
                    )));
                }
            };
            let mut cur = body;
            let len = varint::read_varint_usize(&mut cur)
                .map_err(|e| corrupt(format!("malformed ByteChunkLeaf length: {e}")))?;
            if cur.len() != len {
                return Err(corrupt(format!(
                    "malformed ByteChunkLeaf body: declared len={len}, actual={}",
                    cur.len()
                )));
            }
            let is_string = match expected_is_string {
                Some(s) => {
                    let actual = alg.hash_chunk_leaf(s, cur);
                    if actual != hash {
                        return Err(corrupt(format!(
                            "ByteChunkLeaf(is_string={s}) digest mismatch: actual {actual}"
                        )));
                    }
                    s
                }
                None => {
                    if alg.hash_chunk_leaf(false, cur) == hash {
                        false
                    } else if alg.hash_chunk_leaf(true, cur) == hash {
                        true
                    } else {
                        return Err(corrupt(
                            "ByteChunkLeaf digest matched neither bytes nor string domain tag"
                                .into(),
                        ));
                    }
                }
            };
            Ok(VerifiedBlock {
                kind,
                mode: None,
                is_string: Some(is_string),
                leaf_kind: None,
                collection_len: None,
                children: Vec::new(),
            })
        }
        BlockKind::MapRoot => {
            if !block_satisfies(kind, None, expected) {
                return Err(corrupt(format!(
                    "unexpected block kind {kind:?}: expected {expected:?}"
                )));
            }
            let (len, inner) = decode_map_root_body(body)
                .map_err(|e| corrupt(format!("malformed MapRoot body: {e}")))?;
            let inner_hash = TreeHash::with_algorithm_id(alg_id, inner);
            let actual = hash_map_radix16_root_dyn(alg, len, Some(inner_hash))
                .map_err(|e| corrupt(format!("MapRoot hash error: {e}")))?;
            if actual != hash {
                return Err(corrupt(format!("MapRoot digest mismatch: actual {actual}")));
            }
            Ok(VerifiedBlock {
                kind,
                mode,
                is_string: None,
                leaf_kind: None,
                collection_len: Some(len),
                children: vec![(inner_hash, ExpectedBlockKind::Bucket)],
            })
        }
        _ => Err(corrupt(format!("unsupported ProtoArc block kind {kind:?}"))),
    }
}

/// Fail-closed streaming structural DAG closure verifier.
///
/// Walks every block reachable from `roots`, verifying each block's magic, digest, redaction mode
/// consistency, structural body encoding, and typed parent→child edge expectations via
/// [`verify_protoarc_block`], and invokes `on_verified(hash, raw_bytes, &verified)` once per
/// unique verified block.
///
/// Handles `PlainHashCollectionNode` hidden chunk markers (`PH3H` stored under
/// `hidden_chunk_key(alg, &chunk_digest)`) automatically, re-checks shared DAG nodes whenever
/// reached through multiple parent edge expectations, and fails closed with
/// [`ProviderError::MissingBlock`] or [`ProviderError::CorruptBlock`] on any absent, tampered,
/// mis-typed, or malformed block.
pub fn verify_closure_with<L, V>(
    roots: impl IntoIterator<Item = (TreeHash, ExpectedBlockKind)>,
    allowed_mode: Option<RedactionMode>,
    load_bytes: L,
    on_verified: V,
) -> Result<(), StoreError>
where
    L: FnMut(&TreeHash) -> Result<Option<Bytes>, StoreError>,
    V: FnMut(TreeHash, &[u8], &VerifiedBlock) -> Result<(), StoreError>,
{
    verify_closure_allowing_missing(
        roots,
        allowed_mode,
        load_bytes,
        on_verified,
        |missing_hash, _expected| Err(Box::new(ProviderError::MissingBlock(missing_hash))),
    )
}

/// Streaming structural DAG closure verifier with explicit handling for absent/cold subtrees
/// (such as projected or partially hydrated guest stores).
///
/// Behaves identically to [`verify_closure_with`] for every present block, and invokes
/// `on_missing(hash, expected)` whenever `load_bytes` returns `Ok(None)` (after checking for a
/// `PH3H` hidden chunk marker when applicable). Returning `Ok(())` from `on_missing` ends that
/// cold branch; returning `Err(e)` aborts the walk immediately.
pub fn verify_closure_allowing_missing<L, V, M>(
    roots: impl IntoIterator<Item = (TreeHash, ExpectedBlockKind)>,
    allowed_mode: Option<RedactionMode>,
    mut load_bytes: L,
    mut on_verified: V,
    mut on_missing: M,
) -> Result<(), StoreError>
where
    L: FnMut(&TreeHash) -> Result<Option<Bytes>, StoreError>,
    V: FnMut(TreeHash, &[u8], &VerifiedBlock) -> Result<(), StoreError>,
    M: FnMut(TreeHash, ExpectedBlockKind) -> Result<(), StoreError>,
{
    #[derive(Clone, Copy)]
    struct SeenBlock {
        kind: BlockKind,
        mode: Option<RedactionMode>,
        is_string: Option<bool>,
        narrowed_leaf_kind: Option<LeafKind>,
    }

    struct WorkItem {
        hash: TreeHash,
        expected: ExpectedBlockKind,
        effective_mode: Option<RedactionMode>,
        allow_hidden_chunk_marker: bool,
    }

    let mut seen: HashMap<TreeHash, SeenBlock> = HashMap::new();
    let mut queue: VecDeque<WorkItem> = VecDeque::new();
    for (hash, expected) in roots {
        queue.push_back(WorkItem {
            hash,
            expected,
            effective_mode: allowed_mode,
            allow_hidden_chunk_marker: false,
        });
    }

    while let Some(item) = queue.pop_front() {
        let mut need_rewalk_narrowing = false;
        if let Some(&prev) = seen.get(&item.hash) {
            if let (Some(req), Some(found)) = (item.effective_mode, prev.mode)
                && req != found
            {
                return Err(Box::new(ProviderError::CorruptBlock {
                    hash: item.hash,
                    reason: format!(
                        "shared block redaction mode mismatch: expected {req}, previously verified {found}"
                    ),
                }));
            }
            if !block_satisfies(prev.kind, prev.is_string, item.expected) {
                return Err(Box::new(ProviderError::CorruptBlock {
                    hash: item.hash,
                    reason: format!(
                        "shared block previously verified as {:?} does not satisfy {:?}",
                        prev.kind, item.expected
                    ),
                }));
            }
            if matches!(
                prev.kind,
                BlockKind::CollectionNode | BlockKind::PlainHashCollectionNode
            ) && prev.narrowed_leaf_kind.is_none()
                && matches!(
                    item.expected,
                    ExpectedBlockKind::CollectionSubtree { leaf_kind: Some(_) }
                )
            {
                need_rewalk_narrowing = true;
            } else {
                continue;
            }
        }

        let Some(bytes) = load_bytes(&item.hash)? else {
            if item.allow_hidden_chunk_marker {
                let alg = builtin_hasher(item.hash.algorithm_id())
                    .map_err(|_| ProviderError::UnsupportedAlgorithm(item.hash.algorithm_id()))?;
                let marker_key = hidden_chunk_key(alg, &item.hash);
                if let Some(marker_bytes) = load_bytes(&marker_key)? {
                    let verified_marker = verify_protoarc_block(
                        marker_key,
                        &marker_bytes,
                        ExpectedBlockKind::PlainHashHiddenChunk,
                        item.effective_mode,
                    )?;
                    let marker_leaf =
                        decode_hidden_chunk_body(&marker_bytes[4..]).map_err(|e| {
                            ProviderError::CorruptBlock {
                                hash: marker_key,
                                reason: format!("malformed hidden chunk marker: {e}"),
                            }
                        })?;
                    if marker_leaf != *item.hash.as_bytes() {
                        return Err(Box::new(ProviderError::CorruptBlock {
                            hash: marker_key,
                            reason: "hidden chunk marker payload does not match child digest"
                                .into(),
                        }));
                    }
                    if let std::collections::hash_map::Entry::Vacant(e) = seen.entry(marker_key) {
                        e.insert(SeenBlock {
                            kind: verified_marker.kind,
                            mode: verified_marker.mode,
                            is_string: None,
                            narrowed_leaf_kind: None,
                        });
                        on_verified(marker_key, &marker_bytes, &verified_marker)?;
                    }
                    continue;
                }
            }
            on_missing(item.hash, item.expected)?;
            continue;
        };

        let verified =
            verify_protoarc_block(item.hash, &bytes, item.expected, item.effective_mode)?;
        let child_mode = item.effective_mode.or(verified.mode);
        let child_allow_hidden = verified.kind == BlockKind::PlainHashCollectionNode
            && verified.leaf_kind != Some(LeafKind::Message);

        let is_new = !need_rewalk_narrowing;
        seen.insert(
            item.hash,
            SeenBlock {
                kind: verified.kind,
                mode: verified.mode,
                is_string: verified.is_string,
                narrowed_leaf_kind: verified.leaf_kind,
            },
        );
        if is_new {
            on_verified(item.hash, &bytes, &verified)?;
        }

        for (child_hash, child_expected) in verified.children {
            queue.push_back(WorkItem {
                hash: child_hash,
                expected: child_expected,
                effective_mode: child_mode,
                allow_hidden_chunk_marker: child_allow_hidden,
            });
        }
    }

    Ok(())
}

/// Convenience wrapper around [`verify_closure_with`] returning the complete map of verified
/// blocks in the transitive DAG closure.
pub fn verify_closure<L>(
    roots: impl IntoIterator<Item = (TreeHash, ExpectedBlockKind)>,
    allowed_mode: Option<RedactionMode>,
    load_bytes: L,
) -> Result<HashMap<TreeHash, VerifiedBlock>, StoreError>
where
    L: FnMut(&TreeHash) -> Result<Option<Bytes>, StoreError>,
{
    let mut out = HashMap::new();
    verify_closure_with(roots, allowed_mode, load_bytes, |hash, _bytes, verified| {
        out.insert(hash, verified.clone());
        Ok(())
    })?;
    Ok(out)
}

/// Trace the downward-closed reachable set from `roots` across `blocks` + optional explicit
/// `edges`.
pub fn compute_reachable_closure<F>(
    roots: impl IntoIterator<Item = TreeHash>,
    explicit_edges: &HashMap<TreeHash, Vec<TreeHash>>,
    load_bytes: F,
) -> Result<HashSet<TreeHash>, StoreError>
where
    F: FnMut(&TreeHash) -> Result<Option<Bytes>, StoreError>,
{
    reachable_with_edges(roots, |hash| explicit_edges.get(hash), load_bytes)
}

fn reachable_with_edges<'a>(
    roots: impl IntoIterator<Item = TreeHash>,
    edges_for: impl Fn(&TreeHash) -> Option<&'a Vec<TreeHash>>,
    mut load_bytes: impl FnMut(&TreeHash) -> Result<Option<Bytes>, StoreError>,
) -> Result<HashSet<TreeHash>, StoreError> {
    let mut visited = HashSet::new();
    let mut queue = VecDeque::new();
    for r in roots {
        if visited.insert(r) {
            queue.push_back(r);
        }
    }

    let mut children_buf = Vec::new();
    while let Some(hash) = queue.pop_front() {
        children_buf.clear();
        if let Some(edges) = edges_for(&hash) {
            children_buf.extend_from_slice(edges);
        }
        if let Some(bytes) = load_bytes(&hash)? {
            extract_protoarc_children(hash, &bytes, &mut children_buf);
        } else {
            // Do not keep absent hashes in the retained set.
            visited.remove(&hash);
            continue;
        }
        for child in children_buf.drain(..) {
            if visited.insert(child) {
                queue.push_back(child);
            }
        }
    }
    Ok(visited)
}

// ---------------------------------------------------------------------------
// Deterministic Binary Codec for Persisted Provider Metadata (Zero Serde)
// ---------------------------------------------------------------------------

#[cfg(any(feature = "mmap-protected-slab", test))]
const MANIFEST_STORE_MAGIC: &[u8; 4] = b"PAMF";
#[cfg(any(feature = "mmap-protected-slab", test))]
const MANIFEST_STORE_VERSION: u32 = 1;

#[cfg(any(feature = "mmap-protected-slab", test))]
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct PersistedProviderMeta {
    pub commit_seq: u64,
    pub manifests: BTreeMap<String, PublishedManifest>,
    pub reclaimed: BTreeSet<TreeHash>,
    pub edges: BTreeMap<TreeHash, Vec<TreeHash>>,
}

#[cfg(any(feature = "mmap-protected-slab", test))]
impl PersistedProviderMeta {
    pub(crate) fn encode(&self) -> Vec<u8> {
        let mut buf = Vec::new();
        buf.extend_from_slice(MANIFEST_STORE_MAGIC);
        buf.extend_from_slice(&MANIFEST_STORE_VERSION.to_le_bytes());
        buf.extend_from_slice(&self.commit_seq.to_le_bytes());

        // Manifests
        buf.extend_from_slice(&(self.manifests.len() as u32).to_le_bytes());
        for (name, m) in &self.manifests {
            write_len_bytes(&mut buf, name.as_bytes());
            buf.extend_from_slice(&m.generation.to_le_bytes());
            write_len_bytes(&mut buf, m.format_tag.as_bytes());
            write_hash_vec(&mut buf, &m.pinned_roots);
            write_hash_vec(&mut buf, &m.delivery_roots);
            write_len_bytes(&mut buf, &m.payload);
        }

        // Closed-index reclaimed hashes
        buf.extend_from_slice(&(self.reclaimed.len() as u32).to_le_bytes());
        for h in &self.reclaimed {
            write_hash(&mut buf, *h);
        }

        // Explicit edges (for opaque non-ProtoArc blocks)
        buf.extend_from_slice(&(self.edges.len() as u32).to_le_bytes());
        for (parent, children) in &self.edges {
            write_hash(&mut buf, *parent);
            write_hash_vec(&mut buf, children);
        }
        buf
    }

    pub(crate) fn decode(mut input: &[u8]) -> Result<Self, ProviderError> {
        let err = |msg: &str| ProviderError::CorruptManifestStore(msg.to_owned());
        if input.len() < 16 {
            return Err(err("truncated header"));
        }
        if &input[..4] != MANIFEST_STORE_MAGIC {
            return Err(err("bad PAMF magic"));
        }
        input = &input[4..];
        let version = read_u32(&mut input)?;
        if version != MANIFEST_STORE_VERSION {
            return Err(ProviderError::CorruptManifestStore(format!(
                "unsupported PAMF version {version}"
            )));
        }
        let commit_seq = read_u64(&mut input)?;

        let manifest_count = read_u32(&mut input)? as usize;
        let mut manifests = BTreeMap::new();
        for _ in 0..manifest_count {
            let name = String::from_utf8(read_len_bytes(&mut input)?.to_vec())
                .map_err(|_| err("invalid utf-8 manifest name"))?;
            let generation = read_u64(&mut input)?;
            let format_tag = String::from_utf8(read_len_bytes(&mut input)?.to_vec())
                .map_err(|_| err("invalid utf-8 format_tag"))?;
            let pinned_roots = read_hash_vec(&mut input)?;
            let delivery_roots = read_hash_vec(&mut input)?;
            let payload = Bytes::copy_from_slice(read_len_bytes(&mut input)?);
            manifests.insert(
                name,
                PublishedManifest {
                    generation,
                    format_tag,
                    pinned_roots,
                    delivery_roots,
                    payload,
                },
            );
        }

        let reclaimed_count = read_u32(&mut input)? as usize;
        let mut reclaimed = BTreeSet::new();
        for _ in 0..reclaimed_count {
            reclaimed.insert(read_hash(&mut input)?);
        }

        let edge_count = read_u32(&mut input)? as usize;
        let mut edges = BTreeMap::new();
        for _ in 0..edge_count {
            let parent = read_hash(&mut input)?;
            let children = read_hash_vec(&mut input)?;
            edges.insert(parent, children);
        }

        if !input.is_empty() {
            return Err(err("trailing bytes after manifest metadata"));
        }
        Ok(Self {
            commit_seq,
            manifests,
            reclaimed,
            edges,
        })
    }
}

#[cfg(feature = "mmap-protected-slab")]
const META_WAL_DELTA_MAGIC: &[u8; 4] = b"PMWD";
#[cfg(feature = "mmap-protected-slab")]
const META_WAL_DELTA_VERSION: u32 = 1;

/// Incremental metadata commit delta appended inside `active.wal` so `SyncMode::Synced` commits
/// persist both block payloads and manifest updates in a single `sync_all` barrier without
/// rewriting `manifests.bin`.
#[cfg(feature = "mmap-protected-slab")]
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PersistedMetaWalDelta {
    pub commit_seq: u64,
    pub manifests: Vec<(String, Option<PublishedManifest>)>,
    pub unreclaimed: Vec<TreeHash>,
    pub added_edges: Vec<(TreeHash, Vec<TreeHash>)>,
}

#[cfg(feature = "mmap-protected-slab")]
impl PersistedMetaWalDelta {
    pub(crate) fn encode(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(64);
        buf.extend_from_slice(META_WAL_DELTA_MAGIC);
        buf.extend_from_slice(&META_WAL_DELTA_VERSION.to_le_bytes());
        buf.extend_from_slice(&self.commit_seq.to_le_bytes());

        buf.extend_from_slice(&(self.manifests.len() as u32).to_le_bytes());
        for (name, opt) in &self.manifests {
            write_len_bytes(&mut buf, name.as_bytes());
            match opt {
                Some(m) => {
                    buf.push(1);
                    buf.extend_from_slice(&m.generation.to_le_bytes());
                    write_len_bytes(&mut buf, m.format_tag.as_bytes());
                    write_hash_vec(&mut buf, &m.pinned_roots);
                    write_hash_vec(&mut buf, &m.delivery_roots);
                    write_len_bytes(&mut buf, &m.payload);
                }
                None => {
                    buf.push(0);
                }
            }
        }

        write_hash_vec(&mut buf, &self.unreclaimed);

        buf.extend_from_slice(&(self.added_edges.len() as u32).to_le_bytes());
        for (parent, children) in &self.added_edges {
            write_hash(&mut buf, *parent);
            write_hash_vec(&mut buf, children);
        }
        buf
    }

    pub(crate) fn decode(mut input: &[u8]) -> Result<Self, ProviderError> {
        let err = |msg: &str| ProviderError::CorruptManifestStore(msg.to_owned());
        if input.len() < 16 {
            return Err(err("truncated PMWD header"));
        }
        if &input[..4] != META_WAL_DELTA_MAGIC {
            return Err(err("bad PMWD magic"));
        }
        input = &input[4..];
        let version = read_u32(&mut input)?;
        if version != META_WAL_DELTA_VERSION {
            return Err(ProviderError::CorruptManifestStore(format!(
                "unsupported PMWD version {version}"
            )));
        }
        let commit_seq = read_u64(&mut input)?;

        let manifest_count = read_u32(&mut input)? as usize;
        let mut manifests = Vec::with_capacity(manifest_count);
        for _ in 0..manifest_count {
            let name = String::from_utf8(read_len_bytes(&mut input)?.to_vec())
                .map_err(|_| err("invalid utf-8 manifest name in PMWD"))?;
            if input.is_empty() {
                return Err(err("unexpected eof (PMWD manifest tag)"));
            }
            let present = input[0];
            input = &input[1..];
            if present == 1 {
                let generation = read_u64(&mut input)?;
                let format_tag = String::from_utf8(read_len_bytes(&mut input)?.to_vec())
                    .map_err(|_| err("invalid utf-8 format_tag in PMWD"))?;
                let pinned_roots = read_hash_vec(&mut input)?;
                let delivery_roots = read_hash_vec(&mut input)?;
                let payload = Bytes::copy_from_slice(read_len_bytes(&mut input)?);
                manifests.push((
                    name,
                    Some(PublishedManifest {
                        generation,
                        format_tag,
                        pinned_roots,
                        delivery_roots,
                        payload,
                    }),
                ));
            } else if present == 0 {
                manifests.push((name, None));
            } else {
                return Err(err("invalid PMWD manifest presence byte"));
            }
        }

        let unreclaimed = read_hash_vec(&mut input)?;

        let edge_count = read_u32(&mut input)? as usize;
        let mut added_edges = Vec::with_capacity(edge_count);
        for _ in 0..edge_count {
            let parent = read_hash(&mut input)?;
            let children = read_hash_vec(&mut input)?;
            added_edges.push((parent, children));
        }

        Ok(Self {
            commit_seq,
            manifests,
            unreclaimed,
            added_edges,
        })
    }
}

#[cfg(any(feature = "mmap-protected-slab", test))]
fn write_len_bytes(buf: &mut Vec<u8>, bytes: &[u8]) {
    buf.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
    buf.extend_from_slice(bytes);
}

#[cfg(any(feature = "mmap-protected-slab", test))]
fn write_hash(buf: &mut Vec<u8>, h: TreeHash) {
    buf.push(h.algorithm_id().as_u8());
    buf.extend_from_slice(h.as_bytes());
}

#[cfg(any(feature = "mmap-protected-slab", test))]
fn write_hash_vec(buf: &mut Vec<u8>, hashes: &[TreeHash]) {
    buf.extend_from_slice(&(hashes.len() as u32).to_le_bytes());
    for &h in hashes {
        write_hash(buf, h);
    }
}

#[cfg(any(feature = "mmap-protected-slab", test))]
fn read_u32(cur: &mut &[u8]) -> Result<u32, ProviderError> {
    if cur.len() < 4 {
        return Err(ProviderError::CorruptManifestStore(
            "unexpected eof (u32)".into(),
        ));
    }
    let v = u32::from_le_bytes(cur[..4].try_into().expect("4 bytes"));
    *cur = &cur[4..];
    Ok(v)
}

#[cfg(any(feature = "mmap-protected-slab", test))]
fn read_u64(cur: &mut &[u8]) -> Result<u64, ProviderError> {
    if cur.len() < 8 {
        return Err(ProviderError::CorruptManifestStore(
            "unexpected eof (u64)".into(),
        ));
    }
    let v = u64::from_le_bytes(cur[..8].try_into().expect("8 bytes"));
    *cur = &cur[8..];
    Ok(v)
}

#[cfg(any(feature = "mmap-protected-slab", test))]
fn read_len_bytes<'a>(cur: &mut &'a [u8]) -> Result<&'a [u8], ProviderError> {
    let len = read_u32(cur)? as usize;
    if cur.len() < len {
        return Err(ProviderError::CorruptManifestStore(
            "unexpected eof (bytes)".into(),
        ));
    }
    let (head, tail) = cur.split_at(len);
    *cur = tail;
    Ok(head)
}

#[cfg(any(feature = "mmap-protected-slab", test))]
fn read_hash(cur: &mut &[u8]) -> Result<TreeHash, ProviderError> {
    if cur.len() < 33 {
        return Err(ProviderError::CorruptManifestStore(
            "unexpected eof (hash)".into(),
        ));
    }
    let alg = AlgorithmId::from_u8(cur[0]).map_err(|e: RuleError| {
        ProviderError::CorruptManifestStore(format!("invalid algorithm id: {e}"))
    })?;
    let mut bytes = [0u8; 32];
    bytes.copy_from_slice(&cur[1..33]);
    *cur = &cur[33..];
    Ok(TreeHash::with_algorithm_id(alg, bytes))
}

#[cfg(any(feature = "mmap-protected-slab", test))]
fn read_hash_vec(cur: &mut &[u8]) -> Result<Vec<TreeHash>, ProviderError> {
    let count = read_u32(cur)? as usize;
    let mut out = Vec::with_capacity(count.min(4096));
    for _ in 0..count {
        out.push(read_hash(cur)?);
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// SharedBlockPool & MemProvider — Reference In-Memory StorageProvider (#![forbid(unsafe_code)])
// ---------------------------------------------------------------------------

/// Snapshot metrics of a cross-worker [`SharedBlockPool`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SharedPoolStats {
    /// Total distinct `TreeHash` blocks currently resident in the pool.
    pub unique_blocks: usize,
    /// Total unique encoded payload bytes across all blocks in the pool.
    pub unique_bytes: u64,
    /// Cumulative number of cross-worker block deduplication / reuse hits.
    pub dedup_hits: u64,
}

/// Configurable sharded content-addressed block pool (`#![forbid(unsafe_code)]`) backed by
/// [`ShardedBlockStore<MemStore>`] and shared across sibling [`MemProvider`] workers
/// (`MemProvider::new_pooled`, `MemProvider::branch_head`).
///
/// Newly computed subtrees committed or dehydrated on any attached worker are deduplicated into a
/// single [`Bytes`] buffer in `SharedBlockPool` and can be linked into sibling workers via
/// [`MemProvider::import_pooled_closure`] or [`MemProvider::dehydrate_pooled`] with zero block
/// re-encoding or byte copying, while keeping each worker's manifests, snapshot holds, and
/// [`StorageProvider::reclaim_unreachable`] strictly isolated.
pub struct SharedBlockPool {
    store: ShardedBlockStore<MemStore>,
    dedup_hits: AtomicU64,
}

impl std::fmt::Debug for SharedBlockPool {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SharedBlockPool")
            .field("shard_count", &self.store.shard_count())
            .field("stats", &self.stats())
            .finish()
    }
}

impl Default for SharedBlockPool {
    fn default() -> Self {
        Self::new()
    }
}

impl SharedBlockPool {
    /// Construct an empty `SharedBlockPool` with [`DEFAULT_SHARD_COUNT`] (64) shards.
    pub fn new() -> Self {
        Self::with_shards(DEFAULT_SHARD_COUNT)
    }

    /// Construct an empty `SharedBlockPool` with a configurable number of shards (clamped to at
    /// least 1).
    pub fn with_shards(shard_count: usize) -> Self {
        Self::from_sharded(ShardedBlockStore::in_memory(shard_count.max(1)))
    }

    /// Wrap an existing [`ShardedBlockStore<MemStore>`] as a `SharedBlockPool`.
    pub fn from_sharded(store: ShardedBlockStore<MemStore>) -> Self {
        Self {
            store,
            dedup_hits: AtomicU64::new(0),
        }
    }

    /// Number of backing shards in this pool.
    pub fn shard_count(&self) -> usize {
        self.store.shard_count()
    }

    /// Borrow the underlying [`ShardedBlockStore<MemStore>`].
    pub fn as_sharded(&self) -> &ShardedBlockStore<MemStore> {
        &self.store
    }

    /// Insert `(hash, bytes, edges)` if absent, or return the existing pooled [`Bytes`] (and
    /// merge any explicit `edges`) while incrementing `dedup_hits`.
    pub fn intern_block(
        &self,
        hash: TreeHash,
        bytes: Bytes,
        edges: &[TreeHash],
    ) -> Result<Bytes, StoreError> {
        let (interned, hit) = self
            .store
            .shard_for(&hash)
            .intern_block(hash, bytes, edges)?;
        if hit {
            self.dedup_hits.fetch_add(1, Ordering::Relaxed);
        }
        Ok(interned)
    }

    fn get_entry(&self, hash: &TreeHash) -> Result<Option<MemBlockEntry>, StoreError> {
        self.store.shard_for(hash).get_entry(hash)
    }

    /// Snapshot current pool block count, unique payload bytes, and deduplication hits.
    pub fn stats(&self) -> SharedPoolStats {
        SharedPoolStats {
            unique_blocks: self.store.total_blocks(),
            unique_bytes: self.store.total_bytes(),
            dedup_hits: self.dedup_hits.load(Ordering::Relaxed),
        }
    }

    /// Reclaim blocks from `SharedBlockPool` that are not present in ANY of `providers` (across
    /// each provider's live blocks, synced blocks, published manifests, and active snapshot
    /// holds) nor reachable from `extra_retained_roots`.
    pub fn sweep_retained(
        &self,
        providers: &[&MemProvider],
        extra_retained_roots: &[TreeHash],
    ) -> Result<ReclaimReport, StoreError> {
        let mut keep: HashSet<TreeHash> = HashSet::new();
        for p in providers {
            let st = p.shared.state.read().map_err(|_| ProviderError::Poisoned)?;
            for (&h, _) in st.blocks.iter() {
                keep.insert(h);
            }
            drop(st);
            let sy = p
                .shared
                .synced
                .read()
                .map_err(|_| ProviderError::Poisoned)?;
            for (&h, _) in sy.blocks.iter() {
                keep.insert(h);
            }
            drop(sy);
            let holds = p
                .shared
                .active_snapshots
                .lock()
                .map_err(|_| ProviderError::Poisoned)?;
            let mut hold_roots = Vec::new();
            for m_map in holds.values() {
                for (_, m) in m_map.iter() {
                    hold_roots.extend(m.all_held_roots());
                }
            }
            drop(holds);
            if !hold_roots.is_empty() {
                let closure = self.trace_pool_closure(hold_roots)?;
                keep.extend(closure);
            }
        }
        if !extra_retained_roots.is_empty() {
            let closure = self.trace_pool_closure(extra_retained_roots.iter().copied())?;
            keep.extend(closure);
        }

        let mut blocks_retained = 0usize;
        let mut blocks_reclaimed = 0usize;
        let mut bytes_reclaimed = 0u64;
        for shard in self.store.shards() {
            let (ret, rec, bytes) = shard.retain_blocks(|h| keep.contains(h))?;
            blocks_retained += ret;
            blocks_reclaimed += rec;
            bytes_reclaimed += bytes;
        }
        Ok(ReclaimReport {
            blocks_retained,
            blocks_reclaimed,
            bytes_reclaimed,
        })
    }

    fn trace_pool_closure(
        &self,
        roots: impl IntoIterator<Item = TreeHash>,
    ) -> Result<HashSet<TreeHash>, StoreError> {
        let mut visited = HashSet::new();
        let mut queue = VecDeque::new();
        for r in roots {
            if visited.insert(r) {
                queue.push_back(r);
            }
        }
        let mut children_buf = Vec::new();
        while let Some(h) = queue.pop_front() {
            let Some(entry) = self.get_entry(&h)? else {
                visited.remove(&h);
                continue;
            };
            children_buf.clear();
            children_buf.extend_from_slice(&entry.edges);
            extract_protoarc_children(h, &entry.bytes, &mut children_buf);
            for child in children_buf.drain(..) {
                if visited.insert(child) {
                    queue.push_back(child);
                }
            }
        }
        Ok(visited)
    }
}

impl BlockStore for SharedBlockPool {
    fn get(&self, hash: &TreeHash) -> Result<Option<Bytes>, StoreError> {
        BlockStore::get(&self.store, hash)
    }

    fn put(&self, hash: TreeHash, bytes: Bytes) -> Result<(), StoreError> {
        let _ = self.intern_block(hash, bytes, &[])?;
        Ok(())
    }

    fn contains(&self, hash: &TreeHash) -> Result<bool, StoreError> {
        BlockStore::contains(&self.store, hash)
    }

    fn get_many(&self, hashes: &[TreeHash]) -> Result<Vec<Option<Bytes>>, StoreError> {
        BlockStore::get_many(&self.store, hashes)
    }

    fn put_many(&self, blocks: &[(TreeHash, Bytes)]) -> Result<(), StoreError> {
        for (h, b) in blocks {
            let _ = self.intern_block(*h, b.clone(), &[])?;
        }
        Ok(())
    }

    fn contains_many(&self, hashes: &[TreeHash]) -> Result<Vec<bool>, StoreError> {
        BlockStore::contains_many(&self.store, hashes)
    }
}

impl BlockReader for SharedBlockPool {
    fn get(&self, hash: &TreeHash) -> Result<Option<Bytes>, StoreError> {
        BlockStore::get(self, hash)
    }

    fn contains(&self, hash: &TreeHash) -> Result<bool, StoreError> {
        BlockStore::contains(self, hash)
    }

    fn get_many(&self, hashes: &[TreeHash]) -> Result<Vec<Option<Bytes>>, StoreError> {
        BlockStore::get_many(self, hashes)
    }

    fn contains_many(&self, hashes: &[TreeHash]) -> Result<Vec<bool>, StoreError> {
        BlockStore::contains_many(self, hashes)
    }
}

impl DynBorrowedBlockReader for SharedBlockPool {
    fn get_with(&self, hash: &TreeHash, f: &mut dyn FnMut(&[u8])) -> Result<bool, StoreError> {
        self.store.get_with(hash, f)
    }
}

impl BorrowedBlockReader for SharedBlockPool {
    type Guard<'a> = MemBlockGuard;

    fn get_borrowed<'a>(&'a self, hash: &TreeHash) -> Result<Option<Self::Guard<'a>>, StoreError> {
        self.store.get_borrowed(hash)
    }
}

impl BlockWriter for SharedBlockPool {
    fn put_borrowed(&self, block: BorrowedBlock<'_>) -> Result<(), StoreError> {
        let _ = self.intern_block(
            block.hash,
            Bytes::copy_from_slice(block.bytes),
            block.children,
        )?;
        Ok(())
    }
}

#[derive(Clone, Debug, Default)]
struct MemState {
    commit_seq: u64,
    blocks: crate::persistent::PersistentMap<TreeHash, Bytes>,
    edges: crate::persistent::PersistentMap<TreeHash, Vec<TreeHash>>,
    manifests: MemManifests,
}

type MemManifests = crate::persistent::PersistentMap<String, Arc<PublishedManifest>>;

struct MemShared {
    verify_mode: VerifyMode,
    pool: Option<Arc<SharedBlockPool>>,
    next_snap_id: AtomicU64,
    writer_lock: Mutex<()>,
    state: RwLock<MemState>,
    synced: RwLock<MemState>,
    active_snapshots: Mutex<HashMap<SnapshotId, MemManifests>>,
}

/// Safe, in-memory reference [`StorageProvider`] implementing atomic manifests, `Buffered`/`Synced`
/// durability watermark, volatile snapshot holds, durable `delivery_roots` holds, closed-index GC,
/// and integrity verification.
pub struct MemProvider {
    shared: Arc<MemShared>,
}

impl std::fmt::Debug for MemProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MemProvider")
            .field("verify_mode", &self.shared.verify_mode)
            .finish_non_exhaustive()
    }
}

impl Default for MemProvider {
    fn default() -> Self {
        Self::new()
    }
}

impl MemProvider {
    /// Construct a fresh `MemProvider` with [`VerifyMode::TrustedMetadata`].
    pub fn new() -> Self {
        Self::with_verify_mode(VerifyMode::TrustedMetadata)
    }

    /// Construct a fresh `MemProvider` attached to a new cross-worker [`SharedBlockPool`] using
    /// [`DEFAULT_SHARD_COUNT`] shards.
    pub fn new_pooled() -> (Self, Arc<SharedBlockPool>) {
        Self::new_pooled_with_shards(crate::store::DEFAULT_SHARD_COUNT)
    }

    /// Construct a fresh `MemProvider` attached to a new cross-worker [`SharedBlockPool`] with
    /// `shard_count` shards (clamped to at least 1).
    pub fn new_pooled_with_shards(shard_count: usize) -> (Self, Arc<SharedBlockPool>) {
        let pool = Arc::new(SharedBlockPool::with_shards(shard_count));
        let provider = Self::with_shared_pool(Arc::clone(&pool), VerifyMode::TrustedMetadata);
        (provider, pool)
    }

    /// Construct a fresh `MemProvider` attached to an existing cross-worker [`SharedBlockPool`].
    pub fn with_shared_pool(pool: Arc<SharedBlockPool>, verify_mode: VerifyMode) -> Self {
        Self {
            shared: Arc::new(MemShared {
                verify_mode,
                pool: Some(pool),
                next_snap_id: AtomicU64::new(1),
                writer_lock: Mutex::new(()),
                state: RwLock::new(MemState::default()),
                synced: RwLock::new(MemState::default()),
                active_snapshots: Mutex::new(HashMap::new()),
            }),
        }
    }

    /// Borrow the attached cross-worker [`SharedBlockPool`], if any.
    pub fn shared_pool(&self) -> Option<&Arc<SharedBlockPool>> {
        self.shared.pool.as_ref()
    }

    /// Construct a fresh `MemProvider` with an explicit read verification mode.
    pub fn with_verify_mode(verify_mode: VerifyMode) -> Self {
        Self {
            shared: Arc::new(MemShared {
                verify_mode,
                pool: None,
                next_snap_id: AtomicU64::new(1),
                writer_lock: Mutex::new(()),
                state: RwLock::new(MemState::default()),
                synced: RwLock::new(MemState::default()),
                active_snapshots: Mutex::new(HashMap::new()),
            }),
        }
    }

    /// Fork this `MemProvider` at its current committed head in $O(1)$ time, sharing committed
    /// blocks, explicit edges, published manifests, and any attached [`SharedBlockPool`] while
    /// isolating all subsequent writes, manifest updates, snapshot holds, and garbage collection.
    pub fn branch_head(&self) -> Result<Self, StoreError> {
        let state = self
            .shared
            .state
            .read()
            .map_err(|_| ProviderError::Poisoned)?
            .clone();
        Ok(Self {
            shared: Arc::new(MemShared {
                verify_mode: self.shared.verify_mode,
                pool: self.shared.pool.clone(),
                next_snap_id: AtomicU64::new(1),
                writer_lock: Mutex::new(()),
                state: RwLock::new(state.clone()),
                synced: RwLock::new(state),
                active_snapshots: Mutex::new(HashMap::new()),
            }),
        })
    }

    /// Link the transitive DAG closure of `roots` from the attached [`SharedBlockPool`] into this
    /// worker's local block index without copying block bytes, short-circuiting any subtree
    /// already present in this worker. Returns the number of newly linked blocks.
    ///
    /// Fails closed with [`ArcError::MissingBlock`] (wrapped in [`StoreError`]) if `self` has no
    /// [`SharedBlockPool`] or any reachable block in `roots` is absent from both `self` and the
    /// pool.
    pub fn import_pooled_closure(
        &self,
        roots: &[TreeHash],
        sync: SyncMode,
    ) -> Result<usize, StoreError> {
        let pool = self.shared.pool.as_ref().ok_or_else(|| {
            Box::new(ProviderError::CorruptManifestStore(
                "import_pooled_closure requires a MemProvider attached to a SharedBlockPool".into(),
            )) as StoreError
        })?;
        let _writer_guard = self
            .shared
            .writer_lock
            .lock()
            .map_err(|_| ProviderError::Poisoned)?;
        let mut state = self
            .shared
            .state
            .write()
            .map_err(|_| ProviderError::Poisoned)?;

        let mut visited: HashSet<TreeHash> = HashSet::new();
        let mut queue: VecDeque<TreeHash> = VecDeque::new();
        for &r in roots {
            if !state.blocks.contains_key(&r) && visited.insert(r) {
                queue.push_back(r);
            }
        }
        let mut imported: Vec<(TreeHash, Bytes, Vec<TreeHash>)> = Vec::new();
        let mut children_buf = Vec::new();
        while let Some(hash) = queue.pop_front() {
            let Some(entry) = pool.get_entry(&hash)? else {
                return Err(Box::new(ArcError::MissingBlock(hash)));
            };
            pool.dedup_hits.fetch_add(1, Ordering::Relaxed);
            children_buf.clear();
            children_buf.extend_from_slice(&entry.edges);
            extract_protoarc_children(hash, &entry.bytes, &mut children_buf);
            for child in children_buf.drain(..) {
                if !state.blocks.contains_key(&child) && visited.insert(child) {
                    queue.push_back(child);
                }
            }
            imported.push((hash, entry.bytes, entry.edges));
        }
        let count = imported.len();
        if count > 0 {
            for (h, b, edges) in imported {
                state.blocks.insert(h, b);
                if !edges.is_empty() {
                    state.edges.insert(h, edges);
                }
            }
            state.commit_seq += 1;
            if sync == SyncMode::Synced {
                let mut synced = self
                    .shared
                    .synced
                    .write()
                    .map_err(|_| ProviderError::Poisoned)?;
                *synced = state.clone();
            }
        } else if sync == SyncMode::Synced {
            let mut synced = self
                .shared
                .synced
                .write()
                .map_err(|_| ProviderError::Poisoned)?;
            *synced = state.clone();
        }
        Ok(count)
    }

    /// Dehydrate `arc` under `alg` into this worker AND any attached [`SharedBlockPool`],
    /// short-circuiting subtrees already committed on a sibling worker in the shared pool (linking
    /// their transitive closures without re-encoding `PA3*` blocks).
    pub fn dehydrate_pooled(
        &self,
        arc: &ProtoArc,
        alg: &dyn HasherAlg,
        sync: SyncMode,
    ) -> Result<TreeHash, ArcError> {
        let snap = self
            .snapshot()
            .map_err(|e| ArcError::Store(e.to_string()))?;
        let pool_opt = self.shared.pool.clone();

        struct PooledCapture<'a> {
            snap: &'a MemSnapshot,
            pool: Option<&'a SharedBlockPool>,
            staged: Mutex<Vec<(TreeHash, Bytes)>>,
            staged_set: Mutex<HashSet<TreeHash>>,
            pool_import_roots: Mutex<Vec<TreeHash>>,
        }

        impl BlockStore for PooledCapture<'_> {
            fn get(&self, hash: &TreeHash) -> Result<Option<Bytes>, StoreError> {
                if let Some(b) = self.snap.get(hash)? {
                    return Ok(Some(b));
                }
                if let Some(p) = self.pool {
                    return BlockStore::get(p, hash);
                }
                Ok(None)
            }

            fn put(&self, hash: TreeHash, bytes: Bytes) -> Result<(), StoreError> {
                let mut set = self
                    .staged_set
                    .lock()
                    .map_err(|_| ProviderError::Poisoned)?;
                if set.insert(hash) {
                    let bytes = if let Some(p) = self.pool {
                        p.intern_block(hash, bytes, &[])?
                    } else {
                        bytes
                    };
                    self.staged
                        .lock()
                        .map_err(|_| ProviderError::Poisoned)?
                        .push((hash, bytes));
                }
                Ok(())
            }

            fn contains(&self, hash: &TreeHash) -> Result<bool, StoreError> {
                if self
                    .staged_set
                    .lock()
                    .map_err(|_| ProviderError::Poisoned)?
                    .contains(hash)
                {
                    return Ok(true);
                }
                if self.snap.contains(hash)? {
                    return Ok(true);
                }
                if let Some(p) = self.pool
                    && BlockStore::contains(p, hash)?
                {
                    self.pool_import_roots
                        .lock()
                        .map_err(|_| ProviderError::Poisoned)?
                        .push(*hash);
                    return Ok(true);
                }
                Ok(false)
            }
        }

        let (root, import_roots, staged) = {
            let capture = PooledCapture {
                snap: &snap,
                pool: pool_opt.as_deref(),
                staged: Mutex::new(Vec::new()),
                staged_set: Mutex::new(HashSet::new()),
                pool_import_roots: Mutex::new(Vec::new()),
            };
            let root = dehydrate_node_with(arc.root(), alg, &capture)?;
            let import_roots = capture
                .pool_import_roots
                .into_inner()
                .map_err(|_| ArcError::Store("pooled capture lock poisoned".into()))?;
            let staged = capture
                .staged
                .into_inner()
                .map_err(|_| ArcError::Store("pooled capture lock poisoned".into()))?;
            (root, import_roots, staged)
        };
        drop(snap);

        if !import_roots.is_empty() {
            self.import_pooled_closure(&import_roots, SyncMode::Buffered)
                .map_err(|e| ArcError::Store(e.to_string()))?;
        }
        if !staged.is_empty() || sync == SyncMode::Synced {
            let mut tx = self
                .begin_write()
                .map_err(|e| ArcError::Store(e.to_string()))?;
            for (h, b) in &staged {
                tx.put_block(BorrowedBlock::new(*h, b.as_ref()))
                    .map_err(|e| ArcError::Store(e.to_string()))?;
            }
            tx.commit(sync)
                .map_err(|e| ArcError::Store(e.to_string()))?;
        }
        Ok(root)
    }

    /// Simulate a crash and reopen: discards all uncommitted/buffered state and volatile snapshot
    /// holds, recovering strictly the last [`SyncMode::Synced`] state under `verify_mode`.
    pub fn simulate_crash_reopen(&self, verify_mode: VerifyMode) -> Result<Self, StoreError> {
        let synced = self
            .shared
            .synced
            .read()
            .map_err(|_| ProviderError::Poisoned)?
            .clone();
        let reopened = Self {
            shared: Arc::new(MemShared {
                verify_mode,
                pool: self.shared.pool.clone(),
                next_snap_id: AtomicU64::new(1),
                writer_lock: Mutex::new(()),
                state: RwLock::new(synced.clone()),
                synced: RwLock::new(synced),
                active_snapshots: Mutex::new(HashMap::new()),
            }),
        };
        if verify_mode == VerifyMode::FullScan {
            reopened.verify(VerifyMode::FullScan)?;
        }
        Ok(reopened)
    }

    /// Test helper: overwrite a stored block's bytes in both live and synced state to simulate
    /// on-disk bitrot.
    #[doc(hidden)]
    pub fn corrupt_block_for_test(&self, hash: TreeHash, bad_bytes: Bytes) {
        if let Ok(mut st) = self.shared.state.write()
            && st.blocks.contains_key(&hash)
        {
            st.blocks.insert(hash, bad_bytes.clone());
        }
        if let Ok(mut st) = self.shared.synced.write()
            && st.blocks.contains_key(&hash)
        {
            st.blocks.insert(hash, bad_bytes);
        }
    }
}

/// Borrowed guard returned by [`MemSnapshot`] / [`MemProvider`].
#[derive(Clone, Debug)]
pub struct MemBlockGuard(Bytes);

impl AsRef<[u8]> for MemBlockGuard {
    fn as_ref(&self) -> &[u8] {
        self.0.as_ref()
    }
}

/// Pinned point-in-time snapshot of a [`MemProvider`].
///
/// Dropping this handle automatically releases its volatile hold.
pub struct MemSnapshot {
    id: SnapshotId,
    shared: Arc<MemShared>,
    manifests: MemManifests,
    /// Persistent roots. Capturing a snapshot never walks the block index.
    edges: crate::persistent::PersistentMap<TreeHash, Vec<TreeHash>>,
    blocks: crate::persistent::PersistentMap<TreeHash, Bytes>,
}

impl std::fmt::Debug for MemSnapshot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MemSnapshot")
            .field("id", &self.id)
            .field("manifests", &self.manifests.len())
            .finish_non_exhaustive()
    }
}

impl MemSnapshot {
    /// Start an independent volatile writer over this exact block view.
    /// The captured blocks and edges form the child's initial crash-recovery
    /// baseline, even if the parent has not synced. Parent manifests and sync
    /// state stay local to the parent. Publish the desired roots before GC.
    /// All blocks remain readable by hash, so this is not an access boundary.
    pub fn fork_blocks(&self) -> MemProvider {
        let state = MemState {
            blocks: self.blocks.clone(),
            edges: self.edges.clone(),
            ..MemState::default()
        };
        MemProvider {
            shared: Arc::new(MemShared {
                verify_mode: self.shared.verify_mode,
                pool: self.shared.pool.clone(),
                next_snap_id: AtomicU64::new(1),
                writer_lock: Mutex::new(()),
                state: RwLock::new(state.clone()),
                synced: RwLock::new(state),
                active_snapshots: Mutex::new(HashMap::new()),
            }),
        }
    }
}

impl Drop for MemSnapshot {
    fn drop(&mut self) {
        if let Ok(mut holds) = self.shared.active_snapshots.lock() {
            holds.remove(&self.id);
        }
    }
}

impl BlockReader for MemSnapshot {
    fn get(&self, hash: &TreeHash) -> Result<Option<Bytes>, StoreError> {
        let Some(bytes) = self.blocks.get(hash) else {
            return Ok(None);
        };
        if self.shared.verify_mode == VerifyMode::OnRead {
            verify_block_digest(*hash, bytes)?;
        }
        Ok(Some(bytes.clone()))
    }

    fn contains(&self, hash: &TreeHash) -> Result<bool, StoreError> {
        Ok(self.blocks.contains_key(hash))
    }
}

impl DynBorrowedBlockReader for MemSnapshot {
    fn get_with(&self, hash: &TreeHash, f: &mut dyn FnMut(&[u8])) -> Result<bool, StoreError> {
        let Some(bytes) = self.blocks.get(hash) else {
            return Ok(false);
        };
        if self.shared.verify_mode == VerifyMode::OnRead {
            verify_block_digest(*hash, bytes)?;
        }
        f(bytes.as_ref());
        Ok(true)
    }
}

impl BorrowedBlockReader for MemSnapshot {
    type Guard<'a> = MemBlockGuard;

    fn get_borrowed<'a>(&'a self, hash: &TreeHash) -> Result<Option<Self::Guard<'a>>, StoreError> {
        Ok(BlockReader::get(self, hash)?.map(MemBlockGuard))
    }
}

impl SnapshotView for MemSnapshot {
    fn snapshot_id(&self) -> SnapshotId {
        self.id
    }

    fn get_manifest(&self, name: &str) -> Result<Option<PublishedManifest>, StoreError> {
        Ok(self.manifests.get(name).map(|m| (**m).clone()))
    }

    fn list_manifests(&self, prefix: &str) -> Result<Vec<(String, PublishedManifest)>, StoreError> {
        let mut out: Vec<(String, PublishedManifest)> = self
            .manifests
            .iter()
            .filter(|(k, _)| k.starts_with(prefix))
            .map(|(k, v)| (k.clone(), (**v).clone()))
            .collect();
        out.sort_by(|a, b| a.0.cmp(&b.0));
        Ok(out)
    }
}

/// Atomic write transaction against a [`MemProvider`].
pub struct MemWriteTx<'a> {
    provider: &'a MemProvider,
    _writer_guard: std::sync::MutexGuard<'a, ()>,
    staged_blocks: Vec<(TreeHash, Bytes, Vec<TreeHash>)>,
    staged_manifests: BTreeMap<String, Option<PublishedManifest>>,
    base_manifests: MemManifests,
}

impl WriteTransaction for MemWriteTx<'_> {
    fn put_block(&mut self, block: BorrowedBlock<'_>) -> Result<(), StoreError> {
        self.staged_blocks.push((
            block.hash,
            Bytes::copy_from_slice(block.bytes),
            block.children.to_vec(),
        ));
        Ok(())
    }

    fn publish_manifest(
        &mut self,
        name: &str,
        manifest: &PublishedManifest,
    ) -> Result<(), StoreError> {
        self.staged_manifests
            .insert(name.to_owned(), Some(manifest.clone()));
        Ok(())
    }

    fn cas_manifest(
        &mut self,
        name: &str,
        expected_gen: Option<u64>,
        manifest: &PublishedManifest,
    ) -> Result<bool, StoreError> {
        let current = match self.staged_manifests.get(name) {
            Some(opt) => opt.as_ref().map(|m| m.generation),
            None => self.base_manifests.get(name).map(|m| m.generation),
        };
        if current != expected_gen {
            return Ok(false);
        }
        self.staged_manifests
            .insert(name.to_owned(), Some(manifest.clone()));
        Ok(true)
    }

    fn delete_manifest(&mut self, name: &str) -> Result<(), StoreError> {
        self.staged_manifests.insert(name.to_owned(), None);
        Ok(())
    }

    fn commit(self, sync: SyncMode) -> Result<CommitReceipt, StoreError> {
        let mut state = self
            .provider
            .shared
            .state
            .write()
            .map_err(|_| ProviderError::Poisoned)?;
        let blocks_written = self.staged_blocks.len();
        let manifests_changed = self.staged_manifests.len();

        let pool_opt = self.provider.shared.pool.as_deref();
        for (hash, bytes, children) in self.staged_blocks {
            let bytes = if let Some(pool) = pool_opt {
                pool.intern_block(hash, bytes, &children)?
            } else {
                bytes
            };
            if !state.blocks.contains_key(&hash) {
                state.blocks.insert(hash, bytes);
            }
            if !children.is_empty() {
                state.edges.insert(hash, children);
            }
        }
        for (name, opt) in self.staged_manifests {
            match opt {
                Some(m) => {
                    state.manifests.insert(name, Arc::new(m));
                }
                None => {
                    state.manifests.remove(name.as_str());
                }
            }
        }
        state.commit_seq += 1;
        let commit_seq = state.commit_seq;

        if sync == SyncMode::Synced {
            let mut synced = self
                .provider
                .shared
                .synced
                .write()
                .map_err(|_| ProviderError::Poisoned)?;
            *synced = state.clone();
        }

        Ok(CommitReceipt {
            commit_seq,
            sync,
            blocks_written,
            manifests_changed,
        })
    }
}

impl StorageProvider for MemProvider {
    type Snapshot = MemSnapshot;
    type WriteTx<'a> = MemWriteTx<'a>;

    fn snapshot(&self) -> Result<Self::Snapshot, StoreError> {
        let state = self
            .shared
            .state
            .read()
            .map_err(|_| ProviderError::Poisoned)?;
        let id = SnapshotId(self.shared.next_snap_id.fetch_add(1, Ordering::Relaxed));
        let manifests = state.manifests.clone();
        let blocks = state.blocks.clone();
        let edges = state.edges.clone();
        drop(state);

        let mut holds = self
            .shared
            .active_snapshots
            .lock()
            .map_err(|_| ProviderError::Poisoned)?;
        holds.insert(id, manifests.clone());

        Ok(MemSnapshot {
            id,
            shared: Arc::clone(&self.shared),
            manifests,
            edges,
            blocks,
        })
    }

    fn begin_write(&self) -> Result<Self::WriteTx<'_>, StoreError> {
        let writer_guard = self
            .shared
            .writer_lock
            .lock()
            .map_err(|_| ProviderError::Poisoned)?;
        let state = self
            .shared
            .state
            .read()
            .map_err(|_| ProviderError::Poisoned)?;
        Ok(MemWriteTx {
            provider: self,
            _writer_guard: writer_guard,
            staged_blocks: Vec::new(),
            staged_manifests: BTreeMap::new(),
            base_manifests: state.manifests.clone(),
        })
    }

    fn sync(&self) -> Result<(), StoreError> {
        let _writer_guard = self
            .shared
            .writer_lock
            .lock()
            .map_err(|_| ProviderError::Poisoned)?;
        let state = self
            .shared
            .state
            .read()
            .map_err(|_| ProviderError::Poisoned)?;
        let mut synced = self
            .shared
            .synced
            .write()
            .map_err(|_| ProviderError::Poisoned)?;
        *synced = state.clone();
        Ok(())
    }

    fn reclaim_unreachable(&self, options: ReclaimOptions) -> Result<ReclaimReport, StoreError> {
        let _writer_guard = self
            .shared
            .writer_lock
            .lock()
            .map_err(|_| ProviderError::Poisoned)?;
        let mut state = self
            .shared
            .state
            .write()
            .map_err(|_| ProviderError::Poisoned)?;
        let holds = self
            .shared
            .active_snapshots
            .lock()
            .map_err(|_| ProviderError::Poisoned)?;

        let mut roots = Vec::new();
        for (_, m) in state.manifests.iter() {
            roots.extend(m.all_held_roots());
        }
        for snap_manifests in holds.values() {
            for (_, m) in snap_manifests.iter() {
                roots.extend(m.all_held_roots());
            }
        }
        roots.extend(options.extra_retained_roots);
        drop(holds);

        let reachable = reachable_with_edges(
            roots,
            |h| state.edges.get(h),
            |h| Ok(state.blocks.get(h).cloned()),
        )?;

        let mut blocks_reclaimed = 0usize;
        let mut bytes_reclaimed = 0u64;
        let previous = state.blocks.clone();
        for (hash, bytes) in previous.iter() {
            if !reachable.contains(hash) {
                blocks_reclaimed += 1;
                bytes_reclaimed += bytes.len() as u64;
                state.blocks.remove(hash);
                state.edges.remove(hash);
            }
        }
        let blocks_retained = state.blocks.len();

        if options.sync.unwrap_or(SyncMode::Synced) == SyncMode::Synced {
            let mut synced = self
                .shared
                .synced
                .write()
                .map_err(|_| ProviderError::Poisoned)?;
            *synced = state.clone();
        }

        Ok(ReclaimReport {
            blocks_retained,
            blocks_reclaimed,
            bytes_reclaimed,
        })
    }

    fn verify(&self, mode: VerifyMode) -> Result<VerifyReport, StoreError> {
        let state = self
            .shared
            .state
            .read()
            .map_err(|_| ProviderError::Poisoned)?;
        let manifests_checked = state.manifests.len();
        let mut blocks_checked = 0usize;
        if mode == VerifyMode::FullScan {
            for (&hash, bytes) in state.blocks.iter() {
                verify_block_digest(hash, bytes)?;
                blocks_checked += 1;
            }
        }
        Ok(VerifyReport {
            mode,
            blocks_checked,
            manifests_checked,
        })
    }
}

/// Point-in-time [`SnapshotView`] adapter that memoizes `contains(&TreeHash)` in memory for the
/// lifetime of the immutable snapshot Hold.
///
/// Soundness: a [`SnapshotView`] pins an immutable point-in-time `Closure(basePubRoots)` (verified
/// by `ProtoArcCasArena.tla` `NoDanglingLiveClosure`), so neither membership nor non-membership can
/// change while the snapshot is alive. Wrapping a persistent snapshot (`SqliteSnapshot`,
/// `RedbSnapshot`, `FjallSnapshot`) in `CachedSnapshot` eliminates redundant disk `contains`
/// lookups across concurrent speculative `ForkHandle`s and multi-height speculation windows.
pub struct CachedSnapshot<S: SnapshotView> {
    inner: S,
    contains_cache: RwLock<HashMap<TreeHash, bool>>,
}

impl<S: SnapshotView> std::fmt::Debug for CachedSnapshot<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CachedSnapshot")
            .field("snapshot_id", &self.inner.snapshot_id())
            .finish_non_exhaustive()
    }
}

impl<S: SnapshotView> CachedSnapshot<S> {
    pub fn new(inner: S) -> Self {
        Self {
            inner,
            contains_cache: RwLock::new(HashMap::new()),
        }
    }

    /// Borrow the wrapped immutable [`SnapshotView`].
    pub fn inner(&self) -> &S {
        &self.inner
    }

    /// Unwrap the inner [`SnapshotView`].
    pub fn into_inner(self) -> S {
        self.inner
    }
}

impl<S: SnapshotView> BlockReader for CachedSnapshot<S> {
    fn get(&self, hash: &TreeHash) -> Result<Option<Bytes>, StoreError> {
        self.inner.get(hash)
    }

    fn contains(&self, hash: &TreeHash) -> Result<bool, StoreError> {
        if let Ok(guard) = self.contains_cache.read()
            && let Some(&present) = guard.get(hash)
        {
            return Ok(present);
        }
        let present = self.inner.contains(hash)?;
        if let Ok(mut guard) = self.contains_cache.write() {
            guard.insert(*hash, present);
        }
        Ok(present)
    }
}

impl<S: SnapshotView + DynBorrowedBlockReader> DynBorrowedBlockReader for CachedSnapshot<S> {
    fn get_with(&self, hash: &TreeHash, f: &mut dyn FnMut(&[u8])) -> Result<bool, StoreError> {
        self.inner.get_with(hash, f)
    }
}

impl<S: SnapshotView> SnapshotView for CachedSnapshot<S> {
    fn snapshot_id(&self) -> SnapshotId {
        self.inner.snapshot_id()
    }

    fn get_manifest(&self, name: &str) -> Result<Option<PublishedManifest>, StoreError> {
        self.inner.get_manifest(name)
    }

    fn list_manifests(&self, prefix: &str) -> Result<Vec<(String, PublishedManifest)>, StoreError> {
        self.inner.list_manifests(prefix)
    }

    fn as_ordered_reader(&self) -> Option<&dyn crate::ordered::OrderedReader> {
        self.inner.as_ordered_reader()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use protoarc_rule::{Keccak256Alg, Sha256Alg};

    #[test]
    fn persisted_provider_meta_binary_roundtrip_and_corruption_rejection() {
        let h1 = Sha256Alg::new().hash_parts(&[b"root-1"]);
        let h2 = Keccak256Alg::new().hash_parts(&[b"delivery-1"]);
        let h3 = Sha256Alg::new().hash_parts(&[b"reclaimed-1"]);

        let mut meta = PersistedProviderMeta {
            commit_seq: 42,
            ..Default::default()
        };
        meta.manifests.insert(
            "checkpoint/main".into(),
            PublishedManifest::new(7, "qune-checkpoint/1", vec![h1], b"payload".as_slice())
                .with_delivery_roots(vec![h2]),
        );
        meta.reclaimed.insert(h3);
        meta.edges.insert(h1, vec![h2]);

        let bytes = meta.encode();
        let decoded = PersistedProviderMeta::decode(&bytes).expect("decode roundtrip");
        assert_eq!(decoded, meta);

        // Truncated or bad magic must fail closed.
        assert!(PersistedProviderMeta::decode(&bytes[..8]).is_err());
        let mut bad_magic = bytes.clone();
        bad_magic[0] ^= 0xFF;
        assert!(PersistedProviderMeta::decode(&bad_magic).is_err());
    }
}
