// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Durable [`StorageProvider`] backed by [`MmapProtectedSlab`] (`PROT_READ` sealed `mmap` slabs)
//! plus a single-`fsync` WAL metadata commit log and periodic `manifests.bin` checkpoints.
//!
//! # Crash-Recovery & Durability Semantics
//!
//! - [`SyncMode::Buffered`] commits update in-memory manifests and stage blocks in a memory buffer
//!   without touching sealed slabs, `active.wal`, or `manifests.bin`. A crash recovers strictly
//!   the last [`SyncMode::Synced`] state.
//! - [`SyncMode::Synced`] commits buffered and newly staged blocks to `MmapProtectedSlab` and
//!   appends both the newly staged small chunks and a `PMWD` incremental metadata delta frame to
//!   `active.wal` in a single `write_all` + `sync_all` barrier (1 `fsync`, $O(\Delta)$ work).
//!   Periodic checkpoints (every `WAL_CHECKPOINT_THRESHOLD` synced commits, on
//!   [`ProtectedSlabProvider::sync`], on GC, or on clean `Drop` without unsynced buffered commits)
//!   seal active slabs, write `PASG` `global.idx` + `manifests.bin`, and only then clear
//!   `active.wal`.
//! - [`StorageProvider::reclaim_unreachable`] enforces closed-index reclamation by persisting
//!   unreachable hashes in `manifests.bin` so unreachable parents and children disappear together
//!   and never resurrect as zombies after reopen.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, RwLock};

use bytes::Bytes;
use protoarc_rule::TreeHash;

use crate::protected_slab::{
    MmapProtectedSlab, MmapProtectedSlabOptions, ProtectedSlabGuard, SlabCompactionReport,
};
use crate::provider::{
    BlockReader, BorrowedBlock, BorrowedBlockReader, CommitReceipt, DynBorrowedBlockReader,
    PersistedMetaWalDelta, PersistedProviderMeta, ProviderError, PublishedManifest, ReclaimOptions,
    ReclaimReport, SnapshotId, SnapshotView, StorageProvider, SyncMode, VerifyMode, VerifyReport,
    WriteTransaction, compute_reachable_closure, verify_block_digest,
};
use crate::store::{BlockStore, StoreError};

const MANIFEST_FILE: &str = "manifests.bin";
const MANIFEST_TMP_FILE: &str = "manifests.bin.tmp";
/// Number of WAL-only synced commits before compacting `active.wal` into a full `manifests.bin`
/// + `PASG` checkpoint.
const WAL_CHECKPOINT_THRESHOLD: usize = 1024;

#[derive(Clone, Debug)]
struct SealedMeta {
    commit_seq: u64,
    manifests: BTreeMap<String, PublishedManifest>,
    /// Closed-index tombstones of logically reclaimed blocks (persisted in `manifests.bin`).
    /// Shared via `Arc` with snapshots so snapshot creation is $O(1)$ without cloning a full
    /// live-block `HashSet`.
    reclaimed: Arc<BTreeSet<TreeHash>>,
    /// Explicit child edges for non-ProtoArc opaque blocks.
    edges: BTreeMap<TreeHash, Vec<TreeHash>>,
    /// Blocks committed via `SyncMode::Buffered` not yet flushed to `MmapProtectedSlab`.
    buffered_blocks: Arc<HashMap<TreeHash, Bytes>>,
    /// Manifest updates committed via `SyncMode::Buffered` not yet persisted to WAL/`manifests.bin`.
    pending_manifests: BTreeMap<String, Option<PublishedManifest>>,
    /// Tombstones cleared via `SyncMode::Buffered` not yet persisted to WAL/`manifests.bin`.
    pending_unreclaimed: BTreeSet<TreeHash>,
    /// Opaque child edges added via `SyncMode::Buffered` not yet persisted to WAL/`manifests.bin`.
    pending_edges: BTreeMap<TreeHash, Vec<TreeHash>>,
    /// Number of uncheckpointed `PMWD` frames currently live in `active.wal`.
    wal_meta_frames: usize,
    /// Set when a buffered GC or compaction updated `reclaimed` in a way that requires a full
    /// `manifests.bin` checkpoint on the next `SyncMode::Synced` commit.
    needs_full_checkpoint: bool,
}

struct SealedShared {
    dir: PathBuf,
    store: Arc<MmapProtectedSlab>,
    verify_mode: VerifyMode,
    next_snap_id: AtomicU64,
    writer_lock: Mutex<()>,
    meta: RwLock<SealedMeta>,
    active_snapshots: Mutex<HashMap<SnapshotId, BTreeMap<String, PublishedManifest>>>,
}

impl Drop for SealedShared {
    fn drop(&mut self) {
        if let Ok(mut meta) = self.meta.write() {
            let has_unsynced_buffered = !meta.buffered_blocks.is_empty()
                || !meta.pending_manifests.is_empty()
                || !meta.pending_unreclaimed.is_empty()
                || !meta.pending_edges.is_empty()
                || meta.needs_full_checkpoint;
            if meta.wal_meta_frames > 0 && !has_unsynced_buffered {
                let _ = flush_and_persist_meta(self, &mut meta, true);
                return;
            }
        }
        // When unsynced buffered commits exist (or there are no WAL metadata frames), flush sealed
        // slabs without promoting buffered manifests to `manifests.bin`; if `wal_has_meta` is true,
        // `MmapProtectedSlab::seal_small` keeps `active.wal` intact so durable synced commits
        // replay cleanly on reopen while unsynced buffered state is discarded.
        let _ = self.store.flush();
        let _ = self.store.write_global_index();
    }
}

/// Durable [`StorageProvider`] backed by [`MmapProtectedSlab`] with zero-copy `PROT_READ` slab
/// reads, single-`fsync` WAL atomic manifest publication, durable `delivery_roots` holds, and
/// closed-index GC.
pub struct ProtectedSlabProvider {
    shared: Arc<SealedShared>,
}

impl std::fmt::Debug for ProtectedSlabProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProtectedSlabProvider")
            .field("dir", &self.shared.dir)
            .field("verify_mode", &self.shared.verify_mode)
            .finish_non_exhaustive()
    }
}

impl ProtectedSlabProvider {
    /// Open (or create) a `ProtectedSlabProvider` in `dir` with default options and
    /// [`VerifyMode::TrustedMetadata`].
    pub fn open(dir: impl AsRef<Path>) -> Result<Self, StoreError> {
        Self::open_with(
            dir,
            MmapProtectedSlabOptions::default(),
            VerifyMode::TrustedMetadata,
        )
    }

    /// Open (or create) a `ProtectedSlabProvider` in `dir` with explicit slab options and verification
    /// policy.
    pub fn open_with(
        dir: impl AsRef<Path>,
        options: MmapProtectedSlabOptions,
        verify_mode: VerifyMode,
    ) -> Result<Self, StoreError> {
        let dir = dir.as_ref().to_path_buf();
        let store = Arc::new(MmapProtectedSlab::open_with(&dir, options)?);

        // Clean up any partial metadata file from an interrupted crash.
        let tmp_path = dir.join(MANIFEST_TMP_FILE);
        if tmp_path.exists() {
            fs::remove_file(&tmp_path)?;
        }

        let manifest_path = dir.join(MANIFEST_FILE);
        let mut persisted = if manifest_path.exists() {
            let raw = fs::read(&manifest_path)?;
            PersistedProviderMeta::decode(&raw)?
        } else {
            PersistedProviderMeta::default()
        };

        // Replay any durable `PMWD` incremental metadata frames recovered from `active.wal`.
        let replayed_frames = store.take_replayed_meta_frames()?;
        let wal_meta_frames = replayed_frames.len();
        for raw_frame in replayed_frames {
            let delta = PersistedMetaWalDelta::decode(&raw_frame)?;
            if delta.commit_seq > persisted.commit_seq {
                persisted.commit_seq = delta.commit_seq;
                for (name, opt) in delta.manifests {
                    match opt {
                        Some(m) => {
                            persisted.manifests.insert(name, m);
                        }
                        None => {
                            persisted.manifests.remove(&name);
                        }
                    }
                }
                for h in delta.unreclaimed {
                    persisted.reclaimed.remove(&h);
                }
                for (parent, children) in delta.added_edges {
                    persisted.edges.insert(parent, children);
                }
            }
        }

        let provider = Self {
            shared: Arc::new(SealedShared {
                dir,
                store,
                verify_mode,
                next_snap_id: AtomicU64::new(1),
                writer_lock: Mutex::new(()),
                meta: RwLock::new(SealedMeta {
                    commit_seq: persisted.commit_seq,
                    manifests: persisted.manifests,
                    reclaimed: Arc::new(persisted.reclaimed),
                    edges: persisted.edges,
                    buffered_blocks: Arc::new(HashMap::new()),
                    pending_manifests: BTreeMap::new(),
                    pending_unreclaimed: BTreeSet::new(),
                    pending_edges: BTreeMap::new(),
                    wal_meta_frames,
                    needs_full_checkpoint: false,
                }),
                active_snapshots: Mutex::new(HashMap::new()),
            }),
        };

        if verify_mode == VerifyMode::FullScan {
            provider.verify(VerifyMode::FullScan)?;
        }
        Ok(provider)
    }

    /// Borrow the underlying [`MmapProtectedSlab`] (e.g. for slab location inspection).
    pub fn protected_slab(&self) -> &MmapProtectedSlab {
        &self.shared.store
    }

    #[deprecated(note = "renamed to `protected_slab`")]
    pub fn sealed_store(&self) -> &MmapProtectedSlab {
        &self.shared.store
    }

    /// Directory holding `slabs/`, `lock`, and `manifests.bin`.
    pub fn dir(&self) -> &Path {
        &self.shared.dir
    }

    /// Flush all buffered commits to sealed `PROT_READ` slabs and atomically persist
    /// `manifests.bin` and `PASG` `global.idx`.
    pub fn sync(&self) -> Result<(), StoreError> {
        let _writer_guard = self
            .shared
            .writer_lock
            .lock()
            .map_err(|_| ProviderError::Poisoned)?;
        let mut meta = self
            .shared
            .meta
            .write()
            .map_err(|_| ProviderError::Poisoned)?;
        flush_and_persist_meta(&self.shared, &mut meta, true)
    }

    /// Run physical slab compaction on sealed slabs with dead-chunk ratio `>= min_dead_ratio`,
    /// preserving all currently live synced blocks and deferring `unlink` for slabs with active
    /// `FrozenLeaf` (`ReadGuard`) handles.
    pub fn compact_slabs(&self, min_dead_ratio: f64) -> Result<SlabCompactionReport, StoreError> {
        let _writer_guard = self
            .shared
            .writer_lock
            .lock()
            .map_err(|_| ProviderError::Poisoned)?;
        let mut meta = self
            .shared
            .meta
            .write()
            .map_err(|_| ProviderError::Poisoned)?;
        let commit_seq = meta.commit_seq;
        for hash in std::mem::take(&mut meta.pending_unreclaimed) {
            self.shared.store.mark_reclaimed_reborn(hash, commit_seq)?;
        }
        if !meta.buffered_blocks.is_empty() {
            let buffered_items: Vec<(TreeHash, Bytes)> =
                Arc::make_mut(&mut meta.buffered_blocks).drain().collect();
            for (hash, bytes) in buffered_items {
                self.shared.store.commit_at_seq(hash, &bytes, commit_seq)?;
                if Arc::make_mut(&mut meta.reclaimed).remove(&hash) {
                    self.shared.store.mark_reclaimed_reborn(hash, commit_seq)?;
                }
            }
        }
        let live_copy: HashSet<TreeHash> = self
            .shared
            .store
            .hashes()?
            .into_iter()
            .filter(|h| !meta.reclaimed.contains(h))
            .collect();
        let report = self
            .shared
            .store
            .compact_slabs(&live_copy, min_dead_ratio)?;
        // Prune tombstones for hashes physically removed from all slabs.
        let present: HashSet<TreeHash> = self.shared.store.hashes()?.into_iter().collect();
        Arc::make_mut(&mut meta.reclaimed).retain(|h| present.contains(h));
        self.shared.store.write_global_index()?;
        write_manifest_file(&self.shared.dir, &meta)?;
        self.shared.store.clear_wal_after_checkpoint()?;
        meta.pending_manifests.clear();
        meta.pending_unreclaimed.clear();
        meta.pending_edges.clear();
        meta.wal_meta_frames = 0;
        meta.needs_full_checkpoint = false;
        Ok(report)
    }

    /// Physically unlink any retired slabs whose active `ReadGuard`s have dropped.
    pub fn sweep_retired_slabs(&self) -> Result<usize, StoreError> {
        Ok(self.shared.store.sweep_retired_slabs()?)
    }
}

fn flush_and_persist_meta(
    shared: &SealedShared,
    meta: &mut SealedMeta,
    write_global_idx: bool,
) -> Result<(), StoreError> {
    let commit_seq = meta.commit_seq;
    for hash in std::mem::take(&mut meta.pending_unreclaimed) {
        shared.store.mark_reclaimed_reborn(hash, commit_seq)?;
    }
    if !meta.buffered_blocks.is_empty() {
        let buffered_items: Vec<(TreeHash, Bytes)> =
            Arc::make_mut(&mut meta.buffered_blocks).drain().collect();
        for (hash, bytes) in buffered_items {
            shared.store.commit_at_seq(hash, &bytes, commit_seq)?;
            if Arc::make_mut(&mut meta.reclaimed).remove(&hash) {
                shared.store.mark_reclaimed_reborn(hash, commit_seq)?;
            }
        }
    }
    shared.store.flush()?;
    if write_global_idx {
        shared.store.write_global_index()?;
    }
    write_manifest_file(&shared.dir, meta)?;
    // Strictly AFTER `manifests.bin` is atomically durable, unlink `active.wal`.
    shared.store.clear_wal_after_checkpoint()?;
    meta.pending_manifests.clear();
    meta.pending_unreclaimed.clear();
    meta.pending_edges.clear();
    meta.wal_meta_frames = 0;
    meta.needs_full_checkpoint = false;
    Ok(())
}

fn write_manifest_file(dir: &Path, meta: &SealedMeta) -> Result<(), StoreError> {
    let encoded = PersistedProviderMeta {
        commit_seq: meta.commit_seq,
        manifests: meta.manifests.clone(),
        reclaimed: (*meta.reclaimed).clone(),
        edges: meta.edges.clone(),
    }
    .encode();

    let tmp_path = dir.join(MANIFEST_TMP_FILE);
    let final_path = dir.join(MANIFEST_FILE);
    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(&tmp_path)?;
    file.write_all(&encoded)?;
    file.sync_all()?;
    drop(file);
    fs::rename(&tmp_path, &final_path)?;
    File::open(dir)?.sync_all()?;
    Ok(())
}

/// Pinned point-in-time snapshot over a [`ProtectedSlabProvider`].
///
/// Serves synced blocks zero-copy via [`FrozenLeaf`](crate::FrozenLeaf) over `PROT_READ` slabs.
/// Dropping this handle releases its volatile reachability hold.
pub struct ProtectedSlabSnapshot {
    id: SnapshotId,
    shared: Arc<SealedShared>,
    snap_seq: u64,
    manifests: BTreeMap<String, PublishedManifest>,
    reclaimed: Arc<BTreeSet<TreeHash>>,
    buffered_blocks: Arc<HashMap<TreeHash, Bytes>>,
}

impl std::fmt::Debug for ProtectedSlabSnapshot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProtectedSlabSnapshot")
            .field("id", &self.id)
            .field("snap_seq", &self.snap_seq)
            .field("manifests", &self.manifests.len())
            .finish_non_exhaustive()
    }
}

impl Drop for ProtectedSlabSnapshot {
    fn drop(&mut self) {
        if let Ok(mut holds) = self.shared.active_snapshots.lock() {
            holds.remove(&self.id);
        }
    }
}

impl ProtectedSlabSnapshot {
    fn load_guard(&self, hash: &TreeHash) -> Result<Option<ProtectedSlabGuard>, StoreError> {
        let guard = if let Some(buf) = self.buffered_blocks.get(hash) {
            ProtectedSlabGuard::Buffered(buf.clone())
        } else if !self.reclaimed.contains(hash)
            && self.shared.store.contains_at_seq(hash, self.snap_seq)?
        {
            match BorrowedBlockReader::get_borrowed(self.shared.store.as_ref(), hash)? {
                Some(g) => g,
                None => return Ok(None),
            }
        } else {
            return Ok(None);
        };

        if self.shared.verify_mode == VerifyMode::OnRead {
            verify_block_digest(*hash, guard.as_ref())?;
        }
        Ok(Some(guard))
    }
}

impl BlockReader for ProtectedSlabSnapshot {
    fn get(&self, hash: &TreeHash) -> Result<Option<Bytes>, StoreError> {
        Ok(self.load_guard(hash)?.map(ProtectedSlabGuard::into_bytes))
    }

    fn contains(&self, hash: &TreeHash) -> Result<bool, StoreError> {
        if self.buffered_blocks.contains_key(hash) {
            return Ok(true);
        }
        if self.reclaimed.contains(hash) {
            return Ok(false);
        }
        Ok(self.shared.store.contains_at_seq(hash, self.snap_seq)?)
    }
}

impl BorrowedBlockReader for ProtectedSlabSnapshot {
    type Guard<'a> = ProtectedSlabGuard;

    fn get_borrowed<'a>(&'a self, hash: &TreeHash) -> Result<Option<Self::Guard<'a>>, StoreError> {
        self.load_guard(hash)
    }
}

impl DynBorrowedBlockReader for ProtectedSlabSnapshot {
    fn get_with(&self, hash: &TreeHash, f: &mut dyn FnMut(&[u8])) -> Result<bool, StoreError> {
        match self.load_guard(hash)? {
            Some(guard) => {
                f(guard.as_ref());
                Ok(true)
            }
            None => Ok(false),
        }
    }
}

impl SnapshotView for ProtectedSlabSnapshot {
    fn snapshot_id(&self) -> SnapshotId {
        self.id
    }

    fn get_manifest(&self, name: &str) -> Result<Option<PublishedManifest>, StoreError> {
        Ok(self.manifests.get(name).cloned())
    }

    fn list_manifests(&self, prefix: &str) -> Result<Vec<(String, PublishedManifest)>, StoreError> {
        Ok(self
            .manifests
            .iter()
            .filter(|(k, _)| k.starts_with(prefix))
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect())
    }
}

/// Atomic write transaction against a [`ProtectedSlabProvider`].
pub struct ProtectedSlabWriteTx<'a> {
    provider: &'a ProtectedSlabProvider,
    _writer_guard: MutexGuard<'a, ()>,
    staged_blocks: Vec<(TreeHash, Bytes, Vec<TreeHash>)>,
    staged_manifests: BTreeMap<String, Option<PublishedManifest>>,
    base_manifests: BTreeMap<String, PublishedManifest>,
}

impl WriteTransaction for ProtectedSlabWriteTx<'_> {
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
        let mut meta_guard = self
            .provider
            .shared
            .meta
            .write()
            .map_err(|_| ProviderError::Poisoned)?;
        let meta = &mut *meta_guard;
        let blocks_written = self.staged_blocks.len();
        let manifests_changed = self.staged_manifests.len();
        let next_seq = meta.commit_seq + 1;

        match sync {
            SyncMode::Buffered => {
                let buffered = Arc::make_mut(&mut meta.buffered_blocks);
                for (hash, bytes, children) in self.staged_blocks {
                    let was_reclaimed = meta.reclaimed.contains(&hash);
                    if was_reclaimed
                        || !self
                            .provider
                            .shared
                            .store
                            .contains_at_seq(&hash, meta.commit_seq)?
                    {
                        buffered.entry(hash).or_insert(bytes);
                    }
                    if was_reclaimed {
                        Arc::make_mut(&mut meta.reclaimed).remove(&hash);
                        meta.pending_unreclaimed.insert(hash);
                    }
                    if !children.is_empty() {
                        meta.pending_edges.insert(hash, children.clone());
                        meta.edges.insert(hash, children);
                    }
                }
                for (name, opt) in self.staged_manifests {
                    meta.pending_manifests.insert(name.clone(), opt.clone());
                    match opt {
                        Some(m) => {
                            meta.manifests.insert(name, m);
                        }
                        None => {
                            meta.manifests.remove(&name);
                        }
                    }
                }
                meta.commit_seq = next_seq;
            }
            SyncMode::Synced => {
                // Single-fsync WAL commit path:
                // 1. Commit any previously buffered blocks plus newly staged blocks into
                //    `MmapProtectedSlab` tagged with `born_seq = next_seq`.
                // 2. Append all unsynced small chunks + a compact `PMWD` incremental metadata
                //    delta frame to `active.wal` in ONE `write_all` + `sync_all` barrier
                //    (zero `meta.clone()`, zero `manifests.bin` rewrite).
                let mut unreclaimed: Vec<TreeHash> =
                    meta.pending_unreclaimed.iter().copied().collect();
                for &hash in &unreclaimed {
                    self.provider
                        .shared
                        .store
                        .mark_reclaimed_reborn(hash, next_seq)?;
                }
                for (&hash, bytes) in meta.buffered_blocks.iter() {
                    self.provider
                        .shared
                        .store
                        .commit_at_seq(hash, bytes, next_seq)?;
                    if meta.reclaimed.contains(&hash) {
                        self.provider
                            .shared
                            .store
                            .mark_reclaimed_reborn(hash, next_seq)?;
                        unreclaimed.push(hash);
                    }
                }
                for (hash, bytes, _) in &self.staged_blocks {
                    self.provider
                        .shared
                        .store
                        .commit_at_seq(*hash, bytes, next_seq)?;
                    if meta.reclaimed.contains(hash) {
                        self.provider
                            .shared
                            .store
                            .mark_reclaimed_reborn(*hash, next_seq)?;
                        unreclaimed.push(*hash);
                    }
                }

                // Merge any pending buffered manifest/edge updates with this tx's staged updates
                // so the WAL frame is self-contained with respect to the last durable state.
                let mut delta_manifests = meta.pending_manifests.clone();
                for (name, opt) in &self.staged_manifests {
                    delta_manifests.insert(name.clone(), opt.clone());
                }
                let mut delta_edges = meta.pending_edges.clone();
                for (hash, _, children) in &self.staged_blocks {
                    if !children.is_empty() {
                        delta_edges.insert(*hash, children.clone());
                    }
                }

                if meta.needs_full_checkpoint {
                    // Apply in-memory updates then perform a full `manifests.bin` checkpoint.
                    if !meta.buffered_blocks.is_empty() {
                        Arc::make_mut(&mut meta.buffered_blocks).clear();
                    }
                    if !unreclaimed.is_empty() {
                        let rec = Arc::make_mut(&mut meta.reclaimed);
                        for h in &unreclaimed {
                            rec.remove(h);
                        }
                    }
                    for (hash, _, children) in self.staged_blocks {
                        if !children.is_empty() {
                            meta.edges.insert(hash, children);
                        }
                    }
                    for (name, opt) in self.staged_manifests {
                        match opt {
                            Some(m) => {
                                meta.manifests.insert(name, m);
                            }
                            None => {
                                meta.manifests.remove(&name);
                            }
                        }
                    }
                    meta.commit_seq = next_seq;
                    flush_and_persist_meta(&self.provider.shared, meta, true)?;
                } else {
                    let delta = PersistedMetaWalDelta {
                        commit_seq: next_seq,
                        manifests: delta_manifests.into_iter().collect(),
                        unreclaimed: unreclaimed.clone(),
                        added_edges: delta_edges.into_iter().collect(),
                    };
                    self.provider
                        .shared
                        .store
                        .sync_active_with_meta(&delta.encode())?;

                    // Durable on disk — now update in-memory `meta` in place.
                    if !meta.buffered_blocks.is_empty() {
                        Arc::make_mut(&mut meta.buffered_blocks).clear();
                    }
                    if !unreclaimed.is_empty() {
                        let rec = Arc::make_mut(&mut meta.reclaimed);
                        for h in unreclaimed {
                            rec.remove(&h);
                        }
                    }
                    for (hash, _, children) in self.staged_blocks {
                        if !children.is_empty() {
                            meta.edges.insert(hash, children);
                        }
                    }
                    for (name, opt) in self.staged_manifests {
                        match opt {
                            Some(m) => {
                                meta.manifests.insert(name, m);
                            }
                            None => {
                                meta.manifests.remove(&name);
                            }
                        }
                    }
                    meta.pending_manifests.clear();
                    meta.pending_unreclaimed.clear();
                    meta.pending_edges.clear();
                    meta.commit_seq = next_seq;
                    meta.wal_meta_frames += 1;

                    if meta.wal_meta_frames >= WAL_CHECKPOINT_THRESHOLD {
                        // Rotate `active.wal` into `manifests.bin` + sealed slab `<id>.idx`
                        // without stalling on an O(total_blocks) full `PASG` `global.idx`
                        // rewrite (`seal_inner` still enforces `DELTA_MERGE_THRESHOLD`, and
                        // `sync()` / clean `Drop` / compaction keep `global.idx` current).
                        flush_and_persist_meta(&self.provider.shared, meta, false)?;
                    }
                }
            }
        }

        Ok(CommitReceipt {
            commit_seq: meta.commit_seq,
            sync,
            blocks_written,
            manifests_changed,
        })
    }
}

impl StorageProvider for ProtectedSlabProvider {
    type Snapshot = ProtectedSlabSnapshot;
    type WriteTx<'a> = ProtectedSlabWriteTx<'a>;

    fn snapshot(&self) -> Result<Self::Snapshot, StoreError> {
        let meta = self
            .shared
            .meta
            .read()
            .map_err(|_| ProviderError::Poisoned)?;
        let id = SnapshotId(self.shared.next_snap_id.fetch_add(1, Ordering::Relaxed));
        let snap_seq = meta.commit_seq;
        let manifests = meta.manifests.clone();
        let reclaimed = Arc::clone(&meta.reclaimed);
        let buffered_blocks = Arc::clone(&meta.buffered_blocks);
        drop(meta);

        let mut holds = self
            .shared
            .active_snapshots
            .lock()
            .map_err(|_| ProviderError::Poisoned)?;
        holds.insert(id, manifests.clone());

        Ok(ProtectedSlabSnapshot {
            id,
            shared: Arc::clone(&self.shared),
            snap_seq,
            manifests,
            reclaimed,
            buffered_blocks,
        })
    }

    fn begin_write(&self) -> Result<Self::WriteTx<'_>, StoreError> {
        let writer_guard = self
            .shared
            .writer_lock
            .lock()
            .map_err(|_| ProviderError::Poisoned)?;
        let meta = self
            .shared
            .meta
            .read()
            .map_err(|_| ProviderError::Poisoned)?;
        Ok(ProtectedSlabWriteTx {
            provider: self,
            _writer_guard: writer_guard,
            staged_blocks: Vec::new(),
            staged_manifests: BTreeMap::new(),
            base_manifests: meta.manifests.clone(),
        })
    }

    fn reclaim_unreachable(&self, options: ReclaimOptions) -> Result<ReclaimReport, StoreError> {
        let _writer_guard = self
            .shared
            .writer_lock
            .lock()
            .map_err(|_| ProviderError::Poisoned)?;
        let mut meta_guard = self
            .shared
            .meta
            .write()
            .map_err(|_| ProviderError::Poisoned)?;
        let meta = &mut *meta_guard;
        let holds = self
            .shared
            .active_snapshots
            .lock()
            .map_err(|_| ProviderError::Poisoned)?;

        let mut roots = Vec::new();
        for m in meta.manifests.values() {
            roots.extend(m.all_held_roots());
        }
        for snap_manifests in holds.values() {
            for m in snap_manifests.values() {
                roots.extend(m.all_held_roots());
            }
        }
        roots.extend(options.extra_retained_roots);
        drop(holds);

        let edges_map: HashMap<TreeHash, Vec<TreeHash>> =
            meta.edges.iter().map(|(k, v)| (*k, v.clone())).collect();
        let store = Arc::clone(&self.shared.store);
        let reclaimed_snapshot = Arc::clone(&meta.reclaimed);
        let buffered_snapshot = Arc::clone(&meta.buffered_blocks);

        let reachable = compute_reachable_closure(roots, &edges_map, |h| {
            if let Some(buf) = buffered_snapshot.get(h) {
                return Ok(Some(buf.clone()));
            }
            if !reclaimed_snapshot.contains(h) {
                return BlockStore::get(store.as_ref(), h);
            }
            Ok(None)
        })?;

        let mut blocks_reclaimed = 0usize;
        let mut bytes_reclaimed = 0u64;

        // Reclaim unreachable buffered blocks
        let buffered = Arc::make_mut(&mut meta.buffered_blocks);
        buffered.retain(|h, bytes| {
            if reachable.contains(h) {
                true
            } else {
                blocks_reclaimed += 1;
                bytes_reclaimed += bytes.len() as u64;
                false
            }
        });

        // Closed-index GC on synced sealed blocks: mark unreachable hashes reclaimed atomically
        let all_store_hashes = self.shared.store.hashes()?;
        let mut newly_reclaimed = Vec::new();
        let mut live_synced_remaining = 0usize;
        for h in all_store_hashes {
            if meta.reclaimed.contains(&h) {
                continue;
            }
            if !reachable.contains(&h) {
                if let Some(loc) = self.shared.store.location(&h)? {
                    bytes_reclaimed += loc.len as u64;
                }
                newly_reclaimed.push(h);
                blocks_reclaimed += 1;
            } else {
                live_synced_remaining += 1;
            }
        }
        if !newly_reclaimed.is_empty() {
            let rec = Arc::make_mut(&mut meta.reclaimed);
            for h in newly_reclaimed {
                rec.insert(h);
                meta.pending_unreclaimed.remove(&h);
            }
        }
        meta.edges.retain(|h, _| reachable.contains(h));

        let blocks_retained = live_synced_remaining + meta.buffered_blocks.len();

        if options.sync.unwrap_or(SyncMode::Synced) == SyncMode::Synced {
            flush_and_persist_meta(&self.shared, meta, true)?;
        } else {
            meta.needs_full_checkpoint = true;
        }

        Ok(ReclaimReport {
            blocks_retained,
            blocks_reclaimed,
            bytes_reclaimed,
        })
    }

    fn verify(&self, mode: VerifyMode) -> Result<VerifyReport, StoreError> {
        let meta = self
            .shared
            .meta
            .read()
            .map_err(|_| ProviderError::Poisoned)?;
        let manifests_checked = meta.manifests.len();
        let mut blocks_checked = 0usize;
        if mode == VerifyMode::FullScan {
            for (&hash, bytes) in meta.buffered_blocks.iter() {
                verify_block_digest(hash, bytes)?;
                blocks_checked += 1;
            }
            for hash in self.shared.store.hashes()? {
                if meta.reclaimed.contains(&hash) {
                    continue;
                }
                let guard = BorrowedBlockReader::get_borrowed(self.shared.store.as_ref(), &hash)?
                    .ok_or_else(|| ProviderError::CorruptBlock {
                    hash,
                    reason: "live block missing from sealed slab".into(),
                })?;
                verify_block_digest(hash, guard.as_ref())?;
                blocks_checked += 1;
            }
        }
        Ok(VerifyReport {
            mode,
            blocks_checked,
            manifests_checked,
        })
    }

    fn sync(&self) -> Result<(), StoreError> {
        ProtectedSlabProvider::sync(self)
    }
}
