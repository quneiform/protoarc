// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Durable [`StorageProvider`] backed by [`MmapProtectedSlab`] (`PROT_READ` sealed `mmap` slabs)
//! plus an atomic `manifests.bin` metadata log.
//!
//! # Crash-Recovery & Durability Semantics
//!
//! - [`SyncMode::Buffered`] commits update in-memory manifests and stage blocks in a memory buffer
//!   without touching sealed slabs or `manifests.bin`. A crash recovers strictly the last
//!   [`SyncMode::Synced`] state.
//! - [`SyncMode::Synced`] commits buffered and newly staged blocks to `MmapProtectedSlab` and
//!   persists small chunks via `active.wal` (`MmapProtectedSlab::sync_active`, 1 WAL fsync; slabs
//!   auto-seal when `small_slab_capacity` fills or on [`ProtectedSlabProvider::sync`] / clean `Drop`),
//!   then atomically writes and renames `manifests.bin` with `sync_all`.
//! - [`StorageProvider::reclaim_unreachable`] enforces closed-index reclamation by persisting
//!   unreachable hashes in `manifests.bin` so unreachable parents and children disappear together
//!   and never resurrect as zombies after reopen.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, RwLock};

use protoarc_rule::TreeHash;

use crate::protected_slab::{
    MmapProtectedSlab, MmapProtectedSlabOptions, ProtectedSlabGuard, SlabCompactionReport,
};
use crate::provider::{
    BlockReader, BorrowedBlock, BorrowedBlockReader, CommitReceipt, DynBorrowedBlockReader,
    PersistedProviderMeta, ProviderError, PublishedManifest, ReclaimOptions, ReclaimReport,
    SnapshotId, SnapshotView, StorageProvider, SyncMode, VerifyMode, VerifyReport,
    WriteTransaction, compute_reachable_closure, verify_block_digest,
};
use crate::store::{BlockStore, StoreError};

const MANIFEST_FILE: &str = "manifests.bin";
const MANIFEST_TMP_FILE: &str = "manifests.bin.tmp";

#[derive(Clone, Debug)]
struct SealedMeta {
    commit_seq: u64,
    manifests: BTreeMap<String, PublishedManifest>,
    /// Closed-index tombstones of logically reclaimed blocks (persisted in `manifests.bin`).
    reclaimed: BTreeSet<TreeHash>,
    /// Explicit child edges for non-ProtoArc opaque blocks.
    edges: BTreeMap<TreeHash, Vec<TreeHash>>,
    /// Live blocks resident in `MmapProtectedSlab` (sealed on disk) minus `reclaimed`.
    live_synced: Arc<HashSet<TreeHash>>,
    /// Blocks committed via `SyncMode::Buffered` not yet flushed to `MmapProtectedSlab`.
    buffered_blocks: Arc<HashMap<TreeHash, Arc<[u8]>>>,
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
        let _ = self.store.flush();
        let _ = self.store.write_global_index();
    }
}

/// Durable [`StorageProvider`] backed by [`MmapProtectedSlab`] with zero-copy `PROT_READ` slab
/// reads, atomic manifest publication, durable `delivery_roots` holds, and closed-index GC.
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
        let persisted = if manifest_path.exists() {
            let raw = fs::read(&manifest_path)?;
            PersistedProviderMeta::decode(&raw)?
        } else {
            PersistedProviderMeta::default()
        };

        let mut live_synced = HashSet::new();
        for hash in store.hashes()? {
            if !persisted.reclaimed.contains(&hash) {
                live_synced.insert(hash);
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
                    reclaimed: persisted.reclaimed,
                    edges: persisted.edges,
                    live_synced: Arc::new(live_synced),
                    buffered_blocks: Arc::new(HashMap::new()),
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
        flush_and_persist_meta(&self.shared, &mut meta)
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
        let live_copy: HashSet<TreeHash> = meta.live_synced.iter().copied().collect();
        let report = self
            .shared
            .store
            .compact_slabs(&live_copy, min_dead_ratio)?;
        // Prune tombstones for hashes physically removed from all slabs.
        let present: HashSet<TreeHash> = self.shared.store.hashes()?.into_iter().collect();
        meta.reclaimed.retain(|h| present.contains(h));
        write_manifest_file(&self.shared.dir, &meta)?;
        Ok(report)
    }

    /// Physically unlink any retired slabs whose active `ReadGuard`s have dropped.
    pub fn sweep_retired_slabs(&self) -> Result<usize, StoreError> {
        Ok(self.shared.store.sweep_retired_slabs()?)
    }
}

fn flush_and_persist_meta(shared: &SealedShared, meta: &mut SealedMeta) -> Result<(), StoreError> {
    if !meta.buffered_blocks.is_empty() {
        let buffered = Arc::make_mut(&mut meta.buffered_blocks);
        let live = Arc::make_mut(&mut meta.live_synced);
        for (hash, bytes) in buffered.drain() {
            shared.store.commit(hash, &bytes)?;
            meta.reclaimed.remove(&hash);
            live.insert(hash);
        }
    }
    shared.store.flush()?;
    shared.store.write_global_index()?;
    write_manifest_file(&shared.dir, meta)
}

fn write_manifest_file(dir: &Path, meta: &SealedMeta) -> Result<(), StoreError> {
    let encoded = PersistedProviderMeta {
        commit_seq: meta.commit_seq,
        manifests: meta.manifests.clone(),
        reclaimed: meta.reclaimed.clone(),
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
    manifests: BTreeMap<String, PublishedManifest>,
    live_synced: Arc<HashSet<TreeHash>>,
    buffered_blocks: Arc<HashMap<TreeHash, Arc<[u8]>>>,
}

impl std::fmt::Debug for ProtectedSlabSnapshot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProtectedSlabSnapshot")
            .field("id", &self.id)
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
            ProtectedSlabGuard::Buffered(Arc::clone(buf))
        } else if self.live_synced.contains(hash) {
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
    fn get(&self, hash: &TreeHash) -> Result<Option<Arc<[u8]>>, StoreError> {
        Ok(self.load_guard(hash)?.map(|g| match g {
            ProtectedSlabGuard::Buffered(buf) => buf,
            ProtectedSlabGuard::Protected(leaf) => Arc::from(leaf.as_bytes()),
        }))
    }

    fn contains(&self, hash: &TreeHash) -> Result<bool, StoreError> {
        Ok(self.buffered_blocks.contains_key(hash) || self.live_synced.contains(hash))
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
    staged_blocks: Vec<(TreeHash, Arc<[u8]>, Vec<TreeHash>)>,
    staged_manifests: BTreeMap<String, Option<PublishedManifest>>,
    base_manifests: BTreeMap<String, PublishedManifest>,
}

impl WriteTransaction for ProtectedSlabWriteTx<'_> {
    fn put_block(&mut self, block: BorrowedBlock<'_>) -> Result<(), StoreError> {
        self.staged_blocks
            .push((block.hash, Arc::from(block.bytes), block.children.to_vec()));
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

        match sync {
            SyncMode::Buffered => {
                let buffered = Arc::make_mut(&mut meta.buffered_blocks);
                for (hash, bytes, children) in self.staged_blocks {
                    if !meta.live_synced.contains(&hash) {
                        buffered.entry(hash).or_insert(bytes);
                    }
                    meta.reclaimed.remove(&hash);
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
                meta.commit_seq += 1;
            }
            SyncMode::Synced => {
                // Persist any previously buffered blocks plus newly staged blocks into the active
                // slab + `active.wal` (1 WAL fsync; slabs auto-seal when full or on `sync()`),
                // avoiding forced per-commit slab sealing and `global.idx` rewrites on small cuts.
                let mut newly_synced =
                    Vec::with_capacity(meta.buffered_blocks.len() + self.staged_blocks.len());
                for (&hash, bytes) in meta.buffered_blocks.iter() {
                    self.provider.shared.store.commit(hash, bytes)?;
                    newly_synced.push(hash);
                }
                for (hash, bytes, _) in &self.staged_blocks {
                    self.provider.shared.store.commit(*hash, bytes)?;
                    newly_synced.push(*hash);
                }
                self.provider.shared.store.sync_active()?;

                let mut next_meta = meta.clone();
                Arc::make_mut(&mut next_meta.buffered_blocks).clear();
                let live = Arc::make_mut(&mut next_meta.live_synced);
                for hash in newly_synced {
                    next_meta.reclaimed.remove(&hash);
                    live.insert(hash);
                }
                for (hash, _, children) in self.staged_blocks {
                    if !children.is_empty() {
                        next_meta.edges.insert(hash, children);
                    }
                }
                for (name, opt) in self.staged_manifests {
                    match opt {
                        Some(m) => {
                            next_meta.manifests.insert(name, m);
                        }
                        None => {
                            next_meta.manifests.remove(&name);
                        }
                    }
                }
                next_meta.commit_seq += 1;
                write_manifest_file(&self.provider.shared.dir, &next_meta)?;
                *meta = next_meta;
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
        let manifests = meta.manifests.clone();
        let live_synced = Arc::clone(&meta.live_synced);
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
            manifests,
            live_synced,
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
        let live_snapshot = Arc::clone(&meta.live_synced);
        let buffered_snapshot = Arc::clone(&meta.buffered_blocks);

        let reachable = compute_reachable_closure(roots, &edges_map, |h| {
            if let Some(buf) = buffered_snapshot.get(h) {
                return Ok(Some(Arc::clone(buf)));
            }
            if live_snapshot.contains(h) {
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
        let mut newly_reclaimed = Vec::new();
        for &h in meta.live_synced.iter() {
            if !reachable.contains(&h) {
                if let Some(loc) = self.shared.store.location(&h)? {
                    bytes_reclaimed += loc.len as u64;
                }
                newly_reclaimed.push(h);
                blocks_reclaimed += 1;
            }
        }
        let live = Arc::make_mut(&mut meta.live_synced);
        for h in newly_reclaimed {
            live.remove(&h);
            meta.reclaimed.insert(h);
        }
        meta.edges.retain(|h, _| reachable.contains(h));

        let blocks_retained = meta.live_synced.len() + meta.buffered_blocks.len();

        if options.sync.unwrap_or(SyncMode::Synced) == SyncMode::Synced {
            flush_and_persist_meta(&self.shared, meta)?;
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
            for &hash in meta.live_synced.iter() {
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
