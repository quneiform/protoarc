// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! `protoarc-store-fjall` — Pure-Rust LSM-tree [`StorageProvider`] backed by `fjall`.
//!
//! # Strict Core Containment
//!
//! Owns **only** generic ProtoArc physical storage (`meta`, `blocks`, `manifests`, `edges`,
//! `ordered_idx`, `ordered_roots` keyspaces) with `#![forbid(unsafe_code)]`, zero
//! consumer-specific tables, and zero raw-keyspace escape hatches.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::ops::Bound;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, RwLock};

use bytes::Bytes;
use fjall::{Database, Keyspace, KeyspaceCreateOptions, PersistMode, Readable};
use protoarc_rule::{AlgorithmId, TreeHash};
use protoarc_tree::ordered::{OrderedReader, OrderedWriter, next_prefix_bound};
use protoarc_tree::provider::{
    BlockReader, BorrowedBlock, BorrowedBlockReader, BulkIngestWriter, CommitReceipt,
    DynBorrowedBlockReader, ProviderError, PublishedManifest, ReclaimOptions, ReclaimReport,
    SnapshotId, SnapshotView, StorageProvider, SyncMode, VerifyMode, VerifyReport,
    WriteTransaction, compute_reachable_closure, decode_hash_vec, encode_hash_vec,
    verify_block_digest,
};
use protoarc_tree::{PersistentMap, StoreError};
use thiserror::Error;

const FORMAT_KEY: &[u8] = b"format";
const COMMIT_SEQ_KEY: &[u8] = b"commit_seq";
const FORMAT_VALUE: &[u8] = b"protoarc-store-fjall/1";

/// Errors returned by [`FjallProvider`].
#[non_exhaustive]
#[derive(Debug, Error)]
pub enum FjallStoreError {
    #[error("fjall I/O error at {path}: {source}")]
    Io {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("fjall database error: {0}")]
    Database(String),
    #[error("fjall format mismatch: expected protoarc-store-fjall/1")]
    FormatMismatch,
    #[error("fjall provider lock poisoned")]
    Poisoned,
}

fn db_err(e: impl std::fmt::Display) -> FjallStoreError {
    FjallStoreError::Database(e.to_string())
}

fn block_key(hash: &TreeHash) -> [u8; 33] {
    let mut key = [0u8; 33];
    key[0] = hash.algorithm_id().as_u8();
    key[1..].copy_from_slice(hash.as_bytes());
    key
}

fn parse_block_key(key: &[u8]) -> Result<TreeHash, ProviderError> {
    if key.len() != 33 {
        return Err(ProviderError::CorruptManifestStore(format!(
            "invalid fjall block key length {}",
            key.len()
        )));
    }
    let alg = AlgorithmId::from_u8(key[0]).map_err(|e| {
        ProviderError::CorruptManifestStore(format!("invalid block key algorithm id: {e}"))
    })?;
    let mut bytes = [0u8; 32];
    bytes.copy_from_slice(&key[1..33]);
    Ok(TreeHash::with_algorithm_id(alg, bytes))
}

fn ordered_index_prefix(index: &str) -> Vec<u8> {
    let name_bytes = index.as_bytes();
    let mut out = Vec::with_capacity(4 + name_bytes.len());
    out.extend_from_slice(&(name_bytes.len() as u32).to_be_bytes());
    out.extend_from_slice(name_bytes);
    out
}

fn ordered_composite_key(index: &str, key: &[u8]) -> Vec<u8> {
    let mut out = ordered_index_prefix(index);
    out.extend_from_slice(key);
    out
}

#[derive(Clone, Default)]
struct BufferedState {
    commit_seq: u64,
    blocks: PersistentMap<TreeHash, Bytes>,
    edges: PersistentMap<TreeHash, Arc<[TreeHash]>>,
    manifests: BTreeMap<String, Option<PublishedManifest>>,
    cleared_ordered: BTreeSet<String>,
    ordered: BTreeMap<Vec<u8>, Option<Bytes>>,
    ordered_roots: BTreeMap<String, Option<TreeHash>>,
    has_unsynced: bool,
}

struct FjallShared {
    dir: PathBuf,
    db: Database,
    ks_meta: Keyspace,
    ks_blocks: Keyspace,
    ks_manifests: Keyspace,
    ks_edges: Keyspace,
    ks_ordered: Keyspace,
    ks_ordered_roots: Keyspace,
    verify_mode: VerifyMode,
    next_snap_id: AtomicU64,
    writer_lock: Mutex<()>,
    buffered: RwLock<Arc<BufferedState>>,
    active_snapshots: Mutex<HashMap<SnapshotId, BTreeMap<String, PublishedManifest>>>,
}

/// Pure-Rust LSM-tree [`StorageProvider`] backed by `fjall`.
pub struct FjallProvider {
    shared: Arc<FjallShared>,
}

impl std::fmt::Debug for FjallProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FjallProvider")
            .field("dir", &self.shared.dir)
            .field("verify_mode", &self.shared.verify_mode)
            .finish_non_exhaustive()
    }
}

impl FjallProvider {
    /// Open (or create) a `fjall` LSM store inside `dir` with [`VerifyMode::TrustedMetadata`].
    pub fn open(dir: impl AsRef<Path>) -> Result<Self, StoreError> {
        Self::open_with(dir, VerifyMode::TrustedMetadata)
    }

    /// Open (or create) a `fjall` LSM store inside `dir` with an explicit [`VerifyMode`].
    pub fn open_with(dir: impl AsRef<Path>, verify_mode: VerifyMode) -> Result<Self, StoreError> {
        let dir = dir.as_ref().to_path_buf();
        fs::create_dir_all(&dir).map_err(|source| FjallStoreError::Io {
            path: dir.clone(),
            source,
        })?;
        let db = Database::builder(&dir).open().map_err(db_err)?;
        let ks_meta = db
            .keyspace("meta", KeyspaceCreateOptions::default)
            .map_err(db_err)?;
        let ks_blocks = db
            .keyspace("blocks", KeyspaceCreateOptions::default)
            .map_err(db_err)?;
        let ks_manifests = db
            .keyspace("manifests", KeyspaceCreateOptions::default)
            .map_err(db_err)?;
        let ks_edges = db
            .keyspace("edges", KeyspaceCreateOptions::default)
            .map_err(db_err)?;
        let ks_ordered = db
            .keyspace("ordered_idx", KeyspaceCreateOptions::default)
            .map_err(db_err)?;
        let ks_ordered_roots = db
            .keyspace("ordered_roots", KeyspaceCreateOptions::default)
            .map_err(db_err)?;

        match ks_meta.get(FORMAT_KEY).map_err(db_err)? {
            Some(bytes) if bytes.as_ref() == FORMAT_VALUE => {}
            Some(_) => return Err(Box::new(FjallStoreError::FormatMismatch)),
            None => {
                let mut batch = db.batch().durability(Some(PersistMode::SyncAll));
                batch.insert(&ks_meta, FORMAT_KEY, FORMAT_VALUE);
                batch.insert(&ks_meta, COMMIT_SEQ_KEY, 0u64.to_le_bytes());
                batch.commit().map_err(db_err)?;
            }
        }

        let commit_seq = match ks_meta.get(COMMIT_SEQ_KEY).map_err(db_err)? {
            Some(bytes) => {
                let arr: [u8; 8] = bytes.as_ref().try_into().map_err(|_| {
                    ProviderError::CorruptManifestStore(
                        "invalid commit_seq length in fjall meta".into(),
                    )
                })?;
                u64::from_le_bytes(arr)
            }
            None => 0,
        };

        let provider = Self {
            shared: Arc::new(FjallShared {
                dir,
                db,
                ks_meta,
                ks_blocks,
                ks_manifests,
                ks_edges,
                ks_ordered,
                ks_ordered_roots,
                verify_mode,
                next_snap_id: AtomicU64::new(1),
                writer_lock: Mutex::new(()),
                buffered: RwLock::new(Arc::new(BufferedState {
                    commit_seq,
                    ..Default::default()
                })),
                active_snapshots: Mutex::new(HashMap::new()),
            }),
        };

        if verify_mode == VerifyMode::FullScan {
            provider.verify(VerifyMode::FullScan)?;
        }
        Ok(provider)
    }

    pub fn dir(&self) -> &Path {
        &self.shared.dir
    }

    /// Start a first-class [`BulkIngestWriter`] committing batches in one atomic `fjall` batch.
    pub fn begin_bulk_ingest(&self) -> Result<FjallBulkIngest<'_>, StoreError> {
        let writer_guard = self
            .shared
            .writer_lock
            .lock()
            .map_err(|_| FjallStoreError::Poisoned)?;
        self.flush_buffered_locked()?;
        Ok(FjallBulkIngest {
            provider: self,
            _writer_guard: writer_guard,
            blocks: Vec::new(),
        })
    }

    /// Test helper: overwrite a stored block directly in `blocks` to simulate on-disk bitrot.
    #[doc(hidden)]
    pub fn corrupt_block_for_test(
        &self,
        hash: TreeHash,
        bad_bytes: &[u8],
    ) -> Result<(), StoreError> {
        let _writer = self
            .shared
            .writer_lock
            .lock()
            .map_err(|_| FjallStoreError::Poisoned)?;
        let mut batch = self
            .shared
            .db
            .batch()
            .durability(Some(PersistMode::SyncAll));
        batch.insert(&self.shared.ks_blocks, block_key(&hash), bad_bytes);
        batch.commit().map_err(db_err)?;
        Ok(())
    }

    fn flush_buffered_locked(&self) -> Result<(), StoreError> {
        let buf = self
            .shared
            .buffered
            .read()
            .map_err(|_| FjallStoreError::Poisoned)?
            .clone();
        if !buf.has_unsynced {
            return Ok(());
        }
        flush_state_to_fjall(&self.shared, &buf)?;
        let mut guard = self
            .shared
            .buffered
            .write()
            .map_err(|_| FjallStoreError::Poisoned)?;
        *guard = Arc::new(BufferedState {
            commit_seq: buf.commit_seq,
            ..Default::default()
        });
        Ok(())
    }
}

fn read_all_manifests(
    snap: &fjall::Snapshot,
    ks: &Keyspace,
) -> Result<BTreeMap<String, PublishedManifest>, StoreError> {
    let mut out = BTreeMap::new();
    for guard in snap.iter(ks) {
        let (k, v) = guard.into_inner().map_err(db_err)?;
        let name = String::from_utf8(k.as_ref().to_vec()).map_err(|e| {
            ProviderError::CorruptManifestStore(format!("non-utf8 manifest key: {e}"))
        })?;
        out.insert(name, PublishedManifest::decode_v1(v.as_ref())?);
    }
    Ok(out)
}

fn read_all_edges(
    snap: &fjall::Snapshot,
    ks: &Keyspace,
) -> Result<HashMap<TreeHash, Vec<TreeHash>>, StoreError> {
    let mut out = HashMap::new();
    for guard in snap.iter(ks) {
        let (k, v) = guard.into_inner().map_err(db_err)?;
        out.insert(parse_block_key(k.as_ref())?, decode_hash_vec(v.as_ref())?);
    }
    Ok(out)
}

fn flush_state_to_fjall(shared: &FjallShared, buf: &BufferedState) -> Result<(), StoreError> {
    let mut batch = shared.db.batch().durability(Some(PersistMode::SyncAll));
    for (hash, bytes) in buf.blocks.iter() {
        batch.insert(&shared.ks_blocks, block_key(hash), bytes.as_ref());
    }
    for (hash, children) in buf.edges.iter() {
        if !children.is_empty() {
            batch.insert(&shared.ks_edges, block_key(hash), encode_hash_vec(children));
        }
    }
    for (name, opt) in &buf.manifests {
        match opt {
            Some(m) => batch.insert(&shared.ks_manifests, name.as_bytes(), m.encode_v1()),
            None => batch.remove(&shared.ks_manifests, name.as_bytes()),
        }
    }
    if !buf.cleared_ordered.is_empty() {
        let snap = shared.db.snapshot();
        for index in &buf.cleared_ordered {
            let pfx = ordered_index_prefix(index);
            for guard in snap.prefix(&shared.ks_ordered, pfx.as_slice()) {
                let k = guard.key().map_err(db_err)?;
                batch.remove(&shared.ks_ordered, k.as_ref());
            }
        }
    }
    for (k, v_opt) in &buf.ordered {
        match v_opt {
            Some(v) => batch.insert(&shared.ks_ordered, k.as_slice(), v.as_ref()),
            None => batch.remove(&shared.ks_ordered, k.as_slice()),
        }
    }
    for (index, r_opt) in &buf.ordered_roots {
        match r_opt {
            Some(r) => batch.insert(&shared.ks_ordered_roots, index.as_bytes(), block_key(r)),
            None => batch.remove(&shared.ks_ordered_roots, index.as_bytes()),
        }
    }
    batch.insert(
        &shared.ks_meta,
        COMMIT_SEQ_KEY,
        buf.commit_seq.to_le_bytes(),
    );
    batch.commit().map_err(db_err)?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Zero-Copy Guard & MVCC LSM SnapshotView
// ---------------------------------------------------------------------------

/// Guard holding either a zero-copy `fjall::UserValue` slice or a buffered [`Bytes`].
pub enum FjallBlockGuard {
    Disk(fjall::UserValue),
    Buffered(Bytes),
}

impl FjallBlockGuard {
    /// Convert this guard into a zero-copy [`Bytes`] buffer backed directly by the underlying
    /// `fjall::UserValue` (via `Bytes::from_owner`) or buffered [`Bytes`].
    pub fn into_bytes(self) -> Bytes {
        match self {
            Self::Disk(v) => Bytes::from_owner(v),
            Self::Buffered(b) => b,
        }
    }
}

impl AsRef<[u8]> for FjallBlockGuard {
    fn as_ref(&self) -> &[u8] {
        match self {
            Self::Disk(v) => v.as_ref(),
            Self::Buffered(b) => b.as_ref(),
        }
    }
}

/// Pinned point-in-time MVCC snapshot over a [`FjallProvider`].
pub struct FjallSnapshot {
    id: SnapshotId,
    shared: Arc<FjallShared>,
    manifests: BTreeMap<String, PublishedManifest>,
    buffered: Arc<BufferedState>,
    snap: fjall::Snapshot,
}

impl std::fmt::Debug for FjallSnapshot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FjallSnapshot")
            .field("id", &self.id)
            .field("manifests", &self.manifests.len())
            .finish_non_exhaustive()
    }
}

impl Drop for FjallSnapshot {
    fn drop(&mut self) {
        if let Ok(mut holds) = self.shared.active_snapshots.lock() {
            holds.remove(&self.id);
        }
    }
}

impl BlockReader for FjallSnapshot {
    fn get(&self, hash: &TreeHash) -> Result<Option<Bytes>, StoreError> {
        Ok(BorrowedBlockReader::get_borrowed(self, hash)?.map(FjallBlockGuard::into_bytes))
    }

    fn contains(&self, hash: &TreeHash) -> Result<bool, StoreError> {
        if self.buffered.blocks.contains_key(hash) {
            return Ok(true);
        }
        Ok(self
            .snap
            .contains_key(&self.shared.ks_blocks, block_key(hash))
            .map_err(db_err)?)
    }
}

impl BorrowedBlockReader for FjallSnapshot {
    type Guard<'a> = FjallBlockGuard;

    fn get_borrowed<'a>(&'a self, hash: &TreeHash) -> Result<Option<Self::Guard<'a>>, StoreError> {
        if let Some(b) = self.buffered.blocks.get(hash) {
            if self.shared.verify_mode == VerifyMode::OnRead {
                verify_block_digest(*hash, b)?;
            }
            return Ok(Some(FjallBlockGuard::Buffered(b.clone())));
        }
        let Some(val) = self
            .snap
            .get(&self.shared.ks_blocks, block_key(hash))
            .map_err(db_err)?
        else {
            return Ok(None);
        };
        if self.shared.verify_mode == VerifyMode::OnRead {
            verify_block_digest(*hash, val.as_ref())?;
        }
        Ok(Some(FjallBlockGuard::Disk(val)))
    }
}

impl DynBorrowedBlockReader for FjallSnapshot {
    fn get_with(&self, hash: &TreeHash, f: &mut dyn FnMut(&[u8])) -> Result<bool, StoreError> {
        match BorrowedBlockReader::get_borrowed(self, hash)? {
            Some(g) => {
                f(g.as_ref());
                Ok(true)
            }
            None => Ok(false),
        }
    }
}

impl SnapshotView for FjallSnapshot {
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

    fn as_ordered_reader(&self) -> Option<&dyn OrderedReader> {
        Some(self)
    }
}

impl FjallSnapshot {
    fn disk_ordered_bounds(
        index: &str,
        start: Bound<&[u8]>,
        end: Bound<&[u8]>,
    ) -> (Vec<u8>, Bound<Vec<u8>>, Bound<Vec<u8>>) {
        let pfx = ordered_index_prefix(index);
        let idx_upper = next_prefix_bound(&pfx);
        let lo = match start {
            Bound::Included(k) => Bound::Included(ordered_composite_key(index, k)),
            Bound::Excluded(k) => Bound::Excluded(ordered_composite_key(index, k)),
            Bound::Unbounded => Bound::Included(pfx.clone()),
        };
        let hi = match end {
            Bound::Included(k) => Bound::Included(ordered_composite_key(index, k)),
            Bound::Excluded(k) => Bound::Excluded(ordered_composite_key(index, k)),
            Bound::Unbounded => match idx_upper {
                Some(u) => Bound::Excluded(u),
                None => Bound::Unbounded,
            },
        };
        (pfx, lo, hi)
    }

    fn merge_ordered_range(
        &self,
        index: &str,
        start: Bound<&[u8]>,
        end: Bound<&[u8]>,
    ) -> Result<Vec<(Vec<u8>, Bytes)>, StoreError> {
        let (pfx, lo, hi) = Self::disk_ordered_bounds(index, start, end);
        let mut out = BTreeMap::new();
        if !self.buffered.cleared_ordered.contains(index) {
            for guard in self
                .snap
                .range(&self.shared.ks_ordered, (lo.clone(), hi.clone()))
            {
                let (k, v) = guard.into_inner().map_err(db_err)?;
                out.insert(
                    k.as_ref()[pfx.len()..].to_vec(),
                    Bytes::copy_from_slice(v.as_ref()),
                );
            }
        }
        if !self.buffered.ordered.is_empty() {
            for (full_k, v_opt) in self.buffered.ordered.range((lo, hi)) {
                let stripped = full_k[pfx.len()..].to_vec();
                match v_opt {
                    Some(v) => {
                        out.insert(stripped, v.clone());
                    }
                    None => {
                        out.remove(&stripped);
                    }
                }
            }
        }
        Ok(out.into_iter().collect())
    }
}

impl OrderedReader for FjallSnapshot {
    fn ordered_get(&self, index: &str, key: &[u8]) -> Result<Option<Bytes>, StoreError> {
        let full = ordered_composite_key(index, key);
        if let Some(opt) = self.buffered.ordered.get(&full) {
            return Ok(opt.clone());
        }
        if self.buffered.cleared_ordered.contains(index) {
            return Ok(None);
        }
        Ok(self
            .snap
            .get(&self.shared.ks_ordered, full.as_slice())
            .map_err(db_err)?
            .map(|v| Bytes::copy_from_slice(v.as_ref())))
    }

    fn ordered_lower_bound(
        &self,
        index: &str,
        key: &[u8],
    ) -> Result<Option<(Vec<u8>, Bytes)>, StoreError> {
        if self.buffered.ordered.is_empty() && !self.buffered.cleared_ordered.contains(index) {
            let (pfx, lo, hi) =
                Self::disk_ordered_bounds(index, Bound::Included(key), Bound::Unbounded);
            if let Some(guard) = self.snap.range(&self.shared.ks_ordered, (lo, hi)).next() {
                let (k, v) = guard.into_inner().map_err(db_err)?;
                return Ok(Some((
                    k.as_ref()[pfx.len()..].to_vec(),
                    Bytes::copy_from_slice(v.as_ref()),
                )));
            }
            return Ok(None);
        }
        Ok(self
            .merge_ordered_range(index, Bound::Included(key), Bound::Unbounded)?
            .into_iter()
            .next())
    }

    fn ordered_upper_bound(
        &self,
        index: &str,
        key: &[u8],
    ) -> Result<Option<(Vec<u8>, Bytes)>, StoreError> {
        if self.buffered.ordered.is_empty() && !self.buffered.cleared_ordered.contains(index) {
            let (pfx, lo, hi) =
                Self::disk_ordered_bounds(index, Bound::Excluded(key), Bound::Unbounded);
            if let Some(guard) = self.snap.range(&self.shared.ks_ordered, (lo, hi)).next() {
                let (k, v) = guard.into_inner().map_err(db_err)?;
                return Ok(Some((
                    k.as_ref()[pfx.len()..].to_vec(),
                    Bytes::copy_from_slice(v.as_ref()),
                )));
            }
            return Ok(None);
        }
        Ok(self
            .merge_ordered_range(index, Bound::Excluded(key), Bound::Unbounded)?
            .into_iter()
            .next())
    }

    fn ordered_predecessor(
        &self,
        index: &str,
        key: &[u8],
    ) -> Result<Option<(Vec<u8>, Bytes)>, StoreError> {
        if self.buffered.ordered.is_empty() && !self.buffered.cleared_ordered.contains(index) {
            let (pfx, lo, hi) =
                Self::disk_ordered_bounds(index, Bound::Unbounded, Bound::Excluded(key));
            if let Some(guard) = self
                .snap
                .range(&self.shared.ks_ordered, (lo, hi))
                .next_back()
            {
                let (k, v) = guard.into_inner().map_err(db_err)?;
                return Ok(Some((
                    k.as_ref()[pfx.len()..].to_vec(),
                    Bytes::copy_from_slice(v.as_ref()),
                )));
            }
            return Ok(None);
        }
        Ok(self
            .merge_ordered_range(index, Bound::Unbounded, Bound::Excluded(key))?
            .into_iter()
            .next_back())
    }

    fn ordered_range(
        &self,
        index: &str,
        start: Bound<&[u8]>,
        end: Bound<&[u8]>,
    ) -> Result<Vec<(Vec<u8>, Bytes)>, StoreError> {
        self.merge_ordered_range(index, start, end)
    }

    fn ordered_prefix(
        &self,
        index: &str,
        prefix: &[u8],
    ) -> Result<Vec<(Vec<u8>, Bytes)>, StoreError> {
        if prefix.is_empty() {
            return self.ordered_range(index, Bound::Unbounded, Bound::Unbounded);
        }
        match next_prefix_bound(prefix) {
            Some(upper) => {
                self.ordered_range(index, Bound::Included(prefix), Bound::Excluded(&upper))
            }
            None => self.ordered_range(index, Bound::Included(prefix), Bound::Unbounded),
        }
    }

    fn ordered_index_root(&self, index: &str) -> Result<Option<TreeHash>, StoreError> {
        if let Some(opt) = self.buffered.ordered_roots.get(index) {
            return Ok(*opt);
        }
        let Some(val) = self
            .snap
            .get(&self.shared.ks_ordered_roots, index.as_bytes())
            .map_err(db_err)?
        else {
            return Ok(None);
        };
        Ok(Some(parse_block_key(val.as_ref())?))
    }
}

// ---------------------------------------------------------------------------
// Atomic WriteTransaction & BulkIngestWriter
// ---------------------------------------------------------------------------

pub struct FjallWriteTx<'a> {
    provider: &'a FjallProvider,
    _writer_guard: MutexGuard<'a, ()>,
    staged_blocks: Vec<(TreeHash, Bytes, Vec<TreeHash>)>,
    staged_manifests: BTreeMap<String, Option<PublishedManifest>>,
    cleared_ordered: BTreeSet<String>,
    staged_ordered: Vec<(Vec<u8>, Option<Bytes>)>,
    staged_ordered_roots: BTreeMap<String, Option<TreeHash>>,
    base_manifests: BTreeMap<String, PublishedManifest>,
}

impl OrderedWriter for FjallWriteTx<'_> {
    fn put_ordered_entry(
        &mut self,
        index: &str,
        key: &[u8],
        value: &[u8],
    ) -> Result<(), StoreError> {
        self.staged_ordered.push((
            ordered_composite_key(index, key),
            Some(Bytes::copy_from_slice(value)),
        ));
        Ok(())
    }

    fn delete_ordered_entry(&mut self, index: &str, key: &[u8]) -> Result<(), StoreError> {
        self.staged_ordered
            .push((ordered_composite_key(index, key), None));
        Ok(())
    }

    fn clear_ordered_index(&mut self, index: &str) -> Result<(), StoreError> {
        let pfx = ordered_index_prefix(index);
        self.staged_ordered.retain(|(k, _)| !k.starts_with(&pfx));
        self.cleared_ordered.insert(index.to_owned());
        self.staged_ordered_roots.insert(index.to_owned(), None);
        Ok(())
    }

    fn set_ordered_index_root(&mut self, index: &str, root: TreeHash) -> Result<(), StoreError> {
        self.staged_ordered_roots
            .insert(index.to_owned(), Some(root));
        Ok(())
    }
}

impl WriteTransaction for FjallWriteTx<'_> {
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

    fn as_ordered_writer(&mut self) -> Option<&mut dyn OrderedWriter> {
        Some(self)
    }

    fn commit(self, sync: SyncMode) -> Result<CommitReceipt, StoreError> {
        let blocks_written = self.staged_blocks.len();
        let manifests_changed = self.staged_manifests.len();

        let mut next = (**self
            .provider
            .shared
            .buffered
            .read()
            .map_err(|_| FjallStoreError::Poisoned)?)
        .clone();
        next.commit_seq += 1;
        let commit_seq = next.commit_seq;
        next.has_unsynced = true;

        for (h, b, ch) in self.staged_blocks {
            if !next.blocks.contains_key(&h) {
                next.blocks.insert(h, b);
            }
            if !ch.is_empty() {
                next.edges.insert(h, Arc::from(ch));
            }
        }
        for (name, opt) in self.staged_manifests {
            next.manifests.insert(name, opt);
        }
        for idx in self.cleared_ordered {
            let pfx = ordered_index_prefix(&idx);
            next.ordered.retain(|k, _| !k.starts_with(&pfx));
            next.cleared_ordered.insert(idx);
        }
        for (k, v) in self.staged_ordered {
            next.ordered.insert(k, v);
        }
        for (idx, r) in self.staged_ordered_roots {
            next.ordered_roots.insert(idx, r);
        }

        match sync {
            SyncMode::Buffered => {
                let mut guard = self
                    .provider
                    .shared
                    .buffered
                    .write()
                    .map_err(|_| FjallStoreError::Poisoned)?;
                *guard = Arc::new(next);
            }
            SyncMode::Synced => {
                flush_state_to_fjall(&self.provider.shared, &next)?;
                let mut guard = self
                    .provider
                    .shared
                    .buffered
                    .write()
                    .map_err(|_| FjallStoreError::Poisoned)?;
                *guard = Arc::new(BufferedState {
                    commit_seq,
                    ..Default::default()
                });
            }
        }

        Ok(CommitReceipt {
            commit_seq,
            sync,
            blocks_written,
            manifests_changed,
        })
    }
}

pub struct FjallBulkIngest<'a> {
    provider: &'a FjallProvider,
    _writer_guard: MutexGuard<'a, ()>,
    blocks: Vec<(TreeHash, Bytes, Vec<TreeHash>)>,
}

impl BulkIngestWriter for FjallBulkIngest<'_> {
    fn ingest_batch(&mut self, blocks: &[BorrowedBlock<'_>]) -> Result<(), StoreError> {
        for b in blocks {
            self.blocks
                .push((b.hash, Bytes::copy_from_slice(b.bytes), b.children.to_vec()));
        }
        Ok(())
    }

    fn finish(
        self,
        manifests: &[(&str, PublishedManifest)],
        sync: SyncMode,
    ) -> Result<CommitReceipt, StoreError> {
        let blocks_written = self.blocks.len();
        let manifests_changed = manifests.len();
        let mut next = (**self
            .provider
            .shared
            .buffered
            .read()
            .map_err(|_| FjallStoreError::Poisoned)?)
        .clone();
        next.commit_seq += 1;
        let commit_seq = next.commit_seq;
        next.has_unsynced = true;
        for (h, b, ch) in self.blocks {
            if !next.blocks.contains_key(&h) {
                next.blocks.insert(h, b);
            }
            if !ch.is_empty() {
                next.edges.insert(h, Arc::from(ch));
            }
        }
        for (name, m) in manifests {
            next.manifests.insert((*name).to_owned(), Some(m.clone()));
        }
        if sync == SyncMode::Synced {
            flush_state_to_fjall(&self.provider.shared, &next)?;
            let mut guard = self
                .provider
                .shared
                .buffered
                .write()
                .map_err(|_| FjallStoreError::Poisoned)?;
            *guard = Arc::new(BufferedState {
                commit_seq,
                ..Default::default()
            });
        } else {
            let mut guard = self
                .provider
                .shared
                .buffered
                .write()
                .map_err(|_| FjallStoreError::Poisoned)?;
            *guard = Arc::new(next);
        }
        Ok(CommitReceipt {
            commit_seq,
            sync,
            blocks_written,
            manifests_changed,
        })
    }
}

// ---------------------------------------------------------------------------
// StorageProvider Implementation
// ---------------------------------------------------------------------------

impl StorageProvider for FjallProvider {
    type Snapshot = FjallSnapshot;
    type WriteTx<'a> = FjallWriteTx<'a>;

    fn snapshot(&self) -> Result<Self::Snapshot, StoreError> {
        let buffered = self
            .shared
            .buffered
            .read()
            .map_err(|_| FjallStoreError::Poisoned)?;
        let snap = self.shared.db.snapshot();
        let mut manifests = read_all_manifests(&snap, &self.shared.ks_manifests)?;
        for (name, opt) in &buffered.manifests {
            match opt {
                Some(m) => {
                    manifests.insert(name.clone(), m.clone());
                }
                None => {
                    manifests.remove(name);
                }
            }
        }
        let buffered_arc = Arc::clone(&buffered);
        drop(buffered);

        let id = SnapshotId(self.shared.next_snap_id.fetch_add(1, Ordering::Relaxed));
        let mut holds = self
            .shared
            .active_snapshots
            .lock()
            .map_err(|_| FjallStoreError::Poisoned)?;
        holds.insert(id, manifests.clone());

        Ok(FjallSnapshot {
            id,
            shared: Arc::clone(&self.shared),
            manifests,
            buffered: buffered_arc,
            snap,
        })
    }

    fn begin_write(&self) -> Result<Self::WriteTx<'_>, StoreError> {
        let writer_guard = self
            .shared
            .writer_lock
            .lock()
            .map_err(|_| FjallStoreError::Poisoned)?;
        let snap = self.shared.db.snapshot();
        let mut base_manifests = read_all_manifests(&snap, &self.shared.ks_manifests)?;
        let buffered = self
            .shared
            .buffered
            .read()
            .map_err(|_| FjallStoreError::Poisoned)?;
        for (name, opt) in &buffered.manifests {
            match opt {
                Some(m) => {
                    base_manifests.insert(name.clone(), m.clone());
                }
                None => {
                    base_manifests.remove(name);
                }
            }
        }
        drop(buffered);

        Ok(FjallWriteTx {
            provider: self,
            _writer_guard: writer_guard,
            staged_blocks: Vec::new(),
            staged_manifests: BTreeMap::new(),
            cleared_ordered: BTreeSet::new(),
            staged_ordered: Vec::new(),
            staged_ordered_roots: BTreeMap::new(),
            base_manifests,
        })
    }

    fn reclaim_unreachable(&self, options: ReclaimOptions) -> Result<ReclaimReport, StoreError> {
        let _writer_guard = self
            .shared
            .writer_lock
            .lock()
            .map_err(|_| FjallStoreError::Poisoned)?;

        let buf_arc = self
            .shared
            .buffered
            .read()
            .map_err(|_| FjallStoreError::Poisoned)?
            .clone();
        let snap = self.shared.db.snapshot();
        let mut manifests = read_all_manifests(&snap, &self.shared.ks_manifests)?;
        for (name, opt) in &buf_arc.manifests {
            match opt {
                Some(m) => {
                    manifests.insert(name.clone(), m.clone());
                }
                None => {
                    manifests.remove(name);
                }
            }
        }
        let mut edges = read_all_edges(&snap, &self.shared.ks_edges)?;
        for (h, ch) in buf_arc.edges.iter() {
            edges.insert(*h, ch.to_vec());
        }

        let holds = self
            .shared
            .active_snapshots
            .lock()
            .map_err(|_| FjallStoreError::Poisoned)?;
        let mut roots = Vec::new();
        for m in manifests.values() {
            roots.extend(m.all_held_roots());
        }
        for snap_manifests in holds.values() {
            for m in snap_manifests.values() {
                roots.extend(m.all_held_roots());
            }
        }
        roots.extend(options.extra_retained_roots);
        drop(holds);

        let reachable = compute_reachable_closure(roots, &edges, |h| {
            if let Some(b) = buf_arc.blocks.get(h) {
                return Ok(Some(b.clone()));
            }
            Ok(snap
                .get(&self.shared.ks_blocks, block_key(h))
                .map_err(db_err)?
                .map(Bytes::from_owner))
        })?;

        let mut dead_disk: Vec<([u8; 33], u64)> = Vec::new();
        let mut blocks_retained = 0usize;
        for guard in snap.iter(&self.shared.ks_blocks) {
            let (k, v) = guard.into_inner().map_err(db_err)?;
            let h = parse_block_key(k.as_ref())?;
            if reachable.contains(&h) {
                blocks_retained += 1;
            } else {
                dead_disk.push((block_key(&h), v.len() as u64));
            }
        }

        let mut blocks_reclaimed = dead_disk.len();
        let mut bytes_reclaimed: u64 = dead_disk.iter().map(|(_, l)| *l).sum();

        let mut next_buf = (*buf_arc).clone();
        let mut dead_buf = Vec::new();
        for (h, b) in next_buf.blocks.iter() {
            if !reachable.contains(h) {
                dead_buf.push((*h, b.len() as u64));
            } else {
                blocks_retained += 1;
            }
        }
        for (h, len) in dead_buf {
            next_buf.blocks.remove(&h);
            next_buf.edges.remove(&h);
            blocks_reclaimed += 1;
            bytes_reclaimed += len;
        }

        if !dead_disk.is_empty() {
            let mut batch = self.shared.db.batch().durability(Some(
                match options.sync.unwrap_or(SyncMode::Synced) {
                    SyncMode::Buffered => PersistMode::Buffer,
                    SyncMode::Synced => PersistMode::SyncAll,
                },
            ));
            for (k, _) in &dead_disk {
                batch.remove(&self.shared.ks_blocks, k.as_slice());
                batch.remove(&self.shared.ks_edges, k.as_slice());
            }
            batch.commit().map_err(db_err)?;
        }
        {
            let mut guard = self
                .shared
                .buffered
                .write()
                .map_err(|_| FjallStoreError::Poisoned)?;
            *guard = Arc::new(next_buf);
        }

        Ok(ReclaimReport {
            blocks_retained,
            blocks_reclaimed,
            bytes_reclaimed,
        })
    }

    fn verify(&self, mode: VerifyMode) -> Result<VerifyReport, StoreError> {
        let snap = self.snapshot()?;
        let manifests_checked = snap.manifests.len();
        let mut blocks_checked = 0usize;
        if mode == VerifyMode::FullScan {
            for (&h, b) in snap.buffered.blocks.iter() {
                verify_block_digest(h, b)?;
                blocks_checked += 1;
            }
            for guard in snap.snap.iter(&self.shared.ks_blocks) {
                let (k, v) = guard.into_inner().map_err(db_err)?;
                let h = parse_block_key(k.as_ref())?;
                verify_block_digest(h, v.as_ref())?;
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
        let _writer = self
            .shared
            .writer_lock
            .lock()
            .map_err(|_| FjallStoreError::Poisoned)?;
        self.flush_buffered_locked()
    }
}
