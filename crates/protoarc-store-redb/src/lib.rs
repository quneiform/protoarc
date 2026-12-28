// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! `protoarc-store-redb` — Single-file ACID copy-on-write B-tree [`StorageProvider`] backed by
//! `redb`.
//!
//! # Strict Core Containment
//!
//! This crate owns **only** generic ProtoArc physical storage (`META`, `BLOCKS`, `MANIFESTS`,
//! `EDGES`, `ORDERED_IDX`, `ORDERED_ROOTS`) with `#![forbid(unsafe_code)]`, native
//! [`OrderedReader`] / [`OrderedWriter`] tables, zero consumer-specific tables, and zero
//! raw-transaction escape hatches. Higher layers (such as Qune's resident Host) express their
//! durable state as ProtoArc trees anchored in [`PublishedManifest`] (`pinned_roots` +
//! `delivery_roots`) and stay completely interchangeable across `MemProvider`,
//! `ProtectedSlabProvider`, `RedbProvider`, or any other conforming [`StorageProvider`].

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs::{self, OpenOptions};
use std::io;
use std::ops::Bound;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

use bytes::Bytes;
use protoarc_rule::{AlgorithmId, TreeHash};
use protoarc_tree::StoreError;
use protoarc_tree::ordered::{OrderedReader, OrderedWriter, next_prefix_bound};
use protoarc_tree::provider::{
    BlockReader, BorrowedBlock, BorrowedBlockReader, BulkIngestWriter, CommitReceipt,
    DynBorrowedBlockReader, ProviderError, PublishedManifest, ReclaimOptions, ReclaimReport,
    SnapshotId, SnapshotView, StorageProvider, SyncMode, VerifyMode, VerifyReport,
    WriteTransaction, compute_reachable_closure, decode_hash_vec, encode_hash_vec,
    verify_block_digest,
};
use redb::backends::FileBackend;
use redb::{
    AccessGuard, BackendError, Builder, Database, DatabaseError, Durability, ReadOnlyDatabase,
    ReadOnlyTable, ReadTransaction, ReadableDatabase, ReadableTable, StorageBackend,
    TableDefinition,
};
use thiserror::Error;

/// Default database filename inside a store directory.
pub const REDB_FILE_NAME: &str = "store.redb";

const FORMAT_KEY: &str = "format";
const COMMIT_SEQ_KEY: &str = "commit_seq";
const FORMAT_VALUE: &[u8] = b"protoarc-store-redb/1";

const META: TableDefinition<&str, &[u8]> = TableDefinition::new("meta");
const BLOCKS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("blocks");
const MANIFESTS: TableDefinition<&str, &[u8]> = TableDefinition::new("manifests");
const EDGES: TableDefinition<&[u8], &[u8]> = TableDefinition::new("edges");
const ORDERED_IDX: TableDefinition<&[u8], &[u8]> = TableDefinition::new("ordered_idx");
const ORDERED_ROOTS: TableDefinition<&str, &[u8]> = TableDefinition::new("ordered_roots");

/// Errors returned by [`RedbProvider`].
#[non_exhaustive]
#[derive(Debug, Error)]
pub enum RedbStoreError {
    #[error("redb I/O error at {path}: {source}")]
    Io { path: PathBuf, source: io::Error },
    #[error("redb database error: {0}")]
    Database(String),
    #[error("redb format mismatch: expected protoarc-store-redb/1")]
    FormatMismatch,
    #[error("redb provider lock poisoned")]
    Poisoned,
    #[error("redb provider is fenced after a failed commit; reopen to recover")]
    Fenced,
    #[error("redb database file is already open by another writer")]
    AlreadyOpen,
}

fn db_err(e: impl std::fmt::Display) -> RedbStoreError {
    RedbStoreError::Database(e.to_string())
}

fn open_db_err(e: DatabaseError) -> RedbStoreError {
    match e {
        DatabaseError::DatabaseAlreadyOpen => RedbStoreError::AlreadyOpen,
        other => RedbStoreError::Database(other.to_string()),
    }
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
            "invalid redb block key length {}",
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

// ---------------------------------------------------------------------------
// CountedFile: Safe I/O Telemetry & Deterministic Write-Failure Injection
// ---------------------------------------------------------------------------

/// Live file I/O counters for a [`RedbProvider`].
#[derive(Debug, Default)]
pub struct RedbCounters {
    bytes_written: AtomicU64,
    bytes_read: AtomicU64,
    syncs: AtomicU64,
    refuse_writes: AtomicBool,
}

impl RedbCounters {
    pub fn bytes_written(&self) -> u64 {
        self.bytes_written.load(Ordering::Relaxed)
    }

    pub fn bytes_read(&self) -> u64 {
        self.bytes_read.load(Ordering::Relaxed)
    }

    pub fn syncs(&self) -> u64 {
        self.syncs.load(Ordering::Relaxed)
    }

    /// Force every subsequent file write to fail (simulating full or failing disk for atomic
    /// rollback tests).
    #[doc(hidden)]
    pub fn refuse_writes(&self) {
        self.refuse_writes.store(true, Ordering::Release);
    }
}

#[derive(Debug)]
struct CountedFile {
    inner: FileBackend,
    counters: Arc<RedbCounters>,
}

impl StorageBackend for CountedFile {
    fn len(&self) -> Result<u64, io::Error> {
        self.inner.len()
    }

    fn read(&self, offset: u64, out: &mut [u8]) -> Result<(), io::Error> {
        self.counters
            .bytes_read
            .fetch_add(out.len() as u64, Ordering::Relaxed);
        self.inner.read(offset, out)
    }

    fn set_len(&self, len: u64) -> Result<(), io::Error> {
        if self.counters.refuse_writes.load(Ordering::Acquire) {
            return Err(io::Error::other("redb store refused set_len"));
        }
        self.inner.set_len(len)
    }

    fn sync_data(&self) -> Result<(), io::Error> {
        if self.counters.refuse_writes.load(Ordering::Acquire) {
            return Err(io::Error::other("redb store refused sync_data"));
        }
        self.counters.syncs.fetch_add(1, Ordering::Relaxed);
        self.inner.sync_data()
    }

    fn write(&self, offset: u64, data: &[u8]) -> Result<(), io::Error> {
        if self.counters.refuse_writes.load(Ordering::Acquire) {
            return Err(io::Error::other("redb store refused write"));
        }
        self.counters
            .bytes_written
            .fetch_add(data.len() as u64, Ordering::Relaxed);
        self.inner.write(offset, data)
    }

    fn close(&self) -> Result<(), io::Error> {
        self.inner.close()
    }

    fn try_lock_range(&self, start: Bound<u64>, end: Bound<u64>) -> Result<bool, BackendError> {
        self.inner.try_lock_range(start, end)
    }

    fn try_lock_shared_range(
        &self,
        start: Bound<u64>,
        end: Bound<u64>,
    ) -> Result<bool, BackendError> {
        self.inner.try_lock_shared_range(start, end)
    }

    fn lock_range(&self, start: Bound<u64>, end: Bound<u64>) -> Result<(), BackendError> {
        self.inner.lock_range(start, end)
    }

    fn lock_shared_range(&self, start: Bound<u64>, end: Bound<u64>) -> Result<(), BackendError> {
        self.inner.lock_shared_range(start, end)
    }

    fn unlock_range(&self, start: Bound<u64>, end: Bound<u64>) -> Result<(), BackendError> {
        self.inner.unlock_range(start, end)
    }

    fn query_lock_range(&self, start: Bound<u64>, end: Bound<u64>) -> Result<bool, BackendError> {
        self.inner.query_lock_range(start, end)
    }
}

// ---------------------------------------------------------------------------
// RedbProvider
// ---------------------------------------------------------------------------

struct RedbShared {
    path: PathBuf,
    db: Database,
    verify_mode: VerifyMode,
    counters: Arc<RedbCounters>,
    fenced: AtomicBool,
    next_snap_id: AtomicU64,
    writer_lock: Mutex<()>,
    active_snapshots: Mutex<HashMap<SnapshotId, BTreeMap<String, PublishedManifest>>>,
}

/// Single-file ACID copy-on-write B-tree [`StorageProvider`] backed by `redb`.
pub struct RedbProvider {
    shared: Arc<RedbShared>,
}

impl std::fmt::Debug for RedbProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RedbProvider")
            .field("path", &self.shared.path)
            .field("verify_mode", &self.shared.verify_mode)
            .finish_non_exhaustive()
    }
}

impl RedbProvider {
    /// Open (or create) `store.redb` inside `dir` with [`VerifyMode::TrustedMetadata`].
    pub fn open(dir: impl AsRef<Path>) -> Result<Self, StoreError> {
        Self::open_with(dir, VerifyMode::TrustedMetadata)
    }

    /// Open (or create) `store.redb` inside `dir` with an explicit [`VerifyMode`].
    pub fn open_with(dir: impl AsRef<Path>, verify_mode: VerifyMode) -> Result<Self, StoreError> {
        let dir = dir.as_ref();
        fs::create_dir_all(dir).map_err(|source| RedbStoreError::Io {
            path: dir.to_path_buf(),
            source,
        })?;
        Self::open_file(dir.join(REDB_FILE_NAME), verify_mode)
    }

    /// Open (or create) a single redb database file at `path` with an explicit [`VerifyMode`].
    pub fn open_file(path: impl AsRef<Path>, verify_mode: VerifyMode) -> Result<Self, StoreError> {
        let path = path.as_ref().to_path_buf();
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&path)
            .map_err(|source| RedbStoreError::Io {
                path: path.clone(),
                source,
            })?;

        let counters = Arc::new(RedbCounters::default());
        let backend = CountedFile {
            inner: FileBackend::new(file).map_err(open_db_err)?,
            counters: Arc::clone(&counters),
        };
        let db = Builder::new()
            .create_with_backend(backend)
            .map_err(open_db_err)?;

        initialize_or_validate_schema(&db)?;

        let provider = Self {
            shared: Arc::new(RedbShared {
                path,
                db,
                verify_mode,
                counters,
                fenced: AtomicBool::new(false),
                next_snap_id: AtomicU64::new(1),
                writer_lock: Mutex::new(()),
                active_snapshots: Mutex::new(HashMap::new()),
            }),
        };

        if verify_mode == VerifyMode::FullScan {
            provider.verify(VerifyMode::FullScan)?;
        }
        Ok(provider)
    }

    /// Open an **existing** single `redb` database file at `path` (failing if missing, format
    /// mismatched, or already held by another writer with [`RedbStoreError::AlreadyOpen`]).
    pub fn open_existing_file(
        path: impl AsRef<Path>,
        verify_mode: VerifyMode,
    ) -> Result<Self, StoreError> {
        let path = path.as_ref().to_path_buf();
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
            .map_err(|source| RedbStoreError::Io {
                path: path.clone(),
                source,
            })?;

        let counters = Arc::new(RedbCounters::default());
        let backend = CountedFile {
            inner: FileBackend::new(file).map_err(open_db_err)?,
            counters: Arc::clone(&counters),
        };
        let db = Builder::new()
            .create_with_backend(backend)
            .map_err(open_db_err)?;

        validate_existing_schema(&db)?;

        let provider = Self {
            shared: Arc::new(RedbShared {
                path,
                db,
                verify_mode,
                counters,
                fenced: AtomicBool::new(false),
                next_snap_id: AtomicU64::new(1),
                writer_lock: Mutex::new(()),
                active_snapshots: Mutex::new(HashMap::new()),
            }),
        };

        if verify_mode == VerifyMode::FullScan {
            provider.verify(VerifyMode::FullScan)?;
        }
        Ok(provider)
    }

    /// Path to the single `store.redb` file backing this provider.
    pub fn path(&self) -> &Path {
        &self.shared.path
    }

    /// Live I/O telemetry counters for this provider.
    pub fn counters(&self) -> Arc<RedbCounters> {
        Arc::clone(&self.shared.counters)
    }

    /// Promote all previously committed [`SyncMode::Buffered`] transactions to durable storage.
    pub fn sync(&self) -> Result<(), StoreError> {
        self.check_unfenced()?;
        let _writer = self
            .shared
            .writer_lock
            .lock()
            .map_err(|_| RedbStoreError::Poisoned)?;
        let mut tx = self.shared.db.begin_write().map_err(db_err)?;
        tx.set_durability(Durability::Immediate).map_err(db_err)?;
        if let Err(e) = tx.commit() {
            self.shared.fenced.store(true, Ordering::Release);
            return Err(Box::new(db_err(e)));
        }
        Ok(())
    }

    /// Start a first-class [`BulkIngestWriter`] for streaming multi-batch imports in a single
    /// ACID transaction.
    pub fn begin_bulk_ingest(&self) -> Result<RedbBulkIngest<'_>, StoreError> {
        self.check_unfenced()?;
        let writer_guard = self
            .shared
            .writer_lock
            .lock()
            .map_err(|_| RedbStoreError::Poisoned)?;
        let tx = self.shared.db.begin_write().map_err(db_err)?;
        Ok(RedbBulkIngest {
            provider: self,
            _writer_guard: writer_guard,
            tx,
            blocks_written: 0,
        })
    }

    /// Test helper: overwrite a stored block's bytes directly in `BLOCKS` to simulate on-disk
    /// bitrot for [`VerifyMode::FullScan`] / [`VerifyMode::OnRead`] conformance testing.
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
            .map_err(|_| RedbStoreError::Poisoned)?;
        let mut tx = self.shared.db.begin_write().map_err(db_err)?;
        tx.set_durability(Durability::Immediate).map_err(db_err)?;
        {
            let mut blocks = tx.open_table(BLOCKS).map_err(db_err)?;
            blocks
                .insert(block_key(&hash).as_slice(), bad_bytes)
                .map_err(db_err)?;
        }
        tx.commit().map_err(db_err)?;
        Ok(())
    }

    fn check_unfenced(&self) -> Result<(), StoreError> {
        if self.shared.fenced.load(Ordering::Acquire) {
            return Err(Box::new(RedbStoreError::Fenced));
        }
        Ok(())
    }
}

fn initialize_or_validate_schema(db: &Database) -> Result<(), StoreError> {
    let mut tx = db.begin_write().map_err(db_err)?;
    tx.set_durability(Durability::Immediate).map_err(db_err)?;
    let mut created_schema = false;
    {
        let mut meta = tx.open_table(META).map_err(db_err)?;
        let existing_fmt = meta
            .get(FORMAT_KEY)
            .map_err(db_err)?
            .map(|g| g.value().to_vec());
        match existing_fmt {
            Some(bytes) if bytes.as_slice() == FORMAT_VALUE => {}
            Some(_) => return Err(Box::new(RedbStoreError::FormatMismatch)),
            None => {
                meta.insert(FORMAT_KEY, FORMAT_VALUE).map_err(db_err)?;
                meta.insert(COMMIT_SEQ_KEY, &0u64.to_le_bytes()[..])
                    .map_err(db_err)?;
                created_schema = true;
            }
        }
        let _ = tx.open_table(BLOCKS).map_err(db_err)?;
        let _ = tx.open_table(MANIFESTS).map_err(db_err)?;
        let _ = tx.open_table(EDGES).map_err(db_err)?;
        let _ = tx.open_table(ORDERED_IDX).map_err(db_err)?;
        let _ = tx.open_table(ORDERED_ROOTS).map_err(db_err)?;
    }
    if created_schema {
        tx.commit().map_err(db_err)?;
    } else {
        tx.abort().map_err(db_err)?;
    }
    // Ensure upgraded databases opened from earlier 0.5.x builds also have `ORDERED_ROOTS`.
    let needs_roots_table = {
        let rt = db.begin_read().map_err(db_err)?;
        rt.open_table(ORDERED_ROOTS).is_err()
    };
    if needs_roots_table {
        let mut utx = db.begin_write().map_err(db_err)?;
        utx.set_durability(Durability::Immediate).map_err(db_err)?;
        {
            let _ = utx.open_table(ORDERED_ROOTS).map_err(db_err)?;
        }
        utx.commit().map_err(db_err)?;
    }
    Ok(())
}

fn validate_existing_schema(db: &Database) -> Result<(), StoreError> {
    let rt = db.begin_read().map_err(db_err)?;
    let meta = rt
        .open_table(META)
        .map_err(|_| RedbStoreError::FormatMismatch)?;
    let fmt = meta
        .get(FORMAT_KEY)
        .map_err(db_err)?
        .map(|g| g.value().to_vec());
    if fmt.as_deref() != Some(FORMAT_VALUE) {
        return Err(Box::new(RedbStoreError::FormatMismatch));
    }
    let _ = rt.open_table(BLOCKS).map_err(db_err)?;
    let _ = rt.open_table(MANIFESTS).map_err(db_err)?;
    let _ = rt.open_table(EDGES).map_err(db_err)?;
    let _ = rt.open_table(ORDERED_IDX).map_err(db_err)?;
    let _ = rt.open_table(ORDERED_ROOTS).map_err(db_err)?;
    Ok(())
}

/// Strictly read-only handle over an existing `store.redb` file (`redb::ReadOnlyDatabase`).
///
/// Opens the file without writing or repairing it (refusing files whose last writer was killed,
/// and returning [`RedbStoreError::AlreadyOpen`] if a writer holds the lock).
pub struct RedbReadOnlyProvider {
    db: ReadOnlyDatabase,
    verify_mode: VerifyMode,
    next_snap_id: AtomicU64,
}

impl RedbReadOnlyProvider {
    pub fn open_file(path: impl AsRef<Path>, verify_mode: VerifyMode) -> Result<Self, StoreError> {
        let db = Builder::new()
            .open_read_only(path.as_ref())
            .map_err(open_db_err)?;
        {
            let rt = db.begin_read().map_err(db_err)?;
            let meta = rt
                .open_table(META)
                .map_err(|_| RedbStoreError::FormatMismatch)?;
            let fmt = meta
                .get(FORMAT_KEY)
                .map_err(db_err)?
                .map(|g| g.value().to_vec());
            if fmt.as_deref() != Some(FORMAT_VALUE) {
                return Err(Box::new(RedbStoreError::FormatMismatch));
            }
            let _ = rt.open_table(BLOCKS).map_err(db_err)?;
            let _ = rt.open_table(MANIFESTS).map_err(db_err)?;
            let _ = rt.open_table(ORDERED_IDX).map_err(db_err)?;
            let _ = rt.open_table(ORDERED_ROOTS).map_err(db_err)?;
        }
        Ok(Self {
            db,
            verify_mode,
            next_snap_id: AtomicU64::new(1),
        })
    }

    pub fn snapshot(&self) -> Result<RedbReadOnlySnapshot, StoreError> {
        let read_tx = self.db.begin_read().map_err(db_err)?;
        let manifests = read_all_manifests(&read_tx)?;
        let blocks = read_tx.open_table(BLOCKS).map_err(db_err)?;
        let ordered = read_tx.open_table(ORDERED_IDX).map_err(db_err)?;
        let ordered_roots = read_tx.open_table(ORDERED_ROOTS).map_err(db_err)?;
        let id = SnapshotId(self.next_snap_id.fetch_add(1, Ordering::Relaxed));
        Ok(RedbReadOnlySnapshot {
            id,
            verify_mode: self.verify_mode,
            manifests,
            blocks,
            ordered,
            ordered_roots,
            _read_tx: read_tx,
        })
    }
}

/// Immutable MVCC snapshot opened from a [`RedbReadOnlyProvider`].
pub struct RedbReadOnlySnapshot {
    id: SnapshotId,
    verify_mode: VerifyMode,
    manifests: BTreeMap<String, PublishedManifest>,
    blocks: ReadOnlyTable<&'static [u8], &'static [u8]>,
    ordered: ReadOnlyTable<&'static [u8], &'static [u8]>,
    ordered_roots: ReadOnlyTable<&'static str, &'static [u8]>,
    _read_tx: ReadTransaction,
}

impl BlockReader for RedbReadOnlySnapshot {
    fn get(&self, hash: &TreeHash) -> Result<Option<Bytes>, StoreError> {
        Ok(BorrowedBlockReader::get_borrowed(self, hash)?
            .map(|g| Bytes::copy_from_slice(g.as_ref())))
    }

    fn contains(&self, hash: &TreeHash) -> Result<bool, StoreError> {
        let key = block_key(hash);
        Ok(self.blocks.get(key.as_slice()).map_err(db_err)?.is_some())
    }
}

impl BorrowedBlockReader for RedbReadOnlySnapshot {
    type Guard<'a> = RedbBlockGuard<'a>;

    fn get_borrowed<'a>(&'a self, hash: &TreeHash) -> Result<Option<Self::Guard<'a>>, StoreError> {
        let key = block_key(hash);
        let Some(guard) = self.blocks.get(key.as_slice()).map_err(db_err)? else {
            return Ok(None);
        };
        if self.verify_mode == VerifyMode::OnRead {
            verify_block_digest(*hash, guard.value())?;
        }
        Ok(Some(RedbBlockGuard(guard)))
    }
}

impl DynBorrowedBlockReader for RedbReadOnlySnapshot {
    fn get_with(&self, hash: &TreeHash, f: &mut dyn FnMut(&[u8])) -> Result<bool, StoreError> {
        match BorrowedBlockReader::get_borrowed(self, hash)? {
            Some(guard) => {
                f(guard.as_ref());
                Ok(true)
            }
            None => Ok(false),
        }
    }
}

impl SnapshotView for RedbReadOnlySnapshot {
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

impl OrderedReader for RedbReadOnlySnapshot {
    fn ordered_get(&self, index: &str, key: &[u8]) -> Result<Option<Bytes>, StoreError> {
        ordered_table_get(&self.ordered, index, key)
    }

    fn ordered_lower_bound(
        &self,
        index: &str,
        key: &[u8],
    ) -> Result<Option<(Vec<u8>, Bytes)>, StoreError> {
        ordered_table_lower_bound(&self.ordered, index, key)
    }

    fn ordered_upper_bound(
        &self,
        index: &str,
        key: &[u8],
    ) -> Result<Option<(Vec<u8>, Bytes)>, StoreError> {
        ordered_table_upper_bound(&self.ordered, index, key)
    }

    fn ordered_predecessor(
        &self,
        index: &str,
        key: &[u8],
    ) -> Result<Option<(Vec<u8>, Bytes)>, StoreError> {
        ordered_table_predecessor(&self.ordered, index, key)
    }

    fn ordered_range(
        &self,
        index: &str,
        start: Bound<&[u8]>,
        end: Bound<&[u8]>,
    ) -> Result<Vec<(Vec<u8>, Bytes)>, StoreError> {
        ordered_table_range(&self.ordered, index, start, end)
    }

    fn ordered_prefix(
        &self,
        index: &str,
        prefix: &[u8],
    ) -> Result<Vec<(Vec<u8>, Bytes)>, StoreError> {
        ordered_table_prefix(&self.ordered, index, prefix)
    }

    fn ordered_index_root(&self, index: &str) -> Result<Option<TreeHash>, StoreError> {
        let Some(guard) = self.ordered_roots.get(index).map_err(db_err)? else {
            return Ok(None);
        };
        Ok(Some(parse_block_key(guard.value())?))
    }
}

fn read_all_manifests(
    read_tx: &ReadTransaction,
) -> Result<BTreeMap<String, PublishedManifest>, StoreError> {
    let table = read_tx.open_table(MANIFESTS).map_err(db_err)?;
    let mut out = BTreeMap::new();
    for row in table.iter().map_err(db_err)? {
        let (k, v) = row.map_err(db_err)?;
        let manifest = PublishedManifest::decode_v1(v.value())?;
        out.insert(k.value().to_owned(), manifest);
    }
    Ok(out)
}

fn read_all_edges(
    read_tx: &ReadTransaction,
) -> Result<HashMap<TreeHash, Vec<TreeHash>>, StoreError> {
    let table = read_tx.open_table(EDGES).map_err(db_err)?;
    let mut out = HashMap::new();
    for row in table.iter().map_err(db_err)? {
        let (k, v) = row.map_err(db_err)?;
        let parent = parse_block_key(k.value())?;
        let children = decode_hash_vec(v.value())?;
        out.insert(parent, children);
    }
    Ok(out)
}

fn read_commit_seq(tx: &redb::WriteTransaction) -> Result<u64, StoreError> {
    let table = tx.open_table(META).map_err(db_err)?;
    let Some(val) = table.get(COMMIT_SEQ_KEY).map_err(db_err)? else {
        return Ok(0);
    };
    let bytes: [u8; 8] = val.value().try_into().map_err(|_| {
        ProviderError::CorruptManifestStore("invalid commit_seq length in META".into())
    })?;
    Ok(u64::from_le_bytes(bytes))
}

// ---------------------------------------------------------------------------
// Zero-Copy Borrowed Guard & MVCC SnapshotView
// ---------------------------------------------------------------------------

/// Zero-copy guard borrowing block bytes directly from `redb`'s page cache via
/// [`redb::AccessGuard`].
pub struct RedbBlockGuard<'a>(AccessGuard<'a, &'static [u8]>);

impl AsRef<[u8]> for RedbBlockGuard<'_> {
    fn as_ref(&self) -> &[u8] {
        self.0.value()
    }
}

/// Pinned point-in-time MVCC snapshot over a [`RedbProvider`].
///
/// Serves zero-copy borrowed reads via [`RedbBlockGuard`] and holds its manifest roots in the
/// provider's active-snapshot registry until dropped.
pub struct RedbSnapshot {
    id: SnapshotId,
    shared: Arc<RedbShared>,
    manifests: BTreeMap<String, PublishedManifest>,
    blocks: ReadOnlyTable<&'static [u8], &'static [u8]>,
    ordered: ReadOnlyTable<&'static [u8], &'static [u8]>,
    ordered_roots: ReadOnlyTable<&'static str, &'static [u8]>,
    _read_tx: ReadTransaction,
}

impl std::fmt::Debug for RedbSnapshot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RedbSnapshot")
            .field("id", &self.id)
            .field("manifests", &self.manifests.len())
            .finish_non_exhaustive()
    }
}

impl Drop for RedbSnapshot {
    fn drop(&mut self) {
        if let Ok(mut holds) = self.shared.active_snapshots.lock() {
            holds.remove(&self.id);
        }
    }
}

impl BlockReader for RedbSnapshot {
    fn get(&self, hash: &TreeHash) -> Result<Option<Bytes>, StoreError> {
        Ok(BorrowedBlockReader::get_borrowed(self, hash)?
            .map(|g| Bytes::copy_from_slice(g.as_ref())))
    }

    fn contains(&self, hash: &TreeHash) -> Result<bool, StoreError> {
        let key = block_key(hash);
        Ok(self.blocks.get(key.as_slice()).map_err(db_err)?.is_some())
    }
}

impl BorrowedBlockReader for RedbSnapshot {
    type Guard<'a> = RedbBlockGuard<'a>;

    fn get_borrowed<'a>(&'a self, hash: &TreeHash) -> Result<Option<Self::Guard<'a>>, StoreError> {
        let key = block_key(hash);
        let Some(guard) = self.blocks.get(key.as_slice()).map_err(db_err)? else {
            return Ok(None);
        };
        if self.shared.verify_mode == VerifyMode::OnRead {
            verify_block_digest(*hash, guard.value())?;
        }
        Ok(Some(RedbBlockGuard(guard)))
    }
}

impl DynBorrowedBlockReader for RedbSnapshot {
    fn get_with(&self, hash: &TreeHash, f: &mut dyn FnMut(&[u8])) -> Result<bool, StoreError> {
        match BorrowedBlockReader::get_borrowed(self, hash)? {
            Some(guard) => {
                f(guard.as_ref());
                Ok(true)
            }
            None => Ok(false),
        }
    }
}

impl SnapshotView for RedbSnapshot {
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

fn ordered_table_get(
    ordered: &ReadOnlyTable<&'static [u8], &'static [u8]>,
    index: &str,
    key: &[u8],
) -> Result<Option<Bytes>, StoreError> {
    let full = ordered_composite_key(index, key);
    Ok(ordered
        .get(full.as_slice())
        .map_err(db_err)?
        .map(|g| Bytes::copy_from_slice(g.value())))
}

fn ordered_table_lower_bound(
    ordered: &ReadOnlyTable<&'static [u8], &'static [u8]>,
    index: &str,
    key: &[u8],
) -> Result<Option<(Vec<u8>, Bytes)>, StoreError> {
    let pfx = ordered_index_prefix(index);
    let start = ordered_composite_key(index, key);
    let end_bound = next_prefix_bound(&pfx);
    let mut iter = match &end_bound {
        Some(upper) => ordered
            .range::<&[u8]>(start.as_slice()..upper.as_slice())
            .map_err(db_err)?,
        None => ordered.range::<&[u8]>(start.as_slice()..).map_err(db_err)?,
    };
    if let Some(row) = iter.next() {
        let (k, v) = row.map_err(db_err)?;
        return Ok(Some((
            k.value()[pfx.len()..].to_vec(),
            Bytes::copy_from_slice(v.value()),
        )));
    }
    Ok(None)
}

fn ordered_table_upper_bound(
    ordered: &ReadOnlyTable<&'static [u8], &'static [u8]>,
    index: &str,
    key: &[u8],
) -> Result<Option<(Vec<u8>, Bytes)>, StoreError> {
    let pfx = ordered_index_prefix(index);
    let start = ordered_composite_key(index, key);
    let end_bound = next_prefix_bound(&pfx);
    let mut iter = match &end_bound {
        Some(upper) => ordered
            .range::<&[u8]>((
                Bound::Excluded(start.as_slice()),
                Bound::Excluded(upper.as_slice()),
            ))
            .map_err(db_err)?,
        None => ordered
            .range::<&[u8]>((Bound::Excluded(start.as_slice()), Bound::Unbounded))
            .map_err(db_err)?,
    };
    if let Some(row) = iter.next() {
        let (k, v) = row.map_err(db_err)?;
        return Ok(Some((
            k.value()[pfx.len()..].to_vec(),
            Bytes::copy_from_slice(v.value()),
        )));
    }
    Ok(None)
}

fn ordered_table_predecessor(
    ordered: &ReadOnlyTable<&'static [u8], &'static [u8]>,
    index: &str,
    key: &[u8],
) -> Result<Option<(Vec<u8>, Bytes)>, StoreError> {
    let pfx = ordered_index_prefix(index);
    let end = ordered_composite_key(index, key);
    let mut iter = ordered
        .range::<&[u8]>(pfx.as_slice()..end.as_slice())
        .map_err(db_err)?;
    if let Some(row) = iter.next_back() {
        let (k, v) = row.map_err(db_err)?;
        return Ok(Some((
            k.value()[pfx.len()..].to_vec(),
            Bytes::copy_from_slice(v.value()),
        )));
    }
    Ok(None)
}

fn ordered_table_range(
    ordered: &ReadOnlyTable<&'static [u8], &'static [u8]>,
    index: &str,
    start: Bound<&[u8]>,
    end: Bound<&[u8]>,
) -> Result<Vec<(Vec<u8>, Bytes)>, StoreError> {
    let pfx = ordered_index_prefix(index);
    let idx_upper = next_prefix_bound(&pfx);

    let start_vec;
    let start_bound: Bound<&[u8]> = match start {
        Bound::Included(k) => {
            start_vec = ordered_composite_key(index, k);
            Bound::Included(start_vec.as_slice())
        }
        Bound::Excluded(k) => {
            start_vec = ordered_composite_key(index, k);
            Bound::Excluded(start_vec.as_slice())
        }
        Bound::Unbounded => Bound::Included(pfx.as_slice()),
    };

    let end_vec;
    let end_bound: Bound<&[u8]> = match end {
        Bound::Included(k) => {
            end_vec = ordered_composite_key(index, k);
            Bound::Included(end_vec.as_slice())
        }
        Bound::Excluded(k) => {
            end_vec = ordered_composite_key(index, k);
            Bound::Excluded(end_vec.as_slice())
        }
        Bound::Unbounded => match &idx_upper {
            Some(u) => Bound::Excluded(u.as_slice()),
            None => Bound::Unbounded,
        },
    };

    let mut out = Vec::new();
    for row in ordered
        .range::<&[u8]>((start_bound, end_bound))
        .map_err(db_err)?
    {
        let (k, v) = row.map_err(db_err)?;
        out.push((
            k.value()[pfx.len()..].to_vec(),
            Bytes::copy_from_slice(v.value()),
        ));
    }
    Ok(out)
}

fn ordered_table_prefix(
    ordered: &ReadOnlyTable<&'static [u8], &'static [u8]>,
    index: &str,
    prefix: &[u8],
) -> Result<Vec<(Vec<u8>, Bytes)>, StoreError> {
    if prefix.is_empty() {
        return ordered_table_range(ordered, index, Bound::Unbounded, Bound::Unbounded);
    }
    match next_prefix_bound(prefix) {
        Some(upper) => ordered_table_range(
            ordered,
            index,
            Bound::Included(prefix),
            Bound::Excluded(&upper),
        ),
        None => ordered_table_range(ordered, index, Bound::Included(prefix), Bound::Unbounded),
    }
}

impl OrderedReader for RedbSnapshot {
    fn ordered_get(&self, index: &str, key: &[u8]) -> Result<Option<Bytes>, StoreError> {
        ordered_table_get(&self.ordered, index, key)
    }

    fn ordered_lower_bound(
        &self,
        index: &str,
        key: &[u8],
    ) -> Result<Option<(Vec<u8>, Bytes)>, StoreError> {
        ordered_table_lower_bound(&self.ordered, index, key)
    }

    fn ordered_upper_bound(
        &self,
        index: &str,
        key: &[u8],
    ) -> Result<Option<(Vec<u8>, Bytes)>, StoreError> {
        ordered_table_upper_bound(&self.ordered, index, key)
    }

    fn ordered_predecessor(
        &self,
        index: &str,
        key: &[u8],
    ) -> Result<Option<(Vec<u8>, Bytes)>, StoreError> {
        ordered_table_predecessor(&self.ordered, index, key)
    }

    fn ordered_range(
        &self,
        index: &str,
        start: Bound<&[u8]>,
        end: Bound<&[u8]>,
    ) -> Result<Vec<(Vec<u8>, Bytes)>, StoreError> {
        ordered_table_range(&self.ordered, index, start, end)
    }

    fn ordered_prefix(
        &self,
        index: &str,
        prefix: &[u8],
    ) -> Result<Vec<(Vec<u8>, Bytes)>, StoreError> {
        ordered_table_prefix(&self.ordered, index, prefix)
    }

    fn ordered_index_root(&self, index: &str) -> Result<Option<TreeHash>, StoreError> {
        let Some(guard) = self.ordered_roots.get(index).map_err(db_err)? else {
            return Ok(None);
        };
        Ok(Some(parse_block_key(guard.value())?))
    }
}

// ---------------------------------------------------------------------------
// Atomic WriteTransaction & BulkIngestWriter
// ---------------------------------------------------------------------------

/// Atomic multi-block + multi-manifest (+ optional native ordered index) write transaction.
pub struct RedbWriteTx<'a> {
    provider: &'a RedbProvider,
    _writer_guard: MutexGuard<'a, ()>,
    staged_blocks: Vec<(TreeHash, Vec<u8>, Vec<TreeHash>)>,
    staged_manifests: BTreeMap<String, Option<PublishedManifest>>,
    cleared_ordered_indices: BTreeSet<String>,
    staged_ordered: Vec<(Vec<u8>, Option<Vec<u8>>)>,
    staged_ordered_roots: BTreeMap<String, Option<TreeHash>>,
    base_manifests: BTreeMap<String, PublishedManifest>,
}

impl RedbWriteTx<'_> {
    /// Stage an atomic native ordered secondary index upsert (Layout 3) committed in the exact
    /// same ACID transaction as `BLOCKS` and `MANIFESTS`.
    pub fn put_ordered_entry(&mut self, index: &str, key: &[u8], value: &[u8]) {
        self.staged_ordered
            .push((ordered_composite_key(index, key), Some(value.to_vec())));
    }

    /// Stage an atomic native ordered secondary index deletion committed in the exact same ACID
    /// transaction as `BLOCKS` and `MANIFESTS`.
    pub fn delete_ordered_entry(&mut self, index: &str, key: &[u8]) {
        self.staged_ordered
            .push((ordered_composite_key(index, key), None));
    }

    /// Record the canonical `OrderedProtoMap` root hash mirrored by `index`.
    pub fn set_ordered_index_root(&mut self, index: &str, root: TreeHash) {
        self.staged_ordered_roots
            .insert(index.to_owned(), Some(root));
    }
}

impl OrderedWriter for RedbWriteTx<'_> {
    fn put_ordered_entry(
        &mut self,
        index: &str,
        key: &[u8],
        value: &[u8],
    ) -> Result<(), StoreError> {
        RedbWriteTx::put_ordered_entry(self, index, key, value);
        Ok(())
    }

    fn delete_ordered_entry(&mut self, index: &str, key: &[u8]) -> Result<(), StoreError> {
        RedbWriteTx::delete_ordered_entry(self, index, key);
        Ok(())
    }

    fn clear_ordered_index(&mut self, index: &str) -> Result<(), StoreError> {
        let pfx = ordered_index_prefix(index);
        self.staged_ordered.retain(|(k, _)| !k.starts_with(&pfx));
        self.cleared_ordered_indices.insert(index.to_owned());
        self.staged_ordered_roots.insert(index.to_owned(), None);
        Ok(())
    }

    fn set_ordered_index_root(&mut self, index: &str, root: TreeHash) -> Result<(), StoreError> {
        RedbWriteTx::set_ordered_index_root(self, index, root);
        Ok(())
    }
}

impl WriteTransaction for RedbWriteTx<'_> {
    fn put_block(&mut self, block: BorrowedBlock<'_>) -> Result<(), StoreError> {
        self.staged_blocks
            .push((block.hash, block.bytes.to_vec(), block.children.to_vec()));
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
        self.provider.check_unfenced()?;
        let blocks_written = self.staged_blocks.len();
        let manifests_changed = self.staged_manifests.len();

        let result = (|| -> Result<u64, StoreError> {
            let mut tx = self.provider.shared.db.begin_write().map_err(db_err)?;
            tx.set_durability(match sync {
                SyncMode::Buffered => Durability::None,
                SyncMode::Synced => Durability::Immediate,
            })
            .map_err(db_err)?;

            let next_seq = read_commit_seq(&tx)? + 1;
            {
                let mut blocks = tx.open_table(BLOCKS).map_err(db_err)?;
                let mut edges = tx.open_table(EDGES).map_err(db_err)?;
                for (hash, bytes, children) in &self.staged_blocks {
                    let key = block_key(hash);
                    if blocks.get(key.as_slice()).map_err(db_err)?.is_none() {
                        blocks
                            .insert(key.as_slice(), bytes.as_slice())
                            .map_err(db_err)?;
                    }
                    if !children.is_empty() {
                        let encoded = encode_hash_vec(children);
                        edges
                            .insert(key.as_slice(), encoded.as_slice())
                            .map_err(db_err)?;
                    }
                }

                let mut manifests = tx.open_table(MANIFESTS).map_err(db_err)?;
                for (name, opt) in &self.staged_manifests {
                    match opt {
                        Some(m) => {
                            let encoded = m.encode_v1();
                            manifests
                                .insert(name.as_str(), encoded.as_slice())
                                .map_err(db_err)?;
                        }
                        None => {
                            manifests.remove(name.as_str()).map_err(db_err)?;
                        }
                    }
                }

                if !self.cleared_ordered_indices.is_empty() || !self.staged_ordered.is_empty() {
                    let mut ordered = tx.open_table(ORDERED_IDX).map_err(db_err)?;
                    for index in &self.cleared_ordered_indices {
                        let pfx = ordered_index_prefix(index);
                        let end_bound = next_prefix_bound(&pfx);
                        let keys_to_remove: Vec<Vec<u8>> = {
                            let iter = match &end_bound {
                                Some(upper) => ordered
                                    .range::<&[u8]>(pfx.as_slice()..upper.as_slice())
                                    .map_err(db_err)?,
                                None => ordered.range::<&[u8]>(pfx.as_slice()..).map_err(db_err)?,
                            };
                            let mut out = Vec::new();
                            for row in iter {
                                let (k, _) = row.map_err(db_err)?;
                                out.push(k.value().to_vec());
                            }
                            out
                        };
                        for k in keys_to_remove {
                            ordered.remove(k.as_slice()).map_err(db_err)?;
                        }
                    }
                    for (full_key, val_opt) in &self.staged_ordered {
                        match val_opt {
                            Some(val) => {
                                ordered
                                    .insert(full_key.as_slice(), val.as_slice())
                                    .map_err(db_err)?;
                            }
                            None => {
                                ordered.remove(full_key.as_slice()).map_err(db_err)?;
                            }
                        }
                    }
                }

                if !self.staged_ordered_roots.is_empty() {
                    let mut roots = tx.open_table(ORDERED_ROOTS).map_err(db_err)?;
                    for (index, root_opt) in &self.staged_ordered_roots {
                        match root_opt {
                            Some(root) => {
                                let encoded = block_key(root);
                                roots
                                    .insert(index.as_str(), encoded.as_slice())
                                    .map_err(db_err)?;
                            }
                            None => {
                                roots.remove(index.as_str()).map_err(db_err)?;
                            }
                        }
                    }
                }

                let mut meta = tx.open_table(META).map_err(db_err)?;
                meta.insert(COMMIT_SEQ_KEY, &next_seq.to_le_bytes()[..])
                    .map_err(db_err)?;
            }

            tx.commit().map_err(db_err)?;
            Ok(next_seq)
        })();

        match result {
            Ok(commit_seq) => Ok(CommitReceipt {
                commit_seq,
                sync,
                blocks_written,
                manifests_changed,
            }),
            Err(err) => {
                self.provider.shared.fenced.store(true, Ordering::Release);
                Err(err)
            }
        }
    }
}

/// First-class [`BulkIngestWriter`] streaming batches directly into a single `redb` transaction.
pub struct RedbBulkIngest<'a> {
    provider: &'a RedbProvider,
    _writer_guard: MutexGuard<'a, ()>,
    tx: redb::WriteTransaction,
    blocks_written: usize,
}

impl BulkIngestWriter for RedbBulkIngest<'_> {
    fn ingest_batch(&mut self, blocks: &[BorrowedBlock<'_>]) -> Result<(), StoreError> {
        let mut table = self.tx.open_table(BLOCKS).map_err(db_err)?;
        let mut edges = self.tx.open_table(EDGES).map_err(db_err)?;
        for b in blocks {
            let key = block_key(&b.hash);
            if table.get(key.as_slice()).map_err(db_err)?.is_none() {
                table.insert(key.as_slice(), b.bytes).map_err(db_err)?;
                self.blocks_written += 1;
            }
            if !b.children.is_empty() {
                let encoded = encode_hash_vec(b.children);
                edges
                    .insert(key.as_slice(), encoded.as_slice())
                    .map_err(db_err)?;
            }
        }
        Ok(())
    }

    fn finish(
        mut self,
        manifests: &[(&str, PublishedManifest)],
        sync: SyncMode,
    ) -> Result<CommitReceipt, StoreError> {
        self.tx
            .set_durability(match sync {
                SyncMode::Buffered => Durability::None,
                SyncMode::Synced => Durability::Immediate,
            })
            .map_err(db_err)?;
        let next_seq = read_commit_seq(&self.tx)? + 1;
        {
            let mut mtable = self.tx.open_table(MANIFESTS).map_err(db_err)?;
            for (name, m) in manifests {
                let encoded = m.encode_v1();
                mtable.insert(*name, encoded.as_slice()).map_err(db_err)?;
            }
            let mut meta = self.tx.open_table(META).map_err(db_err)?;
            meta.insert(COMMIT_SEQ_KEY, &next_seq.to_le_bytes()[..])
                .map_err(db_err)?;
        }
        if let Err(e) = self.tx.commit() {
            self.provider.shared.fenced.store(true, Ordering::Release);
            return Err(Box::new(db_err(e)));
        }
        Ok(CommitReceipt {
            commit_seq: next_seq,
            sync,
            blocks_written: self.blocks_written,
            manifests_changed: manifests.len(),
        })
    }
}

// ---------------------------------------------------------------------------
// StorageProvider Implementation
// ---------------------------------------------------------------------------

impl StorageProvider for RedbProvider {
    type Snapshot = RedbSnapshot;
    type WriteTx<'a> = RedbWriteTx<'a>;

    fn snapshot(&self) -> Result<Self::Snapshot, StoreError> {
        let read_tx = self.shared.db.begin_read().map_err(db_err)?;
        let manifests = read_all_manifests(&read_tx)?;
        let blocks = read_tx.open_table(BLOCKS).map_err(db_err)?;
        let ordered = read_tx.open_table(ORDERED_IDX).map_err(db_err)?;
        let ordered_roots = read_tx.open_table(ORDERED_ROOTS).map_err(db_err)?;
        let id = SnapshotId(self.shared.next_snap_id.fetch_add(1, Ordering::Relaxed));

        let mut holds = self
            .shared
            .active_snapshots
            .lock()
            .map_err(|_| RedbStoreError::Poisoned)?;
        holds.insert(id, manifests.clone());

        Ok(RedbSnapshot {
            id,
            shared: Arc::clone(&self.shared),
            manifests,
            blocks,
            ordered,
            ordered_roots,
            _read_tx: read_tx,
        })
    }

    fn begin_write(&self) -> Result<Self::WriteTx<'_>, StoreError> {
        self.check_unfenced()?;
        let writer_guard = self
            .shared
            .writer_lock
            .lock()
            .map_err(|_| RedbStoreError::Poisoned)?;
        let read_tx = self.shared.db.begin_read().map_err(db_err)?;
        let base_manifests = read_all_manifests(&read_tx)?;
        drop(read_tx);

        Ok(RedbWriteTx {
            provider: self,
            _writer_guard: writer_guard,
            staged_blocks: Vec::new(),
            staged_manifests: BTreeMap::new(),
            cleared_ordered_indices: BTreeSet::new(),
            staged_ordered: Vec::new(),
            staged_ordered_roots: BTreeMap::new(),
            base_manifests,
        })
    }

    fn reclaim_unreachable(&self, options: ReclaimOptions) -> Result<ReclaimReport, StoreError> {
        self.check_unfenced()?;
        let _writer_guard = self
            .shared
            .writer_lock
            .lock()
            .map_err(|_| RedbStoreError::Poisoned)?;

        let read_tx = self.shared.db.begin_read().map_err(db_err)?;
        let manifests = read_all_manifests(&read_tx)?;
        let edges = read_all_edges(&read_tx)?;
        let holds = self
            .shared
            .active_snapshots
            .lock()
            .map_err(|_| RedbStoreError::Poisoned)?;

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

        let blocks_ro = read_tx.open_table(BLOCKS).map_err(db_err)?;
        let reachable = compute_reachable_closure(roots, &edges, |h| {
            let key = block_key(h);
            Ok(blocks_ro
                .get(key.as_slice())
                .map_err(db_err)?
                .map(|g| Bytes::copy_from_slice(g.value())))
        })?;

        let mut dead_keys: Vec<([u8; 33], u64)> = Vec::new();
        let mut blocks_retained = 0usize;
        for row in blocks_ro.iter().map_err(db_err)? {
            let (k, v) = row.map_err(db_err)?;
            let hash = parse_block_key(k.value())?;
            if reachable.contains(&hash) {
                blocks_retained += 1;
            } else {
                dead_keys.push((block_key(&hash), v.value().len() as u64));
            }
        }
        drop(blocks_ro);
        drop(read_tx);

        let blocks_reclaimed = dead_keys.len();
        let bytes_reclaimed: u64 = dead_keys.iter().map(|(_, len)| *len).sum();

        if blocks_reclaimed > 0 {
            let mut tx = self.shared.db.begin_write().map_err(db_err)?;
            tx.set_durability(match options.sync.unwrap_or(SyncMode::Synced) {
                SyncMode::Buffered => Durability::None,
                SyncMode::Synced => Durability::Immediate,
            })
            .map_err(db_err)?;
            {
                let mut blocks = tx.open_table(BLOCKS).map_err(db_err)?;
                let mut edges_tbl = tx.open_table(EDGES).map_err(db_err)?;
                for (key, _) in &dead_keys {
                    blocks.remove(key.as_slice()).map_err(db_err)?;
                    edges_tbl.remove(key.as_slice()).map_err(db_err)?;
                }
            }
            if let Err(e) = tx.commit() {
                self.shared.fenced.store(true, Ordering::Release);
                return Err(Box::new(db_err(e)));
            }
        }

        Ok(ReclaimReport {
            blocks_retained,
            blocks_reclaimed,
            bytes_reclaimed,
        })
    }

    fn verify(&self, mode: VerifyMode) -> Result<VerifyReport, StoreError> {
        let read_tx = self.shared.db.begin_read().map_err(db_err)?;
        let manifests = read_all_manifests(&read_tx)?;
        let manifests_checked = manifests.len();
        let mut blocks_checked = 0usize;

        if mode == VerifyMode::FullScan {
            let blocks = read_tx.open_table(BLOCKS).map_err(db_err)?;
            for row in blocks.iter().map_err(db_err)? {
                let (k, v) = row.map_err(db_err)?;
                let hash = parse_block_key(k.value())?;
                verify_block_digest(hash, v.value())?;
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
        RedbProvider::sync(self)
    }
}
