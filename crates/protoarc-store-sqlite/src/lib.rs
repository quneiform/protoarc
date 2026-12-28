// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! `protoarc-store-sqlite` — Single-file WAL B-tree [`StorageProvider`] backed by SQLite
//! (`rusqlite`, bundled).
//!
//! # Strict Core Containment
//!
//! Owns **only** generic ProtoArc physical storage (`meta`, `blocks`, `manifests`, `edges`,
//! `ordered_idx`, `ordered_roots`) with `#![forbid(unsafe_code)]`, zero consumer-specific tables,
//! and zero raw-connection escape hatches.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::ops::Bound;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, RwLock};

use bytes::Bytes;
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
use rusqlite::{Connection, OpenFlags, OptionalExtension, params};
use thiserror::Error;

/// Default SQLite database filename inside a store directory.
pub const SQLITE_FILE_NAME: &str = "store.sqlite";

const FORMAT_KEY: &str = "format";
const COMMIT_SEQ_KEY: &str = "commit_seq";
const FORMAT_VALUE: &[u8] = b"protoarc-store-sqlite/1";

/// Errors returned by [`SqliteProvider`].
#[non_exhaustive]
#[derive(Debug, Error)]
pub enum SqliteStoreError {
    #[error("sqlite I/O error at {path}: {source}")]
    Io {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("sqlite database error: {0}")]
    Database(String),
    #[error("sqlite format mismatch: expected protoarc-store-sqlite/1")]
    FormatMismatch,
    #[error("sqlite provider lock poisoned")]
    Poisoned,
}

fn db_err(e: impl std::fmt::Display) -> SqliteStoreError {
    SqliteStoreError::Database(e.to_string())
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
            "invalid sqlite block key length {}",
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

struct SqliteShared {
    path: PathBuf,
    writer_conn: Mutex<Connection>,
    reader_pool: Mutex<Vec<Connection>>,
    verify_mode: VerifyMode,
    next_snap_id: AtomicU64,
    writer_lock: Mutex<()>,
    buffered: RwLock<Arc<BufferedState>>,
    active_snapshots: Mutex<HashMap<SnapshotId, BTreeMap<String, PublishedManifest>>>,
}

/// Single-file WAL B-tree [`StorageProvider`] backed by SQLite (`rusqlite`).
pub struct SqliteProvider {
    shared: Arc<SqliteShared>,
}

impl std::fmt::Debug for SqliteProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SqliteProvider")
            .field("path", &self.shared.path)
            .field("verify_mode", &self.shared.verify_mode)
            .finish_non_exhaustive()
    }
}

impl SqliteProvider {
    /// Open (or create) `store.sqlite` inside `dir` with [`VerifyMode::TrustedMetadata`].
    pub fn open(dir: impl AsRef<Path>) -> Result<Self, StoreError> {
        Self::open_with(dir, VerifyMode::TrustedMetadata)
    }

    /// Open (or create) `store.sqlite` inside `dir` with an explicit [`VerifyMode`].
    pub fn open_with(dir: impl AsRef<Path>, verify_mode: VerifyMode) -> Result<Self, StoreError> {
        let dir = dir.as_ref();
        fs::create_dir_all(dir).map_err(|source| SqliteStoreError::Io {
            path: dir.to_path_buf(),
            source,
        })?;
        Self::open_file(dir.join(SQLITE_FILE_NAME), verify_mode)
    }

    /// Open (or create) a single SQLite WAL database file at `path`.
    pub fn open_file(path: impl AsRef<Path>, verify_mode: VerifyMode) -> Result<Self, StoreError> {
        let path = path.as_ref().to_path_buf();
        let conn = Connection::open(&path).map_err(db_err)?;
        conn.pragma_update(None, "journal_mode", "WAL")
            .map_err(db_err)?;
        conn.pragma_update(None, "synchronous", "FULL")
            .map_err(db_err)?;
        conn.pragma_update(None, "fullfsync", "ON")
            .map_err(db_err)?;
        conn.busy_timeout(std::time::Duration::from_secs(5))
            .map_err(db_err)?;

        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v BLOB NOT NULL) WITHOUT ROWID;
             CREATE TABLE IF NOT EXISTS blocks (k BLOB PRIMARY KEY, v BLOB NOT NULL) WITHOUT ROWID;
             CREATE TABLE IF NOT EXISTS manifests (k TEXT PRIMARY KEY, v BLOB NOT NULL) WITHOUT ROWID;
             CREATE TABLE IF NOT EXISTS edges (k BLOB PRIMARY KEY, v BLOB NOT NULL) WITHOUT ROWID;
             CREATE TABLE IF NOT EXISTS ordered_idx (k BLOB PRIMARY KEY, v BLOB NOT NULL) WITHOUT ROWID;
             CREATE TABLE IF NOT EXISTS ordered_roots (k TEXT PRIMARY KEY, v BLOB NOT NULL) WITHOUT ROWID;",
        )
        .map_err(db_err)?;

        let existing_fmt: Option<Vec<u8>> = conn
            .query_row(
                "SELECT v FROM meta WHERE k = ?1",
                params![FORMAT_KEY],
                |row| row.get(0),
            )
            .optional()
            .map_err(db_err)?;
        match existing_fmt {
            Some(bytes) if bytes.as_slice() == FORMAT_VALUE => {}
            Some(_) => return Err(Box::new(SqliteStoreError::FormatMismatch)),
            None => {
                conn.execute(
                    "INSERT INTO meta (k, v) VALUES (?1, ?2)",
                    params![FORMAT_KEY, FORMAT_VALUE],
                )
                .map_err(db_err)?;
                conn.execute(
                    "INSERT INTO meta (k, v) VALUES (?1, ?2)",
                    params![COMMIT_SEQ_KEY, &0u64.to_le_bytes()[..]],
                )
                .map_err(db_err)?;
            }
        }

        let commit_seq = read_commit_seq(&conn)?;
        let init_buf = BufferedState {
            commit_seq,
            ..Default::default()
        };

        let provider = Self {
            shared: Arc::new(SqliteShared {
                path,
                writer_conn: Mutex::new(conn),
                reader_pool: Mutex::new(Vec::new()),
                verify_mode,
                next_snap_id: AtomicU64::new(1),
                writer_lock: Mutex::new(()),
                buffered: RwLock::new(Arc::new(init_buf)),
                active_snapshots: Mutex::new(HashMap::new()),
            }),
        };

        if verify_mode == VerifyMode::FullScan {
            provider.verify(VerifyMode::FullScan)?;
        }
        Ok(provider)
    }

    pub fn path(&self) -> &Path {
        &self.shared.path
    }

    /// Start a first-class [`BulkIngestWriter`] writing batches in one SQLite transaction.
    pub fn begin_bulk_ingest(&self) -> Result<SqliteBulkIngest<'_>, StoreError> {
        let writer_guard = self
            .shared
            .writer_lock
            .lock()
            .map_err(|_| SqliteStoreError::Poisoned)?;
        // Flush any buffered state first so bulk ingest sees a clean base.
        self.flush_buffered_locked()?;
        Ok(SqliteBulkIngest {
            provider: self,
            _writer_guard: writer_guard,
            blocks: Vec::new(),
        })
    }

    /// Test helper: overwrite a stored block directly in SQLite `blocks` to simulate bitrot.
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
            .map_err(|_| SqliteStoreError::Poisoned)?;
        let conn = self
            .shared
            .writer_conn
            .lock()
            .map_err(|_| SqliteStoreError::Poisoned)?;
        conn.execute(
            "INSERT OR REPLACE INTO blocks (k, v) VALUES (?1, ?2)",
            params![&block_key(&hash)[..], bad_bytes],
        )
        .map_err(db_err)?;
        Ok(())
    }

    fn flush_buffered_locked(&self) -> Result<(), StoreError> {
        let buf = self
            .shared
            .buffered
            .read()
            .map_err(|_| SqliteStoreError::Poisoned)?
            .clone();
        if !buf.has_unsynced {
            return Ok(());
        }
        let mut conn = self
            .shared
            .writer_conn
            .lock()
            .map_err(|_| SqliteStoreError::Poisoned)?;
        flush_state_to_sqlite(&mut conn, &buf)?;
        let mut guard = self
            .shared
            .buffered
            .write()
            .map_err(|_| SqliteStoreError::Poisoned)?;
        *guard = Arc::new(BufferedState {
            commit_seq: buf.commit_seq,
            ..Default::default()
        });
        Ok(())
    }
}

fn read_commit_seq(conn: &Connection) -> Result<u64, StoreError> {
    let raw: Option<Vec<u8>> = conn
        .query_row(
            "SELECT v FROM meta WHERE k = ?1",
            params![COMMIT_SEQ_KEY],
            |row| row.get(0),
        )
        .optional()
        .map_err(db_err)?;
    let Some(bytes) = raw else {
        return Ok(0);
    };
    let arr: [u8; 8] = bytes.as_slice().try_into().map_err(|_| {
        ProviderError::CorruptManifestStore("invalid commit_seq length in sqlite meta".into())
    })?;
    Ok(u64::from_le_bytes(arr))
}

fn read_all_manifests(
    conn: &Connection,
) -> Result<BTreeMap<String, PublishedManifest>, StoreError> {
    let mut stmt = conn
        .prepare_cached("SELECT k, v FROM manifests")
        .map_err(db_err)?;
    let rows = stmt
        .query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, Vec<u8>>(1)?))
        })
        .map_err(db_err)?;
    let mut out = BTreeMap::new();
    for r in rows {
        let (k, v) = r.map_err(db_err)?;
        out.insert(k, PublishedManifest::decode_v1(&v)?);
    }
    Ok(out)
}

fn read_all_edges(conn: &Connection) -> Result<HashMap<TreeHash, Vec<TreeHash>>, StoreError> {
    let mut stmt = conn.prepare("SELECT k, v FROM edges").map_err(db_err)?;
    let rows = stmt
        .query_map([], |row| {
            Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, Vec<u8>>(1)?))
        })
        .map_err(db_err)?;
    let mut out = HashMap::new();
    for r in rows {
        let (k, v) = r.map_err(db_err)?;
        out.insert(parse_block_key(&k)?, decode_hash_vec(&v)?);
    }
    Ok(out)
}

fn flush_state_to_sqlite(conn: &mut Connection, buf: &BufferedState) -> Result<(), StoreError> {
    let tx = conn.transaction().map_err(db_err)?;
    {
        let mut ins_block = tx
            .prepare_cached("INSERT OR IGNORE INTO blocks (k, v) VALUES (?1, ?2)")
            .map_err(db_err)?;
        for (hash, bytes) in buf.blocks.iter() {
            ins_block
                .execute(params![&block_key(hash)[..], bytes.as_ref()])
                .map_err(db_err)?;
        }
        let mut ins_edge = tx
            .prepare_cached("INSERT OR REPLACE INTO edges (k, v) VALUES (?1, ?2)")
            .map_err(db_err)?;
        for (hash, children) in buf.edges.iter() {
            if !children.is_empty() {
                let encoded = encode_hash_vec(children);
                ins_edge
                    .execute(params![&block_key(hash)[..], encoded.as_slice()])
                    .map_err(db_err)?;
            }
        }
        let mut ins_man = tx
            .prepare_cached("INSERT OR REPLACE INTO manifests (k, v) VALUES (?1, ?2)")
            .map_err(db_err)?;
        let mut del_man = tx
            .prepare_cached("DELETE FROM manifests WHERE k = ?1")
            .map_err(db_err)?;
        for (name, opt) in &buf.manifests {
            match opt {
                Some(m) => {
                    let encoded = m.encode_v1();
                    ins_man
                        .execute(params![name.as_str(), encoded.as_slice()])
                        .map_err(db_err)?;
                }
                None => {
                    del_man.execute(params![name.as_str()]).map_err(db_err)?;
                }
            }
        }
        for index in &buf.cleared_ordered {
            let pfx = ordered_index_prefix(index);
            match next_prefix_bound(&pfx) {
                Some(upper) => {
                    tx.execute(
                        "DELETE FROM ordered_idx WHERE k >= ?1 AND k < ?2",
                        params![pfx.as_slice(), upper.as_slice()],
                    )
                    .map_err(db_err)?;
                }
                None => {
                    tx.execute(
                        "DELETE FROM ordered_idx WHERE k >= ?1",
                        params![pfx.as_slice()],
                    )
                    .map_err(db_err)?;
                }
            }
        }
        let mut ins_ord = tx
            .prepare_cached("INSERT OR REPLACE INTO ordered_idx (k, v) VALUES (?1, ?2)")
            .map_err(db_err)?;
        let mut del_ord = tx
            .prepare_cached("DELETE FROM ordered_idx WHERE k = ?1")
            .map_err(db_err)?;
        for (k, v_opt) in &buf.ordered {
            match v_opt {
                Some(v) => {
                    ins_ord
                        .execute(params![k.as_slice(), v.as_ref()])
                        .map_err(db_err)?;
                }
                None => {
                    del_ord.execute(params![k.as_slice()]).map_err(db_err)?;
                }
            }
        }
        let mut ins_root = tx
            .prepare_cached("INSERT OR REPLACE INTO ordered_roots (k, v) VALUES (?1, ?2)")
            .map_err(db_err)?;
        let mut del_root = tx
            .prepare_cached("DELETE FROM ordered_roots WHERE k = ?1")
            .map_err(db_err)?;
        for (index, r_opt) in &buf.ordered_roots {
            match r_opt {
                Some(r) => {
                    ins_root
                        .execute(params![index.as_str(), &block_key(r)[..]])
                        .map_err(db_err)?;
                }
                None => {
                    del_root.execute(params![index.as_str()]).map_err(db_err)?;
                }
            }
        }
        tx.execute(
            "INSERT OR REPLACE INTO meta (k, v) VALUES (?1, ?2)",
            params![COMMIT_SEQ_KEY, &buf.commit_seq.to_le_bytes()[..]],
        )
        .map_err(db_err)?;
    }
    tx.commit().map_err(db_err)?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Borrowed Guard & MVCC WAL SnapshotView
// ---------------------------------------------------------------------------

/// Owned-buffer guard returned by [`SqliteSnapshot`].
pub struct SqliteBlockGuard(Bytes);

impl SqliteBlockGuard {
    /// Convert this guard into its underlying [`Bytes`] buffer without copying.
    pub fn into_bytes(self) -> Bytes {
        self.0
    }
}

impl AsRef<[u8]> for SqliteBlockGuard {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

/// Pinned point-in-time MVCC snapshot over a [`SqliteProvider`] (holding an open SQLite WAL read
/// transaction plus a frozen `Arc<BufferedState>`).
pub struct SqliteSnapshot {
    id: SnapshotId,
    shared: Arc<SqliteShared>,
    manifests: BTreeMap<String, PublishedManifest>,
    buffered: Arc<BufferedState>,
    read_conn: Mutex<Option<Connection>>,
}

impl std::fmt::Debug for SqliteSnapshot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SqliteSnapshot")
            .field("id", &self.id)
            .field("manifests", &self.manifests.len())
            .finish_non_exhaustive()
    }
}

impl Drop for SqliteSnapshot {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.read_conn.lock()
            && let Some(conn) = guard.take()
            && conn.execute_batch("ROLLBACK;").is_ok()
            && let Ok(mut pool) = self.shared.reader_pool.lock()
            && pool.len() < 16
        {
            pool.push(conn);
        }
        if let Ok(mut holds) = self.shared.active_snapshots.lock() {
            holds.remove(&self.id);
        }
    }
}

impl BlockReader for SqliteSnapshot {
    fn get(&self, hash: &TreeHash) -> Result<Option<Bytes>, StoreError> {
        if let Some(b) = self.buffered.blocks.get(hash) {
            if self.shared.verify_mode == VerifyMode::OnRead {
                verify_block_digest(*hash, b)?;
            }
            return Ok(Some(b.clone()));
        }
        let guard = self
            .read_conn
            .lock()
            .map_err(|_| SqliteStoreError::Poisoned)?;
        let conn = guard.as_ref().ok_or(SqliteStoreError::Poisoned)?;
        let mut stmt = conn
            .prepare_cached("SELECT v FROM blocks WHERE k = ?1")
            .map_err(db_err)?;
        let raw: Option<Vec<u8>> = stmt
            .query_row(params![&block_key(hash)[..]], |row| row.get(0))
            .optional()
            .map_err(db_err)?;
        let Some(bytes) = raw else {
            return Ok(None);
        };
        if self.shared.verify_mode == VerifyMode::OnRead {
            verify_block_digest(*hash, &bytes)?;
        }
        Ok(Some(Bytes::from(bytes)))
    }

    fn contains(&self, hash: &TreeHash) -> Result<bool, StoreError> {
        if self.buffered.blocks.contains_key(hash) {
            return Ok(true);
        }
        let guard = self
            .read_conn
            .lock()
            .map_err(|_| SqliteStoreError::Poisoned)?;
        let conn = guard.as_ref().ok_or(SqliteStoreError::Poisoned)?;
        let mut stmt = conn
            .prepare_cached("SELECT 1 FROM blocks WHERE k = ?1")
            .map_err(db_err)?;
        let exists: Option<i32> = stmt
            .query_row(params![&block_key(hash)[..]], |row| row.get(0))
            .optional()
            .map_err(db_err)?;
        Ok(exists.is_some())
    }
}

impl BorrowedBlockReader for SqliteSnapshot {
    type Guard<'a> = SqliteBlockGuard;

    fn get_borrowed<'a>(&'a self, hash: &TreeHash) -> Result<Option<Self::Guard<'a>>, StoreError> {
        Ok(self.get(hash)?.map(SqliteBlockGuard))
    }
}

impl DynBorrowedBlockReader for SqliteSnapshot {
    fn get_with(&self, hash: &TreeHash, f: &mut dyn FnMut(&[u8])) -> Result<bool, StoreError> {
        match self.get(hash)? {
            Some(b) => {
                f(&b);
                Ok(true)
            }
            None => Ok(false),
        }
    }
}

impl SnapshotView for SqliteSnapshot {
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

impl SqliteSnapshot {
    fn disk_ordered_range(
        &self,
        index: &str,
        start: Bound<&[u8]>,
        end: Bound<&[u8]>,
    ) -> Result<Vec<(Vec<u8>, Bytes)>, StoreError> {
        if self.buffered.cleared_ordered.contains(index) {
            return Ok(Vec::new());
        }
        let pfx = ordered_index_prefix(index);
        let idx_upper = next_prefix_bound(&pfx);

        let (lo_op, lo_val): (&str, Vec<u8>) = match start {
            Bound::Included(k) => (">=", ordered_composite_key(index, k)),
            Bound::Excluded(k) => (">", ordered_composite_key(index, k)),
            Bound::Unbounded => (">=", pfx.clone()),
        };
        let (hi_clause, hi_val): (Option<&str>, Option<Vec<u8>>) = match end {
            Bound::Included(k) => (Some("<="), Some(ordered_composite_key(index, k))),
            Bound::Excluded(k) => (Some("<"), Some(ordered_composite_key(index, k))),
            Bound::Unbounded => match idx_upper {
                Some(u) => (Some("<"), Some(u)),
                None => (None, None),
            },
        };

        let guard = self
            .read_conn
            .lock()
            .map_err(|_| SqliteStoreError::Poisoned)?;
        let conn = guard.as_ref().ok_or(SqliteStoreError::Poisoned)?;
        let mut out = Vec::new();
        match (hi_clause, hi_val) {
            (Some(hi_op), Some(hv)) => {
                let sql = format!(
                    "SELECT k, v FROM ordered_idx WHERE k {lo_op} ?1 AND k {hi_op} ?2 ORDER BY k ASC"
                );
                let mut stmt = conn.prepare_cached(&sql).map_err(db_err)?;
                let rows = stmt
                    .query_map(params![lo_val.as_slice(), hv.as_slice()], |row| {
                        Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, Vec<u8>>(1)?))
                    })
                    .map_err(db_err)?;
                for r in rows {
                    let (k, v) = r.map_err(db_err)?;
                    out.push((k[pfx.len()..].to_vec(), Bytes::from(v)));
                }
            }
            _ => {
                let sql = format!("SELECT k, v FROM ordered_idx WHERE k {lo_op} ?1 ORDER BY k ASC");
                let mut stmt = conn.prepare_cached(&sql).map_err(db_err)?;
                let rows = stmt
                    .query_map(params![lo_val.as_slice()], |row| {
                        Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, Vec<u8>>(1)?))
                    })
                    .map_err(db_err)?;
                for r in rows {
                    let (k, v) = r.map_err(db_err)?;
                    out.push((k[pfx.len()..].to_vec(), Bytes::from(v)));
                }
            }
        }
        Ok(out)
    }

    fn merge_ordered_range(
        &self,
        index: &str,
        start: Bound<&[u8]>,
        end: Bound<&[u8]>,
    ) -> Result<Vec<(Vec<u8>, Bytes)>, StoreError> {
        let base_rows = self.disk_ordered_range(index, start, end)?;
        if self.buffered.ordered.is_empty() {
            return Ok(base_rows);
        }
        let pfx = ordered_index_prefix(index);
        let idx_upper = next_prefix_bound(&pfx);
        let lo_bound = match start {
            Bound::Included(k) => Bound::Included(ordered_composite_key(index, k)),
            Bound::Excluded(k) => Bound::Excluded(ordered_composite_key(index, k)),
            Bound::Unbounded => Bound::Included(pfx.clone()),
        };
        let hi_bound = match end {
            Bound::Included(k) => Bound::Included(ordered_composite_key(index, k)),
            Bound::Excluded(k) => Bound::Excluded(ordered_composite_key(index, k)),
            Bound::Unbounded => match idx_upper {
                Some(u) => Bound::Excluded(u),
                None => Bound::Unbounded,
            },
        };
        let mut merged: BTreeMap<Vec<u8>, Bytes> = base_rows.into_iter().collect();
        for (full_k, v_opt) in self.buffered.ordered.range((lo_bound, hi_bound)) {
            let stripped = full_k[pfx.len()..].to_vec();
            match v_opt {
                Some(v) => {
                    merged.insert(stripped, v.clone());
                }
                None => {
                    merged.remove(&stripped);
                }
            }
        }
        Ok(merged.into_iter().collect())
    }
}

impl OrderedReader for SqliteSnapshot {
    fn ordered_get(&self, index: &str, key: &[u8]) -> Result<Option<Bytes>, StoreError> {
        let full = ordered_composite_key(index, key);
        if let Some(opt) = self.buffered.ordered.get(&full) {
            return Ok(opt.clone());
        }
        if self.buffered.cleared_ordered.contains(index) {
            return Ok(None);
        }
        let guard = self
            .read_conn
            .lock()
            .map_err(|_| SqliteStoreError::Poisoned)?;
        let conn = guard.as_ref().ok_or(SqliteStoreError::Poisoned)?;
        let mut stmt = conn
            .prepare_cached("SELECT v FROM ordered_idx WHERE k = ?1")
            .map_err(db_err)?;
        let raw: Option<Vec<u8>> = stmt
            .query_row(params![full.as_slice()], |row| row.get(0))
            .optional()
            .map_err(db_err)?;
        Ok(raw.map(Bytes::from))
    }

    fn ordered_lower_bound(
        &self,
        index: &str,
        key: &[u8],
    ) -> Result<Option<(Vec<u8>, Bytes)>, StoreError> {
        if self.buffered.ordered.is_empty() && !self.buffered.cleared_ordered.contains(index) {
            let pfx = ordered_index_prefix(index);
            let full = ordered_composite_key(index, key);
            let guard = self
                .read_conn
                .lock()
                .map_err(|_| SqliteStoreError::Poisoned)?;
            let conn = guard.as_ref().ok_or(SqliteStoreError::Poisoned)?;
            let row: Option<(Vec<u8>, Vec<u8>)> = match next_prefix_bound(&pfx) {
                Some(upper) => {
                    let mut stmt = conn
                        .prepare_cached(
                            "SELECT k, v FROM ordered_idx WHERE k >= ?1 AND k < ?2 ORDER BY k ASC LIMIT 1",
                        )
                        .map_err(db_err)?;
                    stmt.query_row(params![full.as_slice(), upper.as_slice()], |r| {
                        Ok((r.get(0)?, r.get(1)?))
                    })
                    .optional()
                    .map_err(db_err)?
                }
                None => {
                    let mut stmt = conn
                        .prepare_cached(
                            "SELECT k, v FROM ordered_idx WHERE k >= ?1 ORDER BY k ASC LIMIT 1",
                        )
                        .map_err(db_err)?;
                    stmt.query_row(params![full.as_slice()], |r| Ok((r.get(0)?, r.get(1)?)))
                        .optional()
                        .map_err(db_err)?
                }
            };
            return Ok(row.map(|(k, v)| (k[pfx.len()..].to_vec(), Bytes::from(v))));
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
            let pfx = ordered_index_prefix(index);
            let full = ordered_composite_key(index, key);
            let guard = self
                .read_conn
                .lock()
                .map_err(|_| SqliteStoreError::Poisoned)?;
            let conn = guard.as_ref().ok_or(SqliteStoreError::Poisoned)?;
            let row: Option<(Vec<u8>, Vec<u8>)> = match next_prefix_bound(&pfx) {
                Some(upper) => {
                    let mut stmt = conn
                        .prepare_cached(
                            "SELECT k, v FROM ordered_idx WHERE k > ?1 AND k < ?2 ORDER BY k ASC LIMIT 1",
                        )
                        .map_err(db_err)?;
                    stmt.query_row(params![full.as_slice(), upper.as_slice()], |r| {
                        Ok((r.get(0)?, r.get(1)?))
                    })
                    .optional()
                    .map_err(db_err)?
                }
                None => {
                    let mut stmt = conn
                        .prepare_cached(
                            "SELECT k, v FROM ordered_idx WHERE k > ?1 ORDER BY k ASC LIMIT 1",
                        )
                        .map_err(db_err)?;
                    stmt.query_row(params![full.as_slice()], |r| Ok((r.get(0)?, r.get(1)?)))
                        .optional()
                        .map_err(db_err)?
                }
            };
            return Ok(row.map(|(k, v)| (k[pfx.len()..].to_vec(), Bytes::from(v))));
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
            let pfx = ordered_index_prefix(index);
            let full = ordered_composite_key(index, key);
            let guard = self
                .read_conn
                .lock()
                .map_err(|_| SqliteStoreError::Poisoned)?;
            let conn = guard.as_ref().ok_or(SqliteStoreError::Poisoned)?;
            let mut stmt = conn
                .prepare_cached(
                    "SELECT k, v FROM ordered_idx WHERE k >= ?1 AND k < ?2 ORDER BY k DESC LIMIT 1",
                )
                .map_err(db_err)?;
            let row: Option<(Vec<u8>, Vec<u8>)> = stmt
                .query_row(params![pfx.as_slice(), full.as_slice()], |r| {
                    Ok((r.get(0)?, r.get(1)?))
                })
                .optional()
                .map_err(db_err)?;
            return Ok(row.map(|(k, v)| (k[pfx.len()..].to_vec(), Bytes::from(v))));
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
        let guard = self
            .read_conn
            .lock()
            .map_err(|_| SqliteStoreError::Poisoned)?;
        let conn = guard.as_ref().ok_or(SqliteStoreError::Poisoned)?;
        let mut stmt = conn
            .prepare_cached("SELECT v FROM ordered_roots WHERE k = ?1")
            .map_err(db_err)?;
        let raw: Option<Vec<u8>> = stmt
            .query_row(params![index], |row| row.get(0))
            .optional()
            .map_err(db_err)?;
        raw.map(|b| parse_block_key(&b).map_err(StoreError::from))
            .transpose()
    }
}

// ---------------------------------------------------------------------------
// Atomic WriteTransaction & BulkIngestWriter
// ---------------------------------------------------------------------------

pub struct SqliteWriteTx<'a> {
    provider: &'a SqliteProvider,
    _writer_guard: MutexGuard<'a, ()>,
    staged_blocks: Vec<(TreeHash, Bytes, Vec<TreeHash>)>,
    staged_manifests: BTreeMap<String, Option<PublishedManifest>>,
    cleared_ordered: BTreeSet<String>,
    staged_ordered: Vec<(Vec<u8>, Option<Bytes>)>,
    staged_ordered_roots: BTreeMap<String, Option<TreeHash>>,
    base_manifests: BTreeMap<String, PublishedManifest>,
}

impl OrderedWriter for SqliteWriteTx<'_> {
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

impl WriteTransaction for SqliteWriteTx<'_> {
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
            .map_err(|_| SqliteStoreError::Poisoned)?)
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
                    .map_err(|_| SqliteStoreError::Poisoned)?;
                *guard = Arc::new(next);
            }
            SyncMode::Synced => {
                let mut conn = self
                    .provider
                    .shared
                    .writer_conn
                    .lock()
                    .map_err(|_| SqliteStoreError::Poisoned)?;
                flush_state_to_sqlite(&mut conn, &next)?;
                let mut guard = self
                    .provider
                    .shared
                    .buffered
                    .write()
                    .map_err(|_| SqliteStoreError::Poisoned)?;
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

pub struct SqliteBulkIngest<'a> {
    provider: &'a SqliteProvider,
    _writer_guard: MutexGuard<'a, ()>,
    blocks: Vec<(TreeHash, Bytes, Vec<TreeHash>)>,
}

impl BulkIngestWriter for SqliteBulkIngest<'_> {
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
            .map_err(|_| SqliteStoreError::Poisoned)?)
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
            let mut conn = self
                .provider
                .shared
                .writer_conn
                .lock()
                .map_err(|_| SqliteStoreError::Poisoned)?;
            flush_state_to_sqlite(&mut conn, &next)?;
            let mut guard = self
                .provider
                .shared
                .buffered
                .write()
                .map_err(|_| SqliteStoreError::Poisoned)?;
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
                .map_err(|_| SqliteStoreError::Poisoned)?;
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

impl StorageProvider for SqliteProvider {
    type Snapshot = SqliteSnapshot;
    type WriteTx<'a> = SqliteWriteTx<'a>;

    fn snapshot(&self) -> Result<Self::Snapshot, StoreError> {
        // Hold buffered read lock while opening SQLite WAL read transaction so both halves
        // observe the exact same commit boundary!
        let buffered = self
            .shared
            .buffered
            .read()
            .map_err(|_| SqliteStoreError::Poisoned)?;

        let read_conn = match self
            .shared
            .reader_pool
            .lock()
            .map_err(|_| SqliteStoreError::Poisoned)?
            .pop()
        {
            Some(c) => c,
            None => {
                let c = Connection::open_with_flags(
                    &self.shared.path,
                    OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
                )
                .map_err(db_err)?;
                c.busy_timeout(std::time::Duration::from_secs(5))
                    .map_err(db_err)?;
                c
            }
        };
        // Pin the WAL snapshot immediately with an active read transaction.
        read_conn.execute_batch("BEGIN DEFERRED;").map_err(db_err)?;
        let mut manifests = read_all_manifests(&read_conn)?;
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
            .map_err(|_| SqliteStoreError::Poisoned)?;
        holds.insert(id, manifests.clone());

        Ok(SqliteSnapshot {
            id,
            shared: Arc::clone(&self.shared),
            manifests,
            buffered: buffered_arc,
            read_conn: Mutex::new(Some(read_conn)),
        })
    }

    fn begin_write(&self) -> Result<Self::WriteTx<'_>, StoreError> {
        let writer_guard = self
            .shared
            .writer_lock
            .lock()
            .map_err(|_| SqliteStoreError::Poisoned)?;
        let conn = self
            .shared
            .writer_conn
            .lock()
            .map_err(|_| SqliteStoreError::Poisoned)?;
        let mut base_manifests = read_all_manifests(&conn)?;
        drop(conn);
        let buffered = self
            .shared
            .buffered
            .read()
            .map_err(|_| SqliteStoreError::Poisoned)?;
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

        Ok(SqliteWriteTx {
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
            .map_err(|_| SqliteStoreError::Poisoned)?;

        let mut conn = self
            .shared
            .writer_conn
            .lock()
            .map_err(|_| SqliteStoreError::Poisoned)?;
        let buf_arc = self
            .shared
            .buffered
            .read()
            .map_err(|_| SqliteStoreError::Poisoned)?
            .clone();

        let mut manifests = read_all_manifests(&conn)?;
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
        let mut edges = read_all_edges(&conn)?;
        for (h, ch) in buf_arc.edges.iter() {
            edges.insert(*h, ch.to_vec());
        }

        let holds = self
            .shared
            .active_snapshots
            .lock()
            .map_err(|_| SqliteStoreError::Poisoned)?;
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
            let raw: Option<Vec<u8>> = conn
                .query_row(
                    "SELECT v FROM blocks WHERE k = ?1",
                    params![&block_key(h)[..]],
                    |row| row.get(0),
                )
                .optional()
                .map_err(db_err)?;
            Ok(raw.map(Bytes::from))
        })?;

        let mut dead_disk: Vec<([u8; 33], u64)> = Vec::new();
        let mut blocks_retained = 0usize;
        {
            let mut stmt = conn
                .prepare("SELECT k, length(v) FROM blocks")
                .map_err(db_err)?;
            let rows = stmt
                .query_map([], |row| {
                    Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, i64>(1)?))
                })
                .map_err(db_err)?;
            for r in rows {
                let (k, len) = r.map_err(db_err)?;
                let h = parse_block_key(&k)?;
                if reachable.contains(&h) {
                    blocks_retained += 1;
                } else {
                    dead_disk.push((block_key(&h), len.max(0) as u64));
                }
            }
        }

        let mut blocks_reclaimed = dead_disk.len();
        let mut bytes_reclaimed: u64 = dead_disk.iter().map(|(_, l)| *l).sum();

        // Also prune dead buffered blocks if any.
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
            let tx = conn.transaction().map_err(db_err)?;
            {
                let mut del_b = tx
                    .prepare_cached("DELETE FROM blocks WHERE k = ?1")
                    .map_err(db_err)?;
                let mut del_e = tx
                    .prepare_cached("DELETE FROM edges WHERE k = ?1")
                    .map_err(db_err)?;
                for (k, _) in &dead_disk {
                    del_b.execute(params![&k[..]]).map_err(db_err)?;
                    del_e.execute(params![&k[..]]).map_err(db_err)?;
                }
            }
            tx.commit().map_err(db_err)?;
        }
        {
            let mut guard = self
                .shared
                .buffered
                .write()
                .map_err(|_| SqliteStoreError::Poisoned)?;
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
            let guard = snap
                .read_conn
                .lock()
                .map_err(|_| SqliteStoreError::Poisoned)?;
            let conn = guard.as_ref().ok_or(SqliteStoreError::Poisoned)?;
            let mut stmt = conn.prepare("SELECT k, v FROM blocks").map_err(db_err)?;
            let rows = stmt
                .query_map([], |row| {
                    Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, Vec<u8>>(1)?))
                })
                .map_err(db_err)?;
            for r in rows {
                let (k, v) = r.map_err(db_err)?;
                let h = parse_block_key(&k)?;
                verify_block_digest(h, &v)?;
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
            .map_err(|_| SqliteStoreError::Poisoned)?;
        self.flush_buffered_locked()
    }
}
