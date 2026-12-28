// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! `MmapProtectedSlab`: a [`BlockStore`] whose committed chunks live in `mmap` slabs the OS holds
//! read-only.
//!
//! # Sealing
//!
//! - A chunk of at least [`MmapProtectedSlab::large_chunk_threshold`] gets a dedicated
//!   page-aligned slab, sealed when it is committed.
//! - Smaller chunks pack, 8-byte aligned, into one active slab. They become readable without a
//!   copy only once that slab is sealed: when the next chunk does not fit, or on
//!   [`MmapProtectedSlab::flush`]. Until then [`MmapProtectedSlab::chunk`] refuses them with
//!   [`ProtectedSlabError::Pending`], and [`BlockStore::get`] copies them out of the active slab
//!   under the writer lock. A read never seals a slab.
//!
//! A reader therefore never sees a page that is still writable, and sealing never changes the
//! protection of a page a writer is filling.
//!
//! Every sealed slab is published through a fresh `PROT_READ` mapping of a read-only descriptor,
//! never through the mapping the writer filled. The kernel then refuses `mprotect(PROT_WRITE)` on
//! it, in this process as in any other, and a freshly sealed slab carries the same guarantee as one
//! mapped again by [`MmapProtectedSlab::open`].
//!
//! With [`SlabBacking::File`] a slab is filled through a shared mapping of `slabs/<slab_id>.bin`.
//! Sealing unmaps it, truncates the file to whole pages, makes it 0444, syncs it, and maps it again
//! from an `O_RDONLY` descriptor. With `SlabBacking::Memfd` (Linux) a slab is filled in a
//! `memfd` and persisted to `slabs/<slab_id>.bin`. The `memfd` is then sealed with
//! `F_SEAL_WRITE | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL` and mapped through an `O_RDONLY`
//! reopen of `/proc/self/fd/<fd>`, so no process can change the bytes behind the mapping. Mapping
//! through the `O_RDWR` descriptor would keep `VM_SHARED`, which kernels without the Linux 6.7
//! change "permit write-sealed memfd read-only shared mappings" refuse on a write-sealed `memfd`
//! with `EPERM`; a read-only descriptor maps on every kernel. `/proc` must be mounted; `open`
//! refuses `Memfd` backing when `memfd_create` or the `/proc` reopen fails.
//!
//! # Persistence
//!
//! Each sealed slab is `slabs/<slab_id>.bin` plus `slabs/<slab_id>.idx`, the index of the chunks
//! it holds (`hash -> (offset, len)`; the slab id is the file name). A slab is committed when its
//! `.idx` is renamed into place. [`MmapProtectedSlab::open`] maps every committed `.bin` `PROT_READ`
//! directly and removes slabs that never committed (a `.bin` without its `.idx`, or a leftover
//! `.idx.tmp`). It checks each index against its slab's length but does not hash the chunks again:
//! like [`crate::MemStore`], the store keeps the hash its caller gave on commit.
//!
//! Any other file in `slabs/` makes `open` fail with [`ProtectedSlabError::UnexpectedFile`],
//! including a `.DS_Store` that Finder writes into a folder it has shown, or a `._*` AppleDouble
//! file on a volume without extended attributes. Keep the store directory out of Finder.
//!
//! A small chunk is durable only once its slab is sealed; a large one is durable when `commit`
//! returns. If sealing a slab of small chunks fails, the chunks it held are lost: the store reports
//! [`ProtectedSlabError::ProtectFailed`] from then on for every write and for every read of those
//! chunks, while chunks sealed earlier stay readable. Dropping the store seals the active slab the
//! way `BufWriter` flushes on drop, ignoring errors; call [`MmapProtectedSlab::flush`] to see them.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufWriter, Read, Seek, SeekFrom, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};

use memmap2::{Mmap, MmapMut, MmapOptions};
use thiserror::Error;

use protoarc_rule::{AlgorithmId, TreeHash};

use crate::slab::{ALIGNMENT, FrozenLeaf, LeafRef, SlabError, SlabPin};
use crate::store::{BlockStore, StoreError};

const IDX_MAGIC: &[u8; 4] = b"PASI";
const IDX_VERSION: u32 = 1;
const IDX_HEADER_LEN: usize = 24;
const IDX_ENTRY_LEN: usize = 56;
const PASG_MAGIC: &[u8; 4] = b"PASG";
const PASG_VERSION_V1: u32 = 1;
const PASG_VERSION_V2: u32 = 2;
const PASG_V2_HEADER_LEN: usize = 24;
const PASG_V2_SLAB_ENTRY_LEN: usize = 24;
const PASG_V2_ENTRY_LEN: usize = 56;
const PASG_V2_MAX_PREFIX_BITS: u8 = 20;
const WAL_MAGIC: &[u8; 4] = b"PAWL";
const WAL_VERSION: u32 = 1;
/// Reserved `alg_id` byte in `active.wal` framing incremental provider metadata commits.
const WAL_META_TAG: u8 = 0xFE;
const GLOBAL_IDX_FILE: &str = "global.idx";
const GLOBAL_IDX_TMP_FILE: &str = "global.idx.tmp";
const ACTIVE_WAL_FILE: &str = "active.wal";
const DEFAULT_SMALL_SLAB_CAPACITY: usize = 1 << 20;
const MAX_SMALL_CHUNK_PACK_THRESHOLD: usize = 64 << 10;
/// Automatic merge threshold for the post-open `delta` overlay into the mmapped `PASG` v2 table.
const DELTA_MERGE_THRESHOLD: usize = 65_536;

/// Compute the byte length at or above which a chunk receives a dedicated page-aligned slab rather
/// than packing into the active small-chunk slab.
#[inline]
pub(crate) fn compute_large_chunk_threshold(small_capacity: usize, page_size: usize) -> usize {
    (small_capacity / 4)
        .min(MAX_SMALL_CHUNK_PACK_THRESHOLD)
        .max(page_size)
}

/// Errors from opening, writing, or reading a [`MmapProtectedSlab`].
#[non_exhaustive]
#[derive(Debug, Error)]
pub enum ProtectedSlabError {
    #[error("protected slab I/O error at {path}: {source}")]
    Io { path: PathBuf, source: io::Error },
    #[error("{op} failed: {source}")]
    Os { op: &'static str, source: io::Error },
    #[error("protected slab directory {0} is already open in another MmapProtectedSlab")]
    Locked(PathBuf),
    #[error("corrupt slab {path}: {reason}")]
    Corrupt { path: PathBuf, reason: String },
    #[error("unexpected file {0} in the slab directory")]
    UnexpectedFile(PathBuf),
    #[error("chunk {hash:?} is stored with two lengths, {first} and {second}")]
    LengthConflict {
        hash: TreeHash,
        first: usize,
        second: usize,
    },
    #[error("small slab capacity {capacity} is below the page size {page_size}")]
    SmallSlabCapacity { capacity: usize, page_size: usize },
    #[error("a MmapProtectedSlab lock was poisoned by a panicking thread")]
    Poisoned,
    #[error("chunk {0:?} is committed but its slab is not protected yet; flush to read it")]
    Pending(TreeHash),
    #[error(
        "protecting a slab failed earlier ({0}); the store refuses writes and the chunks that \
         slab held are lost"
    )]
    ProtectFailed(String),
    #[error(transparent)]
    Slab(#[from] SlabError),
}

fn io_at(path: &Path) -> impl FnOnce(io::Error) -> ProtectedSlabError + '_ {
    move |source| ProtectedSlabError::Io {
        path: path.to_path_buf(),
        source,
    }
}

#[cfg(target_os = "linux")]
fn os(op: &'static str) -> ProtectedSlabError {
    ProtectedSlabError::Os {
        op,
        source: io::Error::last_os_error(),
    }
}

/// Where a slab is filled before it is sealed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SlabBacking {
    /// A shared mapping of the slab file, sealed with `mprotect(PROT_READ)`.
    File,
    /// A `memfd` sealed with `F_SEAL_WRITE` and mapped `PROT_READ`, persisted to the slab file.
    #[cfg(target_os = "linux")]
    Memfd,
}

impl Default for SlabBacking {
    /// Page-cache-backed `File` on all platforms so sealed `0444` slabs remain evictable by the OS
    /// rather than pinning anonymous `shmem` RAM; opt into `SlabBacking::Memfd` explicitly on
    /// Linux when `F_SEAL_WRITE` memfd isolation is required.
    fn default() -> Self {
        Self::File
    }
}

/// Options for [`MmapProtectedSlab::open_with`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MmapProtectedSlabOptions {
    /// Bytes reserved for each slab that packs small chunks, rounded up to the page size.
    pub small_slab_capacity: usize,
    /// How slabs are filled and sealed. Choosing `Memfd` where `memfd_create` fails is an error.
    pub backing: SlabBacking,
}

impl Default for MmapProtectedSlabOptions {
    fn default() -> Self {
        Self {
            small_slab_capacity: DEFAULT_SMALL_SLAB_CAPACITY,
            backing: SlabBacking::default(),
        }
    }
}

/// Where a sealed chunk lives.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChunkLocation {
    pub slab_id: u64,
    pub offset: usize,
    pub len: usize,
}

/// Summary reported by [`MmapProtectedSlab::compact_slabs`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SlabCompactionReport {
    /// Number of victim slabs retired in this compaction pass.
    pub slabs_retired: usize,
    /// Number of fresh compacted target slabs sealed in this pass.
    pub slabs_created: usize,
    /// Number of retired slabs physically unlinked immediately (zero active `ReadGuard`s).
    pub slabs_unlinked: usize,
    /// Number of retired slabs deferred because at least one `FrozenLeaf` / `ReadGuard` is still live.
    pub slabs_deferred: usize,
    /// Number of live chunks copied into compacted slabs.
    pub chunks_copied: usize,
    /// Number of dead chunks removed from the index.
    pub chunks_reclaimed: usize,
}

#[derive(Clone)]
struct Located {
    slab: Arc<SlabPin>,
    slab_id: u64,
    offset: usize,
    len: usize,
}

impl Located {
    #[inline]
    fn leaf(&self, hash: TreeHash) -> Result<FrozenLeaf, SlabError> {
        self.slab.leaf(LeafRef {
            offset: self.offset,
            len: self.len,
            tree_hash: hash,
        })
    }
}

struct SlabMeta {
    slab: Arc<SlabPin>,
    data_len: usize,
    entry_count: usize,
}

#[inline]
fn choose_prefix_bits(entry_count: usize) -> u8 {
    if entry_count < 64 {
        return 0;
    }
    ((entry_count / 32).max(1).ilog2() as u8).clamp(1, PASG_V2_MAX_PREFIX_BITS)
}

#[inline]
fn hash_prefix(hash: &[u8; 32], prefix_bits: u8) -> usize {
    if prefix_bits == 0 {
        return 0;
    }
    let top32 = u32::from_be_bytes([hash[0], hash[1], hash[2], hash[3]]);
    (top32 >> (32 - prefix_bits)) as usize
}

/// Zero-heap `PROT_READ` mmapped `PASG` v2 (`global.idx`) lookup table.
///
/// Entries are stored sorted by `(hash_bytes, alg_id)` and indexed by a small adaptive prefix
/// directory so each lookup binary-searches a single ~32–64 entry bucket (~1 OS page) directly in
/// OS page-cache memory with zero heap allocations.
struct PasgIndex {
    mmap: Mmap,
    /// `slab_slot -> (slab_id, Arc<SlabPin>)` aligned to the header's monotonic slab stamp table.
    slabs: Vec<(u64, Arc<SlabPin>)>,
    prefix_bits: u8,
    prefix_table_offset: usize,
    entries_offset: usize,
    entry_count: usize,
}

impl PasgIndex {
    #[inline]
    fn entry_slice(&self, idx: usize) -> &[u8] {
        let start = self.entries_offset + idx * PASG_V2_ENTRY_LEN;
        &self.mmap[start..start + PASG_V2_ENTRY_LEN]
    }

    #[inline]
    fn prefix_offset(&self, bucket: usize) -> usize {
        let at = self.prefix_table_offset + bucket * 4;
        u32::from_le_bytes(self.mmap[at..at + 4].try_into().expect("4B")) as usize
    }

    fn find_index(&self, hash: &TreeHash) -> Option<usize> {
        if self.entry_count == 0 {
            return None;
        }
        let target_bytes = hash.as_bytes();
        let target_alg = hash.algorithm_id().as_u8();
        let bucket = hash_prefix(target_bytes, self.prefix_bits);
        let mut lo = self.prefix_offset(bucket);
        let mut hi = self.prefix_offset(bucket + 1);
        if lo > hi || hi > self.entry_count {
            return None;
        }
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let e = self.entry_slice(mid);
            let ord = e[..32]
                .cmp(target_bytes.as_slice())
                .then_with(|| e[32].cmp(&target_alg));
            match ord {
                std::cmp::Ordering::Less => lo = mid + 1,
                std::cmp::Ordering::Greater => hi = mid,
                std::cmp::Ordering::Equal => return Some(mid),
            }
        }
        None
    }

    fn decode_entry_at(&self, idx: usize) -> Option<(TreeHash, u64, usize, usize)> {
        let e = self.entry_slice(idx);
        let bytes: [u8; 32] = e[..32].try_into().expect("32B");
        let alg = AlgorithmId::from_u8(e[32]).ok()?;
        let slab_slot = u32::from_le_bytes(e[36..40].try_into().expect("4B")) as usize;
        let offset = usize::try_from(u64::from_le_bytes(e[40..48].try_into().expect("8B"))).ok()?;
        let len = usize::try_from(u64::from_le_bytes(e[48..56].try_into().expect("8B"))).ok()?;
        let &(slab_id, _) = self.slabs.get(slab_slot)?;
        Some((
            TreeHash::with_algorithm_id(alg, bytes),
            slab_id,
            offset,
            len,
        ))
    }

    fn lookup(&self, hash: &TreeHash) -> Option<Located> {
        let idx = self.find_index(hash)?;
        let e = self.entry_slice(idx);
        let slab_slot = u32::from_le_bytes(e[36..40].try_into().expect("4B")) as usize;
        let offset = usize::try_from(u64::from_le_bytes(e[40..48].try_into().expect("8B"))).ok()?;
        let len = usize::try_from(u64::from_le_bytes(e[48..56].try_into().expect("8B"))).ok()?;
        let (slab_id, slab) = self.slabs.get(slab_slot)?;
        Some(Located {
            slab: Arc::clone(slab),
            slab_id: *slab_id,
            offset,
            len,
        })
    }

    fn location(&self, hash: &TreeHash) -> Option<ChunkLocation> {
        let idx = self.find_index(hash)?;
        let e = self.entry_slice(idx);
        let slab_slot = u32::from_le_bytes(e[36..40].try_into().expect("4B")) as usize;
        let offset = usize::try_from(u64::from_le_bytes(e[40..48].try_into().expect("8B"))).ok()?;
        let len = usize::try_from(u64::from_le_bytes(e[48..56].try_into().expect("8B"))).ok()?;
        let &(slab_id, _) = self.slabs.get(slab_slot)?;
        Some(ChunkLocation {
            slab_id,
            offset,
            len,
        })
    }

    fn contains(&self, hash: &TreeHash) -> bool {
        self.find_index(hash).is_some()
    }

    fn matches_slabs(&self, slabs_meta: &BTreeMap<u64, SlabMeta>) -> bool {
        self.slabs.len() == slabs_meta.len()
            && self
                .slabs
                .iter()
                .zip(slabs_meta.keys())
                .all(|((a, _), b)| a == b)
    }
}

/// Sealed chunk index: immutable `PROT_READ` mmapped `PASG` v2 base plus a small in-memory delta
/// overlay for chunks committed after `open_with` (merged back into `PASG` v2 on checkpoint,
/// compaction, or when `delta` exceeds `DELTA_MERGE_THRESHOLD`).
struct IndexState {
    pasg: Option<Arc<PasgIndex>>,
    delta: HashMap<TreeHash, Located>,
    removed: HashSet<TreeHash>,
    /// MVCC `born_seq` overrides (> 0) for chunks committed or reborn during this session.
    born_seq_overrides: HashMap<TreeHash, u64>,
    /// Exact count of distinct live sealed chunks across `pasg + delta - removed`.
    sealed_count: usize,
}

impl IndexState {
    fn from_pasg(pasg: Arc<PasgIndex>) -> Self {
        let sealed_count = pasg.entry_count;
        Self {
            pasg: Some(pasg),
            delta: HashMap::new(),
            removed: HashSet::new(),
            born_seq_overrides: HashMap::new(),
            sealed_count,
        }
    }

    fn from_delta(delta: HashMap<TreeHash, Located>) -> Self {
        let sealed_count = delta.len();
        Self {
            pasg: None,
            delta,
            removed: HashSet::new(),
            born_seq_overrides: HashMap::new(),
            sealed_count,
        }
    }

    #[inline]
    fn len(&self) -> usize {
        self.sealed_count
    }

    fn contains(&self, hash: &TreeHash) -> bool {
        if self.delta.contains_key(hash) {
            return true;
        }
        if !self.removed.is_empty() && self.removed.contains(hash) {
            return false;
        }
        self.pasg.as_ref().is_some_and(|p| p.contains(hash))
    }

    fn get(&self, hash: &TreeHash) -> Option<Located> {
        if let Some(loc) = self.delta.get(hash) {
            return Some(loc.clone());
        }
        if !self.removed.is_empty() && self.removed.contains(hash) {
            return None;
        }
        self.pasg.as_ref().and_then(|p| p.lookup(hash))
    }

    fn location(&self, hash: &TreeHash) -> Option<ChunkLocation> {
        if let Some(loc) = self.delta.get(hash) {
            return Some(ChunkLocation {
                slab_id: loc.slab_id,
                offset: loc.offset,
                len: loc.len,
            });
        }
        if !self.removed.is_empty() && self.removed.contains(hash) {
            return None;
        }
        self.pasg.as_ref().and_then(|p| p.location(hash))
    }

    #[inline]
    fn born_seq(&self, hash: &TreeHash) -> u64 {
        self.born_seq_overrides.get(hash).copied().unwrap_or(0)
    }

    fn insert(&mut self, hash: TreeHash, loc: Located, born_seq: u64, overwrite: bool) {
        let was_removed = !self.removed.is_empty() && self.removed.remove(&hash);
        let in_pasg = !was_removed && self.pasg.as_ref().is_some_and(|p| p.contains(&hash));
        let in_delta = self.delta.contains_key(&hash);
        let already_present = in_delta || in_pasg;
        if !already_present {
            self.sealed_count += 1;
        }
        if overwrite || !already_present {
            self.delta.insert(hash, loc);
            if born_seq > 0 {
                self.born_seq_overrides.insert(hash, born_seq);
            } else if overwrite {
                self.born_seq_overrides.remove(&hash);
            }
        }
    }

    fn remove_if_slab(&mut self, hash: &TreeHash, victim_id: u64) -> bool {
        if let Some(loc) = self.delta.get(hash) {
            if loc.slab_id != victim_id {
                return false;
            }
            self.delta.remove(hash);
            if self.pasg.as_ref().is_some_and(|p| p.contains(hash)) {
                self.removed.insert(*hash);
            }
            self.born_seq_overrides.remove(hash);
            self.sealed_count -= 1;
            return true;
        }
        if !self.removed.contains(hash)
            && let Some(pasg) = &self.pasg
            && let Some(loc) = pasg.location(hash)
            && loc.slab_id == victim_id
        {
            self.removed.insert(*hash);
            self.born_seq_overrides.remove(hash);
            self.sealed_count -= 1;
            return true;
        }
        false
    }
}

/// The slab being filled. Nothing in it is readable until it is sealed.
struct Active {
    id: u64,
    map: MmapMut,
    /// The slab file for `File` backing, the `memfd` for `Memfd` backing.
    fd: File,
    cursor: usize,
    entries: Vec<(TreeHash, usize, usize)>,
    /// Number of leading entries in `entries` already synced to `active.wal`.
    wal_synced_count: usize,
    /// `hash -> (offset, len, born_seq)` of the chunks written so far.
    pending: HashMap<TreeHash, (usize, usize, u64)>,
}

impl Active {
    fn fits(&self, len: usize) -> bool {
        self.cursor.next_multiple_of(ALIGNMENT) + len <= self.map.len()
    }

    fn write(&mut self, hash: TreeHash, bytes: &[u8], born_seq: u64) {
        let offset = self.cursor.next_multiple_of(ALIGNMENT);
        self.map[offset..offset + bytes.len()].copy_from_slice(bytes);
        self.cursor = offset + bytes.len();
        self.pending.insert(hash, (offset, bytes.len(), born_seq));
        self.entries.push((hash, offset, bytes.len()));
    }
}

/// A slab of small chunks that could not be sealed.
struct SealFailure {
    reason: String,
    lost: HashSet<TreeHash>,
}

struct Writer {
    next_id: u64,
    active: Option<Active>,
    failed: Option<SealFailure>,
    /// Cached append handle for `active.wal` so synced commits avoid per-commit open/stat.
    wal_file: Option<File>,
    /// Whether `active.wal` holds uncheckpointed provider metadata frames (forbids auto-unlinking
    /// `active.wal` during `seal_small` until the provider checkpoints `manifests.bin`).
    wal_has_meta: bool,
    /// Provider metadata frames recovered from `active.wal` during `open_with`.
    replayed_meta_frames: Vec<Vec<u8>>,
}

impl Writer {
    fn refuse_writes(&self) -> Result<(), ProtectedSlabError> {
        match &self.failed {
            Some(f) => Err(ProtectedSlabError::ProtectFailed(f.reason.clone())),
            None => Ok(()),
        }
    }

    fn refuse_lost(&self, hash: &TreeHash) -> Result<(), ProtectedSlabError> {
        match &self.failed {
            Some(f) if f.lost.contains(hash) => {
                Err(ProtectedSlabError::ProtectFailed(f.reason.clone()))
            }
            _ => Ok(()),
        }
    }
}

/// A content-addressed [`BlockStore`] of chunks in `PROT_READ` slabs, read without copying.
///
/// [`MmapProtectedSlab::chunk`] returns a [`FrozenLeaf`] borrowing the sealed mapping, and
/// [`BlockStore::get`] returns a zero-copy [`bytes::Bytes`] backed directly by that [`FrozenLeaf`]
/// via `Bytes::from_owner`.
///
/// Writes are serialised on one writer lock. A read of a sealed chunk takes only the index read
/// lock. It never waits for a write in progress, only for the short index write lock a seal takes
/// to publish a slab's chunks (`std` `RwLock` lets a waiting writer go first).
pub struct MmapProtectedSlab {
    dir: PathBuf,
    slabs: PathBuf,
    page_size: usize,
    small_capacity: usize,
    backing: SlabBacking,
    index: RwLock<IndexState>,
    slabs_meta: RwLock<BTreeMap<u64, SlabMeta>>,
    retired_slabs: Mutex<Vec<(u64, Arc<SlabPin>)>>,
    loaded_from_pasg: bool,
    writer: Mutex<Writer>,
    _lock: File,
}

impl std::fmt::Debug for MmapProtectedSlab {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MmapProtectedSlab")
            .field("slabs", &self.slabs)
            .field("page_size", &self.page_size)
            .field("small_capacity", &self.small_capacity)
            .field("backing", &self.backing)
            .finish_non_exhaustive()
    }
}

/// The OS page size.
pub fn page_size() -> usize {
    // SAFETY: `sysconf` reads a process-wide constant and has no preconditions.
    let n = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    usize::try_from(n).expect("sysconf(_SC_PAGESIZE) returned a non-positive page size")
}

impl MmapProtectedSlab {
    /// Open (or create) the store in `dir` with default options.
    pub fn open(dir: impl AsRef<Path>) -> Result<Self, ProtectedSlabError> {
        Self::open_with(dir, MmapProtectedSlabOptions::default())
    }

    /// Open (or create) the store in `dir`, mapping every committed slab `PROT_READ`.
    pub fn open_with(
        dir: impl AsRef<Path>,
        options: MmapProtectedSlabOptions,
    ) -> Result<Self, ProtectedSlabError> {
        let dir = dir.as_ref();
        let page_size = page_size();
        if options.small_slab_capacity < page_size {
            return Err(ProtectedSlabError::SmallSlabCapacity {
                capacity: options.small_slab_capacity,
                page_size,
            });
        }
        let small_capacity = options.small_slab_capacity.next_multiple_of(page_size);
        let slabs = dir.join("slabs");
        fs::create_dir_all(&slabs).map_err(io_at(&slabs))?;

        let lock_path = dir.join("lock");
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&lock_path)
            .map_err(io_at(&lock_path))?;
        // SAFETY: `lock` is an open descriptor owned for the duration of the call.
        if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::WouldBlock {
                return Err(ProtectedSlabError::Locked(dir.to_path_buf()));
            }
            return Err(ProtectedSlabError::Io {
                path: lock_path,
                source: err,
            });
        }

        // Memfd backing needs memfd_create and the /proc reopen that seal() maps through; refuse
        // it here, at open, rather than at the first seal.
        #[cfg(target_os = "linux")]
        if options.backing == SlabBacking::Memfd {
            drop(memfd_read_only(&memfd()?)?);
        }

        let (index, slabs_meta, next_id, loaded_from_pasg) = load(dir, &slabs)?;
        let store = Self {
            dir: dir.to_path_buf(),
            slabs,
            page_size,
            small_capacity,
            backing: options.backing,
            index: RwLock::new(index),
            slabs_meta: RwLock::new(slabs_meta),
            retired_slabs: Mutex::new(Vec::new()),
            loaded_from_pasg,
            writer: Mutex::new(Writer {
                next_id,
                active: None,
                failed: None,
                wal_file: None,
                wal_has_meta: false,
                replayed_meta_frames: Vec::new(),
            }),
            _lock: lock,
        };
        store.replay_wal()?;
        Ok(store)
    }

    /// Whether [`Self::open_with`] fast-loaded the slab index from `PASG` (`global.idx`).
    pub fn loaded_from_global_index(&self) -> bool {
        self.loaded_from_pasg
    }

    /// Number of currently live sealed slabs.
    pub fn slab_count(&self) -> usize {
        self.slabs_meta.read().map(|m| m.len()).unwrap_or(0)
    }

    /// Number of retired slabs waiting on active [`FrozenLeaf`] (`ReadGuard`) handles before
    /// physical unlinking.
    pub fn retired_slab_count(&self) -> usize {
        self.retired_slabs.lock().map(|r| r.len()).unwrap_or(0)
    }

    /// Number of entries currently resident in the post-open heap delta overlay (0 immediately
    /// after a clean `PASG` v2 cold reopen).
    pub fn delta_index_len(&self) -> usize {
        self.index.read().map(|i| i.delta.len()).unwrap_or(0)
    }

    /// Number of entries indexed by the immutable `PROT_READ` mmapped `PASG` v2 table.
    pub fn mmapped_index_len(&self) -> usize {
        self.index
            .read()
            .map(|i| i.pasg.as_ref().map_or(0, |p| p.entry_count))
            .unwrap_or(0)
    }

    /// The OS page size slabs are aligned to.
    pub fn page_size(&self) -> usize {
        self.page_size
    }

    /// Minimum chunk byte length that receives a dedicated page-aligned slab rather than packing
    /// into the active small-chunk slab (`min(small_slab_capacity / 4, 64 KiB).max(page_size)`).
    pub fn large_chunk_threshold(&self) -> usize {
        compute_large_chunk_threshold(self.small_capacity, self.page_size)
    }

    pub fn backing(&self) -> SlabBacking {
        self.backing
    }

    /// Number of sealed chunks. Chunks still in the active slab are not counted, though
    /// [`BlockStore::contains`] reports them.
    pub fn len(&self) -> Result<usize, ProtectedSlabError> {
        Ok(self.index_read()?.len())
    }

    pub fn is_empty(&self) -> Result<bool, ProtectedSlabError> {
        Ok(self.len()? == 0)
    }

    /// Commit `bytes` under `hash`. A chunk of at least [`Self::large_chunk_threshold`] is sealed
    /// before this returns; a smaller one is sealed with its slab.
    pub fn commit(&self, hash: TreeHash, bytes: &[u8]) -> Result<(), ProtectedSlabError> {
        self.commit_at_seq(hash, bytes, 0)
    }

    /// Commit `bytes` under `hash`, tagging a newly stored entry with `born_seq` for MVCC snapshot
    /// visibility without duplicating the full key set in the provider.
    pub(crate) fn commit_at_seq(
        &self,
        hash: TreeHash,
        bytes: &[u8],
        born_seq: u64,
    ) -> Result<(), ProtectedSlabError> {
        if self.index_read()?.contains(&hash) {
            return Ok(());
        }
        let mut w = self
            .writer
            .lock()
            .map_err(|_| ProtectedSlabError::Poisoned)?;
        w.refuse_writes()?;
        if self.index_read()?.contains(&hash)
            || w.active
                .as_ref()
                .is_some_and(|a| a.pending.contains_key(&hash))
        {
            return Ok(());
        }
        let large_chunk_threshold = self.large_chunk_threshold();
        if bytes.len() >= large_chunk_threshold {
            let id = take_id(&mut w);
            let mut slab = self.new_slab(id, bytes.len().next_multiple_of(self.page_size))?;
            slab.write(hash, bytes, born_seq);
            return self.seal_inner(slab, false, false);
        }
        if !w.active.as_ref().is_some_and(|a| a.fits(bytes.len())) {
            if let Some(full) = w.active.take() {
                self.seal_small(&mut w, full)?;
            }
            let id = take_id(&mut w);
            w.active = Some(self.new_slab(id, self.small_capacity)?);
        }
        w.active
            .as_mut()
            .expect("active slab was just ensured")
            .write(hash, bytes, born_seq);
        Ok(())
    }

    /// Returns whether `hash` exists in this store with `born_seq <= max_seq`.
    pub(crate) fn contains_at_seq(
        &self,
        hash: &TreeHash,
        max_seq: u64,
    ) -> Result<bool, ProtectedSlabError> {
        {
            let idx = self.index_read()?;
            if idx.contains(hash) {
                return Ok(idx.born_seq(hash) <= max_seq);
            }
        }
        let w = self
            .writer
            .lock()
            .map_err(|_| ProtectedSlabError::Poisoned)?;
        {
            let idx = self.index_read()?;
            if idx.contains(hash) {
                return Ok(idx.born_seq(hash) <= max_seq);
            }
        }
        w.refuse_lost(hash)?;
        Ok(w.active
            .as_ref()
            .and_then(|a| a.pending.get(hash))
            .is_some_and(|&(_, _, born_seq)| born_seq <= max_seq))
    }

    /// Update `born_seq` for a previously reclaimed hash that is being re-inserted.
    pub(crate) fn mark_reclaimed_reborn(
        &self,
        hash: TreeHash,
        born_seq: u64,
    ) -> Result<(), ProtectedSlabError> {
        {
            let mut idx = self
                .index
                .write()
                .map_err(|_| ProtectedSlabError::Poisoned)?;
            if idx.contains(&hash) {
                if born_seq > 0 {
                    idx.born_seq_overrides.insert(hash, born_seq);
                } else {
                    idx.born_seq_overrides.remove(&hash);
                }
                return Ok(());
            }
        }
        let mut w = self
            .writer
            .lock()
            .map_err(|_| ProtectedSlabError::Poisoned)?;
        if let Some(active) = w.active.as_mut()
            && let Some(entry) = active.pending.get_mut(&hash)
        {
            entry.2 = born_seq;
        }
        Ok(())
    }

    /// Return and drain provider metadata WAL frames recovered on open.
    pub(crate) fn take_replayed_meta_frames(&self) -> Result<Vec<Vec<u8>>, ProtectedSlabError> {
        let mut w = self
            .writer
            .lock()
            .map_err(|_| ProtectedSlabError::Poisoned)?;
        Ok(std::mem::take(&mut w.replayed_meta_frames))
    }

    /// Remove `active.wal` and drop the cached WAL file handle strictly AFTER the provider has
    /// durably checkpointed `manifests.bin` and flushed the active slab.
    pub(crate) fn clear_wal_after_checkpoint(&self) -> Result<(), ProtectedSlabError> {
        let mut w = self
            .writer
            .lock()
            .map_err(|_| ProtectedSlabError::Poisoned)?;
        w.wal_file = None;
        w.wal_has_meta = false;
        remove_wal_if_exists(&self.dir)
    }

    /// Seal the active slab, making every committed chunk readable and durable.
    pub fn flush(&self) -> Result<(), ProtectedSlabError> {
        let mut w = self
            .writer
            .lock()
            .map_err(|_| ProtectedSlabError::Poisoned)?;
        w.refuse_writes()?;
        match w.active.take() {
            Some(active) => self.seal_small(&mut w, active),
            None => Ok(()),
        }
    }

    fn ensure_wal_file<'a>(&self, w: &'a mut Writer) -> Result<&'a mut File, ProtectedSlabError> {
        if w.wal_file.is_none() {
            let wal_path = self.dir.join(ACTIVE_WAL_FILE);
            let need_header =
                !wal_path.exists() || fs::metadata(&wal_path).map(|m| m.len()).unwrap_or(0) == 0;
            let mut file = OpenOptions::new()
                .create(true)
                .append(true)
                .open(&wal_path)
                .map_err(io_at(&wal_path))?;
            if need_header {
                let mut hdr = [0u8; 8];
                hdr[..4].copy_from_slice(WAL_MAGIC);
                hdr[4..8].copy_from_slice(&WAL_VERSION.to_le_bytes());
                file.write_all(&hdr).map_err(io_at(&wal_path))?;
            }
            w.wal_file = Some(file);
        }
        Ok(w.wal_file.as_mut().expect("wal_file just opened"))
    }

    /// Persist all uncommitted small chunks in the active slab to `active.wal` and `sync_all`
    /// WITHOUT sealing a full slab. Returns the number of newly WAL-synced chunks.
    pub fn sync_active(&self) -> Result<usize, ProtectedSlabError> {
        let mut w = self
            .writer
            .lock()
            .map_err(|_| ProtectedSlabError::Poisoned)?;
        w.refuse_writes()?;
        let has_unsynced = w
            .active
            .as_ref()
            .is_some_and(|a| a.wal_synced_count < a.entries.len());
        if !has_unsynced {
            return Ok(0);
        }

        let mut buf = Vec::new();
        let synced;
        {
            let active = w.active.as_ref().expect("active checked above");
            synced = active.entries.len() - active.wal_synced_count;
            for &(hash, offset, len) in &active.entries[active.wal_synced_count..] {
                let payload = &active.map[offset..offset + len];
                encode_wal_record_into(&mut buf, hash, payload);
            }
        }
        let wal_path = self.dir.join(ACTIVE_WAL_FILE);
        let file = self.ensure_wal_file(&mut w)?;
        file.write_all(&buf).map_err(io_at(&wal_path))?;
        file.sync_all().map_err(io_at(&wal_path))?;
        if let Some(active) = w.active.as_mut() {
            active.wal_synced_count = active.entries.len();
        }
        Ok(synced)
    }

    /// Persist all uncommitted active-slab chunks AND one incremental provider metadata commit
    /// frame into `active.wal` in a single `write_all` + `sync_all` barrier.
    pub(crate) fn sync_active_with_meta(
        &self,
        meta_payload: &[u8],
    ) -> Result<usize, ProtectedSlabError> {
        let mut w = self
            .writer
            .lock()
            .map_err(|_| ProtectedSlabError::Poisoned)?;
        w.refuse_writes()?;

        let mut buf = Vec::with_capacity(meta_payload.len() + 64);
        let synced = if let Some(active) = w.active.as_ref() {
            let count = active.entries.len().saturating_sub(active.wal_synced_count);
            for &(hash, offset, len) in &active.entries[active.wal_synced_count..] {
                let payload = &active.map[offset..offset + len];
                encode_wal_record_into(&mut buf, hash, payload);
            }
            count
        } else {
            0
        };
        encode_wal_meta_record_into(&mut buf, meta_payload);

        let wal_path = self.dir.join(ACTIVE_WAL_FILE);
        let file = self.ensure_wal_file(&mut w)?;
        file.write_all(&buf).map_err(io_at(&wal_path))?;
        file.sync_all().map_err(io_at(&wal_path))?;
        w.wal_has_meta = true;
        if let Some(active) = w.active.as_mut() {
            active.wal_synced_count = active.entries.len();
        }
        Ok(synced)
    }

    /// Atomically write the `PASG` v2 (`global.idx`) fast-reopen index stamped with every live
    /// committed slab's `(slab_id, data_len, entry_count)` and swap the store's index onto the
    /// newly `PROT_READ`-mmapped table, clearing the in-memory `delta` overlay.
    pub fn write_global_index(&self) -> Result<(), ProtectedSlabError> {
        let _w = self
            .writer
            .lock()
            .map_err(|_| ProtectedSlabError::Poisoned)?;
        self.write_global_index_locked()
    }

    fn write_global_index_locked(&self) -> Result<(), ProtectedSlabError> {
        let new_pasg = {
            let idx = self.index_read()?;
            let meta = self
                .slabs_meta
                .read()
                .map_err(|_| ProtectedSlabError::Poisoned)?;
            if idx.delta.is_empty()
                && idx.removed.is_empty()
                && idx.pasg.as_ref().is_some_and(|p| p.matches_slabs(&meta))
            {
                return Ok(());
            }
            write_pasg_v2_streaming(&self.dir, &meta, &idx)?
        };
        let mut idx = self
            .index
            .write()
            .map_err(|_| ProtectedSlabError::Poisoned)?;
        idx.sealed_count = new_pasg.entry_count;
        idx.pasg = Some(new_pasg);
        idx.delta.clear();
        idx.delta.shrink_to_fit();
        idx.removed.clear();
        idx.removed.shrink_to_fit();
        Ok(())
    }

    /// Physically compact sealed slabs whose dead-chunk fraction (`dead / total`) is at least
    /// `min_dead_ratio`, copying surviving chunks in `live_set` into fresh strictly monotonic
    /// target slabs BEFORE retiring victim slabs, and deferring physical `unlink` until all
    /// active [`FrozenLeaf`] (`ReadGuard`) handles referencing each victim have dropped.
    pub fn compact_slabs(
        &self,
        live_set: &HashSet<TreeHash>,
        min_dead_ratio: f64,
    ) -> Result<SlabCompactionReport, ProtectedSlabError> {
        let mut w = self
            .writer
            .lock()
            .map_err(|_| ProtectedSlabError::Poisoned)?;
        w.refuse_writes()?;

        // Evict any dead chunks still sitting in an unsealed active slab before sealing/compacting.
        if let Some(active) = w.active.take() {
            let mut live_active = Vec::new();
            for &(h, offset, len) in &active.entries {
                if live_set.contains(&h) {
                    let born_seq = active.pending.get(&h).map(|&(_, _, seq)| seq).unwrap_or(0);
                    live_active.push((h, active.map[offset..offset + len].to_vec(), born_seq));
                }
            }
            drop(active);
            let clear_wal = !w.wal_has_meta;
            if clear_wal {
                w.wal_file = None;
                remove_wal_if_exists(&self.dir)?;
            }
            if !live_active.is_empty() {
                let id = take_id(&mut w);
                let total_bytes: usize = live_active
                    .iter()
                    .map(|(_, b, _)| b.len().next_multiple_of(ALIGNMENT))
                    .sum();
                let cap = total_bytes
                    .max(self.small_capacity)
                    .next_multiple_of(self.page_size);
                let mut slab = self.new_slab(id, cap)?;
                for (h, bytes, born_seq) in live_active {
                    slab.write(h, &bytes, born_seq);
                }
                self.seal_inner(slab, false, clear_wal)?;
            }
        }

        // Identify victim slabs exceeding `min_dead_ratio` by lazily reading per-slab `.idx`
        // files (no `Vec<TreeHash>` kept resident on `SlabMeta`).
        let candidate_slabs: Vec<(u64, usize)> = {
            let meta = self
                .slabs_meta
                .read()
                .map_err(|_| ProtectedSlabError::Poisoned)?;
            meta.iter().map(|(&id, sm)| (id, sm.entry_count)).collect()
        };
        let mut victims: Vec<(u64, Vec<TreeHash>, Vec<TreeHash>)> = Vec::new();
        for (slab_id, entry_count) in candidate_slabs {
            if entry_count == 0 {
                continue;
            }
            let hashes = read_slab_idx_hashes(&self.slabs, slab_id)?;
            if hashes.is_empty() {
                continue;
            }
            let mut live = Vec::new();
            let mut dead = Vec::new();
            for h in hashes {
                if live_set.contains(&h) {
                    live.push(h);
                } else {
                    dead.push(h);
                }
            }
            if dead.is_empty() {
                continue;
            }
            let ratio = (dead.len() as f64) / ((live.len() + dead.len()) as f64);
            if ratio >= min_dead_ratio {
                victims.push((slab_id, live, dead));
            }
        }

        let mut report = SlabCompactionReport::default();
        if victims.is_empty() {
            drop(w);
            report.slabs_unlinked = self.sweep_retired_slabs()?;
            report.slabs_deferred = self.retired_slab_count();
            return Ok(report);
        }

        for (victim_id, live_hashes, dead_hashes) in victims {
            // 1. Copy live chunks into a fresh monotonic target slab and seal+sync FIRST!
            let mut copied: Vec<(TreeHash, Vec<u8>, u64)> = Vec::with_capacity(live_hashes.len());
            {
                let idx = self.index_read()?;
                for &h in &live_hashes {
                    if let Some(loc) = idx.get(&h)
                        && loc.slab_id == victim_id
                    {
                        let leaf = loc.leaf(h)?;
                        copied.push((h, leaf.as_bytes().to_vec(), idx.born_seq(&h)));
                    }
                }
            }

            if !copied.is_empty() {
                let target_id = take_id(&mut w);
                let needed: usize = copied
                    .iter()
                    .map(|(_, b, _)| b.len().next_multiple_of(ALIGNMENT))
                    .sum::<usize>()
                    .max(self.page_size);
                let cap = needed.next_multiple_of(self.page_size);
                let mut target = self.new_slab(target_id, cap)?;
                for (h, bytes, born_seq) in &copied {
                    target.write(*h, bytes, *born_seq);
                }
                self.seal_overwrite(target)?;
                report.slabs_created += 1;
                report.chunks_copied += copied.len();
            }

            // 2. Closed-index removal of dead chunks from `victim_id` and retire `victim_id`.
            {
                let mut idx = self
                    .index
                    .write()
                    .map_err(|_| ProtectedSlabError::Poisoned)?;
                for &h in &dead_hashes {
                    if idx.remove_if_slab(&h, victim_id) {
                        report.chunks_reclaimed += 1;
                    }
                }
            }
            let retired_pin = {
                let mut meta = self
                    .slabs_meta
                    .write()
                    .map_err(|_| ProtectedSlabError::Poisoned)?;
                meta.remove(&victim_id).map(|sm| sm.slab)
            };
            if let Some(pin) = retired_pin {
                let mut retired = self
                    .retired_slabs
                    .lock()
                    .map_err(|_| ProtectedSlabError::Poisoned)?;
                retired.push((victim_id, pin));
                report.slabs_retired += 1;
            }
        }

        // Rebuild and swap `PASG` v2 BEFORE sweeping retired slabs so the previous `PasgIndex`
        // drops its `Arc<SlabPin>` references to retired victims (leaving only external
        // `FrozenLeaf` / `ReadGuard` holders to defer physical unlink).
        self.write_global_index_locked()?;
        drop(w);
        report.slabs_unlinked = self.sweep_retired_slabs()?;
        report.slabs_deferred = self.retired_slab_count();
        Ok(report)
    }

    /// Physically unlink any retired slabs whose `Arc<SlabPin>` has no remaining external
    /// [`FrozenLeaf`] (`ReadGuard`) holders (`strong_count == 1`). Unmaps first, then removes
    /// `<id>.idx` BEFORE `<id>.bin` for crash-safe atomic cleanup.
    pub fn sweep_retired_slabs(&self) -> Result<usize, ProtectedSlabError> {
        let mut retired = self
            .retired_slabs
            .lock()
            .map_err(|_| ProtectedSlabError::Poisoned)?;
        let mut unlinked = 0usize;
        let mut still_pinned = Vec::new();
        for (id, pin) in retired.drain(..) {
            if Arc::strong_count(&pin) == 1 {
                // Unmap cleanly BEFORE removing files!
                drop(pin);
                let idx_path = self.slabs.join(format!("{id:016x}.idx"));
                let bin_path = self.bin_path(id);
                if idx_path.exists() {
                    fs::remove_file(&idx_path).map_err(io_at(&idx_path))?;
                }
                if bin_path.exists() {
                    let _ = fs::set_permissions(&bin_path, fs::Permissions::from_mode(0o644));
                    fs::remove_file(&bin_path).map_err(io_at(&bin_path))?;
                }
                unlinked += 1;
            } else {
                still_pinned.push((id, pin));
            }
        }
        *retired = still_pinned;
        if unlinked > 0 {
            let _ = File::open(&self.slabs).and_then(|d| d.sync_all());
        }
        Ok(unlinked)
    }

    fn replay_wal(&self) -> Result<(), ProtectedSlabError> {
        let wal_path = self.dir.join(ACTIVE_WAL_FILE);
        if !wal_path.exists() {
            return Ok(());
        }
        let raw = fs::read(&wal_path).map_err(io_at(&wal_path))?;
        let (records, meta_frames) = decode_wal_records_ex(&raw);
        let has_meta = !meta_frames.is_empty();
        // Hold `wal_has_meta = true` throughout replay so an intermediate slab seal cannot unlink
        // `active.wal` before replay finishes or before the provider checkpoints replayed metadata.
        {
            let mut w = self
                .writer
                .lock()
                .map_err(|_| ProtectedSlabError::Poisoned)?;
            w.wal_has_meta = true;
        }
        for (hash, payload) in records {
            if !self.index_read()?.contains(&hash) {
                self.commit(hash, &payload)?;
            }
        }
        let mut w = self
            .writer
            .lock()
            .map_err(|_| ProtectedSlabError::Poisoned)?;
        if let Some(active) = w.active.as_mut() {
            active.wal_synced_count = active.entries.len();
        }
        w.wal_has_meta = has_meta;
        w.replayed_meta_frames = meta_frames;
        Ok(())
    }

    /// Borrow the sealed chunk stored under `hash` without copying it.
    ///
    /// A chunk still in the active slab is refused with [`ProtectedSlabError::Pending`]: it has no
    /// read-only page to borrow until its slab is sealed. [`BlockStore::get`] copies it instead.
    pub fn chunk(&self, hash: &TreeHash) -> Result<Option<FrozenLeaf>, ProtectedSlabError> {
        if let Some(found) = self.index_read()?.get(hash) {
            return Ok(Some(found.leaf(*hash)?));
        }
        let w = self
            .writer
            .lock()
            .map_err(|_| ProtectedSlabError::Poisoned)?;
        if let Some(found) = self.index_read()?.get(hash) {
            return Ok(Some(found.leaf(*hash)?));
        }
        w.refuse_lost(hash)?;
        if w.active
            .as_ref()
            .is_some_and(|a| a.pending.contains_key(hash))
        {
            return Err(ProtectedSlabError::Pending(*hash));
        }
        Ok(None)
    }

    /// Return the chunk under `hash` as [`bytes::Bytes`]: zero-copy via `Bytes::from_owner` from a
    /// sealed mmap slab (`FrozenLeaf`), or copied from the unsealed active slab while still pending.
    fn get_chunk_bytes(&self, hash: &TreeHash) -> Result<Option<bytes::Bytes>, ProtectedSlabError> {
        let from_sealed = |found: Located| -> Result<bytes::Bytes, ProtectedSlabError> {
            Ok(bytes::Bytes::from_owner(found.leaf(*hash)?))
        };
        if let Some(found) = self.index_read()?.get(hash) {
            return from_sealed(found).map(Some);
        }
        let w = self
            .writer
            .lock()
            .map_err(|_| ProtectedSlabError::Poisoned)?;
        if let Some(found) = self.index_read()?.get(hash) {
            return from_sealed(found).map(Some);
        }
        w.refuse_lost(hash)?;
        // The active slab's pages are written only under the writer lock held here, and are
        // published to no reader, so reading them now races nothing.
        Ok(w.active.as_ref().and_then(|a| {
            a.pending.get(hash).map(|&(offset, len, _)| {
                bytes::Bytes::copy_from_slice(&a.map[offset..offset + len])
            })
        }))
    }

    /// Where the sealed chunk under `hash` lives, without sealing the active slab.
    pub fn location(&self, hash: &TreeHash) -> Result<Option<ChunkLocation>, ProtectedSlabError> {
        Ok(self.index_read()?.location(hash))
    }

    /// Return all hashes currently stored in sealed slabs and the active unsealed slab.
    pub fn hashes(&self) -> Result<Vec<TreeHash>, ProtectedSlabError> {
        let w = self
            .writer
            .lock()
            .map_err(|_| ProtectedSlabError::Poisoned)?;
        let idx = self.index_read()?;
        let mut out = Vec::with_capacity(idx.len());
        if let Some(pasg) = &idx.pasg {
            for i in 0..pasg.entry_count {
                if let Some((hash, _, _, _)) = pasg.decode_entry_at(i)
                    && !idx.removed.contains(&hash)
                    && !idx.delta.contains_key(&hash)
                {
                    out.push(hash);
                }
            }
        }
        out.extend(idx.delta.keys().copied());
        if let Some(active) = &w.active {
            for &h in active.pending.keys() {
                if !idx.contains(&h) {
                    out.push(h);
                }
            }
        }
        Ok(out)
    }

    fn index_read(&self) -> Result<std::sync::RwLockReadGuard<'_, IndexState>, ProtectedSlabError> {
        self.index.read().map_err(|_| ProtectedSlabError::Poisoned)
    }

    fn bin_path(&self, id: u64) -> PathBuf {
        self.slabs.join(format!("{id:016x}.bin"))
    }

    fn new_slab(&self, id: u64, capacity: usize) -> Result<Active, ProtectedSlabError> {
        let fd = match self.backing {
            SlabBacking::File => {
                let path = self.bin_path(id);
                OpenOptions::new()
                    .read(true)
                    .write(true)
                    .create_new(true)
                    .open(&path)
                    .map_err(io_at(&path))?
            }
            #[cfg(target_os = "linux")]
            SlabBacking::Memfd => memfd()?,
        };
        fd.set_len(capacity as u64)
            .map_err(|source| ProtectedSlabError::Os {
                op: "slab ftruncate",
                source,
            })?;
        // SAFETY: the descriptor is private to this store until the slab is sealed, so nothing
        // else resizes or writes it while this mapping is live.
        let map = unsafe { MmapOptions::new().len(capacity).map_mut(&fd) }.map_err(|source| {
            ProtectedSlabError::Os {
                op: "slab mmap",
                source,
            }
        })?;
        Ok(Active {
            id,
            map,
            fd,
            cursor: 0,
            entries: Vec::new(),
            wal_synced_count: 0,
            pending: HashMap::new(),
        })
    }

    /// Seal a slab of small chunks. If that fails, every chunk it held is lost, so the store
    /// refuses further writes and reports the failure on reads of those chunks.
    fn seal_small(&self, w: &mut Writer, active: Active) -> Result<(), ProtectedSlabError> {
        let lost: HashSet<TreeHash> = active.pending.keys().copied().collect();
        let clear_wal = !w.wal_has_meta;
        if clear_wal {
            w.wal_file = None;
        }
        self.seal_inner(active, false, clear_wal).inspect_err(|e| {
            w.failed = Some(SealFailure {
                reason: e.to_string(),
                lost,
            });
        })
    }

    /// Seal `active` for compaction, atomically overwriting existing `index` locations for copied
    /// chunks so they point to the new compacted slab.
    fn seal_overwrite(&self, active: Active) -> Result<(), ProtectedSlabError> {
        self.seal_inner(active, true, false)
    }

    fn seal_inner(
        &self,
        active: Active,
        overwrite_index: bool,
        clear_wal: bool,
    ) -> Result<(), ProtectedSlabError> {
        let Active {
            id,
            map,
            fd,
            cursor,
            entries,
            pending,
            ..
        } = active;
        let bin = self.bin_path(id);
        if entries.is_empty() {
            if self.backing == SlabBacking::File {
                drop(map);
                fs::remove_file(&bin).map_err(io_at(&bin))?;
            }
            return Ok(());
        }
        let used = cursor.max(1).next_multiple_of(self.page_size);
        let sealed = match self.backing {
            SlabBacking::File => {
                map.flush_range(0, used).map_err(io_at(&bin))?;
                // Unmap before truncating: no mapping may reach past the new end of the file.
                drop(map);
                fd.set_len(used as u64).map_err(io_at(&bin))?;
                fd.set_permissions(fs::Permissions::from_mode(0o444))
                    .map_err(io_at(&bin))?;
                fd.sync_all().map_err(io_at(&bin))?;
                drop(fd);
                map_read_only(&File::open(&bin).map_err(io_at(&bin))?, used, &bin)?
            }
            #[cfg(target_os = "linux")]
            SlabBacking::Memfd => {
                let mut file = OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&bin)
                    .map_err(io_at(&bin))?;
                file.write_all(&map[..used]).map_err(io_at(&bin))?;
                file.set_permissions(fs::Permissions::from_mode(0o444))
                    .map_err(io_at(&bin))?;
                file.sync_all().map_err(io_at(&bin))?;
                drop(file);
                // F_SEAL_WRITE is refused while a writable shared mapping exists.
                drop(map);
                fd.set_len(used as u64)
                    .map_err(|source| ProtectedSlabError::Os {
                        op: "memfd ftruncate",
                        source,
                    })?;
                let seals = libc::F_SEAL_WRITE
                    | libc::F_SEAL_SHRINK
                    | libc::F_SEAL_GROW
                    | libc::F_SEAL_SEAL;
                // SAFETY: `fd` is an open memfd created with MFD_ALLOW_SEALING.
                if unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_ADD_SEALS, seals) } != 0 {
                    return Err(os("fcntl(F_ADD_SEALS)"));
                }
                // A shared mapping through `fd` (O_RDWR) keeps VM_SHARED, which kernels without
                // the 6.7 write-sealed memfd change refuse. An O_RDONLY reopen maps without it.
                let (ro, ro_path) = memfd_read_only(&fd)?;
                drop(fd);
                map_read_only(&ro, used, &ro_path)?
            }
        };

        write_index(&self.slabs, id, cursor, &entries)?;

        let slab = SlabPin::from_sealed_map(sealed, cursor);
        let entry_count = entries.len();
        let should_merge_pasg = {
            let mut index = self
                .index
                .write()
                .map_err(|_| ProtectedSlabError::Poisoned)?;
            for (hash, offset, len) in entries {
                let born_seq = pending.get(&hash).map(|&(_, _, s)| s).unwrap_or(0);
                let loc = Located {
                    slab: Arc::clone(&slab),
                    slab_id: id,
                    offset,
                    len,
                };
                index.insert(hash, loc, born_seq, overwrite_index);
            }
            !overwrite_index && index.delta.len() >= DELTA_MERGE_THRESHOLD
        };
        {
            let mut meta = self
                .slabs_meta
                .write()
                .map_err(|_| ProtectedSlabError::Poisoned)?;
            meta.insert(
                id,
                SlabMeta {
                    slab,
                    data_len: cursor,
                    entry_count,
                },
            );
        }
        if clear_wal {
            // Safe to clear active.wal strictly AFTER <id>.idx has been atomically committed
            // and only when no uncheckpointed provider metadata frames live in active.wal.
            remove_wal_if_exists(&self.dir)?;
        }
        if should_merge_pasg {
            // Keep resident delta heap strictly bounded by flushing into mmapped `PASG` v2.
            self.write_global_index_locked()?;
        }
        Ok(())
    }
}

/// Map the first `len` bytes of `file`, opened read-only, `PROT_READ`.
fn map_read_only(file: &File, len: usize, path: &Path) -> Result<Mmap, ProtectedSlabError> {
    // SAFETY: `file` is a sealed slab: a 0444 file this store never writes again, or a memfd
    // sealed against writes and resizing. Nothing changes or shrinks it under the mapping.
    unsafe { MmapOptions::new().len(len).map(file) }.map_err(io_at(path))
}

impl Drop for MmapProtectedSlab {
    fn drop(&mut self) {
        let _ = self.flush();
        let _ = self.sweep_retired_slabs();
        // Explicitly release the BSD flock before closing `_lock` so a transient
        // forked child or kernel delayed_fput reference to the same open file
        // description cannot keep the directory locked after Drop returns.
        // SAFETY: `self._lock` is a valid open file descriptor owned by `self`.
        unsafe {
            libc::flock(self._lock.as_raw_fd(), libc::LOCK_UN);
        }
    }
}

impl BlockStore for MmapProtectedSlab {
    /// Returns a zero-copy [`bytes::Bytes`] backed directly by the sealed mmap slab (`FrozenLeaf`
    /// via `Bytes::from_owner`), or copies from the unsealed active slab while still pending.
    fn get(&self, hash: &TreeHash) -> Result<Option<bytes::Bytes>, StoreError> {
        Ok(self.get_chunk_bytes(hash)?)
    }

    fn put(&self, hash: TreeHash, bytes: bytes::Bytes) -> Result<(), StoreError> {
        Ok(self.commit(hash, &bytes)?)
    }

    fn contains(&self, hash: &TreeHash) -> Result<bool, StoreError> {
        if self.index_read()?.contains(hash) {
            return Ok(true);
        }
        let w = self
            .writer
            .lock()
            .map_err(|_| ProtectedSlabError::Poisoned)?;
        if self.index_read()?.contains(hash) {
            return Ok(true);
        }
        w.refuse_lost(hash)?;
        Ok(w.active
            .as_ref()
            .is_some_and(|a| a.pending.contains_key(hash)))
    }
}

/// Borrowed block guard over a [`MmapProtectedSlab`]: zero-copy [`FrozenLeaf`] for sealed slabs,
/// [`bytes::Bytes`] fallback for chunks still in the unsealed active slab.
#[derive(Clone, Debug)]
pub enum ProtectedSlabGuard {
    Protected(FrozenLeaf),
    Buffered(bytes::Bytes),
}

impl ProtectedSlabGuard {
    /// Convert into [`bytes::Bytes`] with zero copy (borrowing sealed mmap pages via `Bytes::from_owner`).
    pub fn into_bytes(self) -> bytes::Bytes {
        match self {
            Self::Protected(leaf) => bytes::Bytes::from_owner(leaf),
            Self::Buffered(buf) => buf,
        }
    }
}

impl AsRef<[u8]> for ProtectedSlabGuard {
    fn as_ref(&self) -> &[u8] {
        match self {
            Self::Protected(leaf) => leaf.as_bytes(),
            Self::Buffered(buf) => buf.as_ref(),
        }
    }
}

impl crate::provider::BlockReader for MmapProtectedSlab {
    fn get(&self, hash: &TreeHash) -> Result<Option<bytes::Bytes>, StoreError> {
        BlockStore::get(self, hash)
    }

    fn contains(&self, hash: &TreeHash) -> Result<bool, StoreError> {
        BlockStore::contains(self, hash)
    }
}

impl crate::provider::BorrowedBlockReader for MmapProtectedSlab {
    type Guard<'a> = ProtectedSlabGuard;

    fn get_borrowed<'a>(&'a self, hash: &TreeHash) -> Result<Option<Self::Guard<'a>>, StoreError> {
        match self.chunk(hash) {
            Ok(Some(leaf)) => Ok(Some(ProtectedSlabGuard::Protected(leaf))),
            Ok(None) => Ok(None),
            Err(ProtectedSlabError::Pending(_)) => Ok(self
                .get_chunk_bytes(hash)?
                .map(ProtectedSlabGuard::Buffered)),
            Err(e) => Err(Box::new(e)),
        }
    }
}

impl crate::provider::DynBorrowedBlockReader for MmapProtectedSlab {
    fn get_with(&self, hash: &TreeHash, f: &mut dyn FnMut(&[u8])) -> Result<bool, StoreError> {
        match crate::provider::BorrowedBlockReader::get_borrowed(self, hash)? {
            Some(guard) => {
                f(guard.as_ref());
                Ok(true)
            }
            None => Ok(false),
        }
    }
}

impl crate::provider::BlockWriter for MmapProtectedSlab {
    fn put_borrowed(&self, block: crate::provider::BorrowedBlock<'_>) -> Result<(), StoreError> {
        Ok(self.commit(block.hash, block.bytes)?)
    }
}

fn take_id(w: &mut Writer) -> u64 {
    let id = w.next_id;
    w.next_id += 1;
    id
}

#[cfg(target_os = "linux")]
fn memfd() -> Result<File, ProtectedSlabError> {
    use std::os::fd::FromRawFd;
    // SAFETY: the name is a NUL-terminated literal; the flags are valid for memfd_create.
    let fd = unsafe {
        libc::memfd_create(
            c"protoarc-slab".as_ptr(),
            libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING,
        )
    };
    if fd < 0 {
        return Err(os("memfd_create"));
    }
    // SAFETY: `fd` was just returned by memfd_create and is owned by nobody else.
    Ok(unsafe { File::from_raw_fd(fd) })
}

/// Reopen `memfd` read-only through `/proc/self/fd/<fd>`, returning the file and that path.
#[cfg(target_os = "linux")]
fn memfd_read_only(memfd: &File) -> Result<(File, PathBuf), ProtectedSlabError> {
    let path = PathBuf::from(format!("/proc/self/fd/{}", memfd.as_raw_fd()));
    let file = File::open(&path).map_err(io_at(&path))?;
    Ok((file, path))
}

/// Write `<id>.idx` through a temporary file and rename it into place, committing the slab.
fn write_index(
    slabs: &Path,
    id: u64,
    data_len: usize,
    entries: &[(TreeHash, usize, usize)],
) -> Result<(), ProtectedSlabError> {
    let mut buf = Vec::with_capacity(IDX_HEADER_LEN + entries.len() * IDX_ENTRY_LEN);
    buf.extend_from_slice(IDX_MAGIC);
    buf.extend_from_slice(&IDX_VERSION.to_le_bytes());
    buf.extend_from_slice(&(data_len as u64).to_le_bytes());
    buf.extend_from_slice(&(entries.len() as u64).to_le_bytes());
    for (hash, offset, len) in entries {
        buf.push(hash.algorithm_id().as_u8());
        buf.extend_from_slice(hash.as_bytes());
        buf.extend_from_slice(&[0u8; 7]);
        buf.extend_from_slice(&(*offset as u64).to_le_bytes());
        buf.extend_from_slice(&(*len as u64).to_le_bytes());
    }
    let tmp = slabs.join(format!("{id:016x}.idx.tmp"));
    let idx = slabs.join(format!("{id:016x}.idx"));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp)
        .map_err(io_at(&tmp))?;
    file.write_all(&buf).map_err(io_at(&tmp))?;
    file.sync_all().map_err(io_at(&tmp))?;
    drop(file);
    fs::rename(&tmp, &idx).map_err(io_at(&idx))?;
    File::open(slabs)
        .and_then(|d| d.sync_all())
        .map_err(io_at(slabs))
}

enum SlabFile {
    Bin(u64),
    Idx(u64),
    IdxTmp(u64),
}

fn parse_name(name: &str) -> Option<SlabFile> {
    let (stem, kind): (&str, fn(u64) -> SlabFile) = if let Some(s) = name.strip_suffix(".idx.tmp") {
        (s, SlabFile::IdxTmp)
    } else if let Some(s) = name.strip_suffix(".idx") {
        (s, SlabFile::Idx)
    } else {
        (name.strip_suffix(".bin")?, SlabFile::Bin)
    };
    if stem.len() != 16 {
        return None;
    }
    u64::from_str_radix(stem, 16).ok().map(kind)
}

type Loaded = (IndexState, BTreeMap<u64, SlabMeta>, u64, bool);

/// Map every committed slab under `slabs` (using zero-heap `PROT_READ` mmapped `PASG` `global.idx`
/// fast-path if its monotonic slab stamp matches disk, else rebuilding from per-slab `.idx` files)
/// and remove uncommitted slab leftovers.
fn load(dir: &Path, slabs: &Path) -> Result<Loaded, ProtectedSlabError> {
    let mut bins = Vec::new();
    let mut idxs = std::collections::BTreeSet::new();
    let mut leftovers = Vec::new();
    let mut next_id = 0u64;
    for entry in fs::read_dir(slabs).map_err(io_at(slabs))? {
        let path = entry.map_err(io_at(slabs))?.path();
        let parsed = path
            .file_name()
            .and_then(|n| n.to_str())
            .and_then(parse_name)
            .ok_or_else(|| ProtectedSlabError::UnexpectedFile(path.clone()))?;
        match parsed {
            SlabFile::Bin(id) => {
                next_id = next_id.max(id + 1);
                bins.push(id);
            }
            SlabFile::Idx(id) => {
                next_id = next_id.max(id + 1);
                idxs.insert(id);
            }
            SlabFile::IdxTmp(id) => {
                next_id = next_id.max(id + 1);
                leftovers.push(path);
            }
        }
    }
    bins.sort_unstable();
    let mut committed_ids = Vec::new();
    for id in bins {
        let bin = slabs.join(format!("{id:016x}.bin"));
        if !idxs.remove(&id) {
            leftovers.push(bin);
            continue;
        }
        committed_ids.push(id);
    }
    if let Some(id) = idxs.into_iter().next() {
        return Err(ProtectedSlabError::Corrupt {
            path: slabs.join(format!("{id:016x}.idx")),
            reason: "index has no slab file".into(),
        });
    }
    for path in leftovers {
        fs::remove_file(&path).map_err(io_at(&path))?;
    }

    // Clean any leftover partial global.idx.tmp.
    let tmp_pasg = dir.join(GLOBAL_IDX_TMP_FILE);
    if tmp_pasg.exists() {
        let _ = fs::remove_file(&tmp_pasg);
    }

    // Fast path: zero-heap `PROT_READ` mmap of `PASG` (`global.idx`) if its monotonic slab-ID
    // stamp matches a prefix of disk (transparently upgrading legacy v1 `PASG` to v2). Any
    // trailing slabs sealed after the last `global.idx` checkpoint load into `delta`.
    if let Some((pasg, mut slabs_meta, covered)) = try_load_pasg(dir, slabs, &committed_ids)? {
        let mut state = IndexState::from_pasg(pasg);
        if covered < committed_ids.len() {
            let mut trailing = HashMap::new();
            for &id in &committed_ids[covered..] {
                let bin = slabs.join(format!("{id:016x}.bin"));
                load_slab(slabs, id, &bin, &mut trailing, &mut slabs_meta)?;
            }
            for (hash, loc) in trailing {
                if let Some(existing) = state.get(&hash) {
                    if existing.len != loc.len {
                        return Err(ProtectedSlabError::LengthConflict {
                            hash,
                            first: existing.len,
                            second: loc.len,
                        });
                    }
                    continue;
                }
                state.insert(hash, loc, 0, false);
            }
        }
        return Ok((state, slabs_meta, next_id, true));
    }

    let mut delta = HashMap::new();
    let mut slabs_meta = BTreeMap::new();
    for id in committed_ids {
        let bin = slabs.join(format!("{id:016x}.bin"));
        load_slab(slabs, id, &bin, &mut delta, &mut slabs_meta)?;
    }
    Ok((IndexState::from_delta(delta), slabs_meta, next_id, false))
}

/// Lazily read the chunk hashes recorded in `slabs/<id>.idx` (used only by compaction).
fn read_slab_idx_hashes(slabs: &Path, id: u64) -> Result<Vec<TreeHash>, ProtectedSlabError> {
    let idx = slabs.join(format!("{id:016x}.idx"));
    let corrupt = |reason: String| ProtectedSlabError::Corrupt {
        path: idx.clone(),
        reason,
    };
    let mut buf = Vec::new();
    File::open(&idx)
        .and_then(|mut f| f.read_to_end(&mut buf))
        .map_err(io_at(&idx))?;
    if buf.len() < IDX_HEADER_LEN || &buf[..4] != IDX_MAGIC {
        return Err(corrupt("missing PASI header".into()));
    }
    let u64_at = |at: usize| u64::from_le_bytes(buf[at..at + 8].try_into().expect("8 bytes"));
    let version = u32::from_le_bytes(buf[4..8].try_into().expect("4 bytes"));
    if version != IDX_VERSION {
        return Err(corrupt(format!("unknown index version {version}")));
    }
    let count = usize::try_from(u64_at(16)).map_err(|e| corrupt(e.to_string()))?;
    if count
        .checked_mul(IDX_ENTRY_LEN)
        .and_then(|n| n.checked_add(IDX_HEADER_LEN))
        != Some(buf.len())
    {
        return Err(corrupt(format!(
            "{} bytes do not hold {count} entries",
            buf.len()
        )));
    }
    let mut hashes = Vec::with_capacity(count);
    for i in 0..count {
        let at = IDX_HEADER_LEN + i * IDX_ENTRY_LEN;
        let alg = AlgorithmId::from_u8(buf[at]).map_err(|e| corrupt(e.to_string()))?;
        let bytes: [u8; 32] = buf[at + 1..at + 33].try_into().expect("32 bytes");
        hashes.push(TreeHash::with_algorithm_id(alg, bytes));
    }
    Ok(hashes)
}

fn load_slab(
    slabs: &Path,
    id: u64,
    bin: &Path,
    index: &mut HashMap<TreeHash, Located>,
    slabs_meta: &mut BTreeMap<u64, SlabMeta>,
) -> Result<(), ProtectedSlabError> {
    let idx = slabs.join(format!("{id:016x}.idx"));
    let corrupt = |reason: String| ProtectedSlabError::Corrupt {
        path: idx.clone(),
        reason,
    };
    let mut buf = Vec::new();
    File::open(&idx)
        .and_then(|mut f| f.read_to_end(&mut buf))
        .map_err(io_at(&idx))?;
    if buf.len() < IDX_HEADER_LEN || &buf[..4] != IDX_MAGIC {
        return Err(corrupt("missing PASI header".into()));
    }
    let u64_at = |at: usize| u64::from_le_bytes(buf[at..at + 8].try_into().expect("8 bytes"));
    let version = u32::from_le_bytes(buf[4..8].try_into().expect("4 bytes"));
    if version != IDX_VERSION {
        return Err(corrupt(format!("unknown index version {version}")));
    }
    let data_len = usize::try_from(u64_at(8)).map_err(|e| corrupt(e.to_string()))?;
    let count = usize::try_from(u64_at(16)).map_err(|e| corrupt(e.to_string()))?;
    if count
        .checked_mul(IDX_ENTRY_LEN)
        .and_then(|n| n.checked_add(IDX_HEADER_LEN))
        != Some(buf.len())
    {
        return Err(corrupt(format!(
            "{} bytes do not hold {count} entries",
            buf.len()
        )));
    }

    let file = File::open(bin).map_err(io_at(bin))?;
    let file_len = file.metadata().map_err(io_at(bin))?.len();
    if file_len < data_len as u64 {
        return Err(corrupt(format!(
            "slab file holds {file_len} bytes, index records {data_len}"
        )));
    }
    // SAFETY: committed slab files are read-only (0444) and never written by this store again.
    let map = unsafe { MmapOptions::new().map(&file) }.map_err(io_at(bin))?;
    let slab = SlabPin::from_sealed_map(map, data_len);

    for i in 0..count {
        let at = IDX_HEADER_LEN + i * IDX_ENTRY_LEN;
        let alg = AlgorithmId::from_u8(buf[at]).map_err(|e| corrupt(e.to_string()))?;
        let bytes: [u8; 32] = buf[at + 1..at + 33].try_into().expect("32 bytes");
        let hash = TreeHash::with_algorithm_id(alg, bytes);
        let offset = usize::try_from(u64_at(at + 40)).map_err(|e| corrupt(e.to_string()))?;
        let len = usize::try_from(u64_at(at + 48)).map_err(|e| corrupt(e.to_string()))?;
        let leaf = LeafRef {
            offset,
            len,
            tree_hash: hash,
        };
        slab.leaf(leaf)?;
        match index.get(&hash) {
            Some(found) if found.len != len => {
                return Err(ProtectedSlabError::LengthConflict {
                    hash,
                    first: found.len,
                    second: len,
                });
            }
            Some(_) => {}
            None => {
                index.insert(
                    hash,
                    Located {
                        slab: Arc::clone(&slab),
                        slab_id: id,
                        offset,
                        len,
                    },
                );
            }
        }
    }
    slabs_meta.insert(
        id,
        SlabMeta {
            slab,
            data_len,
            entry_count: count,
        },
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// PASG v2 (`global.idx`) Zero-Heap Mmapped Index & Active WAL (`active.wal`)
// ---------------------------------------------------------------------------

type SortedPasgEntry = ([u8; 32], u8, u32, u64, u64);

#[inline]
fn write_pasg_v2_entry(
    w: &mut BufWriter<File>,
    path: &Path,
    entry: SortedPasgEntry,
) -> Result<(), ProtectedSlabError> {
    let (hash_bytes, alg_id, slab_slot, offset, len) = entry;
    let mut rec = [0u8; PASG_V2_ENTRY_LEN];
    rec[..32].copy_from_slice(&hash_bytes);
    rec[32] = alg_id;
    rec[36..40].copy_from_slice(&slab_slot.to_le_bytes());
    rec[40..48].copy_from_slice(&offset.to_le_bytes());
    rec[48..56].copy_from_slice(&len.to_le_bytes());
    w.write_all(&rec).map_err(io_at(path))
}

/// Atomically write a sorted, prefix-indexed `PASG` v2 `global.idx` using an O(|delta|) streaming
/// 2-way merge over the existing mmapped `PasgIndex` (if any) and `index.delta`, then map the
/// newly renamed file `PROT_READ` so callers swap onto zero-heap lookup immediately.
fn write_pasg_v2_streaming(
    dir: &Path,
    slabs_meta: &BTreeMap<u64, SlabMeta>,
    index: &IndexState,
) -> Result<Arc<PasgIndex>, ProtectedSlabError> {
    let slab_slots: HashMap<u64, u32> = slabs_meta
        .keys()
        .enumerate()
        .map(|(i, &id)| (id, i as u32))
        .collect();
    let pasg_slabs: Vec<(u64, Arc<SlabPin>)> = slabs_meta
        .iter()
        .map(|(&id, sm)| (id, Arc::clone(&sm.slab)))
        .collect();

    // Sort only the small post-open delta overlay in memory.
    let mut delta_sorted: Vec<SortedPasgEntry> = Vec::with_capacity(index.delta.len());
    for (hash, loc) in &index.delta {
        if let Some(&slot) = slab_slots.get(&loc.slab_id) {
            delta_sorted.push((
                *hash.as_bytes(),
                hash.algorithm_id().as_u8(),
                slot,
                loc.offset as u64,
                loc.len as u64,
            ));
        }
    }
    delta_sorted.sort_unstable_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));

    let estimated_total = index.sealed_count;
    let prefix_bits = choose_prefix_bits(estimated_total);
    let num_buckets = 1usize << prefix_bits;
    let prefix_table_offset = PASG_V2_HEADER_LEN + slabs_meta.len() * PASG_V2_SLAB_ENTRY_LEN;
    let prefix_dir_bytes = (num_buckets + 1) * 4;
    let entries_offset = (prefix_table_offset + prefix_dir_bytes).next_multiple_of(8);
    let pad_bytes = entries_offset - (prefix_table_offset + prefix_dir_bytes);

    let tmp = dir.join(GLOBAL_IDX_TMP_FILE);
    let final_path = dir.join(GLOBAL_IDX_FILE);
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(true)
        .open(&tmp)
        .map_err(io_at(&tmp))?;
    let mut writer = BufWriter::with_capacity(256 << 10, file);

    // Header (24 bytes): magic(4) | version(4) | slab_count(4) | prefix_bits(1) | rsv(3) | entry_count(8)
    let mut header = [0u8; PASG_V2_HEADER_LEN];
    header[..4].copy_from_slice(PASG_MAGIC);
    header[4..8].copy_from_slice(&PASG_VERSION_V2.to_le_bytes());
    header[8..12].copy_from_slice(&(slabs_meta.len() as u32).to_le_bytes());
    header[12] = prefix_bits;
    header[16..24].copy_from_slice(&(estimated_total as u64).to_le_bytes());
    writer.write_all(&header).map_err(io_at(&tmp))?;

    // Slab stamp table (slab_count * 24 bytes)
    for (&slab_id, sm) in slabs_meta {
        let mut stamp = [0u8; PASG_V2_SLAB_ENTRY_LEN];
        stamp[..8].copy_from_slice(&slab_id.to_le_bytes());
        stamp[8..16].copy_from_slice(&(sm.data_len as u64).to_le_bytes());
        stamp[16..24].copy_from_slice(&(sm.entry_count as u64).to_le_bytes());
        writer.write_all(&stamp).map_err(io_at(&tmp))?;
    }

    // Reserve placeholder prefix directory + optional 4-byte alignment padding.
    let zeros = vec![0u8; prefix_dir_bytes + pad_bytes];
    writer.write_all(&zeros).map_err(io_at(&tmp))?;

    // Streaming 2-way merge of existing sorted `pasg` + `delta_sorted` into `writer`.
    let mut prefix_counts = vec![0u32; num_buckets];
    let mut written_entries = 0usize;

    let old_pasg = index.pasg.as_deref();
    let old_len = old_pasg.map_or(0, |p| p.entry_count);
    let mut pi = 0usize;
    let mut di = 0usize;

    let next_live_pasg = |pi: &mut usize| -> Option<SortedPasgEntry> {
        let p = old_pasg?;
        while *pi < old_len {
            let idx_cur = *pi;
            *pi += 1;
            let e = p.entry_slice(idx_cur);
            let hash_bytes: [u8; 32] = e[..32].try_into().expect("32B");
            let alg_byte = e[32];
            let old_slot = u32::from_le_bytes(e[36..40].try_into().expect("4B")) as usize;
            let Some(&(old_slab_id, _)) = p.slabs.get(old_slot) else {
                continue;
            };
            let Some(&new_slot) = slab_slots.get(&old_slab_id) else {
                continue;
            };
            if !index.removed.is_empty()
                && let Ok(alg) = AlgorithmId::from_u8(alg_byte)
                && index
                    .removed
                    .contains(&TreeHash::with_algorithm_id(alg, hash_bytes))
            {
                continue;
            }
            let offset = u64::from_le_bytes(e[40..48].try_into().expect("8B"));
            let len = u64::from_le_bytes(e[48..56].try_into().expect("8B"));
            return Some((hash_bytes, alg_byte, new_slot, offset, len));
        }
        None
    };

    let mut cur_p = next_live_pasg(&mut pi);
    loop {
        let emitted = match (cur_p, delta_sorted.get(di).copied()) {
            (Some(pe), Some(de)) => {
                match pe.0.cmp(&de.0).then_with(|| pe.1.cmp(&de.1)) {
                    std::cmp::Ordering::Less => {
                        cur_p = next_live_pasg(&mut pi);
                        pe
                    }
                    std::cmp::Ordering::Greater => {
                        di += 1;
                        de
                    }
                    std::cmp::Ordering::Equal => {
                        // Delta shadows existing PASG entry.
                        cur_p = next_live_pasg(&mut pi);
                        di += 1;
                        de
                    }
                }
            }
            (Some(pe), None) => {
                cur_p = next_live_pasg(&mut pi);
                pe
            }
            (None, Some(de)) => {
                di += 1;
                de
            }
            (None, None) => break,
        };
        write_pasg_v2_entry(&mut writer, &tmp, emitted)?;
        prefix_counts[hash_prefix(&emitted.0, prefix_bits)] += 1;
        written_entries += 1;
    }

    if u32::try_from(written_entries).is_err() {
        return Err(ProtectedSlabError::Corrupt {
            path: tmp,
            reason: format!("PASG entry count {written_entries} exceeds u32::MAX"),
        });
    }

    let mut file = writer
        .into_inner()
        .map_err(|e| io_at(&tmp)(e.into_error()))?;
    // Back-patch exact entry_count in header if it differed from estimate.
    if written_entries != estimated_total {
        file.seek(SeekFrom::Start(16)).map_err(io_at(&tmp))?;
        file.write_all(&(written_entries as u64).to_le_bytes())
            .map_err(io_at(&tmp))?;
    }

    // Back-patch cumulative prefix directory offsets.
    let mut prefix_dir_buf = Vec::with_capacity(prefix_dir_bytes);
    let mut acc = 0u32;
    for count in prefix_counts {
        prefix_dir_buf.extend_from_slice(&acc.to_le_bytes());
        acc += count;
    }
    prefix_dir_buf.extend_from_slice(&acc.to_le_bytes());
    file.seek(SeekFrom::Start(prefix_table_offset as u64))
        .map_err(io_at(&tmp))?;
    file.write_all(&prefix_dir_buf).map_err(io_at(&tmp))?;
    file.sync_all().map_err(io_at(&tmp))?;
    drop(file);

    fs::rename(&tmp, &final_path).map_err(io_at(&final_path))?;
    File::open(dir)
        .and_then(|d| d.sync_all())
        .map_err(io_at(dir))?;

    let ro = File::open(&final_path).map_err(io_at(&final_path))?;
    // SAFETY: `global.idx` is only replaced via atomic rename under the store directory lock; the
    // mapped inode is never mutated in place.
    let mmap = unsafe { MmapOptions::new().map(&ro) }.map_err(io_at(&final_path))?;
    Ok(Arc::new(PasgIndex {
        mmap,
        slabs: pasg_slabs,
        prefix_bits,
        prefix_table_offset,
        entries_offset,
        entry_count: written_entries,
    }))
}

#[allow(clippy::type_complexity)]
fn try_load_pasg(
    dir: &Path,
    slabs: &Path,
    committed_ids: &[u64],
) -> Result<Option<(Arc<PasgIndex>, BTreeMap<u64, SlabMeta>, usize)>, ProtectedSlabError> {
    let path = dir.join(GLOBAL_IDX_FILE);
    let Ok(file) = File::open(&path) else {
        return Ok(None);
    };
    let Ok(meta) = file.metadata() else {
        return Ok(None);
    };
    if meta.len() < 12 {
        return Ok(None);
    }
    // SAFETY: `global.idx` is only replaced via atomic rename under the directory flock; this
    // inode is never mutated in place.
    let Ok(mmap) = (unsafe { MmapOptions::new().map(&file) }) else {
        return Ok(None);
    };
    if mmap.len() < 12 || &mmap[..4] != PASG_MAGIC {
        return Ok(None);
    }
    let version = u32::from_le_bytes(mmap[4..8].try_into().expect("4B"));
    match version {
        PASG_VERSION_V2 => try_load_pasg_v2(mmap, slabs, committed_ids),
        PASG_VERSION_V1 => try_upgrade_pasg_v1(dir, slabs, committed_ids, mmap)
            .map(|opt| opt.map(|(pasg, meta)| (pasg, meta, committed_ids.len()))),
        _ => Ok(None),
    }
}

#[allow(clippy::type_complexity)]
fn try_load_pasg_v2(
    mmap: Mmap,
    slabs: &Path,
    committed_ids: &[u64],
) -> Result<Option<(Arc<PasgIndex>, BTreeMap<u64, SlabMeta>, usize)>, ProtectedSlabError> {
    if mmap.len() < PASG_V2_HEADER_LEN {
        return Ok(None);
    }
    let slab_count = u32::from_le_bytes(mmap[8..12].try_into().expect("4B")) as usize;
    if slab_count > committed_ids.len() || (slab_count == 0 && !committed_ids.is_empty()) {
        return Ok(None);
    }
    let prefix_bits = mmap[12];
    if prefix_bits > PASG_V2_MAX_PREFIX_BITS {
        return Ok(None);
    }
    let entry_count = usize::try_from(u64::from_le_bytes(mmap[16..24].try_into().expect("8B")))
        .unwrap_or(usize::MAX);
    let Some(slab_table_bytes) = slab_count.checked_mul(PASG_V2_SLAB_ENTRY_LEN) else {
        return Ok(None);
    };
    let Some(prefix_table_offset) = PASG_V2_HEADER_LEN.checked_add(slab_table_bytes) else {
        return Ok(None);
    };
    let num_buckets = 1usize << prefix_bits;
    let Some(prefix_dir_bytes) = (num_buckets + 1).checked_mul(4) else {
        return Ok(None);
    };
    let Some(raw_entries_offset) = prefix_table_offset.checked_add(prefix_dir_bytes) else {
        return Ok(None);
    };
    let entries_offset = raw_entries_offset.next_multiple_of(8);
    let Some(entries_bytes) = entry_count.checked_mul(PASG_V2_ENTRY_LEN) else {
        return Ok(None);
    };
    if entries_offset.checked_add(entries_bytes) != Some(mmap.len()) {
        return Ok(None);
    }

    // Validate prefix directory endpoints in O(1) without faulting the whole file.
    let first_off = u32::from_le_bytes(
        mmap[prefix_table_offset..prefix_table_offset + 4]
            .try_into()
            .expect("4B"),
    ) as usize;
    let last_at = prefix_table_offset + num_buckets * 4;
    let last_off = u32::from_le_bytes(mmap[last_at..last_at + 4].try_into().expect("4B")) as usize;
    if first_off != 0 || last_off != entry_count {
        return Ok(None);
    }

    // Validate monotonic slab stamps on the PASG prefix and map every covered `.bin` PROT_READ.
    let mut slabs_meta: BTreeMap<u64, SlabMeta> = BTreeMap::new();
    let mut pasg_slabs: Vec<(u64, Arc<SlabPin>)> = Vec::with_capacity(slab_count);
    for (i, &expected_sid) in committed_ids[..slab_count].iter().enumerate() {
        let at = PASG_V2_HEADER_LEN + i * PASG_V2_SLAB_ENTRY_LEN;
        let sid = u64::from_le_bytes(mmap[at..at + 8].try_into().expect("8B"));
        let data_len = usize::try_from(u64::from_le_bytes(
            mmap[at + 8..at + 16].try_into().expect("8B"),
        ))
        .unwrap_or(usize::MAX);
        let slab_entry_count = usize::try_from(u64::from_le_bytes(
            mmap[at + 16..at + 24].try_into().expect("8B"),
        ))
        .unwrap_or(usize::MAX);
        if sid != expected_sid {
            return Ok(None);
        }
        let bin = slabs.join(format!("{sid:016x}.bin"));
        let file = File::open(&bin).map_err(io_at(&bin))?;
        if file.metadata().map_err(io_at(&bin))?.len() < data_len as u64 {
            return Ok(None);
        }
        // SAFETY: committed 0444 slab files are immutable.
        let map = unsafe { MmapOptions::new().map(&file) }.map_err(io_at(&bin))?;
        let slab = SlabPin::from_sealed_map(map, data_len);
        pasg_slabs.push((sid, Arc::clone(&slab)));
        slabs_meta.insert(
            sid,
            SlabMeta {
                slab,
                data_len,
                entry_count: slab_entry_count,
            },
        );
    }

    Ok(Some((
        Arc::new(PasgIndex {
            mmap,
            slabs: pasg_slabs,
            prefix_bits,
            prefix_table_offset,
            entries_offset,
            entry_count,
        }),
        slabs_meta,
        slab_count,
    )))
}

/// Backward-compatibility upgrade path: transparently converts an older `PASG` v1 `global.idx`
/// into a zero-heap `PROT_READ` mmapped `PASG` v2 `global.idx` on open.
#[allow(clippy::type_complexity)]
fn try_upgrade_pasg_v1(
    dir: &Path,
    slabs: &Path,
    committed_ids: &[u64],
    mmap: Mmap,
) -> Result<Option<(Arc<PasgIndex>, BTreeMap<u64, SlabMeta>)>, ProtectedSlabError> {
    let slab_count = u32::from_le_bytes(mmap[8..12].try_into().expect("4B")) as usize;
    if slab_count != committed_ids.len() {
        return Ok(None);
    }
    let header_end = 12 + slab_count * 24;
    if mmap.len() < header_end + 8 {
        return Ok(None);
    }

    let mut pasg_slabs_info: Vec<(u64, usize, usize)> = Vec::with_capacity(slab_count);
    for (i, &expected_sid) in committed_ids.iter().enumerate() {
        let at = 12 + i * 24;
        let sid = u64::from_le_bytes(mmap[at..at + 8].try_into().expect("8B"));
        let data_len = usize::try_from(u64::from_le_bytes(
            mmap[at + 8..at + 16].try_into().expect("8B"),
        ))
        .unwrap_or(usize::MAX);
        let entry_count = usize::try_from(u64::from_le_bytes(
            mmap[at + 16..at + 24].try_into().expect("8B"),
        ))
        .unwrap_or(usize::MAX);
        if sid != expected_sid {
            return Ok(None);
        }
        pasg_slabs_info.push((sid, data_len, entry_count));
    }

    let total_entries = usize::try_from(u64::from_le_bytes(
        mmap[header_end..header_end + 8].try_into().expect("8B"),
    ))
    .unwrap_or(usize::MAX);
    let expected_len = header_end + 8 + total_entries.saturating_mul(57);
    if mmap.len() != expected_len {
        return Ok(None);
    }

    let mut slabs_meta: BTreeMap<u64, SlabMeta> = BTreeMap::new();
    for (sid, data_len, entry_count) in pasg_slabs_info {
        let bin = slabs.join(format!("{sid:016x}.bin"));
        let file = File::open(&bin).map_err(io_at(&bin))?;
        if file.metadata().map_err(io_at(&bin))?.len() < data_len as u64 {
            return Ok(None);
        }
        // SAFETY: committed 0444 slab files are immutable.
        let map = unsafe { MmapOptions::new().map(&file) }.map_err(io_at(&bin))?;
        let slab = SlabPin::from_sealed_map(map, data_len);
        slabs_meta.insert(
            sid,
            SlabMeta {
                slab,
                data_len,
                entry_count,
            },
        );
    }

    let mut delta = HashMap::with_capacity(total_entries);
    for i in 0..total_entries {
        let at = header_end + 8 + i * 57;
        let sid = u64::from_le_bytes(mmap[at..at + 8].try_into().expect("8B"));
        let Ok(alg) = AlgorithmId::from_u8(mmap[at + 8]) else {
            return Ok(None);
        };
        let bytes: [u8; 32] = mmap[at + 9..at + 41].try_into().expect("32B");
        let hash = TreeHash::with_algorithm_id(alg, bytes);
        let offset = usize::try_from(u64::from_le_bytes(
            mmap[at + 41..at + 49].try_into().expect("8B"),
        ))
        .unwrap_or(usize::MAX);
        let len = usize::try_from(u64::from_le_bytes(
            mmap[at + 49..at + 57].try_into().expect("8B"),
        ))
        .unwrap_or(usize::MAX);
        let Some(sm) = slabs_meta.get(&sid) else {
            return Ok(None);
        };
        let leaf = LeafRef {
            offset,
            len,
            tree_hash: hash,
        };
        if sm.slab.leaf(leaf).is_err() {
            return Ok(None);
        }
        delta.insert(
            hash,
            Located {
                slab: Arc::clone(&sm.slab),
                slab_id: sid,
                offset,
                len,
            },
        );
    }
    drop(mmap);

    // Upgrade in-place to zero-heap `PASG` v2 and release the temporary heap map!
    let temp_state = IndexState::from_delta(delta);
    match write_pasg_v2_streaming(dir, &slabs_meta, &temp_state) {
        Ok(pasg) => Ok(Some((pasg, slabs_meta))),
        Err(_) => Ok(None),
    }
}

fn wal_tag(alg_id: u8, hash: &[u8; 32], payload: &[u8]) -> [u8; 8] {
    let mut h = blake3::Hasher::new();
    h.update(b"protoarc:wal:v1:");
    h.update(&[alg_id]);
    h.update(hash);
    h.update(&(payload.len() as u32).to_le_bytes());
    h.update(payload);
    let out = h.finalize();
    out.as_bytes()[..8].try_into().expect("8 bytes")
}

fn encode_wal_record_into(rec: &mut Vec<u8>, hash: TreeHash, payload: &[u8]) {
    rec.reserve(1 + 32 + 4 + payload.len() + 8);
    rec.push(hash.algorithm_id().as_u8());
    rec.extend_from_slice(hash.as_bytes());
    rec.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    rec.extend_from_slice(payload);
    rec.extend_from_slice(&wal_tag(
        hash.algorithm_id().as_u8(),
        hash.as_bytes(),
        payload,
    ));
}

fn encode_wal_meta_record_into(rec: &mut Vec<u8>, payload: &[u8]) {
    let zero_hash = [0u8; 32];
    rec.reserve(1 + 32 + 4 + payload.len() + 8);
    rec.push(WAL_META_TAG);
    rec.extend_from_slice(&zero_hash);
    rec.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    rec.extend_from_slice(payload);
    rec.extend_from_slice(&wal_tag(WAL_META_TAG, &zero_hash, payload));
}

type DecodedWal = (Vec<(TreeHash, Vec<u8>)>, Vec<Vec<u8>>);

/// Decode all intact framed WAL chunk records and provider metadata frames, stopping cleanly on
/// any torn tail record.
fn decode_wal_records_ex(raw: &[u8]) -> DecodedWal {
    let mut chunks = Vec::new();
    let mut meta_frames = Vec::new();
    if raw.len() < 8 || &raw[..4] != WAL_MAGIC {
        return (chunks, meta_frames);
    }
    let version = u32::from_le_bytes(raw[4..8].try_into().expect("4B"));
    if version != WAL_VERSION {
        return (chunks, meta_frames);
    }
    let mut cur = &raw[8..];
    while cur.len() >= 1 + 32 + 4 + 8 {
        let alg_byte = cur[0];
        let hash_bytes: [u8; 32] = cur[1..33].try_into().expect("32B");
        let len = u32::from_le_bytes(cur[33..37].try_into().expect("4B")) as usize;
        let rec_len = match (37usize).checked_add(len).and_then(|n| n.checked_add(8)) {
            Some(n) if n <= cur.len() => n,
            _ => break, // torn tail record
        };
        let payload = &cur[37..37 + len];
        let tag: [u8; 8] = cur[37 + len..rec_len].try_into().expect("8B");
        if wal_tag(alg_byte, &hash_bytes, payload) != tag {
            break; // corrupt / torn tail record
        }
        if alg_byte == WAL_META_TAG {
            meta_frames.push(payload.to_vec());
        } else if let Ok(alg) = AlgorithmId::from_u8(alg_byte) {
            chunks.push((
                TreeHash::with_algorithm_id(alg, hash_bytes),
                payload.to_vec(),
            ));
        } else {
            break;
        }
        cur = &cur[rec_len..];
    }
    (chunks, meta_frames)
}

fn remove_wal_if_exists(dir: &Path) -> Result<(), ProtectedSlabError> {
    let wal_path = dir.join(ACTIVE_WAL_FILE);
    if wal_path.exists() {
        fs::remove_file(&wal_path).map_err(io_at(&wal_path))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn linux_4k_page_large_chunk_threshold_packs_up_to_64kib() {
        // Linux 4 KiB kernel with 64 MiB small-slab capacity must pack 4-64 KiB chunks into
        // contiguous small slabs rather than spawning 1-chunk slabs per 4 KiB record.
        assert_eq!(compute_large_chunk_threshold(64 << 20, 4096), 64 << 10);
        // Default 1 MiB small-slab capacity on Linux 4 KiB also gives 64 KiB threshold.
        assert_eq!(compute_large_chunk_threshold(1 << 20, 4096), 64 << 10);
        // Smaller test slab capacity (64 KiB) scales cleanly to capacity / 4 = 16 KiB.
        assert_eq!(compute_large_chunk_threshold(64 << 10, 4096), 16 << 10);
        // macOS 16 KiB page with 64 MiB small-slab capacity also gives 64 KiB.
        assert_eq!(compute_large_chunk_threshold(64 << 20, 16_384), 64 << 10);
        // 64 KiB page kernel clamps up to page_size.
        assert_eq!(compute_large_chunk_threshold(64 << 10, 65_536), 65_536);
    }
}
