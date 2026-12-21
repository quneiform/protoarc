//! `MmapSealedStore`: a [`BlockStore`] whose committed chunks live in `mmap` slabs the OS holds
//! read-only.
//!
//! # Sealing
//!
//! - A chunk of at least one page gets a dedicated page-aligned slab, sealed when it is committed.
//! - Smaller chunks pack, 8-byte aligned, into one active slab. They become readable without a
//!   copy only once that slab is sealed: when the next chunk does not fit, or on
//!   [`MmapSealedStore::flush`]. Until then [`MmapSealedStore::chunk`] refuses them with
//!   [`SealedStoreError::Pending`], and [`BlockStore::get`] copies them out of the active slab
//!   under the writer lock. A read never seals a slab.
//!
//! A reader therefore never sees a page that is still writable, and sealing never changes the
//! protection of a page a writer is filling.
//!
//! Every sealed slab is published through a fresh `PROT_READ` mapping of a read-only descriptor,
//! never through the mapping the writer filled. The kernel then refuses `mprotect(PROT_WRITE)` on
//! it, in this process as in any other, and a freshly sealed slab carries the same guarantee as one
//! mapped again by [`MmapSealedStore::open`].
//!
//! # Persistence & Zero-RAM Index (`PASI` v2)
//!
//! Each sealed slab is `slabs/<slab_id>.bin` plus `slabs/<slab_id>.idx`. `PASI` v2 `.idx` files
//! store sorted 56-byte `(alg, hash, offset, len)` entries followed by an inline 10-bit-per-key
//! Bloom filter and are mapped `PROT_READ` directly on [`MmapSealedStore::open`] in `O(#slabs)`
//! time with near-zero heap allocation. Legacy `PASI` v1 `.idx` files remain readable.
//!
//! For low-latency per-block durability without sealing a new `0444` slab on every block, callers
//! may call [`MmapSealedStore::sync_active`], which appends newly written active-slab chunks to
//! `<dir>/active.wal` with a single `sync_data()` barrier and replays them automatically on
//! crash recovery; sealing a full slab or calling [`MmapSealedStore::flush`] commits an immutable
//! `0444` `PASI` v2 slab and truncates `active.wal`.

use std::collections::{HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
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
const IDX_VERSION_V1: u32 = 1;
const IDX_VERSION_V2: u32 = 2;
const IDX_V1_HEADER_LEN: usize = 24;
const IDX_V2_HEADER_LEN: usize = 32;
const IDX_ENTRY_LEN: usize = 56;
const GLOBAL_IDX_MAGIC: &[u8; 4] = b"PASG";
const GLOBAL_IDX_VERSION_V1: u32 = 1;
const GLOBAL_IDX_HEADER_LEN: usize = 40;
const GLOBAL_PREFIX_SLOTS: usize = 65_537;
const GLOBAL_PREFIX_BYTES: usize = GLOBAL_PREFIX_SLOTS * 8;
const GLOBAL_ENTRIES_OFFSET: usize = GLOBAL_IDX_HEADER_LEN + GLOBAL_PREFIX_BYTES;
const GLOBAL_ENTRY_LEN: usize = 64;
const WAL_MAGIC: &[u8; 4] = b"PAWL";
const WAL_RECORD_HEADER_LEN: usize = 4 + 1 + 32 + 4; // magic + alg + hash + u32 len
const DEFAULT_SMALL_SLAB_CAPACITY: usize = 1 << 20;

/// Errors from opening, writing, or reading a [`MmapSealedStore`].
#[non_exhaustive]
#[derive(Debug, Error)]
pub enum SealedStoreError {
    #[error("sealed store I/O error at {path}: {source}")]
    Io { path: PathBuf, source: io::Error },
    #[error("{op} failed: {source}")]
    Os { op: &'static str, source: io::Error },
    #[error("sealed store directory {0} is already open in another MmapSealedStore")]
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
    #[error("a MmapSealedStore lock was poisoned by a panicking thread")]
    Poisoned,
    #[error("chunk {0:?} is committed but its slab is not sealed yet; flush to read it")]
    Pending(TreeHash),
    #[error(
        "sealing a slab failed earlier ({0}); the store refuses writes and the chunks that slab \
         held are lost"
    )]
    SealFailed(String),
    #[error(transparent)]
    Slab(#[from] SlabError),
}

fn io_at(path: &Path) -> impl FnOnce(io::Error) -> SealedStoreError + '_ {
    move |source| SealedStoreError::Io {
        path: path.to_path_buf(),
        source,
    }
}

#[cfg(target_os = "linux")]
fn os(op: &'static str) -> SealedStoreError {
    SealedStoreError::Os {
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
    /// `Memfd` on Linux, `File` elsewhere.
    fn default() -> Self {
        #[cfg(target_os = "linux")]
        {
            Self::Memfd
        }
        #[cfg(not(target_os = "linux"))]
        {
            Self::File
        }
    }
}

/// Options for [`MmapSealedStore::open_with`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MmapSealedOptions {
    /// Bytes reserved for each slab that packs small chunks, rounded up to the page size.
    pub small_slab_capacity: usize,
    /// How slabs are filled and sealed. Choosing `Memfd` where `memfd_create` fails is an error.
    pub backing: SlabBacking,
}

impl Default for MmapSealedOptions {
    fn default() -> Self {
        Self {
            small_slab_capacity: DEFAULT_SMALL_SLAB_CAPACITY,
            backing: SlabBacking::default(),
        }
    }
}

impl MmapSealedStore {
    /// Compute the threshold above which a single chunk gets its own dedicated slab.
    ///
    /// When `small_capacity <= DEFAULT_SMALL_SLAB_CAPACITY` (`1 MiB`), preserves the legacy
    /// `page_size` threshold (so single-page chunks seal immediately). When callers configure a
    /// larger `small_slab_capacity` (e.g. `16 MiB`–`64 MiB` for multi-GiB stores), packs chunks
    /// up to `small_capacity / 8` (at most `1 MiB`) into shared slabs so `4 KiB`-page Linux hosts
    /// do not spawn hundreds of thousands of single-chunk slabs or exhaust `vm.max_map_count`.
    #[inline]
    fn dedicated_threshold(&self) -> usize {
        if self.small_capacity > DEFAULT_SMALL_SLAB_CAPACITY {
            (self.small_capacity / 8).clamp(self.page_size, DEFAULT_SMALL_SLAB_CAPACITY)
        } else {
            self.page_size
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

#[derive(Clone)]
struct Located {
    slab: Arc<SlabPin>,
    slab_id: u64,
    leaf: LeafRef,
}

#[inline]
fn bloom_hashes(hash: &TreeHash) -> (u64, u64) {
    let b = hash.as_bytes();
    let h1 = u64::from_le_bytes(b[0..8].try_into().expect("8 bytes"))
        ^ u64::from(hash.algorithm_id().as_u8());
    let h2 = u64::from_le_bytes(b[8..16].try_into().expect("8 bytes")) | 1;
    (h1, h2)
}

#[inline]
fn bloom_bytes_for_count(count: usize) -> usize {
    // 10 bits per key (~0.8% false positive rate at k = 7), power-of-two byte length >= 64.
    let raw = count.saturating_mul(10).div_ceil(8).max(64);
    raw.next_power_of_two()
}

struct MmappedV2Slab {
    slab_id: u64,
    slab: Arc<SlabPin>,
    data_len: usize,
    idx_map: Mmap,
    count: usize,
    bloom_offset: usize,
    bloom_mask: usize,
}

impl MmappedV2Slab {
    #[inline]
    fn bloom_may_contain(&self, hash: &TreeHash) -> bool {
        let (h1, h2) = bloom_hashes(hash);
        let bloom = &self.idx_map[self.bloom_offset..];
        for i in 0..7u64 {
            let bit = (h1.wrapping_add(i.wrapping_mul(h2)) as usize) & self.bloom_mask;
            if (bloom[bit >> 3] & (1u8 << (bit & 7))) == 0 {
                return false;
            }
        }
        true
    }

    fn lookup(&self, hash: &TreeHash) -> Option<Located> {
        if self.count == 0 || !self.bloom_may_contain(hash) {
            return None;
        }
        let mut target_key = [0u8; 33];
        target_key[0] = hash.algorithm_id().as_u8();
        target_key[1..33].copy_from_slice(hash.as_bytes());

        let entries = &self.idx_map[IDX_V2_HEADER_LEN..self.bloom_offset];
        let mut lo = 0usize;
        let mut hi = self.count;
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let at = mid * IDX_ENTRY_LEN;
            let entry_key = &entries[at..at + 33];
            match entry_key.cmp(&target_key) {
                std::cmp::Ordering::Less => lo = mid + 1,
                std::cmp::Ordering::Greater => hi = mid,
                std::cmp::Ordering::Equal => {
                    let offset = u64::from_le_bytes(
                        entries[at + 40..at + 48].try_into().expect("8 bytes"),
                    ) as usize;
                    let len = u64::from_le_bytes(
                        entries[at + 48..at + 56].try_into().expect("8 bytes"),
                    ) as usize;
                    if offset.checked_add(len).is_none_or(|end| end > self.data_len) {
                        return None;
                    }
                    return Some(Located {
                        slab: Arc::clone(&self.slab),
                        slab_id: self.slab_id,
                        leaf: LeafRef {
                            offset,
                            len,
                            tree_hash: *hash,
                        },
                    });
                }
            }
        }
        None
    }
    fn contains_key(&self, hash: &TreeHash) -> bool {
        if self.count == 0 || !self.bloom_may_contain(hash) {
            return false;
        }
        let mut target_key = [0u8; 33];
        target_key[0] = hash.algorithm_id().as_u8();
        target_key[1..33].copy_from_slice(hash.as_bytes());
        let entries = &self.idx_map[IDX_V2_HEADER_LEN..self.bloom_offset];
        let mut lo = 0usize;
        let mut hi = self.count;
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let at = mid * IDX_ENTRY_LEN;
            match entries[at..at + 33].cmp(&target_key) {
                std::cmp::Ordering::Less => lo = mid + 1,
                std::cmp::Ordering::Greater => hi = mid,
                std::cmp::Ordering::Equal => return true,
            }
        }
        false
    }
}

/// A single `PROT_READ`-mmapped global index (`PASG` v1) covering all slabs with
/// `slab_id <= max_slab_id`, providing `O(1)` Bloom negative rejection and 16-bit
/// hash-prefix bucketed binary search (~8 comparisons at 22M chunks).
struct MmappedGlobalIndex {
    max_slab_id: u64,
    count: usize,
    idx_map: Mmap,
    bloom_offset: usize,
    bloom_mask: usize,
}

impl MmappedGlobalIndex {
    #[inline]
    fn bloom_may_contain(&self, hash: &TreeHash) -> bool {
        let (h1, h2) = bloom_hashes(hash);
        let bloom = &self.idx_map[self.bloom_offset..];
        for i in 0..7u64 {
            let bit = (h1.wrapping_add(i.wrapping_mul(h2)) as usize) & self.bloom_mask;
            if (bloom[bit >> 3] & (1u8 << (bit & 7))) == 0 {
                return false;
            }
        }
        true
    }

    #[inline]
    fn bucket_range(&self, hash: &TreeHash) -> (usize, usize) {
        let b = hash.as_bytes();
        let bucket = u16::from_be_bytes([b[0], b[1]]) as usize;
        let p_off = GLOBAL_IDX_HEADER_LEN + bucket * 8;
        let lo = u64::from_le_bytes(
            self.idx_map[p_off..p_off + 8]
                .try_into()
                .expect("8 bytes"),
        ) as usize;
        let hi = u64::from_le_bytes(
            self.idx_map[p_off + 8..p_off + 16]
                .try_into()
                .expect("8 bytes"),
        ) as usize;
        (lo, hi)
    }

    fn find_entry(&self, hash: &TreeHash) -> Option<(u64, usize, usize)> {
        if self.count == 0 || !self.bloom_may_contain(hash) {
            return None;
        }
        let target_bytes = hash.as_bytes();
        let target_alg = hash.algorithm_id().as_u8();
        let (mut lo, mut hi) = self.bucket_range(hash);
        let entries = &self.idx_map[GLOBAL_ENTRIES_OFFSET..self.bloom_offset];
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let at = mid * GLOBAL_ENTRY_LEN;
            match entries[at..at + 32]
                .cmp(target_bytes)
                .then_with(|| entries[at + 32].cmp(&target_alg))
            {
                std::cmp::Ordering::Less => lo = mid + 1,
                std::cmp::Ordering::Greater => hi = mid,
                std::cmp::Ordering::Equal => {
                    let slab_id = u64::from_le_bytes(
                        entries[at + 40..at + 48].try_into().expect("8 bytes"),
                    );
                    let offset = u64::from_le_bytes(
                        entries[at + 48..at + 56].try_into().expect("8 bytes"),
                    ) as usize;
                    let len = u64::from_le_bytes(
                        entries[at + 56..at + 64].try_into().expect("8 bytes"),
                    ) as usize;
                    return Some((slab_id, offset, len));
                }
            }
        }
        None
    }

    #[inline]
    fn contains_key(&self, hash: &TreeHash) -> bool {
        self.find_entry(hash).is_some()
    }

    fn lookup(
        &self,
        hash: &TreeHash,
        slabs_by_id: &HashMap<u64, (Arc<SlabPin>, usize)>,
    ) -> Option<Located> {
        let (slab_id, offset, len) = self.find_entry(hash)?;
        let (slab, data_len) = slabs_by_id.get(&slab_id)?;
        if offset.checked_add(len).is_none_or(|end| end > *data_len) {
            return None;
        }
        Some(Located {
            slab: Arc::clone(slab),
            slab_id,
            leaf: LeafRef {
                offset,
                len,
                tree_hash: *hash,
            },
        })
    }
}

struct SealedIndex {
    slabs_by_id: HashMap<u64, (Arc<SlabPin>, usize)>,
    global: Option<MmappedGlobalIndex>,
    v2_slabs: Vec<MmappedV2Slab>,
    legacy_v1: HashMap<TreeHash, Located>,
    total_entries: usize,
}

impl SealedIndex {
    fn new() -> Self {
        Self {
            slabs_by_id: HashMap::new(),
            global: None,
            v2_slabs: Vec::new(),
            legacy_v1: HashMap::new(),
            total_entries: 0,
        }
    }

    #[inline]
    fn len(&self) -> usize {
        self.total_entries
    }

    fn get(&self, hash: &TreeHash) -> Option<Located> {
        // Search newest-to-oldest delta slabs first, then O(1) global index.
        for slab in self.v2_slabs.iter().rev() {
            if let Some(found) = slab.lookup(hash) {
                return Some(found);
            }
        }
        if let Some(global) = &self.global
            && let Some(found) = global.lookup(hash, &self.slabs_by_id)
        {
            return Some(found);
        }
        if !self.legacy_v1.is_empty() {
            return self.legacy_v1.get(hash).cloned();
        }
        None
    }

    #[inline]
    fn contains_key(&self, hash: &TreeHash) -> bool {
        for slab in self.v2_slabs.iter().rev() {
            if slab.contains_key(hash) {
                return true;
            }
        }
        if let Some(global) = &self.global
            && global.contains_key(hash)
        {
            return true;
        }
        !self.legacy_v1.is_empty() && self.legacy_v1.contains_key(hash)
    }

    fn push_v2_slab(&mut self, slab: MmappedV2Slab) {
        self.slabs_by_id
            .insert(slab.slab_id, (Arc::clone(&slab.slab), slab.data_len));
        self.total_entries = self.total_entries.saturating_add(slab.count);
        self.v2_slabs.push(slab);
    }
}

/// The slab being filled. Nothing in it is readable zero-copy until it is sealed.
struct Active {
    id: u64,
    map: MmapMut,
    /// The slab file for `File` backing, the `memfd` for `Memfd` backing.
    fd: File,
    cursor: usize,
    entries: Vec<(TreeHash, usize, usize)>,
    /// `hash -> (offset, len)` of the chunks written so far.
    pending: HashMap<TreeHash, (usize, usize)>,
    /// Number of prefix entries already synced to `active.wal`.
    wal_synced: usize,
}

impl Active {
    fn fits(&self, len: usize) -> bool {
        self.cursor.next_multiple_of(ALIGNMENT) + len <= self.map.len()
    }

    fn write(&mut self, hash: TreeHash, bytes: &[u8]) {
        let offset = self.cursor.next_multiple_of(ALIGNMENT);
        self.map[offset..offset + bytes.len()].copy_from_slice(bytes);
        self.cursor = offset + bytes.len();
        self.pending.insert(hash, (offset, bytes.len()));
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
    wal: Option<File>,
    failed: Option<SealFailure>,
}

impl Writer {
    fn refuse_writes(&self) -> Result<(), SealedStoreError> {
        match &self.failed {
            Some(f) => Err(SealedStoreError::SealFailed(f.reason.clone())),
            None => Ok(()),
        }
    }

    fn refuse_lost(&self, hash: &TreeHash) -> Result<(), SealedStoreError> {
        match &self.failed {
            Some(f) if f.lost.contains(hash) => Err(SealedStoreError::SealFailed(f.reason.clone())),
            _ => Ok(()),
        }
    }
}

/// A content-addressed [`BlockStore`] of chunks in `PROT_READ` slabs, read without copying.
///
/// [`MmapSealedStore::chunk`] returns a [`FrozenLeaf`] borrowing the sealed mapping. The
/// [`BlockStore::get`] signature returns an owned `Arc<[u8]>`, so that path copies.
///
/// Writes are serialised on one writer lock. A read of a sealed chunk takes only the index read
/// lock and probes the `PROT_READ`-mmapped `PASI` v2 Bloom + sorted index with zero heap lookup
/// structures.
pub struct MmapSealedStore {
    slabs: PathBuf,
    wal_path: PathBuf,
    global_idx_path: PathBuf,
    page_size: usize,
    small_capacity: usize,
    backing: SlabBacking,
    index: RwLock<SealedIndex>,
    writer: Mutex<Writer>,
    _lock: File,
}

impl std::fmt::Debug for MmapSealedStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MmapSealedStore")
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

impl MmapSealedStore {
    /// Open (or create) the store in `dir` with default options.
    pub fn open(dir: impl AsRef<Path>) -> Result<Self, SealedStoreError> {
        Self::open_with(dir, MmapSealedOptions::default())
    }

    /// Open (or create) the store in `dir`, mapping every committed slab and `PASI` v2 index `PROT_READ`.
    pub fn open_with(
        dir: impl AsRef<Path>,
        options: MmapSealedOptions,
    ) -> Result<Self, SealedStoreError> {
        let dir = dir.as_ref();
        let page_size = page_size();
        if options.small_slab_capacity < page_size {
            return Err(SealedStoreError::SmallSlabCapacity {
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
                return Err(SealedStoreError::Locked(dir.to_path_buf()));
            }
            return Err(SealedStoreError::Io {
                path: lock_path,
                source: err,
            });
        }

        #[cfg(target_os = "linux")]
        if options.backing == SlabBacking::Memfd {
            drop(memfd_read_only(&memfd()?)?);
        }

        let global_idx_path = dir.join("global.idx");
        let (index, next_id) = load(&slabs, &global_idx_path)?;
        let wal_path = dir.join("active.wal");

        let store = Self {
            slabs,
            wal_path: wal_path.clone(),
            global_idx_path,
            page_size,
            small_capacity,
            backing: options.backing,
            index: RwLock::new(index),
            writer: Mutex::new(Writer {
                next_id,
                active: None,
                wal: None,
                failed: None,
            }),
            _lock: lock,
        };

        // Crash recovery: replay any complete WAL records from `<dir>/active.wal` and seal them.
        if wal_path.is_file() {
            let meta = fs::metadata(&wal_path).map_err(io_at(&wal_path))?;
            if meta.len() > 0 {
                store.recover_wal(&wal_path)?;
            }
        }

        Ok(store)
    }

    fn recover_wal(&self, wal_path: &Path) -> Result<(), SealedStoreError> {
        let mut buf = Vec::new();
        File::open(wal_path)
            .and_then(|mut f| f.read_to_end(&mut buf))
            .map_err(io_at(wal_path))?;
        let mut pos = 0usize;
        let mut recovered = Vec::new();
        while pos + WAL_RECORD_HEADER_LEN <= buf.len() {
            if &buf[pos..pos + 4] != WAL_MAGIC {
                break;
            }
            let Ok(alg) = AlgorithmId::from_u8(buf[pos + 4]) else {
                break;
            };
            let hash_bytes: [u8; 32] = buf[pos + 5..pos + 37].try_into().expect("32 bytes");
            let len = u32::from_le_bytes(buf[pos + 37..pos + 41].try_into().expect("4 bytes"))
                as usize;
            let data_start = pos + WAL_RECORD_HEADER_LEN;
            let Some(data_end) = data_start.checked_add(len) else {
                break;
            };
            if data_end > buf.len() {
                break;
            }
            let hash = TreeHash::with_algorithm_id(alg, hash_bytes);
            recovered.push((hash, Arc::<[u8]>::from(&buf[data_start..data_end])));
            pos = data_end;
        }
        if !recovered.is_empty() {
            self.commit_batch(&recovered)?;
            self.flush()?;
        }
        // Truncate/remove recovered WAL.
        let _ = fs::remove_file(wal_path);
        Ok(())
    }

    /// The page size slabs are aligned to; chunks of at least this length get their own slab.
    pub fn page_size(&self) -> usize {
        self.page_size
    }

    pub fn backing(&self) -> SlabBacking {
        self.backing
    }

    /// Number of sealed chunks. Chunks still in the active slab are not counted, though
    /// [`BlockStore::contains`] reports them.
    pub fn len(&self) -> Result<usize, SealedStoreError> {
        Ok(self.index_read()?.len())
    }

    pub fn is_empty(&self) -> Result<bool, SealedStoreError> {
        Ok(self.len()? == 0)
    }

    /// Commit `bytes` under `hash`. A chunk of at least one page is sealed before this returns;
    /// a smaller one is sealed with its slab.
    pub fn commit(&self, hash: TreeHash, bytes: &[u8]) -> Result<(), SealedStoreError> {
        if self.index_read()?.contains_key(&hash) {
            return Ok(());
        }
        let mut w = self.writer.lock().map_err(|_| SealedStoreError::Poisoned)?;
        w.refuse_writes()?;
        self.commit_locked(&mut w, hash, bytes)
    }

    /// Commit a batch of `(hash, bytes)` pairs under a single writer lock acquisition.
    pub fn commit_batch(&self, blocks: &[(TreeHash, Arc<[u8]>)]) -> Result<(), SealedStoreError> {
        if blocks.is_empty() {
            return Ok(());
        }
        let mut w = self.writer.lock().map_err(|_| SealedStoreError::Poisoned)?;
        w.refuse_writes()?;
        for (hash, bytes) in blocks {
            self.commit_locked(&mut w, *hash, bytes)?;
        }
        Ok(())
    }

    fn commit_locked(
        &self,
        w: &mut Writer,
        hash: TreeHash,
        bytes: &[u8],
    ) -> Result<(), SealedStoreError> {
        if self.index_read()?.contains_key(&hash)
            || w.active
                .as_ref()
                .is_some_and(|a| a.pending.contains_key(&hash))
        {
            return Ok(());
        }
        if bytes.len() >= self.dedicated_threshold() {
            let id = take_id(w);
            let mut slab = self.new_slab(id, bytes.len().next_multiple_of(self.page_size))?;
            slab.write(hash, bytes);
            return self.seal(slab);
        }
        if !w.active.as_ref().is_some_and(|a| a.fits(bytes.len())) {
            if let Some(full) = w.active.take() {
                self.seal_small(w, full)?;
                self.truncate_wal_locked(w)?;
            }
            let id = take_id(w);
            w.active = Some(self.new_slab(id, self.small_capacity)?);
        }
        w.active
            .as_mut()
            .expect("active slab was just ensured")
            .write(hash, bytes);
        Ok(())
    }

    /// Make all pending active-slab chunks crash-durable with a single `sync_data()` WAL append
    /// without sealing a new `0444` slab on every block.
    ///
    /// When the active slab fills or [`MmapSealedStore::flush`] is called, the slab is sealed into
    /// an immutable `0444` `PASI` v2 slab and `active.wal` is truncated.
    pub fn sync_active(&self) -> Result<(), SealedStoreError> {
        let mut w = self.writer.lock().map_err(|_| SealedStoreError::Poisoned)?;
        w.refuse_writes()?;
        let Some(ref mut active) = w.active else {
            return Ok(());
        };
        if active.wal_synced >= active.entries.len() {
            return Ok(());
        }

        let new_entries = &active.entries[active.wal_synced..];
        let total_bytes: usize = new_entries
            .iter()
            .map(|(_, _, len)| WAL_RECORD_HEADER_LEN + *len)
            .sum();
        let mut buf = Vec::with_capacity(total_bytes);
        for &(hash, offset, len) in new_entries {
            buf.extend_from_slice(WAL_MAGIC);
            buf.push(hash.algorithm_id().as_u8());
            buf.extend_from_slice(hash.as_bytes());
            buf.extend_from_slice(&(len as u32).to_le_bytes());
            buf.extend_from_slice(&active.map[offset..offset + len]);
        }
        let synced_up_to = active.entries.len();

        let wal_file = match w.wal.as_mut() {
            Some(f) => f,
            None => {
                let f = OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(&self.wal_path)
                    .map_err(io_at(&self.wal_path))?;
                w.wal = Some(f);
                w.wal.as_mut().expect("wal just opened")
            }
        };
        wal_file.write_all(&buf).map_err(io_at(&self.wal_path))?;
        wal_file.sync_data().map_err(io_at(&self.wal_path))?;
        if let Some(ref mut active) = w.active {
            active.wal_synced = synced_up_to;
        }
        Ok(())
    }

    fn truncate_wal_locked(&self, w: &mut Writer) -> Result<(), SealedStoreError> {
        if let Some(wal) = w.wal.take() {
            let _ = wal.set_len(0);
            drop(wal);
            let _ = fs::remove_file(&self.wal_path);
        } else if self.wal_path.exists() {
            let _ = fs::remove_file(&self.wal_path);
        }
        Ok(())
    }

    /// Seal the active slab, making every committed chunk readable zero-copy and durable.
    pub fn flush(&self) -> Result<(), SealedStoreError> {
        let mut w = self.writer.lock().map_err(|_| SealedStoreError::Poisoned)?;
        w.refuse_writes()?;
        match w.active.take() {
            Some(active) => {
                self.seal_small(&mut w, active)?;
                self.truncate_wal_locked(&mut w)?;
                Ok(())
            }
            None => Ok(()),
        }
    }

    /// Compact all sealed `PASI` v2 per-slab `.idx` files into a single `PROT_READ`-mmapped
    /// `<dir>/global.idx` (`PASG` v1) with a 16-bit hash-prefix offset table and a single global
    /// 10-bit/key Bloom filter.
    ///
    /// After compaction, both `contains_key` and `get` are `O(1)` across all compacted slabs
    /// (1 Bloom check + 1 bucketed binary search) regardless of how many slabs exist on disk,
    /// and cold reopen maps `global.idx` directly without opening covered per-slab `.idx` files.
    pub fn compact_index(&self) -> Result<(), SealedStoreError> {
        let _w = self.writer.lock().map_err(|_| SealedStoreError::Poisoned)?;
        let (entries, max_slab_id) = {
            let idx = self.index_read()?;
            if idx.v2_slabs.is_empty() {
                return Ok(());
            }
            let total_est = idx.total_entries.saturating_sub(idx.legacy_v1.len());
            let mut entries: Vec<([u8; 32], u8, u64, u64, u64)> = Vec::with_capacity(total_est);
            let mut max_slab_id = idx.global.as_ref().map_or(0u64, |g| g.max_slab_id);

            if let Some(g) = &idx.global {
                let raw = &g.idx_map[GLOBAL_ENTRIES_OFFSET..g.bloom_offset];
                for i in 0..g.count {
                    let at = i * GLOBAL_ENTRY_LEN;
                    let hash: [u8; 32] = raw[at..at + 32].try_into().expect("32 bytes");
                    let alg = raw[at + 32];
                    let slab_id = u64::from_le_bytes(raw[at + 40..at + 48].try_into().expect("8"));
                    let offset = u64::from_le_bytes(raw[at + 48..at + 56].try_into().expect("8"));
                    let len = u64::from_le_bytes(raw[at + 56..at + 64].try_into().expect("8"));
                    entries.push((hash, alg, slab_id, offset, len));
                }
            }
            for slab in &idx.v2_slabs {
                max_slab_id = max_slab_id.max(slab.slab_id);
                let raw = &slab.idx_map[IDX_V2_HEADER_LEN..slab.bloom_offset];
                for i in 0..slab.count {
                    let at = i * IDX_ENTRY_LEN;
                    let alg = raw[at];
                    let hash: [u8; 32] = raw[at + 1..at + 33].try_into().expect("32 bytes");
                    let offset = u64::from_le_bytes(raw[at + 40..at + 48].try_into().expect("8"));
                    let len = u64::from_le_bytes(raw[at + 48..at + 56].try_into().expect("8"));
                    entries.push((hash, alg, slab.slab_id, offset, len));
                }
            }
            (entries, max_slab_id)
        };

        let new_global = write_and_map_global_index(&self.global_idx_path, max_slab_id, entries)?;
        let mut idx = self.index.write().map_err(|_| SealedStoreError::Poisoned)?;
        idx.total_entries = new_global.count.saturating_add(idx.legacy_v1.len());
        idx.global = Some(new_global);
        idx.v2_slabs.clear();
        Ok(())
    }

    /// Borrow the sealed chunk stored under `hash` without copying it.
    ///
    /// A chunk still in the active slab is refused with [`SealedStoreError::Pending`]: it has no
    /// read-only page to borrow until its slab is sealed. [`BlockStore::get`] copies it instead.
    pub fn chunk(&self, hash: &TreeHash) -> Result<Option<FrozenLeaf>, SealedStoreError> {
        if let Some(found) = self.index_read()?.get(hash) {
            return Ok(Some(found.slab.leaf(found.leaf)?));
        }
        let w = self.writer.lock().map_err(|_| SealedStoreError::Poisoned)?;
        if let Some(found) = self.index_read()?.get(hash) {
            return Ok(Some(found.slab.leaf(found.leaf)?));
        }
        w.refuse_lost(hash)?;
        if w.active
            .as_ref()
            .is_some_and(|a| a.pending.contains_key(hash))
        {
            return Err(SealedStoreError::Pending(*hash));
        }
        Ok(None)
    }

    /// Copy the chunk under `hash`, sealed or still in the active slab. Never seals a slab.
    fn copy_chunk(&self, hash: &TreeHash) -> Result<Option<Arc<[u8]>>, SealedStoreError> {
        let copy = |found: Located| -> Result<Arc<[u8]>, SealedStoreError> {
            Ok(Arc::from(found.slab.leaf(found.leaf)?.as_bytes()))
        };
        if let Some(found) = self.index_read()?.get(hash) {
            return copy(found).map(Some);
        }
        let w = self.writer.lock().map_err(|_| SealedStoreError::Poisoned)?;
        if let Some(found) = self.index_read()?.get(hash) {
            return copy(found).map(Some);
        }
        w.refuse_lost(hash)?;
        Ok(w.active.as_ref().and_then(|a| {
            a.pending
                .get(hash)
                .map(|&(offset, len)| Arc::from(&a.map[offset..offset + len]))
        }))
    }

    /// Where the sealed chunk under `hash` lives, without sealing the active slab.
    pub fn location(&self, hash: &TreeHash) -> Result<Option<ChunkLocation>, SealedStoreError> {
        Ok(self.index_read()?.get(hash).map(|found| ChunkLocation {
            slab_id: found.slab_id,
            offset: found.leaf.offset,
            len: found.leaf.len,
        }))
    }

    fn index_read(&self) -> Result<std::sync::RwLockReadGuard<'_, SealedIndex>, SealedStoreError> {
        self.index.read().map_err(|_| SealedStoreError::Poisoned)
    }

    fn bin_path(&self, id: u64) -> PathBuf {
        self.slabs.join(format!("{id:016x}.bin"))
    }

    fn new_slab(&self, id: u64, capacity: usize) -> Result<Active, SealedStoreError> {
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
            .map_err(|source| SealedStoreError::Os {
                op: "slab ftruncate",
                source,
            })?;
        // SAFETY: the descriptor is private to this store until the slab is sealed.
        let map = unsafe { MmapOptions::new().len(capacity).map_mut(&fd) }.map_err(|source| {
            SealedStoreError::Os {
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
            pending: HashMap::new(),
            wal_synced: 0,
        })
    }

    /// Seal a slab of small chunks. If that fails, every chunk it held is lost, so the store
    /// refuses further writes and reports the failure on reads of those chunks.
    fn seal_small(&self, w: &mut Writer, active: Active) -> Result<(), SealedStoreError> {
        let lost: HashSet<TreeHash> = active.pending.keys().copied().collect();
        self.seal(active).inspect_err(|e| {
            w.failed = Some(SealFailure {
                reason: e.to_string(),
                lost,
            });
        })
    }

    /// Seal `active` read-only, commit sorted `PASI` v2 `.idx`, then publish to readers.
    fn seal(&self, active: Active) -> Result<(), SealedStoreError> {
        let Active {
            id,
            map,
            fd,
            cursor,
            entries,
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
                // Unmap before truncating: no mapping may reach past the new end of the file.
                drop(map);
                fd.set_len(used as u64).map_err(io_at(&bin))?;
                fd.set_permissions(fs::Permissions::from_mode(0o444))
                    .map_err(io_at(&bin))?;
                fd.sync_data().map_err(io_at(&bin))?;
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
                file.sync_data().map_err(io_at(&bin))?;
                drop(file);
                // F_SEAL_WRITE is refused while a writable shared mapping exists.
                drop(map);
                fd.set_len(used as u64)
                    .map_err(|source| SealedStoreError::Os {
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
                let (ro, ro_path) = memfd_read_only(&fd)?;
                drop(fd);
                map_read_only(&ro, used, &ro_path)?
            }
        };

        let (idx_map, sorted_count, bloom_offset, bloom_mask) =
            write_and_map_v2_index(&self.slabs, id, cursor, entries)?;

        let slab = SlabPin::from_sealed_map(sealed, cursor);
        let v2_slab = MmappedV2Slab {
            slab_id: id,
            slab,
            data_len: cursor,
            idx_map,
            count: sorted_count,
            bloom_offset,
            bloom_mask,
        };
        let mut index = self.index.write().map_err(|_| SealedStoreError::Poisoned)?;
        index.push_v2_slab(v2_slab);
        Ok(())
    }
}

/// Map the first `len` bytes of `file`, opened read-only, `PROT_READ`.
fn map_read_only(file: &File, len: usize, path: &Path) -> Result<Mmap, SealedStoreError> {
    // SAFETY: `file` is a sealed slab (0444 or write-sealed memfd).
    unsafe { MmapOptions::new().len(len).map(file) }.map_err(io_at(path))
}

impl Drop for MmapSealedStore {
    fn drop(&mut self) {
        let _ = self.flush();
    }
}

impl BlockStore for MmapSealedStore {
    fn get(&self, hash: &TreeHash) -> Result<Option<Arc<[u8]>>, StoreError> {
        Ok(self.copy_chunk(hash)?)
    }

    fn put(&self, hash: TreeHash, bytes: Arc<[u8]>) -> Result<(), StoreError> {
        Ok(self.commit(hash, &bytes)?)
    }

    fn put_many(&self, blocks: &[(TreeHash, Arc<[u8]>)]) -> Result<(), StoreError> {
        Ok(self.commit_batch(blocks)?)
    }

    fn contains(&self, hash: &TreeHash) -> Result<bool, StoreError> {
        if self.index_read()?.contains_key(hash) {
            return Ok(true);
        }
        let w = self.writer.lock().map_err(|_| SealedStoreError::Poisoned)?;
        if self.index_read()?.contains_key(hash) {
            return Ok(true);
        }
        w.refuse_lost(hash)?;
        Ok(w.active
            .as_ref()
            .is_some_and(|a| a.pending.contains_key(hash)))
    }
}

fn take_id(w: &mut Writer) -> u64 {
    let id = w.next_id;
    w.next_id += 1;
    id
}

#[cfg(target_os = "linux")]
fn memfd() -> Result<File, SealedStoreError> {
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

#[cfg(target_os = "linux")]
fn memfd_read_only(memfd: &File) -> Result<(File, PathBuf), SealedStoreError> {
    let path = PathBuf::from(format!("/proc/self/fd/{}", memfd.as_raw_fd()));
    let file = File::open(&path).map_err(io_at(&path))?;
    Ok((file, path))
}

/// Write sorted `PASI` v2 `<id>.idx` (with inline 10-bit/key Bloom filter) via temp-file rename,
/// then map it `PROT_READ` directly.
fn write_and_map_v2_index(
    slabs: &Path,
    id: u64,
    data_len: usize,
    mut entries: Vec<(TreeHash, usize, usize)>,
) -> Result<(Mmap, usize, usize, usize), SealedStoreError> {
    entries.sort_unstable_by(|a, b| {
        a.0.algorithm_id()
            .as_u8()
            .cmp(&b.0.algorithm_id().as_u8())
            .then_with(|| a.0.as_bytes().cmp(b.0.as_bytes()))
    });
    // Deduplicate identical hashes within the slab, checking length conflict.
    let mut deduped: Vec<(TreeHash, usize, usize)> = Vec::with_capacity(entries.len());
    for (hash, offset, len) in entries {
        if let Some(prev) = deduped.last()
            && prev.0 == hash
        {
            if prev.2 != len {
                return Err(SealedStoreError::LengthConflict {
                    hash,
                    first: prev.2,
                    second: len,
                });
            }
            continue;
        }
        deduped.push((hash, offset, len));
    }

    let count = deduped.len();
    let bloom_bytes = bloom_bytes_for_count(count);
    let bloom_offset = IDX_V2_HEADER_LEN + count * IDX_ENTRY_LEN;
    let bloom_mask = (bloom_bytes * 8) - 1;

    let mut buf = vec![0u8; bloom_offset + bloom_bytes];
    buf[0..4].copy_from_slice(IDX_MAGIC);
    buf[4..8].copy_from_slice(&IDX_VERSION_V2.to_le_bytes());
    buf[8..16].copy_from_slice(&(data_len as u64).to_le_bytes());
    buf[16..24].copy_from_slice(&(count as u64).to_le_bytes());
    buf[24..32].copy_from_slice(&(bloom_bytes as u64).to_le_bytes());

    let (entries_part, bloom) = buf.split_at_mut(bloom_offset);
    for (i, (hash, offset, len)) in deduped.iter().enumerate() {
        let at = IDX_V2_HEADER_LEN + i * IDX_ENTRY_LEN;
        entries_part[at] = hash.algorithm_id().as_u8();
        entries_part[at + 1..at + 33].copy_from_slice(hash.as_bytes());
        entries_part[at + 40..at + 48].copy_from_slice(&(*offset as u64).to_le_bytes());
        entries_part[at + 48..at + 56].copy_from_slice(&(*len as u64).to_le_bytes());

        let (h1, h2) = bloom_hashes(hash);
        for k in 0..7u64 {
            let bit = (h1.wrapping_add(k.wrapping_mul(h2)) as usize) & bloom_mask;
            bloom[bit >> 3] |= 1u8 << (bit & 7);
        }
    }

    let tmp = slabs.join(format!("{id:016x}.idx.tmp"));
    let idx = slabs.join(format!("{id:016x}.idx"));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp)
        .map_err(io_at(&tmp))?;
    file.write_all(&buf).map_err(io_at(&tmp))?;
    file.sync_data().map_err(io_at(&tmp))?;
    drop(file);
    fs::rename(&tmp, &idx).map_err(io_at(&idx))?;
    let _ = fs::set_permissions(&idx, fs::Permissions::from_mode(0o444));
    let ro_idx = File::open(&idx).map_err(io_at(&idx))?;
    let idx_map = map_read_only(&ro_idx, buf.len(), &idx)?;
    Ok((idx_map, count, bloom_offset, bloom_mask))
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

/// Write sorted `PASG` v1 `<dir>/global.idx` with a 16-bit prefix offset table and a single
/// global 10-bit/key Bloom filter via atomic rename, then map it `PROT_READ`.
fn write_and_map_global_index(
    global_path: &Path,
    max_slab_id: u64,
    mut entries: Vec<([u8; 32], u8, u64, u64, u64)>,
) -> Result<MmappedGlobalIndex, SealedStoreError> {
    entries.sort_unstable_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    entries.dedup_by(|a, b| a.0 == b.0 && a.1 == b.1);

    let count = entries.len();
    let bloom_bytes = bloom_bytes_for_count(count);
    let bloom_offset = GLOBAL_ENTRIES_OFFSET + count * GLOBAL_ENTRY_LEN;
    let bloom_mask = (bloom_bytes * 8) - 1;

    let mut prefix = vec![0u64; GLOBAL_PREFIX_SLOTS];
    for (hash, _, _, _, _) in &entries {
        let bucket = u16::from_be_bytes([hash[0], hash[1]]) as usize;
        prefix[bucket + 1] += 1;
    }
    for b in 1..GLOBAL_PREFIX_SLOTS {
        prefix[b] += prefix[b - 1];
    }

    let tmp = global_path.with_extension("idx.tmp");
    let _ = fs::remove_file(&tmp);
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp)
        .map_err(io_at(&tmp))?;

    // Header (40 bytes)
    let mut header = [0u8; GLOBAL_IDX_HEADER_LEN];
    header[0..4].copy_from_slice(GLOBAL_IDX_MAGIC);
    header[4..8].copy_from_slice(&GLOBAL_IDX_VERSION_V1.to_le_bytes());
    header[8..16].copy_from_slice(&max_slab_id.to_le_bytes());
    header[16..24].copy_from_slice(&(count as u64).to_le_bytes());
    header[24..32].copy_from_slice(&(bloom_bytes as u64).to_le_bytes());
    file.write_all(&header).map_err(io_at(&tmp))?;

    // 16-bit prefix table (524,296 bytes)
    let mut prefix_bytes = Vec::with_capacity(GLOBAL_PREFIX_BYTES);
    for off in &prefix {
        prefix_bytes.extend_from_slice(&off.to_le_bytes());
    }
    file.write_all(&prefix_bytes).map_err(io_at(&tmp))?;
    drop(prefix_bytes);
    drop(prefix);

    // Stream sorted 64-byte entries in 4 MiB chunks while populating the global Bloom filter.
    let mut bloom = vec![0u8; bloom_bytes];
    let mut chunk_buf = Vec::with_capacity(4 << 20);
    for (hash, alg, slab_id, offset, len) in entries {
        let mut rec = [0u8; GLOBAL_ENTRY_LEN];
        rec[0..32].copy_from_slice(&hash);
        rec[32] = alg;
        rec[40..48].copy_from_slice(&slab_id.to_le_bytes());
        rec[48..56].copy_from_slice(&offset.to_le_bytes());
        rec[56..64].copy_from_slice(&len.to_le_bytes());
        chunk_buf.extend_from_slice(&rec);
        if chunk_buf.len() >= (4 << 20) {
            file.write_all(&chunk_buf).map_err(io_at(&tmp))?;
            chunk_buf.clear();
        }
        let h1 = u64::from_le_bytes(hash[0..8].try_into().expect("8")) ^ u64::from(alg);
        let h2 = u64::from_le_bytes(hash[8..16].try_into().expect("8")) | 1;
        for k in 0..7u64 {
            let bit = (h1.wrapping_add(k.wrapping_mul(h2)) as usize) & bloom_mask;
            bloom[bit >> 3] |= 1u8 << (bit & 7);
        }
    }
    if !chunk_buf.is_empty() {
        file.write_all(&chunk_buf).map_err(io_at(&tmp))?;
    }
    file.write_all(&bloom).map_err(io_at(&tmp))?;
    file.sync_data().map_err(io_at(&tmp))?;
    drop(file);
    drop(bloom);

    fs::rename(&tmp, global_path).map_err(io_at(global_path))?;
    let _ = fs::set_permissions(global_path, fs::Permissions::from_mode(0o444));
    let ro = File::open(global_path).map_err(io_at(global_path))?;
    let total_len = bloom_offset + bloom_bytes;
    let idx_map = map_read_only(&ro, total_len, global_path)?;
    Ok(MmappedGlobalIndex {
        max_slab_id,
        count,
        idx_map,
        bloom_offset,
        bloom_mask,
    })
}

fn try_load_global_index(global_path: &Path) -> Option<MmappedGlobalIndex> {
    let _ = fs::remove_file(global_path.with_extension("idx.tmp"));
    let file = File::open(global_path).ok()?;
    let idx_len = usize::try_from(file.metadata().ok()?.len()).ok()?;
    if idx_len < GLOBAL_ENTRIES_OFFSET {
        return None;
    }
    // SAFETY: committed `global.idx` is immutable (0444) after atomic rename.
    let idx_map = unsafe { MmapOptions::new().len(idx_len).map(&file) }.ok()?;
    if &idx_map[0..4] != GLOBAL_IDX_MAGIC {
        return None;
    }
    let version = u32::from_le_bytes(idx_map[4..8].try_into().ok()?);
    if version != GLOBAL_IDX_VERSION_V1 {
        return None;
    }
    let u64_at = |at: usize| u64::from_le_bytes(idx_map[at..at + 8].try_into().expect("8 bytes"));
    let max_slab_id = u64_at(8);
    let count = usize::try_from(u64_at(16)).ok()?;
    let bloom_bytes = usize::try_from(u64_at(24)).ok()?;
    if bloom_bytes < 64 || !bloom_bytes.is_power_of_two() {
        return None;
    }
    let bloom_offset = count
        .checked_mul(GLOBAL_ENTRY_LEN)?
        .checked_add(GLOBAL_ENTRIES_OFFSET)?;
    if bloom_offset.checked_add(bloom_bytes) != Some(idx_len) {
        return None;
    }
    Some(MmappedGlobalIndex {
        max_slab_id,
        count,
        idx_map,
        bloom_offset,
        bloom_mask: (bloom_bytes * 8) - 1,
    })
}

/// Map every committed slab and its `PASI` index (or `PASG` global index) under `slabs` and remove
/// uncommitted leftovers.
fn load(slabs: &Path, global_idx_path: &Path) -> Result<(SealedIndex, u64), SealedStoreError> {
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
            .ok_or_else(|| SealedStoreError::UnexpectedFile(path.clone()))?;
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
    let mut index = SealedIndex::new();
    let global = try_load_global_index(global_idx_path);
    let covered_max_id = global.as_ref().map(|g| g.max_slab_id);
    if let Some(g) = global {
        index.total_entries = g.count;
        index.global = Some(g);
    }

    for id in bins {
        let bin = slabs.join(format!("{id:016x}.bin"));
        if !idxs.remove(&id) {
            leftovers.push(bin);
            continue;
        }
        if covered_max_id.is_some_and(|max_id| id <= max_id) {
            // Covered by `global.idx`: mmap only `<id>.bin` (skip opening `<id>.idx`).
            let bin_file = File::open(&bin).map_err(io_at(&bin))?;
            let file_len = usize::try_from(bin_file.metadata().map_err(io_at(&bin))?.len())
                .map_err(|e| SealedStoreError::Corrupt {
                    path: bin.clone(),
                    reason: e.to_string(),
                })?;
            // SAFETY: committed slab files are read-only (0444) and immutable.
            let bin_map = unsafe { MmapOptions::new().map(&bin_file) }.map_err(io_at(&bin))?;
            let slab = SlabPin::from_sealed_map(bin_map, file_len);
            index.slabs_by_id.insert(id, (slab, file_len));
        } else {
            load_slab(slabs, id, &bin, &mut index)?;
        }
    }
    if let Some(id) = idxs.into_iter().next() {
        return Err(SealedStoreError::Corrupt {
            path: slabs.join(format!("{id:016x}.idx")),
            reason: "index has no slab file".into(),
        });
    }
    for path in leftovers {
        fs::remove_file(&path).map_err(io_at(&path))?;
    }
    Ok((index, next_id))
}

fn load_slab(
    slabs: &Path,
    id: u64,
    bin: &Path,
    index: &mut SealedIndex,
) -> Result<(), SealedStoreError> {
    let idx = slabs.join(format!("{id:016x}.idx"));
    let corrupt = |reason: String| SealedStoreError::Corrupt {
        path: idx.clone(),
        reason,
    };
    let idx_file = File::open(&idx).map_err(io_at(&idx))?;
    let idx_len = usize::try_from(idx_file.metadata().map_err(io_at(&idx))?.len())
        .map_err(|e| corrupt(e.to_string()))?;
    if idx_len < IDX_V1_HEADER_LEN {
        return Err(corrupt("missing PASI header".into()));
    }
    // SAFETY: committed `.idx` files are immutable after rename.
    let idx_map = unsafe { MmapOptions::new().len(idx_len).map(&idx_file) }.map_err(io_at(&idx))?;
    if &idx_map[0..4] != IDX_MAGIC {
        return Err(corrupt("missing PASI header".into()));
    }
    let version = u32::from_le_bytes(idx_map[4..8].try_into().expect("4 bytes"));
    let u64_at = |at: usize| u64::from_le_bytes(idx_map[at..at + 8].try_into().expect("8 bytes"));
    let data_len = usize::try_from(u64_at(8)).map_err(|e| corrupt(e.to_string()))?;
    let count = usize::try_from(u64_at(16)).map_err(|e| corrupt(e.to_string()))?;

    let bin_file = File::open(bin).map_err(io_at(bin))?;
    let file_len = bin_file.metadata().map_err(io_at(bin))?.len();
    if file_len < data_len as u64 {
        return Err(corrupt(format!(
            "slab file holds {file_len} bytes, index records {data_len}"
        )));
    }
    // SAFETY: committed slab files are read-only (0444) and never written by this store again.
    let bin_map = unsafe { MmapOptions::new().map(&bin_file) }.map_err(io_at(bin))?;
    let slab = SlabPin::from_sealed_map(bin_map, data_len);

    match version {
        IDX_VERSION_V2 => {
            if idx_len < IDX_V2_HEADER_LEN {
                return Err(corrupt("truncated PASI v2 header".into()));
            }
            let bloom_bytes = usize::try_from(u64_at(24)).map_err(|e| corrupt(e.to_string()))?;
            if bloom_bytes < 64 || !bloom_bytes.is_power_of_two() {
                return Err(corrupt(format!("invalid PASI v2 bloom_bytes {bloom_bytes}")));
            }
            let bloom_offset = count
                .checked_mul(IDX_ENTRY_LEN)
                .and_then(|n| n.checked_add(IDX_V2_HEADER_LEN))
                .ok_or_else(|| corrupt("PASI v2 entry length overflow".into()))?;
            if bloom_offset.checked_add(bloom_bytes) != Some(idx_len) {
                return Err(corrupt(format!(
                    "{idx_len} bytes do not hold {count} entries + {bloom_bytes} bloom bytes"
                )));
            }
            index.push_v2_slab(MmappedV2Slab {
                slab_id: id,
                slab,
                data_len,
                idx_map,
                count,
                bloom_offset,
                bloom_mask: (bloom_bytes * 8) - 1,
            });
            Ok(())
        }
        IDX_VERSION_V1 => {
            if count
                .checked_mul(IDX_ENTRY_LEN)
                .and_then(|n| n.checked_add(IDX_V1_HEADER_LEN))
                != Some(idx_len)
            {
                return Err(corrupt(format!(
                    "{idx_len} bytes do not hold {count} entries"
                )));
            }
            for i in 0..count {
                let at = IDX_V1_HEADER_LEN + i * IDX_ENTRY_LEN;
                let alg = AlgorithmId::from_u8(idx_map[at]).map_err(|e| corrupt(e.to_string()))?;
                let bytes: [u8; 32] = idx_map[at + 1..at + 33].try_into().expect("32 bytes");
                let hash = TreeHash::with_algorithm_id(alg, bytes);
                let offset =
                    usize::try_from(u64_at(at + 40)).map_err(|e| corrupt(e.to_string()))?;
                let len = usize::try_from(u64_at(at + 48)).map_err(|e| corrupt(e.to_string()))?;
                let leaf = LeafRef {
                    offset,
                    len,
                    tree_hash: hash,
                };
                slab.leaf(leaf)?;
                match index.legacy_v1.get(&hash) {
                    Some(found) if found.leaf.len != len => {
                        return Err(SealedStoreError::LengthConflict {
                            hash,
                            first: found.leaf.len,
                            second: len,
                        });
                    }
                    Some(_) => {}
                    None => {
                        index.legacy_v1.insert(
                            hash,
                            Located {
                                slab: Arc::clone(&slab),
                                slab_id: id,
                                leaf,
                            },
                        );
                        index.total_entries += 1;
                    }
                }
            }
            Ok(())
        }
        other => Err(corrupt(format!("unknown index version {other}"))),
    }
}
