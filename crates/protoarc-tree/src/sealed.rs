// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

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
//! With [`SlabBacking::File`] a slab is filled through a shared mapping of `slabs/<slab_id>.bin`.
//! Sealing unmaps it, truncates the file to whole pages, makes it 0444, syncs it, and maps it again
//! from an `O_RDONLY` descriptor. With [`SlabBacking::Memfd`] (Linux) a slab is filled in a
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
//! `.idx` is renamed into place. [`MmapSealedStore::open`] maps every committed `.bin` `PROT_READ`
//! directly and removes slabs that never committed (a `.bin` without its `.idx`, or a leftover
//! `.idx.tmp`). It checks each index against its slab's length but does not hash the chunks again:
//! like [`crate::MemStore`], the store keeps the hash its caller gave on commit.
//!
//! Any other file in `slabs/` makes `open` fail with [`SealedStoreError::UnexpectedFile`],
//! including a `.DS_Store` that Finder writes into a folder it has shown, or a `._*` AppleDouble
//! file on a volume without extended attributes. Keep the store directory out of Finder.
//!
//! A small chunk is durable only once its slab is sealed; a large one is durable when `commit`
//! returns. If sealing a slab of small chunks fails, the chunks it held are lost: the store reports
//! [`SealedStoreError::SealFailed`] from then on for every write and for every read of those
//! chunks, while chunks sealed earlier stay readable. Dropping the store seals the active slab the
//! way `BufWriter` flushes on drop, ignoring errors; call [`MmapSealedStore::flush`] to see them.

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
const IDX_VERSION: u32 = 1;
const IDX_HEADER_LEN: usize = 24;
const IDX_ENTRY_LEN: usize = 56;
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

/// The slab being filled. Nothing in it is readable until it is sealed.
struct Active {
    id: u64,
    map: MmapMut,
    /// The slab file for `File` backing, the `memfd` for `Memfd` backing.
    fd: File,
    cursor: usize,
    entries: Vec<(TreeHash, usize, usize)>,
    /// `hash -> (offset, len)` of the chunks written so far.
    pending: HashMap<TreeHash, (usize, usize)>,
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
/// lock. It never waits for a write in progress, only for the short index write lock a seal takes
/// to publish a slab's chunks (`std` `RwLock` lets a waiting writer go first).
pub struct MmapSealedStore {
    slabs: PathBuf,
    page_size: usize,
    small_capacity: usize,
    backing: SlabBacking,
    index: RwLock<HashMap<TreeHash, Located>>,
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

    /// Open (or create) the store in `dir`, mapping every committed slab `PROT_READ`.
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

        // Memfd backing needs memfd_create and the /proc reopen that seal() maps through; refuse
        // it here, at open, rather than at the first seal.
        #[cfg(target_os = "linux")]
        if options.backing == SlabBacking::Memfd {
            drop(memfd_read_only(&memfd()?)?);
        }

        let (index, next_id) = load(&slabs)?;
        Ok(Self {
            slabs,
            page_size,
            small_capacity,
            backing: options.backing,
            index: RwLock::new(index),
            writer: Mutex::new(Writer {
                next_id,
                active: None,
                failed: None,
            }),
            _lock: lock,
        })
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
        if self.index_read()?.contains_key(&hash)
            || w.active
                .as_ref()
                .is_some_and(|a| a.pending.contains_key(&hash))
        {
            return Ok(());
        }
        if bytes.len() >= self.page_size {
            let id = take_id(&mut w);
            let mut slab = self.new_slab(id, bytes.len().next_multiple_of(self.page_size))?;
            slab.write(hash, bytes);
            return self.seal(slab);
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
            .write(hash, bytes);
        Ok(())
    }

    /// Seal the active slab, making every committed chunk readable and durable.
    pub fn flush(&self) -> Result<(), SealedStoreError> {
        let mut w = self.writer.lock().map_err(|_| SealedStoreError::Poisoned)?;
        w.refuse_writes()?;
        match w.active.take() {
            Some(active) => self.seal_small(&mut w, active),
            None => Ok(()),
        }
    }

    /// Borrow the sealed chunk stored under `hash` without copying it.
    ///
    /// A chunk still in the active slab is refused with [`SealedStoreError::Pending`]: it has no
    /// read-only page to borrow until its slab is sealed. [`BlockStore::get`] copies it instead.
    pub fn chunk(&self, hash: &TreeHash) -> Result<Option<FrozenLeaf>, SealedStoreError> {
        if let Some(found) = self.index_read()?.get(hash).cloned() {
            return Ok(Some(found.slab.leaf(found.leaf)?));
        }
        let w = self.writer.lock().map_err(|_| SealedStoreError::Poisoned)?;
        if let Some(found) = self.index_read()?.get(hash).cloned() {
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
        if let Some(found) = self.index_read()?.get(hash).cloned() {
            return copy(found).map(Some);
        }
        let w = self.writer.lock().map_err(|_| SealedStoreError::Poisoned)?;
        if let Some(found) = self.index_read()?.get(hash).cloned() {
            return copy(found).map(Some);
        }
        w.refuse_lost(hash)?;
        // The active slab's pages are written only under the writer lock held here, and are
        // published to no reader, so reading them now races nothing.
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

    fn index_read(
        &self,
    ) -> Result<std::sync::RwLockReadGuard<'_, HashMap<TreeHash, Located>>, SealedStoreError> {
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
        // SAFETY: the descriptor is private to this store until the slab is sealed, so nothing
        // else resizes or writes it while this mapping is live.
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

    /// Seal `active` read-only, commit it to disk, then publish its chunks to readers.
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
                // A shared mapping through `fd` (O_RDWR) keeps VM_SHARED, which kernels without
                // the 6.7 write-sealed memfd change refuse. An O_RDONLY reopen maps without it.
                let (ro, ro_path) = memfd_read_only(&fd)?;
                drop(fd);
                map_read_only(&ro, used, &ro_path)?
            }
        };

        write_index(&self.slabs, id, cursor, &entries)?;

        let slab = SlabPin::from_sealed_map(sealed, cursor);
        let mut index = self.index.write().map_err(|_| SealedStoreError::Poisoned)?;
        for (hash, offset, len) in entries {
            index.entry(hash).or_insert_with(|| Located {
                slab: Arc::clone(&slab),
                slab_id: id,
                leaf: LeafRef {
                    offset,
                    len,
                    tree_hash: hash,
                },
            });
        }
        Ok(())
    }
}

/// Map the first `len` bytes of `file`, opened read-only, `PROT_READ`.
fn map_read_only(file: &File, len: usize, path: &Path) -> Result<Mmap, SealedStoreError> {
    // SAFETY: `file` is a sealed slab: a 0444 file this store never writes again, or a memfd
    // sealed against writes and resizing. Nothing changes or shrinks it under the mapping.
    unsafe { MmapOptions::new().len(len).map(file) }.map_err(io_at(path))
}

impl Drop for MmapSealedStore {
    fn drop(&mut self) {
        let _ = self.flush();
    }
}

impl BlockStore for MmapSealedStore {
    /// Copies the chunk into an owned `Arc<[u8]>`, from its sealed slab or, while it is still
    /// pending, from the active slab. [`MmapSealedStore::chunk`] does not copy.
    fn get(&self, hash: &TreeHash) -> Result<Option<Arc<[u8]>>, StoreError> {
        Ok(self.copy_chunk(hash)?)
    }

    fn put(&self, hash: TreeHash, bytes: Arc<[u8]>) -> Result<(), StoreError> {
        Ok(self.commit(hash, &bytes)?)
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

/// Reopen `memfd` read-only through `/proc/self/fd/<fd>`, returning the file and that path.
#[cfg(target_os = "linux")]
fn memfd_read_only(memfd: &File) -> Result<(File, PathBuf), SealedStoreError> {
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
) -> Result<(), SealedStoreError> {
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

type Loaded = (HashMap<TreeHash, Located>, u64);

/// Map every committed slab under `slabs` and remove the uncommitted ones.
fn load(slabs: &Path) -> Result<Loaded, SealedStoreError> {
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
    let mut index = HashMap::new();
    for id in bins {
        let bin = slabs.join(format!("{id:016x}.bin"));
        if !idxs.remove(&id) {
            leftovers.push(bin);
            continue;
        }
        load_slab(slabs, id, &bin, &mut index)?;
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
    index: &mut HashMap<TreeHash, Located>,
) -> Result<(), SealedStoreError> {
    let idx = slabs.join(format!("{id:016x}.idx"));
    let corrupt = |reason: String| SealedStoreError::Corrupt {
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
            Some(found) if found.leaf.len != len => {
                return Err(SealedStoreError::LengthConflict {
                    hash,
                    first: found.leaf.len,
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
                        leaf,
                    },
                );
            }
        }
    }
    Ok(())
}
