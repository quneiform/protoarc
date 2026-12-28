// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! `MmapProtectedSlab`: OS-enforced read-only chunks (A1) and concurrent zero-copy reads while a
//! writer seals new slabs (A2), for every slab backing the platform has.
#![cfg(feature = "mmap-protected-slab")]

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Barrier, Mutex};
use std::thread;

use protoarc_tree::{
    BlockStore, FrozenLeaf, MmapProtectedSlab, MmapProtectedSlabOptions, ProtectedSlabError,
    SlabBacking, TreeHash,
};
use sha2::{Digest, Sha256};

/// A chunk readers may ask for: key, SHA-256 of its bytes, length.
type Published = (TreeHash, [u8; 32], usize);

static DIR_SEQ: AtomicU64 = AtomicU64::new(0);

/// A fresh store directory, removed on drop.
struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let seq = DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "protoarc-sealed-{tag}-{}-{seq}",
            std::process::id()
        ));
        if dir.exists() {
            std::fs::remove_dir_all(&dir).expect("remove stale test dir");
        }
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn sha(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

/// Deterministic chunk bytes for `(seed, len)`.
fn chunk_bytes(seed: u64, len: usize) -> Vec<u8> {
    let mut state = seed
        .wrapping_mul(0x9E37_79B9_7F4A_7C15)
        .wrapping_add(len as u64);
    (0..len)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state as u8
        })
        .collect()
}

/// Commit `bytes` keyed by their SHA-256 and return the key.
fn commit(store: &MmapProtectedSlab, bytes: &[u8]) -> TreeHash {
    let hash = TreeHash::sha256(sha(bytes));
    store.commit(hash, bytes).expect("commit");
    hash
}

/// Every backing this platform has: `File` everywhere, `Memfd` on Linux.
fn backings() -> Vec<SlabBacking> {
    #[cfg(target_os = "linux")]
    {
        vec![SlabBacking::File, SlabBacking::Memfd]
    }
    #[cfg(not(target_os = "linux"))]
    {
        vec![SlabBacking::File]
    }
}

fn options(backing: SlabBacking) -> MmapProtectedSlabOptions {
    MmapProtectedSlabOptions {
        backing,
        ..MmapProtectedSlabOptions::default()
    }
}

/// The leaf's bytes lie inside its slab's mapping, `offset` bytes in: no read copy.
fn assert_points_into_slab(leaf: &FrozenLeaf, offset: usize) {
    let base = leaf.slab().as_ptr() as usize;
    let ptr = leaf.as_bytes().as_ptr() as usize;
    assert_eq!(ptr, base + offset, "leaf is not at its indexed offset");
    assert!(
        ptr + leaf.len() <= base + leaf.slab().len(),
        "leaf overruns its slab"
    );
}

/// The page holding the leaf's first byte can never become writable in this process: the kernel
/// refuses `mprotect(PROT_READ | PROT_WRITE)` on it, so it is not writable now either.
fn assert_never_writable(leaf: &FrozenLeaf, page: usize) {
    let addr = leaf.as_bytes().as_ptr() as usize;
    let start = addr - addr % page;
    // SAFETY: `start` is the page-aligned start of a page of a live mapping held by `leaf`. If the
    // call wrongly succeeds the page becomes writable, which the assertion then reports.
    let rc = unsafe {
        libc::mprotect(
            start as *mut libc::c_void,
            page,
            libc::PROT_READ | libc::PROT_WRITE,
        )
    };
    let err = std::io::Error::last_os_error();
    assert_eq!(
        rc, -1,
        "mprotect(PROT_WRITE) succeeded on a sealed slab page"
    );
    assert_eq!(err.raw_os_error(), Some(libc::EACCES), "mprotect: {err}");
}

/// Fork a child that writes one byte through `ptr`; return the signal that ended it, if any.
fn write_probe(ptr: *const u8) -> Option<i32> {
    // SAFETY: the child only performs a volatile store and `_exit`, both async-signal-safe.
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0, "fork failed: {}", std::io::Error::last_os_error());
    if pid == 0 {
        // SAFETY: deliberately writes through a pointer the parent holds as read-only; the
        // only acceptable outcomes are a protection fault or a clean exit for writable memory.
        unsafe {
            let no_core = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            libc::setrlimit(libc::RLIMIT_CORE, &no_core);
            #[cfg(target_os = "linux")]
            libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0);
            std::ptr::write_volatile(ptr.cast_mut(), 0xA5);
            libc::_exit(0);
        }
    }
    let mut status = 0;
    // SAFETY: `pid` is our child; `status` is a valid out pointer.
    let waited = unsafe { libc::waitpid(pid, &mut status, 0) };
    assert_eq!(waited, pid, "waitpid: {}", std::io::Error::last_os_error());
    if libc::WIFSIGNALED(status) {
        Some(libc::WTERMSIG(status))
    } else {
        assert!(libc::WIFEXITED(status));
        assert_eq!(libc::WEXITSTATUS(status), 0);
        None
    }
}

fn assert_hardware_fault(leaf: &FrozenLeaf, what: &str) {
    let before = sha(leaf.as_bytes());
    let signal = write_probe(leaf.as_bytes().as_ptr());
    assert!(
        matches!(signal, Some(libc::SIGSEGV) | Some(libc::SIGBUS)),
        "{what}: write through a sealed chunk ended with {signal:?}, not SIGSEGV or SIGBUS"
    );
    assert_eq!(sha(leaf.as_bytes()), before, "{what}: bytes changed");
}

#[test]
fn mmap_sealed_store_hardware_prot_read() {
    // The probe itself: a write to ordinary writable memory exits cleanly.
    let writable = [0u8; 64];
    assert_eq!(write_probe(writable.as_ptr()), None);

    for backing in backings() {
        let dir = TempDir::new("prot");
        let store = MmapProtectedSlab::open_with(dir.path(), options(backing)).expect("open");
        assert_eq!(store.backing(), backing);
        let page = store.page_size();
        let large = chunk_bytes(1, 4 << 20);
        let small = chunk_bytes(2, 128);
        let large_hash = commit(&store, &large);
        let small_hash = commit(&store, &small);
        store.flush().expect("flush");

        let large_leaf = store.chunk(&large_hash).unwrap().expect("large chunk");
        let small_leaf = store.chunk(&small_hash).unwrap().expect("small chunk");
        assert_eq!(large_leaf.slab().as_ptr() as usize % page, 0);
        assert_hardware_fault(&large_leaf, &format!("{backing:?} dedicated slab"));
        assert_hardware_fault(&small_leaf, &format!("{backing:?} packed slab"));

        drop((large_leaf, small_leaf));
        drop(store);
        let reopened = MmapProtectedSlab::open_with(dir.path(), options(backing)).expect("reopen");
        let leaf = reopened
            .chunk(&large_hash)
            .unwrap()
            .expect("reopened chunk");
        assert_eq!(sha(leaf.as_bytes()), sha(&large));
        assert_hardware_fault(&leaf, &format!("{backing:?} reopened slab"));
    }
}

/// A freshly sealed slab, dedicated or packed, refuses `mprotect(PROT_WRITE)` in this process,
/// as a reopened one does: it is published through a mapping of a read-only descriptor.
#[test]
fn mmap_sealed_store_refuses_prot_write() {
    for backing in backings() {
        let dir = TempDir::new("prot-write");
        let store = MmapProtectedSlab::open_with(dir.path(), options(backing)).expect("open");
        let page = store.page_size();
        let large = commit(
            &store,
            &chunk_bytes(3, store.large_chunk_threshold().max(page * 2)),
        );
        let small = commit(&store, &chunk_bytes(4, 128));
        store.flush().expect("flush");
        for hash in [large, small] {
            let leaf = store.chunk(&hash).unwrap().expect("chunk");
            assert_never_writable(&leaf, page);
        }
        drop(store);
        let reopened = MmapProtectedSlab::open_with(dir.path(), options(backing)).expect("reopen");
        let leaf = reopened.chunk(&large).unwrap().expect("reopened chunk");
        assert_never_writable(&leaf, page);
    }
}

#[test]
fn mmap_sealed_store_concurrent_and_packing() {
    for backing in backings() {
        concurrent_and_packing(backing);
    }
}

/// What a reader saw of one chunk: the leaf's address and its slab's base address.
type Seen = HashMap<TreeHash, (usize, usize)>;

fn concurrent_and_packing(backing: SlabBacking) {
    const READERS: usize = 8;
    const LARGE: usize = 4 << 20;
    const SMALL: usize = 128;

    let dir = TempDir::new("concurrent");
    let options = MmapProtectedSlabOptions {
        small_slab_capacity: 64 << 10,
        backing,
    };
    let store = Arc::new(MmapProtectedSlab::open_with(dir.path(), options).expect("open"));
    let page = store.page_size();

    // Chunks readers may ask for. Only sealed chunks are published to them.
    let published: Arc<Mutex<Vec<Published>>> = Arc::default();
    let mut seed = 0u64;
    let mut commit_new = |store: &MmapProtectedSlab, len: usize| {
        seed += 1;
        let bytes = chunk_bytes(seed, len);
        let hash = commit(store, &bytes);
        (hash, sha(&bytes), len)
    };
    {
        let mut list = published.lock().unwrap();
        for _ in 0..2 {
            list.push(commit_new(&store, LARGE));
        }
        for _ in 0..256 {
            list.push(commit_new(&store, SMALL));
        }
    }
    store.flush().expect("flush");

    let done = Arc::new(AtomicBool::new(false));
    let reads = Arc::new(AtomicUsize::new(0));
    let large_reads = Arc::new(AtomicUsize::new(0));
    let slabs_checked = Arc::new(AtomicUsize::new(0));
    let barrier = Arc::new(Barrier::new(READERS + 1));

    let readers: Vec<_> = (0..READERS)
        .map(|r| {
            let store = Arc::clone(&store);
            let published = Arc::clone(&published);
            let done = Arc::clone(&done);
            let reads = Arc::clone(&reads);
            let large_reads = Arc::clone(&large_reads);
            let slabs_checked = Arc::clone(&slabs_checked);
            let barrier = Arc::clone(&barrier);
            thread::spawn(move || {
                let mut seen: Seen = HashMap::new();
                let mut checked: HashSet<usize> = HashSet::new();
                let mut i = r;
                barrier.wait();
                let mut finishing = 0;
                while finishing < 2 {
                    if done.load(Ordering::Acquire) {
                        finishing += 1;
                    }
                    let snapshot = published.lock().unwrap().clone();
                    for _ in 0..64 {
                        i = i.wrapping_mul(31).wrapping_add(7);
                        let (hash, digest, len) = snapshot[i % snapshot.len()];
                        let leaf = store.chunk(&hash).unwrap().expect("published chunk");
                        assert_eq!(leaf.len(), len);
                        assert_eq!(sha(leaf.as_bytes()), digest, "reader {r}: bad bytes");
                        let base = leaf.slab().as_ptr() as usize;
                        // The first time this reader meets a slab, while the writer is still
                        // sealing others, check the kernel holds its pages read-only.
                        if checked.insert(base) {
                            assert_never_writable(&leaf, page);
                            slabs_checked.fetch_add(1, Ordering::Relaxed);
                        }
                        let ptr = leaf.as_bytes().as_ptr() as usize;
                        assert_eq!(
                            *seen.entry(hash).or_insert((ptr, base)),
                            (ptr, base),
                            "chunk moved"
                        );
                        if len == LARGE {
                            large_reads.fetch_add(1, Ordering::Relaxed);
                        }
                        reads.fetch_add(1, Ordering::Relaxed);
                    }
                }
                seen
            })
        })
        .collect();

    // The writer: a new 4 MiB slab sealed on commit each round, and 600 small chunks that rotate
    // the 64 KiB active slab. Even rounds flush and publish everything; odd rounds publish only
    // the chunks rotation has sealed and keep the rest back until the next flush.
    barrier.wait();
    let mut held_back: Vec<Published> = Vec::new();
    let mut published_by_rotation = 0usize;
    let mut probes = 0usize;
    for round in 0..8 {
        let large = commit_new(&store, LARGE);
        // While the readers run, a write through the slab just sealed must kill a child.
        let leaf = store.chunk(&large.0).unwrap().expect("large chunk");
        assert_hardware_fault(&leaf, &format!("{backing:?} round {round} slab"));
        probes += 1;
        published.lock().unwrap().push(large);
        for _ in 0..600 {
            held_back.push(commit_new(&store, SMALL));
        }
        if round % 2 == 0 {
            store.flush().expect("flush");
            published.lock().unwrap().append(&mut held_back);
        } else {
            let (sealed, pending): (Vec<_>, Vec<_>) = held_back
                .drain(..)
                .partition(|(hash, _, _)| store.location(hash).unwrap().is_some());
            assert!(
                matches!(
                    store.chunk(&pending[0].0),
                    Err(ProtectedSlabError::Pending(_))
                ),
                "a chunk still in the active slab must not be readable zero-copy"
            );
            published_by_rotation += sealed.len();
            published.lock().unwrap().extend(sealed);
            held_back = pending;
        }
    }
    store.flush().expect("flush");
    published.lock().unwrap().append(&mut held_back);
    done.store(true, Ordering::Release);
    assert!(published_by_rotation > 0);
    assert_eq!(probes, 8);

    let mut pointers: Seen = HashMap::new();
    for reader in readers {
        for (hash, at) in reader.join().expect("reader panicked") {
            assert_eq!(*pointers.entry(hash).or_insert(at), at, "readers disagree");
        }
    }
    assert!(reads.load(Ordering::Relaxed) >= READERS * 64);
    assert!(large_reads.load(Ordering::Relaxed) > 0);
    assert!(slabs_checked.load(Ordering::Relaxed) > 0);

    // Zero copies: every address any reader saw is the indexed offset into one mapping per slab,
    // the same mapping for every chunk of that slab and every reader.
    let mut slab_bases: HashMap<u64, usize> = HashMap::new();
    for (hash, (ptr, base)) in &pointers {
        let at = store.location(hash).unwrap().expect("sealed");
        assert_eq!(*ptr, base + at.offset, "read is not a view of its slab");
        assert_eq!(
            *slab_bases.entry(at.slab_id).or_insert(*base),
            *base,
            "one slab, two mappings"
        );
    }

    let all = published.lock().unwrap().clone();
    assert_eq!(store.len().unwrap(), all.len());

    // Packing: small chunks share slabs; each large chunk has its own page-aligned slab.
    let mut small_slabs = HashSet::new();
    let mut large_slabs = HashSet::new();
    for (hash, _, len) in &all {
        let at = store.location(hash).unwrap().expect("sealed");
        if *len == LARGE {
            assert_eq!(at.offset, 0);
            let leaf = store.chunk(hash).unwrap().unwrap();
            assert_eq!(leaf.slab().as_ptr() as usize % page, 0);
            assert!(large_slabs.insert(at.slab_id), "large chunks share a slab");
        } else {
            assert_eq!(at.offset % 8, 0);
            small_slabs.insert(at.slab_id);
        }
    }
    let small_count = all.iter().filter(|c| c.2 == SMALL).count();
    assert!(
        small_slabs.len() * 50 < small_count,
        "{} small chunks spread over {} slabs",
        small_count,
        small_slabs.len()
    );
    assert!(small_slabs.is_disjoint(&large_slabs));

    // Reopen: every chunk maps back from its slab file with exact bytes and location.
    let locations: Vec<_> = all
        .iter()
        .map(|(h, _, _)| store.location(h).unwrap().unwrap())
        .collect();
    drop(store);
    let reopened = MmapProtectedSlab::open_with(dir.path(), options).expect("reopen");
    assert_eq!(reopened.len().unwrap(), all.len());
    for ((hash, digest, len), at) in all.iter().zip(&locations) {
        let leaf = reopened.chunk(hash).unwrap().expect("reopened chunk");
        assert_eq!(leaf.len(), *len);
        assert_eq!(sha(leaf.as_bytes()), *digest);
        assert_points_into_slab(&leaf, at.offset);
        assert_eq!(reopened.location(hash).unwrap().as_ref(), Some(at));
    }
    // New slabs after reopen take fresh ids.
    let extra = chunk_bytes(u64::MAX, SMALL);
    let extra_hash = commit(&reopened, &extra);
    reopened.flush().unwrap();
    let extra_at = reopened.location(&extra_hash).unwrap().unwrap();
    assert!(locations.iter().all(|at| at.slab_id < extra_at.slab_id));
}

#[test]
fn mmap_sealed_store_block_store_and_recovery() {
    let dir = TempDir::new("blockstore");
    let store = MmapProtectedSlab::open(dir.path()).expect("open");

    // A second open of the same directory is refused while the first is live.
    assert!(matches!(
        MmapProtectedSlab::open(dir.path()),
        Err(ProtectedSlabError::Locked(_))
    ));

    let bytes = bytes::Bytes::from(chunk_bytes(9, 300));
    let hash = TreeHash::sha256(sha(&bytes));
    store.put(hash, bytes.clone()).unwrap();
    assert!(store.contains(&hash).unwrap());
    assert_eq!(store.location(&hash).unwrap(), None, "pending until sealed");
    // A pending chunk is not readable zero-copy; `get` copies it and seals nothing.
    assert!(matches!(
        store.chunk(&hash),
        Err(ProtectedSlabError::Pending(h)) if h == hash
    ));
    assert_eq!(store.get(&hash).unwrap().as_deref(), Some(&bytes[..]));
    assert_eq!(
        store.location(&hash).unwrap(),
        None,
        "a read sealed the slab"
    );
    let slabs = dir.path().join("slabs");
    assert!(
        !std::fs::read_dir(&slabs).unwrap().any(|e| e
            .unwrap()
            .path()
            .extension()
            .is_some_and(|x| x == "idx")),
        "a read committed a slab"
    );
    store.flush().unwrap();
    assert!(store.location(&hash).unwrap().is_some());
    // A zero-length chunk round-trips.
    let empty = TreeHash::sha256(sha(&[]));
    store.commit(empty, &[]).unwrap();
    store.flush().unwrap();
    assert_eq!(store.chunk(&empty).unwrap().unwrap().len(), 0);

    // An uncommitted slab left by a crash is removed on open; committed ones stay.
    drop(store);
    std::fs::write(slabs.join("00000000000000ff.bin"), [0u8; 16]).unwrap();
    std::fs::write(slabs.join("00000000000000fe.idx.tmp"), [0u8; 8]).unwrap();
    let reopened = MmapProtectedSlab::open(dir.path()).expect("reopen");
    assert!(!slabs.join("00000000000000ff.bin").exists());
    assert!(!slabs.join("00000000000000fe.idx.tmp").exists());
    assert_eq!(reopened.get(&hash).unwrap().as_deref(), Some(&bytes[..]));
    assert_eq!(reopened.len().unwrap(), 2);

    // A stranger file in the slab directory is an error, not something to skip.
    drop(reopened);
    std::fs::write(slabs.join("notes.txt"), b"x").unwrap();
    assert!(matches!(
        MmapProtectedSlab::open(dir.path()),
        Err(ProtectedSlabError::UnexpectedFile(_))
    ));
}

/// A slab of small chunks that fails to seal loses them, and the store says so from then on
/// instead of reporting them absent. Chunks sealed earlier stay readable.
#[test]
fn mmap_sealed_store_seal_failure_refuses_writes() {
    for backing in backings() {
        let dir = TempDir::new("seal-failure");
        let store = MmapProtectedSlab::open_with(dir.path(), options(backing)).expect("open");
        let page = store.page_size();
        let large = chunk_bytes(5, store.large_chunk_threshold().max(page * 2));
        let large_hash = commit(&store, &large);
        assert_eq!(store.location(&large_hash).unwrap().unwrap().slab_id, 0);
        let small_hash = commit(&store, &chunk_bytes(6, 128));

        // The active slab is id 1. A file in the way of its index makes the seal fail.
        let slabs = dir.path().join("slabs");
        std::fs::write(slabs.join("0000000000000001.idx.tmp"), b"x").unwrap();
        assert!(matches!(store.flush(), Err(ProtectedSlabError::Io { .. })));

        let refused = |r: Result<_, ProtectedSlabError>| {
            matches!(r, Err(ProtectedSlabError::ProtectFailed(_)))
        };
        assert!(refused(store.flush()));
        assert!(refused(store.commit(TreeHash::sha256([7; 32]), b"new")));
        assert!(refused(store.chunk(&small_hash).map(|_| ())));
        let lost = store.contains(&small_hash).unwrap_err();
        assert!(
            lost.to_string().contains("protecting a slab failed"),
            "{lost}"
        );
        assert!(store.get(&small_hash).is_err());

        let leaf = store.chunk(&large_hash).unwrap().expect("earlier chunk");
        assert_eq!(sha(leaf.as_bytes()), sha(&large));
        assert!(store.contains(&large_hash).unwrap());
        drop(leaf);
        drop(store);

        // Reopening drops the half-sealed slab and keeps the sealed one.
        let reopened = MmapProtectedSlab::open_with(dir.path(), options(backing)).expect("reopen");
        assert_eq!(reopened.len().unwrap(), 1);
        assert!(!reopened.contains(&small_hash).unwrap());
        assert!(!slabs.join("0000000000000001.idx.tmp").exists());
        assert!(!slabs.join("0000000000000001.bin").exists());
    }
}

#[test]
fn protected_slab_and_provider_get_return_zero_copy_bytes_from_mmap() {
    use protoarc_tree::{
        BlockReader, BorrowedBlock, ProtectedSlabProvider, PublishedManifest, StorageProvider,
        SyncMode, WriteTransaction,
    };

    let dir = TempDir::new("zero-copy-bytes");
    let provider = ProtectedSlabProvider::open(dir.path()).expect("open");
    let payload = chunk_bytes(42, 8192);
    let hash = TreeHash::sha256(sha(&payload));

    {
        let mut tx = provider.begin_write().unwrap();
        tx.put_block(BorrowedBlock::new(hash, &payload)).unwrap();
        tx.publish_manifest(
            "head",
            &PublishedManifest::new(1, "test/1", vec![hash], bytes::Bytes::new()),
        )
        .unwrap();
        tx.commit(SyncMode::Synced).unwrap();
    }
    provider.sync().unwrap();

    // Direct MmapProtectedSlab::get returns Bytes pointing directly into the sealed PROT_READ slab.
    let leaf = provider
        .protected_slab()
        .chunk(&hash)
        .unwrap()
        .expect("sealed leaf");
    let slab_bytes = BlockStore::get(provider.protected_slab(), &hash)
        .unwrap()
        .expect("slab get");
    assert_eq!(slab_bytes.as_ref(), payload.as_slice());
    assert_eq!(
        slab_bytes.as_ptr(),
        leaf.as_bytes().as_ptr(),
        "MmapProtectedSlab::get must return zero-copy Bytes backed by FrozenLeaf"
    );
    let reader_bytes = BlockReader::get(provider.protected_slab(), &hash)
        .unwrap()
        .expect("reader get");
    assert_eq!(reader_bytes.as_ptr(), leaf.as_bytes().as_ptr());

    // ProtectedSlabSnapshot::get also returns zero-copy Bytes pointing directly into the same mapping.
    let snap = provider.snapshot().unwrap();
    let snap_bytes = snap.get(&hash).unwrap().expect("snap get");
    assert_eq!(snap_bytes.as_ref(), payload.as_slice());
    assert_eq!(
        snap_bytes.as_ptr(),
        leaf.as_bytes().as_ptr(),
        "ProtectedSlabSnapshot::get must return zero-copy Bytes backed by FrozenLeaf"
    );

    // Dropping the leaf, snapshot, and provider must keep `snap_bytes` valid via Bytes::from_owner.
    drop(leaf);
    drop(snap);
    drop(provider);
    assert_eq!(snap_bytes.as_ref(), payload.as_slice());
    assert_eq!(slab_bytes.as_ref(), payload.as_slice());
}
