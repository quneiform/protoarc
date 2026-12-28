// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! ProtoArc 0.5.5 `MmapProtectedSlab` v2 & `ProtectedSlabProvider` tests:
//! - `active.wal` (`sync_active()`) durability without sealing a full slab + torn-tail tolerance
//! - `PASG` (`global.idx`) fast reopen + automatic fallback on stale/corrupt `global.idx`
//! - Online physical slab compaction with `ReadGuard`-safe deferred `unlink` (`FrozenLeaf`),
//!   idle `SnapshotView` hold protection, and bounded disk growth under continuous churn.

#![cfg(feature = "mmap-protected-slab")]

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use protoarc_tree::conformance::build_sample_arc;
use protoarc_tree::{
    BlockReader, BlockStore, BorrowedBlockReader, HasherAlg, MmapProtectedSlab,
    MmapProtectedSlabOptions, ProtectedSlabGuard, ProtectedSlabProvider, PublishedManifest,
    ReclaimOptions, Sha256Alg, SlabBacking, StorageProvider, SyncMode, VerifyMode,
    WriteTransaction, dehydrate_into_tx,
};

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        static N: AtomicU64 = AtomicU64::new(0);
        let n = N.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "protoarc-055-sealed-{label}-{}-{n}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("mkdir");
        Self(path)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn copy_dir_recursive(src: &Path, dst: &Path) {
    fs::create_dir_all(dst).expect("mkdir dst");
    for entry in fs::read_dir(src).expect("read_dir") {
        let entry = entry.expect("entry");
        let name = entry.file_name();
        if name == "lock" {
            continue;
        }
        let from = entry.path();
        let to = dst.join(name);
        if from.is_dir() {
            copy_dir_recursive(&from, &to);
        } else {
            fs::copy(&from, &to).expect("copy file");
        }
    }
}

#[test]
fn wal_sync_active_survives_crash_with_torn_tail_without_sealing_slab() {
    let dir = TempDir::new("wal-live");
    let crash_dir = TempDir::new("wal-crash");
    let sha = Sha256Alg::new();

    let store = MmapProtectedSlab::open_with(
        &dir.0,
        MmapProtectedSlabOptions {
            small_slab_capacity: 64 * 1024,
            backing: SlabBacking::File,
        },
    )
    .expect("open");

    let mut pairs = Vec::new();
    for i in 0u32..8 {
        let payload = format!("wal-small-block-{i}").into_bytes();
        let hash = sha.hash_parts(&[&payload]);
        store.commit(hash, &payload).expect("commit");
        pairs.push((hash, payload));
    }
    // Active slab is NOT sealed yet.
    assert_eq!(store.slab_count(), 0);
    let synced = store.sync_active().expect("sync_active");
    assert_eq!(synced, 8);
    assert_eq!(store.slab_count(), 0, "sync_active must not seal full slab");
    assert!(dir.0.join("active.wal").exists());

    // Snapshot directory while open (simulating SIGKILL before Drop::flush!) + append torn tail!
    copy_dir_recursive(&dir.0, &crash_dir.0);
    let mut wal = OpenOptions::new()
        .append(true)
        .open(crash_dir.0.join("active.wal"))
        .expect("open crash wal");
    wal.write_all(b"\x01partial-torn-tail-record-without-valid-tag")
        .expect("append torn tail");
    wal.sync_all().expect("sync");
    drop(wal);

    // Reopen crashed copy -> all 8 synced blocks survive; torn tail cleanly ignored!
    let recovered = MmapProtectedSlab::open_with(
        &crash_dir.0,
        MmapProtectedSlabOptions {
            small_slab_capacity: 64 * 1024,
            backing: SlabBacking::File,
        },
    )
    .expect("reopen crashed wal");
    for (h, expected) in &pairs {
        let got = BlockStore::get(&recovered, h)
            .expect("get")
            .expect("WAL block survived crash");
        assert_eq!(got.as_ref(), expected.as_slice());
    }

    // Flushing seals the active slab and cleans up active.wal.
    recovered.flush().expect("flush");
    assert_eq!(recovered.slab_count(), 1);
    assert!(!crash_dir.0.join("active.wal").exists());
}

#[test]
fn pasg_global_index_fast_reopen_and_stale_fallback() {
    let dir = TempDir::new("pasg");
    let sha = Sha256Alg::new();

    let provider = ProtectedSlabProvider::open_with(
        &dir.0,
        MmapProtectedSlabOptions {
            small_slab_capacity: 64 * 1024,
            backing: SlabBacking::File,
        },
        VerifyMode::TrustedMetadata,
    )
    .expect("open");

    let arc = build_sample_arc(33, 6_000);
    let s0 = provider.snapshot().expect("s0");
    let mut tx = provider.begin_write().expect("begin_write");
    let root = dehydrate_into_tx(&arc, &sha, &s0, &mut tx).expect("dehydrate");
    drop(s0);
    tx.publish_manifest(
        "pasg/head",
        &PublishedManifest::new(1, "p/1", vec![root], b"v1".as_slice()),
    )
    .expect("publish");
    tx.commit(SyncMode::Synced).expect("commit");
    drop(provider);

    // 1. Clean reopen hits PASG global.idx fast path!
    let reopened = ProtectedSlabProvider::open_with(
        &dir.0,
        MmapProtectedSlabOptions {
            small_slab_capacity: 64 * 1024,
            backing: SlabBacking::File,
        },
        VerifyMode::FullScan,
    )
    .expect("reopen pasg");
    assert!(
        reopened.protected_slab().loaded_from_global_index(),
        "must fast-load from PASG global.idx"
    );
    assert!(
        reopened
            .snapshot()
            .expect("snap")
            .contains(&root)
            .expect("root present")
    );
    drop(reopened);

    // 2. Corrupt/stale global.idx -> transparently falls back to per-slab .idx rebuild!
    fs::write(dir.0.join("global.idx"), b"PASG-stale-corrupt").expect("corrupt global.idx");
    let rebuilt = ProtectedSlabProvider::open_with(
        &dir.0,
        MmapProtectedSlabOptions {
            small_slab_capacity: 64 * 1024,
            backing: SlabBacking::File,
        },
        VerifyMode::FullScan,
    )
    .expect("fallback rebuild");
    assert!(
        !rebuilt.protected_slab().loaded_from_global_index(),
        "stale PASG must fall back to per-slab .idx"
    );
    assert!(
        rebuilt
            .snapshot()
            .expect("snap")
            .contains(&root)
            .expect("root still present")
    );
}

#[test]
fn online_slab_compaction_defers_read_guard_unlink_and_reclaims_disk_under_churn() {
    let dir = TempDir::new("compact");
    let sha = Sha256Alg::new();
    let opts = MmapProtectedSlabOptions {
        small_slab_capacity: 64 * 1024,
        backing: SlabBacking::File,
    };

    let provider =
        ProtectedSlabProvider::open_with(&dir.0, opts, VerifyMode::TrustedMetadata).expect("open");

    let mut roots = Vec::new();
    let mut held_snap_gen5 = None;
    let mut held_root_gen5 = None;

    // 16 generations of disjoint trees -> creates multiple sealed slabs on disk.
    for generation in 1u64..=16 {
        let arc = build_sample_arc(generation, 5_000);
        let snap = provider.snapshot().expect("snap");
        let mut tx = provider.begin_write().expect("begin_write");
        let r = dehydrate_into_tx(&arc, &sha, &snap, &mut tx).expect("dehydrate");
        drop(snap);
        tx.publish_manifest(
            "churn/head",
            &PublishedManifest::new(
                generation,
                "c/1",
                vec![r],
                format!("g{generation}").into_bytes(),
            ),
        )
        .expect("publish");
        tx.commit(SyncMode::Synced).expect("commit");
        provider.sync().expect("seal generation slab");
        roots.push(r);
        if generation == 5 {
            held_snap_gen5 = Some(provider.snapshot().expect("snap gen 5"));
            held_root_gen5 = Some(r);
        }
    }
    let slabs_before = provider.protected_slab().slab_count();
    assert!(
        slabs_before >= 16,
        "expected >= 16 sealed slabs before compaction, got {slabs_before}"
    );

    // Borrow a zero-copy FrozenLeaf (`ReadGuard`) on a dead generation (gen 1) BEFORE compaction!
    let snap_for_guard = provider.snapshot().expect("snap");
    let guard_gen1 = snap_for_guard
        .get_borrowed(&roots[0])
        .expect("get_borrowed")
        .expect("gen 1 still present before GC");
    assert!(matches!(guard_gen1, ProtectedSlabGuard::Protected(_)));
    let expected_gen1_bytes = guard_gen1.as_ref().to_vec();
    drop(snap_for_guard);

    // Run logical closed-index GC + physical slab compaction while BOTH `held_snap_gen5` and
    // `guard_gen1` are alive!
    let gc = provider
        .reclaim_unreachable(ReclaimOptions::default())
        .expect("reclaim");
    assert!(gc.blocks_reclaimed >= 14 * 2);

    let comp = provider.compact_slabs(0.5).expect("compact");
    assert!(comp.slabs_retired >= 10);
    assert!(
        comp.slabs_deferred >= 1,
        "victim slab held by active FrozenLeaf ReadGuard must be deferred"
    );

    // Active FrozenLeaf ReadGuard STILL reads exact bytes with zero SIGBUS/use-after-unmap!
    assert_eq!(guard_gen1.as_ref(), expected_gen1_bytes.as_slice());

    // Idle SnapshotView Hold STILL reads gen 5 cleanly!
    let snap5 = held_snap_gen5.expect("snap5");
    let root5 = held_root_gen5.expect("root5");
    assert!(
        snap5
            .contains(&root5)
            .expect("gen 5 protected by idle snap")
    );

    // Drop ReadGuard -> sweep physically unlinks the deferred slab!
    drop(guard_gen1);
    let swept = provider.sweep_retired_slabs().expect("sweep");
    assert!(swept >= 1);
    assert_eq!(provider.protected_slab().retired_slab_count(), 0);

    // Drop idle SnapshotView -> final GC + compaction leaves strictly final gen 16 slabs on disk!
    drop(snap5);
    let _ = provider
        .reclaim_unreachable(ReclaimOptions::default())
        .expect("reclaim final");
    let comp2 = provider.compact_slabs(0.1).expect("compact final");
    assert_eq!(comp2.slabs_deferred, 0);
    let slabs_after = provider.protected_slab().slab_count();
    assert!(
        slabs_after < slabs_before / 3,
        "compaction must dramatically bound slab count: before={slabs_before}, after={slabs_after}"
    );

    // Verify reopened store passes FullScan & fast-loads from updated PASG global.idx!
    drop(provider);
    let reopened =
        ProtectedSlabProvider::open_with(&dir.0, opts, VerifyMode::FullScan).expect("reopen");
    assert!(reopened.protected_slab().loaded_from_global_index());
    let final_snap = reopened.snapshot().expect("final snap");
    assert!(
        final_snap
            .contains(roots.last().unwrap())
            .expect("gen 16 live")
    );
    assert!(!final_snap.contains(&roots[0]).expect("gen 1 gone"));
    assert!(!final_snap.contains(&root5).expect("gen 5 gone"));
}

#[test]
fn provider_single_fsync_wal_meta_survives_crash_with_torn_tail_and_mvcc_isolation() {
    use protoarc_tree::SnapshotView;

    let dir = TempDir::new("wal-meta-live");
    let crash_dir = TempDir::new("wal-meta-crash");
    let sha = Sha256Alg::new();
    let opts = MmapProtectedSlabOptions {
        small_slab_capacity: 64 * 1024,
        backing: SlabBacking::File,
    };

    let provider =
        ProtectedSlabProvider::open_with(&dir.0, opts, VerifyMode::TrustedMetadata).expect("open");

    // 1. Synced commit 1: stays in active.wal (no manifests.bin written yet!).
    let arc1 = build_sample_arc(101, 2_000);
    let s0 = provider.snapshot().expect("s0");
    let mut tx1 = provider.begin_write().expect("tx1");
    let root1 = dehydrate_into_tx(&arc1, &sha, &s0, &mut tx1).expect("dehydrate1");
    drop(s0);
    tx1.publish_manifest(
        "head",
        &PublishedManifest::new(1, "v1", vec![root1], b"p1".as_slice()),
    )
    .expect("pub1");
    tx1.commit(SyncMode::Synced).expect("commit1");
    assert!(
        !dir.0.join("manifests.bin").exists(),
        "single-fsync WAL commit must not rewrite manifests.bin on every commit"
    );
    assert!(dir.0.join("active.wal").exists());

    // Take MVCC snapshot s1 at seq=1.
    let s1 = provider.snapshot().expect("s1");
    assert!(s1.contains(&root1).expect("s1 sees root1"));

    // 2. Synced commit 2: adds root2 and delivery_roots, still in active.wal.
    let arc2 = build_sample_arc(202, 2_000);
    let mut tx2 = provider.begin_write().expect("tx2");
    let root2 = dehydrate_into_tx(&arc2, &sha, &s1, &mut tx2).expect("dehydrate2");
    tx2.publish_manifest(
        "head",
        &PublishedManifest::new(2, "v2", vec![root2], b"p2".as_slice())
            .with_delivery_roots(vec![root1]),
    )
    .expect("pub2");
    tx2.commit(SyncMode::Synced).expect("commit2");

    // MVCC isolation check: s1 must NOT see root2 committed at seq=2!
    assert!(
        !s1.contains(&root2).expect("s1 must not see root2"),
        "MVCC snapshot must isolate blocks committed after snap_seq"
    );
    let s2 = provider.snapshot().expect("s2");
    assert!(s2.contains(&root1).expect("s2 sees root1"));
    assert!(s2.contains(&root2).expect("s2 sees root2"));

    // 3. Unsynced buffered commit 3: must NOT survive simulated crash.
    let arc3 = build_sample_arc(303, 2_000);
    let mut tx3 = provider.begin_write().expect("tx3");
    let root3 = dehydrate_into_tx(&arc3, &sha, &s2, &mut tx3).expect("dehydrate3");
    tx3.publish_manifest(
        "head",
        &PublishedManifest::new(3, "v3-buf", vec![root3], b"p3".as_slice()),
    )
    .expect("pub3");
    tx3.commit(SyncMode::Buffered).expect("commit3");

    // Simulate abrupt crash while provider is still open (no Drop checkpoint!) + torn WAL tail!
    copy_dir_recursive(&dir.0, &crash_dir.0);
    let mut wal = OpenOptions::new()
        .append(true)
        .open(crash_dir.0.join("active.wal"))
        .expect("open crash wal");
    wal.write_all(b"\xfe\x10\x00\x00\x00truncated-meta-frame")
        .expect("append torn meta frame");
    wal.sync_all().expect("sync");
    drop(wal);

    // Reopen crashed copy -> commits 1 & 2 (including delivery_roots) survive; buffered commit 3
    // and torn tail are cleanly discarded!
    let recovered = ProtectedSlabProvider::open_with(&crash_dir.0, opts, VerifyMode::FullScan)
        .expect("reopen crashed provider");
    let rsnap = recovered.snapshot().expect("rsnap");
    let head = rsnap
        .get_manifest("head")
        .expect("get_manifest")
        .expect("head recovered from WAL");
    assert_eq!(head.generation, 2);
    assert_eq!(head.pinned_roots, vec![root2]);
    assert_eq!(head.delivery_roots, vec![root1]);
    assert!(rsnap.contains(&root1).expect("root1 survived"));
    assert!(rsnap.contains(&root2).expect("root2 survived"));
    assert!(!rsnap.contains(&root3).expect("buffered root3 discarded"));
    drop(rsnap);

    // Explicit sync checkpoints manifests.bin and cleans up active.wal.
    recovered.sync().expect("sync checkpoint");
    assert!(crash_dir.0.join("manifests.bin").exists());
    assert!(!crash_dir.0.join("active.wal").exists());
    drop(recovered);

    // Clean drop of live provider with unsynced buffered commit 3 must ALSO preserve durable gen 2
    // without promoting buffered gen 3!
    drop(s1);
    drop(s2);
    drop(provider);
    let after_drop = ProtectedSlabProvider::open_with(&dir.0, opts, VerifyMode::FullScan)
        .expect("reopen after drop with buffered");
    let head_after_drop = after_drop
        .snapshot()
        .expect("snap")
        .get_manifest("head")
        .expect("get_manifest")
        .expect("head preserved");
    assert_eq!(
        head_after_drop.generation, 2,
        "Drop must not promote unsynced SyncMode::Buffered commits"
    );
}

#[test]
fn pasg_v2_mmapped_zero_heap_cold_reopen_delta_extend_and_compaction() {
    let dir = TempDir::new("pasg-v2-zero-heap");
    let sha = Sha256Alg::new();
    let opts = MmapProtectedSlabOptions {
        small_slab_capacity: 256 * 1024,
        backing: SlabBacking::File,
    };

    const INITIAL_CHUNKS: usize = 3_500;
    const ADDED_CHUNKS: usize = 400;

    let mut initial = Vec::with_capacity(INITIAL_CHUNKS);
    {
        let store = MmapProtectedSlab::open_with(&dir.0, opts).expect("open");
        assert!(
            store.large_chunk_threshold() >= 64 * 1024,
            "256 KiB+ slab capacity must pack chunks up to 64 KiB (got {})",
            store.large_chunk_threshold()
        );
        for i in 0..INITIAL_CHUNKS {
            // Mix small (64 B) and medium (~5 KiB) chunks to exercise slab packing too.
            let payload = if i % 40 == 0 {
                let mut v = vec![(i & 0xff) as u8; 5_000];
                v[..8].copy_from_slice(&(i as u64).to_le_bytes());
                v
            } else {
                format!("pasg-v2-block-{i:06}-payload-bytes").into_bytes()
            };
            let h = sha.hash_parts(&[&payload]);
            store.commit(h, &payload).expect("commit");
            initial.push((h, payload));
        }
        store.flush().expect("flush");
        store.write_global_index().expect("write PASG v2");
        assert_eq!(
            store.delta_index_len(),
            0,
            "write_global_index must swap onto mmapped PASG v2 and clear delta_index"
        );
        assert_eq!(store.mmapped_index_len(), INITIAL_CHUNKS);
    }

    // 1. Cold reopen: zero heap delta_index population, every chunk readable via mmapped PASG v2!
    let mut added = Vec::with_capacity(ADDED_CHUNKS);
    {
        let reopened = MmapProtectedSlab::open_with(&dir.0, opts).expect("cold reopen");
        assert!(reopened.loaded_from_global_index());
        assert_eq!(
            reopened.delta_index_len(),
            0,
            "cold PASG v2 reopen must keep delta_index empty (zero heap HashMap population)"
        );
        assert_eq!(reopened.mmapped_index_len(), INITIAL_CHUNKS);
        assert_eq!(reopened.len().expect("len"), INITIAL_CHUNKS);

        for (h, expected) in &initial {
            assert!(BlockStore::contains(&reopened, h).expect("contains"));
            let leaf = reopened.chunk(h).expect("chunk").expect("present");
            assert_eq!(leaf.as_bytes(), expected.as_slice());
        }
        // Lookups must never populate delta_index!
        assert_eq!(reopened.delta_index_len(), 0);

        // 2. Newly committed blocks extend the mmapped index via small delta_index.
        for j in 0..ADDED_CHUNKS {
            let payload = format!("pasg-v2-delta-extension-{j:06}").into_bytes();
            let h = sha.hash_parts(&[&payload]);
            reopened.commit(h, &payload).expect("commit delta");
            added.push((h, payload));
        }
        reopened.flush().expect("flush delta");
        assert_eq!(reopened.delta_index_len(), ADDED_CHUNKS);
        assert_eq!(reopened.mmapped_index_len(), INITIAL_CHUNKS);
        assert_eq!(reopened.len().expect("len"), INITIAL_CHUNKS + ADDED_CHUNKS);

        for (h, expected) in &added {
            let leaf = reopened.chunk(h).expect("chunk delta").expect("present");
            assert_eq!(leaf.as_bytes(), expected.as_slice());
        }
        // Merge delta into PASG v2 and verify delta clears cleanly.
        reopened.write_global_index().expect("merge PASG v2");
        assert_eq!(reopened.delta_index_len(), 0);
        assert_eq!(reopened.mmapped_index_len(), INITIAL_CHUNKS + ADDED_CHUNKS);
    }

    // 3. Second cold reopen verifies merged blocks survive and tests compaction directly over
    //    mmapped PASG v2 (with zero eager SlabMeta::hashes in memory!).
    {
        let reopened2 = MmapProtectedSlab::open_with(&dir.0, opts).expect("reopen 2");
        assert!(reopened2.loaded_from_global_index());
        assert_eq!(reopened2.delta_index_len(), 0);
        assert_eq!(reopened2.mmapped_index_len(), INITIAL_CHUNKS + ADDED_CHUNKS);

        // Keep only every 4th initial chunk plus all added chunks, then compact!
        let mut live_set = std::collections::HashSet::new();
        for (i, (h, _)) in initial.iter().enumerate() {
            if i % 4 == 0 {
                live_set.insert(*h);
            }
        }
        for (h, _) in &added {
            live_set.insert(*h);
        }

        let report = reopened2
            .compact_slabs(&live_set, 0.5)
            .expect("compact over mmapped PASG v2");
        assert!(report.slabs_retired >= 1);
        assert!(report.chunks_reclaimed > INITIAL_CHUNKS / 2);
        assert_eq!(report.slabs_deferred, 0);
        assert_eq!(reopened2.delta_index_len(), 0);
        assert_eq!(reopened2.len().expect("len after compact"), live_set.len());

        for (i, (h, expected)) in initial.iter().enumerate() {
            let got = BlockStore::get(&reopened2, h).expect("get");
            if i % 4 == 0 {
                assert_eq!(got.as_deref(), Some(expected.as_slice()));
            } else {
                assert!(got.is_none(), "reclaimed chunk {i} must be gone");
            }
        }
        for (h, expected) in &added {
            let got = BlockStore::get(&reopened2, h).expect("get added");
            assert_eq!(got.as_deref(), Some(expected.as_slice()));
        }
    }

    // 4. Third cold reopen after compaction!
    {
        let reopened3 = MmapProtectedSlab::open_with(&dir.0, opts).expect("reopen 3");
        assert!(reopened3.loaded_from_global_index());
        assert_eq!(reopened3.delta_index_len(), 0);
        for (h, expected) in &added {
            let leaf = reopened3.chunk(h).expect("chunk").expect("present");
            assert_eq!(leaf.as_bytes(), expected.as_slice());
        }
    }
}

#[test]
fn pasg_v1_backward_compat_upgrades_transparently_to_v2() {
    let dir = TempDir::new("pasg-v1-compat");
    let sha = Sha256Alg::new();
    let opts = MmapProtectedSlabOptions {
        small_slab_capacity: 64 * 1024,
        backing: SlabBacking::File,
    };

    let mut entries = Vec::new();
    let slab_data_len: u64;
    let slab_id: u64;
    {
        let store = MmapProtectedSlab::open_with(&dir.0, opts).expect("open");
        for i in 0..64u32 {
            let payload = format!("legacy-pasg-v1-item-{i}").into_bytes();
            let h = sha.hash_parts(&[&payload]);
            store.commit(h, &payload).expect("commit");
            entries.push((h, payload));
        }
        store.flush().expect("flush");
        let first_loc = store.location(&entries[0].0).expect("loc").expect("sealed");
        slab_id = first_loc.slab_id;
        // Read data_len from PASI header of the single slab.
        let idx_raw =
            fs::read(dir.0.join("slabs").join(format!("{slab_id:016x}.idx"))).expect("read idx");
        slab_data_len = u64::from_le_bytes(idx_raw[8..16].try_into().unwrap());

        // Synthesize a legacy PASG v1 global.idx on disk!
        let mut v1 = Vec::new();
        v1.extend_from_slice(b"PASG");
        v1.extend_from_slice(&1u32.to_le_bytes()); // version = 1
        v1.extend_from_slice(&1u32.to_le_bytes()); // slab_count = 1
        v1.extend_from_slice(&slab_id.to_le_bytes());
        v1.extend_from_slice(&slab_data_len.to_le_bytes());
        v1.extend_from_slice(&(entries.len() as u64).to_le_bytes());
        v1.extend_from_slice(&(entries.len() as u64).to_le_bytes());
        for (h, _) in &entries {
            let loc = store.location(h).expect("loc").expect("present");
            v1.extend_from_slice(&loc.slab_id.to_le_bytes());
            v1.push(h.algorithm_id().as_u8());
            v1.extend_from_slice(h.as_bytes());
            v1.extend_from_slice(&(loc.offset as u64).to_le_bytes());
            v1.extend_from_slice(&(loc.len as u64).to_le_bytes());
        }
        fs::write(dir.0.join("global.idx"), &v1).expect("write legacy PASG v1");
    }

    // Reopen must transparently upgrade PASG v1 -> PASG v2 with delta_index empty!
    let reopened = MmapProtectedSlab::open_with(&dir.0, opts).expect("reopen v1");
    assert!(reopened.loaded_from_global_index());
    assert_eq!(reopened.delta_index_len(), 0);
    assert_eq!(reopened.mmapped_index_len(), entries.len());
    for (h, expected) in &entries {
        let leaf = reopened.chunk(h).expect("chunk").expect("present");
        assert_eq!(leaf.as_bytes(), expected.as_slice());
    }
    // Verify global.idx on disk is now version 2!
    let hdr = fs::read(dir.0.join("global.idx")).expect("read upgraded global.idx");
    assert_eq!(&hdr[..4], b"PASG");
    assert_eq!(u32::from_le_bytes(hdr[4..8].try_into().unwrap()), 2);
}

#[test]
fn provider_wal_rotation_skips_full_pasg_rewrite_and_prefix_pasg_recovers() {
    use protoarc_tree::SnapshotView;
    use protoarc_tree::provider::BorrowedBlock;

    let dir = TempDir::new("wal-rotate-no-pasg-stall");
    let crash_dir = TempDir::new("wal-rotate-prefix-crash");
    let sha = Sha256Alg::new();
    let opts = MmapProtectedSlabOptions {
        small_slab_capacity: 64 * 1024,
        backing: SlabBacking::File,
    };

    let provider =
        ProtectedSlabProvider::open_with(&dir.0, opts, VerifyMode::TrustedMetadata).expect("open");

    // Seed an initial synced block and explicitly sync() to create a PASG v2 global.idx baseline.
    let base_bytes = vec![0xABu8; 256];
    let base_hash = sha.hash_parts(&[&base_bytes]);
    {
        let mut tx = provider.begin_write().expect("base tx");
        tx.put_block(BorrowedBlock::new(base_hash, &base_bytes))
            .expect("put base");
        tx.publish_manifest(
            "head",
            &PublishedManifest::new(1, "v1", vec![base_hash], b"base".as_slice()),
        )
        .expect("pub base");
        tx.commit(SyncMode::Synced).expect("commit base");
    }
    provider.sync().expect("baseline sync");
    let pasg_before = fs::read(dir.0.join("global.idx")).expect("baseline global.idx");
    assert_eq!(&pasg_before[..4], b"PASG");

    // Cross WAL_CHECKPOINT_THRESHOLD (1024) synced commits.
    let mut last_hash = base_hash;
    for seq in 2..=1030u64 {
        let mut payload = vec![0u8; 64];
        payload[..8].copy_from_slice(&seq.to_le_bytes());
        let h = sha.hash_parts(&[&payload]);
        let mut tx = provider.begin_write().expect("tx");
        tx.put_block(BorrowedBlock::new(h, &payload)).expect("put");
        tx.publish_manifest(
            "head",
            &PublishedManifest::new(seq, "v1", vec![base_hash, h], seq.to_le_bytes().to_vec()),
        )
        .expect("pub");
        tx.commit(SyncMode::Synced).expect("commit");
        last_hash = h;
    }

    // Periodic WAL rotation must NOT have rewritten global.idx while below DELTA_MERGE_THRESHOLD.
    let pasg_after_rotate = fs::read(dir.0.join("global.idx")).expect("global.idx after rotate");
    assert_eq!(
        pasg_after_rotate, pasg_before,
        "periodic WAL rotation should not rewrite PASG global.idx"
    );

    // Simulate abrupt crash while provider is still open: global.idx covers only the base slab,
    // while newer slabs were sealed by WAL rotation and newer commits live in active.wal.
    copy_dir_recursive(&dir.0, &crash_dir.0);
    {
        let crashed =
            ProtectedSlabProvider::open_with(&crash_dir.0, opts, VerifyMode::TrustedMetadata)
                .expect("reopen crashed prefix-PASG");
        assert!(
            crashed.protected_slab().loaded_from_global_index(),
            "prefix PASG base should still load zero-heap"
        );
        assert!(
            crashed.protected_slab().delta_index_len() > 0,
            "trailing sealed slabs after PASG prefix should load into delta overlay"
        );
        let snap = crashed.snapshot().expect("crash snap");
        let m = snap
            .get_manifest("head")
            .expect("manifest")
            .expect("present");
        assert_eq!(m.generation, 1030);
        assert!(snap.contains(&base_hash).expect("base live"));
        assert!(snap.contains(&last_hash).expect("last live"));
    }

    // Clean Drop updates global.idx so the subsequent open has an empty delta overlay.
    drop(provider);
    let clean =
        ProtectedSlabProvider::open_with(&dir.0, opts, VerifyMode::FullScan).expect("reopen clean");
    assert!(clean.protected_slab().loaded_from_global_index());
    assert_eq!(clean.protected_slab().delta_index_len(), 0);
    let snap = clean.snapshot().expect("clean snap");
    assert_eq!(
        snap.get_manifest("head")
            .expect("manifest")
            .expect("present")
            .generation,
        1030
    );
    assert!(snap.contains(&last_hash).expect("last present"));
}
