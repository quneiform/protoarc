// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! ProtoArc 0.5.1 `RedbProvider` conformance & provider-specific test suite.

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use protoarc_store_redb::{REDB_FILE_NAME, RedbProvider};
use protoarc_tree::conformance::{
    ConformanceHarness, build_sample_arc, run_storage_provider_conformance,
};
use protoarc_tree::{
    BlockReader, BorrowedBlock, BulkIngestWriter, HasherAlg, PublishedManifest, ReclaimOptions,
    Sha256Alg, SnapshotView, StorageProvider, StoreError, SyncMode, TreeHash, VerifyMode,
    WriteTransaction, dehydrate_into_tx,
};

struct TempDirGuard(PathBuf);

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct RedbHarness {
    dir: PathBuf,
    _guard: TempDirGuard,
}

impl RedbHarness {
    fn new(label: &str) -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "protoarc-05-redb-{label}-{}-{n}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        Self {
            dir: dir.clone(),
            _guard: TempDirGuard(dir),
        }
    }
}

impl ConformanceHarness for RedbHarness {
    type Provider = RedbProvider;

    fn open(&mut self, verify: VerifyMode) -> Result<Self::Provider, StoreError> {
        RedbProvider::open_with(&self.dir, verify)
    }

    fn crash_and_reopen(
        &mut self,
        provider: Self::Provider,
        verify: VerifyMode,
    ) -> Result<Self::Provider, StoreError> {
        // Prevent clean-shutdown flush on Drop so reopen exercises real crash recovery
        // against the last SyncMode::Synced watermark on disk.
        provider.counters().refuse_writes();
        drop(provider);
        self.open(verify)
    }

    fn corrupt_block(&mut self, provider: &Self::Provider, hash: TreeHash) {
        let orig = provider
            .snapshot()
            .expect("snapshot")
            .get(&hash)
            .expect("get")
            .expect("present");
        let mut bad = orig.to_vec();
        let last = bad.len() - 1;
        bad[last] ^= 0xFF;
        provider
            .corrupt_block_for_test(hash, &bad)
            .expect("corrupt");
    }
}

#[test]
fn redb_provider_passes_full_storage_conformance_suite() {
    run_storage_provider_conformance(RedbHarness::new);
}

#[test]
fn redb_single_file_counters_sync_and_refuse_writes_atomic_rollback() {
    let mut h = RedbHarness::new("counters");
    let provider = h.open(VerifyMode::TrustedMetadata).expect("open");
    let counters = provider.counters();

    // Verify strictly 1 database file exists in the store directory.
    let files: Vec<String> = fs::read_dir(&h.dir)
        .expect("read_dir")
        .map(|e| e.expect("entry").file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(files, vec![REDB_FILE_NAME.to_owned()]);

    let alg = Sha256Alg::new();
    let arc1 = build_sample_arc(1, 2_000);
    let snap0 = provider.snapshot().expect("snap0");
    let mut tx = provider.begin_write().expect("begin_write");
    let r1 = dehydrate_into_tx(&arc1, &alg, &snap0, &mut tx).expect("dehydrate");
    drop(snap0);
    tx.publish_manifest(
        "head/main",
        &PublishedManifest::new(1, "redb/1", vec![r1], b"v1".as_slice()),
    )
    .expect("publish");
    tx.commit(SyncMode::Synced).expect("commit v1");

    assert!(counters.bytes_written() > 0);
    let syncs_after_v1 = counters.syncs();
    assert!(syncs_after_v1 >= 1);

    // Buffered commit does NOT increment sync count until explicit provider.sync().
    let arc2 = build_sample_arc(2, 2_000);
    let snap1 = provider.snapshot().expect("snap1");
    let mut tx = provider.begin_write().expect("begin_write");
    let r2 = dehydrate_into_tx(&arc2, &alg, &snap1, &mut tx).expect("dehydrate");
    drop(snap1);
    tx.publish_manifest(
        "head/main",
        &PublishedManifest::new(2, "redb/1", vec![r2], b"v2".as_slice()),
    )
    .expect("publish");
    tx.commit(SyncMode::Buffered).expect("commit buffered");
    assert_eq!(counters.syncs(), syncs_after_v1);

    provider.sync().expect("explicit sync");
    assert!(counters.syncs() > syncs_after_v1);

    // Inject disk write failure -> failed commit fences provider, and reopen recovers gen 2 intact.
    let arc3 = build_sample_arc(3, 2_000);
    let snap2 = provider.snapshot().expect("snap2");
    let mut tx = provider.begin_write().expect("begin_write");
    let r3 = dehydrate_into_tx(&arc3, &alg, &snap2, &mut tx).expect("dehydrate");
    drop(snap2);
    tx.publish_manifest(
        "head/main",
        &PublishedManifest::new(3, "redb/1", vec![r3], b"v3".as_slice()),
    )
    .expect("publish");
    counters.refuse_writes();
    assert!(tx.commit(SyncMode::Synced).is_err());
    assert!(provider.begin_write().is_err(), "provider must stay fenced");

    let reopened = h
        .crash_and_reopen(provider, VerifyMode::FullScan)
        .expect("reopen after refused write");
    let snap = reopened.snapshot().expect("snap");
    let m = snap
        .get_manifest("head/main")
        .expect("manifest")
        .expect("present");
    assert_eq!(m.generation, 2);
    assert!(snap.contains(&r2).expect("r2 intact"));
    assert!(!snap.contains(&r3).expect("r3 rolled back"));
}

#[test]
fn redb_bulk_ingest_and_inplace_reclamation() {
    let mut h = RedbHarness::new("bulk");
    let provider = h.open(VerifyMode::TrustedMetadata).expect("open");
    let alg = Sha256Alg::new();

    let mut payloads: Vec<(TreeHash, Vec<u8>)> = Vec::new();
    for i in 0u32..128 {
        let bytes = format!("bulk-block-{i:04}-payload").into_bytes();
        let hash = alg.hash_parts(&[&bytes]);
        payloads.push((hash, bytes));
    }

    let mut ingest = provider.begin_bulk_ingest().expect("begin_bulk_ingest");
    for chunk in payloads.chunks(32) {
        let borrowed: Vec<BorrowedBlock<'_>> = chunk
            .iter()
            .map(|(h, b)| BorrowedBlock::new(*h, b))
            .collect();
        ingest.ingest_batch(&borrowed).expect("ingest_batch");
    }
    let keep_roots: Vec<TreeHash> = payloads[..16].iter().map(|(h, _)| *h).collect();
    let receipt = ingest
        .finish(
            &[(
                "bulk/head",
                PublishedManifest::new(1, "bulk/1", keep_roots.clone(), b"bulk".as_slice()),
            )],
            SyncMode::Synced,
        )
        .expect("finish");
    assert_eq!(receipt.blocks_written, 128);

    // Reclaim removes the 112 unreferenced blocks in-place and keeps the 16 manifest roots.
    let rep = provider
        .reclaim_unreachable(ReclaimOptions::default())
        .expect("reclaim");
    assert_eq!(rep.blocks_retained, 16);
    assert_eq!(rep.blocks_reclaimed, 112);

    let reopened = h
        .crash_and_reopen(provider, VerifyMode::FullScan)
        .expect("reopen FullScan");
    let snap = reopened.snapshot().expect("snap");
    for h in &keep_roots {
        assert!(snap.contains(h).expect("kept"));
    }
    for (h, _) in &payloads[16..] {
        assert!(!snap.contains(h).expect("reclaimed"));
    }
}
