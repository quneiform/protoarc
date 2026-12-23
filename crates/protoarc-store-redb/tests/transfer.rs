// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! ProtoArc 0.5.2 cross-provider bounded-memory streaming transfer tests:
//! `RedbProvider` ↔ `ProtectedSlabProvider` ↔ `MemProvider`, incremental delta skip,
//! interrupted-export atomicity, and `BulkIngestWriter` streaming.

use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use protoarc_store_redb::RedbProvider;
use protoarc_tree::conformance::build_sample_arc;
use protoarc_tree::{
    DecodeOptions, FieldPath, Keccak256Alg, MemProvider, MmapProtectedSlabOptions, PathStep,
    ProtectedSlabProvider, ProtoTree, PublishedManifest, ReaderAsBlockStore, ReclaimOptions,
    RedactionMode, Scalar, Sha256Alg, SlabBacking, SnapshotView, StorageProvider, StoreBackedTree,
    SyncMode, TransferError, TransferOptions, VerifyMode, WriteTransaction, dehydrate_into_tx,
    export_manifests, export_manifests_into_bulk, export_manifests_with_hook,
    provisional_chunk_config,
};

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        static N: AtomicU64 = AtomicU64::new(0);
        let n = N.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "protoarc-052-transfer-{label}-{}-{n}",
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

#[test]
fn redb_to_sealed_to_redb_streaming_transfer_preserves_delivery_roots_and_skips_existing() {
    let dir_redb_src = TempDir::new("redb-src");
    let dir_sealed = TempDir::new("sealed-mid");
    let dir_redb_dst = TempDir::new("redb-dst");

    let redb_src = RedbProvider::open(&dir_redb_src.0).expect("open redb src");
    let sealed_mid = ProtectedSlabProvider::open_with(
        &dir_sealed.0,
        MmapProtectedSlabOptions {
            small_slab_capacity: 64 * 1024,
            backing: SlabBacking::File,
        },
        VerifyMode::OnRead,
    )
    .expect("open sealed");

    let sha = Sha256Alg::new();
    let keccak = Keccak256Alg::new();

    // Populate source redb with multi-chunk SHA-256 Frontier state + Keccak-256 pending delivery.
    let state_v1 = build_sample_arc(11, 10_000);
    let delivery_v1 = build_sample_arc(901, 6_000);
    let snap0 = redb_src.snapshot().expect("snap0");
    let mut tx = redb_src.begin_write().expect("begin_write");
    let r_state = dehydrate_into_tx(&state_v1, &sha, &snap0, &mut tx).expect("dehydrate state");
    let r_deliv = dehydrate_into_tx(&delivery_v1, &keccak, &snap0, &mut tx).expect("dehydrate del");
    drop(snap0);

    let m1 = PublishedManifest::new(1, "achron-ckpt/1", vec![r_state], b"ckpt-v1".as_slice())
        .with_delivery_roots(vec![r_deliv]);
    tx.publish_manifest("achron/main", &m1).expect("publish");
    tx.commit(SyncMode::Synced).expect("commit src");

    // 1. Bounded-memory streaming export: RedbProvider -> ProtectedSlabProvider (tiny batch budget!).
    let opts = TransferOptions {
        max_batch_blocks: 2,
        max_batch_bytes: 2048,
        probe_chunk_size: 4,
        verify_blocks: true,
        sync: SyncMode::Synced,
        manifest_prefix: "achron/".into(),
        extra_roots: Vec::new(),
    };
    let rep1 = export_manifests(&redb_src, &sealed_mid, &opts).expect("redb -> sealed");
    assert_eq!(rep1.manifests_exported, 1);
    assert!(rep1.blocks_transferred >= 8);
    assert_eq!(rep1.blocks_skipped_existing, 0);
    assert!(rep1.batches_flushed >= 3, "must stream in bounded batches");

    // Verify sealed destination integrity & full hydration of both pinned_roots and delivery_roots.
    sealed_mid
        .verify(VerifyMode::FullScan)
        .expect("sealed FullScan");
    let ssnap = sealed_mid.snapshot().expect("ssnap");
    let sm = ssnap
        .get_manifest("achron/main")
        .expect("manifest")
        .expect("present");
    assert_eq!(sm, m1);

    let ro = Arc::new(ReaderAsBlockStore(&ssnap));
    let state_tree = StoreBackedTree::new(
        r_state,
        Arc::clone(&ro),
        DecodeOptions::untrusted(),
        provisional_chunk_config(),
        RedactionMode::None,
    );
    assert_eq!(
        ProtoTree::get(&state_tree, &FieldPath::fields(&[1]))
            .expect("get")
            .and_then(|v| v.as_scalar()),
        Some(Scalar::Uint64(11))
    );
    let deliv_tree = StoreBackedTree::new(
        r_deliv,
        ro,
        DecodeOptions::untrusted(),
        provisional_chunk_config(),
        RedactionMode::None,
    );
    assert_eq!(
        ProtoTree::get(
            &deliv_tree,
            &FieldPath::new(vec![PathStep::field(3), PathStep::field(2)])
        )
        .expect("get child")
        .as_ref()
        .and_then(|v| v.as_str()),
        Some("child-901")
    );
    drop(ssnap);

    // 2. Incremental re-export with identical state skips 100% of existing blocks!
    let rep_inc = export_manifests(&redb_src, &sealed_mid, &opts).expect("incremental export");
    assert_eq!(rep_inc.blocks_transferred, 0);
    assert_eq!(rep_inc.blocks_skipped_existing, rep1.blocks_transferred);

    // 3. Single-transaction BulkIngest export: ProtectedSlabProvider -> fresh RedbProvider.
    let redb_dst = RedbProvider::open(&dir_redb_dst.0).expect("open redb dst");
    let dst_snap = redb_dst.snapshot().expect("dst snap");
    let bulk = redb_dst.begin_bulk_ingest().expect("begin_bulk_ingest");
    let rep_bulk =
        export_manifests_into_bulk(&sealed_mid, &dst_snap, bulk, &opts).expect("bulk import");
    drop(dst_snap);
    assert_eq!(rep_bulk.manifests_exported, 1);
    assert_eq!(rep_bulk.blocks_transferred, rep1.blocks_transferred);
    redb_dst
        .verify(VerifyMode::FullScan)
        .expect("redb dst FullScan");
    assert_eq!(
        redb_dst
            .snapshot()
            .expect("snap")
            .get_manifest("achron/main")
            .expect("get")
            .expect("present"),
        m1
    );
}

#[test]
fn interrupted_streaming_transfer_exposes_zero_partial_manifests_and_resumes_cleanly() {
    let src = MemProvider::new();
    let dst_dir = TempDir::new("interrupted-dst");
    let dst = RedbProvider::open(&dst_dir.0).expect("open dst");

    let sha = Sha256Alg::new();
    let arc = build_sample_arc(55, 14_000);
    let snap0 = src.snapshot().expect("snap0");
    let mut tx = src.begin_write().expect("begin_write");
    let root = dehydrate_into_tx(&arc, &sha, &snap0, &mut tx).expect("dehydrate");
    drop(snap0);
    tx.publish_manifest(
        "ckpt/atomic",
        &PublishedManifest::new(1, "t/1", vec![root], b"whole".as_slice()),
    )
    .expect("publish");
    tx.commit(SyncMode::Synced).expect("commit");

    let opts = TransferOptions {
        max_batch_blocks: 2,
        max_batch_bytes: 2048,
        probe_chunk_size: 2,
        verify_blocks: true,
        sync: SyncMode::Synced,
        manifest_prefix: String::new(),
        extra_roots: Vec::new(),
    };

    // Abort immediately after the first intermediate batch flushes.
    let err = export_manifests_with_hook(&src, &dst, &opts, |batch| {
        if batch == 1 {
            Err(TransferError::Aborted { batch })
        } else {
            Ok(())
        }
    })
    .expect_err("must abort on batch 1");
    assert!(matches!(err, TransferError::Aborted { batch: 1 }));

    // Zero partial manifests visible in destination!
    assert!(
        dst.snapshot()
            .expect("snap")
            .get_manifest("ckpt/atomic")
            .expect("get")
            .is_none()
    );

    // Resuming transfer completes cleanly and skips blocks already flushed in batch 1!
    let rep_resume = export_manifests(&src, &dst, &opts).expect("resume export");
    assert!(rep_resume.blocks_skipped_existing >= 2);
    assert!(rep_resume.blocks_transferred >= 1);
    assert!(
        dst.snapshot()
            .expect("snap")
            .get_manifest("ckpt/atomic")
            .expect("get")
            .is_some()
    );
    dst.verify(VerifyMode::FullScan).expect("FullScan ok");

    // Also verify orphaned partial blocks clean up cleanly via reclaim if never resumed.
    let dst2_dir = TempDir::new("interrupted-reclaim");
    let dst2 = RedbProvider::open(&dst2_dir.0).expect("open dst2");
    let _ = export_manifests_with_hook(&src, &dst2, &opts, |b| {
        if b == 1 {
            Err(TransferError::Aborted { batch: b })
        } else {
            Ok(())
        }
    });
    let reclaim = dst2
        .reclaim_unreachable(ReclaimOptions::default())
        .expect("reclaim");
    assert!(reclaim.blocks_reclaimed >= 2);
    assert_eq!(reclaim.blocks_retained, 0);
}
