// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Reusable conformance suite for any [`StorageProvider`] implementation.
//!
//! Enable the `conformance` Cargo feature on `protoarc-tree` (typically in `[dev-dependencies]`)
//! and implement [`ConformanceHarness`] for your backend (`MemProvider`, `ProtectedSlabProvider`,
//! `RedbProvider`, or any custom database provider), then call
//! [`run_storage_provider_conformance`].

use std::collections::BTreeMap;
use std::sync::Arc;

use bytes::Bytes;

use crate::digest::{AlgorithmId, Blake3Alg, HasherAlg, Keccak256Alg, Sha256Alg, TreeHash};
use crate::node::{NodeRef, ProtoArc, ProtoNode};
use crate::path::{FieldPath, PathStep};
use crate::profile::{ProfiledRoots, ProtoArcProfile};
use crate::proof::verify_proof;
use crate::provider::{
    BlockReader, BorrowedBlock, BorrowedBlockReader, DynBorrowedBlockReader, PublishedManifest,
    ReaderAsBlockStore, ReclaimOptions, SnapshotView, StorageProvider, SyncMode, VerifyMode,
    WriteTransaction, dehydrate_into_tx,
};
use crate::remote::StoreBackedTree;
use crate::store::{BlockStore, DecodeOptions, StoreError};
use crate::traits::{ProtoTree, ProvableTree};
use crate::value::{FieldValue, Scalar};
use crate::{RedactionMode, provisional_chunk_config};

/// Provider-specific test lifecycle hooks required by [`run_storage_provider_conformance`].
pub trait ConformanceHarness {
    type Provider: StorageProvider;

    /// Open (or create) a fresh provider instance with `verify`.
    fn open(&mut self, verify: VerifyMode) -> Result<Self::Provider, StoreError>;

    /// Simulate a crash (dropping volatile state and any uncommitted/buffered commits) and reopen
    /// the same backing store under `verify`.
    fn crash_and_reopen(
        &mut self,
        provider: Self::Provider,
        verify: VerifyMode,
    ) -> Result<Self::Provider, StoreError>;

    /// Flip at least one byte in the stored payload for `hash` on backing storage so
    /// [`VerifyMode::FullScan`] and [`VerifyMode::OnRead`] corruption detection can be verified.
    fn corrupt_block(&mut self, provider: &Self::Provider, hash: TreeHash);
}

/// Build a multi-block sample [`ProtoArc`] with scalar, nested message, and `payload_len`-byte
/// `bytes` field.
pub fn build_sample_arc(tag: u64, payload_len: usize) -> ProtoArc {
    let mut child_fields = BTreeMap::new();
    child_fields.insert(1, FieldValue::Scalar(Scalar::Uint64(tag * 100 + 7)));
    child_fields.insert(2, FieldValue::string(format!("child-{tag}")));
    let child = Arc::new(ProtoNode::new(
        RedactionMode::None,
        child_fields,
        Vec::new(),
    ));

    let mut payload = vec![0u8; payload_len];
    for (i, b) in payload.iter_mut().enumerate() {
        *b = ((tag as usize + i * 31) & 0xFF) as u8;
    }

    let mut fields = BTreeMap::new();
    fields.insert(1, FieldValue::Scalar(Scalar::Uint64(tag)));
    fields.insert(2, FieldValue::Bytes(Bytes::from(payload)));
    fields.insert(3, FieldValue::Message(NodeRef::Hot(child)));
    let root = ProtoNode::new(RedactionMode::None, fields, Vec::new());
    ProtoArc::from_node(Arc::new(root))
}

/// Execute the full ProtoArc 0.5 [`StorageProvider`] conformance suite, calling `make_harness` to
/// obtain an isolated backing store for each scenario.
pub fn run_storage_provider_conformance<H: ConformanceHarness>(
    mut make_harness: impl FnMut(&str) -> H,
) {
    run_dyn_dispatch_and_borrowed_parity(&mut make_harness("dyn"));
    run_tx_abort_cas_and_durability_watermark(&mut make_harness("tx"));
    run_snapshot_hold_and_closed_index_gc(&mut make_harness("gc"));
    run_durable_delivery_roots_outbox_recovery(&mut make_harness("outbox"));
    run_verify_modes_and_corruption_detection(&mut make_harness("verify"));
    run_keccak256_end_to_end(&mut make_harness("keccak"));
}

fn assert_dyn_reader_and_snapshot(
    reader: &dyn BlockReader,
    borrowed: &dyn DynBorrowedBlockReader,
    snap: &dyn SnapshotView,
    hash: &TreeHash,
    expected_manifest: &str,
) {
    let owned = reader.get(hash).expect("dyn get").expect("present");
    assert!(reader.contains(hash).expect("dyn contains"));

    let mut observed = Vec::new();
    let found = borrowed
        .get_with(hash, &mut |slice| observed.extend_from_slice(slice))
        .expect("dyn get_with");
    assert!(found);
    assert_eq!(observed.as_slice(), owned.as_ref());

    assert!(
        snap.get_manifest(expected_manifest)
            .expect("manifest")
            .is_some()
    );
    let ro = ReaderAsBlockStore(reader);
    assert!(ro.put(*hash, Arc::clone(&owned)).is_err());
}

/// Verify `dyn`-compatibility, zero mutation on `SnapshotView`, and borrowed-read parity.
pub fn run_dyn_dispatch_and_borrowed_parity<H: ConformanceHarness>(h: &mut H) {
    let provider = h.open(VerifyMode::TrustedMetadata).expect("open");
    let alg = Sha256Alg::new();

    let arc = build_sample_arc(42, 9_000);
    let snap0 = provider.snapshot().expect("snap0");
    let mut tx = provider.begin_write().expect("begin_write");
    let root = dehydrate_into_tx(&arc, &alg, &snap0, &mut tx).expect("dehydrate");
    drop(snap0);

    let manifest = PublishedManifest::new(1, "conformance/1", vec![root], b"meta-42".as_slice());
    tx.publish_manifest("head/main", &manifest)
        .expect("publish");
    let receipt = tx.commit(SyncMode::Synced).expect("commit");
    assert_eq!(receipt.sync, SyncMode::Synced);
    assert!(receipt.blocks_written >= 4);

    let snap = provider.snapshot().expect("snap");
    assert_dyn_reader_and_snapshot(&snap, &snap, &snap, &root, "head/main");

    let guard = snap
        .get_borrowed(&root)
        .expect("get_borrowed")
        .expect("present");
    let via_with = snap
        .with_block(&root, |b| b.to_vec())
        .expect("with_block")
        .expect("present");
    let owned = snap.get(&root).expect("get").expect("present");
    assert_eq!(guard.as_ref(), owned.as_ref());
    assert_eq!(via_with.as_slice(), owned.as_ref());
}

/// Verify aborted transaction isolation, optimistic `cas_manifest`, prefix listing, and
/// `SyncMode::Buffered` vs. `SyncMode::Synced` crash recovery.
pub fn run_tx_abort_cas_and_durability_watermark<H: ConformanceHarness>(h: &mut H) {
    let provider = h.open(VerifyMode::TrustedMetadata).expect("open");
    let alg = Sha256Alg::new();

    let arc1 = build_sample_arc(1, 512);
    let arc2 = build_sample_arc(2, 512);
    let arc_abort = build_sample_arc(99, 512);

    {
        let snap = provider.snapshot().expect("snap");
        let mut tx = provider.begin_write().expect("begin_write");
        let r_abort = dehydrate_into_tx(&arc_abort, &alg, &snap, &mut tx).expect("dehydrate");
        tx.publish_manifest(
            "frontier/aborted",
            &PublishedManifest::new(1, "t/1", vec![r_abort], b"nope".as_slice()),
        )
        .expect("publish");
        drop(tx);
    }
    assert!(
        provider
            .snapshot()
            .expect("snap")
            .get_manifest("frontier/aborted")
            .expect("get_manifest")
            .is_none()
    );

    let snap = provider.snapshot().expect("snap");
    let mut tx = provider.begin_write().expect("begin_write");
    let r1 = dehydrate_into_tx(&arc1, &alg, &snap, &mut tx).expect("dehydrate");
    drop(snap);
    let m1 = PublishedManifest::new(1, "t/1", vec![r1], b"gen-1".as_slice());
    assert!(!tx.cas_manifest("frontier/a", Some(0), &m1).expect("cas"));
    assert!(tx.cas_manifest("frontier/a", None, &m1).expect("cas"));
    tx.publish_manifest("other/z", &m1).expect("publish other");
    tx.commit(SyncMode::Synced).expect("commit synced");

    let listed = provider
        .snapshot()
        .expect("snap")
        .list_manifests("frontier/")
        .expect("list");
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].0, "frontier/a");

    let snap = provider.snapshot().expect("snap");
    let mut tx = provider.begin_write().expect("begin_write");
    let r2 = dehydrate_into_tx(&arc2, &alg, &snap, &mut tx).expect("dehydrate");
    drop(snap);
    let m2 = PublishedManifest::new(2, "t/1", vec![r2], b"gen-2-buffered".as_slice());
    assert!(!tx.cas_manifest("frontier/a", Some(99), &m2).expect("cas"));
    assert!(tx.cas_manifest("frontier/a", Some(1), &m2).expect("cas"));
    tx.commit(SyncMode::Buffered).expect("commit buffered");

    assert_eq!(
        provider
            .snapshot()
            .expect("snap")
            .get_manifest("frontier/a")
            .expect("get_manifest")
            .expect("present")
            .generation,
        2
    );

    let reopened = h
        .crash_and_reopen(provider, VerifyMode::TrustedMetadata)
        .expect("reopen");
    let snap_after = reopened.snapshot().expect("snap_after");
    let recovered = snap_after
        .get_manifest("frontier/a")
        .expect("get_manifest")
        .expect("gen 1 present");
    assert_eq!(recovered.generation, 1);
    assert_eq!(recovered.payload, Bytes::from_static(b"gen-1"));
    assert!(snap_after.contains(&r1).expect("r1 present"));
    assert!(!snap_after.contains(&r2).expect("r2 not durable"));
}

/// Verify idle `SnapshotView` volatile holds, closed-index GC (zero zombie parents), explicit
/// `BorrowedBlock::with_children` tracing, and clean re-insertion after reclamation.
pub fn run_snapshot_hold_and_closed_index_gc<H: ConformanceHarness>(h: &mut H) {
    let provider = h.open(VerifyMode::TrustedMetadata).expect("open");
    let alg = Sha256Alg::new();

    let arc_v1 = build_sample_arc(10, 6_000);
    let child_v1_hash = match arc_v1.root().fields().get(&3).expect("child field") {
        FieldValue::Message(NodeRef::Hot(c)) => c.hash_for(&alg).expect("child hash"),
        other => panic!("unexpected field: {other:?}"),
    };
    let snap0 = provider.snapshot().expect("snap0");
    let mut tx = provider.begin_write().expect("begin_write");
    let root_v1 = dehydrate_into_tx(&arc_v1, &alg, &snap0, &mut tx).expect("dehydrate v1");
    drop(snap0);
    tx.publish_manifest(
        "state/head",
        &PublishedManifest::new(1, "s/1", vec![root_v1], b"v1".as_slice()),
    )
    .expect("publish");
    tx.commit(SyncMode::Synced).expect("commit v1");

    let snap_v1 = provider.snapshot().expect("snap_v1");

    let arc_v2 = build_sample_arc(20, 6_000);
    let mut tx = provider.begin_write().expect("begin_write");
    let root_v2 = dehydrate_into_tx(&arc_v2, &alg, &snap_v1, &mut tx).expect("dehydrate v2");
    tx.publish_manifest(
        "state/head",
        &PublishedManifest::new(2, "s/1", vec![root_v2], b"v2".as_slice()),
    )
    .expect("publish v2");
    tx.commit(SyncMode::Synced).expect("commit v2");

    let rep1 = provider
        .reclaim_unreachable(ReclaimOptions::default())
        .expect("reclaim with active hold");
    assert_eq!(rep1.blocks_reclaimed, 0);
    assert!(snap_v1.contains(&root_v1).expect("root_v1 live"));
    assert!(snap_v1.contains(&child_v1_hash).expect("child_v1 live"));

    let ro_v1 = Arc::new(ReaderAsBlockStore(&snap_v1));
    let tree_v1 = StoreBackedTree::new(
        root_v1,
        ro_v1,
        DecodeOptions::untrusted(),
        provisional_chunk_config(),
        RedactionMode::None,
    );
    let hydrated = ProtoTree::get(&tree_v1, &FieldPath::fields(&[1])).expect("read v1");
    assert_eq!(
        hydrated.and_then(|v| v.as_scalar()),
        Some(Scalar::Uint64(10))
    );

    drop(snap_v1);
    let rep2 = provider
        .reclaim_unreachable(ReclaimOptions::default())
        .expect("reclaim after hold drop");
    assert!(rep2.blocks_reclaimed >= 2);

    let snap_now = provider.snapshot().expect("snap_now");
    assert!(!snap_now.contains(&root_v1).expect("root_v1 reclaimed"));
    assert!(
        !snap_now
            .contains(&child_v1_hash)
            .expect("child_v1 reclaimed")
    );
    assert!(snap_now.contains(&root_v2).expect("root_v2 live"));
    drop(snap_now);

    let reopened = h
        .crash_and_reopen(provider, VerifyMode::FullScan)
        .expect("reopen FullScan");
    let snap_reopen = reopened.snapshot().expect("snap_reopen");
    assert!(!snap_reopen.contains(&root_v1).expect("no zombie parent"));
    assert!(
        !snap_reopen
            .contains(&child_v1_hash)
            .expect("no zombie child")
    );
    assert!(snap_reopen.contains(&root_v2).expect("v2 intact"));
    drop(snap_reopen);

    // Explicit BorrowedBlock::with_children DAG + reclaim -> re-insert -> reopen resurrection.
    let child_bytes = b"opaque-child-payload";
    let parent_bytes = b"opaque-parent-payload";
    let child_h = alg.hash_parts(&[child_bytes]);
    let parent_h = alg.hash_parts(&[parent_bytes]);
    let mut tx = reopened.begin_write().expect("begin_write");
    tx.put_block(BorrowedBlock::new(child_h, child_bytes))
        .expect("put child");
    tx.put_block(BorrowedBlock::new(parent_h, parent_bytes).with_children(&[child_h]))
        .expect("put parent");
    tx.publish_manifest(
        "opaque/dag",
        &PublishedManifest::new(1, "o/1", vec![parent_h], b"o1".as_slice()),
    )
    .expect("publish");
    tx.commit(SyncMode::Synced).expect("commit opaque");

    let r_keep = reopened
        .reclaim_unreachable(ReclaimOptions::default())
        .expect("reclaim keep");
    assert_eq!(r_keep.blocks_reclaimed, 0);

    let mut tx = reopened.begin_write().expect("begin_write");
    tx.delete_manifest("opaque/dag").expect("delete");
    tx.commit(SyncMode::Synced).expect("commit delete");
    let r_drop = reopened
        .reclaim_unreachable(ReclaimOptions::default())
        .expect("reclaim drop");
    assert_eq!(r_drop.blocks_reclaimed, 2);

    let mut tx = reopened.begin_write().expect("begin_write");
    tx.put_block(BorrowedBlock::new(child_h, child_bytes))
        .expect("re-put child");
    tx.put_block(BorrowedBlock::new(parent_h, parent_bytes).with_children(&[child_h]))
        .expect("re-put parent");
    tx.publish_manifest(
        "opaque/dag",
        &PublishedManifest::new(2, "o/1", vec![parent_h], b"o2".as_slice()),
    )
    .expect("re-publish");
    tx.commit(SyncMode::Synced).expect("commit re-insert");

    let reopened2 = h
        .crash_and_reopen(reopened, VerifyMode::FullScan)
        .expect("reopen after re-insert");
    let snap2 = reopened2.snapshot().expect("snap2");
    assert_eq!(
        snap2.get(&parent_h).expect("get").as_deref(),
        Some(parent_bytes.as_slice())
    );
    assert_eq!(
        snap2.get(&child_h).expect("get").as_deref(),
        Some(child_bytes.as_slice())
    );
}

/// Verify durable `PublishedManifest::delivery_roots` survive crash/reopen + compaction until
/// explicitly acknowledged.
pub fn run_durable_delivery_roots_outbox_recovery<H: ConformanceHarness>(h: &mut H) {
    let provider = h.open(VerifyMode::TrustedMetadata).expect("open");
    let alg = Sha256Alg::new();

    let frontier_v1 = build_sample_arc(101, 5_000);
    let pending_offer = build_sample_arc(777, 5_000);
    let offer_child_hash = match pending_offer.root().fields().get(&3).expect("child") {
        FieldValue::Message(NodeRef::Hot(c)) => c.hash_for(&alg).expect("child hash"),
        other => panic!("unexpected field: {other:?}"),
    };

    let snap0 = provider.snapshot().expect("snap0");
    let mut tx = provider.begin_write().expect("begin_write");
    let r_v1 = dehydrate_into_tx(&frontier_v1, &alg, &snap0, &mut tx).expect("dehydrate v1");
    let r_offer =
        dehydrate_into_tx(&pending_offer, &alg, &snap0, &mut tx).expect("dehydrate offer");
    drop(snap0);

    let m1 = PublishedManifest::new(1, "qune-checkpoint/1", vec![r_v1], b"ckpt-1".as_slice())
        .with_delivery_roots(vec![r_offer]);
    tx.publish_manifest("checkpoint/main", &m1)
        .expect("publish");
    tx.commit(SyncMode::Synced).expect("commit gen 1");

    let frontier_v2 = build_sample_arc(102, 5_000);
    let snap1 = provider.snapshot().expect("snap1");
    let mut tx = provider.begin_write().expect("begin_write");
    let r_v2 = dehydrate_into_tx(&frontier_v2, &alg, &snap1, &mut tx).expect("dehydrate v2");
    drop(snap1);

    let m2 = PublishedManifest::new(2, "qune-checkpoint/1", vec![r_v2], b"ckpt-2".as_slice())
        .with_delivery_roots(vec![r_offer]);
    tx.publish_manifest("checkpoint/main", &m2)
        .expect("publish");
    tx.commit(SyncMode::Synced).expect("commit gen 2");

    let reopened = h
        .crash_and_reopen(provider, VerifyMode::FullScan)
        .expect("reopen after crash");
    let rep = reopened
        .reclaim_unreachable(ReclaimOptions::default())
        .expect("reclaim after crash");
    assert!(
        rep.blocks_reclaimed >= 2,
        "superseded frontier_v1 should reclaim"
    );

    let snap = reopened.snapshot().expect("snap");
    assert!(!snap.contains(&r_v1).expect("v1 reclaimed"));
    assert!(snap.contains(&r_v2).expect("v2 live"));
    assert!(
        snap.contains(&r_offer)
            .expect("offer root survived crash+GC")
    );
    assert!(
        snap.contains(&offer_child_hash)
            .expect("offer child survived crash+GC")
    );
    let manifest = snap
        .get_manifest("checkpoint/main")
        .expect("manifest")
        .expect("present");
    assert_eq!(manifest.delivery_roots, vec![r_offer]);

    let ro = Arc::new(ReaderAsBlockStore(&snap));
    let offer_tree = StoreBackedTree::new(
        r_offer,
        ro,
        DecodeOptions::untrusted(),
        provisional_chunk_config(),
        RedactionMode::None,
    );
    let replayed_tag = ProtoTree::get(&offer_tree, &FieldPath::fields(&[1])).expect("replay tag");
    assert_eq!(
        replayed_tag.and_then(|v| v.as_scalar()),
        Some(Scalar::Uint64(777))
    );
    let replayed_child = ProtoTree::get(
        &offer_tree,
        &FieldPath::new(vec![PathStep::field(3), PathStep::field(2)]),
    )
    .expect("replay child");
    assert_eq!(
        replayed_child.as_ref().and_then(|v| v.as_str()),
        Some("child-777")
    );
    drop(snap);

    let mut tx = reopened.begin_write().expect("begin_write");
    let m3 = PublishedManifest::new(3, "qune-checkpoint/1", vec![r_v2], b"ckpt-3".as_slice());
    tx.publish_manifest("checkpoint/main", &m3)
        .expect("publish");
    tx.commit(SyncMode::Synced).expect("commit ack");

    let rep_ack = reopened
        .reclaim_unreachable(ReclaimOptions::default())
        .expect("reclaim after ack");
    assert!(rep_ack.blocks_reclaimed >= 2);
    let snap_final = reopened.snapshot().expect("snap_final");
    assert!(
        !snap_final
            .contains(&r_offer)
            .expect("offer reclaimed after ack")
    );
    assert!(
        !snap_final
            .contains(&offer_child_hash)
            .expect("offer child reclaimed after ack")
    );
    assert!(snap_final.contains(&r_v2).expect("v2 still live"));
}

/// Verify `VerifyMode::{TrustedMetadata, OnRead, FullScan}` bitrot detection.
pub fn run_verify_modes_and_corruption_detection<H: ConformanceHarness>(h: &mut H) {
    let provider = h.open(VerifyMode::TrustedMetadata).expect("open");
    let alg = Blake3Alg::new();

    let arc_good = build_sample_arc(500, 512);
    let arc_victim = build_sample_arc(501, 512);

    let snap0 = provider.snapshot().expect("snap0");
    let mut tx = provider.begin_write().expect("begin_write");
    let r_good = dehydrate_into_tx(&arc_good, &alg, &snap0, &mut tx).expect("dehydrate good");
    let r_victim = dehydrate_into_tx(&arc_victim, &alg, &snap0, &mut tx).expect("dehydrate victim");
    drop(snap0);

    tx.publish_manifest(
        "verify/test",
        &PublishedManifest::new(1, "v/1", vec![r_good, r_victim], b"ok".as_slice()),
    )
    .expect("publish");
    tx.commit(SyncMode::Synced).expect("commit");

    let clean_report = provider
        .verify(VerifyMode::FullScan)
        .expect("clean full scan");
    assert!(clean_report.blocks_checked >= 4);
    assert_eq!(clean_report.manifests_checked, 1);

    h.corrupt_block(&provider, r_victim);

    let provider = h
        .crash_and_reopen(provider, VerifyMode::TrustedMetadata)
        .expect("trusted reopen succeeds");
    assert!(
        provider.verify(VerifyMode::FullScan).is_err(),
        "FullScan must detect bitrot"
    );

    let provider = h
        .crash_and_reopen(provider, VerifyMode::OnRead)
        .expect("OnRead reopen succeeds");
    let snap = provider.snapshot().expect("snap");
    assert!(snap.get(&r_good).expect("healthy block ok").is_some());
    assert!(
        snap.get(&r_victim).is_err(),
        "OnRead get must fail on bitrot"
    );
    assert!(
        snap.get_borrowed(&r_victim).is_err(),
        "OnRead get_borrowed must fail on bitrot"
    );
    assert!(
        snap.get_with(&r_victim, &mut |_| {}).is_err(),
        "OnRead get_with must fail on bitrot"
    );
}

/// Verify `AlgorithmId::KECCAK256` (`3`) end-to-end dehydration, provider roundtrip, and
/// `FieldProof` verification.
pub fn run_keccak256_end_to_end<H: ConformanceHarness>(h: &mut H) {
    let provider = h.open(VerifyMode::OnRead).expect("open");
    let keccak = Keccak256Alg::new();
    assert_eq!(keccak.algorithm_id(), AlgorithmId::KECCAK256);

    let arc = build_sample_arc(2026, 5_000);
    let root_expected = arc.root_hash(&keccak).expect("keccak root");
    assert_eq!(root_expected.algorithm_id(), AlgorithmId::KECCAK256);

    let profile = ProtoArcProfile::new(
        &[
            AlgorithmId::SHA256,
            AlgorithmId::BLAKE3,
            AlgorithmId::KECCAK256,
        ],
        RedactionMode::None,
        provisional_chunk_config(),
    )
    .expect("profile");
    let profiled = ProfiledRoots::from_proto_arc(&arc, profile).expect("profiled roots");
    assert_eq!(
        profiled.root_for(AlgorithmId::KECCAK256),
        Some(root_expected)
    );

    let snap0 = provider.snapshot().expect("snap0");
    let mut tx = provider.begin_write().expect("begin_write");
    let root = dehydrate_into_tx(&arc, &keccak, &snap0, &mut tx).expect("dehydrate keccak");
    drop(snap0);
    assert_eq!(root, root_expected);
    tx.publish_manifest(
        "evm/state",
        &PublishedManifest::new(1, "evm/1", vec![root], b"keccak".as_slice()),
    )
    .expect("publish");
    tx.commit(SyncMode::Synced).expect("commit");

    let reopened = h
        .crash_and_reopen(provider, VerifyMode::FullScan)
        .expect("reopen FullScan keccak");
    let snap = reopened.snapshot().expect("snap");
    let ro = Arc::new(ReaderAsBlockStore(&snap));
    let tree = StoreBackedTree::new(
        root,
        ro,
        DecodeOptions::untrusted(),
        provisional_chunk_config(),
        RedactionMode::None,
    );

    let val = ProtoTree::get(&tree, &FieldPath::fields(&[1])).expect("read field 1");
    assert_eq!(val.and_then(|v| v.as_scalar()), Some(Scalar::Uint64(2026)));

    let proof = tree
        .prove_with(
            &FieldPath::new(vec![PathStep::field(3), PathStep::field(2)]),
            &keccak,
        )
        .expect("prove keccak field");
    assert!(verify_proof(root, &proof, RedactionMode::None));
}
