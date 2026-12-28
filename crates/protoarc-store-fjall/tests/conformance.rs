// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Full `StorageProvider` conformance + native `OrderedReader`/`OrderedWriter` + `SpatialIndexView`
//! tests for `FjallProvider`.

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use bytes::Bytes;
use protoarc_store_fjall::FjallProvider;
use protoarc_tree::conformance::{ConformanceHarness, run_storage_provider_conformance};
use protoarc_tree::{
    BlockReader, DecodeOptions, LayeredOrderedView, MortonBox, OrderedDelta, OrderedKey,
    OrderedMapView, OrderedProtoMap, PublishedManifest, Sha256Alg, SnapshotOrderedView,
    SpatialIndexView, StorageProvider, StoreError, SyncMode, TreeHash, VerifyMode,
    WriteTransaction,
};

struct TempDirGuard(PathBuf);

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct FjallHarness {
    dir: PathBuf,
    _guard: TempDirGuard,
}

impl FjallHarness {
    fn new(label: &str) -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "protoarc-05-fjall-{label}-{}-{n}",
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

impl ConformanceHarness for FjallHarness {
    type Provider = FjallProvider;

    fn open(&mut self, verify: VerifyMode) -> Result<Self::Provider, StoreError> {
        FjallProvider::open_with(&self.dir, verify)
    }

    fn crash_and_reopen(
        &mut self,
        provider: Self::Provider,
        verify: VerifyMode,
    ) -> Result<Self::Provider, StoreError> {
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
fn fjall_provider_passes_full_storage_conformance_suite() {
    run_storage_provider_conformance(FjallHarness::new);
}

#[test]
fn fjall_native_ordered_morton_and_layered_overlay_parity() {
    let mut h = FjallHarness::new("ordered-morton");
    let provider = h.open(VerifyMode::OnRead).expect("open");
    let alg = Sha256Alg::default();

    let mut delta = OrderedDelta::new();
    for t in 0u64..16 {
        for p in 0u64..8 {
            let k = OrderedKey::from_morton([t, p]);
            delta.insert(k.into_bytes(), Bytes::from(format!("fj:{t}:{p}")));
        }
    }

    let (base_map, root) = {
        let snap0 = provider.snapshot().unwrap();
        let mut tx = provider.begin_write().unwrap();
        let (m, r) = delta
            .commit_into_tx(&OrderedProtoMap::new(), "mkt", &alg, &snap0, &mut tx)
            .unwrap();
        tx.publish_manifest(
            "mkt",
            &PublishedManifest::new(1, "fj/1", vec![r], b"".as_slice()),
        )
        .unwrap();
        tx.commit(SyncMode::Synced).unwrap();
        (m, r)
    };

    let snap = provider.snapshot().unwrap();
    let view =
        SnapshotOrderedView::open(&snap, "mkt", root, &alg, DecodeOptions::default()).unwrap();
    assert!(view.is_native());

    let qbox = MortonBox::new([4, 2], [9, 6]).unwrap();
    assert_eq!(
        view.query_box(&qbox, 16).unwrap().entries,
        base_map.query_box(&qbox, 16).unwrap().entries
    );

    // Transitive overlay with tombstones + inserts.
    let mut fork = OrderedDelta::new();
    fork.remove(OrderedKey::from_morton([5, 3]).into_bytes());
    fork.insert(
        OrderedKey::from_morton([6, 4]).into_bytes(),
        Bytes::from_static(b"fj:fork-override"),
    );
    let expected = fork.apply_to_map(&base_map);
    let layered = LayeredOrderedView::new(&view, &fork);
    assert_eq!(
        layered.query_box(&qbox, 16).unwrap().entries,
        expected.query_box(&qbox, 16).unwrap().entries
    );
    assert_eq!(
        layered
            .predecessor(OrderedKey::from_morton([5, 4]).as_bytes())
            .unwrap(),
        expected
            .predecessor(OrderedKey::from_morton([5, 4]).as_bytes())
            .unwrap()
    );
}

#[test]
fn fjall_block_guard_into_bytes_is_zero_copy() {
    use protoarc_tree::{BorrowedBlock, BorrowedBlockReader, HasherAlg};

    let mut h = FjallHarness::new("zero-copy-bytes");
    let provider = h.open(VerifyMode::TrustedMetadata).expect("open");
    let payload = vec![0x5Au8; 4096];
    let hash = Sha256Alg::default().hash_parts(&[&payload]);

    {
        let mut tx = provider.begin_write().unwrap();
        tx.put_block(BorrowedBlock::new(hash, &payload)).unwrap();
        tx.publish_manifest(
            "head",
            &PublishedManifest::new(1, "fj/1", vec![hash], Bytes::new()),
        )
        .unwrap();
        tx.commit(SyncMode::Synced).unwrap();
    }

    let snap = provider.snapshot().unwrap();
    let guard = snap.get_borrowed(&hash).unwrap().expect("guard present");
    let guard_ptr = guard.as_ref().as_ptr();
    let owned = guard.into_bytes();
    assert_eq!(owned.as_ref(), payload.as_slice());
    assert_eq!(
        owned.as_ptr(),
        guard_ptr,
        "FjallBlockGuard::into_bytes must hand off fjall::UserValue via Bytes::from_owner with zero memcpy"
    );

    let via_get = snap.get(&hash).unwrap().expect("get present");
    assert_eq!(via_get.as_ref(), payload.as_slice());
}

#[test]
fn fjall_cold_spine_functor_demand_and_native_ordered_acceleration() {
    use protoarc_tree::{
        AlgorithmId, FieldPath, OrderedIndexCatalog, OrderedIndexSpec, RegionMask,
        prove_cold_morton_box, verify_morton_box_proof,
    };

    let mut h = FjallHarness::new("cold-functor");
    let provider = h.open(VerifyMode::OnRead).expect("open");
    let alg = Sha256Alg::default();
    let opts = DecodeOptions::default();

    let indexed_mask = RegionMask::from_path(&FieldPath::fields(&[3]));
    let unindexed_mask = RegionMask::from_path(&FieldPath::fields(&[9]));

    let mut catalog = OrderedIndexCatalog::new();
    let (idx_id, _) = catalog.register(OrderedIndexSpec::new(
        "fj_morton",
        indexed_mask.clone(),
        AlgorithmId::SHA256,
    ));

    let mut oracle = OrderedProtoMap::new();
    let mut init = OrderedDelta::new();
    for x in 0u64..12 {
        for y in 0u64..12 {
            let k = OrderedKey::from_morton([x, y]);
            let v = Bytes::from(format!("fj:{x}:{y}"));
            oracle = oracle.insert(k.as_bytes(), v.clone());
            init.insert(k.into_bytes(), v);
        }
    }

    {
        let snap = provider.snapshot().unwrap();
        let mut tx = provider.begin_write().unwrap();
        let staged = catalog
            .stage_delta_into_tx(idx_id, &indexed_mask, &init, &alg, &snap, &mut tx, &opts)
            .unwrap()
            .unwrap();
        tx.publish_manifest(
            "fj_morton",
            &PublishedManifest::new(1, "fj/2", vec![staged.new_root], b"".as_slice()),
        )
        .unwrap();
        drop(snap);
        tx.commit(SyncMode::Synced).unwrap();
        catalog.apply_committed(staged);
    }

    let mut edit = OrderedDelta::new();
    let k_del = OrderedKey::from_morton([4, 4]);
    let k_ins = OrderedKey::from_morton([19, 17]);
    edit.remove(k_del.as_bytes().to_vec());
    edit.insert(k_ins.as_bytes().to_vec(), Bytes::from_static(b"fj:new"));
    oracle = oracle
        .remove(k_del.as_bytes())
        .insert(k_ins.as_bytes(), Bytes::from_static(b"fj:new"));

    {
        let snap = provider.snapshot().unwrap();
        let mut tx = provider.begin_write().unwrap();
        assert!(
            catalog
                .stage_delta_into_tx(idx_id, &unindexed_mask, &edit, &alg, &snap, &mut tx, &opts)
                .unwrap()
                .is_none()
        );
        let staged = catalog
            .stage_delta_into_tx(idx_id, &indexed_mask, &edit, &alg, &snap, &mut tx, &opts)
            .unwrap()
            .unwrap();
        assert!(staged.stats.blocks_read <= 16);
        assert!(staged.stats.blocks_written <= 16);
        tx.publish_manifest(
            "fj_morton",
            &PublishedManifest::new(2, "fj/2", vec![staged.new_root], b"".as_slice()),
        )
        .unwrap();
        drop(snap);
        tx.commit(SyncMode::Synced).unwrap();
        catalog.apply_committed(staged);
    }

    let root = catalog.root(idx_id).unwrap();
    assert_eq!(root, oracle.root_hash(&alg).unwrap());

    let snap = provider.snapshot().unwrap();
    let view = catalog
        .open_view(&snap, idx_id, &alg, opts)
        .unwrap()
        .unwrap();
    assert!(view.is_native());

    let qbox = MortonBox::new([2, 2], [20, 20]).unwrap();
    assert_eq!(
        view.query_box(&qbox, 12).unwrap().entries,
        oracle.query_box(&qbox, 12).unwrap().entries
    );
    let proof = prove_cold_morton_box(root, &qbox, 12, &snap, &alg, &opts).unwrap();
    let verified = verify_morton_box_proof(root, &qbox, &proof, &alg).unwrap();
    assert_eq!(
        verified.entries,
        oracle.query_box(&qbox, 12).unwrap().entries
    );
}
