// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Full `StorageProvider` conformance + native `OrderedReader`/`OrderedWriter` + `SpatialIndexView`
//! tests for `SqliteProvider`.

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use bytes::Bytes;
use protoarc_store_sqlite::SqliteProvider;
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

struct SqliteHarness {
    dir: PathBuf,
    _guard: TempDirGuard,
}

impl SqliteHarness {
    fn new(label: &str) -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "protoarc-05-sqlite-{label}-{}-{n}",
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

impl ConformanceHarness for SqliteHarness {
    type Provider = SqliteProvider;

    fn open(&mut self, verify: VerifyMode) -> Result<Self::Provider, StoreError> {
        SqliteProvider::open_with(&self.dir, verify)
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
fn sqlite_provider_passes_full_storage_conformance_suite() {
    run_storage_provider_conformance(SqliteHarness::new);
}

#[test]
fn sqlite_native_ordered_morton_and_layered_overlay_parity() {
    let mut h = SqliteHarness::new("ordered-morton");
    let provider = h.open(VerifyMode::OnRead).expect("open");
    let alg = Sha256Alg::default();

    let mut delta = OrderedDelta::new();
    for t in 0u64..16 {
        for p in 0u64..8 {
            let k = OrderedKey::from_morton([t, p]);
            delta.insert(k.into_bytes(), Bytes::from(format!("sq:{t}:{p}")));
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
            &PublishedManifest::new(1, "sq/1", vec![r], b"".as_slice()),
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
        Bytes::from_static(b"sq:fork-override"),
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
