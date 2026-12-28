// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! End-to-end parity tests for the 3-layer indexing capability & transitive composition stack:
//! - Provider capability discovery (`SnapshotView::as_ordered_reader`, `WriteTransaction::as_ordered_writer`)
//! - Auto-dispatching `SnapshotOrderedView` (native `RedbSnapshot` B-tree when `ordered_index_root`
//!   matches vs. lazy `ColdOrderedView` over `PA3B` blocks on `MemProvider`, `ProtectedSlabProvider`, and
//!   post-transfer `RedbProvider` stores)
//! - Two-level stacked `LayeredOrderedView` (speculative fork 2 -> fork 1 -> backing store) with
//!   inserts, overwrites, tombstones, large `>256 B` `ColdBytes` payloads, 1D bounds/ranges/prefix,
//!   and blanket `SpatialIndexView<2>::query_box` Morton queries.

use std::fs;
use std::ops::Bound;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use bytes::Bytes;
use protoarc_store_redb::RedbProvider;
use protoarc_tree::{
    DecodeOptions, LayeredOrderedView, MemProvider, MortonBox, OrderedDelta, OrderedKey,
    OrderedMapView, OrderedProtoMap, ProtectedSlabProvider, PublishedManifest, Sha256Alg,
    SnapshotOrderedView, SnapshotView, SpatialIndexView, StorageProvider, SyncMode,
    TransferOptions, VerifyMode, WriteTransaction, export_manifests,
};

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        static N: AtomicU64 = AtomicU64::new(0);
        let n = N.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "protoarc-056-transitive-{label}-{}-{n}",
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

fn assert_ordered_parity<A, B>(a: &A, b: &B, probe_keys: &[OrderedKey], prefixes: &[Vec<u8>])
where
    A: OrderedMapView + ?Sized,
    B: OrderedMapView + ?Sized,
    A::Error: std::fmt::Debug,
    B::Error: std::fmt::Debug,
{
    for k in probe_keys {
        let kb = k.as_bytes();
        assert_eq!(a.get(kb).unwrap(), b.get(kb).unwrap(), "get mismatch");
        assert_eq!(
            a.contains(kb).unwrap(),
            b.contains(kb).unwrap(),
            "contains mismatch"
        );
        assert_eq!(
            a.lower_bound(kb).unwrap(),
            b.lower_bound(kb).unwrap(),
            "lower_bound mismatch"
        );
        assert_eq!(
            a.upper_bound(kb).unwrap(),
            b.upper_bound(kb).unwrap(),
            "upper_bound mismatch"
        );
        assert_eq!(
            a.predecessor(kb).unwrap(),
            b.predecessor(kb).unwrap(),
            "predecessor mismatch"
        );
        assert_eq!(
            a.successor(kb).unwrap(),
            b.successor(kb).unwrap(),
            "successor mismatch"
        );
    }

    assert_eq!(
        a.range(Bound::Unbounded, Bound::Unbounded).unwrap(),
        b.range(Bound::Unbounded, Bound::Unbounded).unwrap(),
        "full range mismatch"
    );

    if probe_keys.len() >= 2 {
        let lo = probe_keys[1].as_bytes();
        let hi = probe_keys[probe_keys.len() - 2].as_bytes();
        assert_eq!(
            a.range(Bound::Included(lo), Bound::Excluded(hi)).unwrap(),
            b.range(Bound::Included(lo), Bound::Excluded(hi)).unwrap(),
            "subrange [lo, hi) mismatch"
        );
        assert_eq!(
            a.range(Bound::Excluded(lo), Bound::Included(hi)).unwrap(),
            b.range(Bound::Excluded(lo), Bound::Included(hi)).unwrap(),
            "subrange (lo, hi] mismatch"
        );
    }

    for pfx in prefixes {
        assert_eq!(
            a.prefix(pfx).unwrap(),
            b.prefix(pfx).unwrap(),
            "prefix mismatch"
        );
    }
}

/// Generic test suite over ANY `StorageProvider` — zero backend-specific types!
fn run_transitive_suite<P: StorageProvider>(provider: &P, expect_native: bool) {
    let alg = Sha256Alg::default();
    let opts = DecodeOptions::default();

    // -----------------------------------------------------------------------
    // 1. Base committed state (includes >256 B ColdBytes values to exercise lazy hydration).
    // -----------------------------------------------------------------------
    let mut base_delta = OrderedDelta::new();
    let mut all_keys = Vec::new();
    for t in 0u64..16 {
        for p in 0u64..8 {
            let k = OrderedKey::from_morton([t, p]);
            // Make every 5th payload > 512 bytes so `provisional_chunk_config` emits `ColdBytes`.
            let payload = if (t + p) % 5 == 0 {
                Bytes::from(vec![((t * 17 + p) & 0xFF) as u8; 640])
            } else {
                Bytes::from(format!("base:t={t}:p={p}"))
            };
            base_delta.insert(k.as_bytes().to_vec(), payload);
            all_keys.push(k);
        }
    }

    let (base_map, root_v1) = {
        let snap0 = provider.snapshot().unwrap();
        let mut tx = provider.begin_write().unwrap();
        let (m, root) = base_delta
            .commit_into_tx(&OrderedProtoMap::new(), "market", &alg, &snap0, &mut tx)
            .unwrap();
        tx.publish_manifest(
            "market",
            &PublishedManifest {
                generation: 1,
                format_tag: "transitive-test/1".into(),
                pinned_roots: vec![root],
                delivery_roots: vec![],
                payload: Bytes::new(),
            },
        )
        .unwrap();
        tx.commit(SyncMode::Synced).unwrap();
        (m, root)
    };

    // Open auto-dispatching `SnapshotOrderedView`.
    let snap1 = provider.snapshot().unwrap();
    let base_view = SnapshotOrderedView::open(&snap1, "market", root_v1, &alg, opts).unwrap();
    assert_eq!(base_view.is_native(), expect_native);

    let mut probe_keys = vec![
        OrderedKey::from_morton([0, 0]),
        OrderedKey::from_morton([3, 2]),
        OrderedKey::from_morton([4, 4]),
        OrderedKey::from_morton([7, 5]),
        OrderedKey::from_morton([12, 7]),
        OrderedKey::from_morton([15, 7]),
        OrderedKey::from_morton([20, 20]), // absent > max
    ];
    probe_keys.sort();
    let prefixes = vec![
        base_map.lower_bound(&[]).unwrap().unwrap().0[..1].to_vec(),
        OrderedKey::from_morton([4, 4]).as_bytes()[..4].to_vec(),
    ];

    assert_ordered_parity(&base_view, &base_map, &probe_keys, &prefixes);

    // -----------------------------------------------------------------------
    // 2. Two-level stacked speculative forks crossing in-memory deltas + backing store:
    //      fork2_view -> fork1_view -> base_view (Redb native OR Sealed/Mem cold PA3B)
    // -----------------------------------------------------------------------
    let mut fork1_delta = OrderedDelta::new();
    // Tombstone existing entries (including boundary keys), overwrite existing, insert brand-new.
    fork1_delta.remove(OrderedKey::from_morton([0, 0]).into_bytes());
    fork1_delta.remove(OrderedKey::from_morton([4, 4]).into_bytes());
    fork1_delta.remove(OrderedKey::from_morton([4, 5]).into_bytes());
    fork1_delta.insert(
        OrderedKey::from_morton([3, 2]).into_bytes(),
        Bytes::from_static(b"fork1:overwritten"),
    );
    fork1_delta.insert(
        OrderedKey::from_morton([6, 9]).into_bytes(),
        Bytes::from_static(b"fork1:inserted-new"),
    );

    let fork1_expected = fork1_delta.apply_to_map(&base_map);
    let fork1_view = LayeredOrderedView::new(&base_view, &fork1_delta);

    let mut fork2_delta = OrderedDelta::new();
    // Resurrect a key tombstoned in fork1, tombstone a key inserted in fork1, overwrite another.
    fork2_delta.insert(
        OrderedKey::from_morton([4, 4]).into_bytes(),
        Bytes::from_static(b"fork2:resurrected"),
    );
    fork2_delta.remove(OrderedKey::from_morton([6, 9]).into_bytes());
    fork2_delta.insert(
        OrderedKey::from_morton([7, 5]).into_bytes(),
        Bytes::from_static(b"fork2:overwritten"),
    );
    fork2_delta.insert(
        OrderedKey::from_morton([5, 6]).into_bytes(),
        Bytes::from_static(b"fork2:new"),
    );

    let fork2_expected = fork2_delta.apply_to_map(&fork1_expected);
    let fork2_view = LayeredOrderedView::new(&fork1_view, &fork2_delta);

    assert_ordered_parity(&fork1_view, &fork1_expected, &probe_keys, &prefixes);
    assert_ordered_parity(&fork2_view, &fork2_expected, &probe_keys, &prefixes);

    // -----------------------------------------------------------------------
    // 3. Blanket `SpatialIndexView<2>::query_box` works transitively across stacked forks + disk!
    // -----------------------------------------------------------------------
    let qbox = MortonBox::new([3, 2], [8, 9]).unwrap();
    let res_fork1 = fork1_view.query_box(&qbox, 16).unwrap();
    let exp_fork1 = fork1_expected.query_box(&qbox, 16).unwrap();
    assert_eq!(res_fork1.entries, exp_fork1.entries);

    let res_fork2 = fork2_view.query_box(&qbox, 16).unwrap();
    let exp_fork2 = fork2_expected.query_box(&qbox, 16).unwrap();
    assert_eq!(res_fork2.entries, exp_fork2.entries);

    // -----------------------------------------------------------------------
    // 4. Commit fork1_delta atomically; verify v2 dispatches natively (on Redb) AND
    //    querying historical `root_v1` inside the v2 snapshot transparently falls back to Cold!
    // -----------------------------------------------------------------------
    let root_v2 = {
        let mut tx = provider.begin_write().unwrap();
        let (_, r2) = fork1_delta
            .commit_into_tx(&base_map, "market", &alg, &snap1, &mut tx)
            .unwrap();
        tx.publish_manifest(
            "market",
            &PublishedManifest {
                generation: 2,
                format_tag: "transitive-test/1".into(),
                pinned_roots: vec![r2, root_v1], // retain both roots
                delivery_roots: vec![],
                payload: Bytes::new(),
            },
        )
        .unwrap();
        tx.commit(SyncMode::Synced).unwrap();
        r2
    };

    let snap2 = provider.snapshot().unwrap();
    let view_v2 = SnapshotOrderedView::open(&snap2, "market", root_v2, &alg, opts).unwrap();
    assert_eq!(view_v2.is_native(), expect_native);
    assert_ordered_parity(&view_v2, &fork1_expected, &probe_keys, &prefixes);

    // Historical `root_v1` inside `snap2` does NOT match `ordered_index_root("market") == root_v2`,
    // so `SnapshotOrderedView` MUST fall back transparently to `ColdOrderedView` and return v1!
    let view_v1_from_snap2 =
        SnapshotOrderedView::open(&snap2, "market", root_v1, &alg, opts).unwrap();
    assert!(!view_v1_from_snap2.is_native());
    assert_ordered_parity(&view_v1_from_snap2, &base_map, &probe_keys, &prefixes);
}

#[test]
fn transitive_indexes_across_mem_sealed_and_redb_providers() {
    // 1. MemProvider (cold PA3B fallback)
    let mem = MemProvider::new();
    run_transitive_suite(&mem, false);

    // 2. ProtectedSlabProvider (cold mmap PA3B fallback)
    let dir_sealed = TempDir::new("sealed");
    let sealed = ProtectedSlabProvider::open(&dir_sealed.0).unwrap();
    run_transitive_suite(&sealed, false);

    // 3. RedbProvider (native ORDERED_IDX acceleration + historical cold fallback)
    let dir_redb = TempDir::new("redb");
    let redb = RedbProvider::open_with(&dir_redb.0, VerifyMode::OnRead).unwrap();
    run_transitive_suite(&redb, true);

    // 4. Post-transfer fallback: export raw blocks+manifests from `mem` -> fresh `RedbProvider`.
    //    `ORDERED_ROOTS` was never populated on destination `redb`, so `SnapshotOrderedView` must
    //    detect the missing root watermark (`is_native() == false`) and serve exact Cold results!
    let dir_xfer = TempDir::new("redb-transferred");
    let dst_redb = RedbProvider::open_with(&dir_xfer.0, VerifyMode::OnRead).unwrap();
    export_manifests(&mem, &dst_redb, &TransferOptions::default()).unwrap();

    let snap_mem = mem.snapshot().unwrap();
    let snap_dst = dst_redb.snapshot().unwrap();
    let root_v2 = snap_dst
        .get_manifest("market")
        .unwrap()
        .unwrap()
        .pinned_roots[0];

    let alg = Sha256Alg::default();
    let mem_view =
        SnapshotOrderedView::open(&snap_mem, "market", root_v2, &alg, DecodeOptions::default())
            .unwrap();
    let dst_view =
        SnapshotOrderedView::open(&snap_dst, "market", root_v2, &alg, DecodeOptions::default())
            .unwrap();
    assert!(!dst_view.is_native());
    assert_eq!(
        dst_view.range(Bound::Unbounded, Bound::Unbounded).unwrap(),
        mem_view.range(Bound::Unbounded, Bound::Unbounded).unwrap()
    );
}

#[test]
fn redb_cold_spine_functor_demand_native_acceleration_and_split_fold() {
    use protoarc_tree::{
        AlgorithmId, Blake3Alg, BlockReader, FieldPath, FoldedBlockReader, OrderedIndexCatalog,
        OrderedIndexSpec, RegionMask, fold_cold_roots, prove_cold_morton_box,
        verify_morton_box_proof,
    };

    let dir_a = TempDir::new("redb-cold-split-a");
    let dir_b = TempDir::new("redb-cold-split-b");
    let prov_a = RedbProvider::open_with(&dir_a.0, VerifyMode::OnRead).unwrap();
    let prov_b = RedbProvider::open_with(&dir_b.0, VerifyMode::OnRead).unwrap();
    let alg = Blake3Alg::new();
    let opts = DecodeOptions::default();

    let indexed_mask = RegionMask::from_path(&FieldPath::fields(&[3]))
        .union(&RegionMask::from_path(&FieldPath::fields(&[4])));
    let unindexed_mask = RegionMask::from_path(&FieldPath::fields(&[6]));

    let mut cat_a = OrderedIndexCatalog::new();
    let mut cat_b = OrderedIndexCatalog::new();
    let (id_a, _) = cat_a.register(OrderedIndexSpec::new(
        "geo_2d",
        indexed_mask.clone(),
        AlgorithmId::BLAKE3,
    ));
    let (id_b, _) = cat_b.register(OrderedIndexSpec::new(
        "geo_2d",
        indexed_mask.clone(),
        AlgorithmId::BLAKE3,
    ));

    let mut oracle = OrderedProtoMap::new();
    let mut delta_a = OrderedDelta::new();
    let mut delta_b = OrderedDelta::new();
    for x in 0u64..16 {
        for y in 0u64..16 {
            let id = x * 16 + y + 1;
            let k = OrderedKey::from_morton_with_tie([x * 8, y * 8], id);
            let v = if id % 13 == 0 {
                Bytes::from(vec![(id & 0xFF) as u8; 540])
            } else {
                Bytes::from(format!("redb:{x}:{y}"))
            };
            oracle = oracle.insert(k.as_bytes(), v.clone());
            if x < 8 {
                delta_a.insert(k.into_bytes(), v);
            } else {
                delta_b.insert(k.into_bytes(), v);
            }
        }
    }

    // Disjoint write on field 6 skips both PA3B and Redb OrderedWriter completely.
    {
        let snap = prov_a.snapshot().unwrap();
        let mut tx = prov_a.begin_write().unwrap();
        assert!(
            cat_a
                .stage_delta_into_tx(id_a, &unindexed_mask, &delta_a, &alg, &snap, &mut tx, &opts)
                .unwrap()
                .is_none()
        );
        drop(snap);
        tx.commit(SyncMode::Synced).unwrap();
    }

    // Commit both splits coldly (zero hot OrderedProtoMap!) + atomically mirror into Redb B-tree.
    let commit_split = |prov: &RedbProvider,
                        cat: &mut OrderedIndexCatalog,
                        id,
                        delta: &OrderedDelta,
                        generation: u64| {
        let snap = prov.snapshot().unwrap();
        let mut tx = prov.begin_write().unwrap();
        let staged = cat
            .stage_delta_into_tx(id, &indexed_mask, delta, &alg, &snap, &mut tx, &opts)
            .unwrap()
            .expect("indexed write fires");
        tx.publish_manifest(
            "geo_2d",
            &PublishedManifest::new(generation, "padb/1", vec![staged.new_root], Bytes::new()),
        )
        .unwrap();
        drop(snap);
        tx.commit(SyncMode::Synced).unwrap();
        cat.apply_committed(staged);
        staged
    };

    let s_a1 = commit_split(&prov_a, &mut cat_a, id_a, &delta_a, 1);
    let _s_b1 = commit_split(&prov_b, &mut cat_b, id_b, &delta_b, 1);

    // Single-key incremental cold update on split A -> sublinear PA3B I/O + native Redb update!
    let k_edit = OrderedKey::from_morton_with_tie([16, 24], 9_999);
    let mut delta_edit = OrderedDelta::new();
    delta_edit.insert(k_edit.as_bytes().to_vec(), Bytes::from_static(b"updated"));
    oracle = oracle.insert(k_edit.as_bytes(), Bytes::from_static(b"updated"));
    let s_a2 = commit_split(&prov_a, &mut cat_a, id_a, &delta_edit, 2);
    assert!(s_a2.stats.blocks_read <= 12);
    assert!(s_a2.stats.blocks_written <= 12);
    assert!(s_a2.stats.cold_subtrees_reused > 0);
    assert_ne!(s_a1.new_root, s_a2.new_root);

    // Live view dispatches natively to Redb B-tree (`is_native() == true`).
    let snap_a = prov_a.snapshot().unwrap();
    let snap_b = prov_b.snapshot().unwrap();
    let view_a = cat_a.open_view(&snap_a, id_a, &alg, opts).unwrap().unwrap();
    let view_b = cat_b.open_view(&snap_b, id_b, &alg, opts).unwrap().unwrap();
    assert!(view_a.is_native());
    assert!(view_b.is_native());
    assert_eq!(
        view_a.get(k_edit.as_bytes()).unwrap(),
        Some(Bytes::from_static(b"updated"))
    );

    // Fold both Redb splits coldly and verify offline 2D MortonBoxProof under BLAKE3!
    let root_a = cat_a.root(id_a).unwrap();
    let root_b = cat_b.root(id_b).unwrap();
    let folded = fold_cold_roots(&[(root_a, &snap_a), (root_b, &snap_b)], &alg, &opts).unwrap();
    assert_eq!(folded.root_hash, oracle.root_hash(&alg).unwrap());

    let qbox = MortonBox::new([16, 16], [104, 104]).unwrap();
    let reader = FoldedBlockReader::new(
        &folded.overlay,
        vec![&snap_a as &dyn BlockReader, &snap_b as &dyn BlockReader],
    );
    let proof = prove_cold_morton_box(folded.root_hash, &qbox, 12, &reader, &alg, &opts).unwrap();
    let verified = verify_morton_box_proof(folded.root_hash, &qbox, &proof, &alg).unwrap();
    assert_eq!(
        verified.entries,
        oracle.query_box(&qbox, 12).unwrap().entries
    );
}
