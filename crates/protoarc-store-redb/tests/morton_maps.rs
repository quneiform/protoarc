// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Integration and workload-characterization tests for multidimensional Morton (Z-order) maps
//! over both canonical `OrderedProtoMap` (with verifiable `MortonBoxProof`) and native
//! `RedbSnapshot` `OrderedReader`.

use std::collections::BTreeSet;
use std::fs;
use std::ops::Bound;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use bytes::Bytes;
use protoarc_store_redb::RedbProvider;
use protoarc_tree::{
    DecodeOptions, Keccak256Alg, MortonBox, OrderedIndexView, OrderedKey, OrderedMapView,
    OrderedProofNode, OrderedProtoMap, PublishedManifest, Sha256Alg, SnapshotView, StorageProvider,
    SyncMode, WriteTransaction, morton_decode, morton_decode_with_tie, morton_signed_coord,
    query_morton_box, verify_morton_box_proof,
};

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        static N: AtomicU64 = AtomicU64::new(0);
        let n = N.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "protoarc-056-morton-{label}-{}-{n}",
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

struct MarketGrid {
    morton_map: OrderedProtoMap,
    time_1d_map: OrderedProtoMap,
    price_1d_map: OrderedProtoMap,
    rows: Vec<(u64, u64, u64, Bytes)>,
}

fn build_market_grid_64x64() -> MarketGrid {
    // 64 timestamps x 64 price ticks = 4,096 observations, plus 64 duplicate-(t,p) tie-breaker
    // events on the diagonal to exercise suffixed Morton keys cleanly.
    let mut morton_map = OrderedProtoMap::new();
    let mut time_1d_map = OrderedProtoMap::new();
    let mut price_1d_map = OrderedProtoMap::new();
    let mut rows = Vec::with_capacity(4_160);
    let mut seq = 0u64;

    for t in 0u64..64 {
        for p in 0u64..64 {
            let val = Bytes::from(format!("obs:t={t}:p={p}:s={seq}"));
            let mk = OrderedKey::from_morton_with_tie([t, p], seq);
            morton_map = morton_map.insert(mk.as_bytes(), val.clone());

            let tk = OrderedKey::from_pair_u64(t, seq);
            time_1d_map = time_1d_map.insert(tk.as_bytes(), val.clone());

            let pk = OrderedKey::from_pair_u64(p, seq);
            price_1d_map = price_1d_map.insert(pk.as_bytes(), val.clone());

            rows.push((t, p, seq, val));
            seq += 1;

            if t == p {
                // Second observation at exact same (t, p) distinguished solely by `seq` tie-breaker.
                let val2 = Bytes::from(format!("obs-dup:t={t}:p={p}:s={seq}"));
                let mk2 = OrderedKey::from_morton_with_tie([t, p], seq);
                morton_map = morton_map.insert(mk2.as_bytes(), val2.clone());
                let tk2 = OrderedKey::from_pair_u64(t, seq);
                time_1d_map = time_1d_map.insert(tk2.as_bytes(), val2.clone());
                let pk2 = OrderedKey::from_pair_u64(p, seq);
                price_1d_map = price_1d_map.insert(pk2.as_bytes(), val2.clone());
                rows.push((t, p, seq, val2));
                seq += 1;
            }
        }
    }

    MarketGrid {
        morton_map,
        time_1d_map,
        price_1d_map,
        rows,
    }
}

#[test]
fn morton_workload_cases_balanced_vs_skewed_vs_1d() {
    let MarketGrid {
        morton_map,
        time_1d_map,
        price_1d_map,
        rows,
    } = build_market_grid_64x64();

    // -----------------------------------------------------------------------
    // Case 1 (Morton sweet spot): Balanced 2D temporal-market box
    //   time in [16..=31], price in [20..=35] (16x16 box + 12 diagonal ties = 268 exact matches)
    // -----------------------------------------------------------------------
    let balanced_box = MortonBox::new([16, 20], [31, 35]).unwrap();
    let expected_balanced: BTreeSet<u64> = rows
        .iter()
        .filter(|(t, p, _, _)| balanced_box.contains([*t, *p]))
        .map(|(_, _, s, _)| *s)
        .collect();
    assert_eq!(expected_balanced.len(), 268);

    let res_balanced = query_morton_box(&morton_map, &balanced_box, 16).unwrap();
    let got_balanced: BTreeSet<u64> = res_balanced
        .entries
        .iter()
        .map(|(k, _)| morton_decode_with_tie::<2>(k).unwrap().1)
        .collect();
    assert_eq!(got_balanced, expected_balanced);

    // Compare against 1D time-only scan (which must scan all 64 prices across [16..=31]).
    let time_scan = time_1d_map
        .range(
            Bound::Included(OrderedKey::from_pair_u64(16, 0).as_bytes()),
            Bound::Included(OrderedKey::from_pair_u64(31, u64::MAX).as_bytes()),
        )
        .unwrap();
    assert!(
        res_balanced.stats.candidates_scanned * 3 < time_scan.len(),
        "balanced 2D Morton scan ({} candidates in {} Z-ranges) should prune >3x vs 1D time scan ({})",
        res_balanced.stats.candidates_scanned,
        res_balanced.stats.z_ranges_scanned,
        time_scan.len()
    );
    assert!(res_balanced.stats.z_ranges_scanned <= 16);
    assert_eq!(res_balanced.stats.false_positive_scans, 0);
    println!(
        "[Case 1 Balanced 16x16 box] morton={:?}, 1d_time_scan={}",
        res_balanced.stats,
        time_scan.len()
    );

    // -----------------------------------------------------------------------
    // Case 2 (Skewed / elongated strip): Narrow price band across full time
    //   time in [0..=63], price in [25..=26] (130 exact matches)
    // Shows exact `max_ranges` tradeoff: small budget bounds seeks with FP post-filtering;
    // large budget eliminates FP scans at the cost of many seeks; 1D (price, seq) wins with 1 seek.
    // -----------------------------------------------------------------------
    let strip_box = MortonBox::new([0, 25], [63, 26]).unwrap();
    let expected_strip: BTreeSet<u64> = rows
        .iter()
        .filter(|(t, p, _, _)| strip_box.contains([*t, *p]))
        .map(|(_, _, s, _)| *s)
        .collect();
    assert_eq!(expected_strip.len(), 130);

    let strip_capped = query_morton_box(&morton_map, &strip_box, 8).unwrap();
    let strip_exact = query_morton_box(&morton_map, &strip_box, 128).unwrap();

    // Both budgets guarantee 100% exact recall & precision after post-filtering.
    let got_capped: BTreeSet<u64> = strip_capped
        .entries
        .iter()
        .map(|(k, _)| morton_decode_with_tie::<2>(k).unwrap().1)
        .collect();
    let got_exact: BTreeSet<u64> = strip_exact
        .entries
        .iter()
        .map(|(k, _)| morton_decode_with_tie::<2>(k).unwrap().1)
        .collect();
    assert_eq!(got_capped, expected_strip);
    assert_eq!(got_exact, expected_strip);

    // Capping `max_ranges = 8` trades seek count for false-positive candidate scans.
    assert!(strip_capped.stats.z_ranges_scanned <= 8);
    assert!(strip_capped.stats.false_positive_scans > 0);
    // Raising `max_ranges = 128` eliminates false positives, but requires many Z-ranges.
    assert_eq!(strip_exact.stats.false_positive_scans, 0);
    assert!(strip_exact.stats.z_ranges_scanned > 16);

    // By contrast, a 1D `(price, seq)` index answers the exact same strip in 1 contiguous range.
    let price_1d_scan = price_1d_map
        .range(
            Bound::Included(OrderedKey::from_pair_u64(25, 0).as_bytes()),
            Bound::Included(OrderedKey::from_pair_u64(26, u64::MAX).as_bytes()),
        )
        .unwrap();
    assert_eq!(price_1d_scan.len(), expected_strip.len());
    println!(
        "[Case 2 Elongated 64x2 strip] capped_8={:?}, exact_128={:?}, 1d_price_scan={}",
        strip_capped.stats,
        strip_exact.stats,
        price_1d_scan.len()
    );

    // -----------------------------------------------------------------------
    // Case 3 (Single-axis unbounded): Pure temporal window [10..=20], all prices [0..=63]
    // 1D `(time, seq)` answers in 1 range with 0 FP; Morton splits across 1D-aligned Z bands.
    // -----------------------------------------------------------------------
    let time_only_box = MortonBox::new([10, 0], [20, 63]).unwrap();
    let expected_time_only: BTreeSet<u64> = rows
        .iter()
        .filter(|(t, p, _, _)| time_only_box.contains([*t, *p]))
        .map(|(_, _, s, _)| *s)
        .collect();
    let morton_time_only = query_morton_box(&morton_map, &time_only_box, 32).unwrap();
    let got_time_only: BTreeSet<u64> = morton_time_only
        .entries
        .iter()
        .map(|(k, _)| morton_decode_with_tie::<2>(k).unwrap().1)
        .collect();
    assert_eq!(got_time_only, expected_time_only);
    assert!(morton_time_only.stats.z_ranges_scanned > 1);
    println!(
        "[Case 3 Unbounded-price 11x64 time slice] morton_32={:?}",
        morton_time_only.stats
    );
}

#[test]
fn morton_3d_signed_box_proof_and_redb_mvcc_parity() {
    let dir = TempDir::new("3d");
    let alg_sha = Sha256Alg::default();
    let alg_keccak = Keccak256Alg::default();

    // 3D dataset: (venue: 0..4, timestamp: 100..120, signed_delta_bps: -10..10)
    let mut map_v1 = OrderedProtoMap::new();
    let mut points_v1 = Vec::new();
    for venue in 0u64..4 {
        for ts in 100u64..120 {
            for delta in [-10i64, -3, 0, 4, 9] {
                let coords = [venue, ts, morton_signed_coord(delta)];
                let k = OrderedKey::from_morton(coords);
                let v = Bytes::from(format!("v1:{venue}:{ts}:{delta}"));
                map_v1 = map_v1.insert(k.as_bytes(), v.clone());
                points_v1.push((k, coords, v));
            }
        }
    }

    let provider = RedbProvider::open(&dir.0).unwrap();
    let root_v1 = {
        let snap0 = provider.snapshot().unwrap();
        let mut tx = provider.begin_write().unwrap();
        let root = map_v1.dehydrate_into_tx(&alg_sha, &snap0, &mut tx).unwrap();
        for (k, _, v) in &points_v1 {
            tx.put_ordered_entry("morton3d", k.as_bytes(), v.as_ref());
        }
        tx.publish_manifest(
            "morton3d",
            &PublishedManifest {
                generation: 1,
                format_tag: "morton-3d-test/1".into(),
                pinned_roots: vec![root],
                delivery_roots: vec![],
                payload: Bytes::new(),
            },
        )
        .unwrap();
        tx.commit(SyncMode::Synced).unwrap();
        root
    };

    // Hold MVCC snapshot at v1 while committing a v2 mutation (Buffered).
    let snap_v1 = provider.snapshot().unwrap();
    let mut map_v2 = map_v1.clone();
    let extra_coords = [1u64, 110, morton_signed_coord(2)];
    let extra_key = OrderedKey::from_morton(extra_coords);
    let extra_val = Bytes::from_static(b"v2:buffered-only");
    map_v2 = map_v2.insert(extra_key.as_bytes(), extra_val.clone());

    {
        let mut tx = provider.begin_write().unwrap();
        let root_v2 = map_v2
            .dehydrate_into_tx(&alg_sha, &snap_v1, &mut tx)
            .unwrap();
        tx.put_ordered_entry("morton3d", extra_key.as_bytes(), extra_val.as_ref());
        tx.publish_manifest(
            "morton3d",
            &PublishedManifest {
                generation: 2,
                format_tag: "morton-3d-test/1".into(),
                pinned_roots: vec![root_v2],
                delivery_roots: vec![],
                payload: Bytes::new(),
            },
        )
        .unwrap();
        tx.commit(SyncMode::Buffered).unwrap();
    }

    // 3D query box: venue in [1..=2], ts in [105..=114], signed_delta in [-5..=5]
    let q3 = MortonBox::new(
        [1, 105, morton_signed_coord(-5)],
        [2, 114, morton_signed_coord(5)],
    )
    .unwrap();

    // 1. Native RedbSnapshot (v1) vs canonical OrderedProtoMap (v1) exact parity.
    let view_v1 = OrderedIndexView::new(&snap_v1, "morton3d");
    let redb_v1 = query_morton_box(&view_v1, &q3, 32).unwrap();
    let proto_v1 = query_morton_box(&map_v1, &q3, 32).unwrap();
    assert_eq!(redb_v1.entries, proto_v1.entries);
    assert_eq!(redb_v1.stats, proto_v1.stats);
    // 2 venues * 10 timestamps * 3 matching deltas (-3, 0, 4) = 60 points.
    assert_eq!(proto_v1.entries.len(), 60);

    // 2. Live v2 snapshot includes the new point; held snap_v1 does not.
    let snap_v2 = provider.snapshot().unwrap();
    let view_v2 = OrderedIndexView::new(&snap_v2, "morton3d");
    let redb_v2 = query_morton_box(&view_v2, &q3, 32).unwrap();
    assert_eq!(redb_v2.entries.len(), 61);
    assert_eq!(
        redb_v2.entries,
        query_morton_box(&map_v2, &q3, 32).unwrap().entries
    );

    // 3. Verifiable 3D MortonBoxProof under both SHA-256 and Keccak-256.
    let proof_sha = map_v1.prove_morton_box(&q3, 32, &alg_sha).unwrap();
    let verified_sha = verify_morton_box_proof(root_v1, &q3, &proof_sha, &alg_sha).unwrap();
    assert_eq!(verified_sha.entries, proto_v1.entries);
    assert_eq!(verified_sha.stats, proto_v1.stats);

    let root_v1_keccak = map_v1.root_hash(&alg_keccak).unwrap();
    let proof_keccak = map_v1.prove_morton_box(&q3, 32, &alg_keccak).unwrap();
    let verified_keccak =
        verify_morton_box_proof(root_v1_keccak, &q3, &proof_keccak, &alg_keccak).unwrap();
    assert_eq!(verified_keccak.entries, proto_v1.entries);

    // 4. Negative proof checks: dropping a range proof or replacing with a Stub MUST fail closed.
    let mut dropped = proof_sha.clone();
    dropped.range_proofs.pop();
    assert!(verify_morton_box_proof(root_v1, &q3, &dropped, &alg_sha).is_err());

    let mut stubbed = proof_sha.clone();
    stubbed.range_proofs[0].root = OrderedProofNode::Stub(root_v1);
    assert!(verify_morton_box_proof(root_v1, &q3, &stubbed, &alg_sha).is_err());

    // 5. Simulated crash recovery: Buffered v2 disappears; Synced v1 recovers identically in BOTH
    //    canonical OrderedProtoMap (hydrated from blocks) and native RedbSnapshot OrderedReader.
    drop(snap_v1);
    drop(snap_v2);
    provider.counters().refuse_writes();
    drop(provider);

    let reopened = RedbProvider::open(&dir.0).unwrap();
    let snap_rec = reopened.snapshot().unwrap();
    let recovered_root = snap_rec
        .get_manifest("morton3d")
        .unwrap()
        .unwrap()
        .pinned_roots[0];
    assert_eq!(recovered_root, root_v1);

    let hydrated = OrderedProtoMap::hydrate_from_reader(
        recovered_root,
        &alg_sha,
        &snap_rec,
        &DecodeOptions::default(),
    )
    .unwrap();
    let rec_proto = query_morton_box(&hydrated, &q3, 32).unwrap();
    let rec_redb =
        query_morton_box(&OrderedIndexView::new(&snap_rec, "morton3d"), &q3, 32).unwrap();
    assert_eq!(rec_proto.entries, proto_v1.entries);
    assert_eq!(rec_redb.entries, proto_v1.entries);
    for (k, _) in &rec_redb.entries {
        assert!(q3.contains(morton_decode::<3>(k).unwrap()));
    }
}
