// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! ProtoArc 0.5.6 ordered 1D maps, verifiable range proofs, and `OrderedProtoMap` vs. native
//! `RedbSnapshot` `OrderedReader` (Layout 3) exact parity tests.

use std::fs;
use std::ops::Bound;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use bytes::Bytes;
use protoarc_store_redb::RedbProvider;
use protoarc_tree::{
    DecodeOptions, Keccak256Alg, OrderedIndexView, OrderedKey, OrderedMapView, OrderedProofNode,
    OrderedProtoMap, OrderedReader, PublishedManifest, Sha256Alg, SnapshotView, StorageProvider,
    SyncMode, VerifyMode, WriteTransaction, verify_ordered_range_proof,
};

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        static N: AtomicU64 = AtomicU64::new(0);
        let n = N.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "protoarc-056-ordered-{label}-{}-{n}",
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
fn ordered_key_preserves_numeric_and_composite_order() {
    let signed = [i64::MIN, -1_000_000, -1, 0, 1, 42, i64::MAX];
    let encoded: Vec<OrderedKey> = signed.iter().map(|&v| OrderedKey::from_i64(v)).collect();
    for pair in encoded.windows(2) {
        assert!(pair[0] < pair[1], "sign-flipped i64 must sort numerically");
    }
    for (&orig, key) in signed.iter().zip(&encoded) {
        assert_eq!(OrderedKey::decode_i64(key.as_bytes()), Some(orig));
    }

    let k1 = OrderedKey::from_pair_u64(100, 1);
    let k2 = OrderedKey::from_pair_u64(100, 2);
    let k3 = OrderedKey::from_pair_u64(101, 0);
    assert!(k1 < k2 && k2 < k3);
    assert_eq!(OrderedKey::decode_pair_u64(k2.as_bytes()), Some((100, 2)));
}

#[test]
fn ordered_proto_map_cow_range_proofs_and_completeness_rejection() {
    let sha = Sha256Alg::new();
    let keccak = Keccak256Alg::new();

    let mut map = OrderedProtoMap::new();
    for ts in (10u64..=200).step_by(5) {
        let k = OrderedKey::from_u64(ts);
        map = map.insert(k.as_bytes(), format!("obs-{ts}"));
    }
    assert_eq!(map.len(), 39);

    // COW remove leaves prior version untouched.
    let map_removed = map.remove(OrderedKey::from_u64(50).as_bytes());
    assert_eq!(map.len(), 39);
    assert_eq!(map_removed.len(), 38);
    assert!(
        map.get(OrderedKey::from_u64(50).as_bytes())
            .unwrap()
            .is_some()
    );
    assert!(
        map_removed
            .get(OrderedKey::from_u64(50).as_bytes())
            .unwrap()
            .is_none()
    );

    // Verify range proofs under BOTH SHA-256 and Keccak-256!
    let start = OrderedKey::from_u64(42);
    let end = OrderedKey::from_u64(82);
    let expected = map
        .range(
            Bound::Included(start.as_bytes()),
            Bound::Excluded(end.as_bytes()),
        )
        .expect("range");
    assert_eq!(expected.len(), 8); // 45, 50, 55, 60, 65, 70, 75, 80

    for alg in [&sha as &dyn protoarc_tree::HasherAlg, &keccak] {
        let root = map.root_hash(alg).expect("root");
        let proof = map
            .prove_range(
                Bound::Included(start.as_bytes()),
                Bound::Excluded(end.as_bytes()),
                alg,
            )
            .expect("prove_range");
        let verified = verify_ordered_range_proof(
            root,
            Bound::Included(start.as_bytes()),
            Bound::Excluded(end.as_bytes()),
            &proof,
            alg,
        )
        .expect("verify_ordered_range_proof");
        assert_eq!(verified, expected);

        // Tamper 1: replace root with a Stub -> MUST fail completeness check!
        let forged_stub = protoarc_tree::OrderedRangeProof {
            root: OrderedProofNode::Stub(root),
        };
        assert!(
            verify_ordered_range_proof(
                root,
                Bound::Included(start.as_bytes()),
                Bound::Excluded(end.as_bytes()),
                &forged_stub,
                alg,
            )
            .is_err(),
            "stub intersecting range must be rejected"
        );
    }
}

#[test]
fn canonical_ordered_proto_map_and_native_redb_ordered_reader_exact_parity() {
    let dir = TempDir::new("parity");
    let provider = RedbProvider::open(&dir.0).expect("open");
    let sha = Sha256Alg::new();

    // Ingest 500 Achron-style temporal `(timestamp_bucket, seq)` observations atomically into
    // BOTH canonical OrderedProtoMap (PA3B blocks) AND native `ORDERED_IDX` (Layout 3)!
    let mut canon = OrderedProtoMap::new();
    let snap0 = provider.snapshot().expect("snap0");
    let mut tx = provider.begin_write().expect("begin_write");
    for bucket in 0u64..50 {
        for seq in 0u64..10 {
            let key = OrderedKey::from_pair_u64(1_700_000_000 + bucket * 10, seq);
            let val = format!("px-{bucket}-{seq}");
            canon = canon.insert(key.as_bytes(), val.as_bytes().to_vec());
            tx.put_ordered_entry("obs_by_time", key.as_bytes(), val.as_bytes());
        }
    }
    let root_v1 = canon
        .dehydrate_into_tx(&sha, &snap0, &mut tx)
        .expect("dehydrate v1");
    drop(snap0);
    tx.publish_manifest(
        "achron/obs",
        &PublishedManifest::new(1, "ord/1", vec![root_v1], b"v1".as_slice()),
    )
    .expect("publish v1");
    tx.commit(SyncMode::Synced).expect("commit v1");

    // Take MVCC snapshot at v1 BEFORE mutating to v2!
    let snap_v1 = provider.snapshot().expect("snap v1");

    // Mutate to v2 (delete bucket 10 seq 0..5, insert bucket 60 seq 0..5) in Buffered mode!
    let mut canon_v2 = canon.clone();
    let mut tx = provider.begin_write().expect("begin_write v2");
    for seq in 0u64..5 {
        let del_k = OrderedKey::from_pair_u64(1_700_000_000 + 100, seq);
        canon_v2 = canon_v2.remove(del_k.as_bytes());
        tx.delete_ordered_entry("obs_by_time", del_k.as_bytes());

        let add_k = OrderedKey::from_pair_u64(1_700_000_000 + 600, seq);
        let val = format!("px-60-{seq}");
        canon_v2 = canon_v2.insert(add_k.as_bytes(), val.as_bytes().to_vec());
        tx.put_ordered_entry("obs_by_time", add_k.as_bytes(), val.as_bytes());
    }
    let root_v2 = canon_v2
        .dehydrate_into_tx(&sha, &snap_v1, &mut tx)
        .expect("dehydrate v2");
    tx.publish_manifest(
        "achron/obs",
        &PublishedManifest::new(2, "ord/1", vec![root_v2], b"v2".as_slice()),
    )
    .expect("publish v2");
    tx.commit(SyncMode::Buffered).expect("commit v2 buffered");

    // Verify dyn-compatibility of `&dyn OrderedReader` + exact parity on BOTH v1 (MVCC isolated!)
    // and live v2!
    let snap_v2 = provider.snapshot().expect("snap v2");
    assert_ordered_parity(&canon, &snap_v1, "obs_by_time");
    assert_ordered_parity(&canon_v2, &snap_v2, "obs_by_time");

    // Crash & reopen -> recovers strictly Synced v1 in BOTH canonical blocks AND native index!
    drop(snap_v1);
    drop(snap_v2);
    provider.counters().refuse_writes();
    drop(provider);

    let reopened = RedbProvider::open_with(&dir.0, VerifyMode::FullScan).expect("reopen FullScan");
    let snap_rec = reopened.snapshot().expect("snap rec");
    let m = snap_rec
        .get_manifest("achron/obs")
        .expect("manifest")
        .expect("present");
    assert_eq!(m.generation, 1);
    let hydrated_canon = OrderedProtoMap::hydrate_from_reader(
        m.pinned_roots[0],
        &sha,
        &snap_rec,
        &DecodeOptions::untrusted(),
    )
    .expect("hydrate canonical ordered map");
    assert_eq!(hydrated_canon, canon);
    assert_ordered_parity(&hydrated_canon, &snap_rec, "obs_by_time");
}

fn assert_ordered_parity(canon: &OrderedProtoMap, reader: &dyn OrderedReader, index: &str) {
    let view = OrderedIndexView::new(reader, index);

    // Point lookups (hits & misses)
    for bucket in [0u64, 10, 25, 49, 60, 99] {
        for seq in [0u64, 3, 9, 12] {
            let k = OrderedKey::from_pair_u64(1_700_000_000 + bucket * 10, seq);
            assert_eq!(
                canon.get(k.as_bytes()).unwrap(),
                view.get(k.as_bytes()).unwrap(),
                "get parity at ({bucket}, {seq})"
            );
            assert_eq!(
                canon.lower_bound(k.as_bytes()).unwrap(),
                view.lower_bound(k.as_bytes()).unwrap(),
                "lower_bound parity at ({bucket}, {seq})"
            );
            assert_eq!(
                canon.upper_bound(k.as_bytes()).unwrap(),
                view.upper_bound(k.as_bytes()).unwrap(),
                "upper_bound parity at ({bucket}, {seq})"
            );
            assert_eq!(
                canon.predecessor(k.as_bytes()).unwrap(),
                view.predecessor(k.as_bytes()).unwrap(),
                "predecessor parity at ({bucket}, {seq})"
            );
            assert_eq!(
                canon.successor(k.as_bytes()).unwrap(),
                view.successor(k.as_bytes()).unwrap(),
                "successor parity at ({bucket}, {seq})"
            );
        }
    }

    // Range scan parity across temporal intervals
    let r_start = OrderedKey::from_pair_u64(1_700_000_000 + 95, 0);
    let r_end = OrderedKey::from_pair_u64(1_700_000_000 + 215, 5);
    assert_eq!(
        canon
            .range(
                Bound::Included(r_start.as_bytes()),
                Bound::Excluded(r_end.as_bytes())
            )
            .unwrap(),
        view.range(
            Bound::Included(r_start.as_bytes()),
            Bound::Excluded(r_end.as_bytes())
        )
        .unwrap()
    );

    // Prefix scan parity (all entries in bucket 10)
    let prefix_ts = (1_700_000_000u64 + 100).to_be_bytes();
    assert_eq!(
        canon.prefix(&prefix_ts).unwrap(),
        view.prefix(&prefix_ts).unwrap()
    );

    // Full unbounded range parity
    let all_canon: Vec<(Vec<u8>, Bytes)> = canon.range(Bound::Unbounded, Bound::Unbounded).unwrap();
    let all_native = view.range(Bound::Unbounded, Bound::Unbounded).unwrap();
    assert_eq!(all_canon, all_native);
}
