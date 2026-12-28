// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! ProtoArc 0.9.2 acceptance tests for:
//! - Cold-spine PA3B mutations (`OrderedDelta::apply_cold_into_tx` / `commit_cold_into_tx`) with
//!   strict O(|delta| * log_16 N) I/O and bit-for-bit parity against hot `OrderedProtoMap` across
//!   SHA-256, BLAKE3, and Keccak-256 (including >256 B `ColdBytes` chunked values and multi-level
//!   Patricia upward-suction collapses).
//! - Fail-closed block digest verification and multi-algorithm support in `ColdOrderedView`.
//! - Split-invariant cold Patricia folding (`fold_cold_roots`, `FoldedBlockReader`) and cold
//!   sparse proofs (`prove_cold_range`, `prove_cold_morton_box`).
//! - `FunctorDemand`-driven index lifecycle and disjoint-write short-circuiting via
//!   `OrderedIndexCatalog`.

use std::ops::Bound;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use bytes::Bytes;
use protoarc_tree::{
    AlgorithmId, ArcError, Blake3Alg, BlockReader, BorrowedBlock, ColdOrderedView, DecodeOptions,
    FieldPath, FoldedBlockReader, HasherAlg, Keccak256Alg, MemProvider, MortonBox,
    OrderedBucketCache, OrderedDelta, OrderedIndexCatalog, OrderedIndexSpec, OrderedKey,
    OrderedMapView, OrderedProtoMap, PublishedManifest, ReclaimOptions, RegionMask, Sha256Alg,
    SnapshotView, StorageProvider, SyncMode, TreeHash, VerifyMode, WriteTransaction,
    fold_cold_roots, prove_cold_morton_box, prove_cold_range, query_morton_box,
    verify_morton_box_proof, verify_ordered_range_proof,
};

fn run_parity_and_sublinear_io(alg: &dyn HasherAlg) {
    let provider = MemProvider::new();
    let opts = DecodeOptions::default();

    // 1. Seed 1,024 2D Morton entries (including >512 B ColdBytes payloads) via cold delta!
    let mut oracle = OrderedProtoMap::new();
    let mut init_delta = OrderedDelta::new();
    for x in 0u64..32 {
        for y in 0u64..32 {
            let id = x * 32 + y + 1;
            let key = OrderedKey::from_morton_with_tie([x * 8, y * 8], id);
            let val = if id % 17 == 0 {
                Bytes::from(vec![(id & 0xFF) as u8; 640])
            } else {
                Bytes::from(format!("v:{x}:{y}:{id}"))
            };
            oracle = oracle.insert(key.as_bytes(), val.clone());
            init_delta.insert(key.into_bytes(), val);
        }
    }

    let root_v1 = {
        let snap = provider.snapshot().unwrap();
        let mut tx = provider.begin_write().unwrap();
        let (r, _stats) = init_delta
            .apply_cold_into_tx(None, alg, &snap, &mut tx, &opts)
            .unwrap();
        tx.publish_manifest(
            "idx",
            &PublishedManifest::new(1, "cold/1", vec![r], Bytes::new()),
        )
        .unwrap();
        drop(snap);
        tx.commit(SyncMode::Synced).unwrap();
        r
    };
    assert_eq!(
        root_v1,
        oracle.root_hash(alg).unwrap(),
        "initial 1,024-entry cold root must match hot OrderedProtoMap for {:?}",
        alg.algorithm_id()
    );

    // 2. Apply a tiny 3-key delta (1 insert, 1 overwrite, 1 delete) strictly against `root_v1`
    //    and verify sublinear O(|delta| * log_16 N) I/O!
    let k_new = OrderedKey::from_morton_with_tie([123, 211], 99_999);
    let k_upd = OrderedKey::from_morton_with_tie([16 * 8, 16 * 8], 16 * 32 + 16 + 1);
    let k_del = OrderedKey::from_morton_with_tie([0, 0], 1);

    let mut small_delta = OrderedDelta::new();
    small_delta.insert(k_new.as_bytes().to_vec(), Bytes::from_static(b"fresh-leaf"));
    small_delta.insert(k_upd.as_bytes().to_vec(), Bytes::from(vec![0xAB; 700]));
    small_delta.remove(k_del.as_bytes().to_vec());

    oracle = oracle
        .insert(k_new.as_bytes(), Bytes::from_static(b"fresh-leaf"))
        .insert(k_upd.as_bytes(), Bytes::from(vec![0xAB; 700]))
        .remove(k_del.as_bytes());

    let (root_v2, stats) = {
        let snap = provider.snapshot().unwrap();
        let mut tx = provider.begin_write().unwrap();
        let (r, st) = small_delta
            .apply_cold_into_tx(Some(root_v1), alg, &snap, &mut tx, &opts)
            .unwrap();
        tx.publish_manifest(
            "idx",
            &PublishedManifest::new(2, "cold/1", vec![r], Bytes::new()),
        )
        .unwrap();
        drop(snap);
        tx.commit(SyncMode::Synced).unwrap();
        (r, st)
    };

    assert_eq!(root_v2, oracle.root_hash(alg).unwrap());
    assert!(
        stats.blocks_read <= 24,
        "3-key cold delta on 1,024-entry index should read O(log N) blocks, read {}",
        stats.blocks_read
    );
    assert!(
        stats.blocks_written <= 30,
        "3-key cold delta (with 1 chunked value) should write O(log N) blocks, wrote {}",
        stats.blocks_written
    );
    assert!(
        stats.cold_subtrees_reused >= 10,
        "untouched sibling subtrees must remain cold (reused {})",
        stats.cold_subtrees_reused
    );

    // 3. Verify ColdOrderedView reads inline + ColdBytes values across all 3 algorithms!
    let snap = provider.snapshot().unwrap();
    let cold = ColdOrderedView::new(root_v2, alg, &snap, opts);
    assert_eq!(
        cold.get(k_new.as_bytes()).unwrap(),
        Some(Bytes::from_static(b"fresh-leaf"))
    );
    assert_eq!(
        cold.get(k_upd.as_bytes()).unwrap(),
        Some(Bytes::from(vec![0xAB; 700]))
    );
    assert_eq!(cold.get(k_del.as_bytes()).unwrap(), None);

    // 4. Verify cold 2D Morton box proof offline!
    let qbox = MortonBox::new([100, 100], [220, 220]).unwrap();
    let expected = query_morton_box(&oracle, &qbox, 8).unwrap();
    let proof = prove_cold_morton_box(root_v2, &qbox, 8, &snap, alg, &opts).unwrap();
    let verified = verify_morton_box_proof(root_v2, &qbox, &proof, alg).unwrap();
    assert_eq!(verified.entries, expected.entries);
}

#[test]
fn cold_delta_parity_and_sublinear_io_across_sha256_blake3_and_keccak256() {
    run_parity_and_sublinear_io(&Sha256Alg::new());
    run_parity_and_sublinear_io(&Blake3Alg::new());
    run_parity_and_sublinear_io(&Keccak256Alg::new());
}

#[test]
fn cold_delta_randomized_inserts_deletes_upward_suction_and_empty_reset() {
    let provider = MemProvider::new();
    let alg = Blake3Alg::new();
    let opts = DecodeOptions::default();

    let mut oracle = OrderedProtoMap::new();
    let mut cur_root: Option<protoarc_tree::TreeHash> = None;
    let mut live: Vec<Vec<u8>> = Vec::new();
    let mut rng: u64 = 0x5EED_0920_CAFE_BABE;
    let mut next_u64 = || {
        rng = rng.wrapping_mul(6364136223846793005).wrapping_add(1);
        rng
    };

    for round in 0..24u64 {
        let mut delta = OrderedDelta::new();
        // Insert/overwrite 8 keys (some with >512 B ColdBytes values to test prefix-split survival).
        for i in 0..8u64 {
            let k = OrderedKey::from_pair_u64(next_u64() % 64, (round * 16 + i) % 32).into_bytes();
            let v = if (round + i) % 4 == 0 {
                Bytes::from(vec![((round * 7 + i) & 0xFF) as u8; 580])
            } else {
                Bytes::from(format!("r{round}-i{i}"))
            };
            oracle = oracle.insert(&k, v.clone());
            delta.insert(k.clone(), v);
            if !live.contains(&k) {
                live.push(k);
            }
        }
        // Delete up to 4 live keys + 2 absent keys (testing Patricia upward suction + absent no-op).
        for _ in 0..4 {
            if live.is_empty() {
                break;
            }
            let idx = (next_u64() as usize) % live.len();
            let k = live.swap_remove(idx);
            oracle = oracle.remove(&k);
            delta.remove(k);
        }
        delta.remove(OrderedKey::from_pair_u64(999_999, round).into_bytes());

        let snap = provider.snapshot().unwrap();
        let mut tx = provider.begin_write().unwrap();
        let (next_root, _) = delta
            .apply_cold_into_tx(cur_root, &alg, &snap, &mut tx, &opts)
            .unwrap();
        drop(snap);
        tx.commit(SyncMode::Synced).unwrap();

        assert_eq!(
            next_root,
            oracle.root_hash(&alg).unwrap(),
            "root mismatch on round {round}"
        );
        cur_root = Some(next_root);
    }

    // Absent-key-only remove must write 0 blocks and keep the root identical!
    {
        let mut absent = OrderedDelta::new();
        absent.remove(OrderedKey::from_pair_u64(u64::MAX, 42).into_bytes());
        let snap = provider.snapshot().unwrap();
        let mut tx = provider.begin_write().unwrap();
        let (r, st) = absent
            .apply_cold_into_tx(cur_root, &alg, &snap, &mut tx, &opts)
            .unwrap();
        drop(snap);
        tx.commit(SyncMode::Synced).unwrap();
        assert_eq!(Some(r), cur_root);
        assert_eq!(st.blocks_written, 0);
    }

    // Delete EVERY remaining key -> canonical empty PA3B root!
    let mut wipe = OrderedDelta::new();
    for k in &live {
        wipe.remove(k.clone());
    }
    let empty_root = {
        let snap = provider.snapshot().unwrap();
        let mut tx = provider.begin_write().unwrap();
        let (r, _) = wipe
            .apply_cold_into_tx(cur_root, &alg, &snap, &mut tx, &opts)
            .unwrap();
        drop(snap);
        tx.commit(SyncMode::Synced).unwrap();
        r
    };
    assert_eq!(empty_root, OrderedProtoMap::new().root_hash(&alg).unwrap());

    // Prove empty range and re-insert into canonical empty root!
    let snap = provider.snapshot().unwrap();
    let empty_proof = prove_cold_range(
        empty_root,
        Bound::Unbounded,
        Bound::Unbounded,
        &snap,
        &alg,
        &opts,
    )
    .unwrap();
    let verified = verify_ordered_range_proof(
        empty_root,
        Bound::Unbounded,
        Bound::Unbounded,
        &empty_proof,
        &alg,
    )
    .unwrap();
    assert!(verified.is_empty());

    let mut reseed = OrderedDelta::new();
    reseed.insert(b"back".to_vec(), Bytes::from_static(b"alive"));
    let mut tx = provider.begin_write().unwrap();
    let (r_back, _) = reseed
        .apply_cold_into_tx(Some(empty_root), &alg, &snap, &mut tx, &opts)
        .unwrap();
    drop(snap);
    tx.commit(SyncMode::Synced).unwrap();
    assert_eq!(
        r_back,
        OrderedProtoMap::new()
            .insert(b"back", Bytes::from_static(b"alive"))
            .root_hash(&alg)
            .unwrap()
    );
}

#[test]
fn cold_ordered_fails_closed_on_tampered_pa3b_block() {
    let alg = Sha256Alg::new();
    let opts = DecodeOptions::default();
    let provider = MemProvider::new();

    let mut delta = OrderedDelta::new();
    delta.insert(b"alpha".to_vec(), Bytes::from_static(b"1"));
    delta.insert(b"beta".to_vec(), Bytes::from_static(b"2"));

    let root = {
        let snap = provider.snapshot().unwrap();
        let mut tx = provider.begin_write().unwrap();
        let (r, _) = delta
            .apply_cold_into_tx(None, &alg, &snap, &mut tx, &opts)
            .unwrap();
        drop(snap);
        tx.commit(SyncMode::Synced).unwrap();
        r
    };

    // Build a tampering BlockReader that flips 1 byte in the root PA3B block.
    struct TamperedReader<R> {
        inner: R,
        target: protoarc_tree::TreeHash,
    }
    impl<R: BlockReader> BlockReader for TamperedReader<R> {
        fn get(
            &self,
            hash: &protoarc_tree::TreeHash,
        ) -> Result<Option<Bytes>, protoarc_tree::StoreError> {
            let Some(b) = self.inner.get(hash)? else {
                return Ok(None);
            };
            if *hash == self.target {
                let mut mutated = b.to_vec();
                let last = mutated.len() - 1;
                mutated[last] ^= 0xFF;
                return Ok(Some(Bytes::from(mutated)));
            }
            Ok(Some(b))
        }
        fn contains(
            &self,
            hash: &protoarc_tree::TreeHash,
        ) -> Result<bool, protoarc_tree::StoreError> {
            self.inner.contains(hash)
        }
    }

    let snap = provider.snapshot().unwrap();
    let bad = TamperedReader {
        inner: snap,
        target: root,
    };

    let view = ColdOrderedView::new(root, &alg, &bad, opts);
    assert!(matches!(
        view.get(b"alpha"),
        Err(ArcError::CorruptBlock { .. })
    ));

    let mut edit = OrderedDelta::new();
    edit.insert(b"gamma".to_vec(), Bytes::from_static(b"3"));
    let mut tx = provider.begin_write().unwrap();
    assert!(matches!(
        edit.apply_cold_into_tx(Some(root), &alg, &bad, &mut tx, &opts),
        Err(ArcError::CorruptBlock { .. })
    ));
}

#[test]
fn fold_cold_roots_and_prove_cold_morton_box_multi_alg_and_duplicate_rejection() {
    let opts = DecodeOptions::default();
    let algs: [&dyn HasherAlg; 3] = [&Sha256Alg::new(), &Blake3Alg::new(), &Keccak256Alg::new()];

    for alg in algs {
        let mut splits: Vec<MemProvider> = (0..4).map(|_| MemProvider::new()).collect();
        let mut split_deltas: Vec<OrderedDelta> = (0..4).map(|_| OrderedDelta::new()).collect();
        let mut oracle = OrderedProtoMap::new();

        for x in 0u64..16 {
            for y in 0u64..16 {
                let id = x * 16 + y + 1;
                let key = OrderedKey::from_morton_with_tie([x * 16, y * 16], id);
                let val = if id % 19 == 0 {
                    Bytes::from(vec![(id & 0xFF) as u8; 560])
                } else {
                    Bytes::from(format!("pt-{id}"))
                };
                // Partition cleanly by top 2D Morton quadrant: (x>=8, y>=8) -> 4 disjoint splits!
                let quad = (usize::from(x >= 8) << 1) | usize::from(y >= 8);
                split_deltas[quad].insert(key.as_bytes().to_vec(), val.clone());
                oracle = oracle.insert(key.as_bytes(), val);
            }
        }

        let mut roots = Vec::new();
        for (prov, d) in splits.iter_mut().zip(&split_deltas) {
            let snap = prov.snapshot().unwrap();
            let mut tx = prov.begin_write().unwrap();
            let (r, _) = d
                .apply_cold_into_tx(None, alg, &snap, &mut tx, &opts)
                .unwrap();
            drop(snap);
            tx.commit(SyncMode::Synced).unwrap();
            roots.push(r);
        }

        let snaps: Vec<_> = splits.iter().map(|p| p.snapshot().unwrap()).collect();
        let pairs: Vec<_> = roots
            .iter()
            .copied()
            .zip(snaps.iter().map(|s| s as &dyn BlockReader))
            .collect();
        let folded = fold_cold_roots(&pairs, alg, &opts).unwrap();

        assert_eq!(folded.root_hash, oracle.root_hash(alg).unwrap());
        assert!(
            folded.stats.blocks_read <= 8,
            "folding 4 quadrant splits should read only root blocks (read {})",
            folded.stats.blocks_read
        );
        assert!(folded.stats.cold_subtrees_reused >= 4);

        // Verify offline 2D Morton box proof spanning all 4 splits!
        let qbox = MortonBox::new([48, 48], [192, 192]).unwrap();
        let expected = query_morton_box(&oracle, &qbox, 12).unwrap();
        let reader = FoldedBlockReader::new(
            &folded.overlay,
            snaps.iter().map(|s| s as &dyn BlockReader).collect(),
        );
        let proof =
            prove_cold_morton_box(folded.root_hash, &qbox, 12, &reader, alg, &opts).unwrap();
        let verified = verify_morton_box_proof(folded.root_hash, &qbox, &proof, alg).unwrap();
        assert_eq!(verified.entries, expected.entries);
    }

    // Duplicate key across two splits must fail closed!
    let alg = Sha256Alg::new();
    let p1 = MemProvider::new();
    let p2 = MemProvider::new();
    let mut d = OrderedDelta::new();
    d.insert(b"dup-key".to_vec(), Bytes::from_static(b"v1"));
    let r1 = {
        let s = p1.snapshot().unwrap();
        let mut tx = p1.begin_write().unwrap();
        let (r, _) = d
            .apply_cold_into_tx(None, &alg, &s, &mut tx, &opts)
            .unwrap();
        drop(s);
        tx.commit(SyncMode::Synced).unwrap();
        r
    };
    let r2 = {
        let s = p2.snapshot().unwrap();
        let mut tx = p2.begin_write().unwrap();
        let (r, _) = d
            .apply_cold_into_tx(None, &alg, &s, &mut tx, &opts)
            .unwrap();
        drop(s);
        tx.commit(SyncMode::Synced).unwrap();
        r
    };
    let s1 = p1.snapshot().unwrap();
    let s2 = p2.snapshot().unwrap();
    assert!(fold_cold_roots(&[(r1, &s1), (r2, &s2)], &alg, &opts).is_err());
}

#[test]
fn functor_demand_ordered_index_catalog_lifecycle_and_disjoint_write_skip() {
    let provider = MemProvider::new();
    let sha = Sha256Alg::new();
    let kec = Keccak256Alg::new();
    let opts = DecodeOptions::default();

    let coord_mask = RegionMask::from_path(&FieldPath::fields(&[3]))
        .union(&RegionMask::from_path(&FieldPath::fields(&[4])));
    let non_indexed_mask = RegionMask::from_path(&FieldPath::fields(&[6]));

    let mut catalog = OrderedIndexCatalog::new();
    let (sha_id, newly_sha) = catalog.register(OrderedIndexSpec::new(
        "geo/morton_2d/sha256",
        coord_mask.clone(),
        AlgorithmId::SHA256,
    ));
    let (kec_id, newly_kec) = catalog.register(OrderedIndexSpec::new(
        "geo/morton_2d/keccak256",
        coord_mask.clone(),
        AlgorithmId::KECCAK256,
    ));
    assert!(!newly_sha.is_empty());
    assert!(!newly_kec.is_empty());

    // 1. Disjoint write touching ONLY non-indexed field 6 -> 0 affected indexes, 0 PA3B I/O!
    assert!(catalog.affected_indexes(&non_indexed_mask).is_empty());
    {
        let mut dummy_delta = OrderedDelta::new();
        dummy_delta.insert(b"k1".to_vec(), Bytes::from_static(b"v1"));
        let snap = provider.snapshot().unwrap();
        let mut tx = provider.begin_write().unwrap();
        assert!(
            catalog
                .stage_delta_into_tx(
                    sha_id,
                    &non_indexed_mask,
                    &dummy_delta,
                    &sha,
                    &snap,
                    &mut tx,
                    &opts
                )
                .unwrap()
                .is_none()
        );
        assert!(
            catalog
                .stage_delta_into_tx(
                    kec_id,
                    &non_indexed_mask,
                    &dummy_delta,
                    &kec,
                    &snap,
                    &mut tx,
                    &opts
                )
                .unwrap()
                .is_none()
        );
        drop(snap);
        tx.commit(SyncMode::Synced).unwrap();
    }
    assert_eq!(catalog.root(sha_id), None);
    assert_eq!(catalog.root(kec_id), None);

    // 2. Write touching indexed field 3 -> updates BOTH demanded indexes atomically!
    let mut delta = OrderedDelta::new();
    let k1 = OrderedKey::from_morton_with_tie([10, 20], 1);
    let k2 = OrderedKey::from_morton_with_tie([30, 40], 2);
    delta.insert(k1.as_bytes().to_vec(), Bytes::from_static(b"e1"));
    delta.insert(k2.as_bytes().to_vec(), Bytes::from_static(b"e2"));
    let write_field3 = RegionMask::from_path(&FieldPath::fields(&[3]));

    let (staged_sha, staged_kec) = {
        let snap = provider.snapshot().unwrap();
        let mut tx = provider.begin_write().unwrap();
        let s1 = catalog
            .stage_delta_into_tx(sha_id, &write_field3, &delta, &sha, &snap, &mut tx, &opts)
            .unwrap()
            .expect("sha index must fire");
        let s2 = catalog
            .stage_delta_into_tx(kec_id, &write_field3, &delta, &kec, &snap, &mut tx, &opts)
            .unwrap()
            .expect("keccak index must fire");
        drop(snap);
        tx.commit(SyncMode::Synced).unwrap();
        (s1, s2)
    };
    catalog.apply_committed(staged_sha);
    catalog.apply_committed(staged_kec);

    let snap = provider.snapshot().unwrap();
    let view_sha = catalog
        .open_view(&snap, sha_id, &sha, opts)
        .unwrap()
        .unwrap();
    let view_kec = catalog
        .open_view(&snap, kec_id, &kec, opts)
        .unwrap()
        .unwrap();
    assert_eq!(
        view_sha.get(k1.as_bytes()).unwrap(),
        Some(Bytes::from_static(b"e1"))
    );
    assert_eq!(
        view_kec.get(k2.as_bytes()).unwrap(),
        Some(Bytes::from_static(b"e2"))
    );

    // 3. Release Keccak-256 demand (1 -> 0) -> no longer maintained on subsequent writes!
    assert!(catalog.release(kec_id).is_some());
    assert!(!catalog.is_demanded(kec_id));
    assert_eq!(catalog.root(kec_id), None);
    assert_eq!(catalog.affected_indexes(&write_field3).len(), 1);
}

#[test]
fn plan_cold_patch_with_leaf_children_gc_traces_entities_across_splits_and_suction() {
    let sha = Sha256Alg::new();
    let provider = MemProvider::new();
    let opts = DecodeOptions::untrusted();

    let encode_ptr = |h: TreeHash| -> Bytes {
        let mut buf = [0u8; 33];
        buf[0] = h.algorithm_id().as_u8();
        buf[1..33].copy_from_slice(h.as_bytes());
        Bytes::copy_from_slice(&buf)
    };
    let extract_ptr = |val: &[u8], out: &mut Vec<TreeHash>| {
        if val.len() == 33
            && let Ok(alg_id) = AlgorithmId::from_u8(val[0])
        {
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&val[1..33]);
            out.push(TreeHash::with_algorithm_id(alg_id, arr));
        }
    };

    // 1. Insert 64 entities + 1 unindexed dead block; pin ONLY the single PA3B index root!
    let mut delta = OrderedDelta::new();
    let mut live_entities = Vec::new();
    let dead_payload = Bytes::from_static(b"unindexed-dead-entity-block");
    let dead_hash = sha.hash_parts(&[dead_payload.as_ref()]);

    let mut entity_blocks = Vec::new();
    for i in 0u64..64 {
        let key = OrderedKey::from_morton_with_tie([i % 8, i / 8], i);
        let payload = Bytes::from(format!("entity-payload-{i:04}"));
        let h = sha.hash_parts(&[payload.as_ref()]);
        entity_blocks.push((h, payload));
        live_entities.push((key.clone(), h));
        delta.insert(key.into_bytes(), encode_ptr(h));
    }

    let snap = provider.snapshot().unwrap();
    let patch1 = delta
        .plan_cold_patch_with_leaf_children(None, &sha, &snap, &opts, extract_ptr)
        .unwrap();
    assert_eq!(patch1.entries_added, 64);
    assert_eq!(patch1.entries_removed, 0);
    drop(snap);

    {
        let mut tx = provider.begin_write().unwrap();
        for (h, bytes) in &entity_blocks {
            tx.put_block(BorrowedBlock::new(*h, bytes)).unwrap();
        }
        tx.put_block(BorrowedBlock::new(dead_hash, &dead_payload))
            .unwrap();
        patch1.stage_into_tx(&mut tx).unwrap();
        // O(1) pinned_roots: strictly the single index root, zero entity hashes!
        tx.publish_manifest(
            "idx/head",
            &PublishedManifest::new(1, "test-gc/1", vec![patch1.new_root], Bytes::new()),
        )
        .unwrap();
        tx.commit(SyncMode::Synced).unwrap();
    }

    // Reopen + reclaim: every indexed entity must survive, dead unindexed block must be freed.
    let provider = provider
        .simulate_crash_reopen(VerifyMode::FullScan)
        .unwrap();
    let gc1 = provider
        .reclaim_unreachable(ReclaimOptions::default())
        .unwrap();
    assert!(gc1.blocks_reclaimed >= 1);
    let snap = provider.snapshot().unwrap();
    assert!(!snap.contains(&dead_hash).unwrap());
    for (_, h) in &live_entities {
        assert!(
            snap.contains(h).unwrap(),
            "indexed entity {h} must be retained transitively via PA3B leaf child edge"
        );
    }
    drop(snap);

    // 2. Overwrite key 0 and delete keys 1..60 (triggering multi-level Patricia upward suction
    //    that re-emits collapsed surviving leaves!) + delete one non-existent key.
    let updated_payload = Bytes::from_static(b"entity-0-updated-v2");
    let updated_hash = sha.hash_parts(&[updated_payload.as_ref()]);
    let old_k0_hash = live_entities[0].1;

    let mut delta2 = OrderedDelta::new();
    delta2.insert(
        live_entities[0].0.as_bytes().to_vec(),
        encode_ptr(updated_hash),
    );
    for (k, _) in &live_entities[1..60] {
        delta2.remove(k.as_bytes().to_vec());
    }
    delta2.remove(b"nonexistent-key".to_vec());

    let snap = provider.snapshot().unwrap();
    let patch2 = delta2
        .plan_cold_patch_with_leaf_children(Some(patch1.new_root), &sha, &snap, &opts, extract_ptr)
        .unwrap();
    assert_eq!(patch2.entries_added, 0, "overwrite must not count as added");
    assert_eq!(
        patch2.entries_removed, 59,
        "non-existent delete must not increment entries_removed"
    );
    drop(snap);

    {
        let mut tx = provider.begin_write().unwrap();
        tx.put_block(BorrowedBlock::new(updated_hash, &updated_payload))
            .unwrap();
        patch2.stage_into_tx(&mut tx).unwrap();
        tx.publish_manifest(
            "idx/head",
            &PublishedManifest::new(2, "test-gc/1", vec![patch2.new_root], Bytes::new()),
        )
        .unwrap();
        tx.commit(SyncMode::Synced).unwrap();
    }

    let provider = provider
        .simulate_crash_reopen(VerifyMode::FullScan)
        .unwrap();
    let gc2 = provider
        .reclaim_unreachable(ReclaimOptions::default())
        .unwrap();
    assert!(gc2.blocks_reclaimed >= 60);

    let snap = provider.snapshot().unwrap();
    assert!(snap.contains(&updated_hash).unwrap());
    assert!(!snap.contains(&old_k0_hash).unwrap());
    for (_, h) in &live_entities[1..60] {
        assert!(
            !snap.contains(h).unwrap(),
            "deleted entity must be reclaimed"
        );
    }
    for (_, h) in &live_entities[60..64] {
        assert!(
            snap.contains(h).unwrap(),
            "surviving collapsed sibling entity {h} must stay GC-reachable after upward suction"
        );
    }
}

#[test]
fn ordered_bucket_cache_enforces_verify_hash_isolation_and_multi_replica_patch_staging() {
    struct CountingTamperReader<R> {
        inner: R,
        reads: AtomicUsize,
        tamper_hash: Option<TreeHash>,
    }

    impl<R: BlockReader> BlockReader for CountingTamperReader<R> {
        fn get(&self, hash: &TreeHash) -> Result<Option<Bytes>, protoarc_tree::StoreError> {
            self.reads.fetch_add(1, Ordering::Relaxed);
            let Some(raw) = self.inner.get(hash)? else {
                return Ok(None);
            };
            if self.tamper_hash == Some(*hash) {
                // Corrupt one value byte while keeping valid PA3B framing so `verify_hash=false`
                // decodes it, whereas `verify_hash=true` MUST fail closed with `CorruptBlock`!
                let mut mutated = raw.to_vec();
                if let Some(last) = mutated.iter_mut().rev().find(|b| **b == b'v') {
                    *last = b'X';
                }
                return Ok(Some(Bytes::from(mutated)));
            }
            Ok(Some(raw))
        }

        fn contains(&self, hash: &TreeHash) -> Result<bool, protoarc_tree::StoreError> {
            self.inner.contains(hash)
        }
    }

    let sha = Sha256Alg::new();
    let mut catalog = OrderedIndexCatalog::new();
    let mask = RegionMask::from_path(&FieldPath::fields(&[1]));
    let (idx_id, _) = catalog.register(OrderedIndexSpec::new(
        "replicated_idx",
        mask.clone(),
        AlgorithmId::SHA256,
    ));

    let replicas = [MemProvider::new(), MemProvider::new(), MemProvider::new()];
    let mut delta = OrderedDelta::new();
    delta.insert(b"k1".to_vec(), Bytes::from_static(b"val1"));
    delta.insert(b"k2".to_vec(), Bytes::from_static(b"val2"));

    // Plan ONCE on replica 0, replicate across all 3 replicas!
    let leader_snap = replicas[0].snapshot().unwrap();
    let (patch, staged) = catalog
        .plan_delta_with_leaf_children(
            idx_id,
            &mask,
            &delta,
            &sha,
            &leader_snap,
            &DecodeOptions::untrusted(),
            |_, _| {},
        )
        .unwrap()
        .expect("demanded index must plan");
    drop(leader_snap);

    for r in &replicas {
        let mut tx = r.begin_write().unwrap();
        patch
            .stage_with_delta_into_tx("replicated_idx", &delta, &mut tx)
            .unwrap();
        tx.publish_manifest(
            "head",
            &PublishedManifest::new(1, "rep/1", vec![patch.new_root], Bytes::new()),
        )
        .unwrap();
        tx.commit(SyncMode::Synced).unwrap();
    }
    catalog.apply_committed(staged);

    // Every replica answers identically, and verified cache hits execute 0 underlying reads!
    let shared_cache = Arc::new(OrderedBucketCache::new());
    let snap0 = replicas[0].snapshot().unwrap();
    let counting = CountingTamperReader {
        inner: snap0,
        reads: AtomicUsize::new(0),
        tamper_hash: None,
    };
    let v1 = ColdOrderedView::with_cache(
        patch.new_root,
        &sha,
        &counting,
        DecodeOptions::untrusted(),
        Arc::clone(&shared_cache),
    );
    assert_eq!(v1.get(b"k1").unwrap(), Some(Bytes::from_static(b"val1")));
    let reads_after_first = counting.reads.load(Ordering::Relaxed);
    assert!(reads_after_first > 0);
    // Second view sharing `shared_cache` serves the exact same key with ZERO storage reads!
    let v2 = ColdOrderedView::with_cache(
        patch.new_root,
        &sha,
        &counting,
        DecodeOptions::untrusted(),
        Arc::clone(&shared_cache),
    );
    assert_eq!(v2.get(b"k1").unwrap(), Some(Bytes::from_static(b"val1")));
    assert_eq!(counting.reads.load(Ordering::Relaxed), reads_after_first);

    // Verification isolation: cache entry populated with `verify_hash = false` on a tampered leaf
    // MUST NOT be trusted by a subsequent `verify_hash = true` caller sharing the same cache!
    let leaf_hash = patch
        .blocks
        .iter()
        .find(|b| b.bytes.windows(4).any(|w| w == b"val1"))
        .expect("must locate leaf block containing val1")
        .hash;
    let isolated_cache = Arc::new(OrderedBucketCache::new());
    let snap1 = replicas[1].snapshot().unwrap();
    let tampered = CountingTamperReader {
        inner: snap1,
        reads: AtomicUsize::new(0),
        tamper_hash: Some(leaf_hash),
    };
    let trusted_view = ColdOrderedView::with_cache(
        patch.new_root,
        &sha,
        &tampered,
        DecodeOptions::trusted(),
        Arc::clone(&isolated_cache),
    );
    assert_eq!(
        trusted_view.get(b"k1").unwrap(),
        Some(Bytes::from_static(b"Xal1"))
    );

    let untrusted_view = ColdOrderedView::with_cache(
        patch.new_root,
        &sha,
        &tampered,
        DecodeOptions::untrusted(),
        Arc::clone(&isolated_cache),
    );
    let err = untrusted_view
        .get(b"k1")
        .expect_err("untrusted reader must refuse unverified cache entry and fail closed");
    assert!(
        matches!(err, ArcError::CorruptBlock { .. }),
        "expected CorruptBlock, got {err:?}"
    );
}

#[test]
fn mem_provider_persistent_manifests_sorted_cas_delete_and_crash_reopen() {
    let provider = MemProvider::new();

    // Publish 80 manifests in reverse/shuffled order so PersistentMap HAMT order differs from
    // lexicographical order.
    {
        let mut tx = provider.begin_write().unwrap();
        for i in (0u64..80).rev() {
            let name = format!("split/{}/cut/{:04}", i % 4, i);
            let m = PublishedManifest::new(1, "test/1", Vec::new(), Bytes::new());
            tx.publish_manifest(&name, &m).unwrap();
        }
        tx.commit(SyncMode::Synced).unwrap();
    }

    let snap_before = provider.snapshot().unwrap();
    let all = snap_before.list_manifests("").unwrap();
    assert_eq!(all.len(), 80);
    for pair in all.windows(2) {
        assert!(
            pair[0].0 < pair[1].0,
            "list_manifests must be strictly sorted lexicographically"
        );
    }
    let prefix_list = snap_before.list_manifests("split/2/").unwrap();
    assert_eq!(prefix_list.len(), 20);
    assert!(prefix_list.iter().all(|(k, _)| k.starts_with("split/2/")));

    // CAS mismatch vs match + delete + unsynced manifest dropped on crash reopen.
    {
        let mut tx = provider.begin_write().unwrap();
        let target = "split/0/cut/0000";
        let m2 = PublishedManifest::new(2, "test/1", Vec::new(), Bytes::from_static(b"v2"));
        assert!(!tx.cas_manifest(target, Some(99), &m2).unwrap());
        assert!(tx.cas_manifest(target, Some(1), &m2).unwrap());
        tx.delete_manifest("split/1/cut/0001").unwrap();
        tx.commit(SyncMode::Synced).unwrap();
    }
    {
        let mut tx = provider.begin_write().unwrap();
        tx.publish_manifest(
            "split/unsynced",
            &PublishedManifest::new(1, "test/1", Vec::new(), Bytes::new()),
        )
        .unwrap();
        tx.commit(SyncMode::Buffered).unwrap();
    }

    // Earlier snapshot remains completely isolated (MVCC).
    assert_eq!(
        snap_before
            .get_manifest("split/0/cut/0000")
            .unwrap()
            .unwrap()
            .generation,
        1
    );
    assert!(
        snap_before
            .get_manifest("split/1/cut/0001")
            .unwrap()
            .is_some()
    );

    // Live snapshot sees CAS update, deletion, and buffered write.
    let live = provider.snapshot().unwrap();
    assert_eq!(
        live.get_manifest("split/0/cut/0000")
            .unwrap()
            .unwrap()
            .generation,
        2
    );
    assert!(live.get_manifest("split/1/cut/0001").unwrap().is_none());
    assert!(live.get_manifest("split/unsynced").unwrap().is_some());
    drop(snap_before);
    drop(live);

    // Crash reopen drops `split/unsynced` and preserves synced CAS + delete.
    let reopened = provider
        .simulate_crash_reopen(VerifyMode::FullScan)
        .unwrap();
    let after = reopened.snapshot().unwrap();
    assert_eq!(
        after
            .get_manifest("split/0/cut/0000")
            .unwrap()
            .unwrap()
            .generation,
        2
    );
    assert!(after.get_manifest("split/1/cut/0001").unwrap().is_none());
    assert!(after.get_manifest("split/unsynced").unwrap().is_none());
}
