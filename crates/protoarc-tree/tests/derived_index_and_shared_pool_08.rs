// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! ProtoArc 0.8 Step 6 integration tests:
//! - Declarative Cut-bound derived secondary indexes (`CommittedDerivedIndex`, `CutCommitment`,
//!   `verify_cut_indexed_inclusion`, `verify_cut_indexed_absence`, `verify_cut_windowed_washout`,
//!   `verify_cut_derived_index_transition_sha256`, and `into_cut_bound_index`)
//! - Multi-chunk `DisjointIntervalRange` washout proofs opening only 16–32 bracketing bytes
//! - Cross-worker `SharedBlockPool` + `MemProvider::branch_head` + `Arc<DerivedCache<V>>`
//!   deduplication and GC isolation across concurrent threads.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use protoarc_tree::{
    BlockReader, ChunkTreeConfig, CommittedDerivedIndex, CutWindowedWashoutProof,
    DeclaredDerivedIndexKind, DeclaredDerivedIndexSpec, DerivedCache, FieldDiff, FieldEdit,
    FieldPath, FieldValue, MapFieldAbsenceProof, MapKey, MapScheme, MemProvider, MerkleMap,
    NodeKind, NodeRef, PathStep, ProtoArc, ProtoNode, PublishedManifest, ReclaimOptions,
    RedactionMode, Scalar, Sha256Alg, StorageProvider, SyncMode, VerifyMode, WriteTransaction,
    provisional_chunk_config, verify_cut_derived_index_transition_sha256,
    verify_cut_indexed_absence, verify_cut_indexed_inclusion, verify_cut_windowed_washout,
};

fn make_rx_node(dmd_code: &str, start_day: u64, end_day: u64) -> FieldValue {
    let mut fields = BTreeMap::new();
    fields.insert(1, FieldValue::string(dmd_code));
    fields.insert(2, FieldValue::Scalar(Scalar::Uint64(start_day)));
    fields.insert(3, FieldValue::Scalar(Scalar::Uint64(end_day)));
    FieldValue::Message(NodeRef::hot(ProtoNode::new(
        RedactionMode::None,
        fields,
        Vec::new(),
    )))
}

fn make_event_node(code: u64, day: u64) -> FieldValue {
    let mut fields = BTreeMap::new();
    fields.insert(1, FieldValue::Scalar(Scalar::Uint64(code)));
    fields.insert(2, FieldValue::Scalar(Scalar::Uint64(day)));
    FieldValue::Message(NodeRef::hot(ProtoNode::new(
        RedactionMode::None,
        fields,
        Vec::new(),
    )))
}

#[test]
fn declarative_derived_index_inclusion_absence_cascade_and_cut_transitions() {
    let cfg = provisional_chunk_config();
    let schema_digest = [0x42u8; 32];

    // Field 1: confidential_note (string)
    // Field 2: medications (Radix16V1 MerkleMap<string, Rx>)
    // Field 3: events (repeated Event)
    let mut meds_entries = Vec::new();
    meds_entries.push((
        MapKey::String("rx-statin-1".into()),
        make_rx_node("DMD-STATIN", 100, 120),
    ));
    meds_entries.push((
        MapKey::String("rx-statin-2".into()),
        make_rx_node("DMD-STATIN", 115, 140),
    ));
    for i in 0..62usize {
        meds_entries.push((
            MapKey::String(format!("rx-bg-{i:03}")),
            make_rx_node(
                &format!("DMD-BG-{:02}", i % 24),
                10 + i as u64,
                15 + i as u64,
            ),
        ));
    }
    let meds_mm = MerkleMap::from_entries(meds_entries).expect("build MerkleMap");

    let mut root_fields = BTreeMap::new();
    root_fields.insert(1, FieldValue::string("Initial private clinician note"));
    root_fields.insert(2, FieldValue::MerkleMap(Arc::new(meds_mm)));
    root_fields.insert(
        3,
        FieldValue::repeated(vec![make_event_node(9001, 50), make_event_node(9001, 85)]),
    );
    let state_cut0 = ProtoArc::from_node(Arc::new(
        ProtoNode::with_config_and_scheme(
            NodeKind::Message,
            RedactionMode::None,
            MapScheme::Radix16V1 { threshold: 0 },
            root_fields,
            Vec::new(),
            cfg,
        )
        .expect("root node"),
    ));

    let specs = vec![
        DeclaredDerivedIndexSpec::new(
            "meds_by_dmd",
            FieldPath::fields(&[2]),
            DeclaredDerivedIndexKind::CumulativeCount,
            1,
        )
        .with_source_plane("clinical"),
        DeclaredDerivedIndexSpec::new(
            "med_intervals_by_dmd",
            FieldPath::fields(&[2]),
            DeclaredDerivedIndexKind::WindowedIntervalSet,
            1,
        )
        .with_ordinal_fields(2, Some(3))
        .with_source_plane("clinical"),
        DeclaredDerivedIndexSpec::new(
            "events_rollup",
            FieldPath::fields(&[3]),
            DeclaredDerivedIndexKind::ConceptGroupRollup,
            1,
        )
        .with_ordinal_fields(2, None)
        .with_source_plane("clinical"),
    ];

    // Cut 0: 2 statin prescriptions coalesced to [100, 140]; insulin absent.
    let idx0 = CommittedDerivedIndex::build(&state_cut0, &specs, schema_digest, 0)
        .expect("build Cut 0 derived index");
    let cut0 = idx0.cut_commitment();
    let digest0 = idx0.cut_digest().expect("cut0 digest");

    let inc0 = idx0
        .prove_inclusion("meds_by_dmd", "DMD-STATIN")
        .expect("prove statin inclusion at Cut 0");
    assert_eq!(
        verify_cut_indexed_inclusion(digest0, &cut0, "meds_by_dmd", "DMD-STATIN", 1, &inc0, &cfg),
        Some(2)
    );
    assert_eq!(
        verify_cut_indexed_inclusion(digest0, &cut0, "meds_by_dmd", "DMD-STATIN", 3, &inc0, &cfg),
        None
    );

    let abs_insulin = idx0
        .prove_absence("meds_by_dmd", "DMD-INSULIN")
        .expect("prove insulin absence at Cut 0");
    assert!(matches!(
        abs_insulin,
        MapFieldAbsenceProof::MapCollectionAbsent { .. }
    ));
    assert!(verify_cut_indexed_absence(
        digest0,
        &cut0,
        "meds_by_dmd",
        "DMD-INSULIN",
        &abs_insulin,
        &cfg
    ));
    assert!(!verify_cut_indexed_absence(
        digest0,
        &cut0,
        "meds_by_dmd",
        "DMD-OTHER",
        &abs_insulin,
        &cfg
    ));

    // Coalesced [100, 140] is disjoint from [150, 180] and intersects [130, 160].
    let washout0 = idx0
        .prove_windowed_washout("med_intervals_by_dmd", "DMD-STATIN", 150, 180)
        .expect("washout [150, 180] at Cut 0");
    assert!(matches!(
        washout0,
        CutWindowedWashoutProof::DisjointIntervals(_)
    ));
    assert!(verify_cut_windowed_washout(
        digest0,
        &cut0,
        "med_intervals_by_dmd",
        "DMD-STATIN",
        150,
        180,
        &washout0,
        &cfg
    ));
    assert!(
        idx0.prove_windowed_washout("med_intervals_by_dmd", "DMD-STATIN", 130, 160)
            .is_err()
    );

    // Rollup count on repeated events ("9001" -> count 2).
    let rollup_inc = idx0
        .prove_inclusion("events_rollup", "9001")
        .expect("events_rollup inclusion");
    assert_eq!(
        verify_cut_indexed_inclusion(
            digest0,
            &cut0,
            "events_rollup",
            "9001",
            2,
            &rollup_inc,
            &cfg
        ),
        Some(2)
    );

    // Cut 0 -> Cut 1: edit confidential note only -> derived_index_root MUST NOT change!
    let state_cut1 = state_cut0
        .fork(&FieldDiff::new(vec![FieldEdit::set(
            FieldPath::fields(&[1]),
            FieldValue::string("Edited private clinician note"),
        )]))
        .expect("fork Cut 1");
    let (idx1, state_w01, index_w01) = idx0
        .apply_state_transition(&state_cut0, &state_cut1)
        .expect("transition Cut 0 -> Cut 1");
    let cut1 = idx1.cut_commitment();
    let digest1 = verify_cut_derived_index_transition_sha256(
        digest0, &cut0, &cut1, &state_w01, &index_w01, &cfg,
    )
    .expect("verify transition Cut 0 -> Cut 1");
    assert_eq!(digest1, idx1.cut_digest().unwrap());
    assert_ne!(cut0.state_root, cut1.state_root);
    assert_eq!(cut0.derived_index_root, cut1.derived_index_root);

    // Cut 1 -> Cut 2: remove rx-statin-2 ([115, 140]) -> count 2 -> 1, interval un-coalesces to [100, 120].
    let rx2_path = FieldPath::new(vec![PathStep::key(2, MapKey::String("rx-statin-2".into()))]);
    let state_cut2 = state_cut1
        .fork(&FieldDiff::new(vec![FieldEdit::remove(rx2_path)]))
        .expect("fork Cut 2");
    let (idx2, state_w12, index_w12) = idx1
        .apply_state_transition(&state_cut1, &state_cut2)
        .expect("transition Cut 1 -> Cut 2");
    let cut2 = idx2.cut_commitment();
    let digest2 = verify_cut_derived_index_transition_sha256(
        digest1, &cut1, &cut2, &state_w12, &index_w12, &cfg,
    )
    .expect("verify transition Cut 1 -> Cut 2");
    assert_eq!(idx2.concept_count("meds_by_dmd", "DMD-STATIN"), 1);
    let washout2 = idx2
        .prove_windowed_washout("med_intervals_by_dmd", "DMD-STATIN", 125, 180)
        .expect("un-coalesced [100, 120] now washes out [125, 180]");
    assert!(verify_cut_windowed_washout(
        digest2,
        &cut2,
        "med_intervals_by_dmd",
        "DMD-STATIN",
        125,
        180,
        &washout2,
        &cfg
    ));
    // Parity check: incremental Cut 2 root matches fresh build from scratch!
    let fresh2 = CommittedDerivedIndex::build(&state_cut2, &specs, schema_digest, 2)
        .expect("fresh build Cut 2");
    assert_eq!(cut2, fresh2.cut_commitment());

    // Cut 2 -> Cut 3: remove last rx-statin-1 ([100, 120]) -> count 1 -> 0, pruned from index!
    let rx1_path = FieldPath::new(vec![PathStep::key(2, MapKey::String("rx-statin-1".into()))]);
    let state_cut3 = state_cut2
        .fork(&FieldDiff::new(vec![FieldEdit::remove(rx1_path)]))
        .expect("fork Cut 3");
    let (idx3, state_w23, index_w23) = idx2
        .apply_state_transition(&state_cut2, &state_cut3)
        .expect("transition Cut 2 -> Cut 3");
    let cut3 = idx3.cut_commitment();
    let digest3 = verify_cut_derived_index_transition_sha256(
        digest2, &cut2, &cut3, &state_w23, &index_w23, &cfg,
    )
    .expect("verify transition Cut 2 -> Cut 3");
    assert_eq!(idx3.concept_count("meds_by_dmd", "DMD-STATIN"), 0);
    let abs_statin3 = idx3
        .prove_absence("meds_by_dmd", "DMD-STATIN")
        .expect("statin pruned -> absence proof at Cut 3");
    assert!(verify_cut_indexed_absence(
        digest3,
        &cut3,
        "meds_by_dmd",
        "DMD-STATIN",
        &abs_statin3,
        &cfg
    ));
    let washout3 = idx3
        .prove_windowed_washout("med_intervals_by_dmd", "DMD-STATIN", 100, 120)
        .expect("washout via ConceptAbsent at Cut 3");
    assert!(matches!(
        washout3,
        CutWindowedWashoutProof::ConceptAbsent(_)
    ));
    assert!(verify_cut_windowed_washout(
        digest3,
        &cut3,
        "med_intervals_by_dmd",
        "DMD-STATIN",
        100,
        120,
        &washout3,
        &cfg
    ));

    // Bridge to sieve::CutBoundDerivedIndex<ProtoArc> and verify plane authorization.
    let mut plane_cuts = BTreeMap::new();
    plane_cuts.insert("clinical".to_string(), cut3.state_root);
    let expected_index_root = idx3.index_arc().tree_hash();
    let sieve_bound = idx3
        .into_cut_bound_index(plane_cuts.clone(), "clinical")
        .expect("into_cut_bound_index");
    let binding = sieve_bound.binding();
    assert!(
        sieve_bound
            .deliver_authorized(&plane_cuts, binding, &["demographics"])
            .is_err(),
        "unauthorized plane must fail closed"
    );
    let delivered = sieve_bound
        .deliver_authorized(&plane_cuts, binding, &["clinical"])
        .expect("authorized delivery")
        .expect("matching plane cut");
    assert_eq!(delivered.tree_hash(), expected_index_root);
}

#[test]
fn windowed_washout_chunked_disjoint_interval_range_proof() {
    // Small 64B chunk config forces multi-level BytesTree over 48 disjoint intervals (768 bytes = 12 chunks).
    let cfg = ChunkTreeConfig {
        chunk_size: 64,
        arity: 4,
        inline_bytes_threshold: 64,
    };
    let sha = Sha256Alg::new();
    let schema_digest = [0x99u8; 32];

    // 48 disjoint prescriptions at [100, 102], [200, 202], ..., [4800, 4802].
    let mut items = Vec::with_capacity(48);
    for i in 1..=48u64 {
        let base = i * 100;
        items.push(make_rx_node("DMD-CHRONIC", base, base + 2));
    }
    let mut fields = BTreeMap::new();
    fields.insert(1, FieldValue::repeated(items));
    let state = ProtoArc::from_node(Arc::new(
        ProtoNode::with_chunk_config(
            NodeKind::Message,
            RedactionMode::None,
            fields,
            Vec::new(),
            cfg,
        )
        .expect("state node"),
    ));

    let specs = vec![
        DeclaredDerivedIndexSpec::new(
            "rx_history",
            FieldPath::fields(&[1]),
            DeclaredDerivedIndexKind::WindowedIntervalSet,
            1,
        )
        .with_ordinal_fields(2, Some(3)),
    ];
    let idx = CommittedDerivedIndex::build_with_config(&state, &specs, schema_digest, 7, cfg, &sha)
        .expect("build chunked derived index");
    let cut = idx.cut_commitment();
    let digest = idx.cut_digest().expect("cut digest");

    // 1. Window strictly before all history: [10, 50] -> opens [0..16).
    let before = idx
        .prove_windowed_washout("rx_history", "DMD-CHRONIC", 10, 50)
        .expect("before-history washout");
    let CutWindowedWashoutProof::DisjointIntervalRange(ref rp_before) = before else {
        panic!("expected DisjointIntervalRange, got {before:?}");
    };
    assert_eq!(rp_before.range_proof.total_len, 48 * 16);
    assert_eq!(rp_before.range_proof.chunks.len(), 1);
    assert!(verify_cut_windowed_washout(
        digest,
        &cut,
        "rx_history",
        "DMD-CHRONIC",
        10,
        50,
        &before,
        &cfg
    ));

    // 2. Window strictly between interval #20 ([2000, 2002]) and #21 ([2100, 2102]): [2010, 2090].
    let middle = idx
        .prove_windowed_washout("rx_history", "DMD-CHRONIC", 2010, 2090)
        .expect("middle-gap washout");
    let CutWindowedWashoutProof::DisjointIntervalRange(ref rp_mid) = middle else {
        panic!("expected DisjointIntervalRange");
    };
    // Opens at most 2 chunks out of 12 (<= 128 bytes out of 768 bytes)!
    assert!(rp_mid.range_proof.chunks.len() <= 2);
    assert!(verify_cut_windowed_washout(
        digest,
        &cut,
        "rx_history",
        "DMD-CHRONIC",
        2010,
        2090,
        &middle,
        &cfg
    ));
    // Must reject if verified against a window that falls OUTSIDE the opened bracketing pair!
    assert!(!verify_cut_windowed_washout(
        digest,
        &cut,
        "rx_history",
        "DMD-CHRONIC",
        2210,
        2290,
        &middle,
        &cfg
    ));

    // 3. Window strictly after all history: [5000, 6000] -> opens last 16 bytes.
    let after = idx
        .prove_windowed_washout("rx_history", "DMD-CHRONIC", 5000, 6000)
        .expect("after-history washout");
    assert!(matches!(
        after,
        CutWindowedWashoutProof::DisjointIntervalRange(_)
    ));
    assert!(verify_cut_windowed_washout(
        digest,
        &cut,
        "rx_history",
        "DMD-CHRONIC",
        5000,
        6000,
        &after,
        &cfg
    ));
}

#[test]
fn shared_block_pool_branch_head_cross_worker_sharing_and_isolated_gc() {
    let sha = Sha256Alg::new();
    let (base_provider, pool) = MemProvider::new_pooled();

    // Commit initial base state + manifest into base_provider.
    let mut base_fields = BTreeMap::new();
    base_fields.insert(1, FieldValue::string("genesis"));
    base_fields.insert(
        2,
        FieldValue::Message(NodeRef::hot(ProtoNode::new(
            RedactionMode::None,
            BTreeMap::from([(1, FieldValue::Scalar(Scalar::Uint64(100)))]),
            Vec::new(),
        ))),
    );
    let genesis_arc = ProtoArc::new(RedactionMode::None, base_fields, Vec::new());
    let genesis_root = base_provider
        .dehydrate_pooled(&genesis_arc, &sha, SyncMode::Synced)
        .expect("dehydrate genesis");
    {
        let mut tx = base_provider.begin_write().unwrap();
        tx.publish_manifest(
            "head",
            &PublishedManifest::new(1, "test/1", vec![genesis_root], b"gen".as_slice()),
        )
        .unwrap();
        tx.commit(SyncMode::Synced).unwrap();
    }

    // Branch 4 independent worker providers in O(1) sharing the pool + a shared DerivedCache.
    let workers: Vec<MemProvider> = (0..4)
        .map(|_| base_provider.branch_head().expect("branch_head"))
        .collect();
    let shared_deriv_cache = Arc::new(DerivedCache::<u64>::new());
    let compute_calls = AtomicUsize::new(0);

    // Worker 0 builds and dehydrates a newly computed multi-node subtree into its branch + pool.
    let shared_subtree = ProtoNode::new(
        RedactionMode::None,
        BTreeMap::from([
            (1, FieldValue::string("cross-worker-computed-payload")),
            (2, FieldValue::bytes(vec![0xAB; 8192])), // multi-chunk BytesTree!
        ]),
        Vec::new(),
    );
    let shared_subtree_arc = Arc::new(shared_subtree);
    let shared_subtree_hash = shared_subtree_arc.tree_hash();

    let w0_next = genesis_arc
        .fork(&FieldDiff::new(vec![FieldEdit::set(
            FieldPath::fields(&[3]),
            FieldValue::Message(NodeRef::Hot(Arc::clone(&shared_subtree_arc))),
        )]))
        .unwrap();
    let w0_root = workers[0]
        .dehydrate_pooled(&w0_next, &sha, SyncMode::Synced)
        .expect("worker 0 dehydrate_pooled");
    {
        let mut tx = workers[0].begin_write().unwrap();
        tx.publish_manifest(
            "head",
            &PublishedManifest::new(2, "test/1", vec![w0_root], b"w0".as_slice()),
        )
        .unwrap();
        tx.commit(SyncMode::Synced).unwrap();
    }

    // Workers 1..3 run concurrently:
    // - Worker 1 imports `w0_root`'s closure directly from `SharedBlockPool` by hash (`import_pooled_closure`),
    // - Workers 2 & 3 independently construct trees embedding `shared_subtree_arc` and call
    //   `dehydrate_pooled`, short-circuiting the entire multi-chunk subtree from `pool`!
    // - All 4 workers concurrently query `shared_deriv_cache` for `(shared_subtree_hash, DerivationId(7))`.
    std::thread::scope(|s| {
        for (idx, worker) in workers.iter().enumerate() {
            let cache = Arc::clone(&shared_deriv_cache);
            let calls = &compute_calls;
            let genesis_clone = genesis_arc.clone();
            let sub_clone = Arc::clone(&shared_subtree_arc);
            s.spawn(move || {
                let sha_local = Sha256Alg::new();
                if idx == 1 {
                    let linked = worker
                        .import_pooled_closure(&[w0_root], SyncMode::Synced)
                        .expect("import_pooled_closure");
                    assert!(linked >= 2, "expected newly linked blocks from pool");
                    let mut tx = worker.begin_write().unwrap();
                    tx.publish_manifest(
                        "head",
                        &PublishedManifest::new(2, "test/1", vec![w0_root], b"w1".as_slice()),
                    )
                    .unwrap();
                    tx.commit(SyncMode::Synced).unwrap();
                } else if idx >= 2 {
                    let local_arc = genesis_clone
                        .fork(&FieldDiff::new(vec![
                            FieldEdit::set(
                                FieldPath::fields(&[3]),
                                FieldValue::Message(NodeRef::Hot(sub_clone)),
                            ),
                            FieldEdit::set(
                                FieldPath::fields(&[4]),
                                FieldValue::Scalar(Scalar::Uint64(idx as u64)),
                            ),
                        ]))
                        .unwrap();
                    let r = worker
                        .dehydrate_pooled(&local_arc, &sha_local, SyncMode::Synced)
                        .expect("worker dehydrate_pooled");
                    let mut tx = worker.begin_write().unwrap();
                    tx.publish_manifest(
                        "head",
                        &PublishedManifest::new(2, "test/1", vec![r], b"wn".as_slice()),
                    )
                    .unwrap();
                    tx.commit(SyncMode::Synced).unwrap();
                }

                let (val, _hit) = cache
                    .get_or_compute_by_region::<_, ()>(shared_subtree_hash, || {
                        calls.fetch_add(1, Ordering::SeqCst);
                        Ok(8192u64)
                    })
                    .unwrap();
                assert_eq!(*val, 8192u64);
            });
        }
    });

    assert_eq!(
        compute_calls.load(Ordering::SeqCst),
        1,
        "shared DerivedCache singleflight must evaluate shared subtree derivation once across workers"
    );
    let stats_before = pool.stats();
    assert!(
        stats_before.dedup_hits >= 3,
        "expected cross-worker pool deduplication hits, got {stats_before:?}"
    );

    // Pointer-identity check: Worker 0 and Worker 1 snapshots share the exact `Bytes` block buffer!
    let snap0 = workers[0].snapshot().unwrap();
    let snap1 = workers[1].snapshot().unwrap();
    let b0 = snap0.get(&shared_subtree_hash).unwrap().unwrap();
    let b1 = snap1.get(&shared_subtree_hash).unwrap().unwrap();
    assert_eq!(
        b0.as_ptr(),
        b1.as_ptr(),
        "sibling workers must share underlying Bytes block memory"
    );
    drop(snap0);
    drop(snap1);

    // GC isolation: Worker 0 deletes all manifests and reclaims everything locally;
    // Workers 1..3 MUST remain completely intact and verifiable!
    {
        let mut tx = workers[0].begin_write().unwrap();
        tx.delete_manifest("head").unwrap();
        tx.commit(SyncMode::Synced).unwrap();
    }
    let w0_reclaim = workers[0]
        .reclaim_unreachable(ReclaimOptions::default())
        .unwrap();
    assert!(w0_reclaim.blocks_reclaimed > 0);
    assert_eq!(w0_reclaim.blocks_retained, 0);

    for w in &workers[1..] {
        let rep = w.verify(VerifyMode::FullScan).unwrap();
        assert!(rep.blocks_checked >= 4);
        let snap = w.snapshot().unwrap();
        let store = protoarc_tree::ReaderAsBlockStore(&snap);
        let cold = ProtoArc::from_cold(shared_subtree_hash, &store, RedactionMode::None)
            .expect("load shared subtree after sibling GC");
        let slice = cold
            .get_bytes_slice_hydrating(&FieldPath::fields(&[2]), &store)
            .unwrap()
            .unwrap();
        assert_eq!(slice.len(), 8192);
    }

    // Pool sweep keeping only Worker 0 (now empty) reclaims all blocks from the shared pool.
    let sweep = pool.sweep_retained(&[&workers[0]], &[]).unwrap();
    assert_eq!(sweep.blocks_retained, 0);
    assert_eq!(sweep.blocks_reclaimed, stats_before.unique_blocks);
}

#[test]
fn shared_block_pool_configurable_shards_and_unified_sharded_store_api() {
    use bytes::Bytes;
    use protoarc_tree::{
        BlockStore, BorrowedBlockReader, DEFAULT_SHARD_COUNT, HasherAlg, MemStore,
        ShardedBlockStore, SharedBlockPool,
    };

    assert_eq!(SharedBlockPool::new().shard_count(), DEFAULT_SHARD_COUNT);
    assert_eq!(SharedBlockPool::with_shards(0).shard_count(), 1);
    assert_eq!(SharedBlockPool::with_shards(1).shard_count(), 1);
    assert_eq!(SharedBlockPool::with_shards(12).shard_count(), 12);

    let (p_custom, pool_custom) = MemProvider::new_pooled_with_shards(16);
    assert_eq!(pool_custom.shard_count(), 16);
    drop(p_custom);

    let sharded = ShardedBlockStore::with_shards(8, |_| MemStore::new());
    let pool = Arc::new(SharedBlockPool::from_sharded(sharded));
    assert_eq!(pool.shard_count(), 8);
    assert_eq!(pool.as_sharded().shard_count(), 8);

    let h1 = Sha256Alg::new().hash_parts(&[b"block-one"]);
    let h2 = Sha256Alg::new().hash_parts(&[b"block-two"]);
    let b1 = Bytes::from_static(b"block-one");
    let b2 = Bytes::from_static(b"block-two");

    // Batch put_many + get_many directly on the unified ShardedBlockStore / SharedBlockPool.
    pool.put_many(&[(h1, b1.clone()), (h2, b2.clone())])
        .unwrap();
    let got = pool.get_many(&[h1, h2]).unwrap();
    assert_eq!(got[0].as_deref(), Some(b"block-one".as_slice()));
    assert_eq!(got[1].as_deref(), Some(b"block-two".as_slice()));

    // Zero-copy pointer identity across BlockStore::get, ShardedBlockStore::get, and BorrowedBlockReader.
    let via_sharded = BlockStore::get(pool.as_sharded(), &h1).unwrap().unwrap();
    let via_borrowed = pool.get_borrowed(&h1).unwrap().unwrap();
    assert_eq!(via_sharded.as_ptr(), got[0].as_ref().unwrap().as_ptr());
    assert_eq!(via_borrowed.as_ref().as_ptr(), via_sharded.as_ptr());
    assert_eq!(pool.stats().unique_blocks, 2);
    assert_eq!(pool.as_sharded().total_bytes(), 18);

    // Works with MemProvider::with_shared_pool and sweep_retained on custom shard counts.
    let worker = MemProvider::with_shared_pool(Arc::clone(&pool), VerifyMode::TrustedMetadata);
    let mut tx = worker.begin_write().unwrap();
    tx.put_block(protoarc_tree::BorrowedBlock::new(h1, b"block-one"))
        .unwrap();
    tx.publish_manifest(
        "head",
        &PublishedManifest::new(1, "test/1", vec![h1], Bytes::new()),
    )
    .unwrap();
    tx.commit(SyncMode::Synced).unwrap();

    let sweep = pool.sweep_retained(&[&worker], &[]).unwrap();
    assert_eq!(sweep.blocks_retained, 1);
    assert_eq!(sweep.blocks_reclaimed, 1);
    assert!(BlockStore::contains(pool.as_ref(), &h1).unwrap());
    assert!(!BlockStore::contains(pool.as_ref(), &h2).unwrap());
}
