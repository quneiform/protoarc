// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! ProtoArc 0.6 end-to-end verification in `protoarc-tree`:
//! - 0.6.0: `CommittedMaskTree` `ProtoArc` round-trip, deterministic `TreeHash`, and `u128` dense
//!   shallow-field bitmask fast path
//! - 0.6.1: 4-class algebra traits (`JoinSemilattice`, `Lattice`), Tier 1 native wrapper types,
//!   pointwise `MaskTree::meet`/`leq`, and `GuardedMaskTree`
//! - 0.6.2: `HydrationDemand` (`MaskTree<i64>`), `hydrate_region`/`dehydrate_region` with zero
//!   redundant reads, regional `Hold` closure projection (`project_held_hashes`), and three-level
//!   exposure accounting (`ExposureTracker`, novelty pruning, cross-cut differencing).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use protoarc_rule::{AlgorithmId, FieldPath, MapKey, PathStep, RedactionMode, Scalar};
use protoarc_tree::{
    AddI64Vec, BitsetOr, Blake3Alg, BlockReader, CappedAddU64, CommittedMaskTreeMeta,
    CountingBlockStore, DecodeOptions, ExposureTracker, FieldValue, GuardedMaskTree, HashDemand,
    HydrationDemand, JoinSemilattice, Keccak256Alg, Lattice, MAP_COLLECTION_THRESHOLD, MapScheme,
    MaskAnnotation, MaskGroup, MaskIndexRange, MaskTree, MaxU64, MemProvider, MemStore, MinU64,
    NodeRef, ProtoArc, ProtoNode, PublishedManifest, ReclaimOptions, RegionMask, Sha256Alg,
    StorageProvider, SyncMode, WriteTransaction, check_cross_cut_differencing, dehydrate_into_tx,
    dehydrate_region, diff_region_between_cuts, evict_alg_region, has_path_overlap, hydrate_region,
    hydrate_region_with, materialize_alg_region, novel_region_for_value, project_regional_hold,
    project_regional_hold_with,
};

fn p(fields: &[u32]) -> FieldPath {
    FieldPath::new(fields.iter().copied().map(PathStep::field).collect())
}

fn msg(entries: Vec<(u32, FieldValue)>) -> ProtoArc {
    let fields: BTreeMap<u32, FieldValue> = entries.into_iter().collect();
    ProtoArc::from_node(Arc::new(ProtoNode::new(
        RedactionMode::PlainHash,
        fields,
        Vec::new(),
    )))
}

fn hot(arc: ProtoArc) -> FieldValue {
    FieldValue::Message(NodeRef::Hot(Arc::clone(arc.root())))
}

// ── 0.6.0: CommittedMaskTree & Dense u128 Bitmask Fast Path ─────────────────

#[test]
fn committed_mask_tree_roundtrip_and_order_independent_tree_hash() {
    let sha = Sha256Alg::new();
    let meta = CommittedMaskTreeMeta {
        target_schema: "ehr.Patient".into(),
        annotation_schema: "protoarc.MobiusWeight".into(),
        algebra_descriptor_digest: vec![0xAA, 0xBB, 0xCC],
    };

    // Build a complex RegionMask with whole fields, nested paths, bounded + open-ended ranges,
    // exclusions, and all 4 protobuf MapKey types.
    let mut r1 = RegionMask::from_path(&p(&[1]))
        .union(&RegionMask::from_index_range(
            &p(&[2]),
            3,
            MaskIndexRange::half_open(2, 7),
        ))
        .union(&RegionMask::from_index_range(
            &p(&[2]),
            4,
            MaskIndexRange::from(10),
        ))
        .union(&RegionMask::from_path(&FieldPath::new(vec![
            PathStep::key(5, MapKey::String("alpha".into())),
        ])))
        .union(&RegionMask::from_path(&FieldPath::new(vec![
            PathStep::key(6, MapKey::Int(-42)),
        ])))
        .union(&RegionMask::from_path(&FieldPath::new(vec![
            PathStep::key(7, MapKey::Uint(99)),
        ])))
        .union(&RegionMask::from_path(&FieldPath::new(vec![
            PathStep::key(8, MapKey::Bool(true)),
        ])));
    r1 = r1.difference(&RegionMask::from_path(&p(&[1, 9])));

    // Construct the exact same region in a completely different order.
    let r2 = RegionMask::from_path(&FieldPath::new(vec![PathStep::key(8, MapKey::Bool(true))]))
        .union(&RegionMask::from_path(&FieldPath::new(vec![
            PathStep::key(7, MapKey::Uint(99)),
        ])))
        .union(&RegionMask::from_path(&FieldPath::new(vec![
            PathStep::key(6, MapKey::Int(-42)),
        ])))
        .union(&RegionMask::from_path(&FieldPath::new(vec![
            PathStep::key(5, MapKey::String("alpha".into())),
        ])))
        .union(&RegionMask::from_index_range(
            &p(&[2]),
            4,
            MaskIndexRange::from(10),
        ))
        .union(&RegionMask::from_index_range(
            &p(&[2]),
            3,
            MaskIndexRange::half_open(2, 7),
        ))
        .union(&RegionMask::from_path(&p(&[1])).difference(&RegionMask::from_path(&p(&[1, 9]))));

    assert_eq!(r1, r2);
    let h1 = r1.root_hash(&meta, &sha).expect("root_hash 1");
    let h2 = r2.root_hash(&meta, &sha).expect("root_hash 2");
    assert_eq!(
        h1, h2,
        "CommittedMaskTree TreeHash must be order-independent"
    );

    let arc = r1.to_proto_arc(&meta);
    let (decoded, decoded_meta) = RegionMask::from_proto_arc(&arc).expect("from_proto_arc");
    assert_eq!(decoded, r1);
    assert_eq!(decoded_meta, meta);

    // Dehydrate into MemStore and rehydrate -> identical TreeHash & decoded RegionMask.
    let store = MemStore::new();
    let stored_root = arc.dehydrate(&store).expect("dehydrate");
    assert_eq!(stored_root, h1);
}

#[test]
fn dense_u128_fast_path_matches_general_mobius_across_boundaries() {
    let a = RegionMask::from_path(&p(&[1]))
        .union(&RegionMask::from_path(&p(&[64])))
        .union(&RegionMask::from_path(&p(&[128])));
    let b = RegionMask::from_path(&p(&[64])).union(&RegionMask::from_path(&p(&[65])));
    let c = RegionMask::from_path(&p(&[2])).union(&RegionMask::from_path(&p(&[3])));

    assert!(a.dense_field_bits().is_some());
    assert!(b.dense_field_bits().is_some());
    assert!(c.dense_field_bits().is_some());

    assert!(!a.is_disjoint(&b));
    assert!(a.is_disjoint(&c));
    assert!(RegionMask::from_path(&p(&[64])).is_subset(&a));
    assert!(!b.is_subset(&a));
    assert!(a.contains(&p(&[128, 7, 3])));
    assert!(!a.contains(&p(&[127])));
    assert!(!a.contains(&p(&[129])));

    let inter = a.intersect(&b);
    assert_eq!(inter, RegionMask::from_path(&p(&[64])));
    assert_eq!(inter.dense_field_bits(), Some(1u128 << 63));

    let diff = a.difference(&b);
    assert_eq!(
        diff,
        RegionMask::from_path(&p(&[1])).union(&RegionMask::from_path(&p(&[128])))
    );

    let sym = a.symmetric_difference(&b);
    assert!(sym.contains(&p(&[1])));
    assert!(!sym.contains(&p(&[64])));
    assert!(sym.contains(&p(&[65])));
    assert!(sym.contains(&p(&[128])));

    // Field > 128 seamlessly falls back to general Möbius trie with identical semantics.
    let high = a.union(&RegionMask::from_path(&p(&[129])));
    assert!(high.dense_field_bits().is_none());
    assert!(high.contains(&p(&[129])));
    assert!(a.is_subset(&high));
    assert!(!high.is_subset(&a));
}

// ── 0.6.1: 4-Class Algebra Traits, Native Tier 1 Types & GuardedMaskTree ────

#[test]
fn lattice_join_meet_leq_and_tier1_wrapper_laws() {
    // MinU64 & MaxU64 & BitsetOr & CappedAddU64 & AddI64Vec
    assert_eq!(MinU64(Some(10)).join(&MinU64(Some(3))), MinU64(Some(3)));
    assert_eq!(MinU64(Some(10)).meet(&MinU64(Some(3))), MinU64(Some(10)));
    assert!(MinU64(Some(10)).leq(&MinU64(Some(3)))); // 3 <=_min 10 because min(10,3)=3

    assert_eq!(MaxU64(4).join(&MaxU64(9)), MaxU64(9));
    assert_eq!(MaxU64(4).meet(&MaxU64(9)), MaxU64(4));
    assert!(MaxU64(4).leq(&MaxU64(9)));

    let b1 = BitsetOr::from_bytes(vec![0b0101, 0b0000]);
    let b2 = BitsetOr::from_bytes(vec![0b0011, 0b1000]);
    assert_eq!(b1.as_bytes(), &[0b0101]);
    assert_eq!(b1.join(&b2).as_bytes(), &[0b0111, 0b1000]);
    assert_eq!(b1.meet(&b2).as_bytes(), &[0b0001]);

    assert_eq!(
        CappedAddU64::<10>(7).combine(&CappedAddU64::<10>(8)),
        CappedAddU64::<10>(10)
    );

    let v1 = AddI64Vec::new(vec![10, -3, 0]);
    let v2 = v1.negate();
    assert!(v1.combine(&v2).is_zero());

    // MaskTree<MaxU64> pointwise join, meet, and absorption laws without negation!
    let mut t1: MaskTree<MaxU64> = MaskTree::new();
    t1.insert(&p(&[1]), MaxU64(5));
    t1.insert(&p(&[1, 2]), MaxU64(10));
    t1.insert(&p(&[2]), MaxU64(8));

    let mut t2: MaskTree<MaxU64> = MaskTree::new();
    t2.insert(&p(&[1]), MaxU64(7));
    t2.insert(&p(&[2]), MaxU64(3));
    t2.insert(&p(&[3]), MaxU64(12));

    let joined = t1.join(&t2);
    let met = t1.meet(&t2);

    assert_eq!(joined.effective_at(&p(&[1])), MaxU64(7));
    assert_eq!(joined.effective_at(&p(&[1, 2])), MaxU64(10));
    assert_eq!(joined.effective_at(&p(&[2])), MaxU64(8));
    assert_eq!(joined.effective_at(&p(&[3])), MaxU64(12));

    assert_eq!(met.effective_at(&p(&[1])), MaxU64(5));
    assert_eq!(met.effective_at(&p(&[1, 2])), MaxU64(7)); // min(10, 7) = 7!
    assert_eq!(met.effective_at(&p(&[2])), MaxU64(3));
    assert_eq!(met.effective_at(&p(&[3])), MaxU64(0));

    assert!(met.leq(&t1));
    assert!(met.leq(&t2));
    assert!(t1.leq(&joined));
    assert!(t2.leq(&joined));

    // GuardedMaskTree handles open-collection exclusions for non-group lattices!
    let mut g: GuardedMaskTree<MaxU64> = GuardedMaskTree::new();
    let all_except_alice =
        RegionMask::from_path(&p(&[4])).difference(&RegionMask::from_path(&FieldPath::new(vec![
            PathStep::key(4, MapKey::String("alice".into())),
        ])));
    g.insert_region(all_except_alice, MaxU64(42));
    assert_eq!(
        g.effective_at(&FieldPath::new(vec![PathStep::key(
            4,
            MapKey::String("alice".into())
        )])),
        MaxU64(0)
    );
    assert_eq!(
        g.effective_at(&FieldPath::new(vec![PathStep::key(
            4,
            MapKey::String("bob".into())
        )])),
        MaxU64(42)
    );
}

// ── 0.6.2: HydrationDemand, Regional Hydrate/Dehydrate & Regional Holds ─────

#[test]
fn hydration_demand_delta_hydrates_and_dehydrates_with_zero_redundant_reads() {
    let sha = Sha256Alg::new();

    let sub_a = msg(vec![(1, FieldValue::Scalar(Scalar::Int64(111)))]);
    let sub_b = msg(vec![(1, FieldValue::Scalar(Scalar::Int64(222)))]);
    let sub_c = msg(vec![(1, FieldValue::Scalar(Scalar::Int64(333)))]);
    let root_hot = msg(vec![(1, hot(sub_a)), (2, hot(sub_b)), (3, hot(sub_c))]);

    let base_store = MemStore::new();
    let root_hash = root_hot.dehydrate(&base_store).expect("dehydrate all");
    let counting = CountingBlockStore::new(base_store);

    // Start cold: dehydrate all 3 children into ColdRefs on root.
    let cold_root = dehydrate_region(&root_hot, &RegionMask::all(), &sha).expect("cold root");
    assert_eq!(cold_root.root_hash(&sha).unwrap(), root_hash);

    let mut demand = HydrationDemand::new();
    let r_ab = RegionMask::from_path(&p(&[1])).union(&RegionMask::from_path(&p(&[2])));
    let r_bc = RegionMask::from_path(&p(&[2])).union(&RegionMask::from_path(&p(&[3])));

    // Consumer 1 requests {1, 2} -> fetches {1, 2}, never touches {3}!
    let fetch1 = demand.register(&r_ab);
    assert_eq!(fetch1, r_ab);
    let hot1 = hydrate_region(&cold_root, &fetch1, &counting).expect("hydrate 1");
    assert_eq!(
        counting.counters().gets,
        2,
        "must fetch strictly fields 1 and 2"
    );

    // Consumer 2 requests {2, 3} -> to_fetch is strictly {3} (field 2 already hot)!
    let fetch2 = demand.register(&r_bc);
    assert_eq!(fetch2, RegionMask::from_path(&p(&[3])));
    let hot2 = hydrate_region(&hot1, &fetch2, &counting).expect("hydrate 2");
    assert_eq!(
        counting.counters().gets,
        3,
        "field 2 must NOT be re-read; total reads = 3"
    );

    // Consumer 1 releases {1, 2} -> only {1} drops to demand 0; {2} stays hot for Consumer 2!
    let drop1 = demand.release(&r_ab);
    assert_eq!(drop1, RegionMask::from_path(&p(&[1])));
    assert_eq!(demand.count_at(&p(&[1])), 0);
    assert_eq!(demand.count_at(&p(&[2])), 1);
    assert_eq!(demand.count_at(&p(&[3])), 1);

    let partial = dehydrate_region(&hot2, &drop1, &sha).expect("dehydrate 1");
    assert!(matches!(
        partial.root().get_field(1),
        Some(FieldValue::Message(NodeRef::Cold(_)))
    ));
    assert!(matches!(
        partial.root().get_field(2),
        Some(FieldValue::Message(NodeRef::Hot(_)))
    ));
    assert!(matches!(
        partial.root().get_field(3),
        Some(FieldValue::Message(NodeRef::Hot(_)))
    ));

    // Consumer 2 releases {2, 3} -> {2, 3} both drop to 0!
    let drop2 = demand.release(&r_bc);
    assert_eq!(drop2, r_bc);
    assert!(demand.is_empty());
}

#[test]
fn regional_hold_closure_projection_pins_only_held_region_during_gc() {
    let sha = Sha256Alg::new();
    let keep_sub = msg(vec![(1, FieldValue::String(Arc::from("clinical-codes")))]);
    let drop_sub = msg(vec![(1, FieldValue::String(Arc::from("unheld-pii")))]);
    let root_arc = msg(vec![(1, hot(keep_sub.clone())), (2, hot(drop_sub.clone()))]);

    let keep_hash = keep_sub.root_hash(&sha).unwrap();
    let drop_hash = drop_sub.root_hash(&sha).unwrap();

    let provider = MemProvider::new();
    let s0 = provider.snapshot().unwrap();
    let mut tx = provider.begin_write().unwrap();
    let root_hash = dehydrate_into_tx(&root_arc, &sha, &s0, &mut tx).unwrap();
    drop(s0);
    tx.publish_manifest(
        "head",
        &PublishedManifest::new(1, "v1", vec![root_hash], b"cut1".as_slice()),
    )
    .unwrap();
    tx.commit(SyncMode::Synced).unwrap();

    // Project regional Hold over ONLY field 1 (excluding field 2).
    let snap = provider.snapshot().unwrap();
    let region = RegionMask::from_path(&p(&[1]));
    let proj = project_regional_hold(root_hash, &region, &snap).unwrap();
    assert!(proj.spine_hashes.contains(&root_hash));
    assert!(proj.held_subtree_roots.contains(&keep_hash));
    assert!(proj.all_hashes.contains(&root_hash));
    assert!(proj.all_hashes.contains(&keep_hash));
    assert!(
        !proj.all_hashes.contains(&drop_hash),
        "excluded sibling subtree must NOT be pinned by regional Hold"
    );
    drop(snap);

    // Drop the full manifest and run GC retaining ONLY the GC-safe held subtree roots!
    let mut tx2 = provider.begin_write().unwrap();
    tx2.delete_manifest("head").unwrap();
    tx2.commit(SyncMode::Synced).unwrap();

    let report = provider
        .reclaim_unreachable(ReclaimOptions {
            extra_retained_roots: proj.held_subtree_roots.iter().copied().collect(),
            sync: Some(SyncMode::Synced),
        })
        .unwrap();
    assert!(report.blocks_reclaimed >= 1);

    let after = provider.snapshot().unwrap();
    assert!(after.contains(&keep_hash).unwrap());
    assert!(
        !after.contains(&drop_hash).unwrap(),
        "unheld sibling must be reclaimed while regional Hold stays intact"
    );
}

// ── 0.6.2: Three-Level Disclosure & Exposure Accounting ─────────────────────

#[test]
fn three_level_exposure_caps_combination_suppression_novelty_and_cross_cut_diff() {
    let sha = Sha256Alg::new();

    // Level 1: Path exposure cap & quasi-identifier combination suppression.
    let mut tracker = ExposureTracker::new();
    let postcode = p(&[1]);
    let dob = p(&[2]);
    let rare_dx = p(&[3]);

    tracker.record_paths_release("research_plane", std::slice::from_ref(&postcode), 1, 10);
    tracker.record_paths_release("research_plane", &[postcode.clone(), dob.clone()], 2, 15);
    let stats = tracker.stats_at("research_plane", &postcode);
    assert_eq!(stats.release_count, 2);
    assert_eq!(stats.first_disclosed_epoch, Some(1));
    assert_eq!(stats.last_disclosed_epoch, Some(2));
    assert_eq!(stats.cumulative_cost, 25);

    // Cap check: postcode already reached cap=2, dob has not.
    let cand_both = RegionMask::from_path(&postcode).union(&RegionMask::from_path(&dob));
    assert_eq!(
        tracker.region_at_or_above_cap("research_plane", &cand_both, 2),
        RegionMask::from_path(&postcode)
    );

    // Combination suppression: releasing rare_dx would complete {postcode, dob, rare_dx}!
    let combo = vec![postcode.clone(), dob.clone(), rare_dx.clone()];
    assert!(tracker.would_complete_combination(
        "research_plane",
        &RegionMask::from_path(&rare_dx),
        &combo
    ));
    assert!(!tracker.would_complete_combination(
        "research_plane",
        &RegionMask::from_path(&p(&[4])),
        &combo
    ));

    // Level 2: Value-digest novelty pruning.
    let dx_v1 = msg(vec![(1, FieldValue::String(Arc::from("J45")))]);
    let meds_v1 = msg(vec![(1, FieldValue::String(Arc::from("albuterol")))]);
    let patient_v1 = msg(vec![(1, hot(dx_v1.clone())), (2, hot(meds_v1.clone()))]);

    let first_req = RegionMask::from_path(&p(&[1])).union(&RegionMask::from_path(&p(&[2])));
    let mut seen: BTreeSet<_> = BTreeSet::new();
    let rep1 = novel_region_for_value(&patient_v1, &first_req, &seen, &sha).unwrap();
    assert_eq!(rep1.novel_region, first_req);
    assert_eq!(rep1.pruned_unchanged_subtrees, 0);
    seen.extend(rep1.novel_digests);

    // Update ONLY meds (field 2); diagnoses (field 1) hash is unchanged -> pruned!
    let meds_v2 = msg(vec![(1, FieldValue::String(Arc::from("budesonide")))]);
    let patient_v2 = msg(vec![(1, hot(dx_v1)), (2, hot(meds_v2))]);
    let rep2 = novel_region_for_value(&patient_v2, &first_req, &seen, &sha).unwrap();
    assert_eq!(rep2.novel_region, RegionMask::from_path(&p(&[2])));
    assert_eq!(rep2.pruned_unchanged_subtrees, 1);

    // Level 3: Cross-cut version differencing (OpenSAFELY single-patient cohort delta).
    let mut cohort1_map = BTreeMap::new();
    for id in 0u64..10 {
        cohort1_map.insert(
            MapKey::Uint(id),
            hot(msg(vec![(1, FieldValue::Scalar(Scalar::Int64(id as i64)))])),
        );
    }
    let mut cohort2_map = cohort1_map.clone();
    // Single patient (#7) updated between Cut1 and Cut2!
    cohort2_map.insert(
        MapKey::Uint(7),
        hot(msg(vec![(1, FieldValue::Scalar(Scalar::Int64(999)))])),
    );
    let cut1 = msg(vec![(1, FieldValue::Map(Arc::new(cohort1_map)))]);
    let cut2 = msg(vec![(1, FieldValue::Map(Arc::new(cohort2_map)))]);

    let diff_mask = diff_region_between_cuts(&cut1, &cut2, &sha).unwrap();
    assert!(diff_mask.contains(&FieldPath::new(vec![
        PathStep::key(1, MapKey::Uint(7)),
        PathStep::field(1),
    ])));
    assert!(!diff_mask.contains(&FieldPath::new(vec![
        PathStep::key(1, MapKey::Uint(6)),
        PathStep::field(1),
    ])));

    // Query over whole cohort sees delta of size 1 (< min_cohort_delta=5) -> differencing_risk!
    let risk_rep =
        check_cross_cut_differencing(&cut1, &cut2, &RegionMask::from_path(&p(&[1])), 5, &sha)
            .unwrap();
    assert!(risk_rep.differencing_risk);
    assert_eq!(risk_rep.exposed_delta_paths.len(), 1);

    // Query excluding patient #7 sees empty delta -> zero differencing risk!
    let safe_mask =
        RegionMask::from_path(&p(&[1])).difference(&RegionMask::from_path(&FieldPath::new(vec![
            PathStep::key(1, MapKey::Uint(7)),
        ])));
    let safe_rep = check_cross_cut_differencing(&cut1, &cut2, &safe_mask, 5, &sha).unwrap();
    assert!(!safe_rep.differencing_risk);
    assert!(safe_rep.exposed_delta_region.is_empty());
}

#[test]
fn hybrid_has_path_overlap_and_merkle_map_o_k_log_n_partial_hydration() {
    // 1. Hybrid overlap detector across all 3 tiers: u128 shallow, small-Diff stack, large MaskTree.
    let shallow_ok = vec![p(&[1]), p(&[64]), p(&[128])];
    assert!(!has_path_overlap(&shallow_ok));
    let shallow_dup = vec![p(&[1]), p(&[64]), p(&[64])];
    assert!(has_path_overlap(&shallow_dup));

    // Small Diff with list-shift range [5..∞) colliding with index 7.
    let r5 = protoarc_rule::IndexRange {
        start: Some(5),
        end: None,
        inclusive: false,
    };
    let small_conflict = vec![
        FieldPath::new(vec![PathStep::index(2, 7)]),
        FieldPath::new(vec![PathStep::range(2, r5)]),
    ];
    assert!(has_path_overlap(&small_conflict));

    // Large Diff (E = 100 > 48 threshold) disjoint vs. conflicting.
    let mut large: Vec<FieldPath> = (0u64..100)
        .map(|i| FieldPath::new(vec![PathStep::key(1, MapKey::Uint(i))]))
        .collect();
    assert!(!has_path_overlap(&large));
    large.push(FieldPath::new(vec![
        PathStep::key(1, MapKey::Uint(42)),
        PathStep::field(3),
    ]));
    assert!(has_path_overlap(&large));

    // 2. Radix16V1 MerkleMap O(k log_16 N) partial hydration + regional Hold over 128 pages.
    let mut pages = BTreeMap::new();
    for i in 0u64..128 {
        let pm = ProtoNode::new(
            RedactionMode::None,
            BTreeMap::from([(1, FieldValue::Scalar(Scalar::Uint64(i)))]),
            Vec::new(),
        );
        pages.insert(
            MapKey::Uint(i),
            FieldValue::Message(NodeRef::Hot(Arc::new(pm))),
        );
    }
    let hot_raw = ProtoArc::from_node(Arc::new(ProtoNode::new(
        RedactionMode::None,
        BTreeMap::from([(1, FieldValue::Map(Arc::new(pages)))]),
        Vec::new(),
    )));
    let scheme = MapScheme::Radix16V1 {
        threshold: MAP_COLLECTION_THRESHOLD,
    };
    let hot_mm = hot_raw.with_map_scheme(scheme).unwrap();
    let store = MemStore::new();
    let root_hash = hot_mm.dehydrate(&store).unwrap();
    let counting = CountingBlockStore::new(store);
    let v2_opts = DecodeOptions::default().with_map_scheme(scheme);
    let cold =
        ProtoArc::from_cold_with(root_hash, &counting, &v2_opts, RedactionMode::None).unwrap();

    let reg = RegionMask::from_path(&FieldPath::new(vec![PathStep::key(1, MapKey::Uint(77))]));
    let before = counting.counters().gets;
    let hydrated = hydrate_region(&cold, &reg, &counting).unwrap();
    let reads = counting.counters().gets - before;
    assert!(
        reads <= 8,
        "Radix16V1 1-key hydration must read O(log_16 N) blocks, got {reads}"
    );
    if let Some(FieldValue::MerkleMap(mm)) = hydrated.root().get_field(1) {
        assert!(matches!(
            mm.get(&MapKey::Uint(77)),
            Some(FieldValue::Message(NodeRef::Hot(_)))
        ));
    } else {
        panic!("expected Radix16V1 MerkleMap");
    }

    let hold = project_regional_hold(root_hash, &reg, &counting).unwrap();
    assert_eq!(
        hold.held_subtree_roots.len(),
        1,
        "regional Hold must pin the exact 1 held page subtree root"
    );
    assert!(
        (4..=10).contains(&hold.all_hashes.len()),
        "regional Hold on 1 of 128 Radix16V1 pages should pin O(log_16 N) blocks (4..=10), got {}",
        hold.all_hashes.len()
    );
}

#[test]
fn hash_demand_dynamic_algorithms_materialize_and_evict_per_region() {
    let sub_a = msg(vec![(1, FieldValue::Scalar(Scalar::Uint64(10)))]);
    let sub_b = msg(vec![(1, FieldValue::Scalar(Scalar::Uint64(20)))]);
    let sub_c = msg(vec![(1, FieldValue::Scalar(Scalar::Uint64(30)))]);
    let arc = msg(vec![(1, hot(sub_a)), (2, hot(sub_b)), (3, hot(sub_c))]);

    let reg_ab = RegionMask::from_path(&p(&[1])).union(&RegionMask::from_path(&p(&[2])));
    let reg_b = RegionMask::from_path(&p(&[2]));
    let reg_c = RegionMask::from_path(&p(&[3]));

    let mut hd = HashDemand::new();
    assert!(hd.is_empty());

    // Consumer 1 wants BLAKE3 over {1, 2}; Consumer 2 wants Keccak-256 over {2}.
    let delta_b3 = hd.register(&reg_ab, AlgorithmId::BLAKE3);
    assert_eq!(delta_b3, reg_ab);
    let delta_k = hd.register(&reg_b, AlgorithmId::KECCAK256);
    assert_eq!(delta_k, reg_b);
    assert_eq!(
        hd.active_algs_at(&p(&[1])),
        BTreeSet::from([AlgorithmId::BLAKE3])
    );
    assert_eq!(
        hd.active_algs_at(&p(&[2])),
        BTreeSet::from([AlgorithmId::BLAKE3, AlgorithmId::KECCAK256])
    );
    assert!(hd.active_algs_at(&p(&[3])).is_empty());

    // Materialize strictly the demanded delta regions.
    assert_eq!(
        materialize_alg_region(&arc, &delta_b3, &Blake3Alg::new()).unwrap(),
        2
    );
    assert_eq!(
        materialize_alg_region(&arc, &delta_k, &Keccak256Alg::new()).unwrap(),
        1
    );

    // Verify per-region cached algorithms: field 1 has only BLAKE3, field 2 has BLAKE3+Keccak,
    // field 3 has ZERO cached hashes (untouched!).
    let node_of = |a: &ProtoArc, f: u32| -> Arc<ProtoNode> {
        match a.root().get_field(f) {
            Some(FieldValue::Message(NodeRef::Hot(n))) => Arc::clone(n),
            _ => panic!("missing hot child {f}"),
        }
    };
    assert_eq!(
        node_of(&arc, 1).cached_algorithms(),
        vec![AlgorithmId::BLAKE3]
    );
    assert_eq!(
        node_of(&arc, 2).cached_algorithms(),
        vec![AlgorithmId::BLAKE3, AlgorithmId::KECCAK256]
    );
    assert!(node_of(&arc, 3).cached_algorithms().is_empty());

    // Consumer 3 attaches overlapping BLAKE3 over {2} -> zero new materialization needed.
    assert!(hd.register(&reg_b, AlgorithmId::BLAKE3).is_empty());

    // Consumer 1 releases BLAKE3 over {1, 2} -> ONLY {1} drops to 0; {2} stays live for Consumer 3!
    let evict_b3 = hd.release(&reg_ab, AlgorithmId::BLAKE3);
    assert_eq!(evict_b3, RegionMask::from_path(&p(&[1])));
    let arc = evict_alg_region(&arc, &evict_b3, AlgorithmId::BLAKE3);
    assert!(node_of(&arc, 1).cached_algorithms().is_empty());
    assert_eq!(
        node_of(&arc, 2).cached_algorithms(),
        vec![AlgorithmId::BLAKE3, AlgorithmId::KECCAK256]
    );

    // Consumer 4 demands SHA-256 on {3}, then releases & evicts SHA-256 cleanly too!
    let delta_sha = hd.register(&reg_c, AlgorithmId::SHA256);
    assert_eq!(
        materialize_alg_region(&arc, &delta_sha, &Sha256Alg::new()).unwrap(),
        1
    );
    assert_eq!(
        node_of(&arc, 3).cached_algorithms(),
        vec![AlgorithmId::SHA256]
    );
    let evict_sha = hd.release(&reg_c, AlgorithmId::SHA256);
    let arc = evict_alg_region(&arc, &evict_sha, AlgorithmId::SHA256);
    assert!(node_of(&arc, 3).cached_algorithms().is_empty());

    // Any CommittedMaskTree itself commits cleanly under any HasherAlg (e.g., BLAKE3 & Keccak-256).
    let meta = CommittedMaskTreeMeta {
        target_schema: "test.Patient".into(),
        ..Default::default()
    };
    let h_b3 = reg_ab.root_hash(&meta, &Blake3Alg::new()).unwrap();
    let h_k = reg_ab.root_hash(&meta, &Keccak256Alg::new()).unwrap();
    assert_eq!(h_b3.algorithm_id(), AlgorithmId::BLAKE3);
    assert_eq!(h_k.algorithm_id(), AlgorithmId::KECCAK256);
    assert_ne!(h_b3.as_bytes(), h_k.as_bytes());

    // Algorithm-generic hydrate_region_with + project_regional_hold_with using Blake3Alg.
    let b3 = Blake3Alg::new();
    let store = MemStore::new();
    let roots_b3 = arc.dehydrate_with(&[&b3], &store).unwrap();
    let root_b3 = roots_b3[&AlgorithmId::BLAKE3];
    let cold_b3 = ProtoArc::from_cold_with_alg(
        root_b3,
        &b3,
        &store,
        &DecodeOptions::untrusted(),
        RedactionMode::PlainHash,
    )
    .unwrap();
    let hyd_b3 = hydrate_region_with(&cold_b3, &reg_b, &store, &b3).unwrap();
    assert!(matches!(
        hyd_b3.root().get_field(2),
        Some(FieldValue::Message(NodeRef::Hot(_)))
    ));
    let hold_b3 = project_regional_hold_with(root_b3, &reg_b, &store, &b3).unwrap();
    assert_eq!(hold_b3.held_subtree_roots.len(), 1);
}

#[test]
fn bulk_index_partition_matches_pointwise_union_and_difference() {
    let parent = p(&[]);
    let field = 3;
    let range = MaskIndexRange::half_open;
    for a in 0..6 {
        for b in 0..6 {
            for c in 0..6 {
                let input = [range(a, b), range(c, c + 1), range(b, 5), range(c, c + 1)];
                let mask = RegionMask::from_index_ranges(&parent, field, input);
                let naive = input.into_iter().fold(RegionMask::empty(), |acc, r| {
                    acc.union(&RegionMask::from_index_range(&parent, field, r))
                });
                let (runs, gaps) = mask.index_partition(field).unwrap();
                let prefix = RegionMask::from_index_range(
                    &parent,
                    field,
                    range(0, runs.last().unwrap().end.unwrap()),
                );
                let missing = prefix.difference(&naive);
                for i in 0..7 {
                    let path = FieldPath::new(vec![PathStep::index(field, i)]);
                    assert_eq!(mask.contains(&path), naive.contains(&path));
                    assert_eq!(
                        runs.iter().any(|r| r.contains(i)),
                        input.iter().any(|r| r.contains(i))
                    );
                    assert_eq!(gaps.iter().any(|r| r.contains(i)), missing.contains(&path));
                }
            }
        }
    }
    let max = usize::MAX;
    let tail = MaskIndexRange::from(max);
    let all = RegionMask::from_index_ranges(&parent, field, [tail, range(0, max)]);
    assert_eq!(
        all.index_partition(field),
        Some((vec![MaskIndexRange::from(0)], vec![]))
    );
    assert_eq!(
        RegionMask::from_index_range(&parent, field, tail).index_partition(field),
        Some((vec![tail], vec![range(0, max)]))
    );
    assert!(RegionMask::all().index_partition(field).is_none());
    assert!(
        RegionMask::from_path(&p(&[field]))
            .index_partition(field)
            .is_none()
    );
    let bytes = FieldPath::new(vec![
        PathStep::index(field, 2).with_byte_range(protoarc_tree::ByteRange::bounded(1, 2)),
    ]);
    assert!(
        RegionMask::from_path(&bytes)
            .index_partition(field)
            .is_none()
    );
    let partial = FieldPath::new(vec![PathStep::index(field, 2), PathStep::field(1)]);
    assert!(
        RegionMask::from_path(&partial)
            .index_partition(field)
            .is_none()
    );
}

#[test]
fn region_mask_from_paths_and_hydration_batch_parity() {
    let paths: Vec<FieldPath> = (0..64)
        .map(|i| FieldPath::new(vec![PathStep::key(3, MapKey::String(format!("r{i:04}")))]))
        .collect();
    let batch = RegionMask::from_paths(&paths);
    let mut folded = RegionMask::empty();
    for path in &paths {
        folded = folded.union(&RegionMask::from_path(path));
    }
    assert_eq!(batch, folded);

    let m = protoarc_tree::Mask {
        select: paths[0..32].to_vec(),
        drop: paths[8..16].to_vec(),
    };
    let from_m = RegionMask::from_mask(&m);
    let mut naive_m = RegionMask::empty();
    for path in &m.select {
        naive_m = naive_m.union(&RegionMask::from_path(path));
    }
    for path in &m.drop {
        naive_m = naive_m.difference(&RegionMask::from_path(path));
    }
    assert_eq!(from_m, naive_m);

    // HydrationDemand batch path & weighted region deltas match individual register/release calls.
    let mut hd_batch = protoarc_tree::HydrationDemand::new();
    let mut hd_ref = protoarc_tree::HydrationDemand::new();
    hd_batch.apply_region_delta(&RegionMask::all(), 1);
    let _ = hd_ref.register(&RegionMask::all());

    hd_batch.apply_path_deltas([(&paths[0], 3), (&paths[5], 1), (&paths[9], 2)]);
    for _ in 0..3 {
        let _ = hd_ref.register(&RegionMask::from_path(&paths[0]));
    }
    let _ = hd_ref.register(&RegionMask::from_path(&paths[5]));
    for _ in 0..2 {
        let _ = hd_ref.register(&RegionMask::from_path(&paths[9]));
    }

    hd_batch.apply_region_delta(&RegionMask::all(), -1);
    let _ = hd_ref.release(&RegionMask::all());

    hd_batch.apply_path_deltas([(&paths[0], -2), (&paths[5], -1)]);
    for _ in 0..2 {
        let _ = hd_ref.release(&RegionMask::from_path(&paths[0]));
    }
    let _ = hd_ref.release(&RegionMask::from_path(&paths[5]));

    assert_eq!(hd_batch.active_region(), hd_ref.active_region());
    for path in &paths[0..16] {
        assert_eq!(hd_batch.count_at(path), hd_ref.count_at(path));
    }
    assert_eq!(hd_batch.count_at(&paths[0]), 1);
    assert_eq!(hd_batch.count_at(&paths[5]), 0);
    assert_eq!(hd_batch.count_at(&paths[9]), 2);
}
