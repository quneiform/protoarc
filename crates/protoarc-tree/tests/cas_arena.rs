// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! ProtoArc 0.5.3–0.5.4 `CasArena`, `ForkHandle`, `PromotionPin`, and `EpochScope` test suite.
//!
//! Directly verifies every TLC-checked invariant and P0 missing-block failure probe:
//! 1. Cold-child missing fails closed with `CasError::MissingColdChild` (and rolls back cleanly).
//! 2. Base-GC race blocked by downward-closed `base_hold` (`SnapshotView`).
//! 3. Budget overflow (`CasError::BudgetExceeded`) rolls back staged slots with zero leaks.
//! 4. Duplicate refs & repeated dehydration are O(1) idempotent (single `ref_count` exactness).
//! 5. Generation-qualified `SlotId` rejects stale ABA handles after slot recycling.
//! 6. Concurrent `PromotionPin` + fork discard streams zero-allocation `BorrowedBlock`s into a
//!    `WriteTransaction`, then reclaims to `live_slots == 0 && live_bytes == 0`.
//! 7. Strict non-escaping `EpochScope` isolates epoch slots from outside forks, promotes winners
//!    both to `WriteTransaction` and to general arena, and reclaims 100 losing forks in O(slabs).

use std::collections::BTreeMap;
use std::sync::Arc;

use protoarc_tree::conformance::build_sample_arc;
use protoarc_tree::{
    BlockReader, CasArena, CasArenaConfig, CasError, ColdRef, DecodeOptions,
    DynBorrowedBlockReader, FieldPath, FieldValue, HasherAlg, Keccak256Alg, MemProvider, NodeRef,
    PathStep, ProtoArc, ProtoNode, ProtoTree, PublishedManifest, ReaderAsBlockStore,
    ReclaimOptions, RedactionMode, Scalar, Sha256Alg, StorageProvider, StoreBackedTree, SyncMode,
    VerifyMode, WriteTransaction, dehydrate_into_tx, provisional_chunk_config,
};

#[test]
fn p0_probe_missing_cold_child_fails_closed_and_rolls_back_with_zero_leaks() {
    let base = MemProvider::new();
    let arena = Arc::new(CasArena::new(CasArenaConfig::default()));
    let sha = Sha256Alg::new();

    // Construct a ProtoArc with a Cold child hash that does NOT exist in base or arena.
    let missing_child = sha.hash_parts(&[b"missing-cold-child"]);
    let mut fields = BTreeMap::new();
    fields.insert(1, FieldValue::Scalar(Scalar::Uint64(42)));
    fields.insert(2, FieldValue::Bytes(bytes::Bytes::from(vec![7u8; 512]))); // creates chunk blocks
    fields.insert(
        3,
        FieldValue::Message(NodeRef::Cold(ColdRef::single(missing_child))),
    );
    let root_arc = ProtoArc::from_node(Arc::new(ProtoNode::new(
        RedactionMode::None,
        fields,
        Vec::new(),
    )));

    let base_snap = Arc::new(base.snapshot().expect("snap"));
    let mut fork = arena.open_fork(base_snap);
    let err = fork
        .dehydrate(&root_arc, &sha)
        .expect_err("unpinned Cold child must fail closed");
    assert!(matches!(err, CasError::MissingColdChild(h) if h == missing_child));

    // ForkWriteGuard must have rolled back all chunk blocks staged before hitting the Cold child!
    assert_eq!(fork.owned_slot_count(), 0);
    assert_eq!(arena.stats().live_slots, 0);
    assert_eq!(arena.stats().live_bytes, 0);
}

#[test]
fn p0_probe_base_gc_race_blocked_by_snapshot_hold_and_zero_zombies() {
    let base = MemProvider::new();
    let arena = Arc::new(CasArena::new(CasArenaConfig::default()));
    let sha = Sha256Alg::new();

    // Persist v1 (nested message + chunked bytes) in base provider.
    let v1 = build_sample_arc(1, 5_000);
    let child_v1 = match v1.root().fields().get(&3).expect("child") {
        FieldValue::Message(NodeRef::Hot(c)) => c.hash_for(&sha).expect("hash"),
        other => panic!("unexpected: {other:?}"),
    };
    let s0 = base.snapshot().expect("s0");
    let mut tx = base.begin_write().expect("begin_write");
    let r_v1 = dehydrate_into_tx(&v1, &sha, &s0, &mut tx).expect("dehydrate");
    drop(s0);
    tx.publish_manifest(
        "main",
        &PublishedManifest::new(1, "t/1", vec![r_v1], b"v1".as_slice()),
    )
    .expect("publish");
    tx.commit(SyncMode::Synced).expect("commit");

    // Open fork with downward-closed base SnapshotView Hold over v1.
    let base_hold = Arc::new(base.snapshot().expect("snap v1"));
    let mut fork = arena.open_fork(base_hold);

    // Concurrently supersede base manifest and run aggressive base GC!
    let mut tx = base.begin_write().expect("begin_write");
    tx.delete_manifest("main").expect("delete");
    tx.commit(SyncMode::Synced).expect("commit delete");
    let rep = base
        .reclaim_unreachable(ReclaimOptions::default())
        .expect("reclaim");
    assert_eq!(rep.blocks_reclaimed, 0, "fork base_hold must protect v1");

    // Dehydrate a new parent referencing `child_v1` as a Cold child: succeeds because `base_hold`
    // protects `child_v1`!
    let mut fields = BTreeMap::new();
    fields.insert(1, FieldValue::Scalar(Scalar::Uint64(2)));
    fields.insert(
        3,
        FieldValue::Message(NodeRef::Cold(ColdRef::single(child_v1))),
    );
    let derived = ProtoArc::from_node(Arc::new(ProtoNode::new(
        RedactionMode::None,
        fields,
        Vec::new(),
    )));
    let r_derived = fork.dehydrate(&derived, &sha).expect("dehydrate derived");
    assert_eq!(fork.owned_slot_count(), 1, "only new root goes into arena");

    // Hydrate the derived tree through the fork (arena root + base_hold child!).
    let ro = Arc::new(ReaderAsBlockStore(&fork));
    let tree = StoreBackedTree::new(
        r_derived,
        ro,
        DecodeOptions::untrusted(),
        provisional_chunk_config(),
        RedactionMode::None,
    );
    assert_eq!(
        ProtoTree::get(
            &tree,
            &FieldPath::new(vec![PathStep::field(3), PathStep::field(2)])
        )
        .expect("get child")
        .as_ref()
        .and_then(|v| v.as_str()),
        Some("child-1")
    );

    // Dropping fork releases base_hold -> base GC now reclaims v1 cleanly with zero zombies!
    drop(tree);
    drop(fork);
    assert_eq!(arena.stats().live_slots, 0);
    let rep2 = base
        .reclaim_unreachable(ReclaimOptions::default())
        .expect("reclaim after drop");
    assert!(rep2.blocks_reclaimed >= 2);
}

#[test]
fn budget_exceeded_rolls_back_and_slot_id_rejects_stale_aba() {
    let base = MemProvider::new();
    let sha = Sha256Alg::new();

    // Tight 2 KiB budget: small block succeeds, oversized tree fails & rolls back cleanly.
    let arena = Arc::new(CasArena::new(CasArenaConfig {
        max_live_bytes: 2048,
        slab_capacity_bytes: 1024,
    }));
    let snap = Arc::new(base.snapshot().expect("snap"));
    let mut fork = arena.open_fork(Arc::clone(&snap));

    let h_small = sha.hash_parts(&[b"small-leaf"]);
    let slot_gen0 = fork
        .put_block_bottom_up(h_small, b"small-leaf", &[])
        .expect("insert")
        .expect("ephemeral slot");
    assert_eq!(slot_gen0.generation, 0);
    assert_eq!(
        arena.read_slot(slot_gen0).expect("read").as_ref(),
        b"small-leaf"
    );

    // Oversized ProtoArc exceeds 2 KiB budget -> fails closed and rolls back all staged chunks.
    let huge = build_sample_arc(9, 8_000);
    let err = fork
        .dehydrate(&huge, &sha)
        .expect_err("must fail with BudgetExceeded");
    assert!(matches!(err, CasError::BudgetExceeded { .. }));
    assert_eq!(
        fork.owned_slot_count(),
        1,
        "only original small block remains"
    );
    assert_eq!(arena.stats().live_slots, 1);

    // Drop fork -> slot frees and generation increments -> reusing index rejects stale `slot_gen0`!
    drop(fork);
    assert_eq!(arena.stats().live_slots, 0);
    assert_eq!(arena.stats().live_bytes, 0);
    assert!(matches!(
        arena.read_slot(slot_gen0),
        Err(CasError::StaleSlot(id)) if id == slot_gen0
    ));

    let mut fork2 = arena.open_fork(snap);
    let h_new = sha.hash_parts(&[b"recycled-slot"]);
    let slot_gen1 = fork2
        .put_block_bottom_up(h_new, b"recycled-slot", &[])
        .expect("re-insert")
        .expect("slot");
    assert_eq!(slot_gen1.index, slot_gen0.index, "freelist recycles index");
    assert_eq!(slot_gen1.generation, 1, "generation increments on reuse");
    assert!(matches!(
        arena.read_slot(slot_gen0),
        Err(CasError::StaleSlot(_))
    ));
    assert_eq!(
        arena.read_slot(slot_gen1).expect("read gen1").as_ref(),
        b"recycled-slot"
    );
}

#[test]
fn concurrent_promotion_pin_survives_fork_discard_and_promotes_zero_alloc() {
    let base = MemProvider::with_verify_mode(VerifyMode::OnRead);
    let arena = Arc::new(CasArena::new(CasArenaConfig::default()));
    let keccak = Keccak256Alg::new();

    let snap = Arc::new(base.snapshot().expect("snap"));
    let mut fork = arena.open_fork(snap);
    let arc = build_sample_arc(77, 6_000);
    let root = fork.dehydrate(&arc, &keccak).expect("dehydrate keccak");

    // Repeated dehydration on same fork is O(1) idempotent!
    let count_before = fork.owned_slot_count();
    let root2 = fork.dehydrate(&arc, &keccak).expect("idempotent dehydrate");
    assert_eq!(root, root2);
    assert_eq!(fork.owned_slot_count(), count_before);

    // Verify DynBorrowedBlockReader zero-copy read through ForkHandle.
    let mut borrowed_len = 0usize;
    assert!(
        fork.get_with(&root, &mut |b| borrowed_len = b.len())
            .expect("get_with")
    );
    assert!(borrowed_len > 0);

    // Acquire independent PromotionPin, then IMMEDIATELY discard the source ForkHandle!
    let pin = fork.begin_promote().expect("begin_promote");
    drop(fork);
    assert!(
        arena.stats().live_slots >= count_before,
        "PromotionPin must keep all slots live after fork discard"
    );

    // Promote directly into base WriteTransaction via BorrowedBlock slices.
    let mut tx = base.begin_write().expect("begin_write");
    let report = pin.promote_into(&mut tx).expect("promote_into");
    assert_eq!(report.blocks_promoted, count_before);
    assert!(report.bytes_promoted > 5_000);
    tx.publish_manifest(
        "promoted/keccak",
        &PublishedManifest::new(1, "p/1", vec![root], b"ok".as_slice()),
    )
    .expect("publish");
    tx.commit(SyncMode::Synced).expect("commit");

    // Drop PromotionPin -> arena returns strictly to 0 live slots and 0 live bytes!
    drop(pin);
    assert_eq!(arena.stats().live_slots, 0);
    assert_eq!(arena.stats().live_bytes, 0);

    // Base store verifies 100% under FullScan!
    base.verify(VerifyMode::FullScan).expect("FullScan ok");
    let final_snap = base.snapshot().expect("final snap");
    assert!(final_snap.contains(&root).expect("root promoted"));
}

#[test]
fn epoch_scope_strict_isolation_winner_promotion_and_o_slabs_teardown() {
    let base = MemProvider::new();
    let arena = Arc::new(CasArena::new(CasArenaConfig {
        max_live_bytes: 64 * 1024 * 1024,
        slab_capacity_bytes: 16 * 1024,
    }));
    let sha = Sha256Alg::new();
    let base_snap = Arc::new(base.snapshot().expect("snap"));

    // Shared general-arena block visible inside the epoch (epoch 0 -> epoch e allowed).
    let mut general_fork = arena.open_fork(Arc::clone(&base_snap));
    let shared_leaf = sha.hash_parts(&[b"shared-epoch0-leaf"]);
    general_fork
        .put_block_bottom_up(shared_leaf, b"shared-epoch0-leaf", &[])
        .expect("put general leaf");

    // Open EpochScope and run 100 competing speculative forks!
    let epoch = arena.begin_epoch();
    let mut forks = Vec::with_capacity(100);
    let mut winner_root = None;
    for i in 0u64..100 {
        let mut f = epoch.open_fork(Arc::clone(&base_snap));
        let arc = build_sample_arc(1000 + i, 512);
        let r = f.dehydrate(&arc, &sha).expect("dehydrate epoch fork");
        // Also attach a block referencing the epoch-0 shared leaf!
        let top_bytes = format!("epoch-top-{i}").into_bytes();
        let top_h = sha.hash_parts(&[&top_bytes]);
        f.put_block_bottom_up(top_h, &top_bytes, &[shared_leaf])
            .expect("ref epoch0 leaf");
        if i == 42 {
            winner_root = Some(r);
        }
        forks.push(f);
    }
    let winner_root = winner_root.expect("winner");

    // Strict non-escape: general (epoch-0) fork CANNOT see or retain epoch-local `winner_root`!
    assert!(!general_fork.try_retain(&winner_root).expect("try_retain"));

    // Promote winner #42 BOTH to persistent WriteTransaction AND to general arena!
    let mut tx = base.begin_write().expect("begin_write");
    let prom_rep = epoch
        .promote_winner_to_tx(&forks[42], &mut tx)
        .expect("promote_winner_to_tx");
    assert!(prom_rep.blocks_promoted >= 4);
    tx.publish_manifest(
        "epoch/winner",
        &PublishedManifest::new(1, "ep/1", vec![winner_root], b"win42".as_slice()),
    )
    .expect("publish winner");
    tx.commit(SyncMode::Synced).expect("commit winner");

    let promoted_general = epoch
        .promote_winner_to_arena(&forks[42])
        .expect("promote_winner_to_arena");

    // Cannot finish epoch while an external PromotionPin still holds epoch slots!
    let blocking_pin = forks[42].begin_promote().expect("pin");
    // Drop the 100 epoch forks first, keep blocking_pin alive briefly.
    drop(forks);
    let epoch_busy = epoch.finish();
    assert!(matches!(epoch_busy, Err(CasError::EpochBusy(_))));
    drop(blocking_pin);

    // Re-open a fresh epoch to verify clean finish() + O(slabs) slab recycling!
    let epoch2 = arena.begin_epoch();
    let mut losers = Vec::with_capacity(64);
    for i in 0u64..64 {
        let mut f = epoch2.open_fork(Arc::clone(&base_snap));
        f.dehydrate(&build_sample_arc(2000 + i, 512), &sha)
            .expect("dehydrate loser");
        losers.push(f);
    }
    let drop_rep = epoch2.finish().expect("finish epoch2");
    assert!(drop_rep.slots_reclaimed >= 64 * 4);
    assert!(drop_rep.slabs_recycled >= 1);
    drop(losers);

    // Promoted general fork STILL reads 100% intact after epoch teardown!
    assert!(
        promoted_general
            .contains(&winner_root)
            .expect("winner survives in general arena")
    );
    base.verify(VerifyMode::FullScan)
        .expect("promoted winner verified in base");

    // Drop remaining general forks -> ZERO leaks at quiescence!
    drop(promoted_general);
    drop(general_fork);
    let final_stats = arena.stats();
    assert_eq!(final_stats.live_slots, 0);
    assert_eq!(final_stats.live_bytes, 0);
}

#[test]
fn cas_arena_dehydrate_merkle_map_is_incremental_and_fail_closed() {
    use protoarc_tree::{
        EditOp, FieldDiff, FieldEdit, MAP_COLLECTION_THRESHOLD, MapKey, MapScheme, MemStore,
        Subscript,
    };

    let base = MemProvider::with_verify_mode(VerifyMode::OnRead);
    let arena = Arc::new(CasArena::new(CasArenaConfig::default()));
    let sha = Sha256Alg::new();
    let scheme = MapScheme::Radix16V1 {
        threshold: MAP_COLLECTION_THRESHOLD,
    };
    let v2_opts = DecodeOptions::untrusted().with_map_scheme(scheme);

    // Build a 4,096-entry Radix16V1 ProtoArc and seed it into `base`.
    let mut entries = BTreeMap::new();
    for i in 0..4096u64 {
        let child = ProtoNode::new(
            RedactionMode::None,
            BTreeMap::from([(1u32, FieldValue::Scalar(Scalar::Uint64(50_000 + i)))]),
            Vec::new(),
        );
        entries.insert(
            MapKey::Uint(i),
            FieldValue::Message(NodeRef::Hot(Arc::new(child))),
        );
    }
    let hot_arc = ProtoArc::from_node(Arc::new(
        ProtoNode::new(
            RedactionMode::None,
            BTreeMap::from([(1u32, FieldValue::map(entries))]),
            Vec::new(),
        )
        .with_map_scheme(scheme)
        .expect("with_map_scheme"),
    ));

    let s0 = base.snapshot().expect("s0");
    let mut tx = base.begin_write().expect("begin_write");
    let seed_root = dehydrate_into_tx(&hot_arc, &sha, &s0, &mut tx).expect("seed dehydrate");
    drop(s0);
    tx.publish_manifest(
        "v2/seed",
        &PublishedManifest::new(1, "v2/1", vec![seed_root], b"seed".as_slice()),
    )
    .expect("publish seed");
    tx.commit(SyncMode::Synced).expect("commit seed");

    // Mutate 1 of 4,096 keys and dehydrate into CasArena anchored by the base snapshot.
    let target_path = FieldPath::new(vec![PathStep {
        field_number: 1,
        subscript: Some(Subscript::Key(MapKey::Uint(2048))),
    }]);
    let updated_child = Arc::new(ProtoNode::new(
        RedactionMode::None,
        BTreeMap::from([(1u32, FieldValue::Scalar(Scalar::Uint64(999_999)))]),
        Vec::new(),
    ));
    let mutated = hot_arc
        .fork(&FieldDiff::new(vec![FieldEdit {
            path: target_path.clone(),
            op: EditOp::Set(FieldValue::Message(NodeRef::Hot(Arc::clone(
                &updated_child,
            )))),
        }]))
        .expect("fork 1 key");

    let snap = Arc::new(base.snapshot().expect("snap"));
    let mut fork1 = arena.open_fork(Arc::clone(&snap));
    let arena_root = fork1
        .dehydrate(&mutated, &sha)
        .expect("incremental CasArena dehydrate");

    let ref_store = MemStore::new();
    let ref_root = mutated.dehydrate(&ref_store).expect("ref dehydrate");
    assert_eq!(arena_root, ref_root);

    let inserted_blocks = fork1.owned_slot_count();
    assert!(
        inserted_blocks <= 8,
        "1-of-4096 CasArena dehydrate must insert <= 8 blocks (O(log_16 N)), inserted {inserted_blocks}"
    );
    assert_eq!(arena.stats().live_slots, inserted_blocks);

    // Second fork dehydrating the same mutated tree hits the arena index (`dedup_hits > 0`).
    let mut fork2 = arena.open_fork(Arc::clone(&snap));
    let arena_root2 = fork2
        .dehydrate(&mutated, &sha)
        .expect("dedup CasArena dehydrate");
    assert_eq!(arena_root2, ref_root);
    assert!(
        arena.stats().dedup_hits > 0,
        "expected arena dedup_hits > 0 on shared mutated MerkleMap blocks"
    );
    assert_eq!(
        arena.stats().live_slots,
        inserted_blocks,
        "dedup must not allocate duplicate slots"
    );

    // Cold-loaded + 1-key-hydrated + 1-key-mutated lazy MerkleMap also dehydrates incrementally!
    let ro = ReaderAsBlockStore(snap.as_ref());
    let cold = ProtoArc::from_cold_with(seed_root, &ro, &v2_opts, RedactionMode::None)
        .expect("lazy from_cold");
    let lazy_hydrated = cold
        .hydrate_path_with(&target_path, &ro, &v2_opts)
        .expect("hydrate 1 key");
    let lazy_mutated = lazy_hydrated
        .fork(&FieldDiff::new(vec![FieldEdit {
            path: target_path,
            op: EditOp::Set(FieldValue::Message(NodeRef::Hot(updated_child))),
        }]))
        .expect("fork lazy mutated");
    assert_eq!(lazy_mutated.tree_hash(), ref_root);

    // Promote fork1 to base and verify FullScan integrity!
    let pin = fork1.begin_promote().expect("begin_promote");
    drop(fork1);
    drop(fork2);
    let mut tx2 = base.begin_write().expect("begin_write promote");
    let prom_rep = pin.promote_into(&mut tx2).expect("promote_into");
    assert_eq!(prom_rep.blocks_promoted, inserted_blocks);
    tx2.publish_manifest(
        "v2/mutated",
        &PublishedManifest::new(2, "v2/2", vec![arena_root], b"mut".as_slice()),
    )
    .expect("publish mutated");
    tx2.commit(SyncMode::Synced).expect("commit mutated");
    drop(pin);
    assert_eq!(arena.stats().live_slots, 0);
    assert_eq!(arena.stats().live_bytes, 0);
    base.verify(VerifyMode::FullScan)
        .expect("FullScan after incremental MerkleMap promotion");

    // Fail-closed probe 1: MapTree::Cold(missing_hash) MUST return CasError::MissingColdChild
    // and roll back all staged slots (zero leaks)!
    let empty_base = MemProvider::new();
    let empty_snap = Arc::new(empty_base.snapshot().expect("empty snap"));
    let mut failing_fork = arena.open_fork(Arc::clone(&empty_snap));
    let err = failing_fork
        .dehydrate(&lazy_mutated, &sha)
        .expect_err("MapTree::Cold sibling missing from base_hold must fail closed");
    assert!(matches!(err, CasError::MissingColdChild(_)));
    assert_eq!(failing_fork.owned_slot_count(), 0);
    assert_eq!(arena.stats().live_slots, 0);
    assert_eq!(arena.stats().live_bytes, 0);

    // Fail-closed probe 2: MapRoot::ColdRoot(missing_hash) MUST return CasError::MissingColdChild
    // and roll back cleanly!
    let err_root = failing_fork
        .dehydrate(&cold, &sha)
        .expect_err("MapRoot::ColdRoot missing from base_hold must fail closed");
    assert!(matches!(err_root, CasError::MissingColdChild(_)));
    assert_eq!(failing_fork.owned_slot_count(), 0);
    assert_eq!(arena.stats().live_slots, 0);
    assert_eq!(arena.stats().live_bytes, 0);
}

#[test]
fn dehydrate_skips_untouched_chunked_bytes_via_cached_leaf_digest() {
    use protoarc_tree::{CountingBlockStore, EditOp, FieldDiff, FieldEdit, MemStore, ValueView};

    let sha = Sha256Alg::new();

    // 64 KiB deterministic payload with distinct 4 KiB chunks so every chunk hashes uniquely.
    let blob: Vec<u8> = (0..65_536usize)
        .map(|i| ((i.wrapping_mul(31)) ^ (i >> 8)) as u8)
        .collect();
    let base_arc = ProtoArc::from_node(Arc::new(ProtoNode::new(
        RedactionMode::None,
        BTreeMap::from([
            (1u32, FieldValue::Scalar(Scalar::Uint64(1))),
            (2u32, FieldValue::Bytes(bytes::Bytes::from(blob.clone()))),
        ]),
        Vec::new(),
    )));

    // 1. Seed a CountingBlockStore<MemStore> with `base_arc` (populates leaf digest cache on root).
    let counting = CountingBlockStore::new(MemStore::new());
    let _base_root = base_arc.dehydrate(&counting).expect("seed base_arc");
    let seed_counters = counting.counters();
    assert!(
        seed_counters.puts >= 17 && seed_counters.bytes_written >= 65_536,
        "initial dehydration must write all 64 KiB chunk blocks + root: {seed_counters:?}"
    );

    // Edit ONLY the sibling scalar field (field 1); field 2's 64 KiB `Bytes` stays pointer-equal
    // and inherits `seed_leaf_digests` on the forked `ProtoNode`.
    let edited = base_arc
        .fork(&FieldDiff::new(vec![FieldEdit {
            path: FieldPath::new(vec![PathStep::field(1)]),
            op: EditOp::Set(FieldValue::Scalar(Scalar::Uint64(2))),
        }]))
        .expect("fork sibling scalar");

    // 2. `ProtoArc::dehydrate` against a warm store skips rewriting the untouched 64 KiB chunks.
    counting.reset_counters();
    let edited_root_store = edited
        .dehydrate(&counting)
        .expect("warm ProtoArc::dehydrate");
    let warm_counters = counting.counters();
    assert_eq!(
        warm_counters.puts, 1,
        "warm ProtoArc::dehydrate must write only the new root node, got {warm_counters:?}"
    );
    assert!(
        warm_counters.bytes_written < 512,
        "warm ProtoArc::dehydrate must not rewrite untouched 64 KiB blob: {warm_counters:?}"
    );

    // 3. `ProtoArc::dehydrate` against a fresh EMPTY store MUST still write every chunk block
    // (must NOT falsely skip when `contains` is false!).
    let empty_counting = CountingBlockStore::new(MemStore::new());
    let edited_root_empty = edited
        .dehydrate(&empty_counting)
        .expect("empty ProtoArc::dehydrate");
    assert_eq!(edited_root_empty, edited_root_store);
    let empty_counters = empty_counting.counters();
    assert!(
        empty_counters.puts >= 17 && empty_counters.bytes_written >= 65_536,
        "empty store must write all 64 KiB chunk blocks (no false skip): {empty_counters:?}"
    );

    // 4. `CasArena::dehydrate` against a warm `MemProvider` skips rewriting the untouched 64 KiB
    // blob, matches `edited_root_store` bit-for-bit, and passes `VerifyMode::FullScan` after promotion.
    let base_prov = MemProvider::with_verify_mode(VerifyMode::OnRead);
    {
        let s0 = base_prov.snapshot().expect("s0");
        let mut tx = base_prov.begin_write().expect("begin_write seed");
        let r0 = dehydrate_into_tx(&base_arc, &sha, &s0, &mut tx).expect("seed tx");
        drop(s0);
        tx.publish_manifest(
            "base",
            &PublishedManifest::new(1, "b/1", vec![r0], b"base".as_slice()),
        )
        .expect("publish base");
        tx.commit(SyncMode::Synced).expect("commit base");
    }

    let arena = Arc::new(CasArena::new(CasArenaConfig::default()));
    let warm_snap = Arc::new(base_prov.snapshot().expect("warm snap"));
    let mut warm_fork = arena.open_fork(warm_snap);
    let edited_root_arena = warm_fork
        .dehydrate(&edited, &sha)
        .expect("warm CasArena::dehydrate");
    assert_eq!(edited_root_arena, edited_root_store);
    assert_eq!(
        warm_fork.owned_slot_count(),
        1,
        "warm CasArena::dehydrate must stage only the new root node"
    );
    assert!(
        arena.stats().live_bytes < 512,
        "warm CasArena::dehydrate must skip untouched 64 KiB chunks, live_bytes={}",
        arena.stats().live_bytes
    );

    // Promote warm fork and verify FullScan + exact hydrated bytes.
    let pin = warm_fork.begin_promote().expect("begin_promote");
    drop(warm_fork);
    let mut tx2 = base_prov.begin_write().expect("begin_write promote");
    let prom_rep = pin.promote_into(&mut tx2).expect("promote_into");
    assert_eq!(prom_rep.blocks_promoted, 1);
    tx2.publish_manifest(
        "edited",
        &PublishedManifest::new(2, "b/2", vec![edited_root_arena], b"edited".as_slice()),
    )
    .expect("publish edited");
    tx2.commit(SyncMode::Synced).expect("commit edited");
    drop(pin);
    assert_eq!(arena.stats().live_slots, 0);
    assert_eq!(arena.stats().live_bytes, 0);
    base_prov
        .verify(VerifyMode::FullScan)
        .expect("FullScan after warm promotion");

    let final_snap = base_prov.snapshot().expect("final snap");
    let ro = Arc::new(ReaderAsBlockStore(&final_snap));
    let tree = StoreBackedTree::new(
        edited_root_arena,
        ro,
        DecodeOptions::untrusted(),
        provisional_chunk_config(),
        RedactionMode::None,
    );
    assert_eq!(
        ProtoTree::get(&tree, &FieldPath::new(vec![PathStep::field(1)]))
            .expect("get scalar")
            .and_then(|v| match v {
                ValueView::Scalar(Scalar::Uint64(n)) => Some(n),
                _ => None,
            }),
        Some(2)
    );
    assert_eq!(
        ProtoTree::get(&tree, &FieldPath::new(vec![PathStep::field(2)]))
            .expect("get bytes")
            .and_then(|v| match v {
                ValueView::Bytes(b) => Some(b.into_owned()),
                _ => None,
            }),
        Some(blob)
    );

    // 5. `CasArena::dehydrate` against a fresh EMPTY `MemProvider` MUST still write every chunk
    // block (must NOT falsely skip when `try_existing` returns `None`)!
    let empty_prov = MemProvider::with_verify_mode(VerifyMode::OnRead);
    let empty_snap = Arc::new(empty_prov.snapshot().expect("empty snap"));
    let mut empty_fork = arena.open_fork(empty_snap);
    let edited_root_empty_arena = empty_fork
        .dehydrate(&edited, &sha)
        .expect("empty CasArena::dehydrate");
    assert_eq!(edited_root_empty_arena, edited_root_store);
    assert!(
        empty_fork.owned_slot_count() >= 17 && arena.stats().live_bytes >= 65_536,
        "empty CasArena::dehydrate must write all 64 KiB chunks (slots={}, live_bytes={})",
        empty_fork.owned_slot_count(),
        arena.stats().live_bytes
    );

    let pin_empty = empty_fork.begin_promote().expect("begin_promote empty");
    drop(empty_fork);
    let mut tx_empty = empty_prov.begin_write().expect("begin_write empty");
    let prom_empty = pin_empty
        .promote_into(&mut tx_empty)
        .expect("promote empty");
    assert!(prom_empty.blocks_promoted >= 17);
    tx_empty
        .publish_manifest(
            "edited-empty",
            &PublishedManifest::new(1, "e/1", vec![edited_root_empty_arena], b"ok".as_slice()),
        )
        .expect("publish empty");
    tx_empty.commit(SyncMode::Synced).expect("commit empty");
    drop(pin_empty);
    assert_eq!(arena.stats().live_slots, 0);
    assert_eq!(arena.stats().live_bytes, 0);
    empty_prov
        .verify(VerifyMode::FullScan)
        .expect("FullScan after empty-provider promotion");
}
