// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Integration tests for demand-driven generic caching (`FunctorDemand` + `DerivedCache` +
//! `DerivedCachePolicy` + `RepId::ProtoWireExact` + volatile `ProtoArc` fast path).

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Barrier};
use std::thread;

use bytes::Bytes;
use protoarc_rule::{FieldPath, RedactionMode, Scalar, TreeHash};
use protoarc_tree::{
    CacheBudgetScope, CrepId, CrepKind, DEFAULT_DEAD_SWEEP_PROBE, DerivationId, DerivedCache,
    DerivedCachePolicy, FieldDiff, FieldEdit, FieldValue, FunctorDemand, JsonRepParams,
    MemProvider, ProtoArc, ProtoNode, RegionMask, RepArena, RepId, StorageProvider, SyncMode,
};

fn sample_arc(a: u64, b: u64) -> ProtoArc {
    ProtoArc::from_node(Arc::new(ProtoNode::new(
        RedactionMode::None,
        BTreeMap::from([
            (1, FieldValue::Scalar(Scalar::Uint64(a))),
            (2, FieldValue::Scalar(Scalar::Uint64(b))),
        ]),
        Vec::new(),
    )))
}

fn unreachable_compute(msg: &str) -> Result<Bytes, ()> {
    panic!("{msg}");
}

#[test]
fn multi_derivation_region_memo_isolates_schemas_encodings_and_revisions() {
    let cache = DerivedCache::<Bytes>::with_policy(DerivedCachePolicy::with_limits(
        Some(32),
        Some(1024 * 1024),
    ));
    let arc = sample_arc(10, 20);
    let mask_f1 = RegionMask::from_path(&FieldPath::fields(&[1]));

    let rev1 = Some(TreeHash::sha256([0x11; 32]));
    let rev2 = Some(TreeHash::sha256([0x22; 32]));
    let id_exact_v1 = DerivationId::for_proto_wire_exact("qn.sender.Intents", rev1);
    let id_exact_v2 = DerivationId::for_proto_wire_exact("qn.sender.Intents", rev2);
    let id_canon_v1 = DerivationId::for_proto_wire("qn.sender.Intents", rev1);
    let id_json_v1 = DerivationId::for_rep(
        &CrepKind::ProtoMessage {
            full_name: "qn.sender.Intents".into(),
            schema_digest: rev1,
        },
        &RepId::ProtoJson(JsonRepParams::default()),
    );

    let (v_ex1, hit, rh1) = cache
        .memoize_derivation_for_mask(&arc, &mask_f1, id_exact_v1, || {
            Ok::<_, ()>(Bytes::from_static(b"exact-v1"))
        })
        .unwrap();
    assert!(!hit);
    assert_eq!(v_ex1.as_ref(), &Bytes::from_static(b"exact-v1"));

    // Same arc & mask, different schema digest / encoding -> separate entries, no aliasing.
    let (v_ex2, hit2, _) = cache
        .memoize_derivation_for_mask(&arc, &mask_f1, id_exact_v2, || {
            Ok::<_, ()>(Bytes::from_static(b"exact-v2"))
        })
        .unwrap();
    assert!(!hit2);
    assert_eq!(v_ex2.as_ref(), &Bytes::from_static(b"exact-v2"));

    let (v_can, hit3, _) = cache
        .memoize_derivation_for_mask(&arc, &mask_f1, id_canon_v1, || {
            Ok::<_, ()>(Bytes::from_static(b"canon-v1"))
        })
        .unwrap();
    assert!(!hit3);
    assert_eq!(v_can.as_ref(), &Bytes::from_static(b"canon-v1"));

    let (v_js, hit4, _) = cache
        .memoize_derivation_for_mask(&arc, &mask_f1, id_json_v1, || {
            Ok::<_, ()>(Bytes::from_static(b"{\"a\":10}"))
        })
        .unwrap();
    assert!(!hit4);
    assert_eq!(v_js.as_ref(), &Bytes::from_static(b"{\"a\":10}"));

    // Mutating unmasked field 2 leaves region_hash(mask_f1) identical -> cache hit!
    let forked = arc
        .fork(&FieldDiff::new(vec![FieldEdit::set(
            FieldPath::fields(&[2]),
            FieldValue::Scalar(Scalar::Uint64(999)),
        )]))
        .unwrap();
    let (v_hit, was_hit, rh2) = cache
        .memoize_derivation_for_mask(&forked, &mask_f1, id_exact_v1, || {
            unreachable_compute("must hit cached exact-v1 projection without recomputing")
        })
        .unwrap();
    assert!(was_hit);
    assert_eq!(rh1, rh2);
    assert!(Arc::ptr_eq(&v_ex1, &v_hit));

    let stats = cache.stats();
    assert_eq!(stats.region_entries, 4);
    assert_eq!(stats.hits, 1);
    assert_eq!(stats.misses, 4);
    assert_eq!(stats.bytes_resident, 8 + 8 + 8 + 8);
}

#[test]
fn volatile_memoize_for_arc_avoids_hashing_and_promotes_transparently_when_hashed() {
    let cache = DerivedCache::<Bytes>::with_policy(DerivedCachePolicy::with_limits(
        Some(16),
        Some(64 * 1024),
    ));
    let id = DerivationId::for_proto_wire_exact("qn.sender.Intents", None);

    let arc = sample_arc(42, 100);
    assert!(arc.cached_tree_hash().is_none());

    let compute_calls = AtomicUsize::new(0);
    let (v1, hit1) = cache
        .memoize_for_arc(&arc, id, || {
            compute_calls.fetch_add(1, Ordering::Relaxed);
            Ok::<_, ()>(Bytes::from(vec![0xAB; 256]))
        })
        .unwrap();
    assert!(!hit1);
    assert_eq!(compute_calls.load(Ordering::Relaxed), 1);
    // Still unhashed: volatile path never forced SHA-256 hashing!
    assert!(arc.cached_tree_hash().is_none());
    assert_eq!(cache.volatile_len(), 1);
    assert_eq!(cache.region_len(), 0);
    assert_eq!(cache.bytes_resident(), 256);

    // Repeat lookup hits in O(1) without hashing or recomputing.
    let (v2, hit2) = cache
        .memoize_for_arc(&arc, id, || unreachable_compute("must hit volatile cache"))
        .unwrap();
    assert!(hit2);
    assert!(Arc::ptr_eq(&v1, &v2));
    assert!(arc.cached_tree_hash().is_none());

    // Now hash `arc` (simulating a cut commitment). Next lookup promotes from volatile -> region
    // with ZERO recomputation!
    let root_hash = arc.tree_hash();
    assert_eq!(arc.cached_tree_hash(), Some(root_hash));
    let (v3, hit3) = cache
        .memoize_for_arc(&arc, id, || {
            unreachable_compute("must promote without recomputing")
        })
        .unwrap();
    assert!(hit3);
    assert!(Arc::ptr_eq(&v1, &v3));
    assert_eq!(cache.volatile_len(), 0);
    assert_eq!(cache.region_len(), 1);
    assert_eq!(cache.bytes_resident(), 256);

    // A separately constructed identical ProtoArc (e.g. sibling fork) with the same hash hits!
    let sibling = sample_arc(42, 100);
    assert_eq!(sibling.tree_hash(), root_hash);
    let (v4, hit4) = cache
        .memoize_for_arc(&sibling, id, || {
            unreachable_compute("must hit across forks by content hash")
        })
        .unwrap();
    assert!(hit4);
    assert!(Arc::ptr_eq(&v1, &v4));
}

#[test]
fn dead_weak_volatile_entries_sweep_before_evicting_live_entries_and_lru_preserves_hot_schema() {
    // Budget: max 2 entries, 1024 bytes.
    let cache =
        DerivedCache::<Bytes>::with_policy(DerivedCachePolicy::with_limits(Some(2), Some(1024)));
    let id_intents = DerivationId::for_proto_wire_exact("qn.sender.Intents", None);
    let id_settled = DerivationId::for_proto_wire_exact("qn.sender.Settled", None);

    let intents = sample_arc(1, 1);
    {
        let ephemeral = sample_arc(2, 2);
        cache
            .memoize_for_arc(&intents, id_intents, || {
                Ok::<_, ()>(Bytes::from(vec![1u8; 500]))
            })
            .unwrap();
        cache
            .memoize_for_arc(&ephemeral, id_settled, || {
                Ok::<_, ()>(Bytes::from(vec![2u8; 500]))
            })
            .unwrap();
        assert_eq!(cache.bytes_resident(), 1000);
        // `ephemeral` drops at end of scope; its Weak ref becomes dead.
    }

    // Inserting a 3rd entry sweeps the dead `ephemeral` entry first -> 0 live evictions,
    // `intents` stays resident!
    let settled2 = sample_arc(3, 3);
    cache
        .memoize_for_arc(&settled2, id_settled, || {
            Ok::<_, ()>(Bytes::from(vec![3u8; 400]))
        })
        .unwrap();
    assert_eq!(cache.dead_sweeps(), 1);
    assert_eq!(cache.evictions(), 0);
    assert_eq!(cache.bytes_resident(), 900);

    // Touch `intents` (LRU hit promotion) before inserting another `Settled` entry:
    // `settled2` (older) must be evicted while hot `intents` stays resident!
    let (_, hit_intents) = cache
        .memoize_for_arc(&intents, id_intents, || {
            unreachable_compute("intents must stay hot")
        })
        .unwrap();
    assert!(hit_intents);

    let settled3 = sample_arc(4, 4);
    cache
        .memoize_for_arc(&settled3, id_settled, || {
            Ok::<_, ()>(Bytes::from(vec![4u8; 400]))
        })
        .unwrap();
    assert_eq!(cache.evictions(), 1);
    let (_, still_hot) = cache
        .memoize_for_arc(&intents, id_intents, || {
            unreachable_compute("LRU must preserve frequently hit intents schema")
        })
        .unwrap();
    assert!(still_hot);

    // Oversize entry (> 1024 bytes) is returned cleanly without evicting live entries.
    let giant = sample_arc(5, 5);
    let (v_giant, hit_giant) = cache
        .memoize_for_arc(&giant, id_settled, || {
            Ok::<_, ()>(Bytes::from(vec![9u8; 2048]))
        })
        .unwrap();
    assert!(!hit_giant);
    assert_eq!(v_giant.len(), 2048);
    assert_eq!(cache.oversize_skips(), 1);
    assert_eq!(cache.bytes_resident(), 900);
    let (_, still_hot2) = cache
        .memoize_for_arc(&intents, id_intents, || {
            unreachable_compute("oversize skip must not evict live entries")
        })
        .unwrap();
    assert!(still_hot2);
}

#[test]
fn policy_disable_set_policy_cut_pins_and_functor_demand_rep_lifecycle() {
    let cache =
        DerivedCache::<Bytes>::with_policy(DerivedCachePolicy::with_limits(Some(16), Some(4096)));
    let kind = CrepKind::proto_message("qn.sender.Intents");
    let exact_rep = RepId::ProtoWireExact;
    let id = DerivationId::for_rep(&kind, &exact_rep);
    assert_eq!(
        id,
        DerivationId::for_proto_wire_exact("qn.sender.Intents", None)
    );

    // Register demand through FunctorDemand::register_rep.
    let mut demand = FunctorDemand::new();
    let region = RegionMask::all();
    assert!(!demand.register_rep(&region, &kind, &exact_rep).is_empty());
    assert!(demand.register_rep(&region, &kind, &exact_rep).is_empty());
    assert_eq!(demand.region_for_rep(&kind, &exact_rep), region);

    let arc1 = sample_arc(1, 10);
    let h1 = arc1.tree_hash();
    let arc2 = sample_arc(2, 20);
    let h2 = arc2.tree_hash();

    cache.pin_cut_shared(1, h1);
    cache
        .memoize_for_arc(&arc1, id, || Ok::<_, ()>(Bytes::from(vec![1u8; 1000])))
        .unwrap();
    cache
        .memoize_for_arc(&arc2, id, || Ok::<_, ()>(Bytes::from(vec![2u8; 1000])))
        .unwrap();
    assert_eq!(cache.bytes_resident(), 2000);
    assert_eq!(cache.pinned_entries(), 1);
    assert_eq!(cache.unpinned_entries(), 1);
    assert_eq!(cache.pinned_bytes_resident(), 1000);
    assert_eq!(cache.unpinned_bytes_resident(), 1000);

    // Under default `CacheBudgetScope::UnpinnedOnly`, pinned `h1` is accounted separately and
    // does NOT starve unpinned `h2` under a 1024 B unpinned cap.
    cache.set_policy(DerivedCachePolicy::with_limits(Some(1), Some(1024)));
    assert_eq!(cache.region_len(), 2);
    assert_eq!(cache.pinned_bytes_resident(), 1000);
    assert_eq!(cache.unpinned_bytes_resident(), 1000);
    assert!(cache.get_by_region_for(h1, id).is_some());
    assert!(cache.get_by_region_for(h2, id).is_some());

    // Switching to `CacheBudgetScope::TotalResident` makes pinned + unpinned exceed 1024 B,
    // evicting unpinned `h2` while preserving Cut-pinned `h1`.
    cache.set_policy(
        DerivedCachePolicy::with_limits(Some(1), Some(1024))
            .with_scope(CacheBudgetScope::TotalResident),
    );
    assert_eq!(cache.region_len(), 1);
    assert_eq!(cache.bytes_resident(), 1000);
    assert_eq!(cache.pinned_bytes_resident(), 1000);
    assert_eq!(cache.unpinned_bytes_resident(), 0);
    assert!(cache.get_by_region_for(h1, id).is_some());
    assert!(cache.get_by_region_for(h2, id).is_none());

    // Releasing Cut 1 automatically reclaims `h1` in O(d).
    assert_eq!(cache.release_cut_shared(1), 1);
    assert_eq!(cache.bytes_resident(), 0);
    assert_eq!(cache.pinned_entries(), 0);
    assert_eq!(cache.pinned_bytes_resident(), 0);
    assert_eq!(cache.pinned_root_count(), 0);

    // Demand drop 1 -> 0 drives `evict_region_derivation`.
    cache.set_policy(DerivedCachePolicy::with_limits(Some(16), Some(4096)));
    cache
        .memoize_for_arc(&arc2, id, || Ok::<_, ()>(Bytes::from(vec![2u8; 512])))
        .unwrap();
    assert!(demand.release_rep(&region, &kind, &exact_rep).is_empty()); // 2 -> 1
    assert!(!demand.release_rep(&region, &kind, &exact_rep).is_empty()); // 1 -> 0
    assert_eq!(cache.evict_region_derivation(id), 1);
    assert_eq!(cache.bytes_resident(), 0);

    // Disabled policy bypasses storage cleanly while still running compute.
    cache.set_policy(DerivedCachePolicy::disabled());
    let calls = AtomicUsize::new(0);
    for _ in 0..3 {
        let (_, hit) = cache
            .memoize_for_arc(&arc2, id, || {
                calls.fetch_add(1, Ordering::Relaxed);
                Ok::<_, ()>(Bytes::from_static(b"fresh"))
            })
            .unwrap();
        assert!(!hit);
    }
    assert_eq!(calls.load(Ordering::Relaxed), 3);
    assert_eq!(cache.len(), 0);
}

#[test]
fn concurrent_volatile_memoize_for_arc_coalesces_singleflight() {
    let cache = Arc::new(DerivedCache::<Bytes>::with_policy(
        DerivedCachePolicy::with_limits(Some(16), Some(64 * 1024)),
    ));
    let arc = Arc::new(sample_arc(77, 88));
    let id = DerivationId::for_proto_wire_exact("qn.sender.Outcomes", None);
    let barrier = Arc::new(Barrier::new(8));
    let compute_calls = Arc::new(AtomicUsize::new(0));

    let handles: Vec<_> = (0..8)
        .map(|_| {
            let cache = Arc::clone(&cache);
            let arc = Arc::clone(&arc);
            let barrier = Arc::clone(&barrier);
            let compute_calls = Arc::clone(&compute_calls);
            thread::spawn(move || {
                barrier.wait();
                cache
                    .memoize_for_arc(&arc, id, || {
                        compute_calls.fetch_add(1, Ordering::SeqCst);
                        thread::sleep(std::time::Duration::from_millis(15));
                        Ok::<_, ()>(Bytes::from(vec![0x55; 128]))
                    })
                    .unwrap()
            })
        })
        .collect();

    let results: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
    assert_eq!(compute_calls.load(Ordering::SeqCst), 1);
    let leader_count = results.iter().filter(|(_, hit)| !*hit).count();
    assert_eq!(leader_count, 1);
    let first = &results[0].0;
    for (v, _) in &results[1..] {
        assert!(Arc::ptr_eq(first, v));
    }
    assert!(cache.region_coalesced() >= 1);
}

#[test]
fn rep_arena_isolates_proto_wire_and_proto_wire_exact_across_persistence() {
    let arena = RepArena::new();
    let provider = MemProvider::new();
    let arc = sample_arc(1, 2);
    let crep = CrepId::proto_message("qn.sender.Intents", arc.tree_hash());

    arena.attach(
        crep.clone(),
        RepId::ProtoWire,
        Bytes::from_static(b"canonical-wire"),
    );
    arena.attach(
        crep.clone(),
        RepId::ProtoWireExact,
        Bytes::from_static(b"exact-wire"),
    );

    assert_eq!(
        arena.get(&crep, &RepId::ProtoWire),
        Some(Bytes::from_static(b"canonical-wire"))
    );
    assert_eq!(
        arena.get(&crep, &RepId::ProtoWireExact),
        Some(Bytes::from_static(b"exact-wire"))
    );

    arena
        .commit_to_provider(&provider, "rep-exact-test", SyncMode::Synced)
        .unwrap();
    let snap = provider.snapshot().unwrap();
    let reloaded = RepArena::load_from_snapshot(&snap, "rep-exact-test").unwrap();
    assert_eq!(
        reloaded.get(&crep, &RepId::ProtoWire),
        Some(Bytes::from_static(b"canonical-wire"))
    );
    assert_eq!(
        reloaded.get(&crep, &RepId::ProtoWireExact),
        Some(Bytes::from_static(b"exact-wire"))
    );
}

#[test]
fn pinned_retention_is_accounted_separately_and_exempt_from_unpinned_oversize_and_eviction() {
    let cache =
        DerivedCache::<Bytes>::with_policy(DerivedCachePolicy::with_limits(Some(2), Some(1024)));
    let id = DerivationId::for_proto_wire_exact("qn.sender.State", None);

    // Pin a large (4096 B) Cut root that exceeds the 1024 B unpinned cap: guaranteed retention
    // must store it without incrementing `oversize_skips` or shrinking the unpinned pool!
    let pinned_arc = sample_arc(100, 1);
    let pinned_hash = pinned_arc.tree_hash();
    cache.pin_cut_shared(42, pinned_hash);
    let (_, hit) = cache
        .memoize_for_arc(&pinned_arc, id, || {
            Ok::<_, ()>(Bytes::from(vec![7u8; 4096]))
        })
        .unwrap();
    assert!(!hit);
    assert_eq!(cache.oversize_skips(), 0);
    assert_eq!(cache.pinned_entries(), 1);
    assert_eq!(cache.pinned_bytes_resident(), 4096);
    assert_eq!(cache.unpinned_entries(), 0);
    assert_eq!(cache.unpinned_bytes_resident(), 0);

    // Unpinned pool STILL has its full 2-entry / 1024 B budget available!
    let u1 = sample_arc(1, 1);
    let u2 = sample_arc(2, 2);
    cache
        .memoize_for_arc(&u1, id, || Ok::<_, ()>(Bytes::from(vec![1u8; 500])))
        .unwrap();
    cache
        .memoize_for_arc(&u2, id, || Ok::<_, ()>(Bytes::from(vec![2u8; 500])))
        .unwrap();
    let stats = cache.stats();
    assert_eq!(stats.pinned_entries, 1);
    assert_eq!(stats.unpinned_entries, 2);
    assert_eq!(stats.pinned_bytes_resident, 4096);
    assert_eq!(stats.unpinned_bytes_resident, 1000);
    assert_eq!(stats.bytes_resident, 5096);
    assert_eq!(stats.evictions, 0);

    // Pinning an ALREADY-cached unpinned region transitions its accounting cleanly from
    // unpinned -> pinned in O(d log N).
    let u3 = sample_arc(3, 3);
    let h3 = u3.tree_hash();
    cache
        .memoize_for_arc(&u3, id, || Ok::<_, ()>(Bytes::from(vec![3u8; 500])))
        .unwrap();
    // u1 evicted because unpinned exceeded 2 entries / 1024 B.
    assert_eq!(cache.unpinned_entries(), 2);
    assert_eq!(cache.evictions(), 1);

    cache.pin_cut_shared(43, h3);
    assert_eq!(cache.pinned_entries(), 2);
    assert_eq!(cache.unpinned_entries(), 1);
    assert_eq!(cache.pinned_bytes_resident(), 4096 + 500);
    assert_eq!(cache.unpinned_bytes_resident(), 500);

    // Even with unpinned policy disabled (`Some(0)`), Cut-pinned entries remain accessible and
    // unpinned entries are evicted immediately.
    cache.set_policy(DerivedCachePolicy::disabled());
    assert_eq!(cache.unpinned_entries(), 0);
    assert_eq!(cache.unpinned_bytes_resident(), 0);
    assert_eq!(cache.pinned_entries(), 2);
    assert_eq!(cache.pinned_bytes_resident(), 4096 + 500);
    assert!(cache.get_by_region_for(pinned_hash, id).is_some());
    assert!(cache.get_by_region_for(h3, id).is_some());

    // Releasing both Cuts leaves zero resident bytes.
    assert_eq!(cache.release_cut_shared(42), 1);
    assert_eq!(cache.release_cut_shared(43), 1);
    assert_eq!(cache.bytes_resident(), 0);
    assert_eq!(cache.len(), 0);
}

#[test]
fn derived_cache_sustained_100k_churn_scales_logarithmically_and_preserves_invariants() {
    // Sustained churn over 100,000 mixed volatile + hashed insertions against a 4,096-entry
    // unpinned pool plus 64 Cut-pinned roots. With O(N) eviction or full-table volatile sweeps
    // this would do ~4e8 scans; with O(log N) BTreeMap LRU + bounded dead-weak probing it finishes
    // in well under a second even in debug builds.
    const TOTAL_INSERTS: usize = 100_000;
    const UNPINNED_CAP: usize = 4_096;
    const PINNED_COUNT: usize = 64;

    let cache = DerivedCache::<Bytes>::with_policy(DerivedCachePolicy::with_limits(
        Some(UNPINNED_CAP),
        Some(UNPINNED_CAP * 64),
    ));
    let id = DerivationId::for_proto_wire_exact("sim.world.WorldState", None);

    // Pin 64 roots under Cut 1.
    for i in 0..PINNED_COUNT {
        let a = sample_arc(i as u64, 999_999);
        let h = a.tree_hash();
        cache.pin_cut_shared(1, h);
        cache
            .memoize_for_arc(&a, id, || Ok::<_, ()>(Bytes::from(vec![0xAA; 128])))
            .unwrap();
    }

    // Keep a rotating window of live volatile arcs alongside dead ephemeral volatile arcs and
    // hashed region entries.
    let mut live_ring: Vec<ProtoArc> = Vec::with_capacity(512);
    for i in 0..TOTAL_INSERTS {
        let arc = sample_arc(i as u64, (i % 97) as u64);
        match i % 3 {
            0 => {
                // Ephemeral volatile arc (dropped immediately after insert -> dead Weak ref).
                let _ = cache
                    .memoize_for_arc(&arc, id, || Ok::<_, ()>(Bytes::from(vec![1u8; 32])))
                    .unwrap();
            }
            1 => {
                // Live volatile arc retained in ring buffer.
                let _ = cache
                    .memoize_for_arc(&arc, id, || Ok::<_, ()>(Bytes::from(vec![2u8; 32])))
                    .unwrap();
                if live_ring.len() < 512 {
                    live_ring.push(arc);
                } else {
                    live_ring[i % 512] = arc;
                }
            }
            _ => {
                // Content-addressed hashed unpinned entry.
                let _ = arc.tree_hash();
                let _ = cache
                    .memoize_for_arc(&arc, id, || Ok::<_, ()>(Bytes::from(vec![3u8; 32])))
                    .unwrap();
            }
        }
    }

    let stats = cache.stats();
    assert_eq!(stats.pinned_entries, PINNED_COUNT);
    assert_eq!(stats.pinned_bytes_resident, PINNED_COUNT * 128);
    assert!(
        stats.unpinned_entries <= UNPINNED_CAP,
        "unpinned entries {} exceeded cap {}",
        stats.unpinned_entries,
        UNPINNED_CAP
    );
    assert!(
        stats.unpinned_bytes_resident <= UNPINNED_CAP * 64,
        "unpinned bytes {} exceeded cap {}",
        stats.unpinned_bytes_resident,
        UNPINNED_CAP * 64
    );
    assert_eq!(stats.entries, stats.pinned_entries + stats.unpinned_entries);
    assert_eq!(
        stats.bytes_resident,
        stats.pinned_bytes_resident + stats.unpinned_bytes_resident
    );
    assert!(
        stats.dead_sweeps > 0,
        "bounded probe must sweep dead weak refs"
    );
    assert!(stats.evictions > 0, "LRU must evict live unpinned entries");

    // Releasing Cut 1 reclaims all 64 pinned roots cleanly in O(k) without touching unpinned.
    let unpinned_before = cache.unpinned_entries();
    assert_eq!(cache.release_cut_shared(1), PINNED_COUNT);
    assert_eq!(cache.pinned_entries(), 0);
    assert_eq!(cache.pinned_bytes_resident(), 0);
    assert_eq!(cache.unpinned_entries(), unpinned_before);
}

#[test]
fn dead_sweep_probe_policy_knob_controls_speculative_probing_across_zero_bounded_and_full_modes() {
    assert_eq!(
        DerivedCachePolicy::default().dead_sweep_probe,
        DEFAULT_DEAD_SWEEP_PROBE
    );

    let id = DerivationId::for_proto_wire_exact("qn.sender.Intents", None);

    // 1. `dead_sweep_probe = 0`: skips speculative rolling probe, so when a newer ephemeral entry
    //    is dead while an older entry is live, LRU evicts the older live entry without scanning
    //    ahead for dead refs.
    let cache_zero = DerivedCache::<Bytes>::with_policy(
        DerivedCachePolicy::with_max_entries(2).with_dead_sweep_probe(0),
    );
    let live_old = sample_arc(1, 1);
    cache_zero
        .memoize_for_arc(&live_old, id, || Ok::<_, ()>(Bytes::from_static(b"old")))
        .unwrap();
    {
        let dead_new = sample_arc(2, 2);
        cache_zero
            .memoize_for_arc(&dead_new, id, || Ok::<_, ()>(Bytes::from_static(b"dead")))
            .unwrap();
    }
    let live_third = sample_arc(3, 3);
    cache_zero
        .memoize_for_arc(&live_third, id, || Ok::<_, ()>(Bytes::from_static(b"new")))
        .unwrap();
    assert_eq!(cache_zero.dead_sweeps(), 0);
    assert_eq!(cache_zero.evictions(), 1);
    // Explicit sweep still reclaims the remaining dead weak entry cleanly.
    assert_eq!(cache_zero.sweep_dead_volatile(), 1);
    assert_eq!(cache_zero.volatile_len(), 1);

    // 2. Bounded `dead_sweep_probe = 40` (> PROBE_STACK_BATCH = 32, exercising multi-batch stack
    //    probing and wraparound cleanly) vs `usize::MAX` full sweep before live eviction.
    let cache_full = DerivedCache::<Bytes>::with_policy(
        DerivedCachePolicy::with_max_entries(64).with_dead_sweep_probe(usize::MAX),
    );
    let mut live = Vec::new();
    for i in 0u64..48 {
        let a = sample_arc(i, 10);
        cache_full
            .memoize_for_arc(&a, id, || Ok::<_, ()>(Bytes::from_static(b"live")))
            .unwrap();
        live.push(a);
    }
    // Insert 16 newer ephemeral entries that immediately die.
    for i in 48u64..64 {
        let ephemeral = sample_arc(i, 20);
        cache_full
            .memoize_for_arc(&ephemeral, id, || Ok::<_, ()>(Bytes::from_static(b"dead")))
            .unwrap();
    }
    // One more live insert triggers full volatile sweep (`usize::MAX`) -> all 16 dead entries
    // swept, 0 live entries evicted!
    let extra = sample_arc(99, 30);
    cache_full
        .memoize_for_arc(&extra, id, || Ok::<_, ()>(Bytes::from_static(b"extra")))
        .unwrap();
    assert_eq!(cache_full.dead_sweeps(), 16);
    assert_eq!(cache_full.evictions(), 0);
    assert_eq!(cache_full.volatile_len(), 49);

    // 3. Multi-batch rolling probe (`dead_sweep_probe = 40` on 80-entry volatile table): sweeps
    //    dead refs in the first 40-entry window across two stack batches with zero heap alloc.
    let cache_multi = DerivedCache::<Bytes>::with_policy(
        DerivedCachePolicy::with_max_entries(80).with_dead_sweep_probe(40),
    );
    let mut keep_alive = Vec::new();
    for i in 0u64..80 {
        let a = sample_arc(i, 40);
        cache_multi
            .memoize_for_arc(&a, id, || Ok::<_, ()>(Bytes::from_static(b"v")))
            .unwrap();
        if i % 2 == 0 {
            keep_alive.push(a);
        }
    }
    let trigger = sample_arc(1000, 40);
    cache_multi
        .memoize_for_arc(&trigger, id, || Ok::<_, ()>(Bytes::from_static(b"t")))
        .unwrap();
    // Exactly 20 of the first 40 entries were dead -> all 20 swept, 0 live evictions!
    assert_eq!(cache_multi.dead_sweeps(), 20);
    assert_eq!(cache_multi.evictions(), 0);
    assert_eq!(cache_multi.volatile_len(), 61);
}

#[test]
#[ignore = "1M-entry sustained churn benchmark; run with --release -- --ignored --nocapture"]
fn derived_cache_sustained_1m_churn_benchmark() {
    use std::time::Instant;

    let id = DerivationId::for_proto_wire_exact("sim.world.WorldState", None);
    for &(cap, churn_ops) in &[(100_000usize, 200_000usize), (250_000usize, 1_000_000usize)] {
        let cache = DerivedCache::<Bytes>::with_policy(DerivedCachePolicy::with_max_entries(cap));
        let mut live_ring: Vec<ProtoArc> = Vec::with_capacity(4_096);

        // Pre-fill up to `cap` with mixed live/ephemeral volatile entries so churn runs at full
        // resident occupancy.
        let t_fill = Instant::now();
        for i in 0..cap {
            let arc = sample_arc(i as u64, 0);
            let _ = cache
                .memoize_for_arc(&arc, id, || {
                    Ok::<_, ()>(Bytes::from_static(b"payload-32-bytes"))
                })
                .unwrap();
            if i % 2 == 0 {
                if live_ring.len() < 4_096 {
                    live_ring.push(arc);
                } else {
                    live_ring[i % 4_096] = arc;
                }
            }
        }
        let fill_ms = t_fill.elapsed().as_secs_f64() * 1_000.0;

        // Sustained churn at full capacity (`cap` live/dead entries resident).
        let t_churn = Instant::now();
        for i in 0..churn_ops {
            let arc = sample_arc((cap + i) as u64, 1);
            let _ = cache
                .memoize_for_arc(&arc, id, || {
                    Ok::<_, ()>(Bytes::from_static(b"payload-32-bytes"))
                })
                .unwrap();
            if i % 4 == 0 {
                let slot = i % live_ring.len();
                live_ring[slot] = arc;
            }
        }
        let churn_secs = t_churn.elapsed().as_secs_f64();
        let ns_per_op = (churn_secs * 1e9) / churn_ops as f64;
        let stats = cache.stats();
        assert!(stats.unpinned_entries <= cap);
        eprintln!(
            "DerivedCache dead-weak churn bench: cap={cap}, fill={fill_ms:.1}ms, churn_ops={churn_ops}, \
             total={:.1}ms, {:.0} ns/op (evictions={}, dead_sweeps={}, resident={})",
            churn_secs * 1_000.0,
            ns_per_op,
            stats.evictions,
            stats.dead_sweeps,
            stats.unpinned_entries,
        );
    }

    // Live-eviction churn: keep all region entries content-addressed (no dead weak refs) at
    // 100k and 250k cap so every churn insert triggers real O(log N) BTreeMap LRU eviction!
    for &(cap, churn_ops) in &[(100_000usize, 200_000usize), (250_000usize, 1_000_000usize)] {
        let cache = DerivedCache::<Bytes>::with_policy(DerivedCachePolicy::with_max_entries(cap));
        let mut h = [0u8; 32];
        for i in 0..cap {
            h[..8].copy_from_slice(&(i as u64).to_le_bytes());
            cache.insert_by_region_for(
                TreeHash::sha256(h),
                id,
                Arc::new(Bytes::from_static(b"payload-32-bytes")),
            );
        }
        let t_live = Instant::now();
        for i in 0..churn_ops {
            h[..8].copy_from_slice(&((cap + i) as u64).to_le_bytes());
            cache.insert_by_region_for(
                TreeHash::sha256(h),
                id,
                Arc::new(Bytes::from_static(b"payload-32-bytes")),
            );
        }
        let secs = t_live.elapsed().as_secs_f64();
        let ns_per_op = (secs * 1e9) / churn_ops as f64;
        let stats = cache.stats();
        assert_eq!(stats.unpinned_entries, cap);
        assert_eq!(stats.evictions, churn_ops as u64);
        eprintln!(
            "DerivedCache live-LRU churn bench: cap={cap}, churn_ops={churn_ops}, \
             total={:.1}ms, {:.0} ns/op (evictions={}, resident={})",
            secs * 1_000.0,
            ns_per_op,
            stats.evictions,
            stats.unpinned_entries,
        );
    }
}
