// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Transactions, 2PC crash-GC durability, leader failover, dynamic 2D Morton splits & merges,
//! split-invariant canonical roots (SHA-256 and BLAKE3), and offline proof verification.

use std::ops::Bound;

use protoarc::prelude::*;
use protoarc::{
    MortonBox, OrderedKey, OrderedProtoMap, verify_morton_box_proof, verify_ordered_range_proof,
};
use protoarc_padb_example::{
    AuthContext, ClusterConfig, EnclaveNotesInput, EntityFieldView, GeoRecordInput,
    PLANE_ENCLAVE_NOTES, PLANE_EU_RESIDENCY, PLANE_PUBLIC, PaDb, PlacementDomain,
    ResidentIdentityInput, RootScope, encode_entity_ptr, geo_fields,
};

fn public_rec(id: u64, x: u64, y: u64) -> GeoRecordInput {
    GeoRecordInput {
        tenant_id: 1,
        record_id: id,
        coord_x: x,
        coord_y: y,
        cohort_flags: (id as u32) & 0x0F,
        category: format!("rec-{id}"),
        eu_identity: None,
        enclave_notes: None,
    }
}

#[test]
fn single_split_fast_path_zero_two_pc_and_zero_global_roots() {
    let db = PaDb::open(ClusterConfig::default()).unwrap();
    let pub_auth = AuthContext::new().with_domain(PLANE_PUBLIC);

    for i in 0u64..100 {
        let mut tx = db.begin_write(&pub_auth).unwrap();
        tx.put_record(&public_rec(i + 1, i % 64, (i * 3) % 64))
            .unwrap();
        let receipt = tx.commit(SyncMode::Synced).unwrap();
        assert!(!receipt.used_two_pc);
    }

    let metrics = db.domain_metrics(PLANE_PUBLIC).unwrap();
    assert_eq!(metrics.single_split_commits, 100);
    assert_eq!(metrics.two_pc_commits, 0);
    assert_eq!(
        db.global_roots_computed(),
        0,
        "write path must never compute a global root"
    );
}

#[test]
fn external_consistency_commit_wait_under_clock_skew() {
    let db = PaDb::open(ClusterConfig {
        clock_epsilon_ns: 5_000_000, // 5 ms TrueTime uncertainty
        ..ClusterConfig::default()
    })
    .unwrap();
    let admin = db.full_auth(None);

    let mut tx = db.begin_write(&admin).unwrap();
    tx.put_record(&GeoRecordInput {
        tenant_id: 2,
        record_id: 77,
        coord_x: 10,
        coord_y: 20,
        cohort_flags: 9,
        category: "skew-test".into(),
        eu_identity: Some(ResidentIdentityInput {
            legal_name: "Alice".into(),
            national_id: "EU-77".into(),
            region_code: "FR-IDF".into(),
        }),
        enclave_notes: Some(EnclaveNotesInput {
            clinical_summary: "Committed under 5ms skew".into(),
            attachment: vec![1, 2, 3, 4],
        }),
    })
    .unwrap();
    let receipt = tx.commit(SyncMode::Synced).unwrap();
    assert!(receipt.used_two_pc);
    assert!(
        db.clock().commit_waits() >= 1 && db.clock().total_wait_ns() >= 5_000_000,
        "2PC commit must execute TrueTime commit-wait under non-zero skew epsilon"
    );

    // Immediate subsequent snapshot must always observe the committed transaction!
    let snap = db.snapshot(&admin).unwrap();
    assert!(snap.read_ts() >= receipt.commit_ts);
    let ent = snap.entity(10, 20, 77).unwrap().expect("must be visible");
    assert_eq!(
        ent.get(&FieldPath::fields(&[geo_fields::CATEGORY]))
            .unwrap(),
        Some(EntityFieldView::Value(FieldValue::string("skew-test")))
    );
}

#[test]
fn two_pc_crash_recovery_delivery_roots_gc_safety_and_abort_reclamation() {
    let db = PaDb::open(ClusterConfig::default()).unwrap();
    let admin = db.full_auth(None);

    // 1. Prepare a multi-domain 2PC transaction and pause BEFORE commit.
    let mut tx1 = db.begin_write(&admin).unwrap();
    tx1.put_record(&GeoRecordInput {
        tenant_id: 1,
        record_id: 501,
        coord_x: 20,
        coord_y: 40,
        cohort_flags: 1,
        category: "survives-crash".into(),
        eu_identity: Some(ResidentIdentityInput {
            legal_name: "Bob".into(),
            national_id: "EU-501".into(),
            region_code: "NL-NH".into(),
        }),
        enclave_notes: None,
    })
    .unwrap();
    let prep1 = tx1.prepare_2pc_only().unwrap();

    // 2. Inject crash + FullScan reopen + closed-index `reclaim_unreachable` on BOTH domains!
    // Prepared blocks MUST survive because they are pinned in `PublishedManifest::delivery_roots`.
    let _ = db.simulate_domain_crash_and_reclaim(PLANE_PUBLIC).unwrap();
    let _ = db
        .simulate_domain_crash_and_reclaim(PLANE_EU_RESIDENCY)
        .unwrap();

    // 3. Coordinator recovers and commits `prep1`: record must be readable cleanly!
    let commit_ts = db.resolve_prepared_2pc(prep1, true).unwrap().unwrap();
    let snap = db.snapshot_at(commit_ts, &admin).unwrap();
    let ent = snap
        .entity(20, 40, 501)
        .unwrap()
        .expect("2PC committed entity survived crash+GC");
    assert_eq!(
        ent.get(&FieldPath::fields(&[geo_fields::CATEGORY]))
            .unwrap(),
        Some(EntityFieldView::Value(FieldValue::string("survives-crash")))
    );

    // 4. Prepare a second 2PC transaction, abort it, and confirm GC reclaims its staged blocks!
    let mut tx2 = db.begin_write(&admin).unwrap();
    tx2.put_record(&GeoRecordInput {
        tenant_id: 1,
        record_id: 502,
        coord_x: 24,
        coord_y: 44,
        cohort_flags: 2,
        category: "aborted-tx".into(),
        eu_identity: Some(ResidentIdentityInput {
            legal_name: "Mallory".into(),
            national_id: "EU-502".into(),
            region_code: "DE-HH".into(),
        }),
        enclave_notes: None,
    })
    .unwrap();
    let prep2 = tx2.prepare_2pc_only().unwrap();
    assert!(db.resolve_prepared_2pc(prep2, false).unwrap().is_none());

    let reclaimed_pub = db.simulate_domain_crash_and_reclaim(PLANE_PUBLIC).unwrap();
    let reclaimed_eu = db
        .simulate_domain_crash_and_reclaim(PLANE_EU_RESIDENCY)
        .unwrap();
    assert!(reclaimed_pub > 0 && reclaimed_eu > 0);
    assert!(
        db.snapshot(&admin)
            .unwrap()
            .entity(24, 44, 502)
            .unwrap()
            .is_none()
    );
}

#[test]
fn leader_failover_preserves_committed_cuts() {
    let db = PaDb::open(ClusterConfig::default()).unwrap();
    let pub_auth = AuthContext::new().with_domain(PLANE_PUBLIC);

    let mut tx = db.begin_write(&pub_auth).unwrap();
    tx.put_record(&public_rec(1, 5, 10)).unwrap();
    tx.commit(SyncMode::Synced).unwrap();

    let split_id = db.active_splits(PLANE_PUBLIC).unwrap()[0].0;
    let new_leader = db.failover_split_leader(PLANE_PUBLIC, split_id).unwrap();
    assert_eq!(new_leader, 1);

    // Subsequent write and read work transparently through the newly elected leader.
    let mut tx2 = db.begin_write(&pub_auth).unwrap();
    tx2.put_record(&public_rec(2, 15, 30)).unwrap();
    tx2.commit(SyncMode::Synced).unwrap();

    let snap = db.snapshot(&pub_auth).unwrap();
    assert!(snap.entity(5, 10, 1).unwrap().is_some());
    assert!(snap.entity(15, 30, 2).unwrap().is_some());
}

#[test]
fn dynamic_2d_morton_split_and_merge_root_invariance_and_offline_proofs() {
    let db = PaDb::open(ClusterConfig::default()).unwrap();
    let admin = db.full_auth(None);
    let sha = Sha256Alg::new();
    let b3 = Blake3Alg::new();

    // Build an independent standalone unsplit `OrderedProtoMap` holding the exact same rows!
    let mut standalone = OrderedProtoMap::new();
    let mut tx = db.begin_write(&admin).unwrap();
    let mut id = 1u64;
    for x in (0u64..128).step_by(8) {
        for y in (0u64..128).step_by(16) {
            let rec = public_rec(id, x, y);
            let key = rec.morton_key();
            let node = rec.to_proto_node();
            let entity_hash = node.hash_for(&sha).unwrap();
            standalone = standalone.insert(key.as_bytes(), encode_entity_ptr(entity_hash));
            tx.put_record(&rec).unwrap();
            id += 1;
        }
    }
    tx.commit(SyncMode::Synced).unwrap();
    assert_eq!(db.global_roots_computed(), 0);

    let expected_sha = standalone.root_hash(&sha).unwrap();
    let expected_b3 = standalone.root_hash(&b3).unwrap();

    // State 1: Unsplit PaDB domain root matches standalone `OrderedProtoMap` bit-for-bit!
    let snap1 = db.snapshot(&admin).unwrap();
    let dom_scope = RootScope::Domain {
        domain: PlacementDomain::new(PLANE_PUBLIC),
    };
    assert_eq!(
        snap1
            .mint_root(dom_scope.clone(), &sha)
            .unwrap()
            .root_hash(),
        expected_sha
    );
    assert_eq!(
        snap1.mint_root(dom_scope.clone(), &b3).unwrap().root_hash(),
        expected_b3
    );

    // State 2: Dynamically split into 4 Z-order tablets!
    let s0 = db.active_splits(PLANE_PUBLIC).unwrap()[0].0;
    let (s1, s2) = db.split_tablet(PLANE_PUBLIC, s0, &admin).unwrap();
    let (s1a, s1b) = db.split_tablet(PLANE_PUBLIC, s1, &admin).unwrap();
    let (s2a, s2b) = db.split_tablet(PLANE_PUBLIC, s2, &admin).unwrap();
    assert_eq!(db.active_splits(PLANE_PUBLIC).unwrap().len(), 4);

    let snap2 = db.snapshot(&admin).unwrap();
    let cut_sha_4 = snap2.mint_root(dom_scope.clone(), &sha).unwrap();
    let cut_b3_4 = snap2.mint_root(dom_scope.clone(), &b3).unwrap();
    assert_eq!(
        cut_sha_4.root_hash(),
        expected_sha,
        "4-split SHA-256 domain root must match unsplit OrderedProtoMap bit-for-bit"
    );
    assert_eq!(
        cut_b3_4.root_hash(),
        expected_b3,
        "4-split BLAKE3 domain root must match unsplit OrderedProtoMap bit-for-bit"
    );
    // Verify folding reused cold subtrees without scanning all 128 leaf rows!
    assert!(
        cut_sha_4.fold_stats.cold_subtrees_reused > 0,
        "folding must reuse cold subtrees"
    );
    assert!(
        cut_sha_4.fold_stats.blocks_read < 32,
        "folding 4 splits must read far fewer blocks than 128 rows (read {})",
        cut_sha_4.fold_stats.blocks_read
    );

    // Verify 2D Morton box proof AND ordered range proof directly against the 4-split folded root!
    let qbox = MortonBox::new([16, 16], [56, 64]).unwrap();
    let mproof_sha = cut_sha_4.prove_morton_box_2d(&qbox, 8, &sha).unwrap();
    let verified_sha = verify_morton_box_proof(expected_sha, &qbox, &mproof_sha, &sha).unwrap();
    let expected_box = protoarc::query_morton_box(&standalone, &qbox, 8).unwrap();
    assert_eq!(verified_sha.entries, expected_box.entries);

    let mproof_b3 = cut_b3_4.prove_morton_box_2d(&qbox, 8, &b3).unwrap();
    let verified_b3 = verify_morton_box_proof(expected_b3, &qbox, &mproof_b3, &b3).unwrap();
    assert_eq!(verified_b3.entries, expected_box.entries);

    let lo = OrderedKey::from_morton([16, 16]);
    let hi = OrderedKey::from_morton([40, 48]);
    let rproof = cut_sha_4
        .prove_range(
            Bound::Included(lo.as_bytes()),
            Bound::Excluded(hi.as_bytes()),
            &sha,
        )
        .unwrap();
    let r_verified = verify_ordered_range_proof(
        expected_sha,
        Bound::Included(lo.as_bytes()),
        Bound::Excluded(hi.as_bytes()),
        &rproof,
        &sha,
    )
    .unwrap();
    assert!(!r_verified.is_empty());

    // State 3: Merge two cold sub-tablets back together (4 -> 3 -> 2 splits) and re-check parity!
    let _m1 = db.merge_tablets(PLANE_PUBLIC, s1a, s1b, &admin).unwrap();
    let _m2 = db.merge_tablets(PLANE_PUBLIC, s2a, s2b, &admin).unwrap();
    assert_eq!(db.active_splits(PLANE_PUBLIC).unwrap().len(), 2);

    let snap3 = db.snapshot(&admin).unwrap();
    assert_eq!(
        snap3
            .mint_root(dom_scope.clone(), &sha)
            .unwrap()
            .root_hash(),
        expected_sha
    );
    assert_eq!(
        snap3.mint_root(dom_scope, &b3).unwrap().root_hash(),
        expected_b3
    );

    // Mint Entity, Split, Domain, and Global roots at one consistent snapshot and verify via
    // `protoarc-rule` `ProofEnvelope`!
    let global_cut = snap3
        .mint_root(
            RootScope::Global {
                domains: vec![
                    PlacementDomain::new(PLANE_PUBLIC),
                    PlacementDomain::new(PLANE_EU_RESIDENCY),
                    PlacementDomain::new(PLANE_ENCLAVE_NOTES),
                ],
            },
            &sha,
        )
        .unwrap();
    assert_eq!(db.global_roots_computed(), 1);

    let (global_fp, global_env) = global_cut
        .prove_field(&FieldPath::fields(&[1]), &sha)
        .unwrap();
    assert!(protoarc::rule::verify_proof(
        global_cut.root_hash(),
        &global_fp,
        &protoarc::provisional_chunk_config(),
        RedactionMode::None
    ));
    let decoded = protoarc::decode_proof_envelope(&global_env.to_wire_bytes()).unwrap();
    assert!(matches!(decoded, ProofEnvelope::Field(_)));
}

#[test]
fn randomized_splits_deletes_merges_time_travel_and_keccak256_root_invariance() {
    let db = PaDb::open(ClusterConfig::default()).unwrap();
    let pub_auth = AuthContext::new().with_domain(PLANE_PUBLIC);
    let sha = Sha256Alg::new();
    let b3 = Blake3Alg::new();
    let kec = Keccak256Alg::new();

    // Seed 96 points across 2D space [0..256) x [0..256) with deterministic PRNG.
    let mut state = 0x5EED_CAFE_BABE_1234u64;
    let mut next_u64 = || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };

    let mut oracle = OrderedProtoMap::new();
    let mut live_keys: Vec<(u64, u64, u64)> = Vec::new();
    let mut tx = db.begin_write(&pub_auth).unwrap();
    for id in 1u64..=96 {
        let x = next_u64() % 256;
        let y = next_u64() % 256;
        let rec = public_rec(id, x, y);
        let key = rec.morton_key();
        let h = rec.to_proto_node().hash_for(&sha).unwrap();
        oracle = oracle.insert(key.as_bytes(), encode_entity_ptr(h));
        tx.put_record(&rec).unwrap();
        live_keys.push((x, y, id));
    }
    let pre_split_commit = tx.commit(SyncMode::Synced).unwrap();
    let pre_split_root_sha = oracle.root_hash(&sha).unwrap();

    // Dynamically split up to 8 tablets!
    for _ in 0..7 {
        let splits = db.active_splits(PLANE_PUBLIC).unwrap();
        let (hottest, _, _) = splits.into_iter().max_by_key(|(_, _, c)| *c).unwrap();
        let _ = db.split_tablet(PLANE_PUBLIC, hottest, &pub_auth).unwrap();
    }
    assert_eq!(db.active_splits(PLANE_PUBLIC).unwrap().len(), 8);

    // Historical MVCC time-travel snapshot at `pre_split_commit.commit_ts` STILL sees the pre-split
    // tablet and matches `pre_split_root_sha` bit-for-bit!
    let historical = db
        .snapshot_at(pre_split_commit.commit_ts, &pub_auth)
        .unwrap();
    let dom_scope = RootScope::Domain {
        domain: PlacementDomain::new(PLANE_PUBLIC),
    };
    assert_eq!(
        historical
            .mint_root(dom_scope.clone(), &sha)
            .unwrap()
            .root_hash(),
        pre_split_root_sha
    );

    // Delete 40% of rows across splits (triggering Patricia collapses) and insert 20 fresh rows
    // via multi-split 2PC!
    let mut tx2 = db.begin_write(&pub_auth).unwrap();
    for (idx, &(x, y, id)) in live_keys.iter().enumerate() {
        if idx % 5 < 2 {
            let k = OrderedKey::from_morton_with_tie([x, y], id);
            oracle = oracle.remove(k.as_bytes());
            tx2.delete_key(PlacementDomain::new(PLANE_PUBLIC), k.into_bytes())
                .unwrap();
        }
    }
    for id in 97u64..=116 {
        let x = next_u64() % 256;
        let y = next_u64() % 256;
        let rec = public_rec(id, x, y);
        let key = rec.morton_key();
        let h = rec.to_proto_node().hash_for(&sha).unwrap();
        oracle = oracle.insert(key.as_bytes(), encode_entity_ptr(h));
        tx2.put_record(&rec).unwrap();
    }
    let receipt2 = tx2.commit(SyncMode::Synced).unwrap();
    assert!(receipt2.used_two_pc);

    // Verify 8-split folded root matches unsplit oracle across SHA-256, BLAKE3, AND Keccak-256!
    let snap = db.snapshot(&pub_auth).unwrap();
    let cut_sha = snap.mint_root(dom_scope.clone(), &sha).unwrap();
    let cut_b3 = snap.mint_root(dom_scope.clone(), &b3).unwrap();
    let cut_kec = snap.mint_root(dom_scope, &kec).unwrap();
    assert_eq!(cut_sha.root_hash(), oracle.root_hash(&sha).unwrap());
    assert_eq!(cut_b3.root_hash(), oracle.root_hash(&b3).unwrap());
    assert_eq!(cut_kec.root_hash(), oracle.root_hash(&kec).unwrap());

    // Verify 2D Morton box proof across 8 splits against SHA-256, BLAKE3, AND Keccak-256!
    let qbox = MortonBox::new([32, 40], [180, 190]).unwrap();
    let expected = protoarc::query_morton_box(&oracle, &qbox, 12).unwrap();
    let p_sha = cut_sha.prove_morton_box_2d(&qbox, 12, &sha).unwrap();
    let v_sha = verify_morton_box_proof(cut_sha.root_hash(), &qbox, &p_sha, &sha).unwrap();
    assert_eq!(v_sha.entries, expected.entries);

    let p_b3 = cut_b3.prove_morton_box_2d(&qbox, 12, &b3).unwrap();
    let v_b3 = verify_morton_box_proof(cut_b3.root_hash(), &qbox, &p_b3, &b3).unwrap();
    assert_eq!(v_b3.entries, expected.entries);

    let p_kec = cut_kec.prove_morton_box_2d(&qbox, 12, &kec).unwrap();
    let v_kec = verify_morton_box_proof(cut_kec.root_hash(), &qbox, &p_kec, &kec).unwrap();
    assert_eq!(v_kec.entries, expected.entries);
}

#[test]
fn functor_demand_keccak256_backfill_and_cold_folding_across_dynamic_splits() {
    let db = PaDb::open(ClusterConfig::default()).unwrap();
    let pub_auth = AuthContext::new().with_domain(PLANE_PUBLIC);
    let sha = Sha256Alg::new();
    let kec = Keccak256Alg::new();

    // Seed 64 points, then dynamically split into 2 tablets.
    let mut oracle = OrderedProtoMap::new();
    let mut tx = db.begin_write(&pub_auth).unwrap();
    for x in 0u64..8 {
        for y in 0u64..8 {
            let id = x * 8 + y + 1;
            let rec = public_rec(id, x * 24, y * 24);
            let k = rec.morton_key();
            let h = rec.to_proto_node().hash_for(&sha).unwrap();
            oracle = oracle.insert(k.as_bytes(), encode_entity_ptr(h));
            tx.put_record(&rec).unwrap();
        }
    }
    tx.commit(SyncMode::Synced).unwrap();

    let s0 = db.active_splits(PLANE_PUBLIC).unwrap()[0].0;
    let (_s1, _s2) = db.split_tablet(PLANE_PUBLIC, s0, &pub_auth).unwrap();

    // Register dynamic FunctorDemand for Keccak-256 across all active splits -> backfills cold
    // PA3B roots so mint_root(..., &kec) folds coldly in O(S) block reads!
    let ids = db
        .register_index_demand(PLANE_PUBLIC, &kec, &pub_auth)
        .unwrap();
    assert_eq!(ids.len(), 2);

    // Insert 4 more points AFTER registering demand -> maintained automatically via commit_cold_into_tx!
    let mut tx2 = db.begin_write(&pub_auth).unwrap();
    for id in 65u64..=68 {
        let rec = public_rec(id, (id - 64) * 40, (id - 64) * 35);
        let k = rec.morton_key();
        let h = rec.to_proto_node().hash_for(&sha).unwrap();
        oracle = oracle.insert(k.as_bytes(), encode_entity_ptr(h));
        tx2.put_record(&rec).unwrap();
    }
    tx2.commit(SyncMode::Synced).unwrap();

    let dom_scope = RootScope::Domain {
        domain: PlacementDomain::new(PLANE_PUBLIC),
    };
    let snap = db.snapshot(&pub_auth).unwrap();
    let cut_kec = snap.mint_root(dom_scope, &kec).unwrap();
    assert_eq!(cut_kec.root_hash(), oracle.root_hash(&kec).unwrap());
    assert!(
        cut_kec.fold_stats.blocks_read <= 4,
        "pre-demanded Keccak-256 splits must fold coldly in O(S) block reads, read {}",
        cut_kec.fold_stats.blocks_read
    );

    // Release demand (1 -> 0) cleanly.
    assert!(
        db.release_index_demand(PLANE_PUBLIC, AlgorithmId::KECCAK256)
            .unwrap()
    );
}

#[test]
fn verify_split_closures_across_splits_algs_and_chunked_tee_attachments() {
    let db = PaDb::open(ClusterConfig::default()).unwrap();
    let admin = db.full_auth(None);
    let kec = Keccak256Alg::new();

    // Write records including a 12 KiB attachment in `enclave_notes` (forcing `PA3C` chunking
    // under the provisional 4 KiB chunk size) across 3 hard domains.
    let large_attachment = vec![0x5A; 12 * 1024];
    let mut tx = db.begin_write(&admin).unwrap();
    for id in 1u64..=16 {
        tx.put_record(&GeoRecordInput {
            tenant_id: 3,
            record_id: id,
            coord_x: id * 12,
            coord_y: id * 8,
            cohort_flags: 1,
            category: format!("audit-{id}"),
            eu_identity: Some(ResidentIdentityInput {
                legal_name: format!("Subject {id}"),
                national_id: format!("EU-{id:04}"),
                region_code: "DE-BE".into(),
            }),
            enclave_notes: Some(EnclaveNotesInput {
                clinical_summary: format!("Encrypted note {id}"),
                attachment: if id == 1 {
                    large_attachment.clone()
                } else {
                    vec![0xCC; 32]
                },
            }),
        })
        .unwrap();
    }
    tx.commit(SyncMode::Synced).unwrap();

    // Split `public` into 2 tablets and backfill Keccak-256 demand.
    let s0 = db.active_splits(PLANE_PUBLIC).unwrap()[0].0;
    let _ = db.split_tablet(PLANE_PUBLIC, s0, &admin).unwrap();
    db.register_index_demand(PLANE_PUBLIC, &kec, &admin)
        .unwrap();

    // Split `enclave_notes` too so chunked `PA3C` attachments migrate across splits via
    // `hydrate_region_with` + `ProtoArc::dehydrate_with`.
    let e0 = db.active_splits(PLANE_ENCLAVE_NOTES).unwrap()[0].0;
    let _ = db.split_tablet(PLANE_ENCLAVE_NOTES, e0, &admin).unwrap();

    // Read back the 12 KiB chunked attachment cleanly after dynamic split!
    let snap = db.snapshot(&admin).unwrap();
    let ent = snap.entity(12, 8, 1).unwrap().expect("record 1 exists");
    let got_attachment = ent
        .get(&FieldPath::fields(&[geo_fields::ENCLAVE_NOTES, 2]))
        .unwrap();
    assert_eq!(
        got_attachment,
        Some(EntityFieldView::Value(FieldValue::Bytes(Bytes::from(
            large_attachment
        ))))
    );

    // Fail-closed closure verification across all 3 hard domains (covering `PA3B` SHA-256,
    // BLAKE3, Keccak-256, `PA3M`, and AEAD-encrypted `PA3C` chunk trees).
    let pub_verified = db.verify_split_closures(PLANE_PUBLIC, &admin).unwrap();
    let eu_verified = db
        .verify_split_closures(PLANE_EU_RESIDENCY, &admin)
        .unwrap();
    let enc_verified = db
        .verify_split_closures(PLANE_ENCLAVE_NOTES, &admin)
        .unwrap();
    assert!(pub_verified >= 16);
    assert!(eu_verified >= 16);
    assert!(
        enc_verified >= 20,
        "expected PA3B + PA3M + PA3C chunk blocks verified in encrypted domain, got {enc_verified}"
    );
}
