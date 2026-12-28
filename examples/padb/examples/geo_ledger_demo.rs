// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! End-to-end runnable walkthrough of PaDB:
//! - Hard locality over 3 disclosure planes (`public`, `eu_residency`, `enclave_notes`)
//! - Soft locality over a 2D Morton Z-order map (`(coord_x, coord_y, record_id)`)
//! - Dynamic 2D Morton tablet splits & merges with bit-for-bit split-invariant canonical roots
//! - Bounded-stale local follower reads, speculative in-memory COW forks, 2PC, crypto-shredding,
//!   and offline verification of `MortonBoxProof<2>` and `ProofEnvelope` via `protoarc-rule`.

use protoarc::prelude::*;
use protoarc::{MortonBox, verify_morton_box_proof, verify_salted_leaf_proof};
use protoarc_padb_example::{
    AuthContext, ClusterConfig, EnclaveNotesInput, EntityFieldView, GeoRecordInput,
    PLANE_ENCLAVE_NOTES, PLANE_EU_RESIDENCY, PLANE_PUBLIC, PaDb, PlacementDomain,
    ResidentIdentityInput, RootScope, geo_fields,
};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let db = PaDb::open(ClusterConfig {
        clock_epsilon_ns: 2_000_000, // 2 ms simulated TrueTime uncertainty
        ..ClusterConfig::default()
    })?;
    let admin = db.full_auth(Some("eu-central"));

    println!("=== PaDB: Hard Disclosure-Plane Locality + Soft 2D Morton Locality ===\n");

    // 1. Insert a 16x16 grid of multi-plane geo-temporal records across 3 hard disclosure planes.
    let mut tx = db.begin_write(&admin)?;
    let mut next_id = 1u64;
    for x in (0u64..256).step_by(16) {
        for y in (0u64..256).step_by(16) {
            tx.put_record(&GeoRecordInput {
                tenant_id: 7,
                record_id: next_id,
                coord_x: x,
                coord_y: y,
                cohort_flags: if (x + y) % 32 == 0 { 0x03 } else { 0x01 },
                category: format!("zone-{}-{}", x / 64, y / 64),
                eu_identity: Some(ResidentIdentityInput {
                    legal_name: format!("Resident #{next_id}"),
                    national_id: format!("EU-{next_id:06}"),
                    region_code: "DE-BY".into(),
                }),
                enclave_notes: Some(EnclaveNotesInput {
                    clinical_summary: format!("Confidential summary for #{next_id}"),
                    attachment: vec![0xAB; 64],
                }),
            })?;
            next_id += 1;
        }
    }
    let receipt = tx.commit(SyncMode::Synced)?;
    println!(
        "1. Committed 256 multi-plane records across 3 hard domains (2PC={}, commit_ts={}, global_roots_on_write={}).",
        receipt.used_two_pc,
        receipt.commit_ts.0,
        db.global_roots_computed()
    );
    println!(
        "   Domain AEAD ciphertext written: {} bytes (AEAD-sealed + index-blinded).",
        db.domain_encrypted_cipher_bytes(PLANE_ENCLAVE_NOTES)?
    );
    if let Some((salted_root, proof)) = receipt.salted_proofs.values().next() {
        println!(
            "   Cross-domain epoch-salted boundary proof verified: {}",
            verify_salted_leaf_proof(*salted_root, proof)
        );
    }

    // 2. Hard-locality read isolation: public-only caller reads public fields with 0 restricted reads.
    let eu_before = db.domain_metrics(PLANE_EU_RESIDENCY)?.block_reads;
    let enc_before = db.domain_metrics(PLANE_ENCLAVE_NOTES)?.block_reads;
    let public_only = AuthContext::new()
        .with_domain(PLANE_PUBLIC)
        .with_caller_zone("eu-central");
    let pub_snap = db.snapshot(&public_only)?;
    let entity = pub_snap.entity(32, 48, 36)?.expect("record exists");
    assert!(matches!(
        entity.get(&FieldPath::fields(&[geo_fields::EU_IDENTITY]))?,
        Some(EntityFieldView::WithheldStub)
    ));
    assert!(matches!(
        entity.get(&FieldPath::fields(&[geo_fields::ENCLAVE_NOTES]))?,
        Some(EntityFieldView::WithheldStub)
    ));
    assert_eq!(
        db.domain_metrics(PLANE_EU_RESIDENCY)?.block_reads,
        eu_before
    );
    assert_eq!(
        db.domain_metrics(PLANE_ENCLAVE_NOTES)?.block_reads,
        enc_before
    );
    println!(
        "2. Hard locality verified: public-only read returned WithheldStub with 0 reads on eu_residency/enclave_notes."
    );

    // 3. Dynamically split the public 2D Morton keyspace into 4 Z-order tablets.
    let sha = Sha256Alg::new();
    let root_before_split = db
        .snapshot(&admin)?
        .mint_root(
            RootScope::Domain {
                domain: PlacementDomain::new(PLANE_PUBLIC),
            },
            &sha,
        )?
        .root_hash();

    let s0 = db.active_splits(PLANE_PUBLIC)?[0].0;
    let (s1, s2) = db.split_tablet(PLANE_PUBLIC, s0, &admin)?;
    let (_s1a, _s1b) = db.split_tablet(PLANE_PUBLIC, s1, &admin)?;
    let (s2a, s2b) = db.split_tablet(PLANE_PUBLIC, s2, &admin)?;
    let splits = db.active_splits(PLANE_PUBLIC)?;
    println!(
        "3. Dynamically split `public` 2D Morton keyspace into {} tablets: {:?}",
        splits.len(),
        splits
            .iter()
            .map(|(id, _, cnt)| format!("split#{}({cnt} rows)", id.0))
            .collect::<Vec<_>>()
    );

    // 4. Soft-locality 2D Morton bounding-box query + bounded-stale local follower read!
    db.clock().advance(10_000_000);
    db.heartbeat_safe_time();
    let stale_snap = db.snapshot_bounded_stale(1_000_000, &public_only)?;
    let query_box = MortonBox::new([0, 0], [48, 48]).unwrap();
    let box_res = stale_snap.query_morton_box_2d(PLANE_PUBLIC, &query_box, 8)?;
    println!(
        "4. Soft-locality 2D Morton box [0..=48] x [0..=48]: {} matches, touched {}/{} splits, served_by_follower={}.",
        box_res.entries.len(),
        box_res.splits_touched,
        box_res.total_splits,
        box_res.served_by_follower
    );

    // 5. Split-invariant canonical domain root + offline MortonBoxProof<2> verification!
    let domain_cut = db.snapshot(&admin)?.mint_root(
        RootScope::Domain {
            domain: PlacementDomain::new(PLANE_PUBLIC),
        },
        &sha,
    )?;
    assert_eq!(domain_cut.root_hash(), root_before_split);
    let box_proof = domain_cut.prove_morton_box_2d(&query_box, 8, &sha)?;
    let verified = verify_morton_box_proof(domain_cut.root_hash(), &query_box, &box_proof, &sha)?;
    assert_eq!(verified.entries.len(), box_res.entries.len());
    println!(
        "5. Split-invariant domain root matched pre-split root bit-for-bit (folded {} splits reading {} blocks, reusing {} cold subtrees); MortonBoxProof<2> verified {} entries offline.",
        domain_cut.fold_stats.splits_folded,
        domain_cut.fold_stats.blocks_read,
        domain_cut.fold_stats.cold_subtrees_reused,
        verified.entries.len()
    );

    // 6. Dynamic FunctorDemand (Keccak-256 backfill across 4 splits) + fail-closed closure audit!
    let kec = Keccak256Alg::new();
    let kec_ids = db.register_index_demand(PLANE_PUBLIC, &kec, &admin)?;
    let kec_cut = db.snapshot(&admin)?.mint_root(
        RootScope::Domain {
            domain: PlacementDomain::new(PLANE_PUBLIC),
        },
        &kec,
    )?;
    let kec_proof = kec_cut.prove_morton_box_2d(&query_box, 8, &kec)?;
    let kec_verified = verify_morton_box_proof(kec_cut.root_hash(), &query_box, &kec_proof, &kec)?;
    assert_eq!(kec_verified.entries.len(), box_res.entries.len());
    let verified_pub_blocks = db.verify_split_closures(PLANE_PUBLIC, &admin)?;
    let verified_enc_blocks = db.verify_split_closures(PLANE_ENCLAVE_NOTES, &admin)?;
    assert!(db.release_index_demand(PLANE_PUBLIC, AlgorithmId::KECCAK256)?);
    println!(
        "6. Dynamic FunctorDemand backfilled Keccak-256 across {} splits (cold fold read {} blocks, verified {} box matches); fail-closed verify_closure audited {} public blocks and {} AEAD-encrypted blocks.",
        kec_ids.len(),
        kec_cut.fold_stats.blocks_read,
        kec_verified.entries.len(),
        verified_pub_blocks,
        verified_enc_blocks
    );

    // Merge two sibling splits back together and confirm root invariance holds across merges too!
    let _merged = db.merge_tablets(PLANE_PUBLIC, s2a, s2b, &admin)?;
    let root_after_merge = db
        .snapshot(&admin)?
        .mint_root(
            RootScope::Domain {
                domain: PlacementDomain::new(PLANE_PUBLIC),
            },
            &sha,
        )?
        .root_hash();
    assert_eq!(root_after_merge, root_before_split);

    // 7. Independent crypto-shredding of `enclave_notes` (H5): public & EU remain intact + provable!
    db.shred_domain(PLANE_ENCLAVE_NOTES)?;
    assert!(
        db.snapshot(&admin)?
            .query_morton_box_2d(PLANE_ENCLAVE_NOTES, &query_box, 8)
            .is_err()
    );
    let pub_after_shred = db.snapshot(&public_only)?.mint_root(
        RootScope::Entity {
            domain: PlacementDomain::new(PLANE_PUBLIC),
            coord_x: 32,
            coord_y: 48,
            record_id: 36,
        },
        &sha,
    )?;
    let (fp, env) =
        pub_after_shred.prove_field(&FieldPath::fields(&[geo_fields::CATEGORY]), &sha)?;
    let env_bytes = env.to_wire_bytes();
    let decoded = protoarc::decode_proof_envelope(&env_bytes)?;
    assert!(matches!(decoded, ProofEnvelope::Field(_)));
    assert!(protoarc::rule::verify_proof(
        pub_after_shred.root_hash(),
        &fp,
        &protoarc::provisional_chunk_config(),
        RedactionMode::None
    ));
    println!(
        "7. Crypto-shredded `enclave_notes` permanently; `public` entity ProofEnvelope ({} B) still verifies offline via protoarc-rule.",
        env_bytes.len()
    );

    Ok(())
}
