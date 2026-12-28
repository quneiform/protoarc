// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Hard-locality acceptance suite (H1–H5) over ProtoArc disclosure planes:
//! - Fail-closed domain routing and zone placement
//! - Zero cross-domain deduplication (`try_retain` isolated per domain)
//! - Zero unauthorized store reads (verified via exact block-read counters)
//! - Mixed-plane inline block refusal (H4) + epoch-salted cross-domain boundaries
//! - Independent crypto-shredding (H5) preserving other domains and offline proofs.

use std::collections::BTreeMap;

use protoarc::prelude::*;
use protoarc::{OrderedKey, verify_salted_leaf_proof};
use protoarc_padb_example::{
    AuthContext, ClusterConfig, DomainPolicy, EnclaveNotesInput, EntityFieldView, GeoRecordInput,
    PLANE_ENCLAVE_NOTES, PLANE_EU_RESIDENCY, PLANE_PUBLIC, PaDb, PaDbError, PlacementDomain,
    ResidentIdentityInput, RootScope, geo_fields, validate_no_mixed_plane_inline,
};

fn sample_record(id: u64, x: u64, y: u64, shared_payload: &str) -> GeoRecordInput {
    GeoRecordInput {
        tenant_id: 1,
        record_id: id,
        coord_x: x,
        coord_y: y,
        cohort_flags: 0x05,
        category: shared_payload.to_string(),
        eu_identity: Some(ResidentIdentityInput {
            legal_name: shared_payload.to_string(),
            national_id: format!("EU-{id:05}"),
            region_code: "DE-BE".into(),
        }),
        enclave_notes: Some(EnclaveNotesInput {
            clinical_summary: shared_payload.to_string(),
            attachment: shared_payload.as_bytes().to_vec(),
        }),
    }
}

#[test]
fn h1_h2_fail_closed_domain_routing_and_zone_placement() {
    // H1/H2: Replica placed in disallowed zone is refused fail-closed.
    let bad_policy = DomainPolicy {
        allowed_zones: vec!["eu-central".into()],
        soft_shard_count: 4,
        ..DomainPolicy::eu_residency_default()
    };
    let counters = std::sync::Arc::new(protoarc_padb_example::DomainCounters::new(4));
    let err =
        protoarc_padb_example::DomainReplicaStore::new(&bad_policy, "us-east", None, counters)
            .err()
            .expect("us-east replica must be refused for EU residency domain");
    assert!(matches!(err, PaDbError::HardLocalityViolation { .. }));

    // H2: Unauthorized writer attempting to write `eu_residency` or `enclave_notes` fails closed
    // with 0 blocks written to restricted stores.
    let db = PaDb::open(ClusterConfig::default()).unwrap();
    let pub_only = AuthContext::new().with_domain(PLANE_PUBLIC);

    let eu_writes_before = db.domain_metrics(PLANE_EU_RESIDENCY).unwrap().block_writes;
    let enc_writes_before = db.domain_metrics(PLANE_ENCLAVE_NOTES).unwrap().block_writes;

    let mut tx = db.begin_write(&pub_only).unwrap();
    let err = tx
        .put_record(&sample_record(1, 10, 20, "sensitive"))
        .unwrap_err();
    assert!(matches!(err, PaDbError::HardLocalityViolation { .. }));

    assert_eq!(
        db.domain_metrics(PLANE_EU_RESIDENCY).unwrap().block_writes,
        eu_writes_before
    );
    assert_eq!(
        db.domain_metrics(PLANE_ENCLAVE_NOTES).unwrap().block_writes,
        enc_writes_before
    );

    // Direct cross-domain replica routing guard fails closed.
    let route_err = db
        .check_replica_domain_guard(PLANE_PUBLIC, PLANE_EU_RESIDENCY)
        .unwrap_err();
    assert!(matches!(route_err, PaDbError::HardLocalityViolation { .. }));
}

#[test]
fn h2_zero_unauthorized_store_reads_and_stub_projection() {
    let db = PaDb::open(ClusterConfig::default()).unwrap();
    let admin = db.full_auth(Some("eu-central"));

    let mut tx = db.begin_write(&admin).unwrap();
    tx.put_record(&sample_record(42, 16, 32, "alpha")).unwrap();
    let receipt = tx.commit(SyncMode::Synced).unwrap();
    assert!(receipt.used_two_pc);

    // Verify epoch-salted cross-domain boundary proofs for both restricted planes.
    assert_eq!(receipt.salted_proofs.len(), 2);
    for (salted_root, proof) in receipt.salted_proofs.values() {
        assert!(verify_salted_leaf_proof(*salted_root, proof));
    }

    // Read using public-only credentials: must read public fields, return WithheldStub for EU and
    // enclave fields, and execute EXACTLY 0 block reads on both restricted domain stores!
    let eu_before = db.domain_metrics(PLANE_EU_RESIDENCY).unwrap().block_reads;
    let enc_before = db.domain_metrics(PLANE_ENCLAVE_NOTES).unwrap().block_reads;

    let pub_only = AuthContext::new().with_domain(PLANE_PUBLIC);
    let snap = db.snapshot(&pub_only).unwrap();
    let ent = snap.entity(16, 32, 42).unwrap().expect("entity exists");

    assert_eq!(
        ent.get(&FieldPath::fields(&[geo_fields::CATEGORY]))
            .unwrap(),
        Some(EntityFieldView::Value(FieldValue::string("alpha")))
    );
    assert_eq!(
        ent.get(&FieldPath::fields(&[geo_fields::EU_IDENTITY]))
            .unwrap(),
        Some(EntityFieldView::WithheldStub)
    );
    assert_eq!(
        ent.get(&FieldPath::fields(&[geo_fields::ENCLAVE_NOTES]))
            .unwrap(),
        Some(EntityFieldView::WithheldStub)
    );
    // Zero unauthorized reads!
    assert_eq!(
        db.domain_metrics(PLANE_EU_RESIDENCY).unwrap().block_reads,
        eu_before
    );
    assert_eq!(
        db.domain_metrics(PLANE_ENCLAVE_NOTES).unwrap().block_reads,
        enc_before
    );

    // Attempting to read `enclave_notes` without its `ClassEpochKey` fails closed!
    let missing_key_auth = AuthContext::new()
        .with_domain(PLANE_PUBLIC)
        .with_domain(PLANE_ENCLAVE_NOTES);
    let err = db
        .snapshot(&missing_key_auth)
        .unwrap()
        .entity(16, 32, 42)
        .unwrap_err();
    assert!(matches!(err, PaDbError::HardLocalityViolation { .. }));

    // Attempting to read `enclave_notes` with a forged/wrong-epoch `ClassEpochKey` fails closed
    // at cryptographic AEAD authentication!
    let wrong_key = protoarc::ClassEpochKey::derive(&[0xFF; 32], PLANE_ENCLAVE_NOTES, 99);
    let forged_key_auth = AuthContext::new()
        .with_domain(PLANE_PUBLIC)
        .with_domain_key(PLANE_ENCLAVE_NOTES, wrong_key);
    let auth_err = db
        .snapshot(&forged_key_auth)
        .unwrap()
        .entity(16, 32, 42)
        .unwrap_err();
    assert!(
        auth_err
            .to_string()
            .contains("AEAD authentication tag mismatch"),
        "expected AEAD authentication failure for forged ClassEpochKey, got: {auth_err}"
    );
}

#[test]
fn h3_zero_cross_domain_deduplication() {
    let db = PaDb::open(ClusterConfig::default()).unwrap();
    let admin = db.full_auth(None);

    // Create two byte-identical `ProtoNode`s and persist one ONLY into `eu_residency`.
    let identical_node = ProtoNode::new(
        RedactionMode::None,
        BTreeMap::from([(1, FieldValue::string("identical-secret-payload"))]),
        Vec::new(),
    );
    let block_hash = identical_node.hash_for(&Sha256Alg::new()).unwrap();
    let key = OrderedKey::from_morton_with_tie([8, 8], 100);

    let mut tx = db.begin_write(&admin).unwrap();
    tx.put_domain_node(
        PlacementDomain::new(PLANE_EU_RESIDENCY),
        key.into_bytes(),
        identical_node,
    )
    .unwrap();
    tx.commit(SyncMode::Synced).unwrap();

    // Present in `eu_residency`, strictly ABSENT (`false`) in `public` and `enclave_notes`!
    assert!(
        db.try_retain_in_domain(PLANE_EU_RESIDENCY, &block_hash)
            .unwrap()
    );
    assert!(!db.try_retain_in_domain(PLANE_PUBLIC, &block_hash).unwrap());
    assert!(
        !db.try_retain_in_domain(PLANE_ENCLAVE_NOTES, &block_hash)
            .unwrap()
    );
}

#[test]
fn h4_mixed_plane_inline_block_refused_fail_closed() {
    let db = PaDb::open(ClusterConfig::default()).unwrap();
    let admin = db.full_auth(None);

    // Construct an unsplit `GeoRecord` carrying both `public` (field 1) and `eu_residency`
    // (field 7) inline in one `ProtoNode`.
    let mixed = sample_record(7, 4, 4, "mixed").to_proto_node();

    // Direct validator rejects inline cross-plane payload.
    let err =
        validate_no_mixed_plane_inline(db.sieve(), &PlacementDomain::new(PLANE_PUBLIC), &mixed)
            .unwrap_err();
    assert!(matches!(
        err,
        PaDbError::MixedPlaneInlineBlock {
            field_number: geo_fields::EU_IDENTITY,
            ..
        }
    ));

    // Transaction staging rejects it too.
    let mut tx = db.begin_write(&admin).unwrap();
    let tx_err = tx
        .put_domain_node(
            PlacementDomain::new(PLANE_PUBLIC),
            OrderedKey::from_morton_with_tie([4, 4], 7).into_bytes(),
            mixed,
        )
        .unwrap_err();
    assert!(matches!(tx_err, PaDbError::MixedPlaneInlineBlock { .. }));
}

#[test]
fn h5_independent_crypto_shredding_preserves_other_domains_and_proofs() {
    let db = PaDb::open(ClusterConfig::default()).unwrap();
    let admin = db.full_auth(None);

    let mut tx = db.begin_write(&admin).unwrap();
    tx.put_record(&sample_record(99, 64, 96, "clinical-cohort-A"))
        .unwrap();
    tx.commit(SyncMode::Synced).unwrap();
    assert!(
        db.domain_encrypted_cipher_bytes(PLANE_ENCLAVE_NOTES)
            .unwrap()
            > 0
    );

    // Shred `enclave_notes`: permanently unreadable, 0 encrypted cipher bytes left.
    db.shred_domain(PLANE_ENCLAVE_NOTES).unwrap();
    let shred_err = db.snapshot(&admin).unwrap().entity(64, 96, 99).unwrap_err();
    assert!(matches!(shred_err, PaDbError::DomainShredded(_)));

    // `public` and `eu_residency` continue serving reads and generating valid `protoarc-rule`
    // proofs completely unaffected!
    let pub_eu_auth = AuthContext::new()
        .with_domain(PLANE_PUBLIC)
        .with_domain(PLANE_EU_RESIDENCY);
    let snap = db.snapshot(&pub_eu_auth).unwrap();
    let ent = snap.entity(64, 96, 99).unwrap().expect("still readable");
    assert_eq!(
        ent.get(&FieldPath::fields(&[geo_fields::CATEGORY]))
            .unwrap(),
        Some(EntityFieldView::Value(FieldValue::string(
            "clinical-cohort-A"
        )))
    );
    assert_eq!(
        ent.get(&FieldPath::fields(&[geo_fields::EU_IDENTITY, 2]))
            .unwrap(),
        Some(EntityFieldView::Value(FieldValue::string("EU-00099")))
    );
    assert_eq!(
        ent.get(&FieldPath::fields(&[geo_fields::ENCLAVE_NOTES]))
            .unwrap(),
        Some(EntityFieldView::WithheldStub)
    );

    let sha = Sha256Alg::new();
    let cut = snap
        .mint_root(
            RootScope::Entity {
                domain: PlacementDomain::new(PLANE_EU_RESIDENCY),
                coord_x: 64,
                coord_y: 96,
                record_id: 99,
            },
            &sha,
        )
        .unwrap();
    let (fp, env) = cut.prove_field(&FieldPath::fields(&[2]), &sha).unwrap();
    assert!(protoarc::rule::verify_proof(
        cut.root_hash(),
        &fp,
        &protoarc::provisional_chunk_config(),
        RedactionMode::None
    ));
    let wire = env.to_wire_bytes();
    assert!(matches!(
        protoarc::decode_proof_envelope(&wire).unwrap(),
        ProofEnvelope::Field(_)
    ));
}

#[test]
fn h2_encrypted_bucket_cache_never_bypasses_forged_key_after_authorized_read() {
    let db = PaDb::open(ClusterConfig::default()).unwrap();
    let admin = db.full_auth(None);

    let mut tx = db.begin_write(&admin).unwrap();
    tx.put_record(&sample_record(42, 12, 34, "strict-enclave-secret"))
        .unwrap();
    tx.commit(SyncMode::Synced).unwrap();

    // 1. Authorized caller reads the domain-encrypted record (populating any per-snapshot cache).
    let ok_snap = db.snapshot(&admin).unwrap();
    let ent = ok_snap.entity(12, 34, 42).unwrap().expect("readable");
    assert_eq!(
        ent.get(&FieldPath::fields(&[geo_fields::ENCLAVE_NOTES, 1]))
            .unwrap(),
        Some(EntityFieldView::Value(FieldValue::string(
            "strict-enclave-secret"
        )))
    );
    drop(ok_snap);

    // 2. Subsequent caller presenting a forged ClassEpochKey MUST STILL fail closed with zero
    //    cross-snapshot bucket cache leakage!
    let forged_key = protoarc::ClassEpochKey::derive(&[0x00; 32], PLANE_ENCLAVE_NOTES, 1);
    let forged_auth = AuthContext::new()
        .with_domain(PLANE_PUBLIC)
        .with_domain_key(PLANE_ENCLAVE_NOTES, forged_key);
    let forged_snap = db.snapshot(&forged_auth).unwrap();
    assert!(
        forged_snap.entity(12, 34, 42).is_err(),
        "forged ClassEpochKey must fail closed even immediately after an authorized read"
    );
}

#[test]
fn single_store_flavors_selective_hydration_and_native_disk_parity() {
    let base_dir = std::env::temp_dir().join(format!(
        "protoarc-padb-single-store-test-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&base_dir);

    let configs = [
        ClusterConfig::single_store_in_memory(),
        ClusterConfig::single_store_sqlite(base_dir.join("sqlite")),
        ClusterConfig::single_store_fjall(base_dir.join("fjall")),
    ];

    for cfg in configs {
        let db = PaDb::open(cfg).unwrap();
        let admin = db.full_auth(Some("local"));
        let pub_auth = AuthContext::new()
            .with_domain(PLANE_PUBLIC)
            .with_caller_zone("local");

        let mut tx = db.begin_write(&admin).unwrap();
        tx.put_record(&sample_record(1, 8, 16, "local-secret-1"))
            .unwrap();
        tx.put_record(&sample_record(2, 24, 32, "local-secret-2"))
            .unwrap();
        tx.commit(SyncMode::Synced).unwrap();

        // Public-only caller sees public fields, withholds restricted subtrees, and reads only
        // the top PA3M entity block (zero child block reads for withheld subtrees).
        let snap_pub = db.snapshot(&pub_auth).unwrap();
        let m_before = db.domain_metrics(PLANE_PUBLIC).unwrap().block_reads;
        let e_pub = snap_pub.entity(8, 16, 1).unwrap().unwrap();
        let reads_pub = db.domain_metrics(PLANE_PUBLIC).unwrap().block_reads - m_before;
        assert_eq!(e_pub.withheld_fields().len(), 2);
        assert_eq!(
            e_pub
                .get(&FieldPath::fields(&[geo_fields::ENCLAVE_NOTES, 1]))
                .unwrap(),
            Some(EntityFieldView::WithheldStub)
        );
        // Native disk providers resolve the index key with 0 PA3B block reads, reading strictly 1
        // PA3M top entity block; MemProvider reads 1 PA3B root + 1 PA3M top block (never the 2
        // restricted child subtrees).
        assert!(reads_pub <= 2, "unexpected block reads: {reads_pub}");

        // Full admin caller hydrates all 3 planes cleanly.
        let snap_all = db.snapshot(&admin).unwrap();
        let e_all = snap_all.entity(8, 16, 1).unwrap().unwrap();
        assert!(e_all.withheld_fields().is_empty());
        assert_eq!(
            e_all
                .get(&FieldPath::fields(&[geo_fields::ENCLAVE_NOTES, 1]))
                .unwrap(),
            Some(EntityFieldView::Value(FieldValue::string("local-secret-1")))
        );

        let qbox = protoarc::MortonBox::new([0, 0], [40, 40]).unwrap();
        let res = snap_pub
            .query_morton_box_2d(PLANE_PUBLIC, &qbox, 4)
            .unwrap();
        assert_eq!(res.entries.len(), 2);
        assert!(db.verify_split_closures(PLANE_PUBLIC, &pub_auth).unwrap() >= 3);
    }

    let _ = std::fs::remove_dir_all(&base_dir);
}
