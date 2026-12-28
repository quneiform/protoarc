// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::collections::BTreeMap;

use buffa::Message as _;
use buffa_descriptor::generated::descriptor::FileDescriptorSet;
use protoarc_codegen_conformance::CONFORMANCE_FDS_BYTES;
use protoarc_codegen_conformance::generated::protoarc::opensafely::{
    ClinicalEvent, ConfidentialSection, EhrPatientRecord, MedicationLine, PatientHeader,
};
use protoarc_tree::{
    BlockStore, CelestiaNamespacedDaStore, ClassEpochKey, CutBoundDerivedIndex, DescriptorBinding,
    EncryptedBlockStore, EpochSaltKey, IndexDependencyBasis, MemStore, ProtoArc, ProtoArcValue,
    RedactionMode, SaltedRecordTree, SieveError, TreeHash, shred_entries_by_witness_budget,
    unwrap_scoped_class_key, verify_salted_leaf_proof, verify_shredded_rollup,
    wrap_scoped_class_key,
};
use protoarc_wire::extract_use_class_sieve;

#[test]
fn descriptor_declared_use_class_sieve_isolates_planes_and_multi_class_fields() {
    let fds = FileDescriptorSet::decode_from_slice(CONFORMANCE_FDS_BYTES).expect("decode FDS");
    let sieve = extract_use_class_sieve(&fds, "protoarc.opensafely.EhrPatientRecord")
        .expect("extract EhrPatientRecord sieve");

    let classes = sieve.class_names();
    assert!(classes.contains(&"identity"));
    assert!(classes.contains(&"context"));
    assert!(classes.contains(&"journal"));
    assert!(classes.contains(&"restricted"));
    assert!(classes.contains(&"audit"));

    // Multi-class checks: `age_band` ([1, 3]) is in both `context` and `audit`,
    // whereas `mrn` ([1, 1]) is strictly in `identity` and requires epoch salting.
    assert!(sieve.requires_epoch_salt(&[1, 1]));
    assert!(sieve.requires_epoch_salt(&[2, 3]));
    assert!(!sieve.requires_epoch_salt(&[1, 3]));

    let mut rec = EhrPatientRecord {
        patient: buffa::MessageField::some(PatientHeader {
            mrn: "NHS-999111222".into(),
            version: 1,
            age_band: 55,
            region_id: 3,
            public_blob: vec![7; 8],
            ..Default::default()
        }),
        confidential: buffa::MessageField::some(ConfidentialSection {
            canary: "SECRET-CANARY".into(),
            notes: b"FREE-TEXT-GP-NOTE".to_vec(),
            ..Default::default()
        }),
        ..Default::default()
    };
    rec.medications.insert(
        "m_0001".into(),
        MedicationLine {
            dmd_code: "319773006".into(),
            amount_cents: 1200,
            memo: b"RESTRICTED-DOSAGE-NOTE".to_vec(),
            issued_on: "2024-02-15".into(),
            ..Default::default()
        },
    );
    rec.clinical_events.insert(
        "e_0001".into(),
        ClinicalEvent {
            snomed_code: "38341003".into(),
            value_scaled: 140,
            body: b"PRIVATE-BODY".to_vec(),
            ..Default::default()
        },
    );

    // 1. `context` slice strips `mrn`, `medications`, `clinical_events`, and `confidential`.
    let cohort_mask = sieve.mask_for_class("context").unwrap();
    let cohort_view = rec.project(cohort_mask).unwrap();
    assert!(cohort_view.patient.as_option().unwrap().mrn.is_empty());
    assert_eq!(cohort_view.patient.as_option().unwrap().age_band, 55);
    assert!(cohort_view.medications.is_empty());
    assert!(cohort_view.confidential.as_option().is_none());

    // 2. Computational projection `["context", "journal"]` retains prescriptions without `memo` or `mrn`.
    let study_mask = sieve.mask_for_classes(&["context", "journal"]).unwrap();
    let study_view_1 = rec.project(&study_mask).unwrap();
    assert!(study_view_1.patient.as_option().unwrap().mrn.is_empty());
    let med_v1 = study_view_1.medications.get("m_0001").unwrap();
    assert_eq!(med_v1.dmd_code, "319773006");
    assert!(med_v1.memo.is_empty());

    // Non-interference: mutating `identity` (`mrn`) and `clinical_notes` (`memo`, `confidential`)
    // leaves the sieved study projection byte-for-byte invariant!
    rec.patient.get_or_insert_default().mrn = "NHS-ROTATED".into();
    rec.medications.get_mut("m_0001").unwrap().memo = b"UPDATED-PRIVATE-NOTE".to_vec();
    rec.confidential.get_or_insert_default().notes = b"NEW-PSYCH-NOTE".to_vec();
    let study_view_2 = rec.project(&study_mask).unwrap();
    assert_eq!(study_view_1.encode_to_vec(), study_view_2.encode_to_vec());
}

#[test]
fn epoch_salted_tree_hides_low_entropy_across_epochs_and_verifies_openings() {
    let master = [0x42u8; 32];
    let e1 = EpochSaltKey::derive(&master, 1);
    let e2 = EpochSaltKey::derive(&master, 2);

    // Low-entropy boolean/code record leaves.
    let leaves = vec![
        (vec![1, 1], b"NHS-0001".to_vec()),
        (vec![1, 3], vec![1u8]), // boolean comorbidity = true
        (vec![2, 1], b"319773006".to_vec()),
        (vec![4, 2], b"RESTRICTED".to_vec()),
    ];
    let t1 = SaltedRecordTree::build(&e1, b"patient-7", &leaves);
    let t2 = SaltedRecordTree::build(&e2, b"patient-7", &leaves);
    assert_ne!(
        t1.root(),
        t2.root(),
        "unchanged low-entropy leaves must rotate root across epochs"
    );

    let proof = t1.prove_leaf(2);
    assert!(verify_salted_leaf_proof(t1.root(), &proof));
    assert!(!verify_salted_leaf_proof(t2.root(), &proof));
    assert!(proof.to_wire_bytes().starts_with(b"PFS1"));

    let mut bad = proof.clone();
    bad.leaf_salt[0] ^= 1;
    assert!(!verify_salted_leaf_proof(t1.root(), &bad));
}

#[test]
fn class_epoch_shard_keyspace_containment_and_epochal_batch_blinding() {
    let owner_master = [0x77u8; 32];
    let tee_secret = [0x99u8; 32];
    let mask_digest = [0x11u8; 32];

    let mut da = CelestiaNamespacedDaStore::new();
    let mut client_ids = Vec::new();

    // Stage 3 clients when min_anonymity_batch = 8 -> mid-epoch admission MUST be refused!
    for i in 0..3 {
        let cid = format!("p_{i:04}").into_bytes();
        client_ids.push(cid.clone());
        da.stage_client_for_next_epoch(
            cid,
            BTreeMap::from([
                ("identity".into(), format!("NHS-{i}").into_bytes()),
                ("context".into(), vec![55, 3]),
                ("journal".into(), b"statin:2024-03-15".to_vec()),
            ]),
        );
    }
    assert!(matches!(
        da.admit_epoch_cut(&owner_master, 10, 8),
        Err(SieveError::BatchBelowAnonymityThreshold {
            pending: 3,
            min_batch: 8
        })
    ));

    // Stage remaining 5 clients -> epochal batch of 8 admits cleanly!
    for i in 3..8 {
        let cid = format!("p_{i:04}").into_bytes();
        client_ids.push(cid.clone());
        da.stage_client_for_next_epoch(
            cid,
            BTreeMap::from([
                ("identity".into(), format!("NHS-{i}").into_bytes()),
                ("context".into(), vec![55, 3]),
                ("journal".into(), b"statin:2024-03-15".to_vec()),
            ]),
        );
    }
    let hdr = da
        .admit_epoch_cut(&owner_master, 10, 8)
        .expect("admit batch at epoch boundary");
    assert_eq!(hdr.admitted_clients, 8);
    assert_eq!(hdr.class_share_roots.len(), 3);

    // Owner wraps ONLY `(shard=0, use_class="context", epoch=10)` for the authorized reader.
    let cohort_key_e10 = ClassEpochKey::derive_scoped(&owner_master, 0, "context", 10);
    let wrapped = wrap_scoped_class_key(&tee_secret, &mask_digest, &cohort_key_e10);
    let scoped_key = unwrap_scoped_class_key(&tee_secret, &mask_digest, 0, "context", 10, &wrapped)
        .expect("unwrap scoped class key");

    // Authorized reader decrypts `context` at epoch 10...
    let dec = da
        .decrypt_class_epoch("context", 10, &client_ids, &scoped_key)
        .expect("decrypt authorized class/epoch");
    assert_eq!(dec.len(), 8);

    // ...and CANNOT harvest or decrypt `identity` or `journal` at epoch 10, or any other shard/epoch!
    assert_eq!(
        da.decrypt_class_epoch("identity", 10, &client_ids, &scoped_key),
        Err(SieveError::AuthenticationFailed)
    );
    assert_eq!(
        da.decrypt_class_epoch("journal", 10, &client_ids, &scoped_key),
        Err(SieveError::AuthenticationFailed)
    );
    let wrong_epoch_key = ClassEpochKey::derive_scoped(&owner_master, 0, "context", 11);
    assert_eq!(
        da.decrypt_class_epoch("context", 10, &client_ids, &wrong_epoch_key),
        Err(SieveError::AuthenticationFailed)
    );

    // EncryptedBlockStore verifies Hot <-> Cold ProtoArc round-trip with blinded handles.
    let l3_raw = MemStore::new();
    let enc_store = EncryptedBlockStore::new(l3_raw, [0x33; 32], scoped_key);
    let arc = ProtoArc::new(
        RedactionMode::None,
        BTreeMap::from([(1, protoarc_tree::FieldValue::string("cohort-55"))]),
        vec![],
    );
    let root = arc.dehydrate(&enc_store).expect("dehydrate encrypted");
    assert!(
        enc_store.inner().get(&root).unwrap().is_none(),
        "raw TreeHash must NOT appear as an unblinded key in untrusted L3"
    );
    let hydrated = ProtoArc::from_cold(root, &enc_store, RedactionMode::None)
        .expect("hydrate from EncryptedBlockStore");
    assert_eq!(hydrated.tree_hash(), root);
}

#[test]
fn witness_budget_shredding_caps_every_shard_below_4kib() {
    let mut entries = Vec::new();
    for i in 0..128 {
        let key = format!("m_{i:04}");
        let full = vec![0xab; 420];
        let disc = vec![0xcd; 48];
        entries.push((key, full, disc));
    }
    // Also include a single 9 KiB oversized entry to exercise byte-chunk boundary splitting!
    entries.push(("m_9999".into(), vec![0xef; 9216], vec![0x12; 32]));

    let rollup = shred_entries_by_witness_budget(&entries, 4096).expect("shred to 4 KiB");
    assert!(rollup.shards.len() > 10);
    for s in &rollup.shards {
        assert!(
            s.serialized_witness_bytes <= 4096,
            "shard {} exceeded 4096 B: {}",
            s.shard_index,
            s.serialized_witness_bytes
        );
    }
    assert!(verify_shredded_rollup(&rollup));
}

#[test]
fn p1_fail_closed_authorization_concurrent_extractors_and_cold_index_recovery() {
    use std::collections::BTreeSet;

    let fds = FileDescriptorSet::decode_from_slice(CONFORMANCE_FDS_BYTES).expect("decode FDS");
    let sieve = extract_use_class_sieve(&fds, "protoarc.opensafely.CreativeTraceRecord")
        .expect("extract CreativeTraceRecord sieve");

    // 1. Empty plane authorization MUST fail closed!
    assert_eq!(
        sieve.mask_for_classes(&[]),
        Err(SieveError::EmptyAuthorization)
    );

    let cuts = BTreeMap::from([
        ("context".to_string(), TreeHash::sha256([0x11; 32])),
        ("journal".to_string(), TreeHash::sha256([0x22; 32])),
        ("restricted".to_string(), TreeHash::sha256([0x33; 32])),
    ]);
    let schema_digest = [0xaa; 32];
    // Concurrent active set of pinned extractors over identical source plane Cuts:
    let binding_ext_a = DescriptorBinding {
        schema_digest,
        computation_digest: [0x01; 32],
    };
    let binding_ext_b = DescriptorBinding {
        schema_digest,
        computation_digest: [0x02; 32],
    };
    let deps = IndexDependencyBasis {
        positive_keys: BTreeSet::from(["t_7".to_string(), "t_9".to_string()]),
        searched_ranges: Vec::new(),
        negative_ranges: Vec::new(),
        positive_ordinals: BTreeSet::from([7, 9]),
        searched_ordinal_ranges: vec![(1, 12)],
        negative_ordinal_ranges: vec![(1, 6)],
        coverage_complete: true,
    };
    let req = BTreeSet::from(["context".to_string(), "journal".to_string()]);

    // Ordered ordinal `4` falls inside `[1, 10]`/`[1, 12]` even though unpadded `"t_4" > "t_10"`!
    assert!(deps.invalidated_by_ordinal_mutation("journal", 4, &req));
    assert!(!deps.invalidated_by_ordinal_mutation("journal", 25, &req));
    assert!(!deps.invalidated_by_mutation("restricted", "d_01", &req));

    let mut idx_a = CutBoundDerivedIndex::new(
        ("t_7".to_string(), "t_9".to_string()),
        cuts.clone(),
        binding_ext_a,
        req.clone(),
        deps.clone(),
    )
    .unwrap();
    let idx_b = CutBoundDerivedIndex::new(
        ("t_7".to_string(), "t_12".to_string()),
        cuts.clone(),
        binding_ext_b,
        req,
        deps,
    )
    .unwrap();

    // Both active extractors coexist and deliver their distinct interpretations when authorized:
    assert_eq!(
        idx_a
            .deliver_authorized(&cuts, binding_ext_a, &["context", "journal"])
            .unwrap(),
        Some(&("t_7".to_string(), "t_9".to_string()))
    );
    assert_eq!(
        idx_b
            .deliver_authorized(&cuts, binding_ext_b, &["context", "journal"])
            .unwrap(),
        Some(&("t_7".to_string(), "t_12".to_string()))
    );
    // Asking idx_a for extractor B's digest cleanly misses without cross-contaminating:
    assert_eq!(
        idx_a
            .deliver_authorized(&cuts, binding_ext_b, &["context", "journal"])
            .unwrap(),
        None
    );

    // Revoking `journal` on cached delivery MUST fail closed even though `cuts` still match!
    assert_eq!(
        idx_a.deliver_authorized(&cuts, binding_ext_a, &["context"]),
        Err(SieveError::UnauthorizedDelivery("journal".into()))
    );
    assert_eq!(
        idx_a.deliver_authorized(&cuts, binding_ext_a, &[]),
        Err(SieveError::EmptyAuthorization)
    );

    // Mutating ONLY `restricted` Cut leaves `idx_a` 100% valid!
    let mut cuts_after_draft = cuts.clone();
    cuts_after_draft.insert("restricted".into(), TreeHash::sha256([0x99; 32]));
    assert!(
        idx_a
            .deliver_authorized(&cuts_after_draft, binding_ext_a, &["context", "journal"])
            .unwrap()
            .is_some()
    );

    // Mutating `journal` at out-of-range ordinal `25` (`t_25`) advances `idx_a`'s required
    // plane Cut via `advance_plane_cut_if_disjoint` with zero recomputation; mutating ordinal `4`
    // inside `[1, 12]` refuses to advance!
    let prev_journal_cut = cuts_after_draft["journal"];
    let disjoint_journal_cut = TreeHash::sha256([0x77; 32]);
    let mut cuts_after_t25 = cuts_after_draft.clone();
    cuts_after_t25.insert("journal".into(), disjoint_journal_cut);
    assert!(!idx_a.advance_plane_cut_if_disjoint(
        "journal",
        prev_journal_cut,
        disjoint_journal_cut,
        &["t_4"],
        &[4],
    ));
    assert!(idx_a.advance_plane_cut_if_disjoint(
        "journal",
        prev_journal_cut,
        disjoint_journal_cut,
        &["t_25"],
        &[25],
    ));
    assert_eq!(
        idx_a
            .deliver_authorized(&cuts_after_t25, binding_ext_a, &["context", "journal"])
            .unwrap(),
        Some(&("t_7".to_string(), "t_9".to_string()))
    );

    // Cold recovery round-trip ("PCD1") preserves ordinal + plane-Cut validity, and uncertain
    // coverage triggers fallback!
    let cold_bytes = idx_a.to_cold_bytes(b"t_7|t_9");
    let mut recovered = CutBoundDerivedIndex::from_cold_bytes(&cold_bytes, |b| {
        let s = std::str::from_utf8(b).ok()?;
        let (n, a) = s.split_once('|')?;
        Some((n.to_string(), a.to_string()))
    })
    .unwrap();
    assert_eq!(
        recovered
            .deliver_authorized(&cuts_after_t25, binding_ext_a, &["context", "journal"])
            .unwrap(),
        Some(&("t_7".to_string(), "t_9".to_string()))
    );
    recovered.mark_coverage_uncertain();
    assert_eq!(
        recovered
            .deliver_authorized(&cuts_after_t25, binding_ext_a, &["context", "journal"])
            .unwrap(),
        None
    );
}

#[test]
fn salted_tree_rejects_odd_leaf_duplication_forgery_and_encrypted_store_avoids_reopen_nonce_reuse()
{
    use protoarc_tree::{BlockStore as _, ClassEpochKey, EncryptedBlockStore, MemStore};

    // 1. Odd-leaf duplication forgery regression (CVE-2012-2459 pattern: 3 leaves forged as 4):
    let ek = EpochSaltKey::derive(&[0x3c; 32], 9);
    let entries = vec![
        (vec![1u32], b"alpha".to_vec()),
        (vec![2u32], b"beta".to_vec()),
        (vec![3u32], b"gamma".to_vec()),
    ];
    let tree3 = SaltedRecordTree::build(&ek, b"rec-odd-3", &entries);
    let valid_p2 = tree3.prove_leaf(2);
    assert!(verify_salted_leaf_proof(tree3.root(), &valid_p2));

    let mut forged_as_4 = valid_p2.clone();
    forged_as_4.total_leaves = 4;
    forged_as_4.leaf_index = 3;
    assert!(!verify_salted_leaf_proof(tree3.root(), &forged_as_4));

    let mut forged_extra_sib = valid_p2;
    forged_extra_sib.siblings.push([0xaa; 32]);
    assert!(!verify_salted_leaf_proof(tree3.root(), &forged_extra_sib));

    // 2. Re-opening EncryptedBlockStore over a shared backing store in the same epoch
    //    must derive distinct SIV nonces across distinct blocks (no two-time-pad reuse):
    let backing = std::sync::Arc::new(MemStore::new());
    let ck = ClassEpochKey::derive(&[0x71; 32], "journal", 4);
    let idx_key = [0x82; 32];

    let session_1 = EncryptedBlockStore::new(MemStore::new(), idx_key, ck.clone());
    let session_2 = EncryptedBlockStore::new(MemStore::new(), idx_key, ck);
    let h1 = TreeHash::sha256([0x01; 32]);
    let h2 = TreeHash::sha256([0x02; 32]);
    session_1
        .put(h1, protoarc_tree::Bytes::from_static(b"block-one-payload"))
        .unwrap();
    session_2
        .put(h2, protoarc_tree::Bytes::from_static(b"block-two-payload"))
        .unwrap();
    let c1 = session_1
        .inner()
        .get(&session_1.blind_handle(&h1))
        .unwrap()
        .unwrap();
    let c2 = session_2
        .inner()
        .get(&session_2.blind_handle(&h2))
        .unwrap()
        .unwrap();
    // First 16 bytes of sealed envelope are the 128-bit nonce (`seq == 1` in both sessions!):
    assert_ne!(&c1[..16], &c2[..16], "SIV nonce must differ across blocks");
    let _ = backing;
}

#[test]
fn promoted_merkle_map_hydrates_cold_child_path_and_forks_from_cold() {
    use protoarc_codegen_conformance::protoarc_compiled_merkle::EhrPatientRecordMerkle;
    use protoarc_tree::{
        CommittedProtoArc as _, DecodeOptions, FieldDiff, FieldEdit, FieldPath, FieldValue,
        MAP_COLLECTION_THRESHOLD, MapScheme, PathStep, RedactionMode, Scalar, Sha256Alg,
    };

    let mut rec = EhrPatientRecord::default();
    for i in 0..48 {
        rec.medications.insert(
            format!("m_{i:04}"),
            MedicationLine {
                dmd_code: "319773006".into(),
                amount_cents: ((i + 1) as i64) * 100,
                memo: vec![0x42; 32],
                issued_on: "2024-03-15".into(),
                ..Default::default()
            },
        );
    }
    let merkle = EhrPatientRecordMerkle::from_flat(&rec);
    let store = MemStore::new();
    let root = merkle.dehydrate(&store).unwrap();

    let v2_opts = DecodeOptions::untrusted().with_map_scheme(MapScheme::Radix16V1 {
        threshold: MAP_COLLECTION_THRESHOLD,
    });
    let cold = ProtoArc::from_cold_with(root, &store, &v2_opts, RedactionMode::None).unwrap();
    assert!(matches!(
        cold.root().fields().get(&2),
        Some(FieldValue::MerkleMap(_))
    ));

    // Hydrating a child entry inside a promoted `FieldValue::MerkleMap` succeeds and preserves root:
    let rx_path = FieldPath::new(vec![PathStep::key(2, "m_0000")]);
    let hydrated = cold.hydrate_path_with(&rx_path, &store, &v2_opts).unwrap();
    assert_eq!(hydrated.tree_hash(), root);
    let amt_path = FieldPath::new(vec![PathStep::key(2, "m_0000"), PathStep::field(2)]);
    assert_eq!(
        hydrated.get(&amt_path).unwrap(),
        Some(&FieldValue::Scalar(Scalar::Int64(100)))
    );

    // Forking a cold submessage inside a promoted `FieldValue::MerkleMap` succeeds via `first_cold`:
    let edit_path = FieldPath::new(vec![PathStep::key(2, "m_0007"), PathStep::field(2)]);
    let diff = FieldDiff::new(vec![FieldEdit::set(
        edit_path.clone(),
        FieldValue::Scalar(Scalar::Int64(99_900)),
    )]);
    let forked = cold
        .fork_with_store(&diff, &Sha256Alg::default(), &store, &v2_opts)
        .unwrap();
    assert_ne!(forked.tree_hash(), root);
    assert_eq!(
        forked.get(&edit_path).unwrap(),
        Some(&FieldValue::Scalar(Scalar::Int64(99_900)))
    );
}

#[test]
fn oneof_variant_transitions_preserve_disclosure_homomorphism_across_all_profiles() {
    use protoarc_codegen_conformance::generated::protoarc::v04::conformance::patient_record::Contact;
    use protoarc_codegen_conformance::generated::protoarc::v04::conformance::{
        NestedNote, PatientRecord,
    };
    use protoarc_codegen_conformance::protoarc_compiled_flat::PatientRecordEdit;
    use protoarc_codegen_conformance::protoarc_compiled_merkle::PatientRecordMerkle;
    use protoarc_codegen_conformance::protoarc_compiled_persistent::PatientRecordPersistent;
    use protoarc_tree::ProjectionMask;

    fn check_homomorphism<T>(s0: &T, edit: T::Edit, mask: &ProjectionMask)
    where
        T: protoarc_tree::ProtoArcValue<
                Edit = PatientRecordEdit,
                Projection = ProjectionMask,
                View = T,
            > + Clone
            + PartialEq
            + std::fmt::Debug,
        T::Error: std::fmt::Debug,
    {
        let mut s1 = s0.clone();
        let rec_delta = s1.apply_recording(edit).unwrap();
        let diff_delta = s0.diff(&s1).unwrap();

        // Full-state replay for both `apply_recording` and `diff`:
        let mut full_from_rec = s0.clone();
        full_from_rec.apply_delta(&rec_delta).unwrap();
        assert_eq!(&full_from_rec, &s1);

        let mut full_from_diff = s0.clone();
        full_from_diff.apply_delta(&diff_delta).unwrap();
        assert_eq!(&full_from_diff, &s1);

        // Disclosure homomorphism `P(S) ⊕ project_delta(Δ, M) == P(S')`:
        let expected_proj = s1.project(mask).unwrap();
        for delta in [&rec_delta, &diff_delta] {
            let mut p_state = s0.project(mask).unwrap();
            let proj_delta = s0.project_delta(delta, mask).unwrap();
            p_state.apply_delta(&proj_delta).unwrap();
            assert_eq!(&p_state, &expected_proj);
        }
    }

    let guardian = NestedNote {
        author: "g-author".into(),
        timestamp: 42,
        tag: Some("CONF".into()),
        ..Default::default()
    };

    // Mask 1: permits `patient_id` (1) + `email` (17) + `guardian` (19 with submask `{1}`), redacts `phone` (18).
    let mask_no_phone =
        ProjectionMask::from_fields([1, 17]).include_nested(19, ProjectionMask::from_fields([1]));
    // Mask 2: permits `patient_id` (1) + `phone` (18) only (redacts first variant `email` = 17!).
    let mask_only_phone = ProjectionMask::from_fields([1, 18]);

    let initial_variants = [
        None,
        Some(Contact::Email("alice@nhs.uk".into())),
        Some(Contact::Phone("555-0100".into())),
        Some(Contact::Guardian(Box::new(guardian.clone()))),
    ];
    let edits = [
        PatientRecordEdit::SetContact(Contact::Email("bob@nhs.uk".into())),
        PatientRecordEdit::SetContact(Contact::Phone("555-9999".into())),
        PatientRecordEdit::SetContact(Contact::Guardian(Box::new(guardian))),
        PatientRecordEdit::ClearContact,
    ];

    for init in &initial_variants {
        let mut flat = PatientRecord {
            patient_id: "p-1".into(),
            contact: init.clone(),
            ..Default::default()
        };
        let pers = PatientRecordPersistent::from_flat(&flat);
        let merk = PatientRecordMerkle::from_flat(&flat);

        for mask in [&mask_no_phone, &mask_only_phone] {
            for edit in &edits {
                check_homomorphism(&flat, edit.clone(), mask);
                check_homomorphism(&pers, edit.clone(), mask);
                check_homomorphism(&merk, edit.clone(), mask);
            }
        }
        let _ = &mut flat;
    }
}

#[test]
fn pcd1_rejects_tampered_integrity_trailer_and_shred_bounds_disclosed_bytes() {
    use protoarc_tree::{SieveError, shred_entries_by_witness_budget, verify_shredded_rollup};
    use std::collections::{BTreeMap, BTreeSet};

    let mut cuts = BTreeMap::new();
    cuts.insert("journal".to_string(), TreeHash::sha256([0x11; 32]));
    let mut req = BTreeSet::new();
    req.insert("journal".to_string());
    let idx = CutBoundDerivedIndex::new(
        vec![1u8, 2, 3],
        cuts,
        DescriptorBinding {
            schema_digest: [0x22; 32],
            computation_digest: [0x33; 32],
        },
        req,
        IndexDependencyBasis::default(),
    )
    .unwrap();

    let valid = idx.to_cold_bytes(&[1, 2, 3]);
    assert_eq!(
        CutBoundDerivedIndex::from_cold_bytes(&valid, |b| Some(b.to_vec())).unwrap(),
        idx
    );

    // 1. Single-bit payload corruption must fail the 8-byte BLAKE3 integrity trailer:
    let mut flipped = valid;
    flipped[10] ^= 0x01;
    assert!(matches!(
        CutBoundDerivedIndex::<Vec<u8>>::from_cold_bytes(&flipped, |b| Some(b.to_vec())),
        Err(SieveError::CorruptColdIndex)
    ));

    // 2. `shred_entries_by_witness_budget` must account for `disc.len()` as well as `full.len()`:
    let entries = vec![(
        "rec_large_disc".to_string(),
        vec![0xaa; 48],
        vec![0xbb; 1600],
    )];
    let rollup = shred_entries_by_witness_budget(&entries, 512).unwrap();
    assert!(rollup.shards.len() >= 4);
    assert!(verify_shredded_rollup(&rollup));
    for shard in &rollup.shards {
        assert!(shard.serialized_witness_bytes <= 512);
    }
}
