// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Integration tests for the minimal `#![no_std]` zero-serde zkVM Cut transition kit.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use protoarc::prelude::*;
use protoarc::{
    Blake3Hasher, FieldEdit, Keccak256Hasher, NodeKind, RuleHasher, Sha256Hasher, WitnessFieldEdit,
    decode_cut_transition_journal, provisional_chunk_config, verify_cut_transition_wire_with,
};
use protoarc_zk_transition_example::{
    CATEGORY_INDEX_NAME, RECORD_AMOUNT_FIELD, RECORD_CATEGORY_FIELD, STATE_RECORDS_FIELD,
    verify_ledger_append_transition,
};

fn build_record(category: &str, amount: u64) -> FieldValue {
    FieldValue::Message(NodeRef::Hot(Arc::new(ProtoNode::new(
        RedactionMode::None,
        BTreeMap::from([
            (RECORD_CATEGORY_FIELD, FieldValue::string(category)),
            (
                RECORD_AMOUNT_FIELD,
                FieldValue::Scalar(Scalar::Uint64(amount)),
            ),
        ]),
        Vec::new(),
    ))))
}

fn build_ledger(num_records: u64) -> ProtoArc {
    let mut entries = Vec::with_capacity(num_records as usize);
    for i in 0..num_records {
        entries.push((
            MapKey::String(format!("tx:{i:05}")),
            build_record(&format!("cat:{:02}", i % 16), (i + 1) * 10),
        ));
    }
    let map = MerkleMap::from_entries(entries).unwrap();
    ProtoArc::from_node(Arc::new(
        ProtoNode::with_config_and_scheme(
            NodeKind::Message,
            RedactionMode::None,
            MapScheme::Radix16V1 { threshold: 0 },
            BTreeMap::from([(STATE_RECORDS_FIELD, FieldValue::MerkleMap(Arc::new(map)))]),
            Vec::new(),
            provisional_chunk_config(),
        )
        .unwrap(),
    ))
}

fn specs() -> [DeclaredDerivedIndexSpec; 1] {
    [DeclaredDerivedIndexSpec::new(
        CATEGORY_INDEX_NAME,
        FieldPath::fields(&[STATE_RECORDS_FIELD]),
        DeclaredDerivedIndexKind::CumulativeCount,
        RECORD_CATEGORY_FIELD,
    )]
}

fn record_cat_path(key: &str) -> FieldPath {
    FieldPath::new(vec![
        PathStep::key(STATE_RECORDS_FIELD, MapKey::String(key.into())),
        PathStep::field(RECORD_CATEGORY_FIELD),
    ])
}

#[test]
fn sparse_cut_transition_verifies_across_all_algorithms_and_absence_preconditions() {
    let cfg = provisional_chunk_config();
    let s0 = build_ledger(128);
    let s1_existing = s0
        .fork(&FieldDiff::new(vec![FieldEdit::set(
            FieldPath::new(vec![PathStep::key(
                STATE_RECORDS_FIELD,
                MapKey::String("tx:00128".into()),
            )]),
            build_record("cat:05", 5000),
        )]))
        .unwrap();
    let s1_new_cat = s0
        .fork(&FieldDiff::new(vec![FieldEdit::set(
            FieldPath::new(vec![PathStep::key(
                STATE_RECORDS_FIELD,
                MapKey::String("tx:00128".into()),
            )]),
            build_record("cat:brand_new", 9000),
        )]))
        .unwrap();

    type GuestVerifyFn =
        fn(&[u8], &str, &ChunkTreeConfig) -> Result<Vec<u8>, protoarc::rule::RuleError>;

    let check = |alg: &dyn HasherAlg, verify_fn: GuestVerifyFn| {
        let idx0 = CommittedDerivedIndex::build_with_config(&s0, &specs(), [0x11; 32], 4, cfg, alg)
            .unwrap();

        // Case 1: existing category (8 -> 9).
        let (idx1, mut w1) = idx0
            .build_transition_witness(&s0, &s1_existing, alg)
            .unwrap();
        assert!(matches!(
            w1.state_witness.edited_fields.get(&STATE_RECORDS_FIELD),
            Some(WitnessFieldEdit::MapCollection { updates }) if updates.len() == 1
        ));
        w1 = w1
            .with_post_state_read(
                s1_existing
                    .prove_with(&record_cat_path("tx:00128"), alg)
                    .unwrap(),
            )
            .with_pre_index_read(
                idx0.prove_inclusion_with(CATEGORY_INDEX_NAME, "cat:05", alg)
                    .unwrap(),
            )
            .with_post_index_read(
                idx1.prove_inclusion_with(CATEGORY_INDEX_NAME, "cat:05", alg)
                    .unwrap(),
            );
        let j_bytes = verify_fn(&w1.to_wire_bytes(), "cat:05", &cfg).unwrap();
        let j = decode_cut_transition_journal(&j_bytes).unwrap();
        assert_eq!(j.prev_cut_digest, idx0.cut_digest().unwrap());
        assert_eq!(j.next_cut_digest, idx1.cut_digest().unwrap());
        assert_eq!(j.prev_cut_sequence, 4);
        assert_eq!(j.next_cut_sequence, 5);

        // Case 2: brand-new category (absent -> 1).
        let (idx2, mut w2) = idx0
            .build_transition_witness(&s0, &s1_new_cat, alg)
            .unwrap();
        w2 = w2
            .with_post_state_read(
                s1_new_cat
                    .prove_with(&record_cat_path("tx:00128"), alg)
                    .unwrap(),
            )
            .with_pre_index_absence(
                idx0.prove_absence_with(CATEGORY_INDEX_NAME, "cat:brand_new", alg)
                    .unwrap(),
            )
            .with_post_index_read(
                idx2.prove_inclusion_with(CATEGORY_INDEX_NAME, "cat:brand_new", alg)
                    .unwrap(),
            );
        let j2_bytes = verify_fn(&w2.to_wire_bytes(), "cat:brand_new", &cfg).unwrap();
        let j2 = decode_cut_transition_journal(&j2_bytes).unwrap();
        assert_eq!(j2.next_cut_digest, idx2.cut_digest().unwrap());
    };

    check(
        &Sha256Alg::new(),
        verify_ledger_append_transition::<Sha256Hasher>,
    );
    check(
        &Blake3Alg::new(),
        verify_ledger_append_transition::<Blake3Hasher>,
    );
    check(
        &Keccak256Alg::new(),
        verify_ledger_append_transition::<Keccak256Hasher>,
    );
}

#[test]
fn empty_to_nonempty_and_full_deletion_transitions_roundtrip_sparsely() {
    let cfg = provisional_chunk_config();
    let sha = Sha256Alg::new();

    // Empty state (no field 1) -> 1-entry Radix16V1 map -> back to empty state.
    let s_empty = ProtoArc::from_node(Arc::new(
        ProtoNode::with_config_and_scheme(
            NodeKind::Message,
            RedactionMode::None,
            MapScheme::Radix16V1 { threshold: 0 },
            BTreeMap::new(),
            Vec::new(),
            cfg,
        )
        .unwrap(),
    ));
    let s_one = ProtoArc::from_node(Arc::new(
        ProtoNode::with_config_and_scheme(
            NodeKind::Message,
            RedactionMode::None,
            MapScheme::Radix16V1 { threshold: 0 },
            BTreeMap::from([(
                STATE_RECORDS_FIELD,
                FieldValue::MerkleMap(Arc::new(
                    MerkleMap::from_entries([(
                        MapKey::String("tx:00001".into()),
                        build_record("cat:genesis", 42),
                    )])
                    .unwrap(),
                )),
            )]),
            Vec::new(),
            cfg,
        )
        .unwrap(),
    ));

    let idx0 =
        CommittedDerivedIndex::build_with_config(&s_empty, &specs(), [0x22; 32], 0, cfg, &sha)
            .unwrap();
    let (idx1, mut w_create) = idx0
        .build_transition_witness(&s_empty, &s_one, &sha)
        .unwrap();
    w_create = w_create
        .with_post_state_read(
            s_one
                .prove_with(&record_cat_path("tx:00001"), &sha)
                .unwrap(),
        )
        .with_pre_index_absence(
            idx0.prove_absence_with(CATEGORY_INDEX_NAME, "cat:genesis", &sha)
                .unwrap(),
        )
        .with_post_index_read(
            idx1.prove_inclusion_with(CATEGORY_INDEX_NAME, "cat:genesis", &sha)
                .unwrap(),
        );
    let j1 = verify_ledger_append_transition::<Sha256Hasher>(
        &w_create.to_wire_bytes(),
        "cat:genesis",
        &cfg,
    )
    .unwrap();
    assert_eq!(
        decode_cut_transition_journal(&j1).unwrap().next_cut_digest,
        idx1.cut_digest().unwrap()
    );

    // Deleting the sole record collapses both state and derived index back to empty.
    let (idx2, w_delete) = idx1
        .build_transition_witness(&s_one, &s_empty, &sha)
        .unwrap();
    let j2 =
        verify_cut_transition_wire_with::<Sha256Hasher>(&w_delete.to_wire_bytes(), &cfg).unwrap();
    assert_eq!(
        j2.into_tree_hash(AlgorithmId::SHA256).next_cut_digest,
        idx2.cut_digest().unwrap()
    );
    // Append-only guest rule must reject deletion transitions!
    assert!(
        verify_ledger_append_transition::<Sha256Hasher>(
            &w_delete.to_wire_bytes(),
            "cat:genesis",
            &cfg
        )
        .is_err()
    );
}

#[test]
fn guest_verifier_rejects_overwrites_forged_roots_and_wrong_sequences() {
    let cfg = provisional_chunk_config();
    let sha = Sha256Alg::new();
    let s0 = build_ledger(32);

    // Overwriting an existing key (not a pure append) must be rejected by the guest rule even
    // though the cryptographic state transition itself is valid.
    let s1_overwrite = s0
        .fork(&FieldDiff::new(vec![FieldEdit::set(
            FieldPath::new(vec![PathStep::key(
                STATE_RECORDS_FIELD,
                MapKey::String("tx:00000".into()),
            )]),
            build_record("cat:00", 999_999),
        )]))
        .unwrap();
    let idx0 =
        CommittedDerivedIndex::build_with_config(&s0, &specs(), [0x33; 32], 0, cfg, &sha).unwrap();
    let (idx1_ow, mut w_ow) = idx0
        .build_transition_witness(&s0, &s1_overwrite, &sha)
        .unwrap();
    w_ow = w_ow
        .with_pre_index_read(
            idx0.prove_inclusion_with(CATEGORY_INDEX_NAME, "cat:00", &sha)
                .unwrap(),
        )
        .with_post_index_read(
            idx1_ow
                .prove_inclusion_with(CATEGORY_INDEX_NAME, "cat:00", &sha)
                .unwrap(),
        );
    // Raw transition verifier accepts cryptographic validity...
    assert!(verify_cut_transition_wire_with::<Sha256Hasher>(&w_ow.to_wire_bytes(), &cfg).is_ok());
    // ...but the append-only guest rule rejects the overwrite!
    assert!(
        verify_ledger_append_transition::<Sha256Hasher>(&w_ow.to_wire_bytes(), "cat:00", &cfg)
            .is_err()
    );

    // Valid append witness tampered in multiple ways must always fail closed.
    let s1 = s0
        .fork(&FieldDiff::new(vec![FieldEdit::set(
            FieldPath::new(vec![PathStep::key(
                STATE_RECORDS_FIELD,
                MapKey::String("tx:00032".into()),
            )]),
            build_record("cat:01", 777),
        )]))
        .unwrap();
    let (idx1, mut valid_w) = idx0.build_transition_witness(&s0, &s1, &sha).unwrap();
    valid_w = valid_w
        .with_post_state_read(s1.prove_with(&record_cat_path("tx:00032"), &sha).unwrap())
        .with_pre_index_read(
            idx0.prove_inclusion_with(CATEGORY_INDEX_NAME, "cat:01", &sha)
                .unwrap(),
        )
        .with_post_index_read(
            idx1.prove_inclusion_with(CATEGORY_INDEX_NAME, "cat:01", &sha)
                .unwrap(),
        );

    // Missing post_state_read binding the inserted record's category must be rejected.
    let mut missing_state_read = valid_w.clone();
    missing_state_read.post_state_reads.clear();
    assert!(
        verify_ledger_append_transition::<Sha256Hasher>(
            &missing_state_read.to_wire_bytes(),
            "cat:01",
            &cfg
        )
        .is_err()
    );

    // Mismatched category between inserted state record ("cat:evil") and bumped index ("cat:01"):
    // even if a malicious prover builds a valid state witness for "cat:evil" and pairs it with a
    // valid index witness bumping "cat:01", the guest rejects it!
    let s1_evil = s0
        .fork(&FieldDiff::new(vec![FieldEdit::set(
            FieldPath::new(vec![PathStep::key(
                STATE_RECORDS_FIELD,
                MapKey::String("tx:00032".into()),
            )]),
            build_record("cat:evil", 777),
        )]))
        .unwrap();
    let mut forged_category = valid_w.clone();
    forged_category.next_cut.state_root = s1_evil.root_hash(&sha).unwrap();
    forged_category.state_witness = s0.build_transition_witness(&s1_evil, &sha).unwrap();
    forged_category.post_state_reads = vec![
        s1_evil
            .prove_with(&record_cat_path("tx:00032"), &sha)
            .unwrap(),
    ];
    assert!(
        verify_cut_transition_wire_with::<Sha256Hasher>(&forged_category.to_wire_bytes(), &cfg)
            .is_ok()
    );
    assert!(
        verify_ledger_append_transition::<Sha256Hasher>(
            &forged_category.to_wire_bytes(),
            "cat:01",
            &cfg
        )
        .is_err()
    );

    // Tampered next state root.
    let mut bad_root = valid_w.clone();
    let mut bytes = *bad_root.next_cut.state_root.as_bytes();
    bytes[0] ^= 0x01;
    bad_root.next_cut.state_root = TreeHash::sha256(bytes);
    assert!(
        verify_ledger_append_transition::<Sha256Hasher>(&bad_root.to_wire_bytes(), "cat:01", &cfg)
            .is_err()
    );

    // Tampered cut sequence (skip from 0 to 2).
    let mut bad_seq = valid_w.clone();
    bad_seq.next_cut.cut_sequence = 2;
    assert!(
        verify_ledger_append_transition::<Sha256Hasher>(&bad_seq.to_wire_bytes(), "cat:01", &cfg)
            .is_err()
    );

    // Tampered schema digest.
    let mut bad_schema = valid_w.clone();
    bad_schema.next_cut.schema_digest[0] ^= 0xFF;
    assert!(
        verify_ledger_append_transition::<Sha256Hasher>(
            &bad_schema.to_wire_bytes(),
            "cat:01",
            &cfg
        )
        .is_err()
    );

    // Missing post_index_read precondition.
    let mut missing_post = valid_w;
    missing_post.post_index_reads.clear();
    assert!(
        verify_ledger_append_transition::<Sha256Hasher>(
            &missing_post.to_wire_bytes(),
            "cat:01",
            &cfg
        )
        .is_err()
    );
}

#[test]
fn custom_zkvm_precompile_rule_hasher_plugs_in_zero_serde() {
    static PRECOMPILE_HASH_CALLS: AtomicUsize = AtomicUsize::new(0);

    /// Mirrors a zkVM guest SHA-256 precompile adapter (e.g. Jolt `jolt_inlines_sha2::Sha256`,
    /// Open Magnetar inline SHA-256, or RISC Zero `sha::Impl::hash_bytes`).
    #[derive(Clone)]
    struct MockZkvmSha256(Sha256Hasher);

    impl RuleHasher for MockZkvmSha256 {
        type Digest = [u8; 32];
        const ALGORITHM_ID: AlgorithmId = AlgorithmId::SHA256;

        fn new() -> Self {
            Self(Sha256Hasher::new())
        }

        fn update(&mut self, bytes: &[u8]) {
            self.0.update(bytes);
        }

        fn finalize(self) -> [u8; 32] {
            PRECOMPILE_HASH_CALLS.fetch_add(1, Ordering::Relaxed);
            self.0.finalize()
        }
    }

    let cfg = provisional_chunk_config();
    let sha = Sha256Alg::new();
    let s0 = build_ledger(128);
    let s1 = s0
        .fork(&FieldDiff::new(vec![FieldEdit::set(
            FieldPath::new(vec![PathStep::key(
                STATE_RECORDS_FIELD,
                MapKey::String("tx:00128".into()),
            )]),
            build_record("cat:02", 42_000),
        )]))
        .unwrap();

    let idx0 =
        CommittedDerivedIndex::build_with_config(&s0, &specs(), [0x55; 32], 10, cfg, &sha).unwrap();
    let (idx1, mut w) = idx0.build_transition_witness(&s0, &s1, &sha).unwrap();
    w = w
        .with_post_state_read(s1.prove_with(&record_cat_path("tx:00128"), &sha).unwrap())
        .with_pre_index_read(
            idx0.prove_inclusion_with(CATEGORY_INDEX_NAME, "cat:02", &sha)
                .unwrap(),
        )
        .with_post_index_read(
            idx1.prove_inclusion_with(CATEGORY_INDEX_NAME, "cat:02", &sha)
                .unwrap(),
        );

    PRECOMPILE_HASH_CALLS.store(0, Ordering::Relaxed);
    let journal_bytes =
        verify_ledger_append_transition::<MockZkvmSha256>(&w.to_wire_bytes(), "cat:02", &cfg)
            .unwrap();
    let hash_calls = PRECOMPILE_HASH_CALLS.load(Ordering::Relaxed);
    assert!(
        hash_calls > 0,
        "guest verifier must route hashes through RuleHasher"
    );
    assert!(
        hash_calls < 100,
        "128-entry sparse Radix16V1 state + index transition should stay O(log N) hashes, got {hash_calls}"
    );
    let journal = decode_cut_transition_journal(&journal_bytes).unwrap();
    assert_eq!(journal.prev_cut_digest, idx0.cut_digest().unwrap());
    assert_eq!(journal.next_cut_digest, idx1.cut_digest().unwrap());

    // Self-describing `ProofEnvelope::CutTransition` wire round-trip.
    let env_bytes = ProofEnvelope::CutTransition(w.clone()).to_wire_bytes();
    match protoarc::decode_proof_envelope(&env_bytes).unwrap() {
        ProofEnvelope::CutTransition(decoded) => assert_eq!(decoded, w),
        other => panic!("expected CutTransition envelope, got {other:?}"),
    }
}
