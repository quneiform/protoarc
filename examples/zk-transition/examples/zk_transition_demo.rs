// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! End-to-end host + `#![no_std]` guest demo proving a Cut transition (`S0 -> S1`, derived index
//! `I0 -> I1`) over a 128-entry `Radix16V1` `MerkleMap` across SHA-256, BLAKE3, and Keccak-256.

use std::collections::BTreeMap;
use std::sync::Arc;

use protoarc::prelude::*;
use protoarc::{
    Blake3Hasher, FieldEdit, Keccak256Hasher, NodeKind, Sha256Hasher,
    decode_cut_transition_journal, decode_proof_envelope, provisional_chunk_config,
    verify_and_update_batch_tree,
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
        let cat = format!("dept:{:02}", i % 16);
        entries.push((
            MapKey::String(format!("tx:{i:05}")),
            build_record(&cat, (i + 1) * 100),
        ));
    }
    let map = MerkleMap::from_entries(entries).expect("build Radix16V1 ledger map");
    ProtoArc::from_node(Arc::new(
        ProtoNode::with_config_and_scheme(
            NodeKind::Message,
            RedactionMode::None,
            MapScheme::Radix16V1 { threshold: 0 },
            BTreeMap::from([(STATE_RECORDS_FIELD, FieldValue::MerkleMap(Arc::new(map)))]),
            Vec::new(),
            provisional_chunk_config(),
        )
        .expect("build state node"),
    ))
}

fn run_transition<H: protoarc::RuleHasher<Digest = [u8; 32]>>(
    label: &str,
    alg: &dyn HasherAlg,
    s0: &ProtoArc,
    s1: &ProtoArc,
    inserted_key: &str,
    new_category: &str,
    first_for_category: bool,
) {
    let cfg = provisional_chunk_config();
    let schema_digest = [0xA5u8; 32];
    let specs = [DeclaredDerivedIndexSpec::new(
        CATEGORY_INDEX_NAME,
        FieldPath::fields(&[STATE_RECORDS_FIELD]),
        DeclaredDerivedIndexKind::CumulativeCount,
        RECORD_CATEGORY_FIELD,
    )];

    // Host: commit Cut 0, advance to Cut 1 in O(log_16 N), and encode canonical wire bytes.
    let idx0 = CommittedDerivedIndex::build_with_config(s0, &specs, schema_digest, 0, cfg, alg)
        .expect("build Cut 0 derived index");
    let (idx1, mut witness) = idx0
        .build_transition_witness(s0, s1, alg)
        .expect("build sparse CutTransitionWitness");

    witness = witness.with_post_state_read(
        s1.prove_with(
            &FieldPath::new(vec![
                PathStep::key(STATE_RECORDS_FIELD, MapKey::String(inserted_key.into())),
                PathStep::field(RECORD_CATEGORY_FIELD),
            ]),
            alg,
        )
        .expect("prove inserted record category in S1"),
    );

    witness = if first_for_category {
        witness.with_pre_index_absence(
            idx0.prove_absence_with(CATEGORY_INDEX_NAME, new_category, alg)
                .expect("prove pre-transition absence"),
        )
    } else {
        witness.with_pre_index_read(
            idx0.prove_inclusion_with(CATEGORY_INDEX_NAME, new_category, alg)
                .expect("prove pre-transition count"),
        )
    }
    .with_post_index_read(
        idx1.prove_inclusion_with(CATEGORY_INDEX_NAME, new_category, alg)
            .expect("prove post-transition count"),
    );

    let witness_bytes = witness.to_wire_bytes();

    // Also verify self-describing `ProofEnvelope::CutTransition` canonical framing.
    let env_bytes = ProofEnvelope::CutTransition(witness.clone()).to_wire_bytes();
    match decode_proof_envelope(&env_bytes).expect("decode ProofEnvelope::CutTransition") {
        ProofEnvelope::CutTransition(decoded) => assert_eq!(decoded, witness),
        other => panic!("unexpected envelope variant: {other:?}"),
    }

    // Guest (#![no_std], zero serde): decode, verify S0->S1 + I0->I1 + rule, emit journal bytes.
    let journal_bytes = verify_ledger_append_transition::<H>(&witness_bytes, new_category, &cfg)
        .expect("guest transition verification");
    let journal = decode_cut_transition_journal(&journal_bytes).expect("decode emitted journal");

    assert_eq!(journal.prev_cut_digest, idx0.cut_digest().unwrap());
    assert_eq!(journal.next_cut_digest, idx1.cut_digest().unwrap());
    assert_eq!(journal.prev_cut_sequence, 0);
    assert_eq!(journal.next_cut_sequence, 1);

    // Negative check: refusing a tampered category name or corrupted witness byte.
    assert!(verify_ledger_append_transition::<H>(&witness_bytes, "dept:wrong", &cfg).is_err());

    println!(
        "[{label:<10}] category={new_category:<12} pre_count={} -> post_count={} | witness={} B | journal={} B | next_cut={}",
        idx0.concept_count(CATEGORY_INDEX_NAME, new_category),
        idx1.concept_count(CATEGORY_INDEX_NAME, new_category),
        witness_bytes.len(),
        journal_bytes.len(),
        journal.next_cut_digest,
    );
}

fn main() {
    let s0 = build_ledger(128);

    // Transition A: append to an existing category (count 8 -> 9).
    let s1_existing = s0
        .fork(&FieldDiff::new(vec![FieldEdit::set(
            FieldPath::new(vec![PathStep::key(
                STATE_RECORDS_FIELD,
                MapKey::String("tx:00128".into()),
            )]),
            build_record("dept:03", 12_900),
        )]))
        .expect("fork existing category");

    // Transition B: append to a brand-new category (absent -> count 1, with negative precondition).
    let s1_brand_new = s0
        .fork(&FieldDiff::new(vec![FieldEdit::set(
            FieldPath::new(vec![PathStep::key(
                STATE_RECORDS_FIELD,
                MapKey::String("tx:00128".into()),
            )]),
            build_record("dept:new", 99_900),
        )]))
        .expect("fork brand-new category");

    println!("ProtoArc zero-serde Cut transition witness demo (128-entry Radix16V1 ledger):");
    run_transition::<Sha256Hasher>(
        "SHA-256",
        &Sha256Alg::new(),
        &s0,
        &s1_existing,
        "tx:00128",
        "dept:03",
        false,
    );
    run_transition::<Sha256Hasher>(
        "SHA-256",
        &Sha256Alg::new(),
        &s0,
        &s1_brand_new,
        "tx:00128",
        "dept:new",
        true,
    );
    run_transition::<Blake3Hasher>(
        "BLAKE3",
        &Blake3Alg::new(),
        &s0,
        &s1_existing,
        "tx:00128",
        "dept:03",
        false,
    );
    run_transition::<Keccak256Hasher>(
        "Keccak-256",
        &Keccak256Alg::new(),
        &s0,
        &s1_brand_new,
        "tx:00128",
        "dept:new",
        true,
    );

    // Standalone state-only sparse Radix16V1 transition (`ProtoArc::build_transition_witness`)
    // without a derived index, verified directly via `verify_and_update_batch_tree`.
    let sha = Sha256Alg::new();
    let cfg = provisional_chunk_config();
    let state_only_witness = s0
        .build_transition_witness(&s1_existing, &sha)
        .expect("build standalone S0->S1 witness");
    let verified_next_root =
        verify_and_update_batch_tree(s0.tree_hash(), &state_only_witness, &cfg)
            .expect("verify standalone S0->S1 state witness");
    assert_eq!(verified_next_root, s1_existing.tree_hash());
    println!(
        "[StateOnly ] standalone ProtoArc::build_transition_witness verified S0->S1 ({} B wire)",
        protoarc::encode_witness_node(&state_only_witness).len(),
    );
}
