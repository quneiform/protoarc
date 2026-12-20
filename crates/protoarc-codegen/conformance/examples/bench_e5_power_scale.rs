// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Power-scale Section 5 benchmark over OpenSAFELY ehrQL `EhrPatientRecord`:
//! sweeps `K = 16, 64, 256, 1024, 4096` entries per map (medications + clinical_events)
//! comparing Plain Buffa (`encode` + SHA-256) against `CompiledPersistent` and
//! `CompiledMerkle` (incremental `root()`, cold vs incremental `dehydrate()`, `prove()`, `verify_proof()`).

use std::hint::black_box;
use std::time::Instant;

use buffa::Message as _;
use protoarc_codegen_conformance::generated::protoarc::opensafely::{
    ClinicalEvent, ConfidentialSection, EhrPatientRecord, MedicationLine, PatientHeader,
};
use protoarc_codegen_conformance::protoarc_compiled_flat::EhrPatientRecordEdit;
use protoarc_codegen_conformance::protoarc_compiled_merkle::EhrPatientRecordMerkle;
use protoarc_codegen_conformance::protoarc_compiled_persistent::EhrPatientRecordPersistent;
use protoarc_tree::{
    CommittedProtoArc, CountingBlockStore, Dehydrator, FieldDeltaV1, MemStore, ProjectionMask,
    ProtoArcValue, RedactionMode, verify_proof,
};
use sha2::{Digest, Sha256};

fn build_base(k: usize) -> EhrPatientRecord {
    let mut r = EhrPatientRecord {
        patient: buffa::MessageField::some(PatientHeader {
            mrn: "NHS-0001".into(),
            version: 1,
            age_band: 2,
            region_id: 5,
            public_blob: vec![0xaa; 32],
            ..Default::default()
        }),
        confidential: buffa::MessageField::some(ConfidentialSection {
            canary: "ORIGIN-ONLY-CANARY".into(),
            notes: vec![0xbb; 64],
            ..Default::default()
        }),
        ..Default::default()
    };
    for i in 0..k {
        r.medications.insert(
            format!("m_{i:04}"),
            MedicationLine {
                dmd_code: format!("39113611{i:09}"),
                amount_cents: (i as i64) * 100,
                memo: b"PRIVATE-MEMO".to_vec(),
                ..Default::default()
            },
        );
        r.clinical_events.insert(
            format!("e_{i:04}"),
            ClinicalEvent {
                snomed_code: format!("195967{i:03}"),
                value_scaled: 950 + (i as i64 % 50),
                body: b"PRIVATE-BODY".to_vec(),
                ..Default::default()
            },
        );
    }
    r
}

fn rotating_key_and_med(step: usize, k: usize) -> (String, MedicationLine) {
    let idx = (step.wrapping_mul(2654435761) >> 4) % k;
    (
        format!("m_{idx:04}"),
        MedicationLine {
            dmd_code: "39113611000001102".into(),
            amount_cents: (step as i64) + 5000,
            memo: b"PRIVATE-MEMO".to_vec(),
            ..Default::default()
        },
    )
}

fn rotating_edit(step: usize, k: usize) -> EhrPatientRecordEdit {
    let (key, med) = rotating_key_and_med(step, k);
    EhrPatientRecordEdit::UpsertMedications(key, med)
}

fn run_k(k: usize, iters: usize) {
    let base_flat = build_base(k);
    let rec_bytes = base_flat.encode_to_vec().len();
    let base_pers = EhrPatientRecordPersistent::from_flat(&base_flat);
    let base_merk = EhrPatientRecordMerkle::from_persistent(base_pers.clone());

    // 1. Plain Buffa (`encode` + SHA-256)
    let mut b = base_flat.clone();
    let tb = Instant::now();
    for i in 0..iters {
        let (key, med) = rotating_key_and_med(i, k);
        b.medications.insert(key, med);
        let w = b.encode_to_vec();
        let d: [u8; 32] = Sha256::digest(&w).into();
        black_box(d);
    }
    let buffa_sha_us = tb.elapsed().as_secs_f64() * 1e6 / iters as f64;

    // 2. CompiledPersistent (`apply_recording` + PFD1 + `apply_delta`, uncommitted)
    let mut p_org = base_pers.clone();
    let mut p_con = base_pers.clone();
    let tp = Instant::now();
    for i in 0..iters {
        let d = p_org.apply_recording(rotating_edit(i, k)).unwrap();
        let w = d.encode();
        p_con
            .apply_delta(&FieldDeltaV1::decode(&w).unwrap())
            .unwrap();
    }
    let pers_us = tp.elapsed().as_secs_f64() * 1e6 / iters as f64;

    // 3. CompiledMerkle: cold dehydrate, then warm incremental root() & session dehydrate!
    let store = CountingBlockStore::new(MemStore::new());
    let mut session = Dehydrator::new(&store);
    let mut m = base_merk.clone();
    let t_cold = Instant::now();
    let _ = m.dehydrate_session(&mut session).unwrap();
    let _cold_dehyd_us = t_cold.elapsed().as_secs_f64() * 1e6;
    let _cold_puts = store.counters().puts;

    // Warm incremental root() after 1 edit
    let m_iters = iters.min(50);
    let t_root = Instant::now();
    for i in 0..m_iters {
        m.apply(rotating_edit(i, k)).unwrap();
        black_box(m.root().unwrap());
    }
    let inc_root_us = t_root.elapsed().as_secs_f64() * 1e6 / m_iters as f64;

    // Re-warm session after the inc_root loop so inc_dehyd measures strictly 1 incremental edit!
    let _ = m.dehydrate_session(&mut session).unwrap();

    // Warm incremental dehydrate() via borrowed Dehydrator session after 1 edit
    let c_before = store.counters();
    let t_inc_d = Instant::now();
    let mut last_root = None;
    for i in 0..m_iters {
        m.apply(rotating_edit(i + 10_000, k)).unwrap();
        last_root = Some(m.dehydrate_session(&mut session).unwrap());
    }
    let inc_dehyd_us = t_inc_d.elapsed().as_secs_f64() * 1e6 / m_iters as f64;
    let c_after = store.counters();
    let avg_inc_puts = (c_after.puts - c_before.puts) as f64 / m_iters as f64;
    let avg_inc_lookups = (c_after.contains - c_before.contains) as f64 / m_iters as f64;
    let avg_inc_kib =
        (c_after.bytes_written - c_before.bytes_written) as f64 / m_iters as f64 / 1024.0;
    let root = last_root.unwrap();

    // Prove & verify field 1 (`patient` header — works identically across v1 & v2)
    let prove_mask = ProjectionMask::from_fields([1]);
    let t_prove = Instant::now();
    let proofs = m.prove(&prove_mask).unwrap();
    let prove_us = t_prove.elapsed().as_secs_f64() * 1e6;

    let t_ver = Instant::now();
    for p in &proofs {
        assert!(
            verify_proof(root, p, RedactionMode::None),
            "verify_proof failed at K={k} (root={root:?}, m.root()={:?})",
            m.root()
        );
    }
    let ver_us = t_ver.elapsed().as_secs_f64() * 1e6;

    println!(
        "| {k:>4} | {:>6.1} KiB | {buffa_sha_us:>7.1} µs | {pers_us:>5.2} µs | {inc_root_us:>6.1} µs | {inc_dehyd_us:>6.1} µs ({avg_inc_puts:>4.1} blk, {avg_inc_lookups:>4.1} lkup, {avg_inc_kib:>4.2} KiB) | {prove_us:>6.1} µs | {ver_us:>6.1} µs |",
        rec_bytes as f64 / 1024.0
    );
}

fn main() {
    println!(
        "OpenSAFELY ehrQL EhrPatientRecord — Power-Scale PARC3 v2 (Radix-16 MerkleMap + Warm Marks) vs Plain Buffa:"
    );
    println!(
        "|    K | Record Size | Plain Buffa + SHA256 | CompiledPers | Inc. root() | Inc. dehydrate (blk / lookups / KiB) | prove(1) | verify(1) |"
    );
    println!(
        "|-----:|------------:|---------------------:|-------------:|------------:|-------------------------------------:|---------:|----------:|"
    );
    for (k, iters) in [(16, 200), (64, 100), (256, 50), (1024, 30), (4096, 15)] {
        run_k(k, iters);
    }
}
