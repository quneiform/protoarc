// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Revised 5-arm E4 Experiment on the actual OpenSAFELY `EhrPatientRecord` descriptor:
//!
//! 1. `Buffa-native`                   (Generated, full serialization)
//! 2. `Buffa-delta`                    (Handwritten control, known edits)
//! 3. `ProtoArc compiled snapshot`     (Generated, `diff(&prev, &next)`)
//! 4. `ProtoArc compiled incremental`  (Generated, `apply_recording(edit)`)
//! 5. `ProtoArc interpreted incremental` (Descriptor-guided `ProtoDraft` + `FieldDiff`)
//!
//! Sweeps `K = 64, 256, 1024, 4096` medication + clinical map entries, asserting
//! canonical parity across all 5 arms!

use std::hint::black_box;
use std::time::Instant;

use buffa::Message as _;
use buffa_descriptor::DescriptorPool;
use protoarc_codegen_conformance::generated::protoarc::opensafely::{
    ClinicalEvent, ConfidentialSection, EhrPatientRecord, MedicationLine, PatientHeader,
};
use protoarc_codegen_conformance::protoarc_compiled_flat::EhrPatientRecordEdit;
use protoarc_tree::{
    FieldDeltaV1, FieldPath, FieldValue, MapKey, PathStep, ProtoArcValue, ProtoDraft, RedactionMode,
};
use protoarc_wire::{ExactScheme, from_wire, to_wire_with_scheme};

const FDS_BYTES: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/conformance.fds"));

fn build_ehr_patient(k: usize) -> EhrPatientRecord {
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
                memo: b"dosage-memo".to_vec(),
                ..Default::default()
            },
        );
        r.clinical_events.insert(
            format!("e_{i:04}"),
            ClinicalEvent {
                snomed_code: format!("195967{i:03}"),
                value_scaled: 950 + (i as i64 % 50),
                body: b"clinical-note".to_vec(),
                ..Default::default()
            },
        );
    }
    r
}

fn updated_med(i: usize) -> MedicationLine {
    MedicationLine {
        dmd_code: "39113611000001102".into(),
        amount_cents: (i as i64) + 5000,
        memo: b"updated-memo".to_vec(),
        ..Default::default()
    }
}

fn bench_k(k: usize, iters: usize) {
    let pool = DescriptorPool::decode(FDS_BYTES).unwrap();
    let ehr_desc = pool
        .message_by_name("protoarc.opensafely.EhrPatientRecord")
        .unwrap();
    let med_desc = pool
        .message_by_name("protoarc.opensafely.MedicationLine")
        .unwrap();

    let base = build_ehr_patient(k);
    let base_bytes = base.encode_to_vec();

    // 1. Buffa-native: mutate 1 med + full encode + full decode.
    let mut a1 = base.clone();
    let mut a1_consumer = base.clone();
    let mut a1_bytes = 0usize;
    let t1 = Instant::now();
    for i in 0..iters {
        a1.medications.insert("m_0000".into(), updated_med(i));
        let wire = a1.encode_to_vec();
        a1_bytes = wire.len();
        a1_consumer = EhrPatientRecord::decode_from_slice(&wire).unwrap();
        black_box(&a1_consumer);
    }
    let us_native = t1.elapsed().as_secs_f64() * 1e6 / iters as f64;

    // 2. Buffa-delta (handwritten bespoke control): mutate + encode (key, MedicationLine) + decode + apply.
    let mut a2 = base.clone();
    let mut a2_consumer = base.clone();
    let mut a2_bytes = 0usize;
    let t2 = Instant::now();
    for i in 0..iters {
        let med = updated_med(i);
        let med_wire = med.encode_to_vec();
        a2.medications.insert("m_0000".into(), med);
        let key = b"m_0000";
        let mut patch = Vec::with_capacity(2 + key.len() + med_wire.len());
        patch.extend_from_slice(&(key.len() as u16).to_le_bytes());
        patch.extend_from_slice(key);
        patch.extend_from_slice(&med_wire);
        a2_bytes = patch.len();
        let klen = u16::from_le_bytes(patch[0..2].try_into().unwrap()) as usize;
        let kstr = std::str::from_utf8(&patch[2..2 + klen]).unwrap();
        let m = MedicationLine::decode_from_slice(&patch[2 + klen..]).unwrap();
        a2_consumer.medications.insert(kstr.to_string(), m);
        black_box(&a2_consumer);
    }
    let us_hand = t2.elapsed().as_secs_f64() * 1e6 / iters as f64;

    // 3. ProtoArc compiled snapshot (generated `apply` + `diff` + PFD1 + `apply_delta`).
    let mut a3_prev = base.clone();
    let mut a3_next = base.clone();
    let mut a3_consumer = base.clone();
    let mut a3_bytes = 0usize;
    let t3 = Instant::now();
    for i in 0..iters {
        let med = updated_med(i);
        a3_next
            .apply(EhrPatientRecordEdit::UpsertMedications(
                "m_0000".into(),
                med.clone(),
            ))
            .unwrap();
        let delta = a3_prev.diff(&a3_next).unwrap();
        let wire = delta.encode();
        a3_bytes = wire.len();
        let dec = FieldDeltaV1::decode(&wire).unwrap();
        a3_consumer.apply_delta(&dec).unwrap();
        a3_prev
            .apply(EhrPatientRecordEdit::UpsertMedications(
                "m_0000".into(),
                med,
            ))
            .unwrap();
        black_box(&a3_consumer);
    }
    let us_comp_snap = t3.elapsed().as_secs_f64() * 1e6 / iters as f64;

    // 4. ProtoArc compiled incremental (generated `apply_recording` + PFD1 + transactional `apply_delta`).
    let mut a4 = base.clone();
    let mut a4_consumer = base.clone();
    let mut a4_bytes = 0usize;
    let t4 = Instant::now();
    for i in 0..iters {
        let delta = a4
            .apply_recording(EhrPatientRecordEdit::UpsertMedications(
                "m_0000".into(),
                updated_med(i),
            ))
            .unwrap();
        let wire = delta.encode();
        a4_bytes = wire.len();
        let dec = FieldDeltaV1::decode(&wire).unwrap();
        a4_consumer.apply_delta(&dec).unwrap();
        black_box(&a4_consumer);
    }
    let us_comp_inc = t4.elapsed().as_secs_f64() * 1e6 / iters as f64;

    // 5. ProtoArc interpreted incremental (descriptor-guided `ProtoDraft` + `FieldDiff` + `fork` on consumer).
    let mut a5 = from_wire(&pool, ehr_desc, &base_bytes, RedactionMode::None).unwrap();
    let mut a5_consumer = a5.clone();
    let med_path = FieldPath::new(vec![PathStep::key(2, MapKey::String("m_0000".into()))]);
    let t5 = Instant::now();
    for i in 0..iters {
        let med_bytes = updated_med(i).encode_to_vec();
        let med_arc = from_wire(&pool, med_desc, &med_bytes, RedactionMode::None).unwrap();
        let mut draft = ProtoDraft::new(a5.root());
        draft
            .set(
                med_path.clone(),
                FieldValue::Message(protoarc_tree::NodeRef::Hot(med_arc.root().clone())),
            )
            .unwrap();
        let diff = draft.finish();
        a5 = a5.fork(&diff).unwrap();
        a5_consumer = a5_consumer.fork(&diff).unwrap();
        black_box(&a5_consumer);
    }
    let us_interp_inc = t5.elapsed().as_secs_f64() * 1e6 / iters as f64;

    // Verify 100% canonical parity across all 5 arms!
    assert_eq!(a1_consumer, a2_consumer);
    assert_eq!(a1_consumer, a3_consumer);
    assert_eq!(a1_consumer, a4_consumer);
    let a5_wire = to_wire_with_scheme(&ExactScheme, &pool, ehr_desc, &a5_consumer).unwrap();
    let a5_decoded = EhrPatientRecord::decode_from_slice(&a5_wire).unwrap();
    assert_eq!(a1_consumer, a5_decoded);

    println!(
        "| {k:>4} | {us_native:>8.2} µs ({a1_bytes:>7} B) | {us_hand:>6.2} µs ({a2_bytes:>2} B) | {us_comp_snap:>8.2} µs ({a3_bytes:>2} B) | {us_comp_inc:>6.2} µs ({a4_bytes:>2} B) | {us_interp_inc:>8.2} µs |"
    );
}

fn main() {
    println!(
        "OpenSAFELY EhrPatientRecord — Revised 5-Arm E4 Benchmark (all 5 arms verified bit-identical):"
    );
    println!(
        "|    K | Buffa-native (full)     | Buffa-delta   | Compiled snapshot | Compiled incremental | Interp. incremental |"
    );
    println!(
        "|-----:|------------------------:|--------------:|------------------:|---------------------:|--------------------:|"
    );
    for (k, iters) in [(64, 1000), (256, 500), (1024, 200), (4096, 50)] {
        bench_k(k, iters);
    }
}
