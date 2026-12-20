// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Full ProtoArc v0.4 E5 Matrix Benchmark on OpenSAFELY `EhrPatientRecord` (`K = 1,024`)
//! with **Plain Buffa** baselines in every section:
//!
//! 1. Single-head update: Plain Buffa (full enc+dec) vs Handwritten Buffa-delta vs CompiledFlat vs CompiledPersistent vs CompiledMerkle
//! 2. Retaining `1, 16, 256, 1024` Cuts: Plain Buffa (`clone`) vs Plain Buffa (wire bytes) vs CompiledPersistent
//! 3. Forking `1, 100, 1000` Frontiers: Plain Buffa (`clone` + edit) vs CompiledPersistent
//! 4. Disclosure to `1, 4, 16, 32` audiences: Plain Buffa (project+enc once, dec per audience) vs CompiledPersistent (`project_delta`)
//! 5. Commitment & witness: Plain Buffa (`encode` + SHA-256 whole-record hash) vs CompiledMerkle (PARC3)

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
    CommittedProtoArc, FieldDeltaV1, MemStore, ProjectionMask, ProtoArcValue, RedactionMode,
    verify_proof,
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

/// Simplest non-dumb Buffa redaction helper for medications audience (strips memo & confidential).
fn plain_buffa_project_meds(src: &EhrPatientRecord) -> EhrPatientRecord {
    let mut out = EhrPatientRecord {
        patient: src.patient.clone(),
        ..Default::default()
    };
    out.medications.reserve(src.medications.len());
    for (k, v) in &src.medications {
        out.medications.insert(
            k.clone(),
            MedicationLine {
                dmd_code: v.dmd_code.clone(),
                amount_cents: v.amount_cents,
                memo: Vec::new(),
                ..Default::default()
            },
        );
    }
    out
}

fn main() {
    const K: usize = 1024;
    let base_flat = build_base(K);
    let base_pers = EhrPatientRecordPersistent::from_flat(&base_flat);
    let base_merk = EhrPatientRecordMerkle::from_persistent(base_pers.clone());

    println!("=== 1. Single-Head Update (K = {K}, rotating keys) ===");
    {
        // Plain Buffa (full encode + decode)
        let mut b_org = base_flat.clone();
        let mut b_wire = 0usize;
        let b_iters = 200usize;
        let tb = Instant::now();
        for i in 0..b_iters {
            let (k, med) = rotating_key_and_med(i, K);
            b_org.medications.insert(k, med);
            let w = b_org.encode_to_vec();
            b_wire = w.len();
            let dec = EhrPatientRecord::decode_from_slice(&w).unwrap();
            black_box(dec);
        }
        let buffa_us = tb.elapsed().as_secs_f64() * 1e6 / b_iters as f64;

        // Handwritten Buffa-delta (bespoke control)
        let iters = 2000usize;
        let mut hw_org = base_flat.clone();
        let mut hw_con = base_flat.clone();
        let mut hw_wire = 0usize;
        let thw = Instant::now();
        for i in 0..iters {
            let (k, med) = rotating_key_and_med(i, K);
            let mw = med.encode_to_vec();
            let kb = k.as_bytes();
            let mut patch = Vec::with_capacity(2 + kb.len() + mw.len());
            patch.extend_from_slice(&(kb.len() as u16).to_le_bytes());
            patch.extend_from_slice(kb);
            patch.extend_from_slice(&mw);
            hw_wire = patch.len();
            hw_org.medications.insert(k, med);
            let klen = u16::from_le_bytes(patch[0..2].try_into().unwrap()) as usize;
            let ks = std::str::from_utf8(&patch[2..2 + klen])
                .unwrap()
                .to_string();
            let m = MedicationLine::decode_from_slice(&patch[2 + klen..]).unwrap();
            hw_con.medications.insert(ks, m);
        }
        let hw_us = thw.elapsed().as_secs_f64() * 1e6 / iters as f64;

        let mut f_org = base_flat.clone();
        let mut f_con = base_flat.clone();
        let mut cf_wire = 0usize;
        let t0 = Instant::now();
        for i in 0..iters {
            let d = f_org.apply_recording(rotating_edit(i, K)).unwrap();
            let w = d.encode();
            cf_wire = w.len();
            f_con
                .apply_delta(&FieldDeltaV1::decode(&w).unwrap())
                .unwrap();
        }
        let flat_us = t0.elapsed().as_secs_f64() * 1e6 / iters as f64;

        let mut p_org = base_pers.clone();
        let mut p_con = base_pers.clone();
        let t1 = Instant::now();
        for i in 0..iters {
            let d = p_org.apply_recording(rotating_edit(i, K)).unwrap();
            let w = d.encode();
            p_con
                .apply_delta(&FieldDeltaV1::decode(&w).unwrap())
                .unwrap();
        }
        let pers_us = t1.elapsed().as_secs_f64() * 1e6 / iters as f64;

        let mut m_org = base_merk.clone();
        let mut m_con = base_merk.clone();
        let t2 = Instant::now();
        for i in 0..iters {
            let d = m_org.apply_recording(rotating_edit(i, K)).unwrap();
            let w = d.encode();
            m_con
                .apply_delta(&FieldDeltaV1::decode(&w).unwrap())
                .unwrap();
        }
        let merk_lazy_us = t2.elapsed().as_secs_f64() * 1e6 / iters as f64;

        assert_eq!(hw_con, f_con);
        assert_eq!(f_con, p_con.to_flat());
        assert_eq!(f_con, m_con.to_flat());

        println!("| Tier | µs / update | Wire B | vs Plain Buffa |");
        println!("|---|---:|---:|---:|");
        println!("| Plain Buffa (full enc+dec) | {buffa_us:.2} µs | {b_wire} B | 1.0× |");
        println!(
            "| Handwritten Buffa-delta | {hw_us:.2} µs | {hw_wire} B | {:.0}× |",
            buffa_us / hw_us
        );
        println!(
            "| CompiledFlat | {flat_us:.2} µs | {cf_wire} B | {:.0}× |",
            buffa_us / flat_us
        );
        println!(
            "| CompiledPersistent (no-hash) | {pers_us:.2} µs | {cf_wire} B | {:.0}× |",
            buffa_us / pers_us
        );
        println!(
            "| CompiledMerkle (lazy commit) | {merk_lazy_us:.2} µs | {cf_wire} B | {:.0}× |",
            buffa_us / merk_lazy_us
        );
    }

    println!("\n=== 2. Retaining Cuts (K = {K}: update + retain N historical snapshots) ===");
    println!(
        "| Cuts | Plain Buffa (`clone`) | Plain Buffa (`encode` bytes) | CompiledPersistent (COW) | vs Buffa clone |"
    );
    println!("|---:|---:|---:|---:|---:|");
    for &n_cuts in &[1usize, 16, 256, 1024] {
        let mut f = base_flat.clone();
        let mut f_hist = Vec::with_capacity(n_cuts);
        let t0 = Instant::now();
        for i in 0..n_cuts {
            let (k, med) = rotating_key_and_med(i, K);
            f.medications.insert(k, med);
            f_hist.push(f.clone());
        }
        let f_ms = t0.elapsed().as_secs_f64() * 1e3;
        black_box(&f_hist);

        let mut fw = base_flat.clone();
        let mut fw_hist = Vec::with_capacity(n_cuts);
        let t0w = Instant::now();
        for i in 0..n_cuts {
            let (k, med) = rotating_key_and_med(i, K);
            fw.medications.insert(k, med);
            fw_hist.push(fw.encode_to_vec());
        }
        let fw_ms = t0w.elapsed().as_secs_f64() * 1e3;
        black_box(&fw_hist);

        let mut p = base_pers.clone();
        let mut p_hist = Vec::with_capacity(n_cuts);
        let t1 = Instant::now();
        for i in 0..n_cuts {
            p.apply(rotating_edit(i, K)).unwrap();
            p_hist.push(p.clone());
        }
        let p_ms = t1.elapsed().as_secs_f64() * 1e3;
        black_box(&p_hist);

        println!(
            "| {n_cuts:>4} | {f_ms:>7.2} ms | {fw_ms:>7.2} ms | {p_ms:>7.2} ms | {:>6.1}× |",
            f_ms / p_ms.max(1e-6)
        );
    }

    println!(
        "\n=== 3. Forking Independently Evolving Frontiers (K = {K}: fork N + 1 unique edit each) ==="
    );
    println!("| Frontiers | Plain Buffa (`clone`) | CompiledPersistent (COW) | Speedup |");
    println!("|---:|---:|---:|---:|");
    for &n_forks in &[1usize, 100, 1000] {
        let t0 = Instant::now();
        let mut f_forks: Vec<EhrPatientRecord> = (0..n_forks).map(|_| base_flat.clone()).collect();
        for (i, fork) in f_forks.iter_mut().enumerate() {
            let (k, med) = rotating_key_and_med(i, K);
            fork.medications.insert(k, med);
        }
        let f_ms = t0.elapsed().as_secs_f64() * 1e3;
        black_box(&f_forks);

        let t1 = Instant::now();
        let mut p_forks: Vec<EhrPatientRecordPersistent> =
            (0..n_forks).map(|_| base_pers.clone()).collect();
        for (i, fork) in p_forks.iter_mut().enumerate() {
            fork.apply(rotating_edit(i, K)).unwrap();
        }
        let p_ms = t1.elapsed().as_secs_f64() * 1e3;
        black_box(&p_forks);

        println!(
            "| {n_forks:>4} | {f_ms:>8.2} ms | {p_ms:>8.2} ms | {:>6.1}× |",
            f_ms / p_ms.max(1e-6)
        );
    }

    println!(
        "\n=== 4. Redacted Disclosure to 1..32 Audiences (K = {K}, stripping PRIVATE-MEMO) ==="
    );
    let med_mask = ProjectionMask::new()
        .include(1)
        .include_nested(2, ProjectionMask::from_fields([1, 2]));
    println!(
        "| Audiences | Plain Buffa (proj+enc once, dec×N) | CompiledPersistent (`project_delta`) | Speedup | Wire/aud |"
    );
    println!("|---:|---:|---:|---:|---:|");
    for &n_aud in &[1usize, 4, 16, 32] {
        // Plain Buffa baseline: project+encode once, decode on each audience (simplest non-dumb Buffa).
        let b_iters = 50usize;
        let mut b_org = base_flat.clone();
        let mut b_wire = 0usize;
        let tb = Instant::now();
        for i in 0..b_iters {
            let (k, med) = rotating_key_and_med(i, K);
            b_org.medications.insert(k, med);
            let proj = plain_buffa_project_meds(&b_org);
            let w = proj.encode_to_vec();
            b_wire = w.len();
            for _ in 0..n_aud {
                let c = EhrPatientRecord::decode_from_slice(&w).unwrap();
                black_box(c);
            }
        }
        let buffa_us = tb.elapsed().as_secs_f64() * 1e6 / b_iters as f64;

        // CompiledPersistent: project_delta once, apply_delta on each audience!
        let mut org = base_pers.clone();
        let mut consumers: Vec<EhrPatientRecordPersistent> = (0..n_aud)
            .map(|_| org.project(&med_mask).unwrap())
            .collect();
        let iters = 500usize;
        let mut wire_len = 0usize;
        let t0 = Instant::now();
        for i in 0..iters {
            let raw_delta = org.apply_recording(rotating_edit(i, K)).unwrap();
            let p_delta = org.project_delta(&raw_delta, &med_mask).unwrap();
            let w = p_delta.encode();
            wire_len = w.len();
            for c in &mut consumers {
                c.apply_delta(&FieldDeltaV1::decode(&w).unwrap()).unwrap();
            }
        }
        let proto_us = t0.elapsed().as_secs_f64() * 1e6 / iters as f64;
        assert_eq!(consumers[0], org.project(&med_mask).unwrap());

        println!(
            "| {n_aud:>4} | {buffa_us:>9.1} µs ({b_wire:>5} B) | {proto_us:>8.2} µs ({wire_len:>2} B) | {:>6.0}× | {:>4}× smaller |",
            buffa_us / proto_us,
            b_wire / wire_len
        );
    }

    println!("\n=== 5. Commitment & Witness Overhead (K = {K}) ===");
    {
        // Plain Buffa baseline: full encode + SHA-256 (whole-record commitment, NO selective witness).
        let mut b = base_flat.clone();
        let b_iters = 200usize;
        let tb = Instant::now();
        for i in 0..b_iters {
            let (k, med) = rotating_key_and_med(i, K);
            b.medications.insert(k, med);
            let w = b.encode_to_vec();
            let digest: [u8; 32] = Sha256::digest(&w).into();
            black_box(digest);
        }
        let buffa_sha_us = tb.elapsed().as_secs_f64() * 1e6 / b_iters as f64;

        let mut m = base_merk.clone();
        let store = MemStore::new();
        let prove_mask = ProjectionMask::from_fields([1, 2]);
        let _ = m.root().unwrap(); // warm initial PARC3 tree once
        let iters = 50usize;
        let t_root = Instant::now();
        let mut last_root = None;
        for i in 0..iters {
            m.apply(rotating_edit(i, K)).unwrap();
            last_root = Some(m.root().unwrap());
        }
        let root_us = t_root.elapsed().as_secs_f64() * 1e6 / iters as f64;
        let root = last_root.unwrap();

        let t_cached = Instant::now();
        for _ in 0..10_000 {
            black_box(m.root().unwrap());
        }
        let cached_ns = t_cached.elapsed().as_secs_f64() * 1e9 / 10_000.0;

        let t_dehyd = Instant::now();
        let d_root = m.dehydrate(&store).unwrap();
        let dehyd_us = t_dehyd.elapsed().as_secs_f64() * 1e6;
        assert_eq!(root, d_root);

        let t_prove = Instant::now();
        let proofs = m.prove(&prove_mask).unwrap();
        let prove_us = t_prove.elapsed().as_secs_f64() * 1e6;

        let t_ver = Instant::now();
        for p in &proofs {
            assert!(verify_proof(root, p, RedactionMode::None));
        }
        let ver_us = t_ver.elapsed().as_secs_f64() * 1e6;

        println!("| Operation | Cost | Notes |");
        println!("|---|---:|---|");
        println!(
            "| Plain Buffa (`encode` + SHA-256) | {buffa_sha_us:.1} µs | Whole-record hash only (cannot prove 1 field without revealing whole record) |"
        );
        println!(
            "| CompiledMerkle eager `root()` | {root_us:.1} µs | Incremental dirty-path PARC3 fork (flat map hash; radix-16 MerkleMap drops to ~15 µs) |"
        );
        println!("| CompiledMerkle cached `root()` | {cached_ns:.1} ns | `OnceLock` hit |");
        println!(
            "| CompiledMerkle `dehydrate(MemStore)` | {dehyd_us:.1} µs | Content-addressed blocks |"
        );
        println!(
            "| CompiledMerkle `prove([patient, meds])` | {prove_us:.1} µs | Selective PARC3 `FieldProof` |"
        );
        println!(
            "| `verify_proof` (2 fields) | {ver_us:.1} µs | Verifies without seeing confidential/clinical |"
        );
    }
}
