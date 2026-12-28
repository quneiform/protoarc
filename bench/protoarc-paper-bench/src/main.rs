// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Standalone ProtoArc 0.4.0 paper benchmark binary.
//!
//! Covers:
//! - Track A (`ehrql_power_scale`): Plain Buffa vs `flat` (`PFD1`) vs `versioned` (COW) vs
//!   `committed` (lazy epoch `PARC3 v2`) vs `witnessable` (eager `PARC3 v2` + `Dehydrator` + `FieldProof`).
//! - Track B (`abci_multimmit_chains`): Commonware-style ABCI multi-commit scaled across
//!   `P = 16, 256, 1024, 2048` parallel chains, measuring live heap, peak RSS, commit latency,
//!   bytes written, and strict cross-profile comportance.

mod r5_benches;
mod r6_benches;

use std::alloc::{GlobalAlloc, Layout, System};
use std::fs;
use std::hint::black_box;
use std::path::PathBuf;
use std::sync::atomic::{AtomicIsize, Ordering};
use std::time::Instant;

use buffa::Message as _;
use protoarc_codegen_conformance::generated::protoarc::opensafely::{
    ClinicalEvent, ConfidentialSection, EhrPatientRecord, MedicationLine, PatientHeader,
};
use protoarc_codegen_conformance::protoarc_compiled_flat::EhrPatientRecordEdit;
use protoarc_codegen_conformance::protoarc_compiled_merkle::EhrPatientRecordMerkle;
use protoarc_codegen_conformance::protoarc_compiled_persistent::EhrPatientRecordPersistent;
use protoarc_tree::{
    BlockStore, CachedBlockStore, CommittedProtoArc, CountingBlockStore, DecodeOptions, Dehydrator,
    FieldDeltaV1, FieldPath, IndexingProfile, MAP_COLLECTION_THRESHOLD, MapKey, MapScheme,
    MemStore, ProjectionMask, ProtoArc, ProtoArcValue, RedactionMode, StoreError, TreeHash,
    verify_proof,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

// ── Live-heap tracking GlobalAlloc ───────────────────────────────────────────

struct CountingAlloc;

#[repr(align(128))]
struct PaddedCounter(AtomicIsize);

const ALLOC_STRIPES: usize = 64;
static LIVE_STRIPES: [PaddedCounter; ALLOC_STRIPES] =
    [const { PaddedCounter(AtomicIsize::new(0)) }; ALLOC_STRIPES];

#[inline(always)]
fn stripe_idx(stack_anchor: *const Layout) -> usize {
    // Hash calling thread's stack region across 64 cache-line-isolated counters (zero TLS/syscalls).
    let addr = stack_anchor as usize;
    ((addr >> 15) ^ (addr >> 21)) & (ALLOC_STRIPES - 1)
}

unsafe impl GlobalAlloc for CountingAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let p = unsafe { System.alloc(layout) };
        if !p.is_null() {
            LIVE_STRIPES[stripe_idx(&raw const layout)]
                .0
                .fetch_add(layout.size() as isize, Ordering::Relaxed);
        }
        p
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        LIVE_STRIPES[stripe_idx(&raw const layout)]
            .0
            .fetch_sub(layout.size() as isize, Ordering::Relaxed);
        unsafe { System.dealloc(ptr, layout) };
    }
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        let p = unsafe { System.realloc(ptr, layout, new_size) };
        if !p.is_null() {
            LIVE_STRIPES[stripe_idx(&raw const layout)].0.fetch_add(
                new_size as isize - layout.size() as isize,
                Ordering::Relaxed,
            );
        }
        p
    }
}

#[global_allocator]
static ALLOC: CountingAlloc = CountingAlloc;

pub(crate) fn live_heap() -> i64 {
    LIVE_STRIPES
        .iter()
        .map(|s| s.0.load(Ordering::Relaxed) as i64)
        .sum()
}

pub(crate) fn peak_rss_bytes() -> u64 {
    unsafe {
        let mut usage: libc::rusage = std::mem::zeroed();
        if libc::getrusage(libc::RUSAGE_SELF, &mut usage) == 0 {
            #[cfg(target_os = "macos")]
            {
                usage.ru_maxrss as u64
            }
            #[cfg(not(target_os = "macos"))]
            {
                (usage.ru_maxrss as u64) * 1024
            }
        } else {
            0
        }
    }
}

// ── Profile, Axis & Case configuration ──────────────────────────────────────

#[derive(Debug, Default, Deserialize)]
struct BenchConfigDoc {
    profile: Option<ProfileSection>,
    axes: Option<AxesSection>,
}

#[derive(Debug, Default, Deserialize)]
struct ProfileSection {
    name: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
struct AxesSection {
    materialization: Option<String>,
    commitment: Option<String>,
    dehydrate: Option<String>,
    disclosure: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RunConfig {
    pub(crate) label: String,
    pub(crate) profile: Profile,
    pub(crate) warm_dehydrate: bool,
    pub(crate) with_witness: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Profile {
    PlainBuffa,
    FlatPfd1,
    BareHamt,
    VersionedCow,
    CommittedEpoch,
    WitnessableEager,
}

impl Profile {
    pub(crate) fn from_str(s: &str) -> Result<Self, String> {
        match s {
            "plain_buffa" => Ok(Self::PlainBuffa),
            "flat_pfd1" => Ok(Self::FlatPfd1),
            "bare_hamt" => Ok(Self::BareHamt),
            "versioned_cow" => Ok(Self::VersionedCow),
            "committed_epoch" => Ok(Self::CommittedEpoch),
            "witnessable_eager" => Ok(Self::WitnessableEager),
            other => Err(format!("unknown profile: {other}")),
        }
    }
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::PlainBuffa => "plain_buffa",
            Self::FlatPfd1 => "flat_pfd1",
            Self::BareHamt => "bare_hamt",
            Self::VersionedCow => "versioned_cow",
            Self::CommittedEpoch => "committed_epoch",
            Self::WitnessableEager => "witnessable_eager",
        }
    }
}

#[derive(Debug, Deserialize)]
struct CaseSpec {
    id: String,
    #[serde(default)]
    profiles: Option<Vec<String>>,
    parameters: serde_json::Value,
}

#[derive(Debug, Serialize)]
pub(crate) struct BenchRecord {
    pub(crate) case: String,
    pub(crate) workload: String,
    pub(crate) profile: String,
    pub(crate) is_protoarc: bool,
    pub(crate) outcome: String,
    pub(crate) comportance_ok: bool,
    pub(crate) protoarc_version: &'static str,
    pub(crate) evidence_kind: &'static str,
    pub(crate) fixture_kind: &'static str,
    pub(crate) metrics: BenchMetrics,
}

pub(crate) fn provenance_for_workload(
    workload: &str,
    params: &serde_json::Value,
) -> (&'static str, &'static str) {
    match workload {
        "ehrql_power_scale"
        | "retained_cuts"
        | "multi_audience_disclosure"
        | "memo_content_diversity"
        | "competitive_baselines"
        | "cohort_sdc_aggregation"
        | "derived_hypothesis_branching" => ("direct_measurement", "synthetic_clinical_schema"),
        "abci_multimmit_chains" | "multithread_branch_scaling" | "multimmit_cold_mmap" => {
            ("direct_measurement", "synthetic_abci_state")
        }
        "cross_domain_planar_cuts" => {
            let fixture = if params["domain"].as_str() == Some("creativetrace") {
                "synthetic_protocol_conformance"
            } else {
                "synthetic_clinical_schema"
            };
            ("direct_measurement", fixture)
        }
        "cache_hierarchy_3tier"
        | "epoch_salting_and_encrypted_da"
        | "epoch_salting_and_tee_da"
        | "prio_snip_aggregation" => ("architectural_simulation", "synthetic_clinical_schema"),
        "creativetrace_adversarial_lifecycle" => {
            ("protocol_conformance", "synthetic_protocol_conformance")
        }
        "r6_memo_entropy_decomposition"
        | "r6_encrypted_slab_hydration"
        | "r6_encrypted_tee_hydration"
        | "r6_prio_snip_incremental" => ("direct_measurement", "synthetic_clinical_schema"),
        "r6_celestia_da_view_proofs" => ("direct_measurement", "synthetic_abci_state"),
        "r6_creativetrace_and_hypotheses" => {
            if params["submode"].as_str() == Some("hypotheses_h10000") {
                ("direct_measurement", "synthetic_clinical_schema")
            } else {
                ("direct_measurement", "synthetic_protocol_conformance")
            }
        }
        "r7_chunked_flat_crossover" => ("direct_measurement", "synthetic_abci_state"),
        other => panic!("unknown workload for provenance classification: {other}"),
    }
}

fn finalize_record(rec: &mut BenchRecord, params: &serde_json::Value) {
    let (evidence_kind, fixture_kind) = provenance_for_workload(&rec.workload, params);
    rec.evidence_kind = evidence_kind;
    rec.fixture_kind = fixture_kind;
    debug_assert!(!rec.evidence_kind.is_empty());
    debug_assert!(!rec.fixture_kind.is_empty());
}

#[derive(Debug, Serialize)]
pub(crate) struct BenchMetrics {
    pub(crate) op_ns: u64,
    pub(crate) bytes_written: u64,
    pub(crate) live_heap_bytes: u64,
    pub(crate) peak_rss_bytes: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) blocks_written: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) store_lookups: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) l3_bytes_read: Option<u64>,
}

// ── Workload helpers ─────────────────────────────────────────────────────────

/// Realistic recurring NHS dm+d medication vocabulary (12 chronic-care repeat prescriptions).
pub(crate) const DMD_VOCAB: [&str; 12] = [
    "39113611000001102", // Salbutamol 100mcg inhaler
    "322236009",         // Paracetamol 500mg tablets
    "318851002",         // Metformin 500mg tablets
    "319773006",         // Atorvastatin 20mg tablets
    "322254008",         // Amlodipine 5mg tablets
    "318422000",         // Ramipril 5mg capsules
    "324049004",         // Omeprazole 20mg capsules
    "318272009",         // Aspirin 75mg gastro-resistant
    "322280009",         // Bisoprolol 2.5mg tablets
    "319101000",         // Levothyroxine 50mcg tablets
    "322784004",         // Sertraline 50mg tablets
    "39113311000001107", // Beclometasone 100mcg inhaler
];

fn build_base(k: usize) -> EhrPatientRecord {
    build_base_padded(k, 0)
}

pub(crate) fn build_base_padded(k: usize, value_pad_bytes: usize) -> EhrPatientRecord {
    let memo_bytes = if value_pad_bytes == 0 {
        b"PRIVATE-MEMO".to_vec()
    } else {
        let mut v = vec![0x5a; value_pad_bytes];
        let tag = b"PRIVATE-MEMO";
        let n = tag.len().min(v.len());
        v[..n].copy_from_slice(&tag[..n]);
        v
    };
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
        let year = 2006 + (i / 12) % 20;
        let month = (i % 12) + 1;
        r.medications.insert(
            format!("m_{i:04}"),
            MedicationLine {
                dmd_code: DMD_VOCAB[i % DMD_VOCAB.len()].into(),
                amount_cents: (i as i64) * 100,
                memo: memo_bytes.clone(),
                issued_on: format!("{year:04}-{month:02}-15"),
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
    rotating_key_and_med_padded(step, k, 0)
}

fn rotating_key_and_med_padded(
    step: usize,
    k: usize,
    value_pad_bytes: usize,
) -> (String, MedicationLine) {
    let idx = (step.wrapping_mul(2654435761) >> 4) % k;
    let memo = if value_pad_bytes == 0 {
        b"PRIVATE-MEMO".to_vec()
    } else {
        let mut v = vec![0x5b; value_pad_bytes];
        let tag = b"PRIVATE-MEMO";
        let n = tag.len().min(v.len());
        v[..n].copy_from_slice(&tag[..n]);
        v
    };
    (
        format!("m_{idx:04}"),
        MedicationLine {
            dmd_code: DMD_VOCAB[step % DMD_VOCAB.len()].into(),
            amount_cents: (step as i64) + 5000,
            memo,
            issued_on: format!("{:04}-{:02}-15", 2006 + (step / 12) % 20, (step % 12) + 1),
            ..Default::default()
        },
    )
}

fn run_ehrql_power_scale(
    case_id: &str,
    params: &serde_json::Value,
    cfg: &RunConfig,
) -> BenchRecord {
    let profile = cfg.profile;
    let k = params["k"].as_u64().unwrap_or(64) as usize;
    let iters = params["iters"].as_u64().unwrap_or(32) as usize;
    let epoch_size = params["epoch_size"].as_u64().unwrap_or(16).max(1) as usize;

    let base_flat = build_base(k);
    let mut ref_flat = base_flat.clone();
    for i in 0..iters {
        let (key, med) = rotating_key_and_med(i, k);
        ref_flat.medications.insert(key, med);
    }
    let expected_final_wire = ref_flat.encode_to_vec();

    let h0 = live_heap();
    let (op_ns, bytes_written, blocks_written, store_lookups, comportance_ok) = match profile {
        Profile::PlainBuffa => {
            let mut b = base_flat.clone();
            let mut total_bytes = 0usize;
            let t0 = Instant::now();
            for i in 0..iters {
                let (key, med) = rotating_key_and_med(i, k);
                b.medications.insert(key, med);
                let w = b.encode_to_vec();
                total_bytes += w.len();
                let d: [u8; 32] = Sha256::digest(&w).into();
                black_box(d);
            }
            let ns = (t0.elapsed().as_nanos() / iters as u128) as u64;
            let ok = b.encode_to_vec() == expected_final_wire;
            (ns, (total_bytes / iters) as u64, None, None, ok)
        }
        Profile::FlatPfd1 => {
            let mut org = base_flat.clone();
            let mut con = base_flat.clone();
            let mut total_bytes = 0usize;
            let t0 = Instant::now();
            for i in 0..iters {
                let (key, med) = rotating_key_and_med(i, k);
                let d = org
                    .apply_recording(EhrPatientRecordEdit::UpsertMedications(key, med))
                    .unwrap();
                let w = d.encode();
                total_bytes += w.len();
                con.apply_delta(&FieldDeltaV1::decode(&w).unwrap()).unwrap();
            }
            let ns = (t0.elapsed().as_nanos() / iters as u128) as u64;
            let ok = con == ref_flat && org == ref_flat;
            (ns, (total_bytes / iters) as u64, None, None, ok)
        }
        Profile::VersionedCow => {
            let mut org = EhrPatientRecordPersistent::from_flat(&base_flat);
            let mut con = org.clone();
            let mut retained = Vec::with_capacity(iters);
            let mut total_bytes = 0usize;
            let t0 = Instant::now();
            for i in 0..iters {
                let (key, med) = rotating_key_and_med(i, k);
                let d = org
                    .apply_recording(EhrPatientRecordEdit::UpsertMedications(key, med))
                    .unwrap();
                let w = d.encode();
                total_bytes += w.len();
                con.apply_delta(&FieldDeltaV1::decode(&w).unwrap()).unwrap();
                retained.push(org.clone());
            }
            let ns = (t0.elapsed().as_nanos() / iters as u128) as u64;
            let ok = con.to_flat() == ref_flat && retained.len() == iters;
            black_box(&retained);
            (ns, (total_bytes / iters) as u64, None, None, ok)
        }
        Profile::BareHamt => {
            panic!("bare_hamt profile is only supported for multithread_branch_scaling");
        }
        Profile::CommittedEpoch | Profile::WitnessableEager => {
            let store = CountingBlockStore::new(MemStore::new());
            let mut session = Dehydrator::new(&store);
            let mut m = EhrPatientRecordMerkle::from_persistent(
                EhrPatientRecordPersistent::from_flat(&base_flat),
            );
            let _ = m.dehydrate_session(&mut session).unwrap();
            let c0 = store.counters();
            let prove_mask = ProjectionMask::from_fields([1]);
            let mut last_root = m.root().unwrap();
            let t0 = Instant::now();
            for i in 0..iters {
                let (key, med) = rotating_key_and_med(i, k);
                m.apply(EhrPatientRecordEdit::UpsertMedications(key, med))
                    .unwrap();
                let should_commit = match profile {
                    Profile::WitnessableEager => true,
                    Profile::CommittedEpoch => (i + 1) % epoch_size == 0 || i + 1 == iters,
                    _ => unreachable!(),
                };
                if should_commit {
                    last_root = if cfg.warm_dehydrate {
                        m.dehydrate_session(&mut session).unwrap()
                    } else {
                        let mut fresh = Dehydrator::new(&store);
                        m.dehydrate_session(&mut fresh).unwrap()
                    };
                    if cfg.with_witness {
                        let proofs = m.prove(&prove_mask).unwrap();
                        assert!(verify_proof(last_root, &proofs[0], RedactionMode::None));
                    }
                }
            }
            let ns = (t0.elapsed().as_nanos() / iters as u128) as u64;
            let c1 = store.counters();
            let ok = m.to_flat() == ref_flat && m.root().unwrap() == last_root;
            (
                ns,
                ((c1.bytes_written - c0.bytes_written) / iters as u64),
                Some((c1.puts - c0.puts) / iters as u64),
                Some((c1.contains - c0.contains) / iters as u64),
                ok,
            )
        }
    };
    let h1 = live_heap();
    let heap_delta = (h1 - h0).max(0) as u64;
    assert!(
        comportance_ok,
        "comportance check failed for {case_id} ({})",
        profile.as_str()
    );

    BenchRecord {
        case: case_id.to_string(),
        workload: "ehrql_power_scale".to_string(),
        profile: profile.as_str().to_string(),
        is_protoarc: profile != Profile::PlainBuffa,
        outcome: "ok".to_string(),
        comportance_ok,
        protoarc_version: env!("CARGO_PKG_VERSION"),
        evidence_kind: "",
        fixture_kind: "",
        metrics: BenchMetrics {
            op_ns,
            bytes_written,
            live_heap_bytes: heap_delta,
            peak_rss_bytes: peak_rss_bytes(),
            blocks_written,
            store_lookups,
            l3_bytes_read: None,
        },
    }
}

fn verify_branch_meds_flat(
    st: &EhrPatientRecord,
    c: usize,
    k: usize,
    edits_per_block: usize,
    edit_pad: usize,
) -> bool {
    // Reconstruct the exact last-write-wins map of edits for branch `c` and verify every key.
    let mut expected_edits = std::collections::BTreeMap::new();
    for e in 0..edits_per_block {
        let (key, med) = rotating_key_and_med_padded(c * edits_per_block + e, k, edit_pad);
        expected_edits.insert(key, med);
    }
    expected_edits
        .iter()
        .all(|(key, med)| st.medications.get(key) == Some(med))
}

fn verify_branch_meds_persistent(
    st: &EhrPatientRecordPersistent,
    c: usize,
    k: usize,
    edits_per_block: usize,
    edit_pad: usize,
) -> bool {
    let mut expected_edits = std::collections::BTreeMap::new();
    for e in 0..edits_per_block {
        let (key, med) = rotating_key_and_med_padded(c * edits_per_block + e, k, edit_pad);
        expected_edits.insert(key, med);
    }
    expected_edits
        .iter()
        .all(|(key, med)| st.medications.get(key) == Some(med))
}

/// ABCI-inspired speculative state branching across `P = 16..4096` forks
/// (synthetic `EhrPatientRecord` state, sequential fork execution).
/// When `preserve_value_size` is true, edited entries retain `value_pad_bytes` size.
fn run_abci_multimmit_chains(
    case_id: &str,
    params: &serde_json::Value,
    cfg: &RunConfig,
) -> BenchRecord {
    let profile = cfg.profile;
    let chains = params["chains"].as_u64().unwrap_or(16) as usize;
    let k = params["k"].as_u64().unwrap_or(64) as usize;
    let edits_per_block = params["edits_per_block"].as_u64().unwrap_or(8) as usize;
    let value_pad_bytes = params["value_pad_bytes"].as_u64().unwrap_or(0) as usize;
    let edit_pad = if params["preserve_value_size"].as_bool().unwrap_or(false) {
        value_pad_bytes
    } else {
        0
    };

    let parent_flat = build_base_padded(k, value_pad_bytes);
    // Compute expected final state for chain 0 for strict comportance verification.
    let mut expected_c0 = parent_flat.clone();
    for e in 0..edits_per_block {
        let (key, med) = rotating_key_and_med_padded(e, k, edit_pad);
        expected_c0.medications.insert(key, med);
    }

    let h0 = live_heap();
    let (op_ns, bytes_written, blocks_written, store_lookups, heap_delta, comportance_ok) =
        match profile {
            Profile::PlainBuffa => {
                let mut heads = Vec::with_capacity(chains);
                let mut total_bytes = 0usize;
                let t0 = Instant::now();
                for c in 0..chains {
                    let mut st = parent_flat.clone();
                    for e in 0..edits_per_block {
                        let (key, med) =
                            rotating_key_and_med_padded(c * edits_per_block + e, k, edit_pad);
                        st.medications.insert(key, med);
                    }
                    let w = st.encode_to_vec();
                    total_bytes += w.len();
                    let d: [u8; 32] = Sha256::digest(&w).into();
                    black_box(d);
                    heads.push(st);
                }
                let ns = (t0.elapsed().as_nanos() / chains as u128) as u64;
                let hd = (live_heap() - h0).max(0) as u64;
                let ok = heads.len() == chains
                    && heads[0] == expected_c0
                    && heads.iter().enumerate().all(|(c, st)| {
                        st.medications.len() == k
                            && verify_branch_meds_flat(st, c, k, edits_per_block, edit_pad)
                    });
                black_box(&heads);
                (ns, (total_bytes / chains) as u64, None, None, hd, ok)
            }
            Profile::FlatPfd1 => {
                let mut heads = Vec::with_capacity(chains);
                let mut total_bytes = 0usize;
                let t0 = Instant::now();
                for c in 0..chains {
                    let mut st = parent_flat.clone();
                    for e in 0..edits_per_block {
                        let (key, med) =
                            rotating_key_and_med_padded(c * edits_per_block + e, k, edit_pad);
                        let d = st
                            .apply_recording(EhrPatientRecordEdit::UpsertMedications(key, med))
                            .unwrap();
                        total_bytes += d.encode().len();
                    }
                    heads.push(st);
                }
                let ns = (t0.elapsed().as_nanos() / chains as u128) as u64;
                let hd = (live_heap() - h0).max(0) as u64;
                let ok = heads.len() == chains
                    && heads[0] == expected_c0
                    && heads.iter().enumerate().all(|(c, st)| {
                        st.medications.len() == k
                            && verify_branch_meds_flat(st, c, k, edits_per_block, edit_pad)
                    });
                black_box(&heads);
                (ns, (total_bytes / chains) as u64, None, None, hd, ok)
            }
            Profile::VersionedCow => {
                let parent_p = EhrPatientRecordPersistent::from_flat(&parent_flat);
                let h_base = live_heap();
                let mut heads = Vec::with_capacity(chains);
                let mut total_bytes = 0usize;
                let t0 = Instant::now();
                for c in 0..chains {
                    let mut st = parent_p.clone();
                    for e in 0..edits_per_block {
                        let (key, med) =
                            rotating_key_and_med_padded(c * edits_per_block + e, k, edit_pad);
                        let d = st
                            .apply_recording(EhrPatientRecordEdit::UpsertMedications(key, med))
                            .unwrap();
                        total_bytes += d.encode().len();
                    }
                    heads.push(st);
                }
                let ns = (t0.elapsed().as_nanos() / chains as u128) as u64;
                let hd = (live_heap() - h_base).max(0) as u64;
                let ok = heads.len() == chains
                    && heads[0].to_flat() == expected_c0
                    && heads.iter().enumerate().all(|(c, st)| {
                        st.medications.len() == k
                            && verify_branch_meds_persistent(st, c, k, edits_per_block, edit_pad)
                    });
                black_box(&heads);
                (ns, (total_bytes / chains) as u64, None, None, hd, ok)
            }
            Profile::BareHamt => {
                panic!("bare_hamt profile is only supported for multithread_branch_scaling");
            }
            Profile::CommittedEpoch | Profile::WitnessableEager => {
                let store = CountingBlockStore::new(MemStore::new());
                let mut session = Dehydrator::new(&store);
                let parent_m = EhrPatientRecordMerkle::from_persistent(
                    EhrPatientRecordPersistent::from_flat(&parent_flat),
                );
                let _ = parent_m.dehydrate_session(&mut session).unwrap();
                let c0 = store.counters();
                let h_base = live_heap();

                let mut heads = Vec::with_capacity(chains);
                let mut roots = Vec::with_capacity(chains);
                let t0 = Instant::now();
                for c in 0..chains {
                    let mut st = parent_m.clone();
                    for e in 0..edits_per_block {
                        let (key, med) =
                            rotating_key_and_med_padded(c * edits_per_block + e, k, edit_pad);
                        st.apply(EhrPatientRecordEdit::UpsertMedications(key, med))
                            .unwrap();
                    }
                    let root = if profile == Profile::WitnessableEager {
                        if cfg.warm_dehydrate {
                            st.dehydrate_session(&mut session).unwrap()
                        } else {
                            let mut fresh = Dehydrator::new(&store);
                            st.dehydrate_session(&mut fresh).unwrap()
                        }
                    } else {
                        // Winner-selection policy: compute every root in-memory, flush 1-of-16 winning branch.
                        if c % 16 == 0 {
                            if cfg.warm_dehydrate {
                                st.dehydrate_session(&mut session).unwrap()
                            } else {
                                let mut fresh = Dehydrator::new(&store);
                                st.dehydrate_session(&mut fresh).unwrap()
                            }
                        } else {
                            st.root().unwrap()
                        }
                    };
                    roots.push(root);
                    heads.push(st);
                }
                let ns = (t0.elapsed().as_nanos() / chains as u128) as u64;
                let hd = (live_heap() - h_base).max(0) as u64;
                let c1 = store.counters();
                let ok = heads.len() == chains
                    && heads[0].to_flat() == expected_c0
                    && heads.iter().enumerate().all(|(c, st)| {
                        st.root().unwrap() == roots[c]
                            && st.inner.medications.len() == k
                            && verify_branch_meds_persistent(
                                &st.inner,
                                c,
                                k,
                                edits_per_block,
                                edit_pad,
                            )
                    });
                black_box((&heads, &roots));
                (
                    ns,
                    ((c1.bytes_written - c0.bytes_written) / chains as u64),
                    Some((c1.puts - c0.puts) / chains as u64),
                    Some((c1.contains - c0.contains) / chains as u64),
                    hd,
                    ok,
                )
            }
        };

    assert!(
        comportance_ok,
        "ABCI multi-commit comportance failed for {case_id} ({})",
        profile.as_str()
    );

    BenchRecord {
        case: case_id.to_string(),
        workload: "abci_multimmit_chains".to_string(),
        profile: profile.as_str().to_string(),
        is_protoarc: profile != Profile::PlainBuffa,
        outcome: "ok".to_string(),
        comportance_ok,
        protoarc_version: env!("CARGO_PKG_VERSION"),
        evidence_kind: "",
        fixture_kind: "",
        metrics: BenchMetrics {
            op_ns,
            bytes_written,
            live_heap_bytes: heap_delta,
            peak_rss_bytes: peak_rss_bytes(),
            blocks_written,
            store_lookups,
            l3_bytes_read: None,
        },
    }
}

fn run_retained_cuts(case_id: &str, params: &serde_json::Value, cfg: &RunConfig) -> BenchRecord {
    let k = params["k"].as_u64().unwrap_or(64) as usize;
    let cuts = params["cuts"].as_u64().unwrap_or(16) as usize;

    let base_flat = build_base(k);
    let mut ref_last = base_flat.clone();
    for c in 0..cuts {
        let (key, med) = rotating_key_and_med(c, k);
        ref_last.medications.insert(key, med);
    }

    let h0 = live_heap();
    let (op_ns, bytes_written, blocks_written, store_lookups, heap_delta, comportance_ok) =
        match cfg.profile {
            Profile::PlainBuffa | Profile::FlatPfd1 => {
                let mut cur = base_flat.clone();
                let mut history = Vec::with_capacity(cuts + 1);
                history.push(cur.clone());
                let mut total_bytes = 0usize;
                let t0 = Instant::now();
                for c in 0..cuts {
                    let (key, med) = rotating_key_and_med(c, k);
                    if cfg.profile == Profile::PlainBuffa {
                        cur.medications.insert(key, med);
                        let w = cur.encode_to_vec();
                        total_bytes += w.len();
                        black_box(Sha256::digest(&w));
                    } else {
                        let d = cur
                            .apply_recording(EhrPatientRecordEdit::UpsertMedications(key, med))
                            .unwrap();
                        total_bytes += d.encode().len();
                    }
                    history.push(cur.clone());
                }
                let ns = (t0.elapsed().as_nanos() / cuts.max(1) as u128) as u64;
                let hd = (live_heap() - h0).max(0) as u64;
                let ok = history[0] == base_flat && *history.last().unwrap() == ref_last;
                black_box(&history);
                (ns, (total_bytes / cuts.max(1)) as u64, None, None, hd, ok)
            }
            Profile::VersionedCow => {
                let mut cur = EhrPatientRecordPersistent::from_flat(&base_flat);
                let h_base = live_heap();
                let mut history = Vec::with_capacity(cuts + 1);
                history.push(cur.clone());
                let mut total_bytes = 0usize;
                let t0 = Instant::now();
                for c in 0..cuts {
                    let (key, med) = rotating_key_and_med(c, k);
                    let d = cur
                        .apply_recording(EhrPatientRecordEdit::UpsertMedications(key, med))
                        .unwrap();
                    total_bytes += d.encode().len();
                    history.push(cur.clone());
                }
                let ns = (t0.elapsed().as_nanos() / cuts.max(1) as u128) as u64;
                let hd = (live_heap() - h_base).max(0) as u64;
                let ok = history[0].to_flat() == base_flat
                    && history.last().unwrap().to_flat() == ref_last;
                black_box(&history);
                (ns, (total_bytes / cuts.max(1)) as u64, None, None, hd, ok)
            }
            Profile::BareHamt => {
                panic!("bare_hamt profile is only supported for multithread_branch_scaling");
            }
            Profile::CommittedEpoch | Profile::WitnessableEager => {
                let store = CountingBlockStore::new(MemStore::new());
                let mut session = Dehydrator::new(&store);
                let mut cur = EhrPatientRecordMerkle::from_persistent(
                    EhrPatientRecordPersistent::from_flat(&base_flat),
                );
                let _ = cur.dehydrate_session(&mut session).unwrap();
                let c0 = store.counters();
                let h_base = live_heap();
                let mut history = Vec::with_capacity(cuts + 1);
                history.push(cur.clone());
                let t0 = Instant::now();
                for c in 0..cuts {
                    let (key, med) = rotating_key_and_med(c, k);
                    cur.apply(EhrPatientRecordEdit::UpsertMedications(key, med))
                        .unwrap();
                    if cfg.profile == Profile::WitnessableEager
                        || (c + 1) % 16 == 0
                        || c + 1 == cuts
                    {
                        if cfg.warm_dehydrate {
                            let _ = cur.dehydrate_session(&mut session).unwrap();
                        } else {
                            let mut fresh = Dehydrator::new(&store);
                            let _ = cur.dehydrate_session(&mut fresh).unwrap();
                        }
                    }
                    history.push(cur.clone());
                }
                let ns = (t0.elapsed().as_nanos() / cuts.max(1) as u128) as u64;
                let hd = (live_heap() - h_base).max(0) as u64;
                let c1 = store.counters();
                let ok = history[0].to_flat() == base_flat
                    && history.last().unwrap().to_flat() == ref_last;
                black_box(&history);
                (
                    ns,
                    (c1.bytes_written - c0.bytes_written) / cuts.max(1) as u64,
                    Some((c1.puts - c0.puts) / cuts.max(1) as u64),
                    Some((c1.contains - c0.contains) / cuts.max(1) as u64),
                    hd,
                    ok,
                )
            }
        };

    assert!(
        comportance_ok,
        "retained_cuts comportance failed for {case_id} ({})",
        cfg.label
    );
    BenchRecord {
        case: case_id.to_string(),
        workload: "retained_cuts".to_string(),
        profile: cfg.label.clone(),
        is_protoarc: cfg.profile != Profile::PlainBuffa,
        outcome: "ok".to_string(),
        comportance_ok,
        protoarc_version: env!("CARGO_PKG_VERSION"),
        evidence_kind: "",
        fixture_kind: "",
        metrics: BenchMetrics {
            op_ns,
            bytes_written,
            live_heap_bytes: heap_delta,
            peak_rss_bytes: peak_rss_bytes(),
            blocks_written,
            store_lookups,
            l3_bytes_read: None,
        },
    }
}

/// Generate `count` genuinely distinct audience authorization masks over `EhrPatientRecord`:
/// - Patient header sub-field subsets (fields 1..=5)
/// - Medication sub-field subsets (none, dmd_code, amount_cents, dmd_code+amount_cents; NEVER memo!)
/// - Clinical event sub-field subsets (none, snomed_code, value_scaled; NEVER body!)
/// - Confidential section (field 4) is NEVER included for any external audience.
fn build_distinct_audience_masks(count: usize) -> Vec<ProjectionMask> {
    let mut masks = Vec::with_capacity(count);
    for a in 0..count {
        // 4 distinct medication field policies (never field 3 = memo)
        let med_policy = a % 4;
        // 3 distinct clinical event policies (never field 3 = body)
        let clin_policy = (a / 4) % 3;
        // 3+ distinct patient header field combinations
        let hdr_bits = (a / 12) + 1;
        let mut hdr_fields = vec![1u32]; // mrn
        if hdr_bits & 1 != 0 {
            hdr_fields.push(2); // version
        }
        if hdr_bits & 2 != 0 {
            hdr_fields.push(3); // age_band
        }
        if a % 2 == 0 {
            hdr_fields.push(4); // region_id
        }
        let mut mask =
            ProjectionMask::new().include_nested(1, ProjectionMask::from_fields(hdr_fields));
        match med_policy {
            1 => mask = mask.include_nested(2, ProjectionMask::from_fields([1])),
            2 => mask = mask.include_nested(2, ProjectionMask::from_fields([2])),
            3 => mask = mask.include_nested(2, ProjectionMask::from_fields([1, 2])),
            _ => {}
        }
        match clin_policy {
            1 => mask = mask.include_nested(3, ProjectionMask::from_fields([1])),
            2 => mask = mask.include_nested(3, ProjectionMask::from_fields([1, 2])),
            _ => {}
        }
        masks.push(mask);
    }
    masks
}

fn check_no_restricted_canaries(wire: &[u8]) -> bool {
    !wire
        .windows(b"ORIGIN-ONLY-CANARY".len())
        .any(|s| s == b"ORIGIN-ONLY-CANARY")
        && !wire
            .windows(b"PRIVATE-MEMO".len())
            .any(|s| s == b"PRIVATE-MEMO")
        && !wire
            .windows(b"PRIVATE-BODY".len())
            .any(|s| s == b"PRIVATE-BODY")
}

fn encode_varint(out: &mut Vec<u8>, mut v: u64) {
    loop {
        let mut b = (v & 0x7f) as u8;
        v >>= 7;
        if v != 0 {
            b |= 0x80;
        }
        out.push(b);
        if v == 0 {
            break;
        }
    }
}

fn encode_proof_value(out: &mut Vec<u8>, val: &protoarc_tree::ProofValue) {
    use protoarc_tree::ProofValue;
    match val {
        ProofValue::Scalar(s) => {
            out.push(0x01);
            let dbg = format!("{s:?}");
            encode_varint(out, dbg.len() as u64);
            out.extend_from_slice(dbg.as_bytes());
        }
        ProofValue::BytesInline(b) => {
            out.push(0x02);
            encode_varint(out, b.len() as u64);
            out.extend_from_slice(b);
        }
        ProofValue::StringInline(s) => {
            out.push(0x03);
            encode_varint(out, s.len() as u64);
            out.extend_from_slice(s.as_bytes());
        }
        ProofValue::MessageDigest(d) => {
            out.push(0x04);
            out.extend_from_slice(d.as_bytes());
        }
        ProofValue::Stub { kind, digest } => {
            out.push(0x05);
            out.push(*kind as u8);
            out.extend_from_slice(digest.as_bytes());
        }
        ProofValue::Repeated(items) => {
            out.push(0x06);
            encode_varint(out, items.len() as u64);
            for it in items {
                encode_proof_value(out, it);
            }
        }
        ProofValue::Map(entries) => {
            out.push(0x07);
            encode_varint(out, entries.len() as u64);
            for (k, v) in entries {
                let kd = format!("{k:?}");
                encode_varint(out, kd.len() as u64);
                out.extend_from_slice(kd.as_bytes());
                encode_proof_value(out, v);
            }
        }
        ProofValue::Collection { len, digest } => {
            out.push(0x08);
            encode_varint(out, *len as u64);
            out.extend_from_slice(digest.as_bytes());
        }
        ProofValue::MapCollection { len, digest } => {
            out.push(0x09);
            encode_varint(out, *len as u64);
            out.extend_from_slice(digest.as_bytes());
        }
        _ => out.push(0xff),
    }
}

/// Real canonical binary serialization of a `FieldProof` (header, path, value, all steps,
/// sibling fields, collection siblings, and unknown fields) — no estimation!
pub(crate) fn serialize_field_proof_wire(proof: &protoarc_tree::FieldProof) -> Vec<u8> {
    use protoarc_tree::CollectionSiblings;
    let mut out = Vec::with_capacity(256);
    out.extend_from_slice(b"PFV1");
    encode_varint(&mut out, proof.path.steps().len() as u64);
    for seg in proof.path.steps() {
        let s = format!("{seg:?}");
        encode_varint(&mut out, s.len() as u64);
        out.extend_from_slice(s.as_bytes());
    }
    encode_proof_value(&mut out, &proof.value);
    encode_varint(&mut out, proof.steps.len() as u64);
    for st in &proof.steps {
        out.push(st.kind as u8);
        let seg = format!("{:?}", st.step);
        encode_varint(&mut out, seg.len() as u64);
        out.extend_from_slice(seg.as_bytes());
        encode_varint(&mut out, st.sibling_fields.len() as u64);
        for (&fnum, pv) in &st.sibling_fields {
            encode_varint(&mut out, fnum as u64);
            encode_proof_value(&mut out, pv);
        }
        match &st.collection_siblings {
            CollectionSiblings::None => out.push(0x00),
            CollectionSiblings::Repeated { prefix, suffix } => {
                out.push(0x01);
                encode_varint(&mut out, prefix.len() as u64);
                for pv in prefix {
                    encode_proof_value(&mut out, pv);
                }
                encode_varint(&mut out, suffix.len() as u64);
                for pv in suffix {
                    encode_proof_value(&mut out, pv);
                }
            }
            CollectionSiblings::Map { entries } => {
                out.push(0x02);
                encode_varint(&mut out, entries.len() as u64);
                for (k, pv) in entries {
                    let kd = format!("{k:?}");
                    encode_varint(&mut out, kd.len() as u64);
                    out.extend_from_slice(kd.as_bytes());
                    encode_proof_value(&mut out, pv);
                }
            }
            CollectionSiblings::MapEntries { before, after } => {
                out.push(0x03);
                encode_varint(&mut out, before.len() as u64);
                for d in before {
                    out.extend_from_slice(d.as_bytes());
                }
                encode_varint(&mut out, after.len() as u64);
                for d in after {
                    out.extend_from_slice(d.as_bytes());
                }
            }
            other => {
                out.push(0x04);
                let dbg = format!("{other:?}");
                encode_varint(&mut out, dbg.len() as u64);
                out.extend_from_slice(dbg.as_bytes());
            }
        }
        encode_varint(&mut out, st.unknown.len() as u64);
        for u in &st.unknown {
            encode_varint(&mut out, u.field_number as u64);
            out.push(u.wire_type as u8);
            encode_varint(&mut out, u.raw_bytes.len() as u64);
            out.extend_from_slice(&u.raw_bytes);
        }
    }
    out
}

fn run_multi_audience_disclosure(
    case_id: &str,
    params: &serde_json::Value,
    cfg: &RunConfig,
) -> BenchRecord {
    let k = params["k"].as_u64().unwrap_or(64) as usize;
    let audiences = params["audiences"].as_u64().unwrap_or(8) as usize;

    let base_flat = build_base(k);
    let masks = build_distinct_audience_masks(audiences);
    let (edit_key, edit_med) = rotating_key_and_med(0, k);

    // Authoritative post-edit state and expected per-audience projected states P_a(S_1).
    let mut after_flat = base_flat.clone();
    after_flat
        .medications
        .insert(edit_key.clone(), edit_med.clone());
    let expected_after: Vec<EhrPatientRecord> = masks
        .iter()
        .map(|mask| after_flat.project(mask).unwrap())
        .collect();
    let prior_projected: Vec<EhrPatientRecord> = masks
        .iter()
        .map(|mask| base_flat.project(mask).unwrap())
        .collect();
    let med_proof_mask = ProjectionMask::from_fields([2]);

    let h0 = live_heap();
    let (op_ns, bytes_written, blocks_written, store_lookups, comportance_ok) = match cfg.profile {
        Profile::PlainBuffa => {
            // Baseline: full record projection + serialization + recipient decode per audience.
            let mut total_bytes = 0usize;
            let mut all_ok = true;
            let t0 = Instant::now();
            for (a, mask) in masks.iter().enumerate() {
                let proj = after_flat.project(mask).unwrap();
                let w = proj.encode_to_vec();
                if !check_no_restricted_canaries(&w) {
                    all_ok = false;
                }
                let decoded = EhrPatientRecord::decode_from_slice(&w).unwrap();
                if decoded != expected_after[a] {
                    all_ok = false;
                }
                total_bytes += w.len();
                black_box(decoded);
            }
            let ns = (t0.elapsed().as_nanos() / audiences.max(1) as u128) as u64;
            (
                ns,
                (total_bytes / audiences.max(1)) as u64,
                None,
                None,
                all_ok,
            )
        }
        Profile::FlatPfd1 => {
            // Actual compiled flat EhrPatientRecord (NOT persistent) + recipient delta apply.
            let mut org = base_flat.clone();
            let mut recipients = prior_projected.clone();
            let delta = org
                .apply_recording(EhrPatientRecordEdit::UpsertMedications(edit_key, edit_med))
                .unwrap();
            let mut total_bytes = 0usize;
            let mut all_ok = true;
            let t0 = Instant::now();
            for (a, mask) in masks.iter().enumerate() {
                let pd = org.project_delta(&delta, mask).unwrap();
                let w = pd.encode();
                if !check_no_restricted_canaries(&w) {
                    all_ok = false;
                }
                if !w.is_empty() {
                    recipients[a]
                        .apply_delta(&FieldDeltaV1::decode(&w).unwrap())
                        .unwrap();
                }
                if recipients[a] != expected_after[a] {
                    all_ok = false;
                }
                total_bytes += w.len();
            }
            let ns = (t0.elapsed().as_nanos() / audiences.max(1) as u128) as u64;
            (
                ns,
                (total_bytes / audiences.max(1)) as u64,
                None,
                None,
                all_ok,
            )
        }
        Profile::VersionedCow => {
            let mut org = EhrPatientRecordPersistent::from_flat(&base_flat);
            let mut recipients: Vec<EhrPatientRecordPersistent> = prior_projected
                .iter()
                .map(EhrPatientRecordPersistent::from_flat)
                .collect();
            let delta = org
                .apply_recording(EhrPatientRecordEdit::UpsertMedications(edit_key, edit_med))
                .unwrap();
            let mut total_bytes = 0usize;
            let mut all_ok = true;
            let t0 = Instant::now();
            for (a, mask) in masks.iter().enumerate() {
                let pd = org.project_delta(&delta, mask).unwrap();
                let w = pd.encode();
                if !check_no_restricted_canaries(&w) {
                    all_ok = false;
                }
                if !w.is_empty() {
                    recipients[a]
                        .apply_delta(&FieldDeltaV1::decode(&w).unwrap())
                        .unwrap();
                }
                if recipients[a].to_flat() != expected_after[a] {
                    all_ok = false;
                }
                total_bytes += w.len();
            }
            let ns = (t0.elapsed().as_nanos() / audiences.max(1) as u128) as u64;
            (
                ns,
                (total_bytes / audiences.max(1)) as u64,
                None,
                None,
                all_ok,
            )
        }
        Profile::BareHamt => {
            panic!("bare_hamt profile is only supported for multithread_branch_scaling");
        }
        Profile::CommittedEpoch | Profile::WitnessableEager => {
            let store = CountingBlockStore::new(MemStore::new());
            let mut session = Dehydrator::new(&store);
            let mut org = EhrPatientRecordMerkle::from_persistent(
                EhrPatientRecordPersistent::from_flat(&base_flat),
            );
            let mut recipients: Vec<EhrPatientRecordPersistent> = prior_projected
                .iter()
                .map(EhrPatientRecordPersistent::from_flat)
                .collect();
            let delta = org
                .apply_recording(EhrPatientRecordEdit::UpsertMedications(edit_key, edit_med))
                .unwrap();
            let root = if cfg.warm_dehydrate {
                org.dehydrate_session(&mut session).unwrap()
            } else {
                let mut fresh = Dehydrator::new(&store);
                org.dehydrate_session(&mut fresh).unwrap()
            };
            let mut total_bytes = 0usize;
            let mut all_ok = true;
            let t0 = Instant::now();
            for (a, mask) in masks.iter().enumerate() {
                let pd = org.project_delta(&delta, mask).unwrap();
                let w = pd.encode();
                if !check_no_restricted_canaries(&w) {
                    all_ok = false;
                }
                if !w.is_empty() {
                    recipients[a]
                        .apply_delta(&FieldDeltaV1::decode(&w).unwrap())
                        .unwrap();
                }
                if recipients[a].to_flat() != expected_after[a] {
                    all_ok = false;
                }
                total_bytes += w.len();
                // For WitnessableEager, prove the edited medication collection (field 2), NOT the header,
                // and include serialized proof bytes in total transmitted bytes_written!
                if cfg.with_witness && mask.contains(2) {
                    let proofs = org.prove(&med_proof_mask).unwrap();
                    if proofs.is_empty() || !verify_proof(root, &proofs[0], RedactionMode::None) {
                        all_ok = false;
                    } else {
                        let proof_wire = serialize_field_proof_wire(&proofs[0]);
                        total_bytes += proof_wire.len();
                        black_box(proof_wire);
                    }
                }
            }
            let ns = (t0.elapsed().as_nanos() / audiences.max(1) as u128) as u64;
            (
                ns,
                (total_bytes / audiences.max(1)) as u64,
                None,
                None,
                all_ok,
            )
        }
    };
    let heap_delta = (live_heap() - h0).max(0) as u64;
    assert!(
        comportance_ok,
        "disclosure parity/canary/proof failed for {case_id} ({})",
        cfg.label
    );

    BenchRecord {
        case: case_id.to_string(),
        workload: "multi_audience_disclosure".to_string(),
        profile: cfg.label.clone(),
        is_protoarc: cfg.profile != Profile::PlainBuffa,
        outcome: "ok".to_string(),
        comportance_ok,
        protoarc_version: env!("CARGO_PKG_VERSION"),
        evidence_kind: "",
        fixture_kind: "",
        metrics: BenchMetrics {
            op_ns,
            bytes_written,
            live_heap_bytes: heap_delta,
            peak_rss_bytes: peak_rss_bytes(),
            blocks_written,
            store_lookups,
            l3_bytes_read: None,
        },
    }
}

// ── 3-Tier National TRE Cache Hierarchy (L1 Hot + L2 CachedBlockStore + L3 NVMe Slab) ──

struct DiskSlabBlockStore {
    path: PathBuf,
    file: fs::File,
    write_cursor: std::sync::atomic::AtomicU64,
    shards: Vec<std::sync::RwLock<std::collections::HashMap<TreeHash, (u64, u32)>>>,
}

impl DiskSlabBlockStore {
    fn new(tag: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "protoarc-tre-l3-{tag}-{}-{}.slab",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let file = fs::OpenOptions::new()
            .create(true)
            .truncate(true)
            .read(true)
            .write(true)
            .open(&path)
            .expect("open L3 NVMe slab");
        let shards = (0..64)
            .map(|_| std::sync::RwLock::new(std::collections::HashMap::new()))
            .collect();
        Self {
            path,
            file,
            write_cursor: std::sync::atomic::AtomicU64::new(0),
            shards,
        }
    }

    #[inline]
    fn shard_idx(hash: &TreeHash) -> usize {
        (hash.as_bytes()[0] as usize) & 63
    }

    fn total_bytes_on_disk(&self) -> u64 {
        self.write_cursor.load(Ordering::Relaxed)
    }
}

impl Drop for DiskSlabBlockStore {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

impl BlockStore for DiskSlabBlockStore {
    fn get(&self, hash: &TreeHash) -> Result<Option<protoarc_tree::Bytes>, StoreError> {
        use std::os::unix::fs::FileExt as _;
        let loc = {
            let g = self.shards[Self::shard_idx(hash)].read().unwrap();
            g.get(hash).copied()
        };
        let Some((off, len)) = loc else {
            return Ok(None);
        };
        let mut buf = vec![0u8; len as usize];
        self.file.read_exact_at(&mut buf, off)?;
        Ok(Some(buf.into()))
    }

    fn put(&self, hash: TreeHash, bytes: protoarc_tree::Bytes) -> Result<(), StoreError> {
        use std::os::unix::fs::FileExt as _;
        let idx = Self::shard_idx(&hash);
        {
            let g = self.shards[idx].read().unwrap();
            if g.contains_key(&hash) {
                return Ok(());
            }
        }
        let len = bytes.len() as u32;
        let off = self.write_cursor.fetch_add(len as u64, Ordering::Relaxed);
        self.file.write_all_at(&bytes, off)?;
        let mut w = self.shards[idx].write().unwrap();
        w.entry(hash).or_insert((off, len));
        Ok(())
    }

    fn contains(&self, hash: &TreeHash) -> Result<bool, StoreError> {
        let g = self.shards[Self::shard_idx(hash)].read().unwrap();
        Ok(g.contains_key(hash))
    }
}

/// Simple byte-bounded FIFO/clock-LRU cache used for Tier 1 parsed views and flat Tier 2 blobs.
struct ByteBoundedCache<V> {
    budget: usize,
    used: usize,
    order: std::collections::VecDeque<(TreeHash, usize)>,
    map: std::collections::HashMap<TreeHash, V>,
}

impl<V: Clone> ByteBoundedCache<V> {
    fn new(budget: usize) -> Self {
        Self {
            budget,
            used: 0,
            order: std::collections::VecDeque::new(),
            map: std::collections::HashMap::new(),
        }
    }

    fn get(&self, k: &TreeHash) -> Option<V> {
        self.map.get(k).cloned()
    }

    fn insert(&mut self, k: TreeHash, v: V, cost: usize) {
        if cost > self.budget || self.map.contains_key(&k) {
            return;
        }
        while self.used + cost > self.budget {
            let Some((old_k, old_c)) = self.order.pop_front() else {
                break;
            };
            if self.map.remove(&old_k).is_some() {
                self.used = self.used.saturating_sub(old_c);
            }
        }
        self.map.insert(k, v);
        self.order.push_back((k, cost));
        self.used += cost;
    }
}

#[derive(Clone, PartialEq, Eq, Debug)]
struct StudyQuerySlice {
    mrn: String,
    age_band: i32,
    med0: Option<(String, i64, String)>,
    med_mid: Option<(String, i64, String)>,
}

fn build_citizen_flat(citizen_id: usize, k_meds: usize, k_events: usize) -> EhrPatientRecord {
    let mut r = EhrPatientRecord {
        patient: buffa::MessageField::some(PatientHeader {
            mrn: format!("EE-{citizen_id:07}"),
            version: 1,
            age_band: ((citizen_id % 8) + 1) as i32,
            region_id: (citizen_id % 15) as i32,
            public_blob: vec![0xaa; 24],
            ..Default::default()
        }),
        confidential: buffa::MessageField::some(ConfidentialSection {
            canary: "ORIGIN-ONLY-CANARY".into(),
            notes: format!("TOP-SECRET-GP-NOTES-EE-{citizen_id:07}-v0").into_bytes(),
            ..Default::default()
        }),
        ..Default::default()
    };
    for i in 0..k_meds {
        let year = 2006 + ((i + (citizen_id % 17)) / 12) % 20;
        let month = ((i + citizen_id) % 12) + 1;
        r.medications.insert(
            format!("m_{i:04}"),
            MedicationLine {
                dmd_code: DMD_VOCAB[(i + citizen_id) % DMD_VOCAB.len()].into(),
                amount_cents: ((i as i64) + 1) * 100 + ((citizen_id % 50) as i64),
                memo: b"PRIVATE-MEMO-GP".to_vec(),
                issued_on: format!("{year:04}-{month:02}-15"),
                ..Default::default()
            },
        );
    }
    for i in 0..k_events {
        r.clinical_events.insert(
            format!("e_{i:04}"),
            ClinicalEvent {
                snomed_code: format!("195967{:03}", (i + citizen_id) % 1000),
                value_scaled: 900 + ((i + citizen_id) % 100) as i64,
                body: b"PRIVATE-BODY".to_vec(),
                ..Default::default()
            },
        );
    }
    r
}

fn build_citizen_protoarc_pair(rec: &EhrPatientRecord) -> (ProtoArc, ProtoArc) {
    use protoarc_tree::{FieldValue, NodeRef, ProtoNode, Scalar};
    use std::collections::BTreeMap;
    use std::sync::Arc;

    let p = rec.patient.as_option().unwrap();
    let hdr = Arc::new(ProtoNode::new(
        RedactionMode::None,
        BTreeMap::from([
            (1, FieldValue::String(p.mrn.clone().into())),
            (2, FieldValue::Scalar(Scalar::Int64(p.version))),
            (3, FieldValue::Scalar(Scalar::Int32(p.age_band))),
            (4, FieldValue::Scalar(Scalar::Int32(p.region_id))),
            (5, FieldValue::Bytes(p.public_blob.clone().into())),
        ]),
        vec![],
    ));

    let scheme = MapScheme::Radix16V1 {
        threshold: MAP_COLLECTION_THRESHOLD,
    };

    let mut full_meds = BTreeMap::new();
    let mut proj_meds = BTreeMap::new();
    for (k, m) in &rec.medications {
        let fm = Arc::new(ProtoNode::new(
            RedactionMode::None,
            BTreeMap::from([
                (1, FieldValue::String(m.dmd_code.clone().into())),
                (2, FieldValue::Scalar(Scalar::Int64(m.amount_cents))),
                (3, FieldValue::Bytes(m.memo.clone().into())),
                (4, FieldValue::String(m.issued_on.clone().into())),
            ]),
            vec![],
        ));
        let pm = Arc::new(ProtoNode::new(
            RedactionMode::None,
            BTreeMap::from([
                (1, FieldValue::String(m.dmd_code.clone().into())),
                (2, FieldValue::Scalar(Scalar::Int64(m.amount_cents))),
                (4, FieldValue::String(m.issued_on.clone().into())),
            ]),
            vec![],
        ));
        full_meds.insert(
            MapKey::String(k.clone()),
            FieldValue::Message(NodeRef::Hot(fm)),
        );
        proj_meds.insert(
            MapKey::String(k.clone()),
            FieldValue::Message(NodeRef::Hot(pm)),
        );
    }

    let mut events = BTreeMap::new();
    for (k, e) in &rec.clinical_events {
        let ev = Arc::new(ProtoNode::new(
            RedactionMode::None,
            BTreeMap::from([
                (1, FieldValue::String(e.snomed_code.clone().into())),
                (2, FieldValue::Scalar(Scalar::Int64(e.value_scaled))),
                (3, FieldValue::Bytes(e.body.clone().into())),
            ]),
            vec![],
        ));
        events.insert(
            MapKey::String(k.clone()),
            FieldValue::Message(NodeRef::Hot(ev)),
        );
    }

    let c = rec.confidential.as_option().unwrap();
    let conf = Arc::new(ProtoNode::new(
        RedactionMode::None,
        BTreeMap::from([
            (1, FieldValue::String(c.canary.clone().into())),
            (2, FieldValue::Bytes(c.notes.clone().into())),
        ]),
        vec![],
    ));

    let full_root = ProtoNode::new(
        RedactionMode::None,
        BTreeMap::from([
            (1, FieldValue::Message(NodeRef::Hot(Arc::clone(&hdr)))),
            (2, FieldValue::map(full_meds)),
            (3, FieldValue::map(events)),
            (4, FieldValue::Message(NodeRef::Hot(conf))),
        ]),
        vec![],
    )
    .with_map_scheme(scheme)
    .unwrap();

    let proj_root = ProtoNode::new(
        RedactionMode::None,
        BTreeMap::from([
            (1, FieldValue::Message(NodeRef::Hot(hdr))),
            (2, FieldValue::map(proj_meds)),
        ]),
        vec![],
    )
    .with_map_scheme(scheme)
    .unwrap();

    (
        ProtoArc::from_node(Arc::new(full_root)),
        ProtoArc::from_node(Arc::new(proj_root)),
    )
}

fn extract_slice_flat(rec: &EhrPatientRecord, mid_key: &str) -> StudyQuerySlice {
    let p = rec.patient.as_option().unwrap();
    let m0 = rec
        .medications
        .get("m_0000")
        .map(|m| (m.dmd_code.clone(), m.amount_cents, m.issued_on.clone()));
    let mm = rec
        .medications
        .get(mid_key)
        .map(|m| (m.dmd_code.clone(), m.amount_cents, m.issued_on.clone()));
    StudyQuerySlice {
        mrn: p.mrn.clone(),
        age_band: p.age_band,
        med0: m0,
        med_mid: mm,
    }
}

fn extract_med_from_node(node: &protoarc_tree::ProtoNode) -> (String, i64, String) {
    use protoarc_tree::{FieldValue, Scalar};
    let dmd = match node.get_field(1) {
        Some(FieldValue::String(s)) => s.to_string(),
        _ => String::new(),
    };
    let amt = match node.get_field(2) {
        Some(FieldValue::Scalar(Scalar::Int64(v))) => *v,
        _ => 0,
    };
    let dt = match node.get_field(4) {
        Some(FieldValue::String(s)) => s.to_string(),
        _ => String::new(),
    };
    (dmd, amt, dt)
}

fn hydrate_slice_from_protoarc_tiers(
    proj_root: TreeHash,
    mid_key: &str,
    l1: &mut ByteBoundedCache<StudyQuerySlice>,
    l2: &CachedBlockStore<CountingBlockStore<DiskSlabBlockStore>>,
    v2_opts: &DecodeOptions,
) -> StudyQuerySlice {
    use protoarc_tree::{FieldValue, NodeRef, Scalar};
    if let Some(hit) = l1.get(&proj_root) {
        return hit;
    }
    let root_arc = ProtoArc::from_cold_with(proj_root, l2, v2_opts, RedactionMode::None)
        .expect("hydrate projected root");
    let hdr_hash = match root_arc.root().get_field(1).unwrap() {
        FieldValue::Message(NodeRef::Cold(c)) => c.primary(),
        FieldValue::Message(NodeRef::Hot(n)) => n.tree_hash(),
        _ => panic!("expected patient header message"),
    };
    let hdr_arc = ProtoArc::from_cold_with(hdr_hash, l2, v2_opts, RedactionMode::None)
        .expect("hydrate patient header");
    let mrn = match hdr_arc.root().get_field(1) {
        Some(FieldValue::String(s)) => s.to_string(),
        _ => String::new(),
    };
    let age_band = match hdr_arc.root().get_field(3) {
        Some(FieldValue::Scalar(Scalar::Int32(v))) => *v,
        _ => 0,
    };

    let load_med = |k_str: &str| -> Option<(String, i64, String)> {
        let mk = MapKey::String(k_str.to_string());
        let hydrated_mm;
        let fv = match root_arc.root().get_field(2)? {
            FieldValue::MerkleMap(mm) => {
                hydrated_mm = mm
                    .hydrate_key_path(&mk, &protoarc_tree::Sha256Alg::new(), l2, v2_opts)
                    .expect("hydrate med key");
                hydrated_mm.get(&mk)
            }
            FieldValue::Map(m) => m.get(&mk),
            _ => None,
        }?;
        match fv {
            FieldValue::Message(NodeRef::Hot(n)) => Some(extract_med_from_node(n)),
            FieldValue::Message(NodeRef::Cold(c)) => {
                let leaf = ProtoArc::from_cold_with(c.primary(), l2, v2_opts, RedactionMode::None)
                    .expect("hydrate med leaf");
                Some(extract_med_from_node(leaf.root()))
            }
            _ => None,
        }
    };

    let slice = StudyQuerySlice {
        mrn,
        age_band,
        med0: load_med("m_0000"),
        med_mid: load_med(mid_key),
    };
    // Approximate L1 decoded slice footprint (~192 B)
    l1.insert(proj_root, slice.clone(), 192);
    slice
}

fn sha256_tree_hash(bytes: &[u8]) -> TreeHash {
    let d: [u8; 32] = Sha256::digest(bytes).into();
    TreeHash::sha256(d)
}

fn run_cache_hierarchy_3tier(
    case_id: &str,
    params: &serde_json::Value,
    cfg: &RunConfig,
) -> BenchRecord {
    use std::sync::Arc;

    // Evaluate one real patient-ID shard of a national OpenSAFELY TRE (e.g., 16,384 genuinely
    // distinct stratified citizens = one 1/3,540 shard of NHS England's ~58M population; zero
    // template/archetype reuse across patients).
    let shard_patients = params["shard_patients"].as_u64().unwrap_or(16_384) as usize;
    let ops = params["ops"].as_u64().unwrap_or(4_096) as usize;
    let l1_budget = params["l1_bytes"].as_u64().unwrap_or(512 * 1024) as usize;
    let l2_budget = params["l2_bytes"].as_u64().unwrap_or(2 * 1024 * 1024) as usize;

    let study_mask = ProjectionMask::new()
        .include_nested(1, ProjectionMask::from_fields([1, 2, 3, 4, 5]))
        .include_nested(2, ProjectionMask::from_fields([1, 2, 4])); // strips memo (3), clinical_events (3), confidential (4)

    let l3_store = Arc::new(CountingBlockStore::new(DiskSlabBlockStore::new(
        cfg.profile.as_str(),
    )));
    let is_block_merkle = matches!(
        cfg.profile,
        Profile::CommittedEpoch | Profile::WitnessableEager
    );

    // 1. Materialize ALL `shard_patients` (100% distinct citizens!) onto L3 NVMe disk across 16 threads.
    // Realistic primary-care stratification per citizen `cid`:
    //   - 10% complex polymedicated chronic patients (cid % 10 == 0): K = 64 prescriptions, 16 clinical events
    //   - 25% moderate chronic patients (cid % 10 in 1..=3):          K = 24 prescriptions, 6 clinical events
    //   - 65% general/acute patients (cid % 10 >= 4):                 K = 4 prescriptions,  2 clinical events
    let n_threads = 16usize.min(shard_patients.max(1));
    let chunk = shard_patients.div_ceil(n_threads);
    let mut shard_oracles: Vec<EhrPatientRecord> = Vec::with_capacity(shard_patients);
    let mut auth_roots = vec![TreeHash::sha256([0u8; 32]); shard_patients];
    let mut proj_roots = vec![TreeHash::sha256([0u8; 32]); shard_patients];

    type ShardInitRow = (EhrPatientRecord, TreeHash, TreeHash);
    let rows: Vec<(usize, Vec<ShardInitRow>)> = std::thread::scope(|s| {
        let l3_ref = &l3_store;
        let study_ref = &study_mask;
        let mut handles = Vec::new();
        for t in 0..n_threads {
            let start = t * chunk;
            let end = (start + chunk).min(shard_patients);
            if start >= end {
                continue;
            }
            handles.push(s.spawn(move || {
                let mut local = Vec::with_capacity(end - start);
                for cid in start..end {
                    let (km, ke) = match cid % 10 {
                        0 => (64, 16),
                        1..=3 => (24, 6),
                        _ => (4, 2),
                    };
                    let rec = build_citizen_flat(cid, km, ke);
                    if is_block_merkle {
                        let (full_arc, proj_arc) = build_citizen_protoarc_pair(&rec);
                        let ar = full_arc.dehydrate(&**l3_ref).unwrap();
                        let pr = proj_arc.dehydrate(&**l3_ref).unwrap();
                        local.push((rec, ar, pr));
                    } else if cfg.profile == Profile::PlainBuffa {
                        let w = rec.encode_to_vec();
                        let h = sha256_tree_hash(&w);
                        l3_ref.put(h, w.into()).unwrap();
                        local.push((rec, h, h));
                    } else {
                        let w_full = rec.encode_to_vec();
                        let hf = sha256_tree_hash(&w_full);
                        l3_ref.put(hf, w_full.into()).unwrap();
                        let wp = rec.project(study_ref).unwrap().encode_to_vec();
                        let hp = sha256_tree_hash(&wp);
                        l3_ref.put(hp, wp.into()).unwrap();
                        local.push((rec, hf, hp));
                    }
                }
                (start, local)
            }));
        }
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    });

    for (start, local) in rows {
        for (i, (rec, ar, pr)) in local.into_iter().enumerate() {
            debug_assert_eq!(shard_oracles.len(), start + i);
            shard_oracles.push(rec);
            auth_roots[start + i] = ar;
            proj_roots[start + i] = pr;
        }
    }

    // Active chronic study cohort: all complex polymedicated patients in this shard (`cid % 10 == 0`,
    // i.e. 1,639 distinct K=64 patients -> ~10 MiB full-record working set vs 512 KiB L1 + 2 MiB L2).
    let chronic_cids: Vec<usize> = (0..shard_patients).step_by(10).collect();
    let n_chronic = chronic_cids.len();

    let mut chronic_persistent: Vec<EhrPatientRecordPersistent> = Vec::new();
    let mut chronic_arcs: Vec<(ProtoArc, ProtoArc)> = Vec::new();
    if cfg.profile == Profile::VersionedCow {
        chronic_persistent = chronic_cids
            .iter()
            .map(|&cid| EhrPatientRecordPersistent::from_flat(&shard_oracles[cid]))
            .collect();
    } else if is_block_merkle {
        chronic_arcs = chronic_cids
            .iter()
            .map(|&cid| build_citizen_protoarc_pair(&shard_oracles[cid]))
            .collect();
    }

    // Reset L3 counters before the steady-state 3-tier cache benchmark window!
    let _initial_slab_bytes = l3_store.inner().total_bytes_on_disk();
    l3_store.reset_counters();
    let h0 = live_heap();

    let scheme = MapScheme::Radix16V1 {
        threshold: MAP_COLLECTION_THRESHOLD,
    };
    let v2_opts = IndexingProfile::protected_slab().decode_options(scheme);

    let mut all_ok = true;
    let mid_key = "m_0032";

    let t0 = Instant::now();
    if is_block_merkle {
        let mut l1 = ByteBoundedCache::<StudyQuerySlice>::new(l1_budget);
        let l2 = CachedBlockStore::new(Arc::clone(&l3_store), l2_budget);
        let mut dehyd = Dehydrator::new(&*l3_store);

        // Pre-seed dehydrator residency for already-persisted initial shard trees so incremental
        // edits flush only newly dirtied PA3M/PA3B blocks.
        for (fa, pa) in &chronic_arcs {
            let _ = dehyd.dehydrate(fa);
            let _ = dehyd.dehydrate(pa);
        }
        l3_store.reset_counters();

        for step in 0..ops {
            let idx = if step % 3 != 0 {
                (step.wrapping_mul(2654435761) >> 8) % (n_chronic / 4).max(1)
            } else {
                (step.wrapping_mul(2246822519) >> 8) % n_chronic
            };
            let cid = chronic_cids[idx];
            match step % 10 {
                // 20% (2/10): GP confidential clinical-note update (restricted from study_mask)
                1 | 6 => {
                    let new_notes =
                        format!("TOP-SECRET-GP-NOTES-EE-{cid:07}-step{step}").into_bytes();
                    shard_oracles[cid]
                        .confidential
                        .as_option_mut()
                        .unwrap()
                        .notes = new_notes.clone();
                    let conf_node = Arc::new(protoarc_tree::ProtoNode::new(
                        RedactionMode::None,
                        std::collections::BTreeMap::from([
                            (
                                1,
                                protoarc_tree::FieldValue::String("ORIGIN-ONLY-CANARY".into()),
                            ),
                            (2, protoarc_tree::FieldValue::Bytes(new_notes.into())),
                        ]),
                        vec![],
                    ));
                    let diff = protoarc_tree::FieldDiff::new(vec![protoarc_tree::FieldEdit {
                        path: FieldPath::fields(&[4]),
                        op: protoarc_tree::EditOp::Set(protoarc_tree::FieldValue::Message(
                            protoarc_tree::NodeRef::Hot(conf_node),
                        )),
                    }]);
                    chronic_arcs[idx].0 = chronic_arcs[idx].0.fork(&diff).unwrap();
                    if cfg.profile == Profile::WitnessableEager || step % 16 == 0 {
                        auth_roots[cid] = dehyd.dehydrate(&chronic_arcs[idx].0).unwrap();
                    }
                }
                // 10% (1/10): New prescription issuance on one key `m_xxxx`
                4 => {
                    let med_idx = (step / 10) % 64;
                    let mkey = format!("m_{med_idx:04}");
                    let new_med = MedicationLine {
                        dmd_code: DMD_VOCAB[(step + idx) % DMD_VOCAB.len()].into(),
                        amount_cents: 500 + (step as i64) * 10,
                        memo: b"PRIVATE-MEMO-UPDATED".to_vec(),
                        issued_on: "2026-12-18".into(),
                        ..Default::default()
                    };
                    shard_oracles[cid]
                        .medications
                        .insert(mkey.clone(), new_med.clone());

                    let full_leaf = Arc::new(protoarc_tree::ProtoNode::new(
                        RedactionMode::None,
                        std::collections::BTreeMap::from([
                            (
                                1,
                                protoarc_tree::FieldValue::String(new_med.dmd_code.clone().into()),
                            ),
                            (
                                2,
                                protoarc_tree::FieldValue::Scalar(protoarc_tree::Scalar::Int64(
                                    new_med.amount_cents,
                                )),
                            ),
                            (
                                3,
                                protoarc_tree::FieldValue::Bytes(new_med.memo.clone().into()),
                            ),
                            (
                                4,
                                protoarc_tree::FieldValue::String(new_med.issued_on.clone().into()),
                            ),
                        ]),
                        vec![],
                    ));
                    let proj_leaf = Arc::new(protoarc_tree::ProtoNode::new(
                        RedactionMode::None,
                        std::collections::BTreeMap::from([
                            (
                                1,
                                protoarc_tree::FieldValue::String(new_med.dmd_code.into()),
                            ),
                            (
                                2,
                                protoarc_tree::FieldValue::Scalar(protoarc_tree::Scalar::Int64(
                                    new_med.amount_cents,
                                )),
                            ),
                            (
                                4,
                                protoarc_tree::FieldValue::String(new_med.issued_on.into()),
                            ),
                        ]),
                        vec![],
                    ));
                    let mpath =
                        FieldPath::new(vec![protoarc_tree::PathStep::key(2, MapKey::String(mkey))]);
                    chronic_arcs[idx].0 = chronic_arcs[idx]
                        .0
                        .fork(&protoarc_tree::FieldDiff::new(vec![
                            protoarc_tree::FieldEdit {
                                path: mpath.clone(),
                                op: protoarc_tree::EditOp::Set(protoarc_tree::FieldValue::Message(
                                    protoarc_tree::NodeRef::Hot(full_leaf),
                                )),
                            },
                        ]))
                        .unwrap();
                    chronic_arcs[idx].1 = chronic_arcs[idx]
                        .1
                        .fork(&protoarc_tree::FieldDiff::new(vec![
                            protoarc_tree::FieldEdit {
                                path: mpath,
                                op: protoarc_tree::EditOp::Set(protoarc_tree::FieldValue::Message(
                                    protoarc_tree::NodeRef::Hot(proj_leaf),
                                )),
                            },
                        ]))
                        .unwrap();
                    if cfg.profile == Profile::WitnessableEager || step % 16 == 0 {
                        auth_roots[cid] = dehyd.dehydrate(&chronic_arcs[idx].0).unwrap();
                    }
                    proj_roots[cid] = dehyd.dehydrate(&chronic_arcs[idx].1).unwrap();
                }
                // 70% (7/10): Epidemiological cohort query through L1 -> L2 -> L3
                _ => {
                    let pr = proj_roots[cid];
                    let got =
                        hydrate_slice_from_protoarc_tiers(pr, mid_key, &mut l1, &l2, &v2_opts);
                    let exp = extract_slice_flat(&shard_oracles[cid], mid_key);
                    if got != exp {
                        all_ok = false;
                    }
                    black_box(got);
                }
            }
        }
    } else {
        let mut l1 = ByteBoundedCache::<StudyQuerySlice>::new(l1_budget);
        let mut l2 = ByteBoundedCache::<protoarc_tree::Bytes>::new(l2_budget);

        for step in 0..ops {
            let idx = if step % 3 != 0 {
                (step.wrapping_mul(2654435761) >> 8) % (n_chronic / 4).max(1)
            } else {
                (step.wrapping_mul(2246822519) >> 8) % n_chronic
            };
            let cid = chronic_cids[idx];
            match step % 10 {
                1 | 6 => {
                    let new_notes =
                        format!("TOP-SECRET-GP-NOTES-EE-{cid:07}-step{step}").into_bytes();
                    shard_oracles[cid]
                        .confidential
                        .as_option_mut()
                        .unwrap()
                        .notes = new_notes.clone();
                    if cfg.profile == Profile::PlainBuffa {
                        let w = shard_oracles[cid].encode_to_vec();
                        let h = sha256_tree_hash(&w);
                        l3_store.put(h, w.into()).unwrap();
                        auth_roots[cid] = h;
                        proj_roots[cid] = h;
                    } else if cfg.profile == Profile::VersionedCow {
                        let mut ch = chronic_persistent[idx]
                            .confidential
                            .as_ref()
                            .map(|n| (**n).clone())
                            .unwrap_or_default();
                        ch.notes = new_notes;
                        let _ = chronic_persistent[idx]
                            .apply_recording(EhrPatientRecordEdit::SetConfidential(ch))
                            .unwrap();
                        let wf = chronic_persistent[idx].to_flat().encode_to_vec();
                        let hf = sha256_tree_hash(&wf);
                        l3_store.put(hf, wf.into()).unwrap();
                        auth_roots[cid] = hf;
                    } else {
                        let wf = shard_oracles[cid].encode_to_vec();
                        let hf = sha256_tree_hash(&wf);
                        l3_store.put(hf, wf.into()).unwrap();
                        auth_roots[cid] = hf;
                    }
                }
                4 => {
                    let med_idx = (step / 10) % 64;
                    let mkey = format!("m_{med_idx:04}");
                    let new_med = MedicationLine {
                        dmd_code: DMD_VOCAB[(step + idx) % DMD_VOCAB.len()].into(),
                        amount_cents: 500 + (step as i64) * 10,
                        memo: b"PRIVATE-MEMO-UPDATED".to_vec(),
                        issued_on: "2026-12-18".into(),
                        ..Default::default()
                    };
                    shard_oracles[cid]
                        .medications
                        .insert(mkey.clone(), new_med.clone());
                    if cfg.profile == Profile::PlainBuffa {
                        let w = shard_oracles[cid].encode_to_vec();
                        let h = sha256_tree_hash(&w);
                        l3_store.put(h, w.into()).unwrap();
                        auth_roots[cid] = h;
                        proj_roots[cid] = h;
                    } else if cfg.profile == Profile::VersionedCow {
                        let _ = chronic_persistent[idx]
                            .apply_recording(EhrPatientRecordEdit::UpsertMedications(mkey, new_med))
                            .unwrap();
                        let flat_now = chronic_persistent[idx].to_flat();
                        let wf = flat_now.encode_to_vec();
                        let hf = sha256_tree_hash(&wf);
                        l3_store.put(hf, wf.into()).unwrap();
                        auth_roots[cid] = hf;
                        let wp = flat_now.project(&study_mask).unwrap().encode_to_vec();
                        let hp = sha256_tree_hash(&wp);
                        l3_store.put(hp, wp.into()).unwrap();
                        proj_roots[cid] = hp;
                    } else {
                        let wf = shard_oracles[cid].encode_to_vec();
                        let hf = sha256_tree_hash(&wf);
                        l3_store.put(hf, wf.into()).unwrap();
                        auth_roots[cid] = hf;
                        let wp = shard_oracles[cid]
                            .project(&study_mask)
                            .unwrap()
                            .encode_to_vec();
                        let hp = sha256_tree_hash(&wp);
                        l3_store.put(hp, wp.into()).unwrap();
                        proj_roots[cid] = hp;
                    }
                }
                _ => {
                    let key_hash = proj_roots[cid];
                    let got = if let Some(hit) = l1.get(&key_hash) {
                        hit
                    } else {
                        let wire = if let Some(w_hit) = l2.get(&key_hash) {
                            w_hit
                        } else {
                            let loaded = l3_store
                                .get(&key_hash)
                                .unwrap()
                                .expect("L3 blob must exist");
                            l2.insert(key_hash, loaded.clone(), loaded.len());
                            loaded
                        };
                        let decoded = EhrPatientRecord::decode_from_slice(&wire).unwrap();
                        let redacted = if cfg.profile == Profile::PlainBuffa {
                            decoded.project(&study_mask).unwrap()
                        } else {
                            decoded
                        };
                        let slice = extract_slice_flat(&redacted, mid_key);
                        l1.insert(key_hash, slice.clone(), 192);
                        slice
                    };
                    let exp = extract_slice_flat(&shard_oracles[cid], mid_key);
                    if got != exp {
                        all_ok = false;
                    }
                    black_box(got);
                }
            }
        }
    }

    let op_ns = (t0.elapsed().as_nanos() / ops.max(1) as u128) as u64;
    let c1 = l3_store.counters();
    let heap_delta = (live_heap() - h0).max(0) as u64;
    assert!(
        all_ok,
        "cache_hierarchy_3tier comportance failed for {case_id} ({})",
        cfg.label
    );

    BenchRecord {
        case: case_id.to_string(),
        workload: "cache_hierarchy_3tier".to_string(),
        profile: cfg.label.clone(),
        is_protoarc: cfg.profile != Profile::PlainBuffa,
        outcome: "ok".to_string(),
        comportance_ok: all_ok,
        protoarc_version: env!("CARGO_PKG_VERSION"),
        evidence_kind: "",
        fixture_kind: "",
        metrics: BenchMetrics {
            op_ns,
            bytes_written: c1.bytes_written / ops.max(1) as u64,
            live_heap_bytes: heap_delta,
            peak_rss_bytes: peak_rss_bytes(),
            blocks_written: Some(c1.puts),
            store_lookups: Some(c1.gets),
            l3_bytes_read: Some(c1.bytes_read),
        },
    }
}

fn run_case(spec: &CaseSpec, cfg: &RunConfig) -> BenchRecord {
    let custom_arm = spec
        .parameters
        .get("arm")
        .and_then(|v| v.as_str())
        .is_some();
    let mut rec = match spec.parameters["workload"].as_str().unwrap_or("") {
        "ehrql_power_scale" => run_ehrql_power_scale(&spec.id, &spec.parameters, cfg),
        "abci_multimmit_chains" => run_abci_multimmit_chains(&spec.id, &spec.parameters, cfg),
        "retained_cuts" => run_retained_cuts(&spec.id, &spec.parameters, cfg),
        "multi_audience_disclosure" => {
            run_multi_audience_disclosure(&spec.id, &spec.parameters, cfg)
        }
        "cache_hierarchy_3tier" => run_cache_hierarchy_3tier(&spec.id, &spec.parameters, cfg),
        "memo_content_diversity" => {
            r5_benches::run_memo_content_diversity(&spec.id, &spec.parameters, cfg)
        }
        "competitive_baselines" => {
            r5_benches::run_competitive_baseline(&spec.id, &spec.parameters, cfg)
        }
        "multithread_branch_scaling" => {
            r5_benches::run_multithread_branch_scaling(&spec.id, &spec.parameters, cfg)
        }
        "multimmit_cold_mmap" => {
            r5_benches::run_multimmit_cold_mmap(&spec.id, &spec.parameters, cfg)
        }
        "cohort_sdc_aggregation" => {
            r5_benches::run_cohort_sdc_aggregation(&spec.id, &spec.parameters, cfg)
        }
        "epoch_salting_and_encrypted_da" | "epoch_salting_and_tee_da" => {
            r5_benches::run_epoch_salting_and_encrypted_da(&spec.id, &spec.parameters, cfg)
        }
        "prio_snip_aggregation" => {
            r5_benches::run_prio_snip_aggregation(&spec.id, &spec.parameters, cfg)
        }
        "cross_domain_planar_cuts" => {
            r5_benches::run_cross_domain_planar_cuts(&spec.id, &spec.parameters, cfg)
        }
        "derived_hypothesis_branching" => {
            r5_benches::run_derived_hypothesis_branching(&spec.id, &spec.parameters, cfg)
        }
        "creativetrace_adversarial_lifecycle" => {
            r5_benches::run_creativetrace_adversarial_lifecycle(&spec.id, &spec.parameters, cfg)
        }
        "r6_memo_entropy_decomposition" => {
            r6_benches::run_r6_memo_entropy_decomposition(&spec.id, &spec.parameters, cfg)
        }
        "r6_encrypted_slab_hydration" | "r6_encrypted_tee_hydration" => {
            r6_benches::run_r6_encrypted_slab_hydration(&spec.id, &spec.parameters, cfg)
        }
        "r6_celestia_da_view_proofs" => {
            r6_benches::run_r6_celestia_da_view_proofs(&spec.id, &spec.parameters, cfg)
        }
        "r6_prio_snip_incremental" => {
            r6_benches::run_r6_prio_snip_incremental(&spec.id, &spec.parameters, cfg)
        }
        "r6_creativetrace_and_hypotheses" => {
            r6_benches::run_r6_creativetrace_and_hypotheses(&spec.id, &spec.parameters, cfg)
        }
        "r7_chunked_flat_crossover" => {
            r6_benches::run_r7_chunked_flat_crossover(&spec.id, &spec.parameters, cfg)
        }
        other => panic!("unknown workload: {other}"),
    };
    if !custom_arm
        && !matches!(
            rec.workload.as_str(),
            "prio_snip_aggregation"
                | "cross_domain_planar_cuts"
                | "creativetrace_adversarial_lifecycle"
        )
        && spec.parameters.get("submode").and_then(|v| v.as_str()) != Some("salting_k256")
        && spec.parameters.get("submode").and_then(|v| v.as_str()) != Some("celestia_da_epoch_cut")
    {
        rec.profile = cfg.label.clone();
    }
    finalize_record(&mut rec, &spec.parameters);
    rec
}

#[derive(Debug, Deserialize)]
struct CaseInventory {
    cases: Vec<CaseSpec>,
}

const ALL_PROFILES: &[&str] = &[
    "plain_buffa",
    "flat_pfd1",
    "versioned_cow",
    "committed_epoch",
    "witnessable_eager",
];

fn run_config_from_profile(name: &str) -> Result<RunConfig, String> {
    let profile = Profile::from_str(name)?;
    Ok(RunConfig {
        label: name.to_string(),
        profile,
        warm_dehydrate: true,
        with_witness: profile == Profile::WitnessableEager,
    })
}

fn parse_run_config(config_paths: &[PathBuf]) -> Result<RunConfig, String> {
    let mut profile_name: Option<String> = None;
    let mut mat: Option<String> = None;
    let mut commit: Option<String> = None;
    let mut dehyd: Option<String> = None;
    let mut disc: Option<String> = None;
    for p in config_paths {
        let raw = fs::read_to_string(p).map_err(|e| format!("read {}: {e}", p.display()))?;
        let doc: BenchConfigDoc =
            toml::from_str(&raw).map_err(|e| format!("parse {}: {e}", p.display()))?;
        if let Some(prof) = doc.profile
            && let Some(v) = prof.name
        {
            profile_name = Some(v);
        }
        if let Some(axes) = doc.axes {
            if let Some(v) = axes.materialization {
                mat = Some(v);
            }
            if let Some(v) = axes.commitment {
                commit = Some(v);
            }
            if let Some(v) = axes.dehydrate {
                dehyd = Some(v);
            }
            if let Some(v) = axes.disclosure {
                disc = Some(v);
            }
        }
    }
    let has_ortho = mat.is_some() || commit.is_some() || dehyd.is_some() || disc.is_some();
    if profile_name.is_some() && has_ortho {
        return Err("cannot mix [profile] config with orthogonal [axes] config".into());
    }
    if let Some(s) = profile_name {
        return run_config_from_profile(&s);
    }
    if let Some(m) = mat {
        let c = commit.unwrap_or_else(|| "none".into());
        let d = dehyd.unwrap_or_else(|| "none".into());
        let ds = disc.unwrap_or_else(|| "none".into());
        // Enforce genuine orthogonality: reject incompatible axis combinations instead of
        // silently collapsing them onto an identical execution path.
        let is_merkle = m == "merkle_radix16";
        if !is_merkle && (c != "none" || d != "none" || ds == "witnessed") {
            return Err(format!("unsupported combination: {m}+{c}+{d}+{ds}"));
        }
        if is_merkle && (c == "none" || d == "none" || (ds == "witnessed" && c != "eager_parc3")) {
            return Err(format!("unsupported combination: {m}+{c}+{d}+{ds}"));
        }
        let profile = match (m.as_str(), c.as_str()) {
            ("plain_buffa", "none") => Profile::PlainBuffa,
            ("flat_pfd1", "none") => Profile::FlatPfd1,
            ("persistent_cow", "none") => Profile::VersionedCow,
            ("merkle_radix16", "eager_parc3") => Profile::WitnessableEager,
            ("merkle_radix16", "lazy_epoch") => Profile::CommittedEpoch,
            (other, _) => return Err(format!("unknown materialization: {other}")),
        };
        return Ok(RunConfig {
            label: format!("{m}+{c}+{d}+{ds}"),
            profile,
            warm_dehydrate: d == "warm_session",
            with_witness: ds == "witnessed",
        });
    }
    run_config_from_profile("witnessable_eager")
}

fn spawn_isolated(
    exe: &std::path::Path,
    case_json: &str,
    profile: Option<&str>,
    config_paths: &[PathBuf],
) -> Result<String, String> {
    let mut cmd = std::process::Command::new(exe);
    cmd.arg("--single-case-json").arg(case_json);
    if let Some(p) = profile {
        cmd.arg("--profile").arg(p);
    }
    for cfg in config_paths {
        cmd.arg("--config").arg(cfg);
    }
    let out = cmd
        .output()
        .map_err(|e| format!("spawn {}: {e}", exe.display()))?;
    if !out.status.success() {
        return Err(format!(
            "child failed ({}): {}",
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    let line = String::from_utf8(out.stdout)
        .map_err(|e| format!("utf8 stdout: {e}"))?
        .trim()
        .to_string();
    Ok(line)
}

fn main() {
    use std::io::Write as _;

    let args: Vec<String> = std::env::args().collect();
    let mut config_paths = Vec::new();
    let mut profile_arg: Option<String> = None;
    let mut cases_path: Option<PathBuf> = None;
    let mut case_filter: Option<String> = None;
    let mut reps: usize = 1;
    let mut jsonl_path: Option<PathBuf> = None;
    let mut single_case_json: Option<String> = None;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--config" if i + 1 < args.len() => {
                config_paths.push(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--profile" if i + 1 < args.len() => {
                profile_arg = Some(args[i + 1].clone());
                i += 2;
            }
            "--cases" if i + 1 < args.len() => {
                cases_path = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--case" if i + 1 < args.len() => {
                case_filter = Some(args[i + 1].clone());
                i += 2;
            }
            "--reps" if i + 1 < args.len() => {
                reps = args[i + 1].parse::<usize>().unwrap_or_else(|e| {
                    eprintln!("invalid --reps {}: {e}", args[i + 1]);
                    std::process::exit(2);
                });
                if reps == 0 {
                    eprintln!("--reps must be >= 1");
                    std::process::exit(2);
                }
                i += 2;
            }
            "--jsonl" if i + 1 < args.len() => {
                jsonl_path = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--single-case-json" if i + 1 < args.len() => {
                single_case_json = Some(args[i + 1].clone());
                i += 2;
            }
            other => {
                eprintln!("unknown argument: {other}");
                std::process::exit(2);
            }
        }
    }

    if profile_arg.is_some() && !config_paths.is_empty() {
        eprintln!("config error: cannot pass both --profile and --config");
        std::process::exit(2);
    }

    // Isolated single-case child execution path.
    if let Some(case_raw) = single_case_json {
        let cfg = match profile_arg.as_deref() {
            Some(p) => run_config_from_profile(p),
            None => parse_run_config(&config_paths),
        }
        .unwrap_or_else(|e| {
            eprintln!("config error: {e}");
            std::process::exit(2);
        });
        let spec: CaseSpec = serde_json::from_str(&case_raw).expect("valid --single-case-json");
        let rec = run_case(&spec, &cfg);
        println!("{}", serde_json::to_string(&rec).unwrap());
        return;
    }

    let mut out_file = jsonl_path.as_ref().map(|p| {
        if let Some(parent) = p.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).expect("create jsonl parent directory");
        }
        fs::File::create(p).expect("create jsonl output file")
    });

    if let Some(cases_file) = cases_path {
        let raw = fs::read_to_string(&cases_file).unwrap_or_else(|e| {
            eprintln!("read {}: {e}", cases_file.display());
            std::process::exit(2);
        });
        let inv: CaseInventory = serde_json::from_str(&raw).unwrap_or_else(|e| {
            eprintln!("parse {}: {e}", cases_file.display());
            std::process::exit(2);
        });
        let selected: Vec<&CaseSpec> = inv
            .cases
            .iter()
            .filter(|c| case_filter.as_deref().is_none_or(|f| c.id == f))
            .collect();
        if selected.is_empty() {
            eprintln!("no cases matched filter");
            std::process::exit(2);
        }

        let cli_profiles: Option<Vec<Option<&str>>> = match profile_arg.as_deref() {
            Some("all") => Some(ALL_PROFILES.iter().map(|s| Some(*s)).collect()),
            Some(p) => {
                if let Err(e) = run_config_from_profile(p) {
                    eprintln!("config error: {e}");
                    std::process::exit(2);
                }
                Some(vec![Some(p)])
            }
            None => {
                if let Err(e) = parse_run_config(&config_paths) {
                    eprintln!("config error: {e}");
                    std::process::exit(2);
                }
                None
            }
        };

        let exe = std::env::current_exe().expect("resolve current_exe");
        for spec in selected {
            let case_json = serde_json::to_string(&serde_json::json!({
                "id": spec.id,
                "parameters": spec.parameters,
            }))
            .unwrap();
            let spec_profiles: Vec<Option<&str>> = if let Some(ref cp) = cli_profiles {
                cp.clone()
            } else if let Some(ref sp) = spec.profiles {
                for p in sp {
                    if let Err(e) = run_config_from_profile(p) {
                        eprintln!("config error in case {}: {e}", spec.id);
                        std::process::exit(2);
                    }
                }
                sp.iter().map(|s| Some(s.as_str())).collect()
            } else {
                vec![None]
            };
            for prof in &spec_profiles {
                for _rep in 0..reps {
                    let line = spawn_isolated(&exe, &case_json, *prof, &config_paths)
                        .unwrap_or_else(|e| {
                            eprintln!("{e}");
                            std::process::exit(1);
                        });
                    println!("{line}");
                    if let Some(f) = out_file.as_mut() {
                        writeln!(f, "{line}").expect("write jsonl line");
                    }
                }
            }
        }
        return;
    }

    // Minimal smoke sweep if invoked directly without --cases.
    let cfg = match profile_arg.as_deref() {
        Some(p) => run_config_from_profile(p),
        None => parse_run_config(&config_paths),
    }
    .unwrap_or_else(|e| {
        eprintln!("config error: {e}");
        std::process::exit(2);
    });
    let smoke = vec![
        CaseSpec {
            id: "smoke_ehrql_k16".into(),
            profiles: None,
            parameters: serde_json::json!({"workload":"ehrql_power_scale","k":16,"iters":16,"epoch_size":8}),
        },
        CaseSpec {
            id: "smoke_abci_p16".into(),
            profiles: None,
            parameters: serde_json::json!({"workload":"abci_multimmit_chains","chains":16,"k":64,"edits_per_block":8}),
        },
    ];
    for c in &smoke {
        let rec = run_case(c, &cfg);
        let line = serde_json::to_string(&rec).unwrap();
        println!("{line}");
        if let Some(f) = out_file.as_mut() {
            writeln!(f, "{line}").expect("write jsonl line");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Serialize unit tests that assert on process-global `live_heap()` reclamation deltas.
    static HEAP_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[test]
    fn provenance_covers_all_workloads() {
        let valid_evidence = [
            "direct_measurement",
            "analytical_composition",
            "architectural_simulation",
            "protocol_conformance",
        ];
        let valid_fixture = [
            "synthetic_clinical_schema",
            "synthetic_abci_state",
            "synthetic_protocol_conformance",
        ];
        let cases = [
            ("ehrql_power_scale", serde_json::json!({})),
            ("abci_multimmit_chains", serde_json::json!({})),
            ("retained_cuts", serde_json::json!({})),
            ("multi_audience_disclosure", serde_json::json!({})),
            ("cache_hierarchy_3tier", serde_json::json!({})),
            ("memo_content_diversity", serde_json::json!({})),
            ("competitive_baselines", serde_json::json!({})),
            ("multithread_branch_scaling", serde_json::json!({})),
            ("multimmit_cold_mmap", serde_json::json!({})),
            ("cohort_sdc_aggregation", serde_json::json!({})),
            ("epoch_salting_and_encrypted_da", serde_json::json!({})),
            ("prio_snip_aggregation", serde_json::json!({})),
            (
                "cross_domain_planar_cuts",
                serde_json::json!({"domain": "opensafely"}),
            ),
            (
                "cross_domain_planar_cuts",
                serde_json::json!({"domain": "creativetrace"}),
            ),
            ("derived_hypothesis_branching", serde_json::json!({})),
            ("creativetrace_adversarial_lifecycle", serde_json::json!({})),
        ];
        for (wl, params) in cases {
            let (ev, fx) = provenance_for_workload(wl, &params);
            assert!(
                valid_evidence.contains(&ev),
                "unexpected evidence_kind {ev} for {wl}"
            );
            assert!(
                valid_fixture.contains(&fx),
                "unexpected fixture_kind {fx} for {wl}"
            );
        }
    }

    #[test]
    fn cohort_sdc_all_five_arms_parity() {
        let _guard = HEAP_TEST_LOCK.lock().unwrap();
        let cfg = run_config_from_profile("versioned_cow").unwrap();
        for (arm, expected_protoarc) in [
            ("plain_buffa", false),
            ("flat_4plane_split", false),
            ("versioned_cow", true),
            ("witnessable_eager", true),
            ("cut_bound_derived_index", true),
        ] {
            let spec = CaseSpec {
                id: format!("unit_cohort_{arm}"),
                profiles: None,
                parameters: serde_json::json!({
                    "workload": "cohort_sdc_aggregation",
                    "arm": arm,
                    "patients": 128,
                    "branches": 4,
                    "updates_per_branch": 16
                }),
            };
            let rec = run_case(&spec, &cfg);
            assert!(rec.comportance_ok, "arm {arm} failed comportance");
            assert_eq!(rec.is_protoarc, expected_protoarc);
            assert_eq!(rec.evidence_kind, "direct_measurement");
            assert_eq!(rec.fixture_kind, "synthetic_clinical_schema");
        }
    }

    #[test]
    fn multithread_scaling_memo_size_and_arc_isolation() {
        let _guard = HEAP_TEST_LOCK.lock().unwrap();
        for profile in ["versioned_cow", "witnessable_eager"] {
            let cfg = run_config_from_profile(profile).unwrap();
            for iso in ["shared_parent", "independent_parent"] {
                let spec = CaseSpec {
                    id: format!("unit_mt_{profile}_{iso}"),
                    profiles: None,
                    parameters: serde_json::json!({
                        "workload": "multithread_branch_scaling",
                        "threads": 2,
                        "chains": 8,
                        "k": 32,
                        "value_pad_bytes": 128,
                        "edits_per_block": 2,
                        "edit_memo_bytes": 256,
                        "arc_isolation": iso
                    }),
                };
                let rec = run_case(&spec, &cfg);
                assert!(
                    rec.comportance_ok,
                    "profile={profile} arc_isolation={iso} failed"
                );
                assert_eq!(rec.evidence_kind, "direct_measurement");
                assert_eq!(rec.fixture_kind, "synthetic_abci_state");
            }
        }
    }

    #[test]
    fn r6_sophisticated_workloads_all_arms_parity() {
        let _guard = HEAP_TEST_LOCK.lock().unwrap();
        let cfg = run_config_from_profile("versioned_cow").unwrap();

        for arm in [
            "flat_clone",
            "flat_4plane_split",
            "bare_hamt_rpds",
            "typed_hamt_arc_fields",
            "protoarc_unhashed_cow",
            "protoarc_sealed_slab",
        ] {
            let rec = run_case(
                &CaseSpec {
                    id: format!("unit_r6_entropy_{arm}"),
                    profiles: None,
                    parameters: serde_json::json!({
                        "workload": "r6_memo_entropy_decomposition",
                        "arm": arm,
                        "memo_mode": "provider_template",
                        "chains": 4,
                        "k": 64,
                        "value_pad_bytes": 512,
                        "edits_per_block": 2
                    }),
                },
                &cfg,
            );
            assert!(rec.comportance_ok, "entropy arm {arm} failed");
        }

        for arm in [
            "flat_clone",
            "flat_4plane_split",
            "protoarc_sealed_slab",
            "protoarc_region_memo",
        ] {
            let rec = run_case(
                &CaseSpec {
                    id: format!("unit_r6_enc_slab_{arm}"),
                    profiles: None,
                    parameters: serde_json::json!({
                        "workload": "r6_encrypted_slab_hydration",
                        "arm": arm,
                        "shard_patients": 32,
                        "ops": 64,
                        "l2_bytes": 65536
                    }),
                },
                &cfg,
            );
            assert!(rec.comportance_ok, "encrypted slab arm {arm} failed");
        }

        for arm in ["flat_clone", "flat_4plane_split", "protoarc_view_celestia"] {
            let rec = run_case(
                &CaseSpec {
                    id: format!("unit_r6_celestia_{arm}"),
                    profiles: None,
                    parameters: serde_json::json!({
                        "workload": "r6_celestia_da_view_proofs",
                        "arm": arm,
                        "clients": 32,
                        "queries": 8
                    }),
                },
                &cfg,
            );
            assert!(rec.comportance_ok, "celestia arm {arm} failed");
        }

        for arm in [
            "flat_clone",
            "flat_4plane_split",
            "flat_4plane_manual_counter",
            "protoarc_eager_hash",
            "protoarc_derived_index",
        ] {
            let rec = run_case(
                &CaseSpec {
                    id: format!("unit_r6_prio_{arm}"),
                    profiles: None,
                    parameters: serde_json::json!({
                        "workload": "r6_prio_snip_incremental",
                        "arm": arm,
                        "patients": 128,
                        "branches": 4,
                        "updates_per_branch": 16
                    }),
                },
                &cfg,
            );
            assert!(rec.comportance_ok, "prio arm {arm} failed");
        }

        for arm in [
            "flat_clone",
            "flat_4plane_split",
            "flat_4plane_manual_router",
            "protoarc_functor_singleflight",
        ] {
            let rec = run_case(
                &CaseSpec {
                    id: format!("unit_r6_ct_{arm}"),
                    profiles: None,
                    parameters: serde_json::json!({
                        "workload": "r6_creativetrace_and_hypotheses",
                        "submode": "creativetrace_ami_functor",
                        "arm": arm,
                        "meetings": 16,
                        "turns_per_meeting": 32,
                        "extractors": 16
                    }),
                },
                &cfg,
            );
            assert!(rec.comportance_ok, "creativetrace arm {arm} failed");
        }

        for arm in [
            "flat_clone",
            "flat_4plane_split",
            "bare_hamt_rpds",
            "protoarc_derived_index",
        ] {
            let rec = run_case(
                &CaseSpec {
                    id: format!("unit_r6_hyp_{arm}"),
                    profiles: None,
                    parameters: serde_json::json!({
                        "workload": "r6_creativetrace_and_hypotheses",
                        "submode": "hypotheses_h10000",
                        "arm": arm,
                        "patients": 256,
                        "hypotheses": 128,
                        "edits_per_hypothesis": 4
                    }),
                },
                &cfg,
            );
            assert!(rec.comportance_ok, "hypotheses arm {arm} failed");
        }

        for arm in [
            "opaque_merkle_kv",
            "chunked_4k_flat_merkle",
            "prolly_cdc_4k_flat_merkle",
            "protoarc_eager_hash",
        ] {
            let rec = run_case(
                &CaseSpec {
                    id: format!("unit_r7_cdc_{arm}"),
                    profiles: None,
                    parameters: serde_json::json!({
                        "workload": "r7_chunked_flat_crossover",
                        "arm": arm,
                        "edit_mode": "varlen_shift",
                        "records": 64,
                        "payload_bytes": 8192,
                        "edits": 8
                    }),
                },
                &cfg,
            );
            assert!(rec.comportance_ok, "r7 chunked arm {arm} failed");
        }
    }
}
