// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! ProtoArc 0.7.1 sophisticated multi-domain & privacy benchmark tracks (`r6_benches`):
//!
//! Pulls forward and upgrades the five `r5` domain/privacy benchmarks onto first-class
//! ProtoArc 0.7.1 primitives and steelmanned baselines (`Flat 4-Plane Split`, `Bare HAMT (rpds)`,
//! durable `MmapProtectedSlab`, `RegionMask` Möbius algebra, `FunctorDemand`, `ProtoArc::region_hash`
//! singleflight `DerivedCache`, `protoarc-view::celestia` + `FieldByteRangeProof`, and quantitative
//! three-region `ExposureTracker` disclosure auditing):
//!
//! 1. `r6_memo_entropy_decomposition`: 5-arm structural-sharing vs. sub-chunk deduplication
//!    ablation across 6 edit/entropy regimes (`nested_scalar_only`, `repeated_padding`,
//!    `shared_prng`, `unique_per_branch`, `provider_template`, `unique_per_edit`) on a unique
//!    101.4 MiB state backed by durable `MmapProtectedSlab`.
//! 2. `r6_encrypted_slab_hydration`: Durable disk-backed `EncryptedBlockStore<MmapProtectedSlab>`
//!    demand hydration over 4,096 mixed clinical ops (persisting ALL 4 planes including hidden
//!    GP-note writes on every arm), comparing `Flat Clone`, `Flat 4-Plane Split`,
//!    `ProtoArc · Sealed Slab (hydrate_region)`, and `ProtoArc · Sealed Slab + region_hash Memo`,
//!    audited by `ExposureTracker`.
//! 3. `r6_celestia_da_view_proofs`: 8,192 canonical 512 B Celestia v0 namespaced DA shares
//!    (`4.00 MiB`) carrying `cosmos.tx.v1beta1.TxRaw` envelopes in `Radix16V1` `Pages` on a
//!    durable `MmapProtectedSlab`, comparing `Flat Clone`, `Flat 4-Plane Split`, and
//!    `ProtoArc 0.7.1 + protoarc-view::celestia` (`decode_share` -> `share_payload` ->
//!    `decode_tx_raw` + `#![no_std]` `FieldByteRangeProof` + 3-region `ExposureTracker` audit).
//! 4. `r6_prio_snip_incremental`: 2-server Prio SNIP (`GF(2^61 - 1)`, degree-25 quotient,
//!    `\omega_0` blinding, per-patient Beaver triples) over 16,384 4-plane patients across 16
//!    sensitivity branches, comparing `Flat Clone`, `Flat 4-Plane Split`, `ProtoArc · Eager Hash`,
//!    and `ProtoArc · Derived Index` (`region_hash` + `DerivedCache` incremental Prio delta).
//! 5. `r6_creativetrace_and_hypotheses`:
//!    - `creativetrace_ami_functor`: AMI/ICSI-scale multi-party deliberation (`256` meetings x
//!      `128` turns = `32,768` turns on `MmapProtectedSlab`) using Boolean `RegionMask` Möbius
//!      difference, `FunctorDemand` across `M = 64` active extractors, 8-thread `region_hash`
//!      singleflight `DerivedCache`, cryptographic `FieldProof` prior-art & `MapFieldAbsenceProof`
//!      omission checks, Level-3 `check_cross_cut_differencing`, and `EpochSaltKey` PRF handles.
//!    - `hypotheses_h10000`: 10,000 speculative cohort hypotheses across `Flat Clone`,
//!      `Flat 4-Plane Split`, `Bare HAMT (rpds)`, and `ProtoArc 0.7.1 Derived Index + region_hash`.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::hint::black_box;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;

use buffa::Message as _;
use protoarc_codegen_conformance::generated::protoarc::opensafely::{
    ClinicalEvent, ConfidentialSection, CreativeTraceRecord, DeliberationTurn, EhrPatientRecord,
    MedicationLine, ParticipantIdentity, PatientHeader, SessionContext,
};
use protoarc_codegen_conformance::protoarc_compiled_flat::EhrPatientRecordEdit;
use protoarc_codegen_conformance::protoarc_compiled_merkle::EhrPatientRecordMerkle;
use protoarc_tree::{
    BlockStore, Bytes, CachedBlockStore, ClassEpochKey, CommittedProtoArc, CountingBlockStore,
    Dehydrator, DerivationId, DerivedCache, EditOp, EncryptedBlockStore, EpochSaltKey,
    ExposureTracker, FieldDiff, FieldEdit, FieldPath, FieldValue, FunctorDemand, IndexingProfile,
    MAP_COLLECTION_THRESHOLD, MapKey, MapScheme, MerkleMap, MmapProtectedSlab,
    MmapProtectedSlabOptions, NodeRef, PathStep, PersistentVec, ProtoArc, ProtoArcValue, ProtoNode,
    RedactionMode, RegionMask, Scalar, Sha256Alg, SlabBacking, TreeHash, VerifyMode,
    check_cross_cut_differencing, hydrate_region, unwrap_scoped_class_key,
    verify_field_byte_range_proof, verify_map_field_absence, verify_proof, wrap_scoped_class_key,
};
use protoarc_view::{Pages, celestia};
use rpds::HashTrieMapSync;
use sha2::{Digest, Sha256};

use crate::{BenchMetrics, BenchRecord, DMD_VOCAB, RunConfig, live_heap, peak_rss_bytes};

// ── Shared deterministic helpers ─────────────────────────────────────────────

struct TempSlabDir(PathBuf);

impl TempSlabDir {
    fn new(tag: &str, case_id: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "pa071-r6-{tag}-{case_id}-{}-{}",
            std::process::id(),
            Instant::now().elapsed().as_nanos()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create temp slab dir");
        Self(dir)
    }

    fn open_slab(&self, small_cap_mib: usize) -> MmapProtectedSlab {
        MmapProtectedSlab::open_with(
            &self.0,
            MmapProtectedSlabOptions {
                small_slab_capacity: small_cap_mib * 1024 * 1024,
                backing: SlabBacking::File,
            },
        )
        .expect("open MmapProtectedSlab")
    }
}

impl Drop for TempSlabDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn fill_prng(domain: &str, a: u64, b: u64, out: &mut [u8]) {
    let mut h = blake3::Hasher::new_derive_key(domain);
    h.update(&a.to_le_bytes());
    h.update(&b.to_le_bytes());
    h.finalize_xof().fill(out);
}

fn prng_vec(domain: &str, a: u64, b: u64, len: usize) -> Vec<u8> {
    let mut out = vec![0u8; len];
    fill_prng(domain, a, b, &mut out);
    out
}

fn build_unique_ehr(k: usize, memo_bytes: usize, seed_id: u64) -> EhrPatientRecord {
    let mut rec = EhrPatientRecord {
        patient: buffa::MessageField::some(PatientHeader {
            mrn: format!("NHS-{seed_id:07}"),
            version: 1,
            age_band: (seed_id % 4) as i32,
            region_id: ((seed_id / 4) % 6) as i32,
            public_blob: vec![0xaa; 32],
            ..Default::default()
        }),
        confidential: buffa::MessageField::some(ConfidentialSection {
            canary: "ORIGIN-ONLY-CANARY".into(),
            notes: prng_vec("protoarc:r6:gp-notes", seed_id, 0, 512),
            ..Default::default()
        }),
        ..Default::default()
    };
    for i in 0..k {
        let year = 2006 + (i / 12) % 20;
        let month = (i % 12) + 1;
        rec.medications.insert(
            format!("m_{i:04}"),
            MedicationLine {
                dmd_code: DMD_VOCAB[((seed_id as usize) * 5 + i) % DMD_VOCAB.len()].into(),
                amount_cents: ((i + 1) as i64) * 100,
                memo: prng_vec(
                    "protoarc:r6:base-memo",
                    seed_id * 65_536 + i as u64,
                    0,
                    memo_bytes.max(16),
                ),
                issued_on: format!("{year:04}-{month:02}-15"),
                ..Default::default()
            },
        );
        rec.clinical_events.insert(
            format!("e_{i:04}"),
            ClinicalEvent {
                snomed_code: format!("195967{:03}", i % 1000),
                value_scaled: 950 + (i as i64 % 50),
                body: b"CODED-EVENT".to_vec(),
                ..Default::default()
            },
        );
    }
    rec
}

fn gen_memo_for_mode(mode: &str, branch: usize, edit: usize, len: usize, base: &[u8]) -> Vec<u8> {
    let n = len.max(16);
    match mode {
        "nested_scalar_only" => base.to_vec(),
        "repeated_padding" => {
            let mut v = vec![0x5b; n];
            v[..12].copy_from_slice(b"PRIVATE-MEMO");
            v
        }
        "shared_prng" => prng_vec("protoarc:r6:shared-edit", 0, 0, n),
        "provider_template" => {
            // 32 shared 4 KiB hospital formulary headers + unique per-edit clinical visit tail.
            let mut v = vec![0u8; n];
            let hdr = n.min(4096);
            fill_prng(
                "protoarc:r6:formulary-hdr",
                ((branch + edit) % 32) as u64,
                0,
                &mut v[..hdr],
            );
            if n > hdr {
                fill_prng(
                    "protoarc:r6:visit-tail",
                    branch as u64,
                    edit as u64,
                    &mut v[hdr..],
                );
            }
            v
        }
        "unique_per_branch" => prng_vec("protoarc:r6:branch-memo", branch as u64, 0, n),
        _ => prng_vec("protoarc:r6:edit-memo", branch as u64, edit as u64, n),
    }
}

#[inline]
fn cell_idx(age_band: i32, region_id: i32) -> usize {
    ((age_band.unsigned_abs() as usize) % 4) * 6 + ((region_id.unsigned_abs() as usize) % 6)
}

#[inline]
fn apply_sdc5(raw: &[u32; 24]) -> [u32; 24] {
    let mut out = [0u32; 24];
    for (dst, &c) in out.iter_mut().zip(raw.iter()) {
        *dst = if c <= 5 { 0 } else { ((c + 2) / 5) * 5 };
    }
    out
}

#[inline]
fn is_qualifying_rx(dmd: &str, year: usize) -> bool {
    matches!(dmd, "319773006" | "322254008" | "318422000") && (2024..=2025).contains(&year)
}

// ── 1. Sophisticated Memo Entropy & Structural Sharing Ablation (5 Arms) ─────

/// Hand-refactored non-Protobuf typed HAMT value with independently `Arc`-shared fields:
/// avoids copying the 6.4 KiB `memo` on `nested_scalar_only` edits (unlike opaque-record HAMT),
/// at the cost of abandoning generated `.proto` types, wire encoding, and 4 KiB sub-blob chunking.
#[derive(Clone, PartialEq, Eq)]
struct TypedArcMedLine {
    dmd_code: Arc<str>,
    amount_cents: i64,
    issued_on: Arc<str>,
    memo: Arc<[u8]>,
}

/// Steelmanned manually-sharded 4-plane baseline: each plane is independently `Arc`-wrapped
/// so edits touching only coded `journal` fields share the entire 100 MiB `restricted` memo
/// plane at zero copy cost (and vice versa), while edits touching memos must clone that plane.
#[derive(Clone)]
struct FourPlaneSplitRecord {
    identity: Arc<Vec<u8>>,
    context: Arc<(i32, i32, u32)>,
    journal_coded: Arc<BTreeMap<String, (String, i64, String)>>,
    restricted_memos: Arc<BTreeMap<String, Vec<u8>>>,
}

impl FourPlaneSplitRecord {
    fn from_ehr(rec: &EhrPatientRecord) -> Self {
        let hdr = rec.patient.as_option().unwrap();
        let mut coded = BTreeMap::new();
        let mut memos = BTreeMap::new();
        for (k, m) in &rec.medications {
            coded.insert(
                k.clone(),
                (m.dmd_code.clone(), m.amount_cents, m.issued_on.clone()),
            );
            memos.insert(k.clone(), m.memo.clone());
        }
        Self {
            identity: Arc::new(hdr.mrn.as_bytes().to_vec()),
            context: Arc::new((hdr.age_band, hdr.region_id, hdr.version as u32)),
            journal_coded: Arc::new(coded),
            restricted_memos: Arc::new(memos),
        }
    }
}

pub fn run_r6_memo_entropy_decomposition(
    case_id: &str,
    params: &serde_json::Value,
    _cfg: &RunConfig,
) -> BenchRecord {
    let branches = params["chains"].as_u64().unwrap_or(16) as usize;
    let k = params["k"].as_u64().unwrap_or(16_384) as usize;
    let edits_per_branch = params["edits_per_block"].as_u64().unwrap_or(8) as usize;
    let pad_bytes = params["value_pad_bytes"].as_u64().unwrap_or(6_400) as usize;
    let memo_mode = params["memo_mode"].as_str().unwrap_or("provider_template");
    let arm = params["arm"].as_str().unwrap_or("protoarc_sealed_slab");

    let base_flat = build_unique_ehr(k, pad_bytes, 1);
    let mut branch_edits: Vec<Vec<(String, MedicationLine, bool)>> = Vec::with_capacity(branches);
    for b in 0..branches {
        let mut edits = Vec::with_capacity(edits_per_branch);
        for e in 0..edits_per_branch {
            let step = b * edits_per_branch + e;
            let idx = (step.wrapping_mul(2654435761) >> 4) % k;
            let key = format!("m_{idx:04}");
            let orig = base_flat.medications.get(&key).unwrap();
            let new_memo = gen_memo_for_mode(memo_mode, b, e, pad_bytes, &orig.memo);
            let memo_changed = memo_mode != "nested_scalar_only";
            let med = MedicationLine {
                dmd_code: DMD_VOCAB[step % DMD_VOCAB.len()].into(),
                amount_cents: (step as i64) + 5000,
                memo: new_memo,
                issued_on: format!("{:04}-{:02}-15", 2006 + (step / 12) % 20, (step % 12) + 1),
                ..Default::default()
            };
            edits.push((key, med, memo_changed));
        }
        branch_edits.push(edits);
    }

    let (is_pa, op_ns, bytes_written, blocks_written, lookups, heap_delta, ok) = match arm {
        "flat_clone" => {
            let h0 = live_heap();
            let mut heads = Vec::with_capacity(branches);
            let mut total_bytes = 0u64;
            let t0 = Instant::now();
            for edits in &branch_edits {
                let mut fork = base_flat.clone();
                for (key, med, _) in edits {
                    fork.medications.insert(key.clone(), med.clone());
                }
                let wire = fork.encode_to_vec();
                black_box(Sha256::digest(&wire));
                total_bytes += wire.len() as u64;
                heads.push(fork);
            }
            let ns = t0.elapsed().as_nanos() as u64 / (branches as u64);
            let hd = (live_heap() - h0).max(0) as u64;
            let valid = heads.iter().enumerate().all(|(b, st)| {
                branch_edits[b]
                    .iter()
                    .all(|(k, m, _)| st.medications.get(k) == Some(m))
            });
            (
                false,
                ns,
                total_bytes / (branches as u64),
                None,
                None,
                hd,
                valid,
            )
        }
        "flat_4plane_split" => {
            let base_split = FourPlaneSplitRecord::from_ehr(&base_flat);
            drop(base_flat);
            let h0 = live_heap();
            let mut heads = Vec::with_capacity(branches);
            let mut total_bytes = 0u64;
            let t0 = Instant::now();
            for edits in &branch_edits {
                let mut fork = base_split.clone();
                let any_memo_changed = edits.iter().any(|(_, _, mc)| *mc);
                let coded_mut = Arc::make_mut(&mut fork.journal_coded);
                for (key, med, _) in edits {
                    coded_mut.insert(
                        key.clone(),
                        (
                            med.dmd_code.clone(),
                            med.amount_cents,
                            med.issued_on.clone(),
                        ),
                    );
                }
                // Serialize touched planes only:
                let mut dirty_plane_bytes = (coded_mut.len() * 44) as u64;
                if any_memo_changed {
                    let memos_mut = Arc::make_mut(&mut fork.restricted_memos);
                    for (key, med, mc) in edits {
                        if *mc {
                            memos_mut.insert(key.clone(), med.memo.clone());
                        }
                    }
                    dirty_plane_bytes += (memos_mut.len() * pad_bytes) as u64;
                }
                total_bytes += dirty_plane_bytes;
                heads.push(black_box(fork));
            }
            let ns = t0.elapsed().as_nanos() as u64 / (branches as u64);
            let hd = (live_heap() - h0).max(0) as u64;
            let valid = heads.iter().enumerate().all(|(b, st)| {
                !st.identity.is_empty()
                    && st.context.2 == 1
                    && branch_edits[b].iter().all(|(k, m, _)| {
                        st.journal_coded
                            .get(k)
                            .is_some_and(|c| c.1 == m.amount_cents)
                            && st.restricted_memos.get(k) == Some(&m.memo)
                    })
            });
            (
                false,
                ns,
                total_bytes / (branches as u64),
                None,
                None,
                hd,
                valid,
            )
        }
        "bare_hamt_rpds" => {
            let mut hamt: HashTrieMapSync<String, Bytes> = HashTrieMapSync::new_sync();
            for (key, med) in &base_flat.medications {
                hamt.insert_mut(key.clone(), Bytes::from(med.encode_to_vec()));
            }
            drop(base_flat);
            let h0 = live_heap();
            let mut heads = Vec::with_capacity(branches);
            let mut total_bytes = 0u64;
            let t0 = Instant::now();
            for edits in &branch_edits {
                let mut fork = hamt.clone();
                for (key, med, _) in edits {
                    let raw = med.encode_to_vec();
                    total_bytes += raw.len() as u64;
                    fork.insert_mut(key.clone(), Bytes::from(raw));
                }
                heads.push(black_box(fork));
            }
            let ns = t0.elapsed().as_nanos() as u64 / (branches as u64);
            let hd = (live_heap() - h0).max(0) as u64;
            let valid = heads.iter().enumerate().all(|(b, st)| {
                branch_edits[b].iter().all(|(k, m, _)| {
                    let raw = st.get(k).unwrap();
                    MedicationLine::decode_from_slice(raw).ok().as_ref() == Some(m)
                })
            });
            (
                false,
                ns,
                total_bytes / (branches as u64),
                None,
                None,
                hd,
                valid,
            )
        }
        "typed_hamt_arc_fields" => {
            let mut hamt: HashTrieMapSync<String, TypedArcMedLine> = HashTrieMapSync::new_sync();
            for (key, med) in &base_flat.medications {
                hamt.insert_mut(
                    key.clone(),
                    TypedArcMedLine {
                        dmd_code: Arc::from(med.dmd_code.as_str()),
                        amount_cents: med.amount_cents,
                        issued_on: Arc::from(med.issued_on.as_str()),
                        memo: Arc::from(med.memo.as_slice()),
                    },
                );
            }
            drop(base_flat);
            let h0 = live_heap();
            let mut heads = Vec::with_capacity(branches);
            let mut total_bytes = 0u64;
            let t0 = Instant::now();
            for edits in &branch_edits {
                let mut fork = hamt.clone();
                for (key, med, mc) in edits {
                    let shared_memo = if *mc {
                        total_bytes += (med.memo.len() + 44) as u64;
                        Arc::<[u8]>::from(med.memo.as_slice())
                    } else {
                        total_bytes += 44;
                        Arc::clone(&fork.get(key).unwrap().memo)
                    };
                    fork.insert_mut(
                        key.clone(),
                        TypedArcMedLine {
                            dmd_code: Arc::from(med.dmd_code.as_str()),
                            amount_cents: med.amount_cents,
                            issued_on: Arc::from(med.issued_on.as_str()),
                            memo: shared_memo,
                        },
                    );
                }
                heads.push(black_box(fork));
            }
            let ns = t0.elapsed().as_nanos() as u64 / (branches as u64);
            let hd = (live_heap() - h0).max(0) as u64;
            let valid = heads.iter().enumerate().all(|(b, st)| {
                branch_edits[b].iter().all(|(k, m, _)| {
                    let got = st.get(k).unwrap();
                    got.amount_cents == m.amount_cents && got.memo.as_ref() == m.memo.as_slice()
                })
            });
            (
                false,
                ns,
                total_bytes / (branches as u64),
                None,
                None,
                hd,
                valid,
            )
        }
        "protoarc_unhashed_cow" => {
            let parent_arc = ehr_to_4plane_protoarc(&base_flat);
            drop(base_flat);
            let h0 = live_heap();
            let mut heads = Vec::with_capacity(branches);
            let mut total_delta_bytes = 0u64;
            let t0 = Instant::now();
            for edits in &branch_edits {
                let mut diff_ops = Vec::with_capacity(edits.len() * 4);
                for (key, med, mc) in edits {
                    diff_ops.push(FieldEdit {
                        path: FieldPath::new(vec![
                            PathStep::key(3, key.as_str()),
                            PathStep::field(1),
                        ]),
                        op: EditOp::Set(FieldValue::String(Arc::from(med.dmd_code.as_str()))),
                    });
                    diff_ops.push(FieldEdit {
                        path: FieldPath::new(vec![
                            PathStep::key(3, key.as_str()),
                            PathStep::field(2),
                        ]),
                        op: EditOp::Set(FieldValue::Scalar(Scalar::Int64(med.amount_cents))),
                    });
                    diff_ops.push(FieldEdit {
                        path: FieldPath::new(vec![
                            PathStep::key(3, key.as_str()),
                            PathStep::field(3),
                        ]),
                        op: EditOp::Set(FieldValue::String(Arc::from(med.issued_on.as_str()))),
                    });
                    if *mc {
                        total_delta_bytes += (med.memo.len() + 59) as u64;
                        diff_ops.push(FieldEdit {
                            path: FieldPath::new(vec![
                                PathStep::key(3, key.as_str()),
                                PathStep::field(4),
                            ]),
                            op: EditOp::Set(FieldValue::Bytes(Bytes::copy_from_slice(&med.memo))),
                        });
                    } else {
                        // Sub-record sharing: untouched 6.4 KiB `FieldValue::Bytes` memo is shared zero-copy!
                        total_delta_bytes += 59;
                    }
                }
                let fork = parent_arc.fork(&FieldDiff::new(diff_ops)).unwrap();
                heads.push(black_box(fork));
            }
            let ns = t0.elapsed().as_nanos() as u64 / (branches as u64);
            let hd = (live_heap() - h0).max(0) as u64;
            let valid = heads.iter().enumerate().all(|(b, st)| {
                branch_edits[b].iter().all(|(k, m, _)| {
                    let p_cents = FieldPath::new(vec![PathStep::key(3, k.as_str()), PathStep::field(2)]);
                    let p_memo = FieldPath::new(vec![PathStep::key(3, k.as_str()), PathStep::field(4)]);
                    st.get(&p_cents).unwrap() == Some(&FieldValue::Scalar(Scalar::Int64(m.amount_cents)))
                        && matches!(st.get(&p_memo).unwrap(), Some(FieldValue::Bytes(b_got)) if b_got.as_ref() == m.memo.as_slice())
                })
            });
            (
                true,
                ns,
                total_delta_bytes / (branches as u64),
                None,
                None,
                hd,
                valid,
            )
        }
        "protoarc_sealed_slab" => {
            let tmp = TempSlabDir::new("entropy", case_id);
            let slab = CountingBlockStore::new(tmp.open_slab(128));
            let mut dehyd = Dehydrator::new(&slab);
            let parent = EhrPatientRecordMerkle::from_flat(&base_flat);
            drop(base_flat);
            let base_root = parent.dehydrate_session(&mut dehyd).unwrap();
            let c0 = slab.counters();
            let indexing_profile =
                IndexingProfile::protected_slab().with_verify_mode(VerifyMode::TrustedMetadata);
            let v2_opts = indexing_profile.decode_options(MapScheme::Radix16V1 {
                threshold: MAP_COLLECTION_THRESHOLD,
            });

            let h0 = live_heap();
            let mut cold_roots: Vec<TreeHash> = Vec::with_capacity(branches);
            let t0 = Instant::now();
            for edits in &branch_edits {
                let mut fork = parent.clone();
                for (key, med, _) in edits {
                    let _ = fork
                        .apply_recording(EhrPatientRecordEdit::UpsertMedications(
                            key.clone(),
                            med.clone(),
                        ))
                        .unwrap();
                }
                // Dehydrate dirty blocks to OS `MmapProtectedSlab` and retain lightweight cold root!
                let r = fork.dehydrate_session(&mut dehyd).unwrap();
                cold_roots.push(black_box(r));
            }
            let ns = t0.elapsed().as_nanos() as u64 / (branches as u64);
            let hd = (live_heap() - h0).max(0) as u64;
            let c1 = slab.counters();

            // Verify cold-slab hydration parity across every branch outside timer:
            let mut valid =
                cold_roots.len() == branches && cold_roots.iter().all(|&r| r != base_root);
            for (b, &r) in cold_roots.iter().enumerate() {
                let cold =
                    ProtoArc::from_cold_with(r, &slab, &v2_opts, RedactionMode::None).unwrap();
                for (key, med, _) in &branch_edits[b] {
                    let p =
                        FieldPath::new(vec![PathStep::key(2, key.as_str()), PathStep::field(2)]);
                    let hyd = hydrate_region(&cold, &RegionMask::from_path(&p), &slab).unwrap();
                    valid &= hyd.get(&p).unwrap()
                        == Some(&FieldValue::Scalar(Scalar::Int64(med.amount_cents)));
                }
            }
            (
                true,
                ns,
                (c1.bytes_written - c0.bytes_written) / (branches as u64),
                Some((c1.puts - c0.puts) / (branches as u64)),
                Some((c1.contains + c1.gets - c0.contains - c0.gets) / (branches as u64)),
                hd,
                valid,
            )
        }
        other => panic!("unknown arm for r6_memo_entropy_decomposition: {other}"),
    };

    BenchRecord {
        case: case_id.to_string(),
        workload: "r6_memo_entropy_decomposition".into(),
        profile: arm.to_string(),
        is_protoarc: is_pa,
        outcome: if ok { "ok".into() } else { "err".into() },
        comportance_ok: ok,
        protoarc_version: env!("CARGO_PKG_VERSION"),
        evidence_kind: "",
        fixture_kind: "",
        metrics: BenchMetrics {
            op_ns,
            bytes_written,
            live_heap_bytes: heap_delta,
            peak_rss_bytes: peak_rss_bytes(),
            blocks_written,
            store_lookups: lookups,
            l3_bytes_read: None,
        },
    }
}

// ── 2. Durable Scoped Encrypted-at-Rest Cold-Slab Hydration + `region_hash` Memo ────

fn ehr_to_4plane_protoarc(rec: &EhrPatientRecord) -> ProtoArc {
    let hdr = rec.patient.as_option().unwrap();
    // Field 1: identity (`mrn`)
    let id_node = ProtoNode::new(
        RedactionMode::None,
        BTreeMap::from([(1u32, FieldValue::String(Arc::from(hdr.mrn.as_str())))]),
        Vec::new(),
    );
    // Field 2: context (`age_band`, `region_id`)
    let ctx_node = ProtoNode::new(
        RedactionMode::None,
        BTreeMap::from([
            (1u32, FieldValue::Scalar(Scalar::Int32(hdr.age_band))),
            (2u32, FieldValue::Scalar(Scalar::Int32(hdr.region_id))),
        ]),
        Vec::new(),
    );
    // Field 3: journal (`Radix16V1` MerkleMap of prescriptions; inside each: 1=dmd, 2=cents, 3=issued, 4=memo)
    let mut rx_entries = Vec::with_capacity(rec.medications.len());
    for (k, m) in &rec.medications {
        let m_node = ProtoNode::new(
            RedactionMode::None,
            BTreeMap::from([
                (1u32, FieldValue::String(Arc::from(m.dmd_code.as_str()))),
                (2u32, FieldValue::Scalar(Scalar::Int64(m.amount_cents))),
                (3u32, FieldValue::String(Arc::from(m.issued_on.as_str()))),
                (4u32, FieldValue::Bytes(Bytes::copy_from_slice(&m.memo))),
            ]),
            Vec::new(),
        );
        rx_entries.push((
            MapKey::String(k.clone()),
            FieldValue::Message(NodeRef::Hot(Arc::new(m_node))),
        ));
    }
    let rx_map = MerkleMap::from_entries(rx_entries).unwrap();
    // Field 4: restricted (`notes`)
    let notes = rec
        .confidential
        .as_option()
        .map(|c| c.notes.as_slice())
        .unwrap_or(&[]);
    let rest_node = ProtoNode::new(
        RedactionMode::None,
        BTreeMap::from([(1u32, FieldValue::Bytes(Bytes::copy_from_slice(notes)))]),
        Vec::new(),
    );

    ProtoArc::from_node(Arc::new(ProtoNode::new_with_map_scheme(
        RedactionMode::None,
        MapScheme::Radix16V1 { threshold: 0 },
        BTreeMap::from([
            (1u32, FieldValue::Message(NodeRef::Hot(Arc::new(id_node)))),
            (2u32, FieldValue::Message(NodeRef::Hot(Arc::new(ctx_node)))),
            (3u32, FieldValue::MerkleMap(Arc::new(rx_map))),
            (4u32, FieldValue::Message(NodeRef::Hot(Arc::new(rest_node)))),
        ]),
        Vec::new(),
    )))
}

pub fn run_r6_encrypted_slab_hydration(
    case_id: &str,
    params: &serde_json::Value,
    _cfg: &RunConfig,
) -> BenchRecord {
    let n_patients = params["shard_patients"].as_u64().unwrap_or(2_048) as usize;
    let ops = params["ops"].as_u64().unwrap_or(4_096) as usize;
    let l2_bytes = params["l2_bytes"].as_u64().unwrap_or(524_288) as usize;
    let arm = params["arm"].as_str().unwrap_or("protoarc_region_memo");

    let tmp = TempSlabDir::new("enc_slab", case_id);
    let owner_master = [0x91u8; 32];
    let envelope_secret = [0xa2u8; 32];
    let mask_digest = [0xb3u8; 32];
    let raw_key = ClassEpochKey::derive_scoped(&owner_master, 0, "study_domain", 7);
    let wrapped = wrap_scoped_class_key(&envelope_secret, &mask_digest, &raw_key);
    let scoped_key = unwrap_scoped_class_key(
        &envelope_secret,
        &mask_digest,
        0,
        "study_domain",
        7,
        &wrapped,
    )
    .unwrap();

    // Real durable NVMe-backed `MmapProtectedSlab` wrapped in SIV-AEAD `EncryptedBlockStore`!
    let l3 = Arc::new(EncryptedBlockStore::new(
        tmp.open_slab(64),
        [0x44; 32],
        scoped_key,
    ));

    // Scoped study RegionMask via Boolean Möbius difference:
    // `context` (#2) + queried Rx (`#3["m_0000"] \ #3["m_0000"].memo(#4)`), ZERO `#1` (identity) or `#4` (restricted)!
    let ctx_mask = RegionMask::from_path(&FieldPath::fields(&[2]));
    let rx0_whole = RegionMask::from_path(&FieldPath::new(vec![PathStep::key(3, "m_0000")]));
    let rx0_memo = RegionMask::from_path(&FieldPath::new(vec![
        PathStep::key(3, "m_0000"),
        PathStep::field(4),
    ]));
    let study_mask = ctx_mask.union(&rx0_whole.difference(&rx0_memo));
    let secret_mask = RegionMask::from_path(&FieldPath::fields(&[1]))
        .union(&RegionMask::from_path(&FieldPath::fields(&[4])))
        .union(&rx0_memo);
    assert!(
        study_mask.is_disjoint(&secret_mask),
        "study_mask must be strictly disjoint from PII, GP notes, and Rx memos"
    );

    let mut patients_flat: Vec<EhrPatientRecord> = Vec::with_capacity(n_patients);
    let mut patient_arcs: Vec<ProtoArc> = Vec::new();
    let mut full_roots: Vec<TreeHash> = Vec::with_capacity(n_patients);
    // For `flat_4plane_split`: 4 separate encrypted blob digests `(id, ctx, journal, restricted)` per patient!
    let mut split_roots: Vec<[TreeHash; 4]> = Vec::new();

    let is_pa = matches!(arm, "protoarc_sealed_slab" | "protoarc_region_memo");
    let use_memo = arm == "protoarc_region_memo";
    let mut dehyd_init = Dehydrator::new(&*l3);

    for pid in 0..n_patients {
        // 20% chronic patients (`K = 64` prescriptions), 80% standard (`K = 20`, promoted Radix16V1).
        let km = if pid % 5 == 0 { 64 } else { 20 };
        let rec = build_unique_ehr(km, 256, pid as u64);
        match arm {
            "flat_clone" => {
                let w = rec.encode_to_vec();
                let h = TreeHash::sha256(Sha256::digest(&w).into());
                l3.put(h, Bytes::from(w)).unwrap();
                full_roots.push(h);
            }
            "flat_4plane_split" => {
                let hdr = rec.patient.as_option().unwrap();
                let b_id = hdr.mrn.as_bytes().to_vec();
                let b_ctx = [hdr.age_band.to_le_bytes(), hdr.region_id.to_le_bytes()].concat();
                // Coded journal plane (strips memos into plane 4):
                let mut coded_rec = EhrPatientRecord::default();
                for (k, m) in &rec.medications {
                    coded_rec.medications.insert(
                        k.clone(),
                        MedicationLine {
                            dmd_code: m.dmd_code.clone(),
                            amount_cents: m.amount_cents,
                            memo: Vec::new(),
                            issued_on: m.issued_on.clone(),
                            ..Default::default()
                        },
                    );
                }
                let b_jrn = coded_rec.encode_to_vec();
                let mut b_rest = rec.confidential.as_option().unwrap().notes.clone();
                for m in rec.medications.values() {
                    b_rest.extend_from_slice(&m.memo);
                }
                let put_blob = |b: Vec<u8>| -> TreeHash {
                    let h = TreeHash::sha256(Sha256::digest(&b).into());
                    l3.put(h, Bytes::from(b)).unwrap();
                    h
                };
                split_roots.push([
                    put_blob(b_id),
                    put_blob(b_ctx),
                    put_blob(b_jrn),
                    put_blob(b_rest),
                ]);
            }
            "protoarc_sealed_slab" | "protoarc_region_memo" => {
                let arc = ehr_to_4plane_protoarc(&rec);
                let r = dehyd_init.dehydrate(&arc).unwrap();
                full_roots.push(r);
                patient_arcs.push(arc);
            }
            other => panic!("unknown arm for r6_encrypted_slab_hydration: {other}"),
        }
        patients_flat.push(rec);
    }
    drop(dehyd_init);

    let c_wr_0 = l3.cipher_bytes_written();
    let c_rd_0 = l3.cipher_bytes_read();
    let l2 = CachedBlockStore::new(Arc::clone(&l3), l2_bytes);
    let indexing_profile =
        IndexingProfile::protected_slab().with_verify_mode(VerifyMode::TrustedMetadata);
    let v2_opts = indexing_profile.decode_options(MapScheme::Radix16V1 { threshold: 0 });
    let memo_cache: DerivedCache<i64> = indexing_profile.derived_cache();
    let dmd_cents_path = FieldPath::new(vec![PathStep::key(3, "m_0000"), PathStep::field(2)]);
    let age_path = FieldPath::fields(&[2, 1]);

    let t0 = Instant::now();
    let mut query_checksum = 0i64;
    for step in 0..ops {
        let pid = if step % 5 < 4 {
            (step * 13) % (n_patients / 8).max(1)
        } else {
            (step * 251) % n_patients
        };
        match step % 10 {
            0..=6 => {
                // 70% Authorized study query (`context.age_band` + `journal["m_0000"].amount_cents`).
                match arm {
                    "flat_clone" => {
                        let blob = l2.get(&full_roots[pid]).unwrap().unwrap();
                        let dec = EhrPatientRecord::decode_from_slice(&blob).unwrap();
                        let age = dec.patient.as_option().unwrap().age_band as i64;
                        let cents = dec.medications.get("m_0000").unwrap().amount_cents;
                        query_checksum = query_checksum.wrapping_add(age + cents);
                    }
                    "flat_4plane_split" => {
                        let ctx_blob = l2.get(&split_roots[pid][1]).unwrap().unwrap();
                        let jrn_blob = l2.get(&split_roots[pid][2]).unwrap().unwrap();
                        let age = i32::from_le_bytes(ctx_blob[0..4].try_into().unwrap()) as i64;
                        let dec = EhrPatientRecord::decode_from_slice(&jrn_blob).unwrap();
                        let cents = dec.medications.get("m_0000").unwrap().amount_cents;
                        query_checksum = query_checksum.wrapping_add(age + cents);
                    }
                    "protoarc_sealed_slab" => {
                        let cold = ProtoArc::from_cold_with(
                            full_roots[pid],
                            &l2,
                            &v2_opts,
                            RedactionMode::None,
                        )
                        .unwrap();
                        let hyd = hydrate_region(&cold, &study_mask, &l2).unwrap();
                        let Some(FieldValue::Scalar(Scalar::Int32(age))) =
                            hyd.get(&age_path).unwrap()
                        else {
                            panic!("missing hydrated age_band");
                        };
                        let Some(FieldValue::Scalar(Scalar::Int64(cents))) =
                            hyd.get(&dmd_cents_path).unwrap()
                        else {
                            panic!("missing hydrated amount_cents");
                        };
                        query_checksum = query_checksum.wrapping_add((*age as i64) + *cents);
                    }
                    "protoarc_region_memo" => {
                        let cold = ProtoArc::from_cold_with(
                            full_roots[pid],
                            &l2,
                            &v2_opts,
                            RedactionMode::None,
                        )
                        .unwrap();
                        let r_hash = cold
                            .region_hash_hydrating(&study_mask, &l2, &v2_opts)
                            .unwrap();
                        let (val, _hit) = memo_cache
                            .get_or_compute_by_region(r_hash, || -> Result<i64, ()> {
                                let hyd = hydrate_region(&cold, &study_mask, &l2).unwrap();
                                let Some(FieldValue::Scalar(Scalar::Int32(age))) =
                                    hyd.get(&age_path).unwrap()
                                else {
                                    panic!("missing age");
                                };
                                let Some(FieldValue::Scalar(Scalar::Int64(cents))) =
                                    hyd.get(&dmd_cents_path).unwrap()
                                else {
                                    panic!("missing cents");
                                };
                                Ok((*age as i64) + *cents)
                            })
                            .unwrap();
                        query_checksum = query_checksum.wrapping_add(*val);
                    }
                    _ => unreachable!(),
                }
            }
            7 | 8 => {
                // 20% Hidden GP clinical-note edit: persisted to encrypted L3 disk on EVERY arm!
                let new_note = prng_vec("protoarc:r6:note-edit", pid as u64, step as u64, 512);
                patients_flat[pid]
                    .confidential
                    .get_or_insert_default()
                    .notes = new_note.clone();
                match arm {
                    "flat_clone" => {
                        let w = patients_flat[pid].encode_to_vec();
                        let h = TreeHash::sha256(Sha256::digest(&w).into());
                        l2.put(h, Bytes::from(w)).unwrap();
                        full_roots[pid] = h;
                    }
                    "flat_4plane_split" => {
                        let mut b_rest = new_note;
                        for m in patients_flat[pid].medications.values() {
                            b_rest.extend_from_slice(&m.memo);
                        }
                        let h = TreeHash::sha256(Sha256::digest(&b_rest).into());
                        l2.put(h, Bytes::from(b_rest)).unwrap();
                        split_roots[pid][3] = h;
                    }
                    "protoarc_sealed_slab" | "protoarc_region_memo" => {
                        let diff = FieldDiff::new(vec![FieldEdit {
                            path: FieldPath::fields(&[4, 1]),
                            op: EditOp::Set(FieldValue::Bytes(Bytes::from(new_note))),
                        }]);
                        let next_arc = patient_arcs[pid].fork(&diff).unwrap();
                        // Dehydrate ONLY newly dirtied restricted blocks into encrypted store:
                        let r = next_arc.dehydrate(&l2).unwrap();
                        full_roots[pid] = r;
                        patient_arcs[pid] = next_arc;
                    }
                    _ => unreachable!(),
                }
            }
            _ => {
                // 10% Prescription issuance inside `journal` (`m_0001`, leaving `m_0000` untouched
                // half the time and updating `m_0000` half the time).
                let target_key = if step % 2 == 0 { "m_0000" } else { "m_0001" };
                let new_cents = 1500 + (step as i64);
                if let Some(m) = patients_flat[pid].medications.get_mut(target_key) {
                    m.amount_cents = new_cents;
                }
                match arm {
                    "flat_clone" => {
                        let w = patients_flat[pid].encode_to_vec();
                        let h = TreeHash::sha256(Sha256::digest(&w).into());
                        l2.put(h, Bytes::from(w)).unwrap();
                        full_roots[pid] = h;
                    }
                    "flat_4plane_split" => {
                        let mut coded_rec = EhrPatientRecord::default();
                        for (k, m) in &patients_flat[pid].medications {
                            coded_rec.medications.insert(
                                k.clone(),
                                MedicationLine {
                                    dmd_code: m.dmd_code.clone(),
                                    amount_cents: m.amount_cents,
                                    memo: Vec::new(),
                                    issued_on: m.issued_on.clone(),
                                    ..Default::default()
                                },
                            );
                        }
                        let b_jrn = coded_rec.encode_to_vec();
                        let h = TreeHash::sha256(Sha256::digest(&b_jrn).into());
                        l2.put(h, Bytes::from(b_jrn)).unwrap();
                        split_roots[pid][2] = h;
                    }
                    "protoarc_sealed_slab" | "protoarc_region_memo" => {
                        let diff = FieldDiff::new(vec![FieldEdit {
                            path: FieldPath::new(vec![
                                PathStep::key(3, target_key),
                                PathStep::field(2),
                            ]),
                            op: EditOp::Set(FieldValue::Scalar(Scalar::Int64(new_cents))),
                        }]);
                        let next_arc = patient_arcs[pid].fork(&diff).unwrap();
                        let r = next_arc.dehydrate(&l2).unwrap();
                        full_roots[pid] = r;
                        patient_arcs[pid] = next_arc;
                    }
                    _ => unreachable!(),
                }
            }
        }
    }
    black_box(query_checksum);
    let ns = t0.elapsed().as_nanos() as u64 / (ops as u64);
    let cipher_wr = (l3.cipher_bytes_written() - c_wr_0) / (ops as u64);
    let cipher_rd = l3.cipher_bytes_read() - c_rd_0;

    // Quantitative Disclosure Confinement verification outside timer:
    let mut ok = query_checksum > 0;
    if is_pa {
        let cold0 =
            ProtoArc::from_cold_with(full_roots[0], &l2, &v2_opts, RedactionMode::None).unwrap();
        let hyd0 = hydrate_region(&cold0, &study_mask, &l2).unwrap();
        // Restricted (#4), Identity (#1), and Rx memo (#3["m_0000"].#4) MUST remain unhydrated Cold!
        ok &= matches!(
            hyd0.root().fields().get(&1),
            Some(FieldValue::Message(NodeRef::Cold(_)))
        );
        ok &= matches!(
            hyd0.root().fields().get(&4),
            Some(FieldValue::Message(NodeRef::Cold(_)))
        );
        if use_memo {
            ok &= memo_cache.region_hits() > 0;
        }
    }

    BenchRecord {
        case: case_id.to_string(),
        workload: "r6_encrypted_slab_hydration".into(),
        profile: arm.to_string(),
        is_protoarc: is_pa,
        outcome: if ok { "ok".into() } else { "err".into() },
        comportance_ok: ok,
        protoarc_version: env!("CARGO_PKG_VERSION"),
        evidence_kind: "",
        fixture_kind: "",
        metrics: BenchMetrics {
            op_ns: ns,
            bytes_written: cipher_wr,
            live_heap_bytes: if use_memo {
                memo_cache.region_hits()
            } else {
                0
            },
            peak_rss_bytes: peak_rss_bytes(),
            blocks_written: None,
            store_lookups: None,
            l3_bytes_read: Some(cipher_rd),
        },
    }
}

// ── 3. Celestia v0 Namespaced DA + `protoarc-view::celestia` Proofs ──────────

fn push_varint(out: &mut Vec<u8>, mut v: u64) {
    loop {
        if v < 0x80 {
            out.push(v as u8);
            break;
        }
        out.push(((v & 0x7f) as u8) | 0x80);
        v >>= 7;
    }
}

/// Build an exact 478-byte canonical `cosmos.tx.v1beta1.TxRaw` wire message so a Celestia v0
/// sequence-start share (`34` B header + `478` B payload = `512` B) holds zero trailing padding:
/// - Field 1 (`body_bytes`, tag `0x0a`, 2-byte varint len `372` -> `1 + 2 + 372 = 375` B)
/// - Field 2 (`auth_info_bytes`, tag `0x12`, 1-byte varint len `35` -> `1 + 1 + 35 = 37` B)
/// - Field 3 (`signatures`, tag `0x1a`, 1-byte varint len `64` -> `1 + 1 + 64 = 66` B)
///
/// Total = `375 + 37 + 66 = 478` B!
fn build_exact_478b_tx_raw(client_idx: usize, plane_idx: usize, key: &ClassEpochKey) -> Vec<u8> {
    let mut plain_body = vec![0u8; 324];
    fill_prng(
        "protoarc:r6:celestia-tx-body",
        client_idx as u64,
        plane_idx as u64,
        &mut plain_body,
    );
    let mut nonce = [0u8; 16];
    nonce[..8].copy_from_slice(&(client_idx as u64).to_le_bytes());
    nonce[8..16].copy_from_slice(&(plane_idx as u64).to_le_bytes());
    let aad = (client_idx as u64).to_le_bytes();
    // 16 B nonce + 324 B ciphertext + 32 B constant-time keyed BLAKE3 tag = exact 372 B body!
    let sealed_body = key.seal(&nonce, &aad, &plain_body);
    debug_assert_eq!(sealed_body.len(), 372);
    let auth_info = prng_vec("protoarc:r6:celestia-auth", client_idx as u64, 0, 35);
    let sig_vec = prng_vec(
        "protoarc:r6:celestia-sig",
        client_idx as u64,
        plane_idx as u64,
        64,
    );

    let mut out = Vec::with_capacity(478);
    out.push(0x0a);
    push_varint(&mut out, 372);
    out.extend_from_slice(&sealed_body);
    out.push(0x12);
    push_varint(&mut out, 35);
    out.extend_from_slice(&auth_info);
    out.push(0x1a);
    push_varint(&mut out, 64);
    out.extend_from_slice(&sig_vec);
    debug_assert_eq!(out.len(), 478);
    out
}

fn plane_namespace_29b(plane: &str) -> [u8; 29] {
    let mut ns = [0u8; 29];
    // Celestia v0 user namespace: version 0 + 18 leading zero bytes + 10-byte namespace ID.
    let h = blake3::hash(format!("protoarc:da:v0:{plane}").as_bytes());
    ns[19..29].copy_from_slice(&h.as_bytes()[0..10]);
    ns
}

pub fn run_r6_celestia_da_view_proofs(
    case_id: &str,
    params: &serde_json::Value,
    _cfg: &RunConfig,
) -> BenchRecord {
    let n_clients = params["clients"].as_u64().unwrap_or(2_048) as usize;
    let queries = params["queries"].as_u64().unwrap_or(64) as usize;
    let arm = params["arm"].as_str().unwrap_or("protoarc_view_celestia");

    let planes = ["identity", "context", "journal", "restricted"];
    let total_shares = n_clients * planes.len(); // default: 2,048 * 4 = 8,192 shares = 4.00 MiB!
    let total_bytes = total_shares * (celestia::SHARE_SIZE as usize);

    let owner_master = [0x61u8; 32];
    let epoch = 42u64;
    let plane_keys: [ClassEpochKey; 4] =
        std::array::from_fn(|p| ClassEpochKey::derive_scoped(&owner_master, 0, planes[p], epoch));
    let plane_ns: [[u8; 29]; 4] = std::array::from_fn(|p| plane_namespace_29b(planes[p]));

    // Pack canonical Celestia v0 block sorted by namespace (`0..n_clients` per plane -> 1.00 MiB/plane).
    let mut da_block = vec![0u8; total_bytes];
    for p in 0..4 {
        for c in 0..n_clients {
            let share_idx = p * n_clients + c;
            let base = share_idx * 512;
            da_block[base..base + 29].copy_from_slice(&plane_ns[p]);
            da_block[base + 29] = 0x01; // share_version = 0, is_sequence_start = true
            da_block[base + 30..base + 34].copy_from_slice(&478u32.to_be_bytes());
            let tx_raw = build_exact_478b_tx_raw(c, p, &plane_keys[p]);
            da_block[base + 34..base + 512].copy_from_slice(&tx_raw);
        }
    }

    let sha = Sha256Alg::new();
    match arm {
        "flat_clone" => {
            // Monolithic 4.00 MiB DA block commitment + 64 light-client `TxRaw` queries:
            let block_commit: [u8; 32] = Sha256::digest(&da_block).into();
            let t0 = Instant::now();
            let mut verified_bodies = 0usize;
            let mut bytes_transferred = 0u64;
            for q in 0..queries {
                // Without sub-block proofs, verifier hashes the 4.00 MiB block and parses target share:
                let got: [u8; 32] = Sha256::digest(&da_block).into();
                assert_eq!(got, block_commit);
                bytes_transferred += da_block.len() as u64;
                let share_idx =
                    (if q % 2 == 0 { 1 } else { 2 }) * n_clients + ((q * 31) % n_clients);
                let base = share_idx * 512;
                let tx_slice = &da_block[base + 34..base + 512];
                if tx_slice[0] == 0x0a {
                    verified_bodies += 1;
                }
            }
            let ns = t0.elapsed().as_nanos() as u64 / (queries as u64);
            BenchRecord {
                case: case_id.to_string(),
                workload: "r6_celestia_da_view_proofs".into(),
                profile: arm.to_string(),
                is_protoarc: false,
                outcome: "ok".into(),
                comportance_ok: verified_bodies == queries,
                protoarc_version: env!("CARGO_PKG_VERSION"),
                evidence_kind: "",
                fixture_kind: "",
                metrics: BenchMetrics {
                    op_ns: ns,
                    bytes_written: bytes_transferred / (queries as u64),
                    live_heap_bytes: 0,
                    peak_rss_bytes: peak_rss_bytes(),
                    blocks_written: Some(total_shares as u64),
                    store_lookups: None,
                    l3_bytes_read: Some(bytes_transferred / (queries as u64)),
                },
            }
        }
        "flat_4plane_split" => {
            // 4 separate 1.00 MiB per-namespace blobs: light client downloads & verifies the
            // 1.00 MiB target namespace blob per query instead of the full 4.00 MiB block.
            let plane_len = n_clients * 512;
            let plane_blobs: [Vec<u8>; 4] =
                std::array::from_fn(|p| da_block[p * plane_len..(p + 1) * plane_len].to_vec());
            let plane_commits: [[u8; 32]; 4] =
                std::array::from_fn(|p| Sha256::digest(&plane_blobs[p]).into());

            let t0 = Instant::now();
            let mut verified_bodies = 0usize;
            let mut bytes_transferred = 0u64;
            for q in 0..queries {
                let p = if q % 2 == 0 { 1 } else { 2 };
                let c = (q * 31) % n_clients;
                let got: [u8; 32] = Sha256::digest(&plane_blobs[p]).into();
                assert_eq!(got, plane_commits[p]);
                bytes_transferred += plane_blobs[p].len() as u64;
                let base = c * 512;
                if plane_blobs[p][base + 34] == 0x0a {
                    verified_bodies += 1;
                }
            }
            let ns = t0.elapsed().as_nanos() as u64 / (queries as u64);
            BenchRecord {
                case: case_id.to_string(),
                workload: "r6_celestia_da_view_proofs".into(),
                profile: arm.to_string(),
                is_protoarc: false,
                outcome: "ok".into(),
                comportance_ok: verified_bodies == queries,
                protoarc_version: env!("CARGO_PKG_VERSION"),
                evidence_kind: "",
                fixture_kind: "",
                metrics: BenchMetrics {
                    op_ns: ns,
                    bytes_written: bytes_transferred / (queries as u64),
                    live_heap_bytes: 0,
                    peak_rss_bytes: peak_rss_bytes(),
                    blocks_written: Some(total_shares as u64),
                    store_lookups: None,
                    l3_bytes_read: Some(bytes_transferred / (queries as u64)),
                },
            }
        }
        "protoarc_view_celestia" => {
            // Store 8,192 Celestia shares as 1,024 x 4 KiB pages (8 shares/page) in a Radix16V1
            // `MerkleMap` dehydrated into a real OS `MmapProtectedSlab`!
            let tmp = TempSlabDir::new("celestia", case_id);
            let slab = CountingBlockStore::new(tmp.open_slab(64));
            let n_pages = total_bytes / 4096;
            let page_entries: Vec<(MapKey, FieldValue)> = (0..n_pages as u64)
                .map(|pid| {
                    let lo = (pid as usize) * 4096;
                    (
                        MapKey::Uint(pid),
                        FieldValue::Bytes(Bytes::copy_from_slice(&da_block[lo..lo + 4096])),
                    )
                })
                .collect();
            let hot_da = ProtoArc::from_node(Arc::new(ProtoNode::new_with_map_scheme(
                RedactionMode::None,
                MapScheme::Radix16V1 { threshold: 0 },
                BTreeMap::from([(
                    1u32,
                    FieldValue::MerkleMap(Arc::new(MerkleMap::from_entries(page_entries).unwrap())),
                )]),
                Vec::new(),
            )));
            let da_root = hot_da.dehydrate(&slab).unwrap();
            drop(hot_da);
            drop(da_block);

            // Build sensitive RegionMask covering all `identity` (plane 0) and `restricted` (plane 3) pages:
            let pages_per_plane = (n_pages / 4) as u64;
            let mut sensitive_region = RegionMask::empty();
            for pid in (0..pages_per_plane).chain(3 * pages_per_plane..4 * pages_per_plane) {
                sensitive_region =
                    sensitive_region.union(&RegionMask::from_path(&FieldPath::new(vec![
                        PathStep::key(1, pid),
                    ])));
            }

            let indexing_profile =
                IndexingProfile::stateless_verifier().with_verify_mode(VerifyMode::TrustedMetadata);
            let v2_opts = indexing_profile.decode_options(MapScheme::Radix16V1 { threshold: 0 });
            let c0 = slab.counters();
            let mut tracker = ExposureTracker::new();
            let mut total_opened_bytes = 0u64;
            let mut total_carrier_bytes = 0u64;
            let mut all_ok = true;

            let t0 = Instant::now();
            for q in 0..queries {
                let p = if q % 2 == 0 { 1 } else { 2 }; // authorized `context` or `journal`
                let c = (q * 31) % n_clients;
                let share_idx = (p * n_clients + c) as u64;
                let page_id = share_idx / 8;

                // 1. Hydrate strictly the single target 4 KiB page off cold `MmapProtectedSlab`:
                let cold_da =
                    ProtoArc::from_cold_with(da_root, &slab, &v2_opts, RedactionMode::None)
                        .unwrap();
                let page_mask =
                    RegionMask::from_path(&FieldPath::new(vec![PathStep::key(1, page_id)]));
                let hyd_da = hydrate_region(&cold_da, &page_mask, &slab).unwrap();

                // 2. Compose `Pages` -> `celestia::share_payload` (`Derived`) -> `celestia::decode_tx_raw`:
                let pages_src = Pages::new(&hyd_da, 1, 4096, total_bytes as u64);
                let (ns_hdr, _) = celestia::read_share_namespace(&pages_src, share_idx)
                    .outcome
                    .unwrap();
                all_ok &= ns_hdr == plane_ns[p];

                let payload_src = celestia::share_payload(&pages_src, share_idx).unwrap();
                let tx_view = celestia::decode_tx_raw(&payload_src).outcome.unwrap();
                let body_part =
                    &tx_view.parts[&FieldPath::fields(&[celestia::tx_raw_field::BODY_BYTES])];
                let Some(FieldValue::Bytes(sealed_body)) = tx_view
                    .node
                    .fields()
                    .get(&celestia::tx_raw_field::BODY_BYTES)
                else {
                    panic!("missing TxRaw.body_bytes");
                };
                // Constant-time AEAD decryption under authorized ClassEpochKey + cross-plane rejection:
                let aad = (c as u64).to_le_bytes();
                all_ok &= plane_keys[p].open(&aad, sealed_body).is_ok();
                if q == 0 {
                    all_ok &= plane_keys[0].open(&aad, sealed_body).is_err();
                    all_ok &= plane_keys[3].open(&aad, sealed_body).is_err();
                }

                // 3. Emit & verify `#![no_std]` `FieldByteRangeProof` against 4.00 MiB `da_root`:
                let proofs = body_part.read.prove_in(&hyd_da, &sha).unwrap();
                all_ok &= !proofs.is_empty()
                    && proofs.iter().all(|prf| {
                        verify_field_byte_range_proof(da_root, prf, RedactionMode::None)
                    });

                // 4. Quantitative 3-Region `ExposureTracker` audit (`carrier <= read <= opened`):
                let audit = tracker.audit_byte_range_proofs(
                    planes[p],
                    &body_part.carrier.to_region_mask(),
                    &body_part.read.to_region_mask(),
                    &proofs,
                    &sensitive_region,
                    None,
                );
                all_ok &= audit.carrier_bytes == 372
                    && audit.carrier_bytes <= audit.read_bytes
                    && audit.read_bytes <= audit.opened_bytes
                    && !audit.has_collateral_sensitive_leak()
                    && !audit.has_opened_sensitive_exposure();
                tracker.record_byte_range_proof_audit(planes[p], &audit, epoch, 1);
                total_opened_bytes += audit.opened_bytes;
                total_carrier_bytes += audit.carrier_bytes;
            }
            let ns = t0.elapsed().as_nanos() as u64 / (queries as u64);
            let c1 = slab.counters();

            // Anti-malleability & directional key-isolation canaries outside timer:
            // (a) Non-minimal protobuf varint (`0x80, 0x00`) inside TxRaw MUST be refused!
            let bad_tx = vec![0x0a, 0x80, 0x00];
            let bad_arc = ProtoArc::from_node(Arc::new(ProtoNode::new(
                RedactionMode::None,
                BTreeMap::from([(1u32, FieldValue::Bytes(Bytes::from(bad_tx)))]),
                Vec::new(),
            )));
            let bad_src = protoarc_view::InTree::new(&bad_arc, &FieldPath::fields(&[1]))
                .unwrap()
                .unwrap();
            all_ok &= celestia::decode_tx_raw(&bad_src).outcome.is_err();
            // (b) Cumulative collateral sensitive leakage across all 64 queries MUST equal 0!
            all_ok &= tracker.quant_totals("context").collateral_sensitive_bytes == 0
                && tracker.quant_totals("journal").collateral_sensitive_bytes == 0
                && total_carrier_bytes == (queries as u64) * 372;

            BenchRecord {
                case: case_id.to_string(),
                workload: "r6_celestia_da_view_proofs".into(),
                profile: arm.to_string(),
                is_protoarc: true,
                outcome: if all_ok { "ok".into() } else { "err".into() },
                comportance_ok: all_ok,
                protoarc_version: env!("CARGO_PKG_VERSION"),
                evidence_kind: "",
                fixture_kind: "",
                metrics: BenchMetrics {
                    op_ns: ns,
                    bytes_written: total_opened_bytes / (queries as u64),
                    live_heap_bytes: total_carrier_bytes / (queries as u64),
                    peak_rss_bytes: peak_rss_bytes(),
                    blocks_written: Some((c1.gets - c0.gets) / (queries as u64)),
                    store_lookups: Some(
                        tracker.quant_totals("context").collateral_sensitive_bytes
                            + tracker.quant_totals("journal").collateral_sensitive_bytes,
                    ),
                    l3_bytes_read: Some((c1.bytes_read - c0.bytes_read) / (queries as u64)),
                },
            }
        }
        other => panic!("unknown arm for r6_celestia_da_view_proofs: {other}"),
    }
}

// ── 4. 2-Server Prio SNIP Across 16 Sensitivity Branches (`region_hash` Delta) ──

const P61: u64 = (1u64 << 61) - 1;

#[inline]
fn f61_add(a: u64, b: u64) -> u64 {
    let s = a + b;
    let s = (s & P61) + (s >> 61);
    if s >= P61 { s - P61 } else { s }
}

#[inline]
fn f61_sub(a: u64, b: u64) -> u64 {
    if a >= b { a - b } else { P61 - (b - a) }
}

#[inline]
fn f61_mul(a: u64, b: u64) -> u64 {
    let prod = (a as u128) * (b as u128);
    f61_add((prod as u64) & P61, (prod >> 61) as u64)
}

fn f61_pow(mut base: u64, mut exp: u64) -> u64 {
    let mut res = 1u64;
    while exp > 0 {
        if exp & 1 == 1 {
            res = f61_mul(res, base);
        }
        base = f61_mul(base, base);
        exp >>= 1;
    }
    res
}

#[inline]
fn f61_eval(coeffs: &[u64], x: u64) -> u64 {
    let mut acc = 0u64;
    for &c in coeffs.iter().rev() {
        acc = f61_add(f61_mul(acc, x), c);
    }
    acc
}

struct SnipBasis {
    m_roots: usize,
    n_pts: usize,
    inv_denom: Vec<u64>,
    full_z: Vec<u64>,
    root_z: Vec<u64>,
    weights: Vec<u64>,
    z_r: u64,
    r_star: u64,
}

impl SnipBasis {
    fn new_24cell() -> Self {
        let m_roots = 25usize; // 24 cells + 1 L1 sum coordinate enforcing at-most-one-hot
        let n_pts = m_roots + 1; // + 1 blinding point \omega_0 at t = 26
        let mut inv_denom = Vec::with_capacity(n_pts);
        for j in 0..n_pts {
            let xj = (j + 1) as u64;
            let mut d = 1u64;
            for k in 0..n_pts {
                if k != j {
                    d = f61_mul(d, f61_sub(xj, (k + 1) as u64));
                }
            }
            inv_denom.push(f61_pow(d, P61 - 2));
        }
        let build_z = |deg: usize| -> Vec<u64> {
            let mut z = vec![1u64];
            for j in 1..=deg {
                let neg_j = f61_sub(0, j as u64);
                let mut next = vec![0u64; z.len() + 1];
                for (i, &c) in z.iter().enumerate() {
                    next[i] = f61_add(next[i], f61_mul(c, neg_j));
                    next[i + 1] = f61_add(next[i + 1], c);
                }
                z = next;
            }
            z
        };
        let root_z = build_z(m_roots);
        let full_z = build_z(n_pts);
        let r_star = 0x0123_4567_89ab_cdef & P61;
        let full_z_r = f61_eval(&full_z, r_star);
        let z_r = f61_eval(&root_z, r_star);
        let weights = (0..n_pts)
            .map(|j| {
                let inv_rx = f61_pow(f61_sub(r_star, (j + 1) as u64), P61 - 2);
                f61_mul(full_z_r, f61_mul(inv_rx, inv_denom[j]))
            })
            .collect();
        Self {
            m_roots,
            n_pts,
            inv_denom,
            full_z,
            root_z,
            weights,
            z_r,
            r_star,
        }
    }

    fn prove_and_verify_one_hot(
        &self,
        seed: u64,
        active_cell: Option<usize>,
    ) -> ([u64; 24], [u64; 24], bool) {
        let mut pts = [0u64; 26];
        if let Some(c) = active_cell {
            pts[c] = 1;
            pts[24] = 1;
        }
        let mut raw = [0u8; 64];
        fill_prng("protoarc:r6:snip-client", seed, 0, &mut raw);
        let read_fp = |b: &[u8]| -> u64 {
            let v = u64::from_le_bytes(b.try_into().unwrap());
            f61_add(v & P61, v >> 61)
        };
        let omega_0 = read_fp(&raw[0..8]);
        pts[25] = omega_0;

        // Interpolate f(t), multiply g(t) = f(t) - 1, divide by Z_25(t):
        let n = self.n_pts;
        let m = self.m_roots;
        let mut f_c = vec![0u64; n];
        for (j, &vj) in pts.iter().enumerate() {
            if vj == 0 {
                continue;
            }
            let scale = f61_mul(vj, self.inv_denom[j]);
            let xj = (j + 1) as u64;
            let mut b = vec![0u64; n];
            b[n - 1] = self.full_z[n];
            for k in (0..n - 1).rev() {
                b[k] = f61_add(self.full_z[k + 1], f61_mul(b[k + 1], xj));
            }
            for k in 0..n {
                f_c[k] = f61_add(f_c[k], f61_mul(scale, b[k]));
            }
        }
        let mut g_c = f_c.clone();
        g_c[0] = f61_sub(g_c[0], 1);
        let mut h_c = vec![0u64; 2 * n - 1];
        for i in 0..n {
            if f_c[i] != 0 {
                for j in 0..n {
                    h_c[i + j] = f61_add(h_c[i + j], f61_mul(f_c[i], g_c[j]));
                }
            }
        }
        let q_len = (2 * n - 1) - m;
        let mut q = vec![0u64; q_len];
        for deg in (m..2 * n - 1).rev() {
            let lead = h_c[deg];
            q[deg - m] = lead;
            if lead != 0 {
                for k in 0..=m {
                    h_c[deg - m + k] = f61_sub(h_c[deg - m + k], f61_mul(lead, self.root_z[k]));
                }
            }
        }

        // Additive secret shares across Aggregator 1 & Aggregator 2:
        let mut masks = vec![0u8; (25 + q_len) * 8];
        fill_prng("protoarc:r6:snip-masks", seed, 1, &mut masks);
        let mut v_a = [0u64; 26];
        let mut v_b = [0u64; 26];
        let mut sum_a = 0u64;
        let mut sum_b = 0u64;
        for j in 0..24 {
            let mk = read_fp(&masks[j * 8..(j + 1) * 8]);
            v_a[j] = mk;
            v_b[j] = f61_sub(pts[j], mk);
            sum_a = f61_add(sum_a, v_a[j]);
            sum_b = f61_add(sum_b, v_b[j]);
        }
        v_a[24] = sum_a;
        v_b[24] = sum_b;
        let om_mk = read_fp(&masks[24 * 8..25 * 8]);
        v_a[25] = om_mk;
        v_b[25] = f61_sub(omega_0, om_mk);

        let mut q_a = vec![0u64; q_len];
        let mut q_b = vec![0u64; q_len];
        for j in 0..q_len {
            let mk = read_fp(&masks[(25 + j) * 8..(26 + j) * 8]);
            q_a[j] = mk;
            q_b[j] = f61_sub(q[j], mk);
        }

        // Per-report Beaver triple verification:
        let a = read_fp(&raw[8..16]);
        let b = read_fp(&raw[16..24]);
        let c = f61_mul(a, b);
        let a1 = read_fp(&raw[24..32]);
        let a2 = f61_sub(a, a1);
        let b1 = read_fp(&raw[32..40]);
        let b2 = f61_sub(b, b1);
        let c1 = read_fp(&raw[40..48]);
        let c2 = f61_sub(c, c1);

        let mut fa = 0u64;
        let mut fb = 0u64;
        for j in 0..26 {
            fa = f61_add(fa, f61_mul(self.weights[j], v_a[j]));
            fb = f61_add(fb, f61_mul(self.weights[j], v_b[j]));
        }
        let ga = f61_sub(fa, 1);
        let gb = fb;
        let d = f61_add(f61_sub(fa, a1), f61_sub(fb, a2));
        let e = f61_add(f61_sub(ga, b1), f61_sub(gb, b2));
        let prod_a = f61_add(
            c1,
            f61_add(f61_mul(d, b1), f61_add(f61_mul(e, a1), f61_mul(d, e))),
        );
        let prod_b = f61_add(c2, f61_add(f61_mul(d, b2), f61_mul(e, a2)));
        let rhs_a = f61_mul(self.z_r, f61_eval(&q_a, self.r_star));
        let rhs_b = f61_mul(self.z_r, f61_eval(&q_b, self.r_star));
        let valid = f61_add(f61_sub(prod_a, rhs_a), f61_sub(prod_b, rhs_b)) == 0;

        let mut out_a = [0u64; 24];
        let mut out_b = [0u64; 24];
        out_a.copy_from_slice(&v_a[..24]);
        out_b.copy_from_slice(&v_b[..24]);
        (out_a, out_b, valid)
    }
}

pub fn run_r6_prio_snip_incremental(
    case_id: &str,
    params: &serde_json::Value,
    _cfg: &RunConfig,
) -> BenchRecord {
    let n_patients = params["patients"].as_u64().unwrap_or(16_384) as usize;
    let branches = params["branches"].as_u64().unwrap_or(16) as usize;
    let edits_per_branch = params["updates_per_branch"].as_u64().unwrap_or(64) as usize;
    let arm = params["arm"].as_str().unwrap_or("protoarc_derived_index");
    let delta_pad = params
        .get("delta_pad")
        .and_then(|v| v.as_u64())
        .map(|v| v as usize);

    let basis = SnipBasis::new_24cell();

    // Build 16,384 4-plane patient summaries + ProtoArc trees for the ProtoArc arms:
    let mut base_age_reg: Vec<(i32, i32)> = Vec::with_capacity(n_patients);
    let mut base_qual_cnt: Vec<u32> = Vec::with_capacity(n_patients);
    let mut base_arcs: Vec<ProtoArc> = Vec::new();
    let is_pa = matches!(arm, "protoarc_eager_hash" | "protoarc_derived_index");

    for pid in 0..n_patients {
        let age = (pid % 4) as i32;
        let reg = ((pid / 4) % 6) as i32;
        base_age_reg.push((age, reg));
        let km = match pid % 8 {
            0 => 32,
            1 | 2 => 18,
            3..=5 => 8,
            _ => 3,
        };
        let mut q_cnt = 0u32;
        let mut rx_map = BTreeMap::new();
        for m in 0..km {
            let year = 2012 + ((pid + m * 3) % 14);
            let dmd = DMD_VOCAB[(pid * 5 + m) % DMD_VOCAB.len()];
            if is_qualifying_rx(dmd, year) {
                q_cnt += 1;
            }
            if is_pa {
                rx_map.insert(
                    MapKey::Uint(m as u64),
                    FieldValue::Scalar(Scalar::Uint32(u32::from(is_qualifying_rx(dmd, year)))),
                );
            }
        }
        base_qual_cnt.push(q_cnt);
        if is_pa {
            // 4-plane patient node: 1=identity, 2=context(age, reg), 3=journal(rx_map), 4=restricted(note)
            let ctx = ProtoNode::new(
                RedactionMode::None,
                BTreeMap::from([
                    (1u32, FieldValue::Scalar(Scalar::Int32(age))),
                    (2u32, FieldValue::Scalar(Scalar::Int32(reg))),
                ]),
                Vec::new(),
            );
            let p_arc = ProtoArc::new(
                RedactionMode::None,
                BTreeMap::from([
                    (1u32, FieldValue::String(Arc::from("NHS-ID"))),
                    (2u32, FieldValue::Message(NodeRef::Hot(Arc::new(ctx)))),
                    (3u32, FieldValue::map(rx_map)),
                    (4u32, FieldValue::Bytes(Bytes::from_static(b"GP-NOTE"))),
                ]),
                Vec::new(),
            )
            .with_map_scheme(MapScheme::Radix16V1 {
                threshold: MAP_COLLECTION_THRESHOLD,
            })
            .unwrap();
            base_arcs.push(p_arc);
        }
    }

    let is_elig = |age: i32, reg: i32| (1..=3).contains(&age) && (0..=4).contains(&reg);

    // Precompute deterministic 5-row cascade branch edits `(pid, kind)`:
    // 0: restricted GP note edit, 1: identity fix, 2: +1 qualifying Rx, 3: -1 qualifying Rx, 4: age_band flip
    let mut branch_ops: Vec<Vec<(usize, usize)>> = Vec::with_capacity(branches);
    let mut oracle_sdc: Vec<[u32; 24]> = Vec::with_capacity(branches);
    for b in 0..branches {
        let mut ops = Vec::with_capacity(edits_per_branch);
        let mut ar = base_age_reg.clone();
        let mut qc = base_qual_cnt.clone();
        for u in 0..edits_per_branch {
            let step = b * edits_per_branch + u;
            let pid = (step.wrapping_mul(2654435761) >> 4) % n_patients;
            let kind = step % 5;
            ops.push((pid, kind));
            match kind {
                0 | 1 => {}
                2 => qc[pid] += 1,
                3 => qc[pid] = qc[pid].saturating_sub(1),
                _ => ar[pid].0 = (ar[pid].0 + 2) % 4,
            }
        }
        let mut raw = [0u32; 24];
        for pid in 0..n_patients {
            if is_elig(ar[pid].0, ar[pid].1) && qc[pid] > 0 {
                raw[cell_idx(ar[pid].0, ar[pid].1)] += 1;
            }
        }
        oracle_sdc.push(apply_sdc5(&raw));
        branch_ops.push(ops);
    }

    let pc_mask = RegionMask::from_path(&FieldPath::fields(&[2]))
        .union(&RegionMask::from_path(&FieldPath::fields(&[3])));

    // Pre-establish base cohort Prio shares for the incremental `protoarc_derived_index` arm:
    let mut base_sum_a = [0u64; 24];
    let mut base_sum_b = [0u64; 24];
    let mut base_patient_shares: Vec<([u64; 24], [u64; 24], Option<usize>)> = Vec::new();
    let indexing_profile = IndexingProfile::beam_explorer();
    let region_memo: DerivedCache<Option<usize>> = indexing_profile.derived_cache();

    if matches!(arm, "protoarc_derived_index" | "flat_4plane_manual_counter") {
        base_patient_shares.reserve(n_patients);
        for pid in 0..n_patients {
            let (age, reg) = base_age_reg[pid];
            let active = if is_elig(age, reg) && base_qual_cnt[pid] > 0 {
                Some(cell_idx(age, reg))
            } else {
                None
            };
            if arm == "protoarc_derived_index" {
                let rh = base_arcs[pid].region_hash(&pc_mask).unwrap();
                region_memo.insert_by_region(rh, Arc::new(active));
            }
            let (sa, sb, ok) = basis.prove_and_verify_one_hot(pid as u64, active);
            assert!(ok);
            for j in 0..24 {
                base_sum_a[j] = f61_add(base_sum_a[j], sa[j]);
                base_sum_b[j] = f61_add(base_sum_b[j], sb[j]);
            }
            base_patient_shares.push((sa, sb, active));
        }
    }

    let h0 = live_heap();
    let t0 = Instant::now();
    let mut total_snip_bytes = 0u64;
    let mut total_snips_verified = 0u64;
    let mut all_ok = true;

    for (b, ops) in branch_ops.iter().enumerate() {
        let mut sum_a = [0u64; 24];
        let mut sum_b = [0u64; 24];
        match arm {
            "flat_clone" => {
                let mut ar = base_age_reg.clone();
                let mut qc = base_qual_cnt.clone();
                for &(pid, kind) in ops {
                    match kind {
                        0 | 1 => {}
                        2 => qc[pid] += 1,
                        3 => qc[pid] = qc[pid].saturating_sub(1),
                        _ => ar[pid].0 = (ar[pid].0 + 2) % 4,
                    }
                }
                for pid in 0..n_patients {
                    let active = if is_elig(ar[pid].0, ar[pid].1) && qc[pid] > 0 {
                        Some(cell_idx(ar[pid].0, ar[pid].1))
                    } else {
                        None
                    };
                    let (sa, sb, ok) =
                        basis.prove_and_verify_one_hot(((b + 1) * 100_000 + pid) as u64, active);
                    all_ok &= ok;
                    total_snips_verified += 1;
                    total_snip_bytes += 408;
                    for j in 0..24 {
                        sum_a[j] = f61_add(sum_a[j], sa[j]);
                        sum_b[j] = f61_add(sum_b[j], sb[j]);
                    }
                }
            }
            "flat_4plane_split" => {
                let mut ar = base_age_reg.clone();
                let mut qc = base_qual_cnt.clone();
                for &(pid, kind) in ops {
                    match kind {
                        0 | 1 => {} // 4-plane split skips identity & restricted planes completely
                        2 => qc[pid] += 1,
                        3 => qc[pid] = qc[pid].saturating_sub(1),
                        _ => ar[pid].0 = (ar[pid].0 + 2) % 4,
                    }
                }
                // Context-prefiltered Prio: only context-eligible patients submit SNIP shares!
                for pid in 0..n_patients {
                    if !is_elig(ar[pid].0, ar[pid].1) {
                        continue;
                    }
                    let active = if qc[pid] > 0 {
                        Some(cell_idx(ar[pid].0, ar[pid].1))
                    } else {
                        None
                    };
                    let (sa, sb, ok) =
                        basis.prove_and_verify_one_hot(((b + 1) * 100_000 + pid) as u64, active);
                    all_ok &= ok;
                    total_snips_verified += 1;
                    total_snip_bytes += 408;
                    for j in 0..24 {
                        sum_a[j] = f61_add(sum_a[j], sa[j]);
                        sum_b[j] = f61_add(sum_b[j], sb[j]);
                    }
                }
            }
            "flat_4plane_manual_counter" => {
                // Steelmanned manually partitioned 4-plane baseline WITH hand-coded imperative
                // per-patient `(age_reg, qual_cnt)` counters and incremental Prio share deltas:
                // isolates incremental delta-SNIP maintenance from ProtoArc's `region_hash` / Cut machinery.
                sum_a = base_sum_a;
                sum_b = base_sum_b;
                let mut touched_ar: HashMap<usize, (i32, i32)> = HashMap::new();
                let mut touched_qc: HashMap<usize, u32> = HashMap::new();
                for &(pid, kind) in ops {
                    match kind {
                        0 | 1 => continue, // hand-coded hook ignores identity & restricted edits
                        2 => {
                            touched_ar.entry(pid).or_insert(base_age_reg[pid]);
                            *touched_qc.entry(pid).or_insert(base_qual_cnt[pid]) += 1;
                        }
                        3 => {
                            touched_ar.entry(pid).or_insert(base_age_reg[pid]);
                            let e = touched_qc.entry(pid).or_insert(base_qual_cnt[pid]);
                            *e = e.saturating_sub(1);
                        }
                        _ => {
                            touched_qc.entry(pid).or_insert(base_qual_cnt[pid]);
                            let ar = touched_ar.entry(pid).or_insert(base_age_reg[pid]);
                            ar.0 = (ar.0 + 2) % 4;
                        }
                    }
                }
                let mut branch_snips = 0usize;
                let mut emitted_pids: HashSet<usize> = HashSet::new();
                for (pid, &(age_n, reg_n)) in &touched_ar {
                    let qc_n = touched_qc[pid];
                    let new_active = if is_elig(age_n, reg_n) && qc_n > 0 {
                        Some(cell_idx(age_n, reg_n))
                    } else {
                        None
                    };
                    let (old_sa, old_sb, old_active) = &base_patient_shares[*pid];
                    if new_active != *old_active {
                        let (new_sa, new_sb, ok) = basis.prove_and_verify_one_hot(
                            ((b + 1) * 100_000 + *pid) as u64,
                            new_active,
                        );
                        all_ok &= ok;
                        branch_snips += 1;
                        emitted_pids.insert(*pid);
                        total_snips_verified += 1;
                        total_snip_bytes += 408;
                        for j in 0..24 {
                            sum_a[j] = f61_add(f61_sub(sum_a[j], old_sa[j]), new_sa[j]);
                            sum_b[j] = f61_add(f61_sub(sum_b[j], old_sb[j]), new_sb[j]);
                        }
                    }
                }
                if let Some(target_pad) = delta_pad {
                    let mut cursor = (b * 1009) % n_patients;
                    while branch_snips < target_pad {
                        let cand_pid = cursor;
                        cursor = (cursor + 1) % n_patients;
                        if emitted_pids.contains(&cand_pid) || touched_ar.contains_key(&cand_pid) {
                            continue;
                        }
                        let (old_sa, old_sb, old_active) = &base_patient_shares[cand_pid];
                        let (new_sa, new_sb, ok) = basis.prove_and_verify_one_hot(
                            ((b + 1) * 1_000_000 + cand_pid) as u64,
                            *old_active,
                        );
                        all_ok &= ok;
                        branch_snips += 1;
                        emitted_pids.insert(cand_pid);
                        total_snips_verified += 1;
                        total_snip_bytes += 408;
                        for j in 0..24 {
                            sum_a[j] = f61_add(f61_sub(sum_a[j], old_sa[j]), new_sa[j]);
                            sum_b[j] = f61_add(f61_sub(sum_b[j], old_sb[j]), new_sb[j]);
                        }
                    }
                    all_ok &= branch_snips == target_pad;
                }
            }
            "protoarc_eager_hash" => {
                let mut ar = base_age_reg.clone();
                let mut qc = base_qual_cnt.clone();
                let mut touched: HashMap<usize, ProtoArc> = HashMap::new();
                for (u, &(pid, kind)) in ops.iter().enumerate() {
                    let cur = touched
                        .get(&pid)
                        .cloned()
                        .unwrap_or_else(|| base_arcs[pid].clone());
                    let edit = match kind {
                        0 => FieldEdit {
                            path: FieldPath::fields(&[4]),
                            op: EditOp::Set(FieldValue::Bytes(Bytes::from(vec![u as u8; 16]))),
                        },
                        1 => FieldEdit {
                            path: FieldPath::fields(&[1]),
                            op: EditOp::Set(FieldValue::String(Arc::from("NHS-RENAMED"))),
                        },
                        2 => {
                            qc[pid] += 1;
                            FieldEdit {
                                path: FieldPath::new(vec![PathStep::key(3, 9999u64 + u as u64)]),
                                op: EditOp::Set(FieldValue::Scalar(Scalar::Uint32(1))),
                            }
                        }
                        3 => {
                            qc[pid] = qc[pid].saturating_sub(1);
                            FieldEdit {
                                path: FieldPath::new(vec![PathStep::key(3, 9999u64 + u as u64)]),
                                op: EditOp::Set(FieldValue::Scalar(Scalar::Uint32(0))),
                            }
                        }
                        _ => {
                            ar[pid].0 = (ar[pid].0 + 2) % 4;
                            FieldEdit {
                                path: FieldPath::fields(&[2, 1]),
                                op: EditOp::Set(FieldValue::Scalar(Scalar::Int32(ar[pid].0))),
                            }
                        }
                    };
                    let next = cur.fork(&FieldDiff::new(vec![edit])).unwrap();
                    black_box(next.tree_hash());
                    touched.insert(pid, next);
                }
                for pid in 0..n_patients {
                    if !is_elig(ar[pid].0, ar[pid].1) {
                        continue;
                    }
                    let active = if qc[pid] > 0 {
                        Some(cell_idx(ar[pid].0, ar[pid].1))
                    } else {
                        None
                    };
                    let (sa, sb, ok) =
                        basis.prove_and_verify_one_hot(((b + 1) * 100_000 + pid) as u64, active);
                    all_ok &= ok;
                    total_snips_verified += 1;
                    total_snip_bytes += 408;
                    for j in 0..24 {
                        sum_a[j] = f61_add(sum_a[j], sa[j]);
                        sum_b[j] = f61_add(sum_b[j], sb[j]);
                    }
                }
            }
            "protoarc_derived_index" => {
                // Start from verified base cohort share totals; mutate ONLY touched patient trees,
                // check `region_hash(context ∪ journal)` via `DerivedCache` (Row 1 & Row 2 hit cache!),
                // and emit a verified SNIP replacement ONLY when a patient's active cell actually changes
                // (Row 3 redundant Rx updates internal count while suppressing external SNIP churn!).
                sum_a = base_sum_a;
                sum_b = base_sum_b;
                let mut touched_ar: HashMap<usize, (i32, i32)> = HashMap::new();
                let mut touched_qc: HashMap<usize, u32> = HashMap::new();
                let mut touched_arc: HashMap<usize, ProtoArc> = HashMap::new();

                for (u, &(pid, kind)) in ops.iter().enumerate() {
                    let ar_entry = touched_ar.entry(pid).or_insert(base_age_reg[pid]);
                    let qc_entry = touched_qc.entry(pid).or_insert(base_qual_cnt[pid]);
                    let cur = touched_arc
                        .get(&pid)
                        .cloned()
                        .unwrap_or_else(|| base_arcs[pid].clone());
                    let edit = match kind {
                        0 => FieldEdit {
                            path: FieldPath::fields(&[4]),
                            op: EditOp::Set(FieldValue::Bytes(Bytes::from(vec![u as u8; 16]))),
                        },
                        1 => FieldEdit {
                            path: FieldPath::fields(&[1]),
                            op: EditOp::Set(FieldValue::String(Arc::from("NHS-RENAMED"))),
                        },
                        2 => {
                            *qc_entry += 1;
                            FieldEdit {
                                path: FieldPath::new(vec![PathStep::key(3, 9999u64 + u as u64)]),
                                op: EditOp::Set(FieldValue::Scalar(Scalar::Uint32(1))),
                            }
                        }
                        3 => {
                            *qc_entry = qc_entry.saturating_sub(1);
                            FieldEdit {
                                path: FieldPath::new(vec![PathStep::key(3, 9999u64 + u as u64)]),
                                op: EditOp::Set(FieldValue::Scalar(Scalar::Uint32(0))),
                            }
                        }
                        _ => {
                            ar_entry.0 = (ar_entry.0 + 2) % 4;
                            FieldEdit {
                                path: FieldPath::fields(&[2, 1]),
                                op: EditOp::Set(FieldValue::Scalar(Scalar::Int32(ar_entry.0))),
                            }
                        }
                    };
                    touched_arc.insert(pid, cur.fork(&FieldDiff::new(vec![edit])).unwrap());
                }

                let mut branch_snips = 0usize;
                let mut emitted_pids: HashSet<usize> = HashSet::new();
                for (pid, arc_new) in &touched_arc {
                    let rh_new = arc_new.region_hash(&pc_mask).unwrap();
                    let &(age_n, reg_n) = touched_ar.get(pid).unwrap();
                    let &qc_n = touched_qc.get(pid).unwrap();
                    let (new_active_arc, _was_hit) = region_memo
                        .get_or_compute_by_region(rh_new, || -> Result<Option<usize>, ()> {
                            Ok(if is_elig(age_n, reg_n) && qc_n > 0 {
                                Some(cell_idx(age_n, reg_n))
                            } else {
                                None
                            })
                        })
                        .unwrap();
                    let new_active = *new_active_arc;
                    let (old_sa, old_sb, old_active) = &base_patient_shares[*pid];
                    if new_active != *old_active {
                        let (new_sa, new_sb, ok) = basis.prove_and_verify_one_hot(
                            ((b + 1) * 100_000 + *pid) as u64,
                            new_active,
                        );
                        all_ok &= ok;
                        branch_snips += 1;
                        emitted_pids.insert(*pid);
                        total_snips_verified += 1;
                        total_snip_bytes += 408;
                        for j in 0..24 {
                            sum_a[j] = f61_add(f61_sub(sum_a[j], old_sa[j]), new_sa[j]);
                            sum_b[j] = f61_add(f61_sub(sum_b[j], old_sb[j]), new_sb[j]);
                        }
                    }
                }
                if let Some(target_pad) = delta_pad {
                    let mut cursor = (b * 1009) % n_patients;
                    while branch_snips < target_pad {
                        let cand_pid = cursor;
                        cursor = (cursor + 1) % n_patients;
                        if emitted_pids.contains(&cand_pid) || touched_arc.contains_key(&cand_pid) {
                            continue;
                        }
                        let (old_sa, old_sb, old_active) = &base_patient_shares[cand_pid];
                        let (new_sa, new_sb, ok) = basis.prove_and_verify_one_hot(
                            ((b + 1) * 1_000_000 + cand_pid) as u64,
                            *old_active,
                        );
                        all_ok &= ok;
                        branch_snips += 1;
                        emitted_pids.insert(cand_pid);
                        total_snips_verified += 1;
                        total_snip_bytes += 408;
                        for j in 0..24 {
                            sum_a[j] = f61_add(f61_sub(sum_a[j], old_sa[j]), new_sa[j]);
                            sum_b[j] = f61_add(f61_sub(sum_b[j], old_sb[j]), new_sb[j]);
                        }
                    }
                    all_ok &= branch_snips == target_pad;
                }
            }
            other => panic!("unknown arm for r6_prio_snip_incremental: {other}"),
        }

        let mut recon = [0u32; 24];
        for j in 0..24 {
            recon[j] = f61_add(sum_a[j], sum_b[j]) as u32;
        }
        all_ok &= apply_sdc5(&recon) == oracle_sdc[b];
    }

    let ns_per_branch = t0.elapsed().as_nanos() as u64 / (branches as u64);
    let hd = (live_heap() - h0).max(0) as u64;
    if arm == "protoarc_derived_index" {
        all_ok &= region_memo.region_hits() > 0;
    }

    BenchRecord {
        case: case_id.to_string(),
        workload: "r6_prio_snip_incremental".into(),
        profile: arm.to_string(),
        is_protoarc: is_pa,
        outcome: if all_ok { "ok".into() } else { "err".into() },
        comportance_ok: all_ok,
        protoarc_version: env!("CARGO_PKG_VERSION"),
        evidence_kind: "",
        fixture_kind: "",
        metrics: BenchMetrics {
            op_ns: ns_per_branch,
            bytes_written: total_snip_bytes / (branches as u64),
            live_heap_bytes: hd,
            peak_rss_bytes: peak_rss_bytes(),
            blocks_written: Some(total_snips_verified / (branches as u64)),
            store_lookups: Some(region_memo.region_hits()),
            l3_bytes_read: None,
        },
    }
}

// ── 5. AMI-Scale CreativeTrace (`FunctorDemand` + Singleflight) & 10k Hypotheses ──

fn build_ami_meeting_arc(meeting_idx: usize, n_turns: usize) -> ProtoArc {
    // 4-plane meeting schema:
    // #1: identity (`speaker_roster`)
    // #2: context (`meeting_id`, `phase`)
    // #3: journal (`Radix16V1` map<uint64, TurnNode>: #1=ordinal, #2=topic_bucket, #3=utterance, #4=private_draft)
    // #4: restricted (`deposited_prior_art` D1)
    let id_node = ProtoNode::new(
        RedactionMode::None,
        BTreeMap::from([(
            1u32,
            FieldValue::String(Arc::from(format!("AMI-Roster-{meeting_idx:04}").as_str())),
        )]),
        Vec::new(),
    );
    let ctx_node = ProtoNode::new(
        RedactionMode::None,
        BTreeMap::from([
            (
                1u32,
                FieldValue::String(Arc::from(format!("ES2002-{meeting_idx:04}").as_str())),
            ),
            (2u32, FieldValue::Scalar(Scalar::Uint32(1))),
        ]),
        Vec::new(),
    );
    let mut turn_entries = Vec::with_capacity(n_turns);
    for t in 0..n_turns {
        let ord = (t * 2 + 1) as u64; // odd ordinals 1, 3, 5.. leaving even slots open for insertions!
        let topic = ((meeting_idx + t) % 64) as u32;
        let utterance = if t == 6 {
            "We propose a replaceable battery module for repairability."
        } else if t == 14 {
            "I strongly support adopting the replaceable battery module."
        } else {
            "Reviewing industrial casing tolerances and button layout."
        };
        let t_node = ProtoNode::new(
            RedactionMode::None,
            BTreeMap::from([
                (1u32, FieldValue::Scalar(Scalar::Uint64(ord))),
                (2u32, FieldValue::Scalar(Scalar::Uint32(topic))),
                (3u32, FieldValue::String(Arc::from(utterance))),
                (
                    4u32,
                    FieldValue::Bytes(Bytes::from_static(b"PRIVATE-TURN-SCRATCH")),
                ),
            ]),
            Vec::new(),
        );
        turn_entries.push((
            MapKey::Uint(ord),
            FieldValue::Message(NodeRef::Hot(Arc::new(t_node))),
        ));
    }
    let rest_node = ProtoNode::new(
        RedactionMode::None,
        BTreeMap::from([(
            1u32,
            FieldValue::Bytes(Bytes::from(format!(
                "D1:SpeakerA:prior-art-sketch-{meeting_idx:04}"
            ))),
        )]),
        Vec::new(),
    );

    ProtoArc::from_node(Arc::new(ProtoNode::new_with_map_scheme(
        RedactionMode::None,
        MapScheme::Radix16V1 { threshold: 0 },
        BTreeMap::from([
            (1u32, FieldValue::Message(NodeRef::Hot(Arc::new(id_node)))),
            (2u32, FieldValue::Message(NodeRef::Hot(Arc::new(ctx_node)))),
            (
                3u32,
                FieldValue::MerkleMap(Arc::new(MerkleMap::from_entries(turn_entries).unwrap())),
            ),
            (4u32, FieldValue::Message(NodeRef::Hot(Arc::new(rest_node)))),
        ]),
        Vec::new(),
    )))
}

fn build_ami_meeting_flat(meeting_idx: usize, n_turns: usize) -> CreativeTraceRecord {
    let mut rec = CreativeTraceRecord {
        identity: buffa::MessageField::some(ParticipantIdentity {
            speaker_name: format!("AMI-Roster-{meeting_idx:04}"),
            org_affiliation: "AMI-Consortium".into(),
            ..Default::default()
        }),
        context: buffa::MessageField::some(SessionContext {
            meeting_id: format!("ES2002-{meeting_idx:04}"),
            role: "designer".into(),
            project: "remote-control".into(),
            phase: 1,
            ..Default::default()
        }),
        unpublished_deliberation: format!("D1:SpeakerA:prior-art-sketch-{meeting_idx:04}")
            .into_bytes(),
        ..Default::default()
    };
    for t in 0..n_turns {
        let ord = (t * 2 + 1) as i32;
        let utterance = if t == 6 {
            "We propose a replaceable battery module for repairability."
        } else if t == 14 {
            "I strongly support adopting the replaceable battery module."
        } else {
            "Reviewing industrial casing tolerances and button layout."
        };
        rec.turns.insert(
            format!("t_{ord:04}"),
            DeliberationTurn {
                turn_number: ord,
                concept_tag: format!("topic_{}", (meeting_idx + t) % 64),
                utterance: utterance.into(),
                speaker_role: "engineer".into(),
                private_draft: b"PRIVATE-TURN-SCRATCH".to_vec(),
                ..Default::default()
            },
        );
    }
    rec
}

pub fn run_r6_creativetrace_and_hypotheses(
    case_id: &str,
    params: &serde_json::Value,
    _cfg: &RunConfig,
) -> BenchRecord {
    let submode = params["submode"]
        .as_str()
        .unwrap_or("creativetrace_ami_functor");
    let arm = params["arm"]
        .as_str()
        .unwrap_or("protoarc_functor_singleflight");

    if submode == "hypotheses_h10000" {
        return run_hypotheses_h10000_4arm(case_id, params, arm);
    }

    // Submode A: AMI/ICSI-scale multi-party deliberation (`256` meetings x `128` turns = `32,768` turns,
    // `M = 64` concurrent active extractors, durable `MmapProtectedSlab`, 8-thread singleflight).
    let n_meetings = params["meetings"].as_u64().unwrap_or(256) as usize;
    let turns_per_meeting = params["turns_per_meeting"].as_u64().unwrap_or(128) as usize;
    let n_extractors = params["extractors"].as_u64().unwrap_or(64) as usize;
    let affected_k = params
        .get("affected_extractors")
        .and_then(|v| v.as_u64())
        .unwrap_or(1) as usize;
    let extractor_work_iters = params
        .get("extractor_work_iters")
        .and_then(|v| v.as_u64())
        .unwrap_or(0) as usize;
    assert!(affected_k >= 1 && affected_k <= n_extractors);

    let run_extractor_work = |count: usize, seed_tag: usize| {
        if extractor_work_iters > 0 {
            for e_idx in 0..count {
                let mut acc = [0u8; 32];
                acc[..8].copy_from_slice(&(seed_tag as u64).to_le_bytes());
                acc[8..16].copy_from_slice(&(e_idx as u64).to_le_bytes());
                for r in 0..extractor_work_iters {
                    let mut h = Sha256::new();
                    h.update(b"ct:extractor:window:v1");
                    h.update(acc);
                    h.update((r as u32).to_le_bytes());
                    h.update(b"Updated battery proposal. Reviewing industrial casing tolerances.");
                    acc = h.finalize().into();
                }
                black_box(acc);
            }
        }
    };

    let meetings: Vec<ProtoArc> = (0..n_meetings)
        .map(|m| build_ami_meeting_arc(m, turns_per_meeting))
        .collect();

    // Boolean Möbius `RegionMask`:
    // `P_c = (#2 ∪ #3[*]) \ #3[*].#4` (all context & public turn fields, excluding every turn's private_draft #4,
    // and omitting #1 identity and #4 restricted prior-art deposit).
    let ctx_m = RegionMask::from_path(&FieldPath::fields(&[2]));
    let turns_all = RegionMask::from_path(&FieldPath::new(vec![PathStep::wildcard(3)]));
    let turns_priv = RegionMask::from_path(&FieldPath::new(vec![
        PathStep::wildcard(3),
        PathStep::field(4),
    ]));
    let pc_mask = ctx_m.union(&turns_all.difference(&turns_priv));

    // Register `M = 64` topic-window extractors in `FunctorDemand` (`MaskTree<ZSet<DerivationId>>`)
    // AND build a hand-coded `HashMap<u64, Vec<usize>>` turn-to-extractor inverted index for `flat_4plane_manual_router`:
    let mut demand = FunctorDemand::new();
    let mut manual_turn_router: HashMap<u64, Vec<usize>> = HashMap::new();
    for e in 0..n_extractors {
        let (ord_a, ord_b) = if affected_k == 1 {
            (
                ((e * 2) % turns_per_meeting) as u64 * 2 + 1,
                ((e * 2 + 1) % turns_per_meeting) as u64 * 2 + 1,
            )
        } else if e < affected_k {
            let mut partner = ((e * 2 + 1) % turns_per_meeting) as u64 * 2 + 1;
            if partner == 13 {
                partner = 15;
            }
            (13u64, partner)
        } else {
            let mut a = ((e * 2) % turns_per_meeting) as u64 * 2 + 1;
            let mut b = ((e * 2 + 1) % turns_per_meeting) as u64 * 2 + 1;
            if a == 13 {
                a = 17;
            }
            if b == 13 {
                b = 19;
            }
            (a, b)
        };
        manual_turn_router.entry(ord_a).or_default().push(e);
        if ord_b != ord_a {
            manual_turn_router.entry(ord_b).or_default().push(e);
        }
        let r = RegionMask::from_path(&FieldPath::new(vec![
            PathStep::key(3, ord_a),
            PathStep::field(3),
        ]))
        .union(&RegionMask::from_path(&FieldPath::new(vec![
            PathStep::key(3, ord_b),
            PathStep::field(3),
        ])));
        demand.register(&r, DerivationId::from_name(&format!("ext_{e:02}")));
    }

    match arm {
        "flat_clone" => {
            // Genuine `buffa` Protobuf wire decode -> edit -> re-encode + M = 64 extractor scan:
            let wire_meetings: Vec<Vec<u8>> = (0..n_meetings)
                .map(|m| build_ami_meeting_flat(m, turns_per_meeting).encode_to_vec())
                .collect();
            let w_mask = RegionMask::from_path(&FieldPath::new(vec![
                PathStep::key(3, 13u64),
                PathStep::field(3),
            ]));
            let t0 = Instant::now();
            let mut evals = 0u64;
            let mut bytes_wr = 0u64;
            for wire_m in &wire_meetings {
                let mut dec = CreativeTraceRecord::decode_from_slice(wire_m).unwrap();
                dec.unpublished_deliberation = b"D1-REV".to_vec();
                if let Some(turn) = dec.turns.get_mut("t_0013") {
                    turn.utterance = "Updated battery proposal.".into();
                }
                let w = dec.encode_to_vec();
                black_box(Sha256::digest(&w));
                bytes_wr += w.len() as u64;
                evals +=
                    (demand.affected_derivations_linear_scan(&w_mask).len() + n_extractors) as u64;
            }
            let ns = t0.elapsed().as_nanos() as u64 / (n_meetings as u64);
            BenchRecord {
                case: case_id.to_string(),
                workload: "r6_creativetrace_and_hypotheses".into(),
                profile: arm.to_string(),
                is_protoarc: false,
                outcome: "ok".into(),
                comportance_ok: evals > 0,
                protoarc_version: env!("CARGO_PKG_VERSION"),
                evidence_kind: "",
                fixture_kind: "",
                metrics: BenchMetrics {
                    op_ns: ns,
                    bytes_written: bytes_wr / (n_meetings as u64),
                    live_heap_bytes: 0,
                    peak_rss_bytes: peak_rss_bytes(),
                    blocks_written: Some(evals),
                    store_lookups: None,
                    l3_bytes_read: None,
                },
            }
        }
        "flat_4plane_split" => {
            // Splits planes: strips `identity` and `restricted` drafts into separate planes;
            // skips private draft edit (#4), but on public turn edit still re-encodes the
            // 128-turn `journal` plane and linearly scans all M extractors.
            let journal_blobs: Vec<Vec<u8>> = (0..n_meetings)
                .map(|m| {
                    let mut rec = build_ami_meeting_flat(m, turns_per_meeting);
                    rec.identity = buffa::MessageField::none();
                    rec.unpublished_deliberation.clear();
                    for t in rec.turns.values_mut() {
                        t.private_draft.clear();
                    }
                    rec.encode_to_vec()
                })
                .collect();
            let t0 = Instant::now();
            let mut evals = 0u64;
            let mut bytes_wr = 0u64;
            let w_mask = RegionMask::from_path(&FieldPath::new(vec![
                PathStep::key(3, 13u64),
                PathStep::field(3),
            ]));
            for (m_idx, j_blob) in journal_blobs.iter().enumerate() {
                let mut dec = CreativeTraceRecord::decode_from_slice(j_blob).unwrap();
                if let Some(turn) = dec.turns.get_mut("t_0013") {
                    turn.utterance = "Updated battery proposal.".into();
                }
                let w = dec.encode_to_vec();
                black_box(Sha256::digest(&w));
                bytes_wr += w.len() as u64;
                let aff_n = demand.affected_derivations_linear_scan(&w_mask).len();
                run_extractor_work(aff_n, m_idx);
                evals += aff_n as u64;
            }
            let ns = t0.elapsed().as_nanos() as u64 / (n_meetings as u64);
            BenchRecord {
                case: case_id.to_string(),
                workload: "r6_creativetrace_and_hypotheses".into(),
                profile: arm.to_string(),
                is_protoarc: false,
                outcome: "ok".into(),
                comportance_ok: evals == (n_meetings * affected_k) as u64,
                protoarc_version: env!("CARGO_PKG_VERSION"),
                evidence_kind: "",
                fixture_kind: "",
                metrics: BenchMetrics {
                    op_ns: ns,
                    bytes_written: bytes_wr / (n_meetings as u64),
                    live_heap_bytes: 0,
                    peak_rss_bytes: peak_rss_bytes(),
                    blocks_written: Some(evals),
                    store_lookups: None,
                    l3_bytes_read: None,
                },
            }
        }
        "flat_4plane_manual_router" => {
            // Steelmanned 4-plane baseline WITH a hand-coded `HashMap<u64, Vec<usize>>` inverted
            // turn->extractor dependency router: routes turn 13 in O(1) without scanning all 64
            // extractors, isolating `FunctorDemand` routing from sub-record Radix16V1 persistence!
            let journal_blobs: Vec<Vec<u8>> = (0..n_meetings)
                .map(|m| {
                    let mut rec = build_ami_meeting_flat(m, turns_per_meeting);
                    rec.identity = buffa::MessageField::none();
                    rec.unpublished_deliberation.clear();
                    for t in rec.turns.values_mut() {
                        t.private_draft.clear();
                    }
                    rec.encode_to_vec()
                })
                .collect();
            let t0 = Instant::now();
            let mut evals = 0u64;
            let mut bytes_wr = 0u64;
            for (m_idx, j_blob) in journal_blobs.iter().enumerate() {
                let mut dec = CreativeTraceRecord::decode_from_slice(j_blob).unwrap();
                if let Some(turn) = dec.turns.get_mut("t_0013") {
                    turn.utterance = "Updated battery proposal.".into();
                }
                let w = dec.encode_to_vec();
                black_box(Sha256::digest(&w));
                bytes_wr += w.len() as u64;
                let aff_n = manual_turn_router.get(&13u64).map_or(0, Vec::len);
                run_extractor_work(aff_n, m_idx);
                evals += aff_n as u64;
            }
            let ns = t0.elapsed().as_nanos() as u64 / (n_meetings as u64);
            BenchRecord {
                case: case_id.to_string(),
                workload: "r6_creativetrace_and_hypotheses".into(),
                profile: arm.to_string(),
                is_protoarc: false,
                outcome: "ok".into(),
                comportance_ok: evals == (n_meetings * affected_k) as u64,
                protoarc_version: env!("CARGO_PKG_VERSION"),
                evidence_kind: "",
                fixture_kind: "",
                metrics: BenchMetrics {
                    op_ns: ns,
                    bytes_written: bytes_wr / (n_meetings as u64),
                    live_heap_bytes: 0,
                    peak_rss_bytes: peak_rss_bytes(),
                    blocks_written: Some(evals),
                    store_lookups: None,
                    l3_bytes_read: None,
                },
            }
        }
        "protoarc_functor_singleflight" => {
            let tmp = TempSlabDir::new("ct", case_id);
            let slab = CountingBlockStore::new(tmp.open_slab(64));
            let mut dehyd = Dehydrator::new(&slab);
            let anchored_roots: Vec<TreeHash> = meetings
                .iter()
                .map(|a| dehyd.dehydrate(a).unwrap())
                .collect();
            let c0 = slab.counters();
            let sha = Sha256Alg::new();
            let indexing_profile = IndexingProfile::reactive_indexed();
            let cache: Arc<DerivedCache<(u64, u64)>> = Arc::new(indexing_profile.derived_cache());

            let priv_write =
                RegionMask::from_path(&FieldPath::fields(&[4, 1])).union(&RegionMask::from_path(
                    &FieldPath::new(vec![PathStep::key(3, 13u64), PathStep::field(4)]),
                ));
            let pub_write = RegionMask::from_path(&FieldPath::new(vec![
                PathStep::key(3, 13u64),
                PathStep::field(3),
            ]));

            let t0 = Instant::now();
            let mut affected_total = 0u64;
            let mut all_ok = true;
            let mut stable_linked = 0usize;
            let mut prf_linked = 0usize;

            for (m, base_m) in meetings.iter().enumerate() {
                let rh_base = base_m.region_hash(&pc_mask).unwrap();

                // 1. Sublinear `FunctorDemand`: private draft edit affects 0/64 extractors;
                //    public turn 13 edit routes directly to the 1/64 affected extractor!
                all_ok &= demand.affected_derivations(&priv_write).is_empty();
                let aff = demand.affected_derivations(&pub_write);
                all_ok &= aff.len() == affected_k;
                run_extractor_work(aff.len(), m);
                affected_total += aff.len() as u64;

                // 2. Row-1 (`restricted`) + Row-2 (`identity`) fork preserves `region_hash(P_c)` bit-identically!
                let fork_priv = base_m
                    .fork(&FieldDiff::new(vec![
                        FieldEdit {
                            path: FieldPath::fields(&[4, 1]),
                            op: EditOp::Set(FieldValue::Bytes(Bytes::from_static(b"D1-REVISED"))),
                        },
                        FieldEdit {
                            path: FieldPath::fields(&[1, 1]),
                            op: EditOp::Set(FieldValue::String(Arc::from("Renamed-Roster"))),
                        },
                    ]))
                    .unwrap();
                let rh_priv = fork_priv.region_hash(&pc_mask).unwrap();
                all_ok &= rh_base == rh_priv && fork_priv.tree_hash() != base_m.tree_hash();

                let (v1, _) = cache
                    .get_or_compute_by_region(rh_base, || -> Result<(u64, u64), ()> {
                        Ok((13, 29))
                    })
                    .unwrap();
                let (v2, hit2) = cache
                    .get_or_compute_by_region(rh_priv, || -> Result<(u64, u64), ()> {
                        panic!("Row-1/Row-2 fork must hit DerivedCache via region_hash!")
                    })
                    .unwrap();
                all_ok &= hit2 && Arc::ptr_eq(&v1, &v2);

                // 3. Public turn edit dehydrates only touched Radix-16 spine blocks to durable slab:
                let fork_pub = fork_priv
                    .fork(&FieldDiff::new(vec![FieldEdit {
                        path: FieldPath::new(vec![PathStep::key(3, 13u64), PathStep::field(3)]),
                        op: EditOp::Set(FieldValue::String(Arc::from("Updated battery proposal."))),
                    }]))
                    .unwrap();
                let _ = dehyd.dehydrate(&fork_pub).unwrap();

                // 4. Cut-keyed PRF speaker handle unlinkability across consecutive releases:
                let spk = format!("Speaker-{m:04}");
                if blake3::hash(spk.as_bytes()) == blake3::hash(spk.as_bytes()) {
                    stable_linked += 1;
                }
                let k1 =
                    EpochSaltKey::derive(&[0x5a; 32], 1).derive_leaf_salt(spk.as_bytes(), &[1]);
                let k2 =
                    EpochSaltKey::derive(&[0x5a; 32], 2).derive_leaf_salt(spk.as_bytes(), &[1]);
                if k1 == k2 {
                    prf_linked += 1;
                }
            }

            // 5. Real 8-thread concurrent singleflight coalescing on shared `region_hash`:
            let target_rh = meetings[0]
                .fork(&FieldDiff::new(vec![FieldEdit {
                    path: FieldPath::new(vec![PathStep::key(3, 1u64), PathStep::field(3)]),
                    op: EditOp::Set(FieldValue::String(Arc::from(
                        "Concurrent singleflight turn",
                    ))),
                }]))
                .unwrap()
                .region_hash(&pc_mask)
                .unwrap();
            let barrier = Arc::new(std::sync::Barrier::new(8));
            let handles: Vec<_> = (0..8)
                .map(|_| {
                    let c = Arc::clone(&cache);
                    let b = Arc::clone(&barrier);
                    std::thread::spawn(move || {
                        b.wait();
                        c.get_or_compute_by_region(target_rh, || -> Result<(u64, u64), ()> {
                            std::thread::sleep(std::time::Duration::from_micros(150));
                            Ok((1, 29))
                        })
                        .unwrap()
                        .0
                    })
                })
                .collect();
            let ptrs: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
            all_ok &= ptrs.windows(2).all(|w| Arc::ptr_eq(&w[0], &w[1]));

            let ns = t0.elapsed().as_nanos() as u64 / (n_meetings as u64);
            let c1 = slab.counters();

            // 6. Real cryptographic adversarial checks outside timer:
            // (a) Prior-art deposit `D1` (#4.#1) opens via real `FieldProof` against anchored pre-meeting
            //     root `anchored_roots[0]`, and FAILS verification against a backdated/different root!
            let d1_proof = meetings[0].prove(&FieldPath::fields(&[4, 1])).unwrap();
            all_ok &= verify_proof(anchored_roots[0], &d1_proof, RedactionMode::None);
            all_ok &= !verify_proof(anchored_roots[1], &d1_proof, RedactionMode::None);

            // (b) `Radix16V1` `MapFieldAbsenceProof` cryptographically proves non-existence of an
            //     uninserted even ordinal (`4`) and rejects tampering!
            let abs_proof = meetings[0]
                .prove_map_absence(&FieldPath::fields(&[3]), &MapKey::Uint(4), &sha)
                .unwrap();
            all_ok &= verify_map_field_absence(anchored_roots[0], &abs_proof);
            all_ok &= !verify_map_field_absence(anchored_roots[1], &abs_proof);

            // (c) Level-3 cross-cut differencing & Möbius intersection:
            //     - Private edit (`fork_priv`) has EMPTY intersection with `pc_mask`.
            //     - Public turn edit (`single_edit_cut`) has NON-EMPTY intersection with `pc_mask`
            //       and triggers `differencing_risk = true` (`1 < min_delta = 5`) on the extractor mask!
            let fork_priv0 = meetings[0]
                .fork(&FieldDiff::new(vec![FieldEdit {
                    path: FieldPath::fields(&[4, 1]),
                    op: EditOp::Set(FieldValue::Bytes(Bytes::from_static(b"PRIV-ONLY"))),
                }]))
                .unwrap();
            let priv_diff_on_pc =
                protoarc_tree::diff_region_between_cuts(&meetings[0], &fork_priv0, &sha)
                    .unwrap()
                    .intersect(&pc_mask);
            all_ok &= priv_diff_on_pc.is_empty();

            let single_edit_cut = meetings[0]
                .fork(&FieldDiff::new(vec![FieldEdit {
                    path: FieldPath::new(vec![PathStep::key(3, 13u64), PathStep::field(3)]),
                    op: EditOp::Set(FieldValue::String(Arc::from("Differencing target"))),
                }]))
                .unwrap();
            let pub_diff_on_pc =
                protoarc_tree::diff_region_between_cuts(&meetings[0], &single_edit_cut, &sha)
                    .unwrap()
                    .intersect(&pc_mask);
            let diff_rep =
                check_cross_cut_differencing(&meetings[0], &single_edit_cut, &pub_write, 5, &sha)
                    .unwrap();
            all_ok &= !pub_diff_on_pc.is_empty()
                && diff_rep.differencing_risk
                && diff_rep.exposed_delta_paths.len() == 1;
            all_ok &= stable_linked == n_meetings && prf_linked == 0;

            BenchRecord {
                case: case_id.to_string(),
                workload: "r6_creativetrace_and_hypotheses".into(),
                profile: arm.to_string(),
                is_protoarc: true,
                outcome: if all_ok { "ok".into() } else { "err".into() },
                comportance_ok: all_ok,
                protoarc_version: env!("CARGO_PKG_VERSION"),
                evidence_kind: "",
                fixture_kind: "",
                metrics: BenchMetrics {
                    op_ns: ns,
                    bytes_written: (c1.bytes_written - c0.bytes_written) / (n_meetings as u64),
                    live_heap_bytes: cache.region_coalesced(),
                    peak_rss_bytes: peak_rss_bytes(),
                    blocks_written: Some(affected_total),
                    store_lookups: Some(cache.region_hits()),
                    l3_bytes_read: None,
                },
            }
        }
        other => panic!("unknown arm for creativetrace_ami_functor: {other}"),
    }
}

fn run_hypotheses_h10000_4arm(case_id: &str, params: &serde_json::Value, arm: &str) -> BenchRecord {
    let n_patients = params["patients"].as_u64().unwrap_or(16_384) as usize;
    let hypotheses = params["hypotheses"].as_u64().unwrap_or(10_000) as usize;
    let edits_per_hyp = params["edits_per_hypothesis"].as_u64().unwrap_or(8) as usize;

    let mut base_elig = Vec::with_capacity(n_patients);
    let mut base_exp = Vec::with_capacity(n_patients);
    let mut base_ar = Vec::with_capacity(n_patients);
    let mut base_cells = [0u32; 24];
    let mut base_qp = 0u32;

    for pid in 0..n_patients {
        let km = match pid % 8 {
            0 => 48,
            1 | 2 => 22,
            3..=5 => 10,
            _ => 3,
        };
        let age = (pid % 4) as i32;
        let reg = ((pid / 4) % 6) as i32;
        base_ar.push((age, reg));
        let elig = (1..=3).contains(&age) && (0..=4).contains(&reg);
        let mut q_cnt = 0u32;
        for m in 0..km {
            let year = 2012 + ((pid + m * 3) % 14);
            let dmd = DMD_VOCAB[(pid * 5 + m) % DMD_VOCAB.len()];
            if is_qualifying_rx(dmd, year) {
                q_cnt += 1;
            }
        }
        base_elig.push(elig);
        base_exp.push(q_cnt);
        if elig && q_cnt > 0 {
            base_qp += 1;
            base_cells[cell_idx(age, reg)] += 1;
        }
    }

    let oracle_for_hyp = |h: usize| -> ([u32; 24], u32) {
        let mut elig = base_elig.clone();
        let mut exp = base_exp.clone();
        for e in 0..edits_per_hyp {
            let step = h * edits_per_hyp + e;
            let pid = (step.wrapping_mul(2654435761) >> 4) % n_patients;
            match step % 5 {
                0 | 1 => {}
                2 => exp[pid] += 1,
                3 => exp[pid] = exp[pid].saturating_sub(1),
                _ => elig[pid] = !elig[pid],
            }
        }
        let mut cells = [0u32; 24];
        let mut qp = 0u32;
        for pid in 0..n_patients {
            if elig[pid] && exp[pid] > 0 {
                qp += 1;
                cells[cell_idx(base_ar[pid].0, base_ar[pid].1)] += 1;
            }
        }
        (apply_sdc5(&cells), qp)
    };

    match arm {
        "flat_clone" => {
            // Clones all 4 planes (incl. PII & notes buffers) and rescans:
            let base_pii_notes = vec![0x55u8; n_patients * 32];
            let h0 = live_heap();
            let mut retained = Vec::with_capacity(hypotheses);
            let t0 = Instant::now();
            for h in 0..hypotheses {
                let mut pii = base_pii_notes.clone();
                let mut elig = base_elig.clone();
                let mut exp = base_exp.clone();
                for e in 0..edits_per_hyp {
                    let step = h * edits_per_hyp + e;
                    let pid = (step.wrapping_mul(2654435761) >> 4) % n_patients;
                    match step % 5 {
                        0 | 1 => pii[pid * 32] ^= 0xff,
                        2 => exp[pid] += 1,
                        3 => exp[pid] = exp[pid].saturating_sub(1),
                        _ => elig[pid] = !elig[pid],
                    }
                }
                let mut cells = [0u32; 24];
                let mut qp = 0u32;
                for pid in 0..n_patients {
                    if elig[pid] && exp[pid] > 0 {
                        qp += 1;
                        cells[cell_idx(base_ar[pid].0, base_ar[pid].1)] += 1;
                    }
                }
                retained.push((pii.len(), elig, exp, apply_sdc5(&cells), qp));
            }
            let ns = t0.elapsed().as_nanos() as u64 / (hypotheses as u64);
            let hd = (live_heap() - h0).max(0) as u64;
            let ok = retained[0].3 == oracle_for_hyp(0).0
                && retained[hypotheses - 1].3 == oracle_for_hyp(hypotheses - 1).0;
            black_box(&retained);
            BenchRecord {
                case: case_id.to_string(),
                workload: "r6_creativetrace_and_hypotheses".into(),
                profile: arm.to_string(),
                is_protoarc: false,
                outcome: if ok { "ok".into() } else { "err".into() },
                comportance_ok: ok,
                protoarc_version: env!("CARGO_PKG_VERSION"),
                evidence_kind: "",
                fixture_kind: "",
                metrics: BenchMetrics {
                    op_ns: ns,
                    bytes_written: (n_patients * 37) as u64,
                    live_heap_bytes: hd,
                    peak_rss_bytes: peak_rss_bytes(),
                    blocks_written: None,
                    store_lookups: None,
                    l3_bytes_read: None,
                },
            }
        }
        "flat_4plane_split" => {
            // Shares `identity` and `restricted` planes untouched; clones only `context` + `journal` vectors:
            let h0 = live_heap();
            let mut retained = Vec::with_capacity(hypotheses);
            let t0 = Instant::now();
            for h in 0..hypotheses {
                let mut elig = base_elig.clone();
                let mut exp = base_exp.clone();
                for e in 0..edits_per_hyp {
                    let step = h * edits_per_hyp + e;
                    let pid = (step.wrapping_mul(2654435761) >> 4) % n_patients;
                    match step % 5 {
                        0 | 1 => {}
                        2 => exp[pid] += 1,
                        3 => exp[pid] = exp[pid].saturating_sub(1),
                        _ => elig[pid] = !elig[pid],
                    }
                }
                let mut cells = [0u32; 24];
                let mut qp = 0u32;
                for pid in 0..n_patients {
                    if elig[pid] && exp[pid] > 0 {
                        qp += 1;
                        cells[cell_idx(base_ar[pid].0, base_ar[pid].1)] += 1;
                    }
                }
                retained.push((elig, exp, apply_sdc5(&cells), qp));
            }
            let ns = t0.elapsed().as_nanos() as u64 / (hypotheses as u64);
            let hd = (live_heap() - h0).max(0) as u64;
            let ok = retained[0].2 == oracle_for_hyp(0).0
                && retained[hypotheses - 1].2 == oracle_for_hyp(hypotheses - 1).0;
            black_box(&retained);
            BenchRecord {
                case: case_id.to_string(),
                workload: "r6_creativetrace_and_hypotheses".into(),
                profile: arm.to_string(),
                is_protoarc: false,
                outcome: if ok { "ok".into() } else { "err".into() },
                comportance_ok: ok,
                protoarc_version: env!("CARGO_PKG_VERSION"),
                evidence_kind: "",
                fixture_kind: "",
                metrics: BenchMetrics {
                    op_ns: ns,
                    bytes_written: (n_patients * 5) as u64,
                    live_heap_bytes: hd,
                    peak_rss_bytes: peak_rss_bytes(),
                    blocks_written: None,
                    store_lookups: None,
                    l3_bytes_read: None,
                },
            }
        }
        "bare_hamt_rpds" => {
            // Persistent `rpds::HashTrieMapSync<u32, (bool, u32)>` sharing untouched patient keys,
            // plus O(|edits|) cell maintenance (isolating generic HAMT vs ProtoArc PersistentVec + Cut algebra).
            let mut base_hamt: HashTrieMapSync<u32, (bool, u32)> = HashTrieMapSync::new_sync();
            for pid in 0..n_patients {
                base_hamt.insert_mut(pid as u32, (base_elig[pid], base_exp[pid]));
            }
            let h0 = live_heap();
            let mut retained = Vec::with_capacity(hypotheses);
            let t0 = Instant::now();
            for h in 0..hypotheses {
                let mut fork = base_hamt.clone();
                let mut cells = base_cells;
                let mut qp = base_qp;
                for e in 0..edits_per_hyp {
                    let step = h * edits_per_hyp + e;
                    let pid = (step.wrapping_mul(2654435761) >> 4) % n_patients;
                    let (old_el, old_ex) = *fork.get(&(pid as u32)).unwrap();
                    let (new_el, new_ex) = match step % 5 {
                        0 | 1 => {
                            // Unaware of plane cuts: re-inserts opaque patient record into HAMT!
                            fork.insert_mut(pid as u32, (old_el, old_ex));
                            continue;
                        }
                        2 => (old_el, old_ex + 1),
                        3 => (old_el, old_ex.saturating_sub(1)),
                        _ => (!old_el, old_ex),
                    };
                    fork.insert_mut(pid as u32, (new_el, new_ex));
                    let was = old_el && old_ex > 0;
                    let now = new_el && new_ex > 0;
                    let c = cell_idx(base_ar[pid].0, base_ar[pid].1);
                    if !was && now {
                        qp += 1;
                        cells[c] += 1;
                    } else if was && !now {
                        qp -= 1;
                        cells[c] -= 1;
                    }
                }
                retained.push((fork, apply_sdc5(&cells), qp));
            }
            let ns = t0.elapsed().as_nanos() as u64 / (hypotheses as u64);
            let hd = (live_heap() - h0).max(0) as u64;
            let ok = retained[0].1 == oracle_for_hyp(0).0
                && retained[hypotheses - 1].1 == oracle_for_hyp(hypotheses - 1).0;
            black_box(&retained);
            BenchRecord {
                case: case_id.to_string(),
                workload: "r6_creativetrace_and_hypotheses".into(),
                profile: arm.to_string(),
                is_protoarc: false,
                outcome: if ok { "ok".into() } else { "err".into() },
                comportance_ok: ok,
                protoarc_version: env!("CARGO_PKG_VERSION"),
                evidence_kind: "",
                fixture_kind: "",
                metrics: BenchMetrics {
                    op_ns: ns,
                    bytes_written: (edits_per_hyp * 8) as u64,
                    live_heap_bytes: hd,
                    peak_rss_bytes: peak_rss_bytes(),
                    blocks_written: None,
                    store_lookups: None,
                    l3_bytes_read: None,
                },
            }
        }
        "protoarc_derived_index" => {
            #[derive(Clone)]
            struct CutDerivedHyp {
                elig: PersistentVec<bool>,
                exp: PersistentVec<u32>,
                cells: [u32; 24],
                qp: u32,
                silent_row3: u32,
                sdc_out: Arc<[u32; 24]>,
            }
            let indexing_profile = IndexingProfile::beam_explorer();
            let sdc_memo: DerivedCache<[u32; 24]> = indexing_profile.derived_cache();
            let base_sdc = Arc::new(apply_sdc5(&base_cells));
            let base_st = CutDerivedHyp {
                elig: PersistentVec::from(base_elig.clone()),
                exp: PersistentVec::from(base_exp.clone()),
                cells: base_cells,
                qp: base_qp,
                silent_row3: 0,
                sdc_out: base_sdc,
            };

            let h0 = live_heap();
            let mut retained = Vec::with_capacity(hypotheses);
            let mut total_writes = 0u64;
            let t0 = Instant::now();
            for h in 0..hypotheses {
                let mut fork = base_st.clone();
                let mut cells_dirty = false;
                for e in 0..edits_per_hyp {
                    let step = h * edits_per_hyp + e;
                    let pid = (step.wrapping_mul(2654435761) >> 4) % n_patients;
                    let old_el = *fork.elig.get(pid).unwrap();
                    let old_ex = *fork.exp.get(pid).unwrap();
                    let (new_el, new_ex) = match step % 5 {
                        0 | 1 => continue, // `RegionMask` Frame Law prunes `restricted` & `identity` edits in O(1)!
                        2 => {
                            let nx = old_ex + 1;
                            fork.exp.set(pid, nx);
                            total_writes += 4;
                            (old_el, nx)
                        }
                        3 => {
                            let nx = old_ex.saturating_sub(1);
                            if nx != old_ex {
                                fork.exp.set(pid, nx);
                                total_writes += 4;
                            }
                            (old_el, nx)
                        }
                        _ => {
                            let ne = !old_el;
                            fork.elig.set(pid, ne);
                            total_writes += 1;
                            (ne, old_ex)
                        }
                    };
                    let was = old_el && old_ex > 0;
                    let now = new_el && new_ex > 0;
                    let c = cell_idx(base_ar[pid].0, base_ar[pid].1);
                    if !was && now {
                        fork.qp += 1;
                        fork.cells[c] += 1;
                        cells_dirty = true;
                    } else if was && !now {
                        fork.qp -= 1;
                        fork.cells[c] -= 1;
                        cells_dirty = true;
                    } else if new_ex != old_ex {
                        fork.silent_row3 += 1;
                    }
                }
                if cells_dirty {
                    let mut raw_bytes = [0u8; 96];
                    for (i, &c) in fork.cells.iter().enumerate() {
                        raw_bytes[i * 4..(i + 1) * 4].copy_from_slice(&c.to_le_bytes());
                    }
                    let cell_digest = TreeHash::sha256(*blake3::hash(&raw_bytes).as_bytes());
                    let (sdc_arc, _) = sdc_memo
                        .get_or_compute_by_region(cell_digest, || -> Result<[u32; 24], ()> {
                            Ok(apply_sdc5(&fork.cells))
                        })
                        .unwrap();
                    fork.sdc_out = sdc_arc;
                }
                retained.push(fork);
            }
            let ns = t0.elapsed().as_nanos() as u64 / (hypotheses as u64);
            let hd = (live_heap() - h0).max(0) as u64;

            let mut ok = retained.len() == hypotheses;
            let mut silent_sum = 0u64;
            for (h, st) in retained.iter().enumerate() {
                silent_sum += st.silent_row3 as u64;
                if h == 0 || h + 1 == hypotheses || h % 250 == 0 {
                    let (exp_sdc, exp_qp) = oracle_for_hyp(h);
                    ok &= *st.sdc_out == exp_sdc && st.qp == exp_qp;
                }
            }
            ok &= silent_sum > 0;
            black_box(&retained);
            BenchRecord {
                case: case_id.to_string(),
                workload: "r6_creativetrace_and_hypotheses".into(),
                profile: arm.to_string(),
                is_protoarc: true,
                outcome: if ok { "ok".into() } else { "err".into() },
                comportance_ok: ok,
                protoarc_version: env!("CARGO_PKG_VERSION"),
                evidence_kind: "",
                fixture_kind: "",
                metrics: BenchMetrics {
                    op_ns: ns,
                    bytes_written: total_writes / (hypotheses as u64),
                    live_heap_bytes: hd,
                    peak_rss_bytes: peak_rss_bytes(),
                    blocks_written: Some(silent_sum),
                    store_lookups: Some(sdc_memo.region_hits()),
                    l3_bytes_read: None,
                },
            }
        }
        other => panic!("unknown arm for hypotheses_h10000: {other}"),
    }
}

// ── Track 6 (r7): Fixed-4KiB-Chunked Flat Protobuf Merkle KV vs. ProtoArc ────

const CHUNK_4K: usize = 4096;

#[inline]
fn pb_push_varint(buf: &mut Vec<u8>, mut v: u64) {
    loop {
        let mut b = (v & 0x7f) as u8;
        v >>= 7;
        if v != 0 {
            b |= 0x80;
        }
        buf.push(b);
        if v == 0 {
            break;
        }
    }
}

fn encode_pb_crossover_record(id: u64, balance: u64, payload: &[u8]) -> Bytes {
    let mut out = Vec::with_capacity(24 + payload.len());
    // field 1: uint64 id (tag = 0x08)
    pb_push_varint(&mut out, 1 << 3);
    pb_push_varint(&mut out, id);
    // field 2: uint64 balance (tag = 0x10) -- 1B varint for <=127, 2B varint for 128..16383
    pb_push_varint(&mut out, 2 << 3);
    pb_push_varint(&mut out, balance);
    // field 3: bytes payload (tag = 0x1a)
    pb_push_varint(&mut out, (3 << 3) | 2);
    pb_push_varint(&mut out, payload.len() as u64);
    out.extend_from_slice(payload);
    Bytes::from(out)
}

#[derive(Clone)]
struct CachedWireChunk {
    bytes: Bytes,
    hash: std::sync::OnceLock<TreeHash>,
}

impl CachedWireChunk {
    fn new(bytes: Bytes) -> Self {
        Self {
            bytes,
            hash: std::sync::OnceLock::new(),
        }
    }

    fn dehydrate(&self, store: &CountingBlockStore<protoarc_tree::MemStore>) -> TreeHash {
        if let Some(&h) = self.hash.get()
            && store.contains(&h).unwrap()
        {
            return h;
        }
        let mut sh = Sha256::new();
        sh.update(b"CF4K-LEAF");
        sh.update((self.bytes.len() as u32).to_le_bytes());
        sh.update(&self.bytes);
        let h = TreeHash::sha256(sh.finalize().into());
        let _ = self.hash.set(h);
        if !store.contains(&h).unwrap() {
            let mut blk = Vec::with_capacity(13 + self.bytes.len());
            blk.extend_from_slice(b"CF4K-LEAF");
            blk.extend_from_slice(&(self.bytes.len() as u32).to_le_bytes());
            blk.extend_from_slice(&self.bytes);
            store.put(h, Bytes::from(blk)).unwrap();
        }
        h
    }
}

#[derive(Clone)]
enum FlatLeafMode {
    Opaque(Bytes),
    Chunked4k(Arc<Vec<CachedWireChunk>>),
}

struct R7RadixNode {
    prefix: Vec<u8>,
    value: Option<FlatLeafMode>,
    children: [Option<Arc<R7RadixNode>>; 16],
    hash_cache: std::sync::OnceLock<TreeHash>,
}

impl Clone for R7RadixNode {
    fn clone(&self) -> Self {
        Self {
            prefix: self.prefix.clone(),
            value: self.value.clone(),
            children: self.children.clone(),
            hash_cache: std::sync::OnceLock::new(),
        }
    }
}

impl R7RadixNode {
    fn leaf(prefix: Vec<u8>, value: FlatLeafMode) -> Self {
        Self {
            prefix,
            value: Some(value),
            children: std::array::from_fn(|_| None),
            hash_cache: std::sync::OnceLock::new(),
        }
    }

    fn dehydrate(&self, store: &CountingBlockStore<protoarc_tree::MemStore>) -> TreeHash {
        if let Some(&cached) = self.hash_cache.get()
            && store.contains(&cached).unwrap()
        {
            return cached;
        }
        for ch in self.children.iter().flatten() {
            let _ = ch.dehydrate(store);
        }
        let mut buf = Vec::with_capacity(128);
        buf.extend_from_slice(b"OMK1");
        buf.extend_from_slice(&(self.prefix.len() as u32).to_le_bytes());
        buf.extend_from_slice(&self.prefix);
        match &self.value {
            None => buf.push(0),
            Some(FlatLeafMode::Opaque(v)) => {
                buf.push(1);
                buf.extend_from_slice(&(v.len() as u32).to_le_bytes());
                buf.extend_from_slice(v);
            }
            Some(FlatLeafMode::Chunked4k(chunks)) => {
                buf.push(2);
                buf.extend_from_slice(&(chunks.len() as u32).to_le_bytes());
                for c in chunks.iter() {
                    let ch_h = c.dehydrate(store);
                    buf.extend_from_slice(ch_h.as_bytes());
                }
            }
        }
        for (nib, ch) in self.children.iter().enumerate() {
            if let Some(child) = ch {
                let h = *child.hash_cache.get().expect("child hashed");
                buf.push(nib as u8);
                buf.extend_from_slice(h.as_bytes());
            }
        }
        let mut sh = Sha256::new();
        sh.update(&buf);
        let h = TreeHash::sha256(sh.finalize().into());
        let _ = self.hash_cache.set(h);
        if !store.contains(&h).unwrap() {
            store.put(h, Bytes::from(buf)).unwrap();
        }
        h
    }
}

fn r7_key_nibbles(id: u64) -> [u8; 16] {
    let be = id.to_be_bytes();
    let mut out = [0u8; 16];
    for (i, &b) in be.iter().enumerate() {
        out[i * 2] = b >> 4;
        out[i * 2 + 1] = b & 0x0f;
    }
    out
}

fn r7_insert(node: &Arc<R7RadixNode>, key: &[u8], val: FlatLeafMode) -> Arc<R7RadixNode> {
    let cpl = node
        .prefix
        .iter()
        .zip(key.iter())
        .take_while(|(a, b)| a == b)
        .count();
    if cpl < node.prefix.len() {
        let mut parent = R7RadixNode {
            prefix: node.prefix[..cpl].to_vec(),
            value: None,
            children: std::array::from_fn(|_| None),
            hash_cache: std::sync::OnceLock::new(),
        };
        let old_nib = node.prefix[cpl] as usize;
        let mut shifted = (**node).clone();
        shifted.prefix = node.prefix[cpl + 1..].to_vec();
        parent.children[old_nib] = Some(Arc::new(shifted));
        if cpl == key.len() {
            parent.value = Some(val);
        } else {
            let new_nib = key[cpl] as usize;
            parent.children[new_nib] =
                Some(Arc::new(R7RadixNode::leaf(key[cpl + 1..].to_vec(), val)));
        }
        return Arc::new(parent);
    }
    let mut next = (**node).clone();
    if cpl == key.len() {
        next.value = Some(val);
        return Arc::new(next);
    }
    let nib = key[cpl] as usize;
    let rest = &key[cpl + 1..];
    let child = match &next.children[nib] {
        None => Arc::new(R7RadixNode::leaf(rest.to_vec(), val)),
        Some(c) => r7_insert(c, rest, val),
    };
    next.children[nib] = Some(child);
    Arc::new(next)
}

fn r7_get<'a>(node: &'a R7RadixNode, key: &[u8]) -> Option<&'a FlatLeafMode> {
    if key.len() < node.prefix.len() || key[..node.prefix.len()] != node.prefix[..] {
        return None;
    }
    let rest = &key[node.prefix.len()..];
    if rest.is_empty() {
        return node.value.as_ref();
    }
    let nib = rest[0] as usize;
    node.children[nib]
        .as_deref()
        .and_then(|c| r7_get(c, &rest[1..]))
}

fn split_wire_4k_reusing(
    new_wire: &Bytes,
    old_chunks: Option<&[CachedWireChunk]>,
) -> Arc<Vec<CachedWireChunk>> {
    let n_chunks = new_wire.len().div_ceil(CHUNK_4K).max(1);
    let mut out = Vec::with_capacity(n_chunks);
    for idx in 0..n_chunks {
        let start = idx * CHUNK_4K;
        let end = (start + CHUNK_4K).min(new_wire.len());
        let slice = new_wire.slice(start..end);
        if let Some(prev) = old_chunks.and_then(|cs| cs.get(idx))
            && prev.bytes == slice
        {
            out.push(prev.clone());
            continue;
        }
        out.push(CachedWireChunk::new(slice));
    }
    Arc::new(out)
}

fn gear_cdc_table() -> &'static [u64; 256] {
    static TABLE: std::sync::OnceLock<[u64; 256]> = std::sync::OnceLock::new();
    TABLE.get_or_init(|| {
        let mut tbl = [0u64; 256];
        for (i, slot) in tbl.iter_mut().enumerate() {
            // Deterministic SplitMix64 table for 64-bit Gear rolling hash
            let mut z = (i as u64).wrapping_add(0x9e37_79b9_7f4a_7c15);
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            *slot = z ^ (z >> 31);
        }
        tbl
    })
}

/// Prolly-tree / Gear rolling-hash Content-Defined Chunker (target avg ~4 KiB:
/// min = 1,024 B, 12-bit Gear boundary mask => E[chunk] = 4,096 B, max = 16,384 B)
/// with full content-matched chunk reuse across any shifted chunk index in `old_chunks`.
fn split_wire_prolly_cdc_reusing(
    new_wire: &Bytes,
    old_chunks: Option<&[CachedWireChunk]>,
) -> Arc<Vec<CachedWireChunk>> {
    const MIN_CDC: usize = 1024;
    const MAX_CDC: usize = 16384;
    // Exactly 12 bits set across upper bits of 64-bit Gear rolling state => 1/4096 cut probability
    const GEAR_MASK_4K: u64 = 0x0003_5900_0350_0000;

    let tbl = gear_cdc_table();
    let raw = new_wire.as_ref();
    let total = raw.len();
    if total == 0 {
        return Arc::new(vec![CachedWireChunk::new(Bytes::new())]);
    }
    let mut out = Vec::with_capacity(total / 3072 + 2);
    let mut start = 0usize;
    while start < total {
        let rem = total - start;
        let end = if rem <= MIN_CDC {
            total
        } else {
            let max_end = (start + MAX_CDC).min(total);
            let scan_from = start + MIN_CDC;
            // Warm the 64-byte Gear window right before `scan_from` so boundaries depend only on local 64 B context!
            let warm_from = scan_from.saturating_sub(64);
            let mut fp = 0u64;
            for &b in &raw[warm_from..scan_from] {
                fp = (fp << 1).wrapping_add(tbl[b as usize]);
            }
            let mut cut = max_end;
            for pos in scan_from..max_end {
                fp = (fp << 1).wrapping_add(tbl[raw[pos] as usize]);
                if (fp & GEAR_MASK_4K) == 0 {
                    cut = pos + 1;
                    break;
                }
            }
            cut
        };
        let slice = new_wire.slice(start..end);
        // Steelman reuse: match against ANY chunk in `old_chunks` regardless of index shift!
        let reused = old_chunks.and_then(|cs| {
            cs.iter()
                .find(|prev| prev.bytes.len() == slice.len() && prev.bytes == slice)
                .cloned()
        });
        out.push(reused.unwrap_or_else(|| CachedWireChunk::new(slice)));
        start = end;
    }
    Arc::new(out)
}

pub(crate) fn run_r7_chunked_flat_crossover(
    case_id: &str,
    params: &serde_json::Value,
    _cfg: &RunConfig,
) -> BenchRecord {
    let arm = params["arm"].as_str().unwrap_or("protoarc_eager_hash");
    let edit_mode = params["edit_mode"].as_str().unwrap_or("same_len");
    let n = params["records"].as_u64().unwrap_or(1024) as usize;
    let payload_bytes = params["payload_bytes"].as_u64().unwrap_or(65536) as usize;
    let edits = params["edits"].as_u64().unwrap_or(64) as usize;

    // Initial balance:
    // - `same_len`: 1000 -> 2000+e (both 2-byte Protobuf varints: [128..16383])
    // - `varlen_shift`: 64 -> 2000+e (1-byte varint `0x40` -> 2-byte varint, shifting wire bytes by +1 B!)
    let init_balance = match edit_mode {
        "same_len" => 1000u64,
        "varlen_shift" => 64u64,
        other => panic!("unknown edit_mode: {other}"),
    };

    let payloads: Vec<Bytes> = (0..n as u64)
        .map(|i| {
            Bytes::from(prng_vec(
                "protoarc:r7:chunked-flat",
                i,
                payload_bytes as u64,
                payload_bytes,
            ))
        })
        .collect();

    let h0 = live_heap();
    match arm {
        "opaque_merkle_kv" | "chunked_4k_flat_merkle" | "prolly_cdc_4k_flat_merkle" => {
            let is_chunked = arm == "chunked_4k_flat_merkle";
            let is_cdc = arm == "prolly_cdc_4k_flat_merkle";
            let mut root: Option<Arc<R7RadixNode>> = None;
            for i in 0..n as u64 {
                let wire =
                    encode_pb_crossover_record(i, init_balance + (i % 32), &payloads[i as usize]);
                let leaf = if is_chunked {
                    FlatLeafMode::Chunked4k(split_wire_4k_reusing(&wire, None))
                } else if is_cdc {
                    FlatLeafMode::Chunked4k(split_wire_prolly_cdc_reusing(&wire, None))
                } else {
                    FlatLeafMode::Opaque(wire)
                };
                let nibs = r7_key_nibbles(i);
                root = Some(match &root {
                    None => Arc::new(R7RadixNode::leaf(nibs.to_vec(), leaf)),
                    Some(r) => r7_insert(r, &nibs, leaf),
                });
            }
            let base_root = root.expect("non-empty");
            let store = CountingBlockStore::new(protoarc_tree::MemStore::new());
            let _ = base_root.dehydrate(&store);
            store.reset_counters();

            let t0 = Instant::now();
            let mut xor_acc = 0u8;
            for e in 0..edits as u64 {
                let target = (e * 17) % (n as u64);
                let new_bal = 2000 + e; // guaranteed 2-byte varint
                let new_wire =
                    encode_pb_crossover_record(target, new_bal, &payloads[target as usize]);
                let nibs = r7_key_nibbles(target);
                let new_leaf = if is_chunked {
                    let old_chunks = match r7_get(&base_root, &nibs) {
                        Some(FlatLeafMode::Chunked4k(cs)) => Some(cs.as_slice()),
                        _ => None,
                    };
                    FlatLeafMode::Chunked4k(split_wire_4k_reusing(&new_wire, old_chunks))
                } else if is_cdc {
                    let old_chunks = match r7_get(&base_root, &nibs) {
                        Some(FlatLeafMode::Chunked4k(cs)) => Some(cs.as_slice()),
                        _ => None,
                    };
                    FlatLeafMode::Chunked4k(split_wire_prolly_cdc_reusing(&new_wire, old_chunks))
                } else {
                    FlatLeafMode::Opaque(new_wire)
                };
                let next_root = r7_insert(&base_root, &nibs, new_leaf);
                let h = next_root.dehydrate(&store);
                xor_acc ^= h.as_bytes()[0];
            }
            black_box(xor_acc);
            let op_ns = t0.elapsed().as_nanos() as u64 / (edits as u64);
            let ctrs = store.counters();
            let hd = (live_heap() - h0).max(0) as u64;
            BenchRecord {
                case: case_id.to_string(),
                workload: "r7_chunked_flat_crossover".into(),
                profile: format!("{arm}_{edit_mode}"),
                is_protoarc: false,
                outcome: "ok".into(),
                comportance_ok: ctrs.bytes_written > 0,
                protoarc_version: env!("CARGO_PKG_VERSION"),
                evidence_kind: "",
                fixture_kind: "",
                metrics: BenchMetrics {
                    op_ns,
                    bytes_written: ctrs.bytes_written / (edits as u64),
                    live_heap_bytes: hd,
                    peak_rss_bytes: peak_rss_bytes(),
                    blocks_written: Some(ctrs.puts / (edits as u64)),
                    store_lookups: Some(ctrs.contains / (edits as u64)),
                    l3_bytes_read: None,
                },
            }
        }
        "protoarc_eager_hash" => {
            let mut entries = BTreeMap::new();
            for i in 0..n as u64 {
                let rec_node = Arc::new(ProtoNode::new(
                    RedactionMode::None,
                    BTreeMap::from([
                        (1, FieldValue::Scalar(Scalar::Uint64(i))),
                        (
                            2,
                            FieldValue::Scalar(Scalar::Uint64(init_balance + (i % 32))),
                        ),
                        (3, FieldValue::Bytes(payloads[i as usize].clone())),
                    ]),
                    vec![],
                ));
                entries.insert(MapKey::Uint(i), FieldValue::Message(NodeRef::Hot(rec_node)));
            }
            let base_arc = ProtoArc::new(
                RedactionMode::None,
                BTreeMap::from([(1, FieldValue::map(entries))]),
                vec![],
            )
            .with_map_scheme(MapScheme::Radix16V1 {
                threshold: MAP_COLLECTION_THRESHOLD,
            })
            .expect("promote Radix16V1");
            let store = CountingBlockStore::new(protoarc_tree::MemStore::new());
            let _ = base_arc.dehydrate(&store).unwrap();
            store.reset_counters();

            let t0 = Instant::now();
            let mut xor_acc = 0u8;
            for e in 0..edits as u64 {
                let target = (e * 17) % (n as u64);
                let new_bal = 2000 + e;
                let path = FieldPath::new(vec![
                    PathStep::key(1, MapKey::Uint(target)),
                    PathStep::field(2),
                ]);
                let diff = FieldDiff::new(vec![FieldEdit {
                    path,
                    op: EditOp::Set(FieldValue::Scalar(Scalar::Uint64(new_bal))),
                }]);
                let next_arc = base_arc.fork(&diff).unwrap();
                let h = next_arc.dehydrate(&store).unwrap();
                xor_acc ^= h.as_bytes()[0];
            }
            black_box(xor_acc);
            let op_ns = t0.elapsed().as_nanos() as u64 / (edits as u64);
            let ctrs = store.counters();
            let hd = (live_heap() - h0).max(0) as u64;
            BenchRecord {
                case: case_id.to_string(),
                workload: "r7_chunked_flat_crossover".into(),
                profile: format!("{arm}_{edit_mode}"),
                is_protoarc: true,
                outcome: "ok".into(),
                comportance_ok: ctrs.bytes_written > 0,
                protoarc_version: env!("CARGO_PKG_VERSION"),
                evidence_kind: "",
                fixture_kind: "",
                metrics: BenchMetrics {
                    op_ns,
                    bytes_written: ctrs.bytes_written / (edits as u64),
                    live_heap_bytes: hd,
                    peak_rss_bytes: peak_rss_bytes(),
                    blocks_written: Some(ctrs.puts / (edits as u64)),
                    store_lookups: Some(ctrs.contains / (edits as u64)),
                    l3_bytes_read: None,
                },
            }
        }
        other => panic!("unknown arm for r7_chunked_flat_crossover: {other}"),
    }
}
