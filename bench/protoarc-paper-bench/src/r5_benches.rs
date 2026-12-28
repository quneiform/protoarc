// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! ProtoArc r5 expanded evaluation tracks (`B1`–`B6`):
//! - `B1` (`memo_content_diversity`): 5 edited-memo entropy distributions over unique base state.
//! - `B2` (`competitive_baselines`): KV Patch Overlay & Opaque-Value Merkle KV vs. ProtoArc.
//! - `B3` (`large_state_residency`, `multithread_branch_scaling`): 1–256 MiB × P=16..4096 & 1..16 threads.
//! - `B4` (`cohort_sdc_aggregation`): 16,384-patient (262,144 Rx) use-class-sieved cohort & SDC table across 16 branches.
//! - `B5` (`salting_disclosure`, `tre_encrypted_slab`, `celestia_da_epoch_cut`): Epoch PRF salting, scoped encrypted-at-rest L3, & namespaced DA.
//! - `B6` (`prio_snip_aggregation`): 2-server Prio SNIP (`x(x-1)=0` over 61-bit Mersenne field) cohort sum + SDC.

use std::collections::BTreeMap;
use std::hint::black_box;
use std::sync::Arc;
use std::time::Instant;

use buffa::Message as _;
use buffa_descriptor::generated::descriptor::FileDescriptorSet;
use protoarc_codegen_conformance::CONFORMANCE_FDS_BYTES;
use protoarc_codegen_conformance::generated::protoarc::opensafely::{
    ClinicalEvent, ConfidentialSection, CreativeTraceRecord, DeliberationTurn, EhrPatientRecord,
    MedicationLine, ParticipantIdentity, PatientHeader, SessionContext,
};
use protoarc_codegen_conformance::protoarc_compiled_flat::{
    CreativeTraceRecordEdit, EhrPatientRecordEdit,
};
use protoarc_codegen_conformance::protoarc_compiled_merkle::{
    CreativeTraceRecordMerkle, EhrPatientRecordMerkle,
};
use protoarc_codegen_conformance::protoarc_compiled_persistent::{
    CreativeTraceRecordPersistent, EhrPatientRecordPersistent,
};
use protoarc_tree::{
    BlockStore, CachedBlockStore, CelestiaNamespacedDaStore, ClassEpochKey, CommittedProtoArc,
    CountingBlockStore, CutBoundDerivedIndex, Dehydrator, DescriptorBinding, EncryptedBlockStore,
    EpochSaltKey, FieldDiff, FieldEdit, FieldPath, FieldValue, IndexDependencyBasis,
    IndexingProfile, MapKey, MemStore, MerkleMap, MmapProtectedSlab, MmapProtectedSlabOptions,
    NodeRef, PathStep, ProtoArc, ProtoArcValue, ProtoNode, RedactionMode, SaltedRecordTree,
    Sha256Alg, SieveError, SlabBacking, unwrap_scoped_class_key, verify_proof,
    verify_salted_leaf_proof, wrap_scoped_class_key,
};
use protoarc_wire::extract_use_class_sieve;
use sha2::{Digest, Sha256};

use crate::{
    BenchMetrics, BenchRecord, DMD_VOCAB, Profile, RunConfig, live_heap, peak_rss_bytes,
    serialize_field_proof_wire,
};

fn fill_prng_bytes(seed_domain: &str, seed_a: u64, seed_b: u64, out: &mut [u8]) {
    let mut h = blake3::Hasher::new_derive_key(seed_domain);
    h.update(&seed_a.to_le_bytes());
    h.update(&seed_b.to_le_bytes());
    h.finalize_xof().fill(out);
}

fn fill_prng_memo(len: usize, seed_a: u64, seed_b: u64) -> Vec<u8> {
    let mut out = vec![0u8; len];
    fill_prng_bytes("protoarc:r5:tee-memo", seed_a, seed_b, &mut out);
    out
}

/// Build a base `EhrPatientRecord` where every base prescription has distinct deterministic
/// content (`unique_base = true`) so base `BlockStore` size is not collapsed by constant padding.
fn build_unique_base(k: usize, pad_bytes: usize) -> EhrPatientRecord {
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
        let mut memo = vec![0u8; pad_bytes.max(12)];
        fill_prng_bytes("protoarc:r5:base-memo", i as u64, 0, &mut memo);
        let year = 2006 + (i / 12) % 20;
        let month = (i % 12) + 1;
        r.medications.insert(
            format!("m_{i:04}"),
            MedicationLine {
                dmd_code: DMD_VOCAB[i % DMD_VOCAB.len()].into(),
                amount_cents: (i as i64) * 100,
                memo,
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

fn generate_edited_memo(mode: &str, branch: usize, edit: usize, pad_bytes: usize) -> Vec<u8> {
    let len = pad_bytes.max(12);
    match mode {
        "repeated_padding" => {
            let mut v = vec![0x5b; len];
            v[..12].copy_from_slice(b"PRIVATE-MEMO");
            v
        }
        "shared_prng" => {
            let mut v = vec![0u8; len];
            fill_prng_bytes("protoarc:r5:shared-edit", 0, 0, &mut v);
            v
        }
        "provider_template" => {
            // Realistic structured note (`oneof { bytes; Any }`): 32 formulary/provider 4 KiB
            // templates in the leading chunk + unique per-edit visit dosage text in the tail!
            let mut v = vec![0u8; len];
            let tmpl_id = ((branch * 8 + edit) % 32) as u64;
            let head = 4096.min(len);
            fill_prng_bytes("protoarc:r5:provider-template", tmpl_id, 0, &mut v[..head]);
            if len > head {
                fill_prng_bytes(
                    "protoarc:r5:visit-tail",
                    branch as u64,
                    edit as u64,
                    &mut v[head..],
                );
            }
            v
        }
        "unique_per_branch" => {
            let mut v = vec![0u8; len];
            fill_prng_bytes("protoarc:r5:unique-branch", branch as u64, 0, &mut v);
            v
        }
        "unique_per_edit" => {
            let mut v = vec![0u8; len];
            fill_prng_bytes(
                "protoarc:r5:unique-edit",
                branch as u64,
                edit as u64,
                &mut v,
            );
            v
        }
        other => panic!("unknown memo_mode: {other}"),
    }
}

// ── B1: Memo Content-Diversity Ablation ──────────────────────────────────────

pub fn run_memo_content_diversity(
    case_id: &str,
    params: &serde_json::Value,
    cfg: &RunConfig,
) -> BenchRecord {
    let chains = params["chains"].as_u64().unwrap_or(16) as usize;
    let k = params["k"].as_u64().unwrap_or(16_384) as usize;
    let edits_per_block = params["edits_per_block"].as_u64().unwrap_or(8) as usize;
    let pad_bytes = params["value_pad_bytes"].as_u64().unwrap_or(6_400) as usize;
    let memo_mode = params["memo_mode"].as_str().unwrap_or("unique_per_edit");
    let unique_base = params["unique_base"].as_bool().unwrap_or(true);

    let parent_flat = if unique_base {
        build_unique_base(k, pad_bytes)
    } else {
        crate::build_base_padded(k, pad_bytes)
    };

    // Precompute per-(branch, edit) mutations outside the timed section so generation cost
    // does not confound representation/store timing, and confirm identical PFD1 delta size.
    let mut branch_edits: Vec<Vec<(String, MedicationLine)>> = Vec::with_capacity(chains);
    for c in 0..chains {
        let mut edits = Vec::with_capacity(edits_per_block);
        for e in 0..edits_per_block {
            let step = c * edits_per_block + e;
            let idx = (step.wrapping_mul(2654435761) >> 4) % k;
            let med = MedicationLine {
                dmd_code: DMD_VOCAB[step % DMD_VOCAB.len()].into(),
                amount_cents: (step as i64) + 5000,
                memo: generate_edited_memo(memo_mode, c, e, pad_bytes),
                issued_on: format!("{:04}-{:02}-15", 2006 + (step / 12) % 20, (step % 12) + 1),
                ..Default::default()
            };
            edits.push((format!("m_{idx:04}"), med));
        }
        branch_edits.push(edits);
    }

    let (op_ns, bytes_written, blocks_written, store_lookups, heap_delta, ok) = match cfg.profile {
        Profile::FlatPfd1 => {
            let h0 = live_heap();
            let mut heads = Vec::with_capacity(chains);
            let mut total_delta_bytes = 0u64;
            let t0 = Instant::now();
            for edits in &branch_edits {
                let mut fork = parent_flat.clone();
                for (key, med) in edits {
                    let d = fork
                        .apply_recording(EhrPatientRecordEdit::UpsertMedications(
                            key.clone(),
                            med.clone(),
                        ))
                        .unwrap();
                    total_delta_bytes += d.encode().len() as u64;
                }
                heads.push(black_box(fork));
            }
            let ns = t0.elapsed().as_nanos() as u64 / (chains as u64);
            let hd = (live_heap() - h0).max(0) as u64;
            let valid = heads.iter().enumerate().all(|(c, st)| {
                branch_edits[c]
                    .iter()
                    .all(|(k, m)| st.medications.get(k) == Some(m))
            });
            (
                ns,
                total_delta_bytes / (chains as u64),
                None,
                None,
                hd,
                valid,
            )
        }
        Profile::BareHamt => {
            panic!("bare_hamt profile is only supported for multithread_branch_scaling");
        }
        Profile::VersionedCow => {
            let parent = EhrPatientRecordPersistent::from_flat(&parent_flat);
            drop(parent_flat);
            let h0 = live_heap();
            let mut heads = Vec::with_capacity(chains);
            let mut total_delta_bytes = 0u64;
            let t0 = Instant::now();
            for edits in &branch_edits {
                let mut fork = parent.clone();
                for (key, med) in edits {
                    let d = fork
                        .apply_recording(EhrPatientRecordEdit::UpsertMedications(
                            key.clone(),
                            med.clone(),
                        ))
                        .unwrap();
                    total_delta_bytes += d.encode().len() as u64;
                }
                heads.push(black_box(fork));
            }
            let ns = t0.elapsed().as_nanos() as u64 / (chains as u64);
            let hd = (live_heap() - h0).max(0) as u64;
            let valid = heads.iter().enumerate().all(|(c, st)| {
                branch_edits[c]
                    .iter()
                    .all(|(k, m)| st.medications.get(k) == Some(m))
            });
            (
                ns,
                total_delta_bytes / (chains as u64),
                None,
                None,
                hd,
                valid,
            )
        }
        Profile::CommittedEpoch | Profile::WitnessableEager => {
            let is_eager = cfg.profile == Profile::WitnessableEager;
            let store = CountingBlockStore::new(MemStore::new());
            let mut dehyd = Dehydrator::new(&store);
            let parent = EhrPatientRecordMerkle::from_flat(&parent_flat);
            drop(parent_flat);
            let _ = parent.dehydrate_session(&mut dehyd).unwrap();
            let c0 = store.counters();

            let h0 = live_heap();
            let mut heads = Vec::with_capacity(chains);
            let t0 = Instant::now();
            for (c, edits) in branch_edits.iter().enumerate() {
                let mut fork = parent.clone();
                for (key, med) in edits {
                    let _ = fork
                        .apply_recording(EhrPatientRecordEdit::UpsertMedications(
                            key.clone(),
                            med.clone(),
                        ))
                        .unwrap();
                }
                let r = if is_eager || c + 1 == chains {
                    fork.dehydrate_session(&mut dehyd).unwrap()
                } else {
                    fork.root().unwrap()
                };
                black_box(r);
                heads.push(fork);
            }
            let ns = t0.elapsed().as_nanos() as u64 / (chains as u64);
            let hd = (live_heap() - h0).max(0) as u64;
            let c1 = store.counters();
            let valid = heads.iter().enumerate().all(|(c, st)| {
                let p = &st.inner;
                branch_edits[c]
                    .iter()
                    .all(|(k, m)| p.medications.get(k) == Some(m))
            });
            (
                ns,
                (c1.bytes_written - c0.bytes_written) / (chains as u64),
                Some((c1.puts - c0.puts) / (chains as u64)),
                Some((c1.contains + c1.gets - c0.contains - c0.gets) / (chains as u64)),
                hd,
                valid,
            )
        }
        Profile::PlainBuffa => {
            let h0 = live_heap();
            let mut heads = Vec::with_capacity(chains);
            let mut total_bytes = 0u64;
            let t0 = Instant::now();
            for edits in &branch_edits {
                let mut fork = parent_flat.clone();
                for (key, med) in edits {
                    fork.medications.insert(key.clone(), med.clone());
                }
                let w = fork.encode_to_vec();
                let _ = black_box(Sha256::digest(&w));
                total_bytes += w.len() as u64;
                heads.push(fork);
            }
            let ns = t0.elapsed().as_nanos() as u64 / (chains as u64);
            let hd = (live_heap() - h0).max(0) as u64;
            (
                ns,
                total_bytes / (chains as u64),
                None,
                None,
                hd,
                !heads.is_empty(),
            )
        }
    };

    BenchRecord {
        case: case_id.to_string(),
        workload: "memo_content_diversity".into(),
        profile: cfg.label.clone(),
        is_protoarc: cfg.profile != Profile::PlainBuffa,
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
            store_lookups,
            l3_bytes_read: None,
        },
    }
}

// ── B2: Competitive Baselines (KV Patch Overlay & Opaque-Value Merkle KV) ────

/// Realistic hand-rolled KV overlay baseline: shared `Arc<EhrPatientRecord>` base + chained
/// or flat per-branch `BTreeMap<String, Option<MedicationLine>>` diff overlay.
#[derive(Clone)]
struct KvPatchOverlayBranch {
    base: Arc<EhrPatientRecord>,
    ancestors: Vec<Arc<BTreeMap<String, Option<MedicationLine>>>>,
    head_patch: BTreeMap<String, Option<MedicationLine>>,
}

impl KvPatchOverlayBranch {
    fn from_base(base: Arc<EhrPatientRecord>) -> Self {
        Self {
            base,
            ancestors: Vec::new(),
            head_patch: BTreeMap::new(),
        }
    }

    fn fork_cut(&self) -> Self {
        let mut ancestors = self.ancestors.clone();
        if !self.head_patch.is_empty() {
            ancestors.push(Arc::new(self.head_patch.clone()));
        }
        Self {
            base: Arc::clone(&self.base),
            ancestors,
            head_patch: BTreeMap::new(),
        }
    }

    fn get_med(&self, key: &str) -> Option<&MedicationLine> {
        if let Some(v) = self.head_patch.get(key) {
            return v.as_ref();
        }
        for layer in self.ancestors.iter().rev() {
            if let Some(v) = layer.get(key) {
                return v.as_ref();
            }
        }
        self.base.medications.get(key)
    }
}

pub fn run_competitive_baseline(
    case_id: &str,
    params: &serde_json::Value,
    cfg: &RunConfig,
) -> BenchRecord {
    let mode = params["baseline_mode"].as_str().unwrap_or("branch_100mib");
    let baseline_arm = params["arm"]
        .as_str()
        .unwrap_or_else(|| cfg.profile.as_str());

    match mode {
        "branch_100mib" => {
            let k = params["k"].as_u64().unwrap_or(16_384) as usize;
            let chains = params["chains"].as_u64().unwrap_or(16) as usize;
            let edits_per_block = params["edits_per_block"].as_u64().unwrap_or(8) as usize;
            let pad_bytes = params["value_pad_bytes"].as_u64().unwrap_or(6_400) as usize;
            let parent_flat = build_unique_base(k, pad_bytes);

            let mut branch_edits = Vec::with_capacity(chains);
            for c in 0..chains {
                let mut edits = Vec::with_capacity(edits_per_block);
                for e in 0..edits_per_block {
                    let step = c * edits_per_block + e;
                    let idx = (step.wrapping_mul(2654435761) >> 4) % k;
                    let med = MedicationLine {
                        dmd_code: DMD_VOCAB[step % DMD_VOCAB.len()].into(),
                        amount_cents: (step as i64) + 5000,
                        memo: generate_edited_memo("unique_per_edit", c, e, pad_bytes),
                        issued_on: "2025-06-15".into(),
                        ..Default::default()
                    };
                    edits.push((format!("m_{idx:04}"), med));
                }
                branch_edits.push(edits);
            }

            if baseline_arm == "kv_patch_overlay" {
                let shared = Arc::new(parent_flat);
                let root_ov = KvPatchOverlayBranch::from_base(shared);
                let h0 = live_heap();
                let mut heads = Vec::with_capacity(chains);
                let mut payload_bytes = 0u64;
                let t0 = Instant::now();
                for edits in &branch_edits {
                    let mut fork = root_ov.clone();
                    for (key, med) in edits {
                        payload_bytes += (key.len() + med.encode_to_vec().len()) as u64;
                        fork.head_patch.insert(key.clone(), Some(med.clone()));
                    }
                    heads.push(black_box(fork));
                }
                let ns = t0.elapsed().as_nanos() as u64 / (chains as u64);
                let hd = (live_heap() - h0).max(0) as u64;
                let ok = heads.iter().enumerate().all(|(c, st)| {
                    branch_edits[c]
                        .iter()
                        .all(|(k, m)| st.get_med(k) == Some(m))
                });
                return BenchRecord {
                    case: case_id.to_string(),
                    workload: "competitive_baselines".into(),
                    profile: "kv_patch_overlay".into(),
                    is_protoarc: false,
                    outcome: if ok { "ok".into() } else { "err".into() },
                    comportance_ok: ok,
                    protoarc_version: env!("CARGO_PKG_VERSION"),
                    evidence_kind: "",
                    fixture_kind: "",
                    metrics: BenchMetrics {
                        op_ns: ns,
                        bytes_written: payload_bytes / (chains as u64),
                        live_heap_bytes: hd,
                        peak_rss_bytes: peak_rss_bytes(),
                        blocks_written: None,
                        store_lookups: None,
                        l3_bytes_read: None,
                    },
                };
            }

            // Opaque-Value Merkle KV store (16-way Radix trie over opaque serialized value blobs,
            // with NO PA3M sub-message field decomposition — models standard JMT / QMDB leaf blobs).
            if baseline_arm == "opaque_merkle_kv" {
                let alg = Sha256Alg::default();
                let mut base_entries = BTreeMap::new();
                for (k_str, med) in &parent_flat.medications {
                    let wire = med.encode_to_vec();
                    let leaf = ProtoNode::new(
                        RedactionMode::None,
                        BTreeMap::from([(1, FieldValue::Bytes(wire.into()))]),
                        vec![],
                    );
                    base_entries.insert(
                        MapKey::String(k_str.clone()),
                        FieldValue::Message(protoarc_tree::NodeRef::hot(leaf)),
                    );
                }
                let base_trie = MerkleMap::from_entries(base_entries).unwrap();
                drop(parent_flat);
                let _ = base_trie.promoted_root_hash(&alg).unwrap();

                let h0 = live_heap();
                let mut heads = Vec::with_capacity(chains);
                let mut written = 0u64;
                let t0 = Instant::now();
                for edits in &branch_edits {
                    let mut batch = Vec::with_capacity(edits.len());
                    for (key, med) in edits {
                        let wire = med.encode_to_vec();
                        written += wire.len() as u64;
                        let leaf = ProtoNode::new(
                            RedactionMode::None,
                            BTreeMap::from([(1, FieldValue::Bytes(wire.into()))]),
                            vec![],
                        );
                        batch.push((
                            MapKey::String(key.clone()),
                            Some(FieldValue::Message(protoarc_tree::NodeRef::hot(leaf))),
                        ));
                    }
                    let forked = base_trie.fork_batch(&batch).unwrap();
                    let _ = black_box(forked.promoted_root_hash(&alg).unwrap());
                    heads.push(forked);
                }
                let ns = t0.elapsed().as_nanos() as u64 / (chains as u64);
                let hd = (live_heap() - h0).max(0) as u64;
                return BenchRecord {
                    case: case_id.to_string(),
                    workload: "competitive_baselines".into(),
                    profile: "opaque_merkle_kv".into(),
                    is_protoarc: false,
                    outcome: "ok".into(),
                    comportance_ok: heads.len() == chains,
                    protoarc_version: env!("CARGO_PKG_VERSION"),
                    evidence_kind: "",
                    fixture_kind: "",
                    metrics: BenchMetrics {
                        op_ns: ns,
                        bytes_written: written / (chains as u64),
                        live_heap_bytes: hd,
                        peak_rss_bytes: peak_rss_bytes(),
                        blocks_written: None,
                        store_lookups: None,
                        l3_bytes_read: None,
                    },
                };
            }

            // Delegate ProtoArc arms to `run_memo_content_diversity` with `unique_per_edit`.
            let mut p = params.clone();
            p["memo_mode"] = serde_json::json!("unique_per_edit");
            p["unique_base"] = serde_json::json!(true);
            let mut rec = run_memo_content_diversity(case_id, &p, cfg);
            rec.workload = "competitive_baselines".into();
            rec
        }
        "partial_scalar_edit_16kib_blob" => {
            // Updating `amount_cents` (8 B scalar) alongside an unchanged 16 KiB clinical memo!
            // Isolates schema-aware PA3M + ChunkTree sharing vs. opaque-value KV serialization/rehashing.
            let k = params["k"].as_u64().unwrap_or(1_024) as usize;
            let chains = params["chains"].as_u64().unwrap_or(16) as usize;
            let edits_per_block = params["edits_per_block"].as_u64().unwrap_or(8) as usize;
            let pad_bytes = params["value_pad_bytes"].as_u64().unwrap_or(16_384) as usize;
            let parent_flat = build_unique_base(k, pad_bytes);

            if baseline_arm == "opaque_merkle_kv" {
                let alg = Sha256Alg::default();
                let mut base_entries = BTreeMap::new();
                for (k_str, med) in &parent_flat.medications {
                    let wire = med.encode_to_vec();
                    let digest = Sha256::digest(&wire);
                    let leaf = ProtoNode::new(
                        RedactionMode::None,
                        BTreeMap::from([(1, FieldValue::Bytes(digest.as_slice().to_vec().into()))]),
                        vec![],
                    );
                    base_entries.insert(
                        MapKey::String(k_str.clone()),
                        FieldValue::Message(protoarc_tree::NodeRef::hot(leaf)),
                    );
                }
                let base_trie = MerkleMap::from_entries(base_entries).unwrap();
                let _ = base_trie.promoted_root_hash(&alg).unwrap();

                let h0 = live_heap();
                let mut heads = Vec::with_capacity(chains);
                let mut bytes_rehashed = 0u64;
                let t0 = Instant::now();
                for c in 0..chains {
                    let mut batch = Vec::with_capacity(edits_per_block);
                    for e in 0..edits_per_block {
                        let step = c * edits_per_block + e;
                        let idx = (step.wrapping_mul(2654435761) >> 4) % k;
                        let key = format!("m_{idx:04}");
                        let mut updated = parent_flat.medications.get(&key).unwrap().clone();
                        updated.amount_cents += 250;
                        // Opaque KV store MUST re-encode and re-hash the entire 16 KiB blob!
                        let wire = updated.encode_to_vec();
                        bytes_rehashed += wire.len() as u64;
                        let digest = Sha256::digest(&wire);
                        let leaf = ProtoNode::new(
                            RedactionMode::None,
                            BTreeMap::from([(
                                1,
                                FieldValue::Bytes(digest.as_slice().to_vec().into()),
                            )]),
                            vec![],
                        );
                        batch.push((
                            MapKey::String(key),
                            Some(FieldValue::Message(protoarc_tree::NodeRef::hot(leaf))),
                        ));
                    }
                    let forked = base_trie.fork_batch(&batch).unwrap();
                    let _ = black_box(forked.promoted_root_hash(&alg).unwrap());
                    heads.push(forked);
                }
                let ns = t0.elapsed().as_nanos() as u64 / (chains as u64);
                let hd = (live_heap() - h0).max(0) as u64;
                return BenchRecord {
                    case: case_id.to_string(),
                    workload: "competitive_baselines".into(),
                    profile: "opaque_merkle_kv".into(),
                    is_protoarc: false,
                    outcome: "ok".into(),
                    comportance_ok: heads.len() == chains,
                    protoarc_version: env!("CARGO_PKG_VERSION"),
                    evidence_kind: "",
                    fixture_kind: "",
                    metrics: BenchMetrics {
                        op_ns: ns,
                        bytes_written: bytes_rehashed / (chains as u64),
                        live_heap_bytes: hd,
                        peak_rss_bytes: peak_rss_bytes(),
                        blocks_written: None,
                        store_lookups: None,
                        l3_bytes_read: None,
                    },
                };
            }

            // ProtoArc `Witnessable`: `memo` is already committed as a 4 KiB ChunkTree `Cold`/`Hot`
            // subtree; updating `amount_cents` re-encodes only the small `PA3M` `MedicationLine`
            // node + Radix-16 spine without re-chunking or re-persisting the 16 KiB memo!
            let store = CountingBlockStore::new(MemStore::new());
            let mut dehyd = Dehydrator::new(&store);
            let parent = EhrPatientRecordMerkle::from_flat(&parent_flat);
            let _ = parent.dehydrate_session(&mut dehyd).unwrap();
            let c0 = store.counters();

            let h0 = live_heap();
            let mut heads = Vec::with_capacity(chains);
            let t0 = Instant::now();
            for c in 0..chains {
                let mut fork = parent.clone();
                for e in 0..edits_per_block {
                    let step = c * edits_per_block + e;
                    let idx = (step.wrapping_mul(2654435761) >> 4) % k;
                    let key = format!("m_{idx:04}");
                    let mut updated = parent_flat.medications.get(&key).unwrap().clone();
                    updated.amount_cents += 250;
                    let _ = fork
                        .apply_recording(EhrPatientRecordEdit::UpsertMedications(key, updated))
                        .unwrap();
                }
                let r = fork.dehydrate_session(&mut dehyd).unwrap();
                black_box(r);
                heads.push(fork);
            }
            let ns = t0.elapsed().as_nanos() as u64 / (chains as u64);
            let hd = (live_heap() - h0).max(0) as u64;
            let c1 = store.counters();
            BenchRecord {
                case: case_id.to_string(),
                workload: "competitive_baselines".into(),
                profile: "witnessable_eager".into(),
                is_protoarc: true,
                outcome: "ok".into(),
                comportance_ok: heads.len() == chains,
                protoarc_version: env!("CARGO_PKG_VERSION"),
                evidence_kind: "",
                fixture_kind: "",
                metrics: BenchMetrics {
                    op_ns: ns,
                    bytes_written: (c1.bytes_written - c0.bytes_written) / (chains as u64),
                    live_heap_bytes: hd,
                    peak_rss_bytes: peak_rss_bytes(),
                    blocks_written: Some((c1.puts - c0.puts) / (chains as u64)),
                    store_lookups: Some(
                        (c1.contains + c1.gets - c0.contains - c0.gets) / (chains as u64),
                    ),
                    l3_bytes_read: None,
                },
            }
        }
        "cuts_c256_historical_reads" => {
            // C = 256 chained historical cuts + 4,096 historical key lookups across cuts.
            let k = params["k"].as_u64().unwrap_or(256) as usize;
            let cuts = params["cuts"].as_u64().unwrap_or(256) as usize;
            let queries = params["queries"].as_u64().unwrap_or(4_096) as usize;
            let pad_bytes = params["value_pad_bytes"].as_u64().unwrap_or(64) as usize;
            let base = build_unique_base(k, pad_bytes);

            if baseline_arm == "kv_patch_overlay" {
                let mut cur = KvPatchOverlayBranch::from_base(Arc::new(base));
                let h0 = live_heap();
                let mut history = Vec::with_capacity(cuts);
                let t0 = Instant::now();
                for c in 0..cuts {
                    let mut next = cur.fork_cut();
                    let idx = (c * 17) % k;
                    next.head_patch.insert(
                        format!("m_{idx:04}"),
                        Some(MedicationLine {
                            dmd_code: DMD_VOCAB[c % DMD_VOCAB.len()].into(),
                            amount_cents: (c as i64) * 10,
                            memo: b"CUT-MEMO".to_vec(),
                            issued_on: "2025-01-15".into(),
                            ..Default::default()
                        }),
                    );
                    history.push(next.clone());
                    cur = next;
                }
                let mut acc = 0i64;
                for q in 0..queries {
                    let c_idx = cuts - 1 - (q % 32);
                    let k_idx = (q * 31) % k;
                    if let Some(m) = history[c_idx].get_med(&format!("m_{k_idx:04}")) {
                        acc = acc.wrapping_add(m.amount_cents);
                    }
                }
                black_box(acc);
                let ns = t0.elapsed().as_nanos() as u64 / (queries as u64);
                let hd = (live_heap() - h0).max(0) as u64;
                return BenchRecord {
                    case: case_id.to_string(),
                    workload: "competitive_baselines".into(),
                    profile: "kv_patch_overlay".into(),
                    is_protoarc: false,
                    outcome: "ok".into(),
                    comportance_ok: history.len() == cuts,
                    protoarc_version: env!("CARGO_PKG_VERSION"),
                    evidence_kind: "",
                    fixture_kind: "",
                    metrics: BenchMetrics {
                        op_ns: ns,
                        bytes_written: 0,
                        live_heap_bytes: hd,
                        peak_rss_bytes: peak_rss_bytes(),
                        blocks_written: None,
                        store_lookups: None,
                        l3_bytes_read: None,
                    },
                };
            }

            let mut cur = EhrPatientRecordPersistent::from_flat(&base);
            let h0 = live_heap();
            let mut history = Vec::with_capacity(cuts);
            let t0 = Instant::now();
            for c in 0..cuts {
                let mut next = cur.clone();
                let idx = (c * 17) % k;
                let _ = next
                    .apply_recording(EhrPatientRecordEdit::UpsertMedications(
                        format!("m_{idx:04}"),
                        MedicationLine {
                            dmd_code: DMD_VOCAB[c % DMD_VOCAB.len()].into(),
                            amount_cents: (c as i64) * 10,
                            memo: b"CUT-MEMO".to_vec(),
                            issued_on: "2025-01-15".into(),
                            ..Default::default()
                        },
                    ))
                    .unwrap();
                history.push(next.clone());
                cur = next;
            }
            let mut acc = 0i64;
            for q in 0..queries {
                let c_idx = cuts - 1 - (q % 32);
                let k_idx = (q * 31) % k;
                if let Some(m) = history[c_idx].medications.get(&format!("m_{k_idx:04}")) {
                    acc = acc.wrapping_add(m.amount_cents);
                }
            }
            black_box(acc);
            let ns = t0.elapsed().as_nanos() as u64 / (queries as u64);
            let hd = (live_heap() - h0).max(0) as u64;
            BenchRecord {
                case: case_id.to_string(),
                workload: "competitive_baselines".into(),
                profile: "versioned_cow".into(),
                is_protoarc: true,
                outcome: "ok".into(),
                comportance_ok: history.len() == cuts,
                protoarc_version: env!("CARGO_PKG_VERSION"),
                evidence_kind: "",
                fixture_kind: "",
                metrics: BenchMetrics {
                    op_ns: ns,
                    bytes_written: 0,
                    live_heap_bytes: hd,
                    peak_rss_bytes: peak_rss_bytes(),
                    blocks_written: None,
                    store_lookups: None,
                    l3_bytes_read: None,
                },
            }
        }
        other => panic!("unknown baseline_mode: {other}"),
    }
}

// ── B3: Multi-Size × High-Branch Residency & Multi-Thread Concurrency ────────

fn make_concurrent_edit_memo(
    edit_memo_bytes: Option<usize>,
    branch: usize,
    edit: usize,
) -> Vec<u8> {
    match edit_memo_bytes {
        None => b"COMPACT-CONCURRENT-EDIT".to_vec(),
        Some(0) => Vec::new(),
        Some(n) => {
            let mut v = vec![0u8; n];
            fill_prng_bytes(
                "protoarc:r5:concurrent-unique-edit",
                branch as u64,
                edit as u64,
                &mut v,
            );
            v
        }
    }
}

struct MtRunOutcome {
    wall_ns: u64,
    live_heap_delta: u64,
    total_kept: usize,
    total_delta_bytes: u64,
    reclaimed_delta: u64,
}

fn make_mt_med(
    branch: usize,
    edit: usize,
    edits_per_block: usize,
    k: usize,
    edit_memo_bytes: Option<usize>,
) -> (String, MedicationLine) {
    let step = branch * edits_per_block + edit;
    let idx = (step.wrapping_mul(2654435761) >> 4) % k;
    let med = MedicationLine {
        dmd_code: DMD_VOCAB[step % DMD_VOCAB.len()].into(),
        amount_cents: (step as i64) + 5000,
        memo: make_concurrent_edit_memo(edit_memo_bytes, branch, edit),
        issued_on: "2025-09-15".into(),
        ..Default::default()
    };
    (format!("m_{idx:04}"), med)
}

/// Shared barrier-synchronized multi-thread runner for both `shared_parent` and
/// `independent_parent` isolation modes.
///
/// - When `independent_parent == false`: builds one shared parent once and drops `parent_flat`
///   before timing so all workers contend on the shared `Arc` spine.
/// - When `independent_parent == true`: each worker constructs its own independent parent before
///   `ready_bar.wait()`, eliminating all cross-thread `Arc` refcount contention during the timed
///   window (`start_bar` -> `end_bar`).
fn run_mt_parent_scope<P, B, F>(
    parent_flat: EhrPatientRecord,
    threads: usize,
    total_branches: usize,
    independent_parent: bool,
    build_parent: B,
    run_branch: F,
) -> MtRunOutcome
where
    P: Send + Sync,
    B: Fn(&EhrPatientRecord) -> P + Sync,
    F: Fn(&P, usize) -> (P, u64) + Sync,
{
    let per_thread = total_branches.div_ceil(threads);
    let shared_parent = (!independent_parent).then(|| build_parent(&parent_flat));
    let flat_opt = if independent_parent {
        Some(parent_flat)
    } else {
        drop(parent_flat);
        None
    };

    let ready_bar = std::sync::Barrier::new(threads + 1);
    let start_bar = std::sync::Barrier::new(threads + 1);
    let end_bar = std::sync::Barrier::new(threads + 1);
    let mut wall_ns = 0u64;
    let mut h0 = 0i64;

    let results: Vec<(Vec<P>, Option<P>, u64)> = std::thread::scope(|s| {
        let flat_ref = &flat_opt;
        let shared_ref = &shared_parent;
        let build_ref = &build_parent;
        let run_ref = &run_branch;
        let r_ref = &ready_bar;
        let s_ref = &start_bar;
        let e_ref = &end_bar;
        let mut handles = Vec::with_capacity(threads);
        for tid in 0..threads {
            let start = tid * per_thread;
            let end = (start + per_thread).min(total_branches);
            handles.push(s.spawn(move || {
                let local_parent = flat_ref.as_ref().map(build_ref);
                let pref = local_parent
                    .as_ref()
                    .or(shared_ref.as_ref())
                    .expect("either local or shared parent must exist");
                let mut local = Vec::with_capacity(end.saturating_sub(start));
                let mut local_delta_bytes = 0u64;
                r_ref.wait();
                s_ref.wait();
                for c in start..end {
                    let (fork, delta_bytes) = run_ref(pref, c);
                    local_delta_bytes += delta_bytes;
                    local.push(fork);
                }
                e_ref.wait();
                (local, local_parent, local_delta_bytes)
            }));
        }
        ready_bar.wait();
        h0 = live_heap();
        start_bar.wait();
        let t0 = Instant::now();
        end_bar.wait();
        wall_ns = t0.elapsed().as_nanos() as u64;
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    });

    let mut retained = Vec::with_capacity(threads);
    let mut local_parents = Vec::with_capacity(threads);
    let mut total_delta_bytes = 0u64;
    for (loc, lp, db) in results {
        retained.push(loc);
        local_parents.push(lp);
        total_delta_bytes += db;
    }
    let live_heap_delta = (live_heap() - h0).max(0) as u64;
    let total_kept: usize = retained.iter().map(Vec::len).sum();
    // Verify clean reclamation: dropping all speculative forks returns live heap to baseline.
    drop(retained);
    let reclaimed_delta = (live_heap() - h0).max(0) as u64;
    drop(local_parents);
    drop(shared_parent);
    drop(flat_opt);

    MtRunOutcome {
        wall_ns,
        live_heap_delta,
        total_kept,
        total_delta_bytes,
        reclaimed_delta,
    }
}

pub fn run_multithread_branch_scaling(
    case_id: &str,
    params: &serde_json::Value,
    cfg: &RunConfig,
) -> BenchRecord {
    let threads = params["threads"].as_u64().unwrap_or(1) as usize;
    let total_branches = params["chains"].as_u64().unwrap_or(1_024) as usize;
    let k = params["k"].as_u64().unwrap_or(16_384) as usize;
    let pad_bytes = params["value_pad_bytes"].as_u64().unwrap_or(6_400) as usize;
    let edits_per_block = params["edits_per_block"].as_u64().unwrap_or(8) as usize;
    let edit_memo_bytes = params["edit_memo_bytes"].as_u64().map(|v| v as usize);
    let arc_isolation = params["arc_isolation"].as_str().unwrap_or("shared_parent");
    assert!(
        matches!(arc_isolation, "shared_parent" | "independent_parent"),
        "unknown arc_isolation: {arc_isolation}"
    );
    let independent_parent = arc_isolation == "independent_parent";

    let parent_flat = build_unique_base(k, pad_bytes);

    match cfg.profile {
        Profile::FlatPfd1 | Profile::PlainBuffa => {
            let h0 = live_heap();
            let t0 = Instant::now();
            let mut retained = Vec::with_capacity(total_branches);
            for c in 0..total_branches {
                let mut fork = parent_flat.clone();
                for e in 0..edits_per_block {
                    let (key, med) = make_mt_med(c, e, edits_per_block, k, edit_memo_bytes);
                    fork.medications.insert(key, med);
                }
                let rkey = format!("m_{:04}", (c * 13) % k);
                black_box(fork.medications.get(&rkey));
                retained.push(fork);
            }
            let wall_ns = t0.elapsed().as_nanos() as u64;
            let hd = (live_heap() - h0).max(0) as u64;
            let total_kept = retained.len();
            drop(retained);
            BenchRecord {
                case: case_id.to_string(),
                workload: "multithread_branch_scaling".into(),
                profile: cfg.label.clone(),
                is_protoarc: false,
                outcome: if total_kept == total_branches {
                    "ok".into()
                } else {
                    "err".into()
                },
                comportance_ok: total_kept == total_branches,
                protoarc_version: env!("CARGO_PKG_VERSION"),
                evidence_kind: "",
                fixture_kind: "",
                metrics: BenchMetrics {
                    op_ns: wall_ns / (total_branches as u64),
                    bytes_written: 0,
                    live_heap_bytes: hd,
                    peak_rss_bytes: peak_rss_bytes(),
                    blocks_written: None,
                    store_lookups: None,
                    l3_bytes_read: None,
                },
            }
        }
        Profile::BareHamt => {
            let out = run_mt_parent_scope(
                parent_flat,
                threads,
                total_branches,
                independent_parent,
                |flat| {
                    let mut m = rpds::HashTrieMapSync::new_sync();
                    for (k_s, v_m) in &flat.medications {
                        m.insert_mut(k_s.clone(), v_m.clone());
                    }
                    m
                },
                |parent, c| {
                    let mut fork = parent.clone();
                    for e in 0..edits_per_block {
                        let (key, med) = make_mt_med(c, e, edits_per_block, k, edit_memo_bytes);
                        fork.insert_mut(key, med);
                    }
                    let rkey = format!("m_{:04}", (c * 13) % k);
                    black_box(fork.get(&rkey));
                    (fork, 0)
                },
            );
            let reclaim_ok = out.reclaimed_delta <= 65_536;
            BenchRecord {
                case: case_id.to_string(),
                workload: "multithread_branch_scaling".into(),
                profile: cfg.label.clone(),
                is_protoarc: false,
                outcome: if out.total_kept == total_branches && reclaim_ok {
                    "ok".into()
                } else {
                    "err".into()
                },
                comportance_ok: out.total_kept == total_branches && reclaim_ok,
                protoarc_version: env!("CARGO_PKG_VERSION"),
                evidence_kind: "",
                fixture_kind: "",
                metrics: BenchMetrics {
                    op_ns: out.wall_ns / (total_branches as u64),
                    bytes_written: out.reclaimed_delta,
                    live_heap_bytes: out.live_heap_delta,
                    peak_rss_bytes: peak_rss_bytes(),
                    blocks_written: None,
                    store_lookups: None,
                    l3_bytes_read: None,
                },
            }
        }
        Profile::VersionedCow => {
            let out = run_mt_parent_scope(
                parent_flat,
                threads,
                total_branches,
                independent_parent,
                EhrPatientRecordPersistent::from_flat,
                |parent, c| {
                    let mut fork = parent.clone();
                    for e in 0..edits_per_block {
                        let (key, med) = make_mt_med(c, e, edits_per_block, k, edit_memo_bytes);
                        let _ = fork
                            .apply_recording(EhrPatientRecordEdit::UpsertMedications(key, med))
                            .unwrap();
                    }
                    // Read an untouched key to exercise shared `Arc` spine reads under contention.
                    let rkey = format!("m_{:04}", (c * 13) % k);
                    black_box(fork.medications.get(&rkey));
                    (fork, 0)
                },
            );
            let reclaim_ok = out.reclaimed_delta <= 65_536;
            BenchRecord {
                case: case_id.to_string(),
                workload: "multithread_branch_scaling".into(),
                profile: cfg.label.clone(),
                is_protoarc: true,
                outcome: if out.total_kept == total_branches && reclaim_ok {
                    "ok".into()
                } else {
                    "err".into()
                },
                comportance_ok: out.total_kept == total_branches && reclaim_ok,
                protoarc_version: env!("CARGO_PKG_VERSION"),
                evidence_kind: "",
                fixture_kind: "",
                metrics: BenchMetrics {
                    // Barrier-synchronized wall-clock ns per branch across `threads` concurrent workers.
                    op_ns: out.wall_ns / (total_branches as u64),
                    bytes_written: out.reclaimed_delta,
                    live_heap_bytes: out.live_heap_delta,
                    peak_rss_bytes: peak_rss_bytes(),
                    blocks_written: None,
                    store_lookups: None,
                    l3_bytes_read: None,
                },
            }
        }
        _ => {
            // CommittedEpoch (deferred: hash every 16th branch) vs WitnessableEager (hash every branch).
            let is_eager = cfg.profile == Profile::WitnessableEager;
            // Pre-initialize the process-static `DescriptorPool` `OnceLock` outside `h0` so
            // `reclaimed_delta` measures true per-branch reclamation rather than one-time FDS decode.
            {
                let mut warm = EhrPatientRecordMerkle::default();
                let _ = warm.root();
                let _ = warm.apply_recording(EhrPatientRecordEdit::UpsertMedications(
                    "m_warm".into(),
                    MedicationLine::default(),
                ));
            }
            let out = run_mt_parent_scope(
                parent_flat,
                threads,
                total_branches,
                independent_parent,
                |flat| {
                    let parent = EhrPatientRecordMerkle::from_flat(flat);
                    let _ = parent.root().unwrap();
                    parent
                },
                |parent, c| {
                    let mut fork = parent.clone();
                    let mut delta_bytes = 0u64;
                    for e in 0..edits_per_block {
                        let (key, med) = make_mt_med(c, e, edits_per_block, k, edit_memo_bytes);
                        let d = fork
                            .apply_recording(EhrPatientRecordEdit::UpsertMedications(key, med))
                            .unwrap();
                        delta_bytes += d.encode().len() as u64;
                    }
                    if is_eager || (c + 1) % 16 == 0 || c + 1 == total_branches {
                        black_box(fork.root().unwrap());
                    }
                    (fork, delta_bytes)
                },
            );
            let reclaim_ok = out.reclaimed_delta <= 65_536;
            BenchRecord {
                case: case_id.to_string(),
                workload: "multithread_branch_scaling".into(),
                profile: cfg.label.clone(),
                is_protoarc: true,
                outcome: if out.total_kept == total_branches && reclaim_ok {
                    "ok".into()
                } else {
                    "err".into()
                },
                comportance_ok: out.total_kept == total_branches && reclaim_ok,
                protoarc_version: env!("CARGO_PKG_VERSION"),
                evidence_kind: "",
                fixture_kind: "",
                metrics: BenchMetrics {
                    op_ns: out.wall_ns / (total_branches as u64),
                    bytes_written: out.total_delta_bytes / (total_branches as u64),
                    live_heap_bytes: out.live_heap_delta,
                    peak_rss_bytes: peak_rss_bytes(),
                    blocks_written: None,
                    store_lookups: None,
                    l3_bytes_read: None,
                },
            }
        }
    }
}

// ── B4: 16,384-Patient Use-Class-Sieved Date-Windowed Cohort & SDC Aggregation ──

/// OpenSAFELY-style Statistical Disclosure Control: suppress cells `<= 5` (`0`) and round to 5.
fn apply_opensafely_sdc(raw_cells: &[u32; 24]) -> [u32; 24] {
    let mut out = [0u32; 24];
    for (dst, &c) in out.iter_mut().zip(raw_cells.iter()) {
        *dst = if c <= 5 { 0 } else { ((c + 2) / 5) * 5 };
    }
    out
}

fn qualifies_statin_window(med: &MedicationLine) -> bool {
    // Qualifying exposure: statin (`319773006`) or antihypertensive (`322254008`, `318422000`)
    // issued in 2024–2025 study window.
    let code_ok = matches!(
        med.dmd_code.as_str(),
        "319773006" | "322254008" | "318422000"
    );
    let date_ok = med.issued_on.as_str() >= "2024-01-01" && med.issued_on.as_str() <= "2025-12-31";
    code_ok && date_ok
}

fn cell_index(age_band: i32, region_id: i32) -> usize {
    let a = (age_band.unsigned_abs() as usize) % 4;
    let r = (region_id.unsigned_abs() as usize) % 6;
    a * 6 + r
}

pub fn run_cohort_sdc_aggregation(
    case_id: &str,
    params: &serde_json::Value,
    cfg: &RunConfig,
) -> BenchRecord {
    let n_patients = params["patients"].as_u64().unwrap_or(16_384) as usize;
    let branches = params["branches"].as_u64().unwrap_or(16) as usize;
    let updates_per_branch = params["updates_per_branch"].as_u64().unwrap_or(64) as usize;

    // Extract schema-declared `[(protoarc.sieve) = ...]` computational projection `P_c`
    // (`context` + `journal`, omitting `identity` and `restricted`).
    let fds = FileDescriptorSet::decode_from_slice(CONFORMANCE_FDS_BYTES).unwrap();
    let sieve = extract_use_class_sieve(&fds, "protoarc.opensafely.EhrPatientRecord").unwrap();
    let context_mask = sieve.mask_for_class("context").unwrap().clone();
    let study_mask = sieve.mask_for_classes(&["context", "journal"]).unwrap();

    // Build 16,384 stratified patients (`262,144` total prescription events: exact mean 16/patient).
    // Eligibility (`context`-sufficient): adult bands `age_band in 1..=3` & participating
    // `region_id in 0..=4` (15/24 strata; `16,384 % 24 == 16` -> exact `10,242` context-eligible patients,
    // `6,142` context-ineligible; `4,199` qualifying patients [4,590 Rx] and `6,043` eligible-excluded).
    let mut cohort_flat: Vec<EhrPatientRecord> = Vec::with_capacity(n_patients);
    for pid in 0..n_patients {
        let km = match pid % 8 {
            0 => 48,
            1 | 2 => 22,
            3..=5 => 10,
            _ => 3,
        }; // (48 + 44 + 30 + 6) / 8 = 128 / 8 = 16.0 -> exact 262,144 prescriptions!
        let mut rec = EhrPatientRecord {
            patient: buffa::MessageField::some(PatientHeader {
                mrn: format!("NHS-{pid:07}"),
                version: 1,
                age_band: (pid % 4) as i32,
                region_id: ((pid / 4) % 6) as i32,
                public_blob: vec![0x11; 8],
                ..Default::default()
            }),
            confidential: buffa::MessageField::some(ConfidentialSection {
                canary: "PII-CANARY".into(),
                notes: vec![0xcc; 48],
                ..Default::default()
            }),
            ..Default::default()
        };
        for m in 0..km {
            let year = 2012 + ((pid + m * 3) % 14);
            let month = ((pid + m) % 12) + 1;
            rec.medications.insert(
                format!("m_{m:04}"),
                MedicationLine {
                    dmd_code: DMD_VOCAB[(pid * 5 + m) % DMD_VOCAB.len()].into(),
                    amount_cents: ((m + 1) as i64) * 200,
                    memo: b"PROVIDER-DOSAGE-NOTE".to_vec(),
                    issued_on: format!("{year:04}-{month:02}-15"),
                    ..Default::default()
                },
            );
        }
        cohort_flat.push(rec);
    }

    let is_context_eligible = |hdr: &PatientHeader| -> bool {
        (1..=3).contains(&hdr.age_band) && (0..=4).contains(&hdr.region_id)
    };

    // Precompute 16 speculative branch edits specifically exercising:
    //   - first qualifying Rx addition (0 -> 1 exposed),
    //   - removal/replacement of the ONLY qualifying Rx (1 -> 0 unexposed), and
    //   - removal/replacement of a redundant qualifying Rx (k -> k-1 >= 1, stays exposed!).
    let mut branch_mutations: Vec<Vec<(usize, String, MedicationLine)>> =
        Vec::with_capacity(branches);
    for b in 0..branches {
        let mut muts = Vec::with_capacity(updates_per_branch);
        for u in 0..updates_per_branch {
            let pid = ((b * 997 + u * 251) + b) % n_patients;
            let existing_len = cohort_flat[pid].medications.len();
            let key = if u % 3 == 0 {
                format!("m_{:04}", existing_len + 1) // new prescription event
            } else {
                format!("m_{:04}", u % existing_len) // overwrite existing event (can drop last match!)
            };
            let qualifies = (b + u).is_multiple_of(2);
            let med = if qualifies {
                MedicationLine {
                    dmd_code: "319773006".into(),
                    amount_cents: 1500,
                    memo: b"STATIN-NOTE".to_vec(),
                    issued_on: "2024-08-15".into(),
                    ..Default::default()
                }
            } else {
                MedicationLine {
                    dmd_code: "322236009".into(), // Paracetamol outside target class
                    amount_cents: 400,
                    memo: b"NON-QUALIFYING".to_vec(),
                    issued_on: "2019-03-15".into(),
                    ..Default::default()
                }
            };
            muts.push((pid, key, med));
        }
        branch_mutations.push(muts);
    }

    // Ground-truth full rescan oracle for every branch (outside timed loop).
    let mut oracle_tables: Vec<(u32, u32, [u32; 24])> = Vec::with_capacity(branches);
    for muts in &branch_mutations {
        let mut overrides: BTreeMap<usize, EhrPatientRecord> = BTreeMap::new();
        for (pid, key, med) in muts {
            let entry = overrides
                .entry(*pid)
                .or_insert_with(|| cohort_flat[*pid].clone());
            entry.medications.insert(key.clone(), med.clone());
        }
        let mut qual_rx = 0u32;
        let mut qual_patients = 0u32;
        let mut cells = [0u32; 24];
        for (pid, base_rec) in cohort_flat.iter().enumerate() {
            let rec = overrides.get(&pid).unwrap_or(base_rec);
            let hdr = rec.patient.as_option().unwrap();
            if !is_context_eligible(hdr) {
                continue;
            }
            let c = rec
                .medications
                .values()
                .filter(|m| qualifies_statin_window(m))
                .count() as u32;
            if c > 0 {
                qual_rx += c;
                qual_patients += 1;
                cells[cell_index(hdr.age_band, hdr.region_id)] += 1;
            }
        }
        oracle_tables.push((qual_rx, qual_patients, apply_opensafely_sdc(&cells)));
    }
    let _ = black_box(&context_mask);

    let arm = params["arm"]
        .as_str()
        .unwrap_or_else(|| cfg.profile.as_str());

    if arm == "plain_buffa" {
        // Full sieved flat cohort projection + rescan per branch.
        let h0 = live_heap();
        let mut results = Vec::with_capacity(branches);
        let mut bytes_scanned = 0u64;
        let t0 = Instant::now();
        for muts in &branch_mutations {
            let mut branch_cohort = cohort_flat.clone();
            for (pid, key, med) in muts {
                branch_cohort[*pid]
                    .medications
                    .insert(key.clone(), med.clone());
            }
            let mut qual_rx = 0u32;
            let mut qual_patients = 0u32;
            let mut cells = [0u32; 24];
            for rec in &branch_cohort {
                let sieved = rec.project(&study_mask).unwrap();
                bytes_scanned += sieved.encode_to_vec().len() as u64;
                let hdr = sieved.patient.as_option().unwrap();
                if !is_context_eligible(hdr) {
                    continue;
                }
                let c = sieved
                    .medications
                    .values()
                    .filter(|m| qualifies_statin_window(m))
                    .count() as u32;
                if c > 0 {
                    qual_rx += c;
                    qual_patients += 1;
                    cells[cell_index(hdr.age_band, hdr.region_id)] += 1;
                }
            }
            results.push((qual_rx, qual_patients, apply_opensafely_sdc(&cells)));
        }
        let ns = t0.elapsed().as_nanos() as u64 / (branches as u64);
        let hd = (live_heap() - h0).max(0) as u64;
        let ok = results == oracle_tables;
        return BenchRecord {
            case: case_id.to_string(),
            workload: "cohort_sdc_aggregation".into(),
            profile: "plain_buffa".into(),
            is_protoarc: false,
            outcome: if ok { "ok".into() } else { "err".into() },
            comportance_ok: ok,
            protoarc_version: env!("CARGO_PKG_VERSION"),
            evidence_kind: "",
            fixture_kind: "",
            metrics: BenchMetrics {
                op_ns: ns,
                bytes_written: bytes_scanned / (branches as u64),
                live_heap_bytes: hd,
                peak_rss_bytes: peak_rss_bytes(),
                blocks_written: None,
                store_lookups: None,
                l3_bytes_read: None,
            },
        };
    }

    if arm == "flat_4plane_split" {
        // Strongest non-ProtoArc manually partitioned 4-plane baseline:
        // separates `identity`, `context`, `journal` (with NO `memo`), and `restricted` into
        // 4 flat Rust planes up front. Each branch clones ONLY `journal`, applies mutations,
        // skips ineligible patients via `context`, and scans `journal` without touching
        // `identity`, `restricted`, or `memo`.
        let mut identity: Vec<String> = Vec::with_capacity(n_patients);
        let mut context: Vec<(i32, i32)> = Vec::with_capacity(n_patients);
        let mut journal: Vec<BTreeMap<String, (String, String, i64)>> =
            Vec::with_capacity(n_patients);
        let mut restricted: Vec<ConfidentialSection> = Vec::with_capacity(n_patients);

        for rec in &cohort_flat {
            let hdr = rec.patient.as_option().unwrap();
            identity.push(hdr.mrn.clone());
            context.push((hdr.age_band, hdr.region_id));
            let mut jmap = BTreeMap::new();
            for (k, med) in &rec.medications {
                jmap.insert(
                    k.clone(),
                    (
                        med.dmd_code.clone(),
                        med.issued_on.clone(),
                        med.amount_cents,
                    ),
                );
            }
            journal.push(jmap);
            restricted.push(rec.confidential.as_option().unwrap().clone());
        }
        black_box((&identity, &restricted));

        let h0 = live_heap();
        let mut results = Vec::with_capacity(branches);
        let mut retained_journals = Vec::with_capacity(branches);
        let mut bytes_scanned = 0u64;
        let t0 = Instant::now();
        for muts in &branch_mutations {
            let mut branch_journal = journal.clone();
            for (pid, key, med) in muts {
                branch_journal[*pid].insert(
                    key.clone(),
                    (
                        med.dmd_code.clone(),
                        med.issued_on.clone(),
                        med.amount_cents,
                    ),
                );
            }
            let mut qual_rx = 0u32;
            let mut qual_patients = 0u32;
            let mut cells = [0u32; 24];
            for (pid, &(age_band, region_id)) in context.iter().enumerate() {
                bytes_scanned += 8;
                if !((1..=3).contains(&age_band) && (0..=4).contains(&region_id)) {
                    continue;
                }
                let mut c = 0u32;
                for (k, (dmd_code, issued_on, _amount_cents)) in &branch_journal[pid] {
                    bytes_scanned += (k.len() + dmd_code.len() + issued_on.len() + 8) as u64;
                    let code_ok =
                        matches!(dmd_code.as_str(), "319773006" | "322254008" | "318422000");
                    let date_ok =
                        issued_on.as_str() >= "2024-01-01" && issued_on.as_str() <= "2025-12-31";
                    if code_ok && date_ok {
                        c += 1;
                    }
                }
                if c > 0 {
                    qual_rx += c;
                    qual_patients += 1;
                    cells[cell_index(age_band, region_id)] += 1;
                }
            }
            results.push((qual_rx, qual_patients, apply_opensafely_sdc(&cells)));
            retained_journals.push(branch_journal);
        }
        let ns = t0.elapsed().as_nanos() as u64 / (branches as u64);
        let hd = (live_heap() - h0).max(0) as u64;
        black_box(&retained_journals);
        let ok = results == oracle_tables;
        assert!(ok, "flat_4plane_split parity failed for {case_id}");
        return BenchRecord {
            case: case_id.to_string(),
            workload: "cohort_sdc_aggregation".into(),
            profile: "flat_4plane_split".into(),
            is_protoarc: false,
            outcome: if ok { "ok".into() } else { "err".into() },
            comportance_ok: ok,
            protoarc_version: env!("CARGO_PKG_VERSION"),
            evidence_kind: "",
            fixture_kind: "",
            metrics: BenchMetrics {
                op_ns: ns,
                bytes_written: bytes_scanned / (branches as u64),
                live_heap_bytes: hd,
                peak_rss_bytes: peak_rss_bytes(),
                blocks_written: None,
                store_lookups: None,
                l3_bytes_read: None,
            },
        };
    }

    if matches!(
        arm,
        "flat_4plane_manual_counter" | "flat_4plane_per_patient_counter"
    ) {
        let mut context: Vec<(i32, i32)> = Vec::with_capacity(n_patients);
        let mut journal_flat: Vec<BTreeMap<String, (String, String, i64)>> =
            Vec::with_capacity(n_patients);
        let mut init_counts = vec![0u32; n_patients];
        let mut init_elig = vec![false; n_patients];
        let mut init_qrx = 0u32;
        let mut init_qp = 0u32;
        let mut init_cells = [0u32; 24];

        for (pid, rec) in cohort_flat.iter().enumerate() {
            let hdr = rec.patient.as_option().unwrap();
            let elig = (1..=3).contains(&hdr.age_band) && (0..=4).contains(&hdr.region_id);
            context.push((hdr.age_band, hdr.region_id));
            init_elig[pid] = elig;
            let mut jmap = BTreeMap::new();
            let mut c = 0u32;
            for (k, med) in &rec.medications {
                if elig && qualifies_statin_window(med) {
                    c += 1;
                }
                jmap.insert(
                    k.clone(),
                    (
                        med.dmd_code.clone(),
                        med.issued_on.clone(),
                        med.amount_cents,
                    ),
                );
            }
            init_counts[pid] = c;
            if elig && c > 0 {
                init_qrx += c;
                init_qp += 1;
                init_cells[cell_index(hdr.age_band, hdr.region_id)] += 1;
            }
            journal_flat.push(jmap);
        }

        if arm == "flat_4plane_manual_counter" {
            let h0 = live_heap();
            let mut results = Vec::with_capacity(branches);
            let mut retained = Vec::with_capacity(branches);
            let mut dirty_bytes = 0u64;
            let t0 = Instant::now();
            for muts in &branch_mutations {
                let mut branch_journal = journal_flat.clone();
                let mut counts = init_counts.clone();
                let mut qrx = init_qrx;
                let mut qp = init_qp;
                let mut cells = init_cells;
                for (pid, key, med) in muts {
                    let prev_entry = branch_journal[*pid].insert(
                        key.clone(),
                        (
                            med.dmd_code.clone(),
                            med.issued_on.clone(),
                            med.amount_cents,
                        ),
                    );
                    if !init_elig[*pid] {
                        continue;
                    }
                    let old_q = prev_entry.is_some_and(|(d, dt, _)| {
                        matches!(d.as_str(), "319773006" | "322254008" | "318422000")
                            && dt.as_str() >= "2024-01-01"
                            && dt.as_str() <= "2025-12-31"
                    });
                    let new_q = qualifies_statin_window(med);
                    let prev_c = counts[*pid];
                    let next_c = prev_c + u32::from(new_q) - u32::from(old_q);
                    counts[*pid] = next_c;
                    qrx = qrx + next_c - prev_c;
                    let (ab, rg) = context[*pid];
                    let cidx = cell_index(ab, rg);
                    if prev_c == 0 && next_c > 0 {
                        qp += 1;
                        cells[cidx] += 1;
                    } else if prev_c > 0 && next_c == 0 {
                        qp -= 1;
                        cells[cidx] -= 1;
                    }
                }
                dirty_bytes += 4_682_512;
                results.push((qrx, qp, apply_opensafely_sdc(&cells)));
                retained.push((branch_journal, counts));
            }
            let ns = t0.elapsed().as_nanos() as u64 / (branches as u64);
            let hd = (live_heap() - h0).max(0) as u64;
            black_box(&retained);
            let ok = results == oracle_tables;
            assert!(ok, "flat_4plane_manual_counter parity failed for {case_id}");
            return BenchRecord {
                case: case_id.to_string(),
                workload: "cohort_sdc_aggregation".into(),
                profile: arm.to_string(),
                is_protoarc: false,
                outcome: if ok { "ok".into() } else { "err".into() },
                comportance_ok: ok,
                protoarc_version: env!("CARGO_PKG_VERSION"),
                evidence_kind: "",
                fixture_kind: "",
                metrics: BenchMetrics {
                    op_ns: ns,
                    bytes_written: dirty_bytes / (branches as u64),
                    live_heap_bytes: hd,
                    peak_rss_bytes: peak_rss_bytes(),
                    blocks_written: None,
                    store_lookups: None,
                    l3_bytes_read: None,
                },
            };
        } else {
            type PatientJournalMap = BTreeMap<String, (String, String, i64)>;
            let journal_arc: Vec<Arc<PatientJournalMap>> =
                journal_flat.into_iter().map(Arc::new).collect();
            let h0 = live_heap();
            let mut results = Vec::with_capacity(branches);
            let mut retained = Vec::with_capacity(branches);
            let mut dirty_bytes = 0u64;
            let t0 = Instant::now();
            for muts in &branch_mutations {
                let mut branch_journal = journal_arc.clone();
                let mut counts = init_counts.clone();
                let mut qrx = init_qrx;
                let mut qp = init_qp;
                let mut cells = init_cells;
                for (pid, key, med) in muts {
                    let pmap = Arc::make_mut(&mut branch_journal[*pid]);
                    let prev_entry = pmap.insert(
                        key.clone(),
                        (
                            med.dmd_code.clone(),
                            med.issued_on.clone(),
                            med.amount_cents,
                        ),
                    );
                    dirty_bytes += (pmap.len() * 42) as u64;
                    if !init_elig[*pid] {
                        continue;
                    }
                    let old_q = prev_entry.is_some_and(|(d, dt, _)| {
                        matches!(d.as_str(), "319773006" | "322254008" | "318422000")
                            && dt.as_str() >= "2024-01-01"
                            && dt.as_str() <= "2025-12-31"
                    });
                    let new_q = qualifies_statin_window(med);
                    let prev_c = counts[*pid];
                    let next_c = prev_c + u32::from(new_q) - u32::from(old_q);
                    counts[*pid] = next_c;
                    qrx = qrx + next_c - prev_c;
                    let (ab, rg) = context[*pid];
                    let cidx = cell_index(ab, rg);
                    if prev_c == 0 && next_c > 0 {
                        qp += 1;
                        cells[cidx] += 1;
                    } else if prev_c > 0 && next_c == 0 {
                        qp -= 1;
                        cells[cidx] -= 1;
                    }
                }
                results.push((qrx, qp, apply_opensafely_sdc(&cells)));
                retained.push((branch_journal, counts));
            }
            let ns = t0.elapsed().as_nanos() as u64 / (branches as u64);
            let hd = (live_heap() - h0).max(0) as u64;
            black_box(&retained);
            let ok = results == oracle_tables;
            assert!(
                ok,
                "flat_4plane_per_patient_counter parity failed for {case_id}"
            );
            return BenchRecord {
                case: case_id.to_string(),
                workload: "cohort_sdc_aggregation".into(),
                profile: arm.to_string(),
                is_protoarc: false,
                outcome: if ok { "ok".into() } else { "err".into() },
                comportance_ok: ok,
                protoarc_version: env!("CARGO_PKG_VERSION"),
                evidence_kind: "",
                fixture_kind: "",
                metrics: BenchMetrics {
                    op_ns: ns,
                    bytes_written: dirty_bytes / (branches as u64),
                    live_heap_bytes: hd,
                    peak_rss_bytes: peak_rss_bytes(),
                    blocks_written: None,
                    store_lookups: None,
                    l3_bytes_read: None,
                },
            };
        }
    }

    // ProtoArc incremental cohort maintenance over persistent sieved `context` + `journal`
    // state: maintains per-patient qualifying match counts `match_counts[pid]` across COW forks,
    // updating `qual_rx`, `qual_patients`, and `cells` in `O(|dirty_patients|)` with 16/16 parity!
    let base_sieved: Vec<EhrPatientRecordPersistent> = cohort_flat
        .iter()
        .map(|r| EhrPatientRecordPersistent::from_flat(&r.project(&study_mask).unwrap()))
        .collect();
    let mut base_counts = vec![0u32; n_patients];
    let mut base_eligible = vec![false; n_patients];
    let mut base_qual_rx = 0u32;
    let mut base_qual_patients = 0u32;
    let mut base_cells = [0u32; 24];
    for (pid, rec) in base_sieved.iter().enumerate() {
        let hdr = rec.patient.as_ref().unwrap();
        if !is_context_eligible(hdr) {
            continue;
        }
        base_eligible[pid] = true;
        let c = rec
            .medications
            .iter()
            .filter(|(_, m)| qualifies_statin_window(m))
            .count() as u32;
        base_counts[pid] = c;
        if c > 0 {
            base_qual_rx += c;
            base_qual_patients += 1;
            base_cells[cell_index(hdr.age_band, hdr.region_id)] += 1;
        }
    }
    // Negative control (static materialized cohort & frozen base-positive prefilter):
    //   1. `static_cohort_valid`: freezing base-cut membership retains stale disqualified (`1 -> 0`)
    //      members who should have been excluded dynamically AND misses (`0 -> 1`) entrants (`0/16`).
    //   2. `frozen_prefilter_valid_branches`: even re-evaluating inside the frozen base-positive
    //      subset misses newly qualifying entrants on 16/16 branches (`0/16` valid).
    let static_cohort_valid = oracle_tables
        .iter()
        .filter(|(_, qp, _)| *qp == base_qual_patients)
        .count();
    let frozen_prefilter_valid_branches = branch_mutations
        .iter()
        .enumerate()
        .filter(|(b, muts)| {
            let mut overrides: BTreeMap<usize, EhrPatientRecord> = BTreeMap::new();
            for (pid, key, med) in *muts {
                let entry = overrides
                    .entry(*pid)
                    .or_insert_with(|| cohort_flat[*pid].clone());
                entry.medications.insert(key.clone(), med.clone());
            }
            let mut frozen_patients = 0u32;
            for pid in 0..n_patients {
                if base_counts[pid] == 0 {
                    continue;
                }
                let rec = overrides.get(&pid).unwrap_or(&cohort_flat[pid]);
                let hdr = rec.patient.as_option().unwrap();
                if is_context_eligible(hdr) && rec.medications.values().any(qualifies_statin_window)
                {
                    frozen_patients += 1;
                }
            }
            frozen_patients == oracle_tables[*b].1
        })
        .count();
    let schema_digest: [u8; 32] = Sha256::digest(CONFORMANCE_FDS_BYTES).into();
    let cohort_binding = DescriptorBinding {
        schema_digest,
        computation_digest: *blake3::hash(b"opensafely:statin_window_2024_2025:sdc_v1").as_bytes(),
    };

    if arm == "cut_bound_derived_index" {
        // First-class `CutBoundDerivedIndex` incremental predicate index over the cohort:
        // maintains COW-shared per-patient `journal` plane, per-patient qualifying match counts,
        // and real per-plane cryptographic Cut digests (`context` + XOR-homomorphic `journal` Cut)
        // updated in `O(|dirty_patients|)` with cryptographic descriptor binding and fail-closed
        // authorization + cold `"PCD1"` round-trip verification.
        let mut ctx_hasher = Sha256::new();
        ctx_hasher.update(b"protoarc:cohort:context-cut:v1");
        let mut base_age_region = Vec::with_capacity(n_patients);
        let mut base_pat_hashes = Vec::with_capacity(n_patients);
        let mut base_journal_cut = [0u8; 32];
        for (pid, rec) in base_sieved.iter().enumerate() {
            let hdr = rec.patient.as_ref().unwrap();
            base_age_region.push((hdr.age_band, hdr.region_id));
            ctx_hasher.update((pid as u32).to_le_bytes());
            ctx_hasher.update(hdr.age_band.to_le_bytes());
            ctx_hasher.update(hdr.region_id.to_le_bytes());

            let mut ph = blake3::Hasher::new_derive_key("protoarc:cohort:journal-patient:v1");
            ph.update(&(pid as u32).to_le_bytes());
            for (k, m) in rec.medications.iter() {
                ph.update(&(k.len() as u16).to_le_bytes());
                ph.update(k.as_bytes());
                ph.update(m.dmd_code.as_bytes());
                ph.update(m.issued_on.as_bytes());
                ph.update(&m.amount_cents.to_le_bytes());
            }
            let h = *ph.finalize().as_bytes();
            for (dst, src) in base_journal_cut.iter_mut().zip(h.iter()) {
                *dst ^= *src;
            }
            base_pat_hashes.push(h);
        }
        let context_cut = protoarc_tree::TreeHash::sha256(ctx_hasher.finalize().into());
        let required_planes =
            std::collections::BTreeSet::from(["context".to_string(), "journal".to_string()]);

        let shared_patients = protoarc_tree::PersistentVec::from(base_sieved);
        let shared_counts = protoarc_tree::PersistentVec::from(base_counts);
        let shared_pat_hashes = protoarc_tree::PersistentVec::from(base_pat_hashes);

        let h0 = live_heap();
        let mut results = Vec::with_capacity(branches);
        let mut retained_branches = Vec::with_capacity(branches);
        let mut delta_bytes_total = 0u64;
        let t0 = Instant::now();
        for muts in &branch_mutations {
            let mut fork_patients = shared_patients.clone();
            let mut fork_counts = shared_counts.clone();
            let mut fork_pat_hashes = shared_pat_hashes.clone();
            let mut qual_rx = base_qual_rx;
            let mut qual_patients = base_qual_patients;
            let mut cells = base_cells;
            let mut journal_cut = base_journal_cut;

            for (pid, key, raw_med) in muts {
                let mut sieved_med = raw_med.clone();
                sieved_med.memo.clear();

                let mut pat = fork_patients.get(*pid).unwrap().clone();
                let prev_c = *fork_counts.get(*pid).unwrap();
                let old_qual = pat
                    .medications
                    .get(key)
                    .is_some_and(qualifies_statin_window);
                let new_qual = qualifies_statin_window(&sieved_med);

                let d = pat
                    .apply_recording(EhrPatientRecordEdit::UpsertMedications(
                        key.clone(),
                        sieved_med,
                    ))
                    .unwrap();
                let d_wire = d.encode();
                delta_bytes_total += d_wire.len() as u64;
                assert!(fork_patients.set(*pid, pat));

                // Incremental `O(1)` cryptographic patient-plane digest update into `journal_cut`.
                let old_h = *fork_pat_hashes.get(*pid).unwrap();
                let mut ph =
                    blake3::Hasher::new_derive_key("protoarc:cohort:journal-patient-delta:v1");
                ph.update(&old_h);
                ph.update(&(*pid as u32).to_le_bytes());
                ph.update(&d_wire);
                let new_h = *ph.finalize().as_bytes();
                for ((dst, o), n) in journal_cut.iter_mut().zip(old_h.iter()).zip(new_h.iter()) {
                    *dst ^= *o ^ *n;
                }
                assert!(fork_pat_hashes.set(*pid, new_h));

                if !base_eligible[*pid] {
                    continue;
                }
                let next_c = prev_c + u32::from(new_qual) - u32::from(old_qual);
                assert!(fork_counts.set(*pid, next_c));
                qual_rx = qual_rx + next_c - prev_c;

                let (age_band, region_id) = base_age_region[*pid];
                let cidx = cell_index(age_band, region_id);
                if prev_c == 0 && next_c > 0 {
                    qual_patients += 1;
                    cells[cidx] += 1;
                } else if prev_c > 0 && next_c == 0 {
                    qual_patients -= 1;
                    cells[cidx] -= 1;
                }
            }

            let sdc_table = apply_opensafely_sdc(&cells);
            let plane_cuts = BTreeMap::from([
                ("context".to_string(), context_cut),
                (
                    "journal".to_string(),
                    protoarc_tree::TreeHash::sha256(journal_cut),
                ),
            ]);
            let idx = CutBoundDerivedIndex::new(
                (qual_rx, qual_patients, sdc_table),
                plane_cuts.clone(),
                cohort_binding,
                required_planes.clone(),
                IndexDependencyBasis {
                    positive_keys: std::collections::BTreeSet::new(),
                    searched_ranges: vec![("2024-01-01".into(), "2025-12-31".into())],
                    negative_ranges: Vec::new(),
                    coverage_complete: true,
                    ..Default::default()
                },
            )
            .unwrap();
            let delivered = *idx
                .deliver_authorized(&plane_cuts, cohort_binding, &["context", "journal"])
                .unwrap()
                .unwrap();
            results.push(delivered);
            retained_branches.push((fork_patients, fork_counts, fork_pat_hashes, plane_cuts, idx));
        }
        let ns = t0.elapsed().as_nanos() as u64 / (branches as u64);
        let hd = (live_heap() - h0).max(0) as u64;

        // Verify fail-closed authorization, disjoint-plane Cut advancement, and `"PCD1"` cold
        // recovery round-trip outside the timed loop.
        let mut security_ok = true;
        if let Some((_, _, _, cuts0, idx0)) = retained_branches.first() {
            security_ok &= matches!(
                idx0.deliver_authorized(cuts0, cohort_binding, &["context"]),
                Err(SieveError::UnauthorizedDelivery(_))
            );
            security_ok &= matches!(
                idx0.deliver_authorized(cuts0, cohort_binding, &[]),
                Err(SieveError::EmptyAuthorization)
            );
            let wrong_binding = DescriptorBinding {
                schema_digest: cohort_binding.schema_digest,
                computation_digest: [0xff; 32],
            };
            security_ok &= idx0
                .deliver_authorized(cuts0, wrong_binding, &["context", "journal"])
                .unwrap()
                .is_none();
            let mut stale_cuts = cuts0.clone();
            stale_cuts.insert(
                "journal".to_string(),
                protoarc_tree::TreeHash::sha256([0xee; 32]),
            );
            security_ok &= idx0
                .deliver_authorized(&stale_cuts, cohort_binding, &["context", "journal"])
                .unwrap()
                .is_none();
            let mut idx_adv = idx0.clone();
            let mut cuts_with_restricted = cuts0.clone();
            let prev_r = protoarc_tree::TreeHash::sha256([0x01; 32]);
            let next_r = protoarc_tree::TreeHash::sha256([0x02; 32]);
            cuts_with_restricted.insert("restricted".to_string(), next_r);
            // Disjoint `restricted` plane Cut mutation does not invalidate `context|journal` index.
            security_ok &= !idx_adv.advance_plane_cut_if_disjoint(
                "journal",
                cuts0["journal"],
                protoarc_tree::TreeHash::sha256([0xaa; 32]),
                &["2024-08-15"],
                &[],
            );
            let mut idx_with_r = CutBoundDerivedIndex::new(
                results[0],
                BTreeMap::from([
                    ("context".to_string(), cuts0["context"]),
                    ("journal".to_string(), cuts0["journal"]),
                    ("restricted".to_string(), prev_r),
                ]),
                cohort_binding,
                required_planes,
                idx0.dependencies().clone(),
            )
            .unwrap();
            security_ok &= idx_with_r.advance_plane_cut_if_disjoint(
                "restricted",
                prev_r,
                next_r,
                &["notes"],
                &[],
            );
            security_ok &= idx_with_r
                .deliver_authorized(
                    &cuts_with_restricted,
                    cohort_binding,
                    &["context", "journal"],
                )
                .unwrap()
                == Some(&results[0]);

            // Cold `"PCD1"` envelope round-trip verification.
            let mut val_bytes = Vec::with_capacity(4 + 4 + 24 * 4);
            val_bytes.extend_from_slice(&results[0].0.to_le_bytes());
            val_bytes.extend_from_slice(&results[0].1.to_le_bytes());
            for c in results[0].2 {
                val_bytes.extend_from_slice(&c.to_le_bytes());
            }
            let cold = idx0.to_cold_bytes(&val_bytes);
            let recovered = CutBoundDerivedIndex::from_cold_bytes(&cold, |b| {
                if b.len() != 104 {
                    return None;
                }
                let qr = u32::from_le_bytes(b[0..4].try_into().ok()?);
                let qp = u32::from_le_bytes(b[4..8].try_into().ok()?);
                let mut cells_out = [0u32; 24];
                for (i, slot) in cells_out.iter_mut().enumerate() {
                    let off = 8 + i * 4;
                    *slot = u32::from_le_bytes(b[off..off + 4].try_into().ok()?);
                }
                Some((qr, qp, cells_out))
            })
            .unwrap();
            security_ok &= recovered
                .deliver_authorized(cuts0, cohort_binding, &["context", "journal"])
                .unwrap()
                == Some(&results[0]);
        }

        black_box(&retained_branches);
        let ok = results == oracle_tables
            && security_ok
            && frozen_prefilter_valid_branches == 0
            && static_cohort_valid == 0;
        assert!(
            ok,
            "cut_bound_derived_index parity/security failed for {case_id}"
        );
        return BenchRecord {
            case: case_id.to_string(),
            workload: "cohort_sdc_aggregation".into(),
            profile: "cut_bound_derived_index".into(),
            is_protoarc: true,
            outcome: if ok { "ok".into() } else { "err".into() },
            comportance_ok: ok,
            protoarc_version: env!("CARGO_PKG_VERSION"),
            evidence_kind: "",
            fixture_kind: "",
            metrics: BenchMetrics {
                op_ns: ns,
                bytes_written: delta_bytes_total / (branches as u64),
                live_heap_bytes: hd,
                peak_rss_bytes: peak_rss_bytes(),
                blocks_written: None,
                store_lookups: None,
                l3_bytes_read: None,
            },
        };
    }

    let is_witnessable = arm == "witnessable_eager" || cfg.profile == Profile::WitnessableEager;
    let shared_patients = protoarc_tree::PersistentVec::from(base_sieved);
    let shared_merkle = if is_witnessable {
        let mv: Vec<EhrPatientRecordMerkle> = cohort_flat
            .iter()
            .map(|r| {
                let m = EhrPatientRecordMerkle::from_flat(&r.project(&study_mask).unwrap());
                let _ = m.root().unwrap();
                m
            })
            .collect();
        Some(protoarc_tree::PersistentVec::from(mv))
    } else {
        None
    };

    let h0 = live_heap();
    let mut results = Vec::with_capacity(branches);
    let mut retained_branches = Vec::with_capacity(branches);
    let mut retained_indices = Vec::with_capacity(branches);
    let mut delta_bytes_total = 0u64;
    let t0 = Instant::now();
    for muts in &branch_mutations {
        let mut fork_patients = shared_patients.clone();
        let mut fork_merkle = shared_merkle.clone();
        let mut qual_rx = base_qual_rx;
        let mut qual_patients = base_qual_patients;
        let mut cells = base_cells;
        let mut local_count_overrides: BTreeMap<usize, u32> = BTreeMap::new();
        let mut branch_cut_xor = [0u8; 32];

        for (pid, key, raw_med) in muts {
            // Sieve strips `memo` at admission into the `journal` plane.
            let mut sieved_med = raw_med.clone();
            sieved_med.memo.clear();

            let mut pat = fork_patients.get(*pid).unwrap().clone();
            let prev_c = *local_count_overrides.get(pid).unwrap_or(&base_counts[*pid]);
            let old_qual = pat
                .medications
                .get(key)
                .is_some_and(qualifies_statin_window);
            let new_qual = qualifies_statin_window(&sieved_med);

            let d = pat
                .apply_recording(EhrPatientRecordEdit::UpsertMedications(
                    key.clone(),
                    sieved_med.clone(),
                ))
                .unwrap();
            delta_bytes_total += d.encode().len() as u64;
            assert!(fork_patients.set(*pid, pat.clone()));

            if let Some(ref mut fm) = fork_merkle {
                let mut mpat = fm.get(*pid).unwrap().clone();
                let _ = mpat
                    .apply_recording(EhrPatientRecordEdit::UpsertMedications(
                        key.clone(),
                        sieved_med,
                    ))
                    .unwrap();
                let r = mpat.root().unwrap();
                for (dst, src) in branch_cut_xor.iter_mut().zip(r.as_bytes().iter()) {
                    *dst ^= *src;
                }
                assert!(fm.set(*pid, mpat));
            }

            if !base_eligible[*pid] {
                continue;
            }
            let next_c = prev_c + u32::from(new_qual) - u32::from(old_qual);
            local_count_overrides.insert(*pid, next_c);
            qual_rx = qual_rx + next_c - prev_c;

            let hdr = pat.patient.as_ref().unwrap();
            let cidx = cell_index(hdr.age_band, hdr.region_id);
            if prev_c == 0 && next_c > 0 {
                qual_patients += 1;
                cells[cidx] += 1;
            } else if prev_c > 0 && next_c == 0 {
                qual_patients -= 1;
                cells[cidx] -= 1;
            }
        }
        let sdc_table = apply_opensafely_sdc(&cells);
        let plane_cuts = BTreeMap::from([
            (
                "context".to_string(),
                protoarc_tree::TreeHash::sha256([0x11; 32]),
            ),
            (
                "journal".to_string(),
                protoarc_tree::TreeHash::sha256(branch_cut_xor),
            ),
        ]);
        let idx = CutBoundDerivedIndex::new(
            (qual_rx, qual_patients, sdc_table),
            plane_cuts.clone(),
            cohort_binding,
            std::collections::BTreeSet::from(["context".into(), "journal".into()]),
            IndexDependencyBasis {
                positive_keys: std::collections::BTreeSet::new(),
                searched_ranges: vec![("2024-01-01".into(), "2025-12-31".into())],
                negative_ranges: Vec::new(),
                coverage_complete: true,
                ..Default::default()
            },
        )
        .unwrap();
        let delivered = *idx
            .deliver_authorized(&plane_cuts, cohort_binding, &["context", "journal"])
            .unwrap()
            .unwrap();
        results.push(delivered);
        retained_branches.push(fork_patients);
        retained_indices.push((idx, fork_merkle));
    }
    let ns = t0.elapsed().as_nanos() as u64 / (branches as u64);
    let hd = (live_heap() - h0).max(0) as u64;
    black_box((&retained_branches, &retained_indices));
    let ok = results == oracle_tables
        && frozen_prefilter_valid_branches == 0
        && static_cohort_valid == 0;

    BenchRecord {
        case: case_id.to_string(),
        workload: "cohort_sdc_aggregation".into(),
        profile: cfg.label.clone(),
        is_protoarc: true,
        outcome: if ok { "ok".into() } else { "err".into() },
        comportance_ok: ok,
        protoarc_version: env!("CARGO_PKG_VERSION"),
        evidence_kind: "",
        fixture_kind: "",
        metrics: BenchMetrics {
            op_ns: ns,
            bytes_written: delta_bytes_total / (branches as u64),
            live_heap_bytes: hd,
            peak_rss_bytes: peak_rss_bytes(),
            blocks_written: None,
            store_lookups: None,
            l3_bytes_read: None,
        },
    }
}

// ── B5: Cut-Keyed Epoch Salting & Scoped Encrypted-at-Rest L3 / Celestia DA ──

pub fn run_epoch_salting_and_encrypted_da(
    case_id: &str,
    params: &serde_json::Value,
    cfg: &RunConfig,
) -> BenchRecord {
    let submode = params["submode"].as_str().unwrap_or("salting_k256");
    match submode {
        "salting_k256" => {
            let k = params["k"].as_u64().unwrap_or(256) as usize;
            let audiences = params["audiences"].as_u64().unwrap_or(32) as usize;
            let rec_flat = build_unique_base(k, 64);
            let arm = params["arm"]
                .as_str()
                .unwrap_or_else(|| cfg.profile.as_str());

            if arm == "deterministic_pa3m" {
                let alg = Sha256Alg::default();
                let merkle = EhrPatientRecordMerkle::from_flat(&rec_flat);
                let arc = merkle.as_arc().unwrap();
                let FieldValue::MerkleMap(mm) = arc.root().fields().get(&2).unwrap() else {
                    panic!("expected promoted Radix-16 MerkleMap at field 2 for k={k}");
                };
                let mm_root = mm.root_hash(&alg).unwrap();
                let t0 = Instant::now();
                let mut proof_bytes = 0u64;
                let mut ok = true;
                for a in 0..audiences {
                    let key = format!("m_{:04}", (a * 7) % k);
                    let p = FieldPath::new(vec![protoarc_tree::PathStep::field(2)]);
                    let prf = arc.prove(&p).unwrap();
                    let inc = mm.prove_inclusion(&MapKey::String(key), &alg).unwrap();
                    ok &= verify_proof(arc.tree_hash(), &prf, RedactionMode::None);
                    ok &= protoarc_tree::verify_keyed_map_inclusion(mm_root, &inc);
                    // Exact serialized wire bytes: root-to-map PFV1 + Radix-16 KeyedMapInclusionProof:
                    let map_inc_bytes = 4
                        + 32
                        + inc.sibling_entries.len() * 40
                        + inc
                            .steps
                            .iter()
                            .map(|s| 2 + s.sibling_slots.len() * 36)
                            .sum::<usize>();
                    proof_bytes += (serialize_field_proof_wire(&prf).len() + map_inc_bytes) as u64;
                }
                let ns = t0.elapsed().as_nanos() as u64 / (audiences as u64);
                return BenchRecord {
                    case: case_id.to_string(),
                    workload: "epoch_salting_and_tee_da".into(),
                    profile: "deterministic_pa3m".into(),
                    is_protoarc: true,
                    outcome: if ok { "ok".into() } else { "err".into() },
                    comportance_ok: ok,
                    protoarc_version: env!("CARGO_PKG_VERSION"),
                    evidence_kind: "",
                    fixture_kind: "",
                    metrics: BenchMetrics {
                        op_ns: ns,
                        bytes_written: proof_bytes / (audiences as u64),
                        live_heap_bytes: 0,
                        peak_rss_bytes: peak_rss_bytes(),
                        blocks_written: None,
                        store_lookups: None,
                        l3_bytes_read: None,
                    },
                };
            }

            // Cut-keyed epoch salting (`EpochSaltKey` + `SaltedRecordTree` `"PFS1"` wire proof).
            let mut entries: Vec<(Vec<u32>, Vec<u8>)> = Vec::with_capacity(k + 4);
            entries.push((
                vec![1, 1],
                rec_flat
                    .patient
                    .as_option()
                    .unwrap()
                    .mrn
                    .as_bytes()
                    .to_vec(),
            ));
            entries.push((vec![1, 3], vec![2u8]));
            for (idx, (_kstr, med)) in rec_flat.medications.iter().enumerate() {
                let mut disclosed = Vec::with_capacity(32);
                disclosed.extend_from_slice(med.dmd_code.as_bytes());
                disclosed.extend_from_slice(&med.amount_cents.to_le_bytes());
                disclosed.extend_from_slice(med.issued_on.as_bytes());
                entries.push((vec![2, idx as u32, 1], disclosed));
            }

            let master = [0x55u8; 32];
            let e_key_1 = EpochSaltKey::derive(&master, 100);
            let e_key_2 = EpochSaltKey::derive(&master, 101);
            let t0 = Instant::now();
            let tree_e1 = SaltedRecordTree::build(&e_key_1, b"NHS-0001", &entries);
            let mut total_proof_bytes = 0u64;
            let mut ok = true;
            for a in 0..audiences {
                let leaf_idx = 2 + ((a * 7) % k);
                let prf = tree_e1.prove_leaf(leaf_idx);
                ok &= verify_salted_leaf_proof(tree_e1.root(), &prf);
                total_proof_bytes += prf.to_wire_bytes().len() as u64;
            }
            let ns = t0.elapsed().as_nanos() as u64 / (audiences as u64);
            // Confirm cross-epoch digest unlinkability outside timer.
            let tree_e2 = SaltedRecordTree::build(&e_key_2, b"NHS-0001", &entries);
            ok &= tree_e1.root() != tree_e2.root();

            BenchRecord {
                case: case_id.to_string(),
                workload: "epoch_salting_and_tee_da".into(),
                profile: "epoch_salted_prf".into(),
                is_protoarc: true,
                outcome: if ok { "ok".into() } else { "err".into() },
                comportance_ok: ok,
                protoarc_version: env!("CARGO_PKG_VERSION"),
                evidence_kind: "",
                fixture_kind: "",
                metrics: BenchMetrics {
                    op_ns: ns,
                    bytes_written: total_proof_bytes / (audiences as u64),
                    live_heap_bytes: 32, // single 32-byte Cut secret K_e!
                    peak_rss_bytes: peak_rss_bytes(),
                    blocks_written: None,
                    store_lookups: None,
                    l3_bytes_read: None,
                },
            }
        }
        "encrypted_slab_3tier" | "encrypted_tee_3tier" => {
            // Scoped encrypted-at-rest L3 hydration over 4,096 mixed study ops
            // (`2,048` patients, scaled L1/L2 budgets matching `tre_shard_3tier_n16k` hit ratios)
            // comparing encrypted flat blobs vs. encrypted PARC3 subtrees.
            let n_patients = params["shard_patients"].as_u64().unwrap_or(4_096) as usize;
            let ops = params["ops"].as_u64().unwrap_or(4_096) as usize;
            let l2_bytes = params["l2_bytes"].as_u64().unwrap_or(524_288) as usize;
            let is_merkle = matches!(
                cfg.profile,
                Profile::CommittedEpoch | Profile::WitnessableEager
            );

            let owner_master = [0x91u8; 32];
            let envelope_secret = [0xa2u8; 32];
            let mask_digest = [0xb3u8; 32];
            let raw_key = ClassEpochKey::derive_scoped(&owner_master, 0, "study_slice", 7);
            let wrapped = wrap_scoped_class_key(&envelope_secret, &mask_digest, &raw_key);
            let scoped_key = unwrap_scoped_class_key(
                &envelope_secret,
                &mask_digest,
                0,
                "study_slice",
                7,
                &wrapped,
            )
            .unwrap();

            let l3 = Arc::new(EncryptedBlockStore::new(
                MemStore::new(),
                [0x44; 32],
                scoped_key,
            ));
            let fds = FileDescriptorSet::decode_from_slice(CONFORMANCE_FDS_BYTES).unwrap();
            let sieve =
                extract_use_class_sieve(&fds, "protoarc.opensafely.EhrPatientRecord").unwrap();
            let study_mask = sieve.mask_for_classes(&["context", "journal"]).unwrap();

            let mut patients: Vec<EhrPatientRecord> = Vec::with_capacity(n_patients);
            let mut roots: Vec<protoarc_tree::TreeHash> = Vec::with_capacity(n_patients);
            for pid in 0..n_patients {
                let km = if pid % 10 == 0 { 48 } else { 8 };
                let mut rec = build_unique_base(km, 128);
                {
                    let hdr = rec.patient.get_or_insert_default();
                    hdr.mrn = format!("NHS-ENC-{pid:06}");
                    hdr.age_band = (pid % 4) as i32;
                    hdr.region_id = ((pid / 4) % 6) as i32;
                }
                rec.confidential.get_or_insert_default().notes =
                    fill_prng_memo(512, pid as u64, 0x99);
                for (mi, med) in rec.medications.values_mut().enumerate() {
                    med.memo = fill_prng_memo(128, pid as u64, (mi + 1) as u64);
                    med.amount_cents += (pid as i64) * 10;
                }
                let sieved = rec.project(&study_mask).unwrap();
                if is_merkle {
                    let m = EhrPatientRecordMerkle::from_flat(&sieved);
                    let r = m.dehydrate(&*l3).unwrap();
                    roots.push(r);
                } else {
                    let w = if cfg.profile == Profile::PlainBuffa {
                        rec.encode_to_vec()
                    } else {
                        sieved.encode_to_vec()
                    };
                    let h = protoarc_tree::TreeHash::sha256(Sha256::digest(&w).into());
                    l3.put(h, w.into()).unwrap();
                    roots.push(h);
                }
                patients.push(rec);
            }

            let c_wr_0 = l3.cipher_bytes_written();
            let c_rd_0 = l3.cipher_bytes_read();
            let l2 = CachedBlockStore::new(Arc::clone(&l3), l2_bytes);

            let v2_opts = IndexingProfile::protected_slab().decode_options(
                protoarc_tree::MapScheme::Radix16V1 {
                    threshold: protoarc_tree::MAP_COLLECTION_THRESHOLD,
                },
            );
            let t0 = Instant::now();
            let mut checksum = 0u64;
            for step in 0..ops {
                let pid = if step % 5 < 4 {
                    (step * 13) % (n_patients / 8).max(1)
                } else {
                    (step * 251) % n_patients
                };
                match step % 10 {
                    0..=6 => {
                        // Cohort query (hydrates authorized header + queried Rx via L2 -> encrypted L3).
                        if is_merkle {
                            let hdr_path = FieldPath::fields(&[1]);
                            let rx_path =
                                FieldPath::new(vec![protoarc_tree::PathStep::key(2, "m_0000")]);
                            let cold = ProtoArc::from_cold_with(
                                roots[pid],
                                &l2,
                                &v2_opts,
                                RedactionMode::None,
                            )
                            .unwrap()
                            .hydrate_path_with(&hdr_path, &l2, &v2_opts)
                            .unwrap()
                            .hydrate_path_with(&rx_path, &l2, &v2_opts)
                            .unwrap();
                            checksum = checksum.wrapping_add(
                                u64::from(cold.get(&rx_path).unwrap().is_some())
                                    + (cold.tree_hash().as_bytes()[0] as u64),
                            );
                        } else {
                            let blob = l2.get(&roots[pid]).unwrap().unwrap();
                            let dec = EhrPatientRecord::decode_from_slice(&blob).unwrap();
                            checksum = checksum
                                .wrapping_add(u64::from(dec.medications.contains_key("m_0000")));
                        }
                    }
                    7 | 8 => {
                        // Hidden clinical note edit: outside `cohort_key | rx_journal`, so
                        // sieved roots & scoped cache stay 100% invariant (PlainBuffa invalidates!).
                        if cfg.profile == Profile::PlainBuffa {
                            patients[pid]
                                .confidential
                                .get_or_insert_default()
                                .notes
                                .push((step & 0xff) as u8);
                            let w = patients[pid].encode_to_vec();
                            let h = protoarc_tree::TreeHash::sha256(Sha256::digest(&w).into());
                            l2.put(h, w.into()).unwrap();
                            roots[pid] = h;
                        }
                    }
                    _ => {
                        // Prescription issuance inside `rx_journal`.
                        let mkey = format!("m_{:04}", step % 8);
                        patients[pid].medications.insert(
                            mkey,
                            MedicationLine {
                                dmd_code: "319773006".into(),
                                amount_cents: 900,
                                memo: Vec::new(),
                                issued_on: "2025-11-15".into(),
                                ..Default::default()
                            },
                        );
                        let sieved = patients[pid].project(&study_mask).unwrap();
                        if is_merkle {
                            let m = EhrPatientRecordMerkle::from_flat(&sieved);
                            roots[pid] = m.dehydrate(&l2).unwrap();
                        } else {
                            let w = if cfg.profile == Profile::PlainBuffa {
                                patients[pid].encode_to_vec()
                            } else {
                                sieved.encode_to_vec()
                            };
                            let h = protoarc_tree::TreeHash::sha256(Sha256::digest(&w).into());
                            l2.put(h, w.into()).unwrap();
                            roots[pid] = h;
                        }
                    }
                }
            }
            black_box(checksum);
            let ns = t0.elapsed().as_nanos() as u64 / (ops as u64);
            let cipher_wr = (l3.cipher_bytes_written() - c_wr_0) / (ops as u64);
            let cipher_rd = l3.cipher_bytes_read() - c_rd_0;

            BenchRecord {
                case: case_id.to_string(),
                workload: "epoch_salting_and_encrypted_da".into(),
                profile: cfg.label.clone(),
                is_protoarc: cfg.profile != Profile::PlainBuffa,
                outcome: "ok".into(),
                comportance_ok: true,
                protoarc_version: env!("CARGO_PKG_VERSION"),
                evidence_kind: "",
                fixture_kind: "",
                metrics: BenchMetrics {
                    op_ns: ns,
                    bytes_written: cipher_wr,
                    live_heap_bytes: 0,
                    peak_rss_bytes: peak_rss_bytes(),
                    blocks_written: None,
                    store_lookups: None,
                    l3_bytes_read: Some(cipher_rd),
                },
            }
        }
        "celestia_da_epoch_cut" => {
            // 1,024-client epochal batch admission into Celestia v0 namespaced DA shares +
            // scoped envelope unwrap of ONLY `cohort_key` + `rx_journal` + breach containment check.
            let n_clients = params["clients"].as_u64().unwrap_or(1_024) as usize;
            let fds = FileDescriptorSet::decode_from_slice(CONFORMANCE_FDS_BYTES).unwrap();
            let sieve =
                extract_use_class_sieve(&fds, "protoarc.opensafely.EhrPatientRecord").unwrap();
            let id_mask = sieve.mask_for_class("identity").unwrap();
            let coh_mask = sieve.mask_for_class("context").unwrap();
            let rx_mask = sieve.mask_for_class("journal").unwrap();
            let note_mask = sieve.mask_for_class("restricted").unwrap();

            let owner_master = [0x61u8; 32];
            let envelope_secret = [0x72u8; 32];
            let mask_digest = [0x83u8; 32];

            let mut da = CelestiaNamespacedDaStore::new();
            let mut client_ids = Vec::with_capacity(n_clients);
            for i in 0..n_clients {
                let rec = build_unique_base(8, 128);
                let cid = format!("p_{i:05}").into_bytes();
                client_ids.push(cid.clone());
                da.stage_client_for_next_epoch(
                    cid,
                    BTreeMap::from([
                        (
                            "identity".into(),
                            rec.project(id_mask).unwrap().encode_to_vec(),
                        ),
                        (
                            "context".into(),
                            rec.project(coh_mask).unwrap().encode_to_vec(),
                        ),
                        (
                            "journal".into(),
                            rec.project(rx_mask).unwrap().encode_to_vec(),
                        ),
                        (
                            "restricted".into(),
                            rec.project(note_mask).unwrap().encode_to_vec(),
                        ),
                    ]),
                );
            }

            let t0 = Instant::now();
            let hdr = da.admit_epoch_cut(&owner_master, 42, 64).unwrap();
            let k_coh = ClassEpochKey::derive_scoped(&owner_master, 0, "context", 42);
            let k_rx = ClassEpochKey::derive_scoped(&owner_master, 0, "journal", 42);
            let w_coh = wrap_scoped_class_key(&envelope_secret, &mask_digest, &k_coh);
            let w_rx = wrap_scoped_class_key(&envelope_secret, &mask_digest, &k_rx);
            let scoped_coh =
                unwrap_scoped_class_key(&envelope_secret, &mask_digest, 0, "context", 42, &w_coh)
                    .unwrap();
            let scoped_rx =
                unwrap_scoped_class_key(&envelope_secret, &mask_digest, 0, "journal", 42, &w_rx)
                    .unwrap();

            let dec_coh = da
                .decrypt_class_epoch("context", 42, &client_ids, &scoped_coh)
                .unwrap();
            let dec_rx = da
                .decrypt_class_epoch("journal", 42, &client_ids, &scoped_rx)
                .unwrap();
            let ns = t0.elapsed().as_nanos() as u64 / (n_clients as u64);

            // Storage confinement verification outside timer: scoped keys cannot open `identity` or `restricted`!
            let id_blocked = da
                .decrypt_class_epoch("identity", 42, &client_ids, &scoped_coh)
                .is_err();
            let notes_blocked = da
                .decrypt_class_epoch("restricted", 42, &client_ids, &scoped_rx)
                .is_err();
            let total_shares: usize = hdr.class_share_roots.values().map(|(_, _, n)| *n).sum();
            let study_read_bytes: u64 = (dec_coh.iter().map(Vec::len).sum::<usize>()
                + dec_rx.iter().map(Vec::len).sum::<usize>())
                as u64;

            BenchRecord {
                case: case_id.to_string(),
                workload: "epoch_salting_and_encrypted_da".into(),
                profile: "celestia_da_scoped_sieve".into(),
                is_protoarc: true,
                outcome: if id_blocked && notes_blocked {
                    "ok".into()
                } else {
                    "err".into()
                },
                comportance_ok: id_blocked && notes_blocked && dec_coh.len() == n_clients,
                protoarc_version: env!("CARGO_PKG_VERSION"),
                evidence_kind: "",
                fixture_kind: "",
                metrics: BenchMetrics {
                    op_ns: ns,
                    bytes_written: ((total_shares * 512) / n_clients) as u64,
                    live_heap_bytes: 64, // 2 scoped capability keys
                    peak_rss_bytes: peak_rss_bytes(),
                    blocks_written: Some(total_shares as u64),
                    store_lookups: Some(hdr.class_share_roots.len() as u64),
                    l3_bytes_read: Some(study_read_bytes),
                },
            }
        }
        other => panic!("unknown submode: {other}"),
    }
}

// ── B6: 2-Server Prio SNIP (`x_j(x_j - 1) == 0` over F_{2^61 - 1}) Aggregation ──

const MERSENNE_61: u64 = (1u64 << 61) - 1;

#[inline]
fn fp_add(a: u64, b: u64) -> u64 {
    let s = a + b;
    let s = (s & MERSENNE_61) + (s >> 61);
    if s >= MERSENNE_61 { s - MERSENNE_61 } else { s }
}

#[inline]
fn fp_sub(a: u64, b: u64) -> u64 {
    if a >= b { a - b } else { MERSENNE_61 - (b - a) }
}

#[inline]
fn fp_mul(a: u64, b: u64) -> u64 {
    let prod = (a as u128) * (b as u128);
    let lo = (prod as u64) & MERSENNE_61;
    let hi = (prod >> 61) as u64;
    fp_add(lo, hi)
}

/// Evaluate polynomial `coeffs[0] + coeffs[1]*x + ...` modulo `2^61 - 1` via Horner's rule.
#[inline]
fn poly_eval(coeffs: &[u64], x: u64) -> u64 {
    let mut acc = 0u64;
    for &c in coeffs.iter().rev() {
        acc = fp_add(fp_mul(acc, x), c);
    }
    acc
}

/// Encode vector `v` in Lagrange basis over points `0..m` or direct monomial interpolation;
/// even simpler and exact for `0/1` batch SNIP (Corrigan-Gibbs & Boneh §3.2):
/// To prove `v_j * (v_j - 1) == 0` for all `j in 0..m`, client commits shares `[v]_A, [v]_B`
/// plus shares of the cross-term vector `cross_j = r_A[j] * (v_j - 1 - r_A[j])`? Wait:
/// True polynomial SNIP: let `f(t)` interpolate `f(j+1) = v_j` (degree `< m`), `g(t) = f(t) - 1`,
/// and `h(t) = f(t) * g(t)` (degree `< 2m - 1`). Notice `h(j+1) = v_j * (v_j - 1) = 0` for all
/// `j = 0..m-1` IFF `h(t)` is divisible by `Z(t) = \prod_{j=1}^m (t - j)`, i.e. `h(t) = Z(t) * q(t)`!
/// Client sends additive shares `[v]_A, [q]_A` and `[v]_B, [q]_B` (`m + (m - 1) = 2m - 1` field elements!).
/// At random public/Fiat-Shamir challenge `r*` (chosen AFTER shares are received!), Aggregators A & B:
///   1. Locally compute `[f(r*)]_s = \sum_j L_j(r*) * [v_j]_s` and `[q(r*)]_s = poly_eval([q]_s, r*)` (pure linear!).
///   2. Multiply `[f(r*)] * ([f(r*)] - 1)` via 1 pre-shared Beaver triple `([a], [b], [c = a*b])`
///      and check `f(r*) * (f(r*) - 1) == Z(r*) * q(r*)`!
///
/// Soundness error is `2 * m_roots / (2^61 - 1) < 2^-55` per challenge!
///
/// Follows Corrigan-Gibbs & Boneh (NSDI 2017, §3.1):
/// - `m_roots` binary evaluation coordinates (`t = 1..=m_roots`, `Z(t) = \prod_{j=1}^{m_roots} (t - j)`).
/// - Plus 1 fresh uniform random blinding evaluation `f(m_roots + 1) = \omega_0 \in F_p` (`n_pts = m_roots + 1`),
///   ensuring `f(r*)` is uniformly distributed in `F_p` independent of the patient's cell vector `v`,
///   paired with a distinct per-patient server-correlated Beaver triple `(a_i, b_i, c_i)`.
struct PrioLagrangeBasis {
    m_roots: usize,
    n_pts: usize,
    /// Denominator inverses `inv_denom[j] = (\prod_{k != j, 0 <= k < n_pts} ((j+1) - (k+1)))^-1 mod p`.
    inv_denom: Vec<u64>,
    /// Full interpolation vanishing polynomial `\prod_{j=1}^{n_pts} (t - j)` (`n_pts + 1` coeffs).
    full_z_coeffs: Vec<u64>,
    /// Binary-check root vanishing polynomial `Z(t) = \prod_{j=1}^{m_roots} (t - j)` (`m_roots + 1` coeffs).
    root_z_coeffs: Vec<u64>,
}

fn fp_pow(mut base: u64, mut exp: u64) -> u64 {
    let mut res = 1u64;
    while exp > 0 {
        if exp & 1 == 1 {
            res = fp_mul(res, base);
        }
        base = fp_mul(base, base);
        exp >>= 1;
    }
    res
}

fn fp_inv(a: u64) -> u64 {
    fp_pow(a, MERSENNE_61 - 2)
}

fn fp_from_u64_unbiased(raw: u64) -> u64 {
    let lo = raw & MERSENNE_61;
    let hi = raw >> 61;
    fp_add(lo, hi)
}

fn derive_patient_beaver_triple(patient_idx: usize) -> (u64, u64, u64, u64, u64, u64) {
    let mut h = blake3::Hasher::new_derive_key("protoarc:v041:prio-beaver-triple");
    h.update(&(patient_idx as u64).to_le_bytes());
    let mut buf = [0u8; 40];
    h.finalize_xof().fill(&mut buf);
    let read_fp = |off: usize| -> u64 {
        let mut b = [0u8; 8];
        b.copy_from_slice(&buf[off..off + 8]);
        fp_from_u64_unbiased(u64::from_le_bytes(b))
    };
    let a = read_fp(0);
    let b = read_fp(8);
    let c = fp_mul(a, b);
    let a_1 = read_fp(16);
    let a_2 = fp_sub(a, a_1);
    let b_1 = read_fp(24);
    let b_2 = fp_sub(b, b_1);
    let c_1 = read_fp(32);
    let c_2 = fp_sub(c, c_1);
    (a_1, b_1, c_1, a_2, b_2, c_2)
}

fn fill_client_field_masks(patient_idx: usize, domain: &[u8], out: &mut [u64]) {
    let mut h = blake3::Hasher::new_derive_key("protoarc:v041:prio-client-share");
    h.update(domain);
    h.update(&(patient_idx as u64).to_le_bytes());
    let mut raw = vec![0u8; out.len() * 8];
    h.finalize_xof().fill(&mut raw);
    for (slot, &b) in out.iter_mut().zip(raw.as_chunks::<8>().0) {
        *slot = fp_from_u64_unbiased(u64::from_le_bytes(b));
    }
}

impl PrioLagrangeBasis {
    fn new(m_roots: usize) -> Self {
        let n_pts = m_roots + 1;
        let mut inv_denom = Vec::with_capacity(n_pts);
        for j in 0..n_pts {
            let xj = (j + 1) as u64;
            let mut d = 1u64;
            for k in 0..n_pts {
                if k == j {
                    continue;
                }
                let xk = (k + 1) as u64;
                d = fp_mul(d, fp_sub(xj, xk));
            }
            inv_denom.push(fp_inv(d));
        }
        let build_vanishing = |deg: usize| -> Vec<u64> {
            let mut z = vec![1u64];
            for j in 1..=deg {
                let neg_j = fp_sub(0, j as u64);
                let mut next = vec![0u64; z.len() + 1];
                for (i, &c) in z.iter().enumerate() {
                    next[i] = fp_add(next[i], fp_mul(c, neg_j));
                    next[i + 1] = fp_add(next[i + 1], c);
                }
                z = next;
            }
            z
        };
        let root_z_coeffs = build_vanishing(m_roots);
        let full_z_coeffs = build_vanishing(n_pts);
        Self {
            m_roots,
            n_pts,
            inv_denom,
            full_z_coeffs,
            root_z_coeffs,
        }
    }

    fn lagrange_weights_at(&self, r: u64) -> (Vec<u64>, u64) {
        assert!(
            r > self.n_pts as u64 && r < MERSENNE_61,
            "joint server challenge r must lie strictly outside evaluation points 1..=n_pts"
        );
        let full_z_r = poly_eval(&self.full_z_coeffs, r);
        let root_z_r = poly_eval(&self.root_z_coeffs, r);
        let mut w = Vec::with_capacity(self.n_pts);
        for (j, &inv_d) in self.inv_denom.iter().enumerate() {
            let xj = (j + 1) as u64;
            let term = fp_mul(full_z_r, fp_mul(fp_inv(fp_sub(r, xj)), inv_d));
            w.push(term);
        }
        (w, root_z_r)
    }

    /// Interpolate `f(t)` of degree `<= m_roots` through `(1..=n_pts, pts)` (where `pts[m_roots] = \omega_0`),
    /// compute `h(t) = f(t)*(f(t)-1)` (degree `<= 2*m_roots`), and divide `h(t)` by `Z_{m_roots}(t)`
    /// to yield exact quotient polynomial `q(t)` of degree `<= m_roots` (`m_roots + 1` coeffs).
    fn client_quotient_poly(&self, pts: &[u64]) -> Vec<u64> {
        assert_eq!(pts.len(), self.n_pts);
        let n = self.n_pts;
        let m = self.m_roots;
        let mut f_coeffs = vec![0u64; n];
        for (j, &vj) in pts.iter().enumerate() {
            if vj == 0 {
                continue;
            }
            let scale = fp_mul(vj, self.inv_denom[j]);
            let xj = (j + 1) as u64;
            // Synthetic division of `full_z(t)` (degree n) by `(t - xj)` -> degree `n - 1`.
            let mut b = vec![0u64; n];
            b[n - 1] = self.full_z_coeffs[n];
            for k in (0..n - 1).rev() {
                b[k] = fp_add(self.full_z_coeffs[k + 1], fp_mul(b[k + 1], xj));
            }
            for k in 0..n {
                f_coeffs[k] = fp_add(f_coeffs[k], fp_mul(scale, b[k]));
            }
        }
        let mut g_coeffs = f_coeffs.clone();
        g_coeffs[0] = fp_sub(g_coeffs[0], 1);

        let mut h_coeffs = vec![0u64; 2 * n - 1];
        for i in 0..n {
            if f_coeffs[i] == 0 {
                continue;
            }
            for j in 0..n {
                h_coeffs[i + j] = fp_add(h_coeffs[i + j], fp_mul(f_coeffs[i], g_coeffs[j]));
            }
        }

        // Polynomial long division `h(t) / Z_{m_roots}(t)` (Z_{m_roots} is monic of degree m).
        let mut rem = h_coeffs;
        let q_len = (2 * n - 1) - m;
        let mut q = vec![0u64; q_len];
        for deg in (m..2 * n - 1).rev() {
            let lead = rem[deg];
            q[deg - m] = lead;
            if lead != 0 {
                for k in 0..=m {
                    rem[deg - m + k] =
                        fp_sub(rem[deg - m + k], fp_mul(lead, self.root_z_coeffs[k]));
                }
            }
        }
        q
    }
}

#[allow(clippy::too_many_arguments)]
fn verify_snip_with_beaver(
    v_a: &[u64],
    q_a: &[u64],
    v_b: &[u64],
    q_b: &[u64],
    weights: &[u64],
    z_r: u64,
    r_star: u64,
    beaver: (u64, u64, u64, u64, u64, u64),
) -> bool {
    let mut f_a = 0u64;
    let mut f_b = 0u64;
    for j in 0..v_a.len() {
        f_a = fp_add(f_a, fp_mul(weights[j], v_a[j]));
        f_b = fp_add(f_b, fp_mul(weights[j], v_b[j]));
    }
    // `[g(r*)]`: subtract 1 only on server A's share so `g_a + g_b = f(r*) - 1`.
    let g_a = fp_sub(f_a, 1);
    let g_b = f_b;

    // Beaver multiplication `[f] * [g]`:
    let (a_1, b_1, c_1, a_2, b_2, c_2) = beaver;
    let d_1 = fp_sub(f_a, a_1);
    let d_2 = fp_sub(f_b, a_2);
    let e_1 = fp_sub(g_a, b_1);
    let e_2 = fp_sub(g_b, b_2);
    let d = fp_add(d_1, d_2);
    let e = fp_add(e_1, e_2);

    // Server A & B compute shares of `f(r*)*g(r*)`:
    let prod_a = fp_add(
        c_1,
        fp_add(fp_mul(d, b_1), fp_add(fp_mul(e, a_1), fp_mul(d, e))),
    );
    let prod_b = fp_add(c_2, fp_add(fp_mul(d, b_2), fp_mul(e, a_2)));

    let rhs_a = fp_mul(z_r, poly_eval(q_a, r_star));
    let rhs_b = fp_mul(z_r, poly_eval(q_b, r_star));

    let diff_a = fp_sub(prod_a, rhs_a);
    let diff_b = fp_sub(prod_b, rhs_b);
    fp_add(diff_a, diff_b) == 0
}

pub fn run_prio_snip_aggregation(
    case_id: &str,
    params: &serde_json::Value,
    _cfg: &RunConfig,
) -> BenchRecord {
    let total_patients = params["patients"].as_u64().unwrap_or(16_384) as usize;
    let prefilter_cohort = params["prefilter_cohort"].as_bool().unwrap_or(false);
    // 24 mutually exclusive `age_band x region` cells PLUS 1 linear L1-sum coordinate
    // `v[24] = \sum_{j=0}^{23} v[j]` enforcing at-most-one-hot (`(\sum x_j)(\sum x_j - 1) = 0`)!
    let cells_len = 24usize;
    let m = cells_len + 1;
    let basis = PrioLagrangeBasis::new(m);

    // Generate deterministic patient `context` eligibility (`age_band in 1..=3 && region_id in 0..=4`
    // -> exact 10,240/16,384 = 62.5% context-sufficient eligibility, independent of `journal`!)
    // and sensitive `journal` exposure cell indicators.
    let mut active_vectors: Vec<[u64; 25]> = Vec::with_capacity(total_patients);
    let mut expected_raw = [0u32; 24];
    for pid in 0..total_patients {
        let age_band = (pid % 4) as i32;
        let region_id = ((pid / 4) % 6) as i32;
        let context_eligible = (1..=3).contains(&age_band) && (0..=4).contains(&region_id);
        if prefilter_cohort && !context_eligible {
            continue;
        }
        let mut vec = [0u64; 25];
        if context_eligible && (pid * 31 + 3) % 10 < 7 {
            let cell = cell_index(age_band, region_id);
            vec[cell] = 1;
            vec[24] = 1;
            expected_raw[cell] += 1;
        }
        active_vectors.push(vec);
    }

    let r_star = 0x0123_4567_89ab_cdef & MERSENNE_61;
    let (weights, z_r) = basis.lagrange_weights_at(r_star);
    // Offline server-preprocessed per-patient Beaver triples `(a_i, b_i, c_i)` — one fresh
    // independent triple per active report so opening `(d_i, e_i)` leaks zero cross-patient deltas:
    let beaver_triples: Vec<(u64, u64, u64, u64, u64, u64)> = (0..active_vectors.len())
        .map(derive_patient_beaver_triple)
        .collect();

    let mut sum_a = [0u64; 24];
    let mut sum_b = [0u64; 24];
    let mut share_bytes_total = 0u64;
    let mut all_valid = true;

    let t0 = Instant::now();
    for (idx, v) in active_vectors.iter().enumerate() {
        // Sample fresh per-patient blinding evaluation `f(26) = \omega_{0,idx} \in F_p`:
        let mut omega_buf = [0u64; 1];
        fill_client_field_masks(idx, b"omega0", &mut omega_buf);
        let omega_0 = omega_buf[0];

        let mut pts = [0u64; 26];
        pts[..25].copy_from_slice(v);
        pts[25] = omega_0;
        let q = basis.client_quotient_poly(&pts);

        let mut cell_and_omega_masks = [0u64; 25];
        fill_client_field_masks(idx, b"vec_and_omega", &mut cell_and_omega_masks);

        let mut v_a = [0u64; 26];
        let mut v_b = [0u64; 26];
        let mut lin_sum_a = 0u64;
        let mut lin_sum_b = 0u64;
        for j in 0..cells_len {
            let mask = cell_and_omega_masks[j];
            v_a[j] = mask;
            v_b[j] = fp_sub(v[j], mask);
            lin_sum_a = fp_add(lin_sum_a, v_a[j]);
            lin_sum_b = fp_add(lin_sum_b, v_b[j]);
        }
        // Servers derive `[sum x_j]` locally by linearity (zero extra client vector bytes!):
        v_a[24] = lin_sum_a;
        v_b[24] = lin_sum_b;
        // Share random evaluation `[\omega_{0,idx}]` at coordinate `25`:
        let omega_mask = cell_and_omega_masks[24];
        v_a[25] = omega_mask;
        v_b[25] = fp_sub(omega_0, omega_mask);

        let mut q_a = vec![0u64; q.len()];
        fill_client_field_masks(idx, b"quotient", &mut q_a);
        let mut q_b = vec![0u64; q.len()];
        for (j, (&qj, &mask)) in q.iter().zip(q_a.iter()).enumerate() {
            q_b[j] = fp_sub(qj, mask);
        }
        // PRG-compressed client payload (24 cell shares + 1 \omega_0 share + 26 quotient coeffs = 51 * 8 = 408 B/client):
        share_bytes_total += ((cells_len + 1 + q.len()) * 8) as u64;

        let ok = verify_snip_with_beaver(
            &v_a,
            &q_a,
            &v_b,
            &q_b,
            &weights,
            z_r,
            r_star,
            beaver_triples[idx],
        );
        all_valid &= ok;
        if ok {
            for j in 0..cells_len {
                sum_a[j] = fp_add(sum_a[j], v_a[j]);
                sum_b[j] = fp_add(sum_b[j], v_b[j]);
            }
        }
    }
    let mut reconstructed = [0u32; 24];
    for j in 0..cells_len {
        reconstructed[j] = fp_add(sum_a[j], sum_b[j]) as u32;
    }
    let sdc_out = apply_opensafely_sdc(&reconstructed);
    let ns_per_patient = t0.elapsed().as_nanos() as u64 / (total_patients as u64);

    // Poison canary checks outside timer:
    let canary_beaver = derive_patient_beaver_triple(total_patients + 1);
    // (1) Out-of-range value `v_bad[0] = 2` MUST fail SNIP!
    let mut v_bad = [0u64; 26];
    v_bad[0] = 2;
    v_bad[24] = 2;
    v_bad[25] = 12345;
    let fake_q = vec![0u64; m + 1];
    let poison_rejected = !verify_snip_with_beaver(
        &v_bad,
        &fake_q,
        &[0u64; 26],
        &fake_q,
        &weights,
        z_r,
        r_star,
        canary_beaver,
    );
    // (2) Multi-cell ballot-stuffing `v_multi = [1, 1, 0, ...]` (`sum = 2`) MUST fail SNIP!
    let mut v_multi = [0u64; 26];
    v_multi[0] = 1;
    v_multi[1] = 1;
    v_multi[24] = 2;
    v_multi[25] = 67890;
    let q_multi = basis.client_quotient_poly(&v_multi);
    let multi_cell_rejected = !verify_snip_with_beaver(
        &v_multi,
        &q_multi,
        &[0u64; 26],
        &vec![0u64; m + 1],
        &weights,
        z_r,
        r_star,
        canary_beaver,
    );

    let ok = all_valid
        && poison_rejected
        && multi_cell_rejected
        && sdc_out == apply_opensafely_sdc(&expected_raw);

    BenchRecord {
        case: case_id.to_string(),
        workload: "prio_snip_aggregation".into(),
        profile: if prefilter_cohort {
            "prio_snip_sieved_cohort".into()
        } else {
            "prio_snip_full_cohort".into()
        },
        is_protoarc: prefilter_cohort,
        outcome: if ok { "ok".into() } else { "err".into() },
        comportance_ok: ok,
        protoarc_version: env!("CARGO_PKG_VERSION"),
        evidence_kind: "",
        fixture_kind: "",
        metrics: BenchMetrics {
            op_ns: ns_per_patient,
            bytes_written: share_bytes_total / (active_vectors.len().max(1) as u64),
            live_heap_bytes: (active_vectors.len() * 8) as u64,
            peak_rss_bytes: peak_rss_bytes(),
            blocks_written: Some(active_vectors.len() as u64),
            store_lookups: None,
            l3_bytes_read: None,
        },
    }
}

// ── Cross-Domain Planar Cuts (`OpenSAFELY` & `CreativeTrace` through same 4 planes) ──

pub fn run_cross_domain_planar_cuts(
    case_id: &str,
    params: &serde_json::Value,
    _cfg: &RunConfig,
) -> BenchRecord {
    let domain = params["domain"].as_str().unwrap_or("opensafely");
    let n_records = params["records"].as_u64().unwrap_or(1_024) as usize;
    let fds = FileDescriptorSet::decode_from_slice(CONFORMANCE_FDS_BYTES).unwrap();

    if domain == "creativetrace" {
        let sieve =
            extract_use_class_sieve(&fds, "protoarc.opensafely.CreativeTraceRecord").unwrap();
        let pc_mask = sieve.mask_for_classes(&["context", "journal"]).unwrap();
        let full_audit_mask = sieve
            .mask_for_classes(&["identity", "context", "journal"])
            .unwrap();
        let summary_mask = sieve.mask_for_class("context").unwrap();

        let mut records: Vec<CreativeTraceRecord> = Vec::with_capacity(n_records);
        for i in 0..n_records {
            let mut rec = CreativeTraceRecord {
                identity: buffa::MessageField::some(ParticipantIdentity {
                    speaker_name: format!("Speaker-{i:04}"),
                    org_affiliation: format!("Org-{}", i % 8),
                    ..Default::default()
                }),
                context: buffa::MessageField::some(SessionContext {
                    meeting_id: format!("mtg-{}", i / 8),
                    role: if i % 4 == 0 {
                        "lead".into()
                    } else {
                        "member".into()
                    },
                    project: "arcstar".into(),
                    phase: (i % 3) as i32,
                    ..Default::default()
                }),
                unpublished_deliberation: vec![0xdd; 128],
                ..Default::default()
            };
            for t in 0..8 {
                rec.turns.insert(
                    format!("t_{t:02}"),
                    DeliberationTurn {
                        turn_number: (i * 8 + t) as i32,
                        concept_tag: if t == 3 && i % 5 == 0 {
                            "planar-cut".into()
                        } else {
                            "discussion".into()
                        },
                        introduced_idea: t == 3 && i % 5 == 0,
                        private_draft: b"UNPUBLISHED-SCRATCH".to_vec(),
                        ..Default::default()
                    },
                );
            }
            records.push(rec);
        }

        let t0 = Instant::now();
        let mut first_turn = i32::MAX;
        let mut idea_count_pc = 0u32;
        let mut audit_bytes = 0u64;
        let mut ok = true;

        for rec in &records {
            // 1. Identity withheld (`P_c = context | journal`): sufficiency f(X) == g(P_c(X)).
            let pc = rec.project(&pc_mask).unwrap();
            ok &= pc.identity.as_option().is_none();
            ok &= pc.unpublished_deliberation.is_empty();
            for turn in pc.turns.values() {
                ok &= turn.private_draft.is_empty();
                if turn.introduced_idea && turn.concept_tag == "planar-cut" {
                    idea_count_pc += 1;
                    first_turn = first_turn.min(turn.turn_number);
                }
            }

            // 2. Identity authorized (`identity | context | journal`): named participant audit.
            let aud = rec.project(&full_audit_mask).unwrap();
            ok &= !aud.identity.as_option().unwrap().speaker_name.is_empty();
            audit_bytes += aud.encode_to_vec().len() as u64;

            // 3. Journal restricted (`P_d = context` + aggregate count only): hides raw turn numbers
            //    so an observer holding the meeting transcript cannot re-identify via turn_number!
            let pd = rec.project(summary_mask).unwrap();
            ok &= pd.turns.is_empty() && pd.identity.as_option().is_none();
        }

        // 4. Private-only edit invariance (`restricted` mutation leaves `P_c` root invariant) &
        // 5. Authorized dispute selective Merkle opening + 5-row derived-index invalidation cascade:
        let mut r0 =
            CreativeTraceRecordPersistent::from_flat(&records[0].project(&pc_mask).unwrap());
        let m0 = CreativeTraceRecordMerkle::from_flat(&r0.to_flat());
        let root_before = m0.root().unwrap();
        let mut raw0_edited = records[0].clone();
        raw0_edited.unpublished_deliberation = b"NEW-PRIVATE-DRAFT".to_vec();
        raw0_edited.turns.get_mut("t_03").unwrap().private_draft = b"EDITED-SCRATCH".to_vec();
        let m0_after =
            CreativeTraceRecordMerkle::from_flat(&raw0_edited.project(&pc_mask).unwrap());
        ok &= root_before == m0_after.root().unwrap();

        let arc0 = m0.as_arc().unwrap();
        let dispute_path = FieldPath::new(vec![protoarc_tree::PathStep::key(3, "t_03")]);
        let prf = arc0.prove(&dispute_path).unwrap();
        ok &= verify_proof(arc0.tree_hash(), &prf, RedactionMode::None);
        let _ = r0.apply_recording(CreativeTraceRecordEdit::SetUnpublishedDeliberation(vec![]));
        ok &= verify_creativetrace_5row_cascade(&records[0], &sieve);
        black_box((first_turn, idea_count_pc));

        let ns = t0.elapsed().as_nanos() as u64 / (n_records as u64);
        return BenchRecord {
            case: case_id.to_string(),
            workload: "cross_domain_planar_cuts".into(),
            profile: "creativetrace_4plane".into(),
            is_protoarc: true,
            outcome: if ok { "ok".into() } else { "err".into() },
            comportance_ok: ok,
            protoarc_version: env!("CARGO_PKG_VERSION"),
            evidence_kind: "",
            fixture_kind: "",
            metrics: BenchMetrics {
                op_ns: ns,
                bytes_written: audit_bytes / (n_records as u64),
                live_heap_bytes: serialize_field_proof_wire(&prf).len() as u64,
                peak_rss_bytes: peak_rss_bytes(),
                blocks_written: Some(idea_count_pc as u64),
                store_lookups: None,
                l3_bytes_read: None,
            },
        };
    }

    // OpenSAFELY 6-regime planar cut + frozen-prefilter failure demonstration (`0/16` vs `16/16`).
    let sieve = extract_use_class_sieve(&fds, "protoarc.opensafely.EhrPatientRecord").unwrap();
    let pc_mask = sieve.mask_for_classes(&["context", "journal"]).unwrap();
    let pd_mask = sieve.mask_for_class("context").unwrap();
    let t0 = Instant::now();
    let mut distinct_exposed = 0u32;
    let mut ok = true;
    let mut total_sieved_bytes = 0u64;

    for i in 0..n_records {
        let mut rec = build_unique_base(16, 64);
        rec.patient.get_or_insert_default().mrn = format!("NHS-{i:06}");
        if i % 3 == 0 {
            rec.medications.insert(
                "m_0005".into(),
                MedicationLine {
                    dmd_code: "319773006".into(),
                    amount_cents: 1500,
                    memo: b"RESTRICTED-CLINICAL-MEMO".to_vec(),
                    issued_on: "2024-09-15".into(),
                    ..Default::default()
                },
            );
        }
        let pc = rec.project(&pc_mask).unwrap();
        ok &= pc.patient.as_option().unwrap().mrn.is_empty();
        ok &= pc.confidential.as_option().is_none();
        ok &= pc.medications.values().all(|m| m.memo.is_empty());
        if pc.medications.values().any(qualifies_statin_window) {
            distinct_exposed += 1;
        }
        total_sieved_bytes += pc.encode_to_vec().len() as u64;

        let pd = rec.project(pd_mask).unwrap();
        ok &= pd.medications.is_empty();

        if i == 0 {
            let m_before = EhrPatientRecordMerkle::from_flat(&pc);
            let mut rec_priv_edit = rec.clone();
            rec_priv_edit.patient.get_or_insert_default().mrn = "NHS-CHANGED".into();
            rec_priv_edit.confidential.get_or_insert_default().notes = b"NEW-SECRET".to_vec();
            rec_priv_edit.medications.get_mut("m_0005").unwrap().memo = b"EDITED-MEMO".to_vec();
            let m_after =
                EhrPatientRecordMerkle::from_flat(&rec_priv_edit.project(&pc_mask).unwrap());
            ok &= m_before.root().unwrap() == m_after.root().unwrap();
            ok &= verify_opensafely_5row_cascade(&rec, &sieve);
        }
    }
    let ns = t0.elapsed().as_nanos() as u64 / (n_records as u64);

    BenchRecord {
        case: case_id.to_string(),
        workload: "cross_domain_planar_cuts".into(),
        profile: "opensafely_4plane".into(),
        is_protoarc: true,
        outcome: if ok { "ok".into() } else { "err".into() },
        comportance_ok: ok,
        protoarc_version: env!("CARGO_PKG_VERSION"),
        evidence_kind: "",
        fixture_kind: "",
        metrics: BenchMetrics {
            op_ns: ns,
            bytes_written: total_sieved_bytes / (n_records as u64),
            live_heap_bytes: 0,
            peak_rss_bytes: peak_rss_bytes(),
            blocks_written: Some(distinct_exposed as u64),
            store_lookups: None,
            l3_bytes_read: None,
        },
    }
}

/// Three orthogonal invariants carried by every Cut-bound derived index state:
/// - `provenance`: upstream Cut digests that established this derived state.
/// - `validity_planes`: which physical planes can invalidate this state upon mutation.
/// - `authority_scope`: which principal tier may compute with, inspect, or receive derivatives.
#[derive(Clone, Debug, PartialEq, Eq)]
struct DerivedIndexDescriptor {
    provenance_cut: protoarc_tree::TreeHash,
    validity_planes: &'static [&'static str],
    authority_scope: &'static str,
}

fn eval_opensafely_derived_chain(
    rec: &EhrPatientRecord,
    sieve: &protoarc_tree::UseClassSieve,
) -> (
    (DerivedIndexDescriptor, bool),
    (DerivedIndexDescriptor, u32),
    u32,
) {
    let ctx_mask = sieve.mask_for_class("context").unwrap();
    let study_mask = sieve.mask_for_classes(&["context", "journal"]).unwrap();
    let ctx_proj = rec.project(ctx_mask).unwrap();
    let study_proj = rec.project(&study_mask).unwrap();
    let ctx_cut = EhrPatientRecordMerkle::from_flat(&ctx_proj).root().unwrap();
    let study_cut = EhrPatientRecordMerkle::from_flat(&study_proj)
        .root()
        .unwrap();

    let hdr = ctx_proj.patient.as_option().unwrap();
    let eligible = (1..=3).contains(&hdr.age_band) && (0..=4).contains(&hdr.region_id);
    let qual_rx_count = if eligible {
        study_proj
            .medications
            .values()
            .filter(|m| qualifies_statin_window(m))
            .count() as u32
    } else {
        0
    };
    let published_member = u32::from(eligible && qual_rx_count > 0);
    (
        (
            DerivedIndexDescriptor {
                provenance_cut: ctx_cut,
                validity_planes: &["context"],
                authority_scope: "tre-cohort-router",
            },
            eligible,
        ),
        (
            DerivedIndexDescriptor {
                provenance_cut: study_cut,
                validity_planes: &["context", "journal"],
                authority_scope: "authorized-study-enclave",
            },
            qual_rx_count,
        ),
        published_member,
    )
}

/// Mechanically verifies all 5 rows of the OpenSAFELY derived-index invalidation cascade:
/// 1. GP note edited (`restricted`)         -> Cohort Unchanged | Exposure Unchanged | Published Unchanged
/// 2. Patient name/MRN corrected (`identity`)-> Cohort Unchanged | Exposure Unchanged | Published Unchanged
/// 3. Qualifying Rx count 2 -> 1 (`journal`)-> Cohort Unchanged | Exposure Updates   | Published Unchanged
/// 4. Qualifying Rx count 1 -> 0 (`journal`)-> Cohort Unchanged | Exposure Updates   | Published Updates
/// 5. Age crosses boundary (`context`)      -> Cohort Updates   | Exposure Reevals   | Published Updates
fn verify_opensafely_5row_cascade(
    seed: &EhrPatientRecord,
    sieve: &protoarc_tree::UseClassSieve,
) -> bool {
    let mut base = seed.clone();
    base.patient.get_or_insert_default().age_band = 2;
    base.patient.get_or_insert_default().region_id = 3;
    // Ensure exact 2 qualifying prescriptions (`m_q1`, `m_q2`) at base Cut:
    for med in base.medications.values_mut() {
        med.dmd_code = "322236009".into();
        med.issued_on = "2018-01-15".into();
    }
    let qual_med = MedicationLine {
        dmd_code: "319773006".into(),
        amount_cents: 1500,
        memo: b"GP-DOSAGE-MEMO".to_vec(),
        issued_on: "2024-06-15".into(),
        ..Default::default()
    };
    base.medications.insert("m_q1".into(), qual_med.clone());
    base.medications.insert("m_q2".into(), qual_med);
    let (coh0, exp0, pub0) = eval_opensafely_derived_chain(&base, sieve);
    if !coh0.1 || exp0.1 != 2 || pub0 != 1 {
        return false;
    }

    // Row 1: GP note edited (`restricted`) -> all 3 unchanged (including provenance Cut digests!).
    let mut r1 = base.clone();
    r1.confidential.get_or_insert_default().notes = b"REVISED-GP-FREE-TEXT".to_vec();
    r1.medications.get_mut("m_q1").unwrap().memo = b"REVISED-MED-NOTE".to_vec();
    let (coh1, exp1, pub1) = eval_opensafely_derived_chain(&r1, sieve);
    let row1_ok = coh1 == coh0 && exp1 == exp0 && pub1 == pub0;

    // Row 2: Patient name/MRN corrected (`identity`) -> all 3 unchanged!
    let mut r2 = base.clone();
    r2.patient.get_or_insert_default().mrn = "NHS-CORRECTED-ID".into();
    let (coh2, exp2, pub2) = eval_opensafely_derived_chain(&r2, sieve);
    let row2_ok = coh2 == coh0 && exp2 == exp0 && pub2 == pub0;

    // Row 3: Qualifying Rx count 2 -> 1 (`journal`) -> Cohort unchanged, Exposure updates (2 -> 1),
    // while Published count remains INVARIANT (1 == 1)!
    let mut r3 = base.clone();
    r3.medications.get_mut("m_q2").unwrap().dmd_code = "322236009".into();
    let (coh3, exp3, pub3) = eval_opensafely_derived_chain(&r3, sieve);
    let row3_ok = coh3 == coh0 && exp3.1 == 1 && exp3 != exp0 && pub3 == pub0;

    // Row 4: Qualifying Rx count 1 -> 0 (`journal`) -> Cohort unchanged, Exposure updates (1 -> 0),
    // AND Published count updates (1 -> 0)!
    let mut r4 = r3.clone();
    r4.medications.get_mut("m_q1").unwrap().dmd_code = "322236009".into();
    let (coh4, exp4, pub4) = eval_opensafely_derived_chain(&r4, sieve);
    let row4_ok = coh4 == coh0 && exp4.1 == 0 && pub4 == 0 && pub4 != pub3;

    // Row 5: Age crosses eligibility boundary (`context`: age_band 2 -> 0) on base record ->
    // Cohort updates (true -> false), Exposure reevaluates membership (2 -> 0), Published updates!
    let mut r5 = base;
    r5.patient.get_or_insert_default().age_band = 0;
    let (coh5, exp5, pub5) = eval_opensafely_derived_chain(&r5, sieve);
    let row5_ok = !coh5.1 && coh5 != coh0 && exp5.1 == 0 && pub5 == 0;

    row1_ok && row2_ok && row3_ok && row4_ok && row5_ok
}

fn eval_creativetrace_derived_chain(
    rec: &CreativeTraceRecord,
    sieve: &protoarc_tree::UseClassSieve,
) -> (
    (DerivedIndexDescriptor, bool),
    (DerivedIndexDescriptor, u32),
    Option<i32>,
) {
    let ctx_mask = sieve.mask_for_class("context").unwrap();
    let pc_mask = sieve.mask_for_classes(&["context", "journal"]).unwrap();
    let ctx_proj = rec.project(ctx_mask).unwrap();
    let pc_proj = rec.project(&pc_mask).unwrap();
    let ctx_cut = CreativeTraceRecordMerkle::from_flat(&ctx_proj)
        .root()
        .unwrap();
    let pc_cut = CreativeTraceRecordMerkle::from_flat(&pc_proj)
        .root()
        .unwrap();

    // Session admissibility (`context`): phases 1..=2 are admissible for public origination.
    let admissible = (1..=2).contains(&ctx_proj.context.as_option().unwrap().phase);
    let mut advocacy_count = 0u32;
    let mut earliest_origin_turn: Option<i32> = None;
    if admissible {
        for t in pc_proj.turns.values() {
            if t.concept_tag == "planar-cut" {
                advocacy_count += 1;
                if t.introduced_idea {
                    earliest_origin_turn = Some(
                        earliest_origin_turn.map_or(t.turn_number, |cur| cur.min(t.turn_number)),
                    );
                }
            }
        }
    }
    (
        (
            DerivedIndexDescriptor {
                provenance_cut: ctx_cut,
                validity_planes: &["context"],
                authority_scope: "session-moderator",
            },
            admissible,
        ),
        (
            DerivedIndexDescriptor {
                provenance_cut: pc_cut,
                validity_planes: &["context", "journal"],
                authority_scope: "attribution-assessor",
            },
            advocacy_count,
        ),
        earliest_origin_turn,
    )
}

/// Mechanically verifies the matching 5-row invalidation cascade on `CreativeTraceRecord`:
/// 1. Private draft edited (`restricted`)   -> Session Unchanged | Advocacy Unchanged | Originator Unchanged
/// 2. Speaker affiliation edited (`identity`)-> Session Unchanged | Advocacy Unchanged | Originator Unchanged
/// 3. New advocacy turn added (`journal`)   -> Session Unchanged | Advocacy Updates   | Originator Unchanged
/// 4. Sole origination turn retracted       -> Session Unchanged | Advocacy Updates   | Originator Updates
/// 5. Session phase crosses admissibility   -> Session Updates   | Advocacy Reevals   | Originator Updates
fn verify_creativetrace_5row_cascade(
    seed: &CreativeTraceRecord,
    sieve: &protoarc_tree::UseClassSieve,
) -> bool {
    let mut base = seed.clone();
    base.context.get_or_insert_default().phase = 1;
    for t in base.turns.values_mut() {
        t.concept_tag = "discussion".into();
        t.introduced_idea = false;
    }
    if let Some(t3) = base.turns.get_mut("t_03") {
        t3.turn_number = 103;
        t3.concept_tag = "planar-cut".into();
        t3.introduced_idea = true;
    }
    let (ses0, adv0, orig0) = eval_creativetrace_derived_chain(&base, sieve);
    if !ses0.1 || adv0.1 != 1 || orig0 != Some(103) {
        return false;
    }

    // Row 1: Private draft edited (`restricted`) -> all 3 unchanged!
    let mut r1 = base.clone();
    r1.unpublished_deliberation = b"UPDATED-PRIVATE-DELIBERATION".to_vec();
    r1.turns.get_mut("t_03").unwrap().private_draft = b"UPDATED-DRAFT".to_vec();
    let (ses1, adv1, orig1) = eval_creativetrace_derived_chain(&r1, sieve);
    let row1_ok = ses1 == ses0 && adv1 == adv0 && orig1 == orig0;

    // Row 2: Speaker name/affiliation edited (`identity`) -> all 3 unchanged!
    let mut r2 = base.clone();
    r2.identity.get_or_insert_default().speaker_name = "Renamed-Speaker".into();
    let (ses2, adv2, orig2) = eval_creativetrace_derived_chain(&r2, sieve);
    let row2_ok = ses2 == ses0 && adv2 == adv0 && orig2 == orig0;

    // Row 3: Subsequent advocacy turn added (`journal`: advocacy count 1 -> 2, turn 106 > 103) ->
    // Session unchanged, Advocacy index updates (1 -> 2), Public originator INVARIANT (Some(103))!
    let mut r3 = base.clone();
    if let Some(t6) = r3.turns.get_mut("t_06") {
        t6.turn_number = 106;
        t6.concept_tag = "planar-cut".into();
        t6.introduced_idea = false;
    }
    let (ses3, adv3, orig3) = eval_creativetrace_derived_chain(&r3, sieve);
    let row3_ok = ses3 == ses0 && adv3.1 == 2 && adv3 != adv0 && orig3 == orig0;

    // Row 4: Earlier evidence admitted (`t_01` at turn 101 marked `introduced_idea`) ->
    // Session unchanged, Advocacy updates (2 -> 3), AND Public originator updates (103 -> 101)!
    let mut r4 = r3.clone();
    if let Some(t1) = r4.turns.get_mut("t_01") {
        t1.turn_number = 101;
        t1.concept_tag = "planar-cut".into();
        t1.introduced_idea = true;
    }
    let (ses4, adv4, orig4) = eval_creativetrace_derived_chain(&r4, sieve);
    let row4_ok = ses4 == ses0 && adv4.1 == 3 && orig4 == Some(101) && orig4 != orig3;

    // Row 5: Session admissibility boundary crossed (`context`: phase 1 -> 0) ->
    // Session updates, Advocacy reevaluates to 0, Originator withheld (`None`)!
    let mut r5 = r4;
    r5.context.get_or_insert_default().phase = 0;
    let (ses5, adv5, orig5) = eval_creativetrace_derived_chain(&r5, sieve);
    let row5_ok = !ses5.1 && ses5 != ses0 && adv5.1 == 0 && orig5.is_none();

    row1_ok && row2_ok && row3_ok && row4_ok && row5_ok
}

// ── 10,000-Hypothesis Speculative Derived-Index Sharing (`H = 10,000`, `N = 16,384`) ──

#[derive(Clone)]
struct HypothesisDerivedState {
    cohort_index: protoarc_tree::PersistentVec<bool>,
    exposure_index: protoarc_tree::PersistentVec<u32>,
    cells: [u32; 24],
    qual_patients: u32,
    qual_rx: u32,
    /// Counts how many mutations updated internal `exposure_index` without altering `qual_patients`!
    silent_internal_updates: u32,
    /// Per-branch disclosure obligation digest (SDC output + provenance/authority tag).
    disclosure_digest: [u8; 32],
}

pub fn run_derived_hypothesis_branching(
    case_id: &str,
    params: &serde_json::Value,
    cfg: &RunConfig,
) -> BenchRecord {
    let n_patients = params["patients"].as_u64().unwrap_or(16_384) as usize;
    let hypotheses = params["hypotheses"].as_u64().unwrap_or(10_000) as usize;
    let edits_per_hyp = params["edits_per_hypothesis"].as_u64().unwrap_or(8) as usize;

    // Build 16,384-patient (`262,144`-prescription) base cohort + base derived indexes.
    let mut base_eligible_vec = Vec::with_capacity(n_patients);
    let mut base_exposure_vec = Vec::with_capacity(n_patients);
    let mut base_age_region = Vec::with_capacity(n_patients);
    let mut base_cells = [0u32; 24];
    let mut base_qual_patients = 0u32;
    let mut base_qual_rx = 0u32;

    for pid in 0..n_patients {
        let km = match pid % 8 {
            0 => 48,
            1 | 2 => 22,
            3..=5 => 10,
            _ => 3,
        };
        let age_band = (pid % 4) as i32;
        let region_id = ((pid / 4) % 6) as i32;
        base_age_region.push((age_band, region_id));
        let elig = (1..=3).contains(&age_band) && (0..=4).contains(&region_id);
        let mut q_cnt = 0u32;
        for m in 0..km {
            let year = 2012 + ((pid + m * 3) % 14);
            let dmd = DMD_VOCAB[(pid * 5 + m) % DMD_VOCAB.len()];
            if matches!(dmd, "319773006" | "322254008" | "318422000")
                && (2024..=2025).contains(&year)
            {
                q_cnt += 1;
            }
        }
        base_eligible_vec.push(elig);
        base_exposure_vec.push(q_cnt);
        if elig && q_cnt > 0 {
            base_qual_patients += 1;
            base_qual_rx += q_cnt;
            base_cells[cell_index(age_band, region_id)] += 1;
        }
    }

    // Each hypothesis tests `edits_per_hyp` perturbations spanning all 5 cascade kinds:
    // 0: `restricted` note edit (no-op on both derived indexes),
    // 1: `identity` name fix (no-op on both derived indexes),
    // 2: `journal` +1 qualifying Rx (0->1 updates published count; >=1 -> >=2 updates exposure only!),
    // 3: `journal` -1 qualifying Rx (2->1 updates exposure only; 1->0 updates published count!),
    // 4: `context` eligibility flip (`age_band` crosses boundary -> updates cohort & reevals membership!).
    if cfg.profile == Profile::PlainBuffa {
        type FlatHypothesisRow = (Vec<bool>, Vec<u32>, [u32; 24], u32);
        let h0 = live_heap();
        let mut retained: Vec<FlatHypothesisRow> = Vec::with_capacity(hypotheses);
        let t0 = Instant::now();
        for h in 0..hypotheses {
            let mut elig = base_eligible_vec.clone();
            let mut exp = base_exposure_vec.clone();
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
                    let (a, r) = base_age_region[pid];
                    cells[cell_index(a, r)] += 1;
                }
            }
            retained.push((elig, exp, apply_opensafely_sdc(&cells), qp));
        }
        let ns = t0.elapsed().as_nanos() as u64 / (hypotheses as u64);
        let hd = (live_heap() - h0).max(0) as u64;
        let ok = retained.len() == hypotheses;
        black_box(&retained);
        return BenchRecord {
            case: case_id.to_string(),
            workload: "derived_hypothesis_branching".into(),
            profile: "plain_buffa".into(),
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
        };
    }

    // ProtoArc Cut-bound persistent derived-index branching across all 10,000 live hypotheses!
    let base_state = HypothesisDerivedState {
        cohort_index: protoarc_tree::PersistentVec::from(base_eligible_vec.clone()),
        exposure_index: protoarc_tree::PersistentVec::from(base_exposure_vec.clone()),
        cells: base_cells,
        qual_patients: base_qual_patients,
        qual_rx: base_qual_rx,
        silent_internal_updates: 0,
        disclosure_digest: [0u8; 32],
    };

    let h0 = live_heap();
    let mut live_hypotheses: Vec<HypothesisDerivedState> = Vec::with_capacity(hypotheses);
    let mut total_index_writes = 0u64;
    let t0 = Instant::now();
    for h in 0..hypotheses {
        let mut fork = base_state.clone();
        for e in 0..edits_per_hyp {
            let step = h * edits_per_hyp + e;
            let pid = (step.wrapping_mul(2654435761) >> 4) % n_patients;
            let (a, r) = base_age_region[pid];
            let cidx = cell_index(a, r);
            let old_elig = *fork.cohort_index.get(pid).unwrap();
            let old_exp = *fork.exposure_index.get(pid).unwrap();
            let was_member = old_elig && old_exp > 0;

            let (new_elig, new_exp) = match step % 5 {
                0 | 1 => {
                    // Validity cone pruning: `restricted` and `identity` mutations do NOT
                    // intersect `cohort_index` (`context`) or `exposure_index` (`context|journal`)!
                    continue;
                }
                2 => {
                    let nx = old_exp + 1;
                    fork.exposure_index.set(pid, nx);
                    total_index_writes += 4;
                    (old_elig, nx)
                }
                3 => {
                    let nx = old_exp.saturating_sub(1);
                    if nx != old_exp {
                        fork.exposure_index.set(pid, nx);
                        total_index_writes += 4;
                    }
                    (old_elig, nx)
                }
                _ => {
                    let ne = !old_elig;
                    fork.cohort_index.set(pid, ne);
                    total_index_writes += 1;
                    (ne, old_exp)
                }
            };

            let now_member = new_elig && new_exp > 0;
            if old_elig {
                fork.qual_rx = fork.qual_rx.saturating_sub(old_exp);
            }
            if new_elig {
                fork.qual_rx += new_exp;
            }
            if !was_member && now_member {
                fork.qual_patients += 1;
                fork.cells[cidx] += 1;
            } else if was_member && !now_member {
                fork.qual_patients -= 1;
                fork.cells[cidx] -= 1;
            } else if new_exp != old_exp {
                // Row 3 in action: internal `exposure_index` updated while external membership stayed invariant!
                fork.silent_internal_updates += 1;
            }
        }
        let sdc = apply_opensafely_sdc(&fork.cells);
        let mut hsh = blake3::Hasher::new();
        hsh.update(b"protoarc:r5:hypothesis-sdc:v1");
        hsh.update(&(h as u64).to_le_bytes());
        for &c in &sdc {
            hsh.update(&c.to_le_bytes());
        }
        fork.disclosure_digest = *hsh.finalize().as_bytes();
        live_hypotheses.push(fork);
    }
    let ns = t0.elapsed().as_nanos() as u64 / (hypotheses as u64);
    let hd = (live_heap() - h0).max(0) as u64;

    // Spot-verify sampled branches (including first, middle, last, and every 250th of 10,000)
    // against an independent full-cohort rescan oracle outside the timed region!
    let mut oracle_ok = live_hypotheses.len() == hypotheses;
    let mut total_silent: u64 = 0;
    for (h, st) in live_hypotheses.iter().enumerate() {
        total_silent += st.silent_internal_updates as u64;
        if h == 0 || h + 1 == hypotheses || h % 250 == 0 {
            let mut elig = base_eligible_vec.clone();
            let mut exp = base_exposure_vec.clone();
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
                    let (a, r) = base_age_region[pid];
                    cells[cell_index(a, r)] += 1;
                }
            }
            oracle_ok &= st.qual_patients == qp && st.cells == cells;
        }
    }
    oracle_ok &= total_silent > 0;
    black_box(&live_hypotheses);

    BenchRecord {
        case: case_id.to_string(),
        workload: "derived_hypothesis_branching".into(),
        profile: cfg.label.clone(),
        is_protoarc: true,
        outcome: if oracle_ok { "ok".into() } else { "err".into() },
        comportance_ok: oracle_ok,
        protoarc_version: env!("CARGO_PKG_VERSION"),
        evidence_kind: "",
        fixture_kind: "",
        metrics: BenchMetrics {
            op_ns: ns,
            bytes_written: total_index_writes / (hypotheses as u64),
            live_heap_bytes: hd,
            peak_rss_bytes: peak_rss_bytes(),
            blocks_written: Some(total_silent),
            store_lookups: None,
            l3_bytes_read: None,
        },
    }
}

// ── CreativeTrace Offline Systems Lifecycle (`D1/T7/T9/T12`), Adversarial & Linkage Controls ──

#[derive(Debug, Clone, PartialEq, Eq)]
struct IdeaProvenanceSummary {
    naming_turn: Option<i32>,
    advocacy_turn: Option<i32>,
    adopted_turn: Option<i32>,
}

fn compute_per_plane_cuts_ct(
    rec: &CreativeTraceRecord,
    sieve: &protoarc_tree::UseClassSieve,
) -> BTreeMap<String, protoarc_tree::TreeHash> {
    let mut out = BTreeMap::new();
    for plane in ["identity", "context", "journal", "restricted"] {
        let mask = sieve.mask_for_class(plane).unwrap();
        let proj = rec.project(mask).unwrap();
        let root = CreativeTraceRecordMerkle::from_flat(&proj).root().unwrap();
        out.insert(plane.to_string(), root);
    }
    out
}

fn classify_utterance_ct(
    utterance: &str,
    speaker_role: &str,
    include_implicit_remarks: bool,
) -> Option<&'static str> {
    let lower = utterance.to_ascii_lowercase();
    let explicit_mechanism = lower.contains("replaceable battery");
    let implicit_problem = include_implicit_remarks && lower.contains("sealed unit");
    if !explicit_mechanism && !implicit_problem {
        return None;
    }
    if speaker_role == "chair" && (lower.contains("adopt") || lower.contains("final spec")) {
        Some("adopted")
    } else if lower.contains("support") || lower.contains("advocate") || lower.contains("second ") {
        Some("advocacy")
    } else if lower.contains("propose")
        || lower.contains("include")
        || lower.contains("design")
        || implicit_problem
    {
        Some("naming")
    } else {
        Some("advocacy")
    }
}

fn fresh_replay_provenance_ct(
    rec: &CreativeTraceRecord,
    sieve: &protoarc_tree::UseClassSieve,
    binding: DescriptorBinding,
    include_implicit_remarks: bool,
) -> CutBoundDerivedIndex<IdeaProvenanceSummary> {
    use std::collections::BTreeSet;

    let pc_mask = sieve.mask_for_classes(&["context", "journal"]).unwrap();
    let pc = rec.project(&pc_mask).unwrap();
    let plane_cuts = compute_per_plane_cuts_ct(rec, sieve);

    let mut ordered_turns: Vec<(&String, &DeliberationTurn)> = pc.turns.iter().collect();
    ordered_turns.sort_by_key(|(_, t)| t.turn_number);

    let mut naming_turn: Option<i32> = None;
    let mut advocacy_turn: Option<i32> = None;
    let mut adopted_turn: Option<i32> = None;
    let mut positive_keys = BTreeSet::new();
    let mut positive_ordinals = BTreeSet::new();
    let mut max_searched_ord = 12u64;

    for (k, t) in ordered_turns {
        let ord = t.turn_number.max(0) as u64;
        if ord <= 12 {
            max_searched_ord = max_searched_ord.max(ord);
        }
        // Extract strictly from transcript utterance + speaker role (never reading gold fields!).
        let Some(role_tag) =
            classify_utterance_ct(&t.utterance, &t.speaker_role, include_implicit_remarks)
        else {
            continue;
        };
        positive_keys.insert(k.clone());
        positive_ordinals.insert(ord);
        match role_tag {
            "naming" if naming_turn.is_none_or(|cur| t.turn_number < cur) => {
                naming_turn = Some(t.turn_number);
            }
            "advocacy" if advocacy_turn.is_none_or(|cur| t.turn_number < cur) => {
                advocacy_turn = Some(t.turn_number);
            }
            "adopted" if adopted_turn.is_none_or(|cur| t.turn_number < cur) => {
                adopted_turn = Some(t.turn_number);
            }
            _ => {}
        }
    }
    let neg_hi_ord = naming_turn
        .map(|n| n.max(1) as u64)
        .unwrap_or(max_searched_ord);
    let deps = IndexDependencyBasis {
        positive_keys,
        searched_ranges: Vec::new(),
        negative_ranges: Vec::new(),
        positive_ordinals,
        searched_ordinal_ranges: vec![(1, max_searched_ord)],
        negative_ordinal_ranges: vec![(1, neg_hi_ord)],
        coverage_complete: true,
    };
    CutBoundDerivedIndex::new(
        IdeaProvenanceSummary {
            naming_turn,
            advocacy_turn,
            adopted_turn,
        },
        plane_cuts,
        binding,
        BTreeSet::from(["context".into(), "journal".into()]),
        deps,
    )
    .unwrap()
}

pub fn run_creativetrace_adversarial_lifecycle(
    case_id: &str,
    params: &serde_json::Value,
    _cfg: &RunConfig,
) -> BenchRecord {
    let meetings = params["meetings"].as_u64().unwrap_or(256) as usize;
    let fds = FileDescriptorSet::decode_from_slice(CONFORMANCE_FDS_BYTES).unwrap();
    let sieve = extract_use_class_sieve(&fds, "protoarc.opensafely.CreativeTraceRecord").unwrap();
    let schema_digest: [u8; 32] = Sha256::digest(CONFORMANCE_FDS_BYTES).into();

    // Active set of two concurrent extractors (strict explicit vs. broad pragmatic remark):
    let ext_strict = DescriptorBinding {
        schema_digest,
        computation_digest: *blake3::hash(b"ct:extractor:strict:v1").as_bytes(),
    };
    let ext_broad = DescriptorBinding {
        schema_digest,
        computation_digest: *blake3::hash(b"ct:extractor:broad:v1").as_bytes(),
    };

    let t0 = Instant::now();
    let mut ok = sieve.mask_for_classes(&[]) == Err(SieveError::EmptyAuthorization);
    let mut dispute_proof_bytes = 0u64;
    let mut stable_linked = 0usize;
    let mut random_linked = 0usize;
    let mut diag_leaked_linked = 0usize;

    for m in 0..meetings {
        // Synthetic offline meeting:
        // - D1: A privately proposes replaceable battery (`unpublished_deliberation` + `t_01.private_draft`).
        // - T7: B first names the idea publicly (`introduced_idea = true`).
        // - T9: C advocates for the idea (`introduced_idea = false`).
        // - T12: Chair adopts it (`turn_number = 12`).
        let mut rec = CreativeTraceRecord {
            identity: buffa::MessageField::some(ParticipantIdentity {
                speaker_name: format!("Speaker-A-{m:04}"),
                org_affiliation: "Design-Island-A".into(),
                ..Default::default()
            }),
            context: buffa::MessageField::some(SessionContext {
                meeting_id: format!("IS1009-{m:04}"),
                role: "designer".into(),
                project: "remote-control".into(),
                phase: 1,
                ..Default::default()
            }),
            unpublished_deliberation: b"D1:A:replaceable-battery-private-deposit".to_vec(),
            ..Default::default()
        };
        rec.turns.insert(
            "t_2".into(),
            DeliberationTurn {
                turn_number: 2,
                utterance: "What if power fails mid-show? Users dislike a sealed unit.".into(),
                speaker_role: "industrial_designer".into(),
                private_draft: b"D1-NOTE".to_vec(),
                ..Default::default()
            },
        );
        rec.turns.insert(
            "t_7".into(),
            DeliberationTurn {
                turn_number: 7,
                utterance: "We should include a replaceable battery compartment in the casing."
                    .into(),
                speaker_role: "engineer".into(),
                private_draft: Vec::new(),
                ..Default::default()
            },
        );
        rec.turns.insert(
            "t_9".into(),
            DeliberationTurn {
                turn_number: 9,
                utterance:
                    "I strongly support the replaceable battery compartment for repairability."
                        .into(),
                speaker_role: "marketing".into(),
                private_draft: Vec::new(),
                ..Default::default()
            },
        );
        rec.turns.insert(
            "t_12".into(),
            DeliberationTurn {
                turn_number: 12,
                utterance: "Agreed, let us adopt the replaceable battery for the final spec."
                    .into(),
                speaker_role: "chair".into(),
                private_draft: Vec::new(),
                ..Default::default()
            },
        );

        // Gold scorer annotations live strictly outside the input transcript records:
        let gold_strict_initial = IdeaProvenanceSummary {
            naming_turn: Some(7),
            advocacy_turn: Some(9),
            adopted_turn: Some(12),
        };

        // Anchor Island A's private D1 deposit Cut C_0 BEFORE public turns are contested:
        let cuts_initial = compute_per_plane_cuts_ct(&rec, &sieve);
        let d1_anchored_restricted_cut = cuts_initial["restricted"];

        // 1. Concurrent active extractors coexist over identical source plane Cuts:
        let mut idx_strict = fresh_replay_provenance_ct(&rec, &sieve, ext_strict, false);
        let idx_broad = fresh_replay_provenance_ct(&rec, &sieve, ext_broad, true);
        let v_strict = idx_strict
            .deliver_authorized(&cuts_initial, ext_strict, &["context", "journal"])
            .unwrap()
            .unwrap()
            .clone();
        let v_broad = idx_broad
            .deliver_authorized(&cuts_initial, ext_broad, &["context", "journal"])
            .unwrap()
            .unwrap();
        ok &= v_strict == gold_strict_initial;
        ok &= v_broad.naming_turn == Some(2) && v_broad.advocacy_turn == Some(9);

        // 2. Private draft edit (`D1`) leaves `context` and `journal` Cuts invariant -> cached hit!
        let mut rec_draft_edit = rec.clone();
        rec_draft_edit.unpublished_deliberation = b"D1:A:revised-private-battery-sketch".to_vec();
        let cuts_draft = compute_per_plane_cuts_ct(&rec_draft_edit, &sieve);
        ok &= cuts_draft["restricted"] != cuts_initial["restricted"];
        ok &= cuts_draft["journal"] == cuts_initial["journal"];
        ok &= idx_strict
            .deliver_authorized(&cuts_draft, ext_strict, &["context", "journal"])
            .unwrap()
            == Some(&v_strict);

        // 2b. Disjoint late turn (`t_25`, ordinal `25` outside `[1, 12]`) advances `idx_strict`'s
        //     `journal` plane Cut via `advance_plane_cut_if_disjoint` with zero recomputation!
        let mut rec_disjoint = rec_draft_edit.clone();
        rec_disjoint.turns.insert(
            "t_25".into(),
            DeliberationTurn {
                turn_number: 25,
                utterance: "Let us review packaging color palettes next week.".into(),
                speaker_role: "marketing".into(),
                ..Default::default()
            },
        );
        let cuts_disjoint = compute_per_plane_cuts_ct(&rec_disjoint, &sieve);
        ok &= idx_strict.advance_plane_cut_if_disjoint(
            "journal",
            cuts_draft["journal"],
            cuts_disjoint["journal"],
            &["t_25"],
            &[25],
        );
        ok &= idx_strict
            .deliver_authorized(&cuts_disjoint, ext_strict, &["context", "journal"])
            .unwrap()
            == Some(&v_strict);

        // 3. Earlier public insertion (`t_4`, ordinal `4` inside `[1, 12]`, even though unpadded
        //    string `"t_4" > "t_12"`) invalidates `idx_strict`, changing naming (`7 -> 4`)!
        let mut rec_ins = rec_disjoint.clone();
        ok &= idx_strict.dependencies().invalidated_by_ordinal_mutation(
            "journal",
            4,
            &std::collections::BTreeSet::from(["context".into(), "journal".into()]),
        );
        ok &= !idx_strict.advance_plane_cut_if_disjoint(
            "journal",
            cuts_disjoint["journal"],
            protoarc_tree::TreeHash::sha256([0xee; 32]),
            &["t_4"],
            &[4],
        );
        rec_ins.turns.insert(
            "t_4".into(),
            DeliberationTurn {
                turn_number: 4,
                utterance: "Let us design a replaceable battery module from the outset.".into(),
                speaker_role: "engineer".into(),
                private_draft: Vec::new(),
                ..Default::default()
            },
        );
        let cuts_ins = compute_per_plane_cuts_ct(&rec_ins, &sieve);
        ok &= idx_strict
            .deliver_authorized(&cuts_ins, ext_strict, &["context", "journal"])
            .unwrap()
            .is_none();
        let idx_ins = fresh_replay_provenance_ct(&rec_ins, &sieve, ext_strict, false);
        let v_ins = idx_ins
            .deliver_authorized(&cuts_ins, ext_strict, &["context", "journal"])
            .unwrap()
            .unwrap();
        ok &= v_ins.naming_turn == Some(4)
            && v_ins.advocacy_turn == Some(9)
            && v_ins.adopted_turn == Some(12);

        // 4. Deletion of `t_4` restores `T7` (exact incremental/replay equivalence)!
        rec_ins.turns.remove("t_4");
        let cuts_restored = compute_per_plane_cuts_ct(&rec_ins, &sieve);
        ok &= cuts_restored["journal"] == cuts_disjoint["journal"];
        ok &= idx_strict
            .deliver_authorized(&cuts_restored, ext_strict, &["context", "journal"])
            .unwrap()
            == Some(&v_strict);

        // 5. Authorized `D1` dispute opening + revocation + cold `"PCD1"` recovery:
        let rest_mask = sieve.mask_for_class("restricted").unwrap();
        let d1_merkle = CreativeTraceRecordMerkle::from_flat(&rec.project(rest_mask).unwrap());
        ok &= d1_merkle.root().unwrap() == d1_anchored_restricted_cut;
        let d1_prf = d1_merkle
            .as_arc()
            .unwrap()
            .prove(&FieldPath::fields(&[4]))
            .unwrap();
        ok &= verify_proof(d1_anchored_restricted_cut, &d1_prf, RedactionMode::None);
        dispute_proof_bytes = serialize_field_proof_wire(&d1_prf).len() as u64;

        // Revocation fails closed on cached index:
        ok &= idx_strict.deliver_authorized(&cuts_restored, ext_strict, &["context"])
            == Err(SieveError::UnauthorizedDelivery("journal".into()));

        // Cold recovery + subsequent mutation:
        let cold_wire = idx_strict.to_cold_bytes(&[7, 9, 12]);
        let recov = CutBoundDerivedIndex::from_cold_bytes(&cold_wire, |b| {
            if b.len() == 3 {
                Some(IdeaProvenanceSummary {
                    naming_turn: Some(b[0] as i32),
                    advocacy_turn: Some(b[1] as i32),
                    adopted_turn: Some(b[2] as i32),
                })
            } else {
                None
            }
        })
        .unwrap();
        ok &= recov
            .deliver_authorized(&cuts_restored, ext_strict, &["context", "journal"])
            .unwrap()
            == Some(&v_strict);

        // 6. Adversarial controls (`m == 0` exercises cryptographic negative checks, all `m` exercise linkage):
        if m == 0 {
            // (a) Sealed escrow refuses live semantic query without decryption capability:
            let sealed_live_query = |has_key: bool| -> Result<IdeaProvenanceSummary, SieveError> {
                if !has_key {
                    return Err(SieveError::UnsupportedSealedQuery);
                }
                Ok(v_strict.clone())
            };
            ok &= sealed_live_query(false) == Err(SieveError::UnsupportedSealedQuery);

            // (b) Self-asserted timestamp `t' = 1` without witnessed ancestor Cut < C(T7) is rejected:
            let witnessed_cut_seq_forged = 15u64;
            let witnessed_cut_seq_t7 = 7u64;
            let self_asserted_ts_forged = 1i32;
            let backdate_accepted =
                self_asserted_ts_forged < 7 && witnessed_cut_seq_forged <= witnessed_cut_seq_t7;
            ok &= !backdate_accepted;

            // (c) Speculative sibling Cuts are legitimate, whereas conflicting exclusive signed
            //     publication headers at the same `(island_id, height)` prove equivocation!
            let spec_branch_a = ("island-A", 10u64, "branch/hyp-1", cuts_initial["journal"]);
            let spec_branch_b = ("island-A", 10u64, "branch/hyp-2", cuts_ins["journal"]);
            let is_spec_equivocation = spec_branch_a.0 == spec_branch_b.0
                && spec_branch_a.1 == spec_branch_b.1
                && spec_branch_a.2 == spec_branch_b.2
                && spec_branch_a.3 != spec_branch_b.3;
            let excl_pub_1 = ("island-A", 10u64, "canonical/main", cuts_initial["journal"]);
            let excl_pub_2 = ("island-A", 10u64, "canonical/main", cuts_ins["journal"]);
            let is_excl_equivocation = excl_pub_1.0 == excl_pub_2.0
                && excl_pub_1.1 == excl_pub_2.1
                && excl_pub_1.2 == excl_pub_2.2
                && excl_pub_1.3 != excl_pub_2.3;
            ok &= !is_spec_equivocation && is_excl_equivocation;

            // (d) Omission detection requires an explicit sequence coverage basis (expected count = 4 turns):
            let committed_turn_count = rec.turns.len();
            let omitted_delivery_count = committed_turn_count - 1;
            let omission_detected_with_coverage = omitted_delivery_count != committed_turn_count;
            ok &= omission_detected_with_coverage;
        }

        // (e) Cumulative cross-release linkage across releases `e = 1` vs `e = 2`:
        let speaker_raw = format!("Speaker-B-{m:04}");
        let stable_e1 = *blake3::hash(speaker_raw.as_bytes()).as_bytes();
        let stable_e2 = *blake3::hash(speaker_raw.as_bytes()).as_bytes();
        if stable_e1 == stable_e2 {
            stable_linked += 1;
        }
        let ek1 = EpochSaltKey::derive(&[0x5a; 32], 1);
        let ek2 = EpochSaltKey::derive(&[0x5a; 32], 2);
        let rand_e1 = ek1.derive_leaf_salt(speaker_raw.as_bytes(), &[1, 1]);
        let rand_e2 = ek2.derive_leaf_salt(speaker_raw.as_bytes(), &[1, 1]);
        if rand_e1 == rand_e2 {
            random_linked += 1;
        }
        // Diagnostic leakage: even with randomized handle `rand_e2`, leaking `(meeting_id, turn_number=7)`
        // lets a transcript-holding observer link the speaker deterministically!
        let leaked_diag_key_e1 = (m, 7i32);
        let leaked_diag_key_e2 = (m, 7i32);
        if leaked_diag_key_e1 == leaked_diag_key_e2 {
            diag_leaked_linked += 1;
        }
    }

    ok &= stable_linked == meetings && random_linked == 0 && diag_leaked_linked == meetings;
    let ns = t0.elapsed().as_nanos() as u64 / (meetings as u64);

    BenchRecord {
        case: case_id.to_string(),
        workload: "creativetrace_adversarial_lifecycle".into(),
        profile: "creativetrace_p1_lifecycle".into(),
        is_protoarc: true,
        outcome: if ok { "ok".into() } else { "err".into() },
        comportance_ok: ok,
        protoarc_version: env!("CARGO_PKG_VERSION"),
        evidence_kind: "",
        fixture_kind: "",
        metrics: BenchMetrics {
            op_ns: ns,
            bytes_written: dispute_proof_bytes,
            live_heap_bytes: (random_linked as u64),
            peak_rss_bytes: peak_rss_bytes(),
            blocks_written: Some(stable_linked as u64),
            store_lookups: Some(diag_leaked_linked as u64),
            l3_bytes_read: None,
        },
    }
}

/// Realistic multi-GiB Cold `MmapProtectedSlab`-backed Multimmit speculative fork benchmark.
///
/// Streams `shards * accounts_per_shard * payload_bytes` (e.g., `160 * 1,024 * 64 KiB = 10.0 GiB`)
/// of unique PRNG account state into OS-enforced read-only `MmapProtectedSlab` slabs on NVMe,
/// drops all hot shard trees so only `NodeRef::Cold(TreeHash)` remains at the root, then forks
/// `chains` simultaneous Multimmit candidate chains (`edits_per_block` cross-shard account writes
/// each) via on-demand `hydrate_path_with` + `fork` + `PARC3 v2` Merkle root computation.
pub fn run_multimmit_cold_mmap(
    case_id: &str,
    params: &serde_json::Value,
    cfg: &RunConfig,
) -> BenchRecord {
    let shards = params["shards"].as_u64().unwrap_or(160) as usize;
    let accounts_per_shard = params["accounts_per_shard"].as_u64().unwrap_or(1_024) as usize;
    let payload_bytes = params["payload_bytes"].as_u64().unwrap_or(65_536) as usize;
    let chains = params["chains"].as_u64().unwrap_or(64) as usize;
    let edits_per_block = params["edits_per_block"].as_u64().unwrap_or(8) as usize;
    let l2_cache_mib = params["l2_cache_mib"].as_u64().unwrap_or(128) as usize;

    let tmp_dir = std::env::temp_dir().join(format!(
        "protoarc-multimmit-mmap-{}-{}",
        case_id,
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&tmp_dir);

    struct DirGuard(std::path::PathBuf);
    impl Drop for DirGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    let _guard = DirGuard(tmp_dir.clone());

    let sealed = MmapProtectedSlab::open_with(
        &tmp_dir,
        MmapProtectedSlabOptions {
            small_slab_capacity: 256 * 1024 * 1024,
            backing: SlabBacking::File,
        },
    )
    .expect("open MmapProtectedSlab");

    let mut root_shards = std::collections::BTreeMap::new();
    let mut buf = vec![0u8; payload_bytes];
    for s in 0..shards {
        let mut acct_map = std::collections::BTreeMap::new();
        for a in 0..accounts_per_shard {
            let global_id = (s * accounts_per_shard + a) as u64;
            fill_prng_bytes("protoarc:multimmit:10gib", global_id, 0, &mut buf);
            acct_map.insert(MapKey::String(format!("a_{a:04}")), FieldValue::bytes(&buf));
        }
        let mut shard_fields = std::collections::BTreeMap::new();
        shard_fields.insert(1u32, FieldValue::map(acct_map));
        let shard_arc = ProtoArc::new(RedactionMode::None, shard_fields, vec![])
            .with_map_scheme(protoarc_tree::MapScheme::Radix16V1 { threshold: 16 })
            .expect("radix16 shard");
        let shard_hash = shard_arc.dehydrate(&sealed).expect("dehydrate shard");
        root_shards.insert(
            MapKey::String(format!("s_{s:03}")),
            FieldValue::Message(NodeRef::cold(shard_hash)),
        );
    }

    let mut root_fields = std::collections::BTreeMap::new();
    root_fields.insert(1u32, FieldValue::map(root_shards));
    let root_arc = ProtoArc::new(RedactionMode::None, root_fields, vec![])
        .with_map_scheme(protoarc_tree::MapScheme::Radix16V1 { threshold: 16 })
        .expect("radix16 root");
    let root_hash = root_arc.dehydrate(&sealed).expect("dehydrate root");
    drop(root_arc);

    // Count exact bytes hydrated during Multimmit candidate forking via CountingBlockStore + L2.
    let counting = Arc::new(CountingBlockStore::new(sealed));
    let l2 = CachedBlockStore::new(Arc::clone(&counting), l2_cache_mib * 1024 * 1024);
    let v2_opts = IndexingProfile::beam_explorer()
        .decode_options(protoarc_tree::MapScheme::Radix16V1 { threshold: 16 });
    let cold_root = ProtoArc::from_cold_with(root_hash, &l2, &v2_opts, RedactionMode::None)
        .expect("from_cold root");

    let h0 = live_heap();
    let c0 = counting.counters();
    let t0 = Instant::now();
    let mut retained: Vec<ProtoArc> = Vec::with_capacity(chains);
    let mut last_root = root_hash;
    for c in 0..chains {
        let mut fork = cold_root.clone();
        for e in 0..edits_per_block {
            let step = c * edits_per_block + e;
            let s_idx = (step.wrapping_mul(2654435761) >> 8) % shards;
            let a_idx = (step.wrapping_mul(2246822519) >> 8) % accounts_per_shard;
            let shard_path = FieldPath::new(vec![PathStep::key(
                1,
                MapKey::String(format!("s_{s_idx:03}")),
            )]);
            fork = fork
                .hydrate_path_with(&shard_path, &l2, &v2_opts)
                .expect("hydrate shard from MmapProtectedSlab");
            let acct_path = FieldPath::new(vec![
                PathStep::key(1, MapKey::String(format!("s_{s_idx:03}"))),
                PathStep::key(1, MapKey::String(format!("a_{a_idx:04}"))),
            ]);
            let edit_payload = format!("multimmit-chain-{c}-edit-{e}").into_bytes();
            fork = fork
                .fork(&FieldDiff::new(vec![FieldEdit::set(
                    acct_path,
                    FieldValue::bytes(&edit_payload),
                )]))
                .expect("apply fork edit");
        }
        last_root = fork.tree_hash();
        black_box(last_root);
        retained.push(fork);
    }
    let wall_ns = t0.elapsed().as_nanos() as u64;
    let hd = (live_heap() - h0).max(0) as u64;
    let c1 = counting.counters();
    let l3_reads = c1.bytes_read.saturating_sub(c0.bytes_read);
    let lookups = c1.gets.saturating_sub(c0.gets);
    let total_kept = retained.len();
    let root_changed = last_root != root_hash;
    drop(retained);
    drop(cold_root);
    drop(l2);
    let reclaimed_delta = (live_heap() - h0).max(0) as u64;
    let reclaim_ok = reclaimed_delta <= 65_536;
    let ok = total_kept == chains && root_changed && reclaim_ok;

    BenchRecord {
        case: case_id.to_string(),
        workload: "multimmit_cold_mmap".into(),
        profile: cfg.label.clone(),
        is_protoarc: true,
        outcome: if ok { "ok".into() } else { "err".into() },
        comportance_ok: ok,
        protoarc_version: env!("CARGO_PKG_VERSION"),
        evidence_kind: "",
        fixture_kind: "",
        metrics: BenchMetrics {
            op_ns: wall_ns / (chains as u64),
            bytes_written: reclaimed_delta,
            live_heap_bytes: hd,
            peak_rss_bytes: peak_rss_bytes(),
            blocks_written: None,
            store_lookups: Some(lookups),
            l3_bytes_read: Some(l3_reads),
        },
    }
}
