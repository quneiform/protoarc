//! Standalone, zero-external-harness micro-reproduction suite for the ProtoArc v0.3 paper.
//!
//! Reproduces five headline results in a few seconds with 0-byte wire equivalence verification:
//! 1. Headline Crossover (§4, Fig. 2): 180 B control vs. V=64 retained versions of 256 KB FHIR
//! 2. Speculative Deferred Hashing (§4): 64 candidates with 0, 1, 8, 64 committed roots
//! 3. Selective Cold Hydration (§5): 1%..100% visibility with 0-byte wire parity vs. Prost
//! 4. Compact 16-Way MerkleMap (§7.2): 1,024 keys, P=64 forks, U=1 & U=8 (SHA-256 & deferred)
//! 5. PARC3 v1 -> v2 Profile Evolution (Appendix A): ChainState 256-acct & FHIR 256 KB

use std::alloc::{GlobalAlloc, Layout, System};
use std::collections::HashMap;
use std::hint::black_box;
use std::sync::Arc;
use std::sync::atomic::{AtomicIsize, Ordering};
use std::time::Instant;

use buffa::Message as BuffaMessage;
use buffa::view::MessageView as BuffaMessageView;
use buffa_descriptor::DescriptorPool as BuffaPool;
use prost::Message as ProstMessage;
use protoarc::{
    CompiledSchema, CountingBlockStore, DecodeOptions, EditOp, FieldDiff, FieldEdit, FieldKind,
    FieldKindTable, FieldPath, FieldValue, MAP_COLLECTION_THRESHOLD, MapKey, MapScheme, MemStore,
    MerkleMap, PathStep, ProtoArc, ProtoSchema, Scalar, ScalarKind, Subscript, ValueKind,
    WireCodec, to_wire_compiled,
};

// ── Minimal live-heap tracking allocator ─────────────────────────────────────

struct CountingAlloc;

static LIVE_BYTES: AtomicIsize = AtomicIsize::new(0);

unsafe impl GlobalAlloc for CountingAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let p = unsafe { System.alloc(layout) };
        if !p.is_null() {
            LIVE_BYTES.fetch_add(layout.size() as isize, Ordering::Relaxed);
        }
        p
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        LIVE_BYTES.fetch_sub(layout.size() as isize, Ordering::Relaxed);
        unsafe { System.dealloc(ptr, layout) }
    }
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        let p = unsafe { System.realloc(ptr, layout, new_size) };
        if !p.is_null() {
            let delta = new_size as isize - layout.size() as isize;
            LIVE_BYTES.fetch_add(delta, Ordering::Relaxed);
        }
        p
    }
}

#[global_allocator]
static ALLOC: CountingAlloc = CountingAlloc;

fn measure_live_heap<T>(f: impl FnOnce() -> T) -> (T, i64) {
    let before = LIVE_BYTES.load(Ordering::SeqCst);
    let out = f();
    let after = LIVE_BYTES.load(Ordering::SeqCst);
    (out, (after - before).max(0) as i64)
}

fn median_us(mut samples_ns: Vec<u64>) -> f64 {
    samples_ns.sort_unstable();
    samples_ns[samples_ns.len() / 2] as f64 / 1_000.0
}

// ── Generated Protobuf types ─────────────────────────────────────────────────

const FHIR_FDS: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/fhir_record.fds"));
const CHAIN_FDS: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/chain_state.fds"));

#[allow(clippy::all, non_camel_case_types, dead_code)]
mod fhir_prost {
    include!(concat!(env!("OUT_DIR"), "/prost_gen/protoarc.paper.v2.rs"));
}

#[allow(clippy::all, non_camel_case_types, dead_code, unused_imports)]
mod fhir_buffa {
    include!(concat!(
        env!("OUT_DIR"),
        "/buffa_gen/protoarc.paper.v2.mod.rs"
    ));
}

#[allow(clippy::all, non_camel_case_types, dead_code)]
mod chain_prost {
    include!(concat!(env!("OUT_DIR"), "/prost_gen/protoarc.chain.v2.rs"));
}

fn load_compiled(fds: &[u8], full_name: &str) -> CompiledSchema {
    let pool = BuffaPool::decode(fds).expect("decode FDS");
    let schema = ProtoSchema::by_name(Arc::new(pool), full_name).expect("find message");
    CompiledSchema::from_descriptor(schema.pool(), schema.descriptor()).expect("CompiledSchema")
}

#[allow(unused_must_use)]
fn fhir_field_kinds() -> FieldKindTable {
    let mut t = FieldKindTable::new();
    let root = t.root();
    let demo = t.message();
    let billing = t.message();
    let conf = t.message();
    let enc = t.message();
    let obs = t.message();
    let sec = t.message();

    t.field(root, 1, FieldKind::Singular(ValueKind::Message(demo)));
    t.field(root, 2, FieldKind::Singular(ValueKind::Message(billing)));
    t.field(root, 3, FieldKind::Singular(ValueKind::Message(conf)));
    t.field(
        root,
        4,
        FieldKind::Singular(ValueKind::Scalar(ScalarKind::Uint64)),
    );
    t.field(root, 5, FieldKind::Singular(ValueKind::String));
    t.field(root, 6, FieldKind::List(ValueKind::Message(enc)));
    t.field(root, 7, FieldKind::List(ValueKind::Message(obs)));
    t.field(root, 8, FieldKind::Map(ValueKind::Message(sec)));

    for f in 1..=7 {
        t.field(demo, f, FieldKind::Singular(ValueKind::String));
    }
    t.field(billing, 1, FieldKind::Singular(ValueKind::String));
    t.field(billing, 2, FieldKind::Singular(ValueKind::String));
    t.field(
        billing,
        3,
        FieldKind::Singular(ValueKind::Scalar(ScalarKind::Int64)),
    );
    t.field(
        billing,
        4,
        FieldKind::Singular(ValueKind::Scalar(ScalarKind::Int64)),
    );
    t.field(billing, 5, FieldKind::Singular(ValueKind::String));
    t.field(conf, 1, FieldKind::Singular(ValueKind::String));
    t.field(conf, 2, FieldKind::Singular(ValueKind::String));
    t.field(
        conf,
        3,
        FieldKind::Singular(ValueKind::Scalar(ScalarKind::Bool)),
    );
    t.field(
        conf,
        4,
        FieldKind::Singular(ValueKind::Scalar(ScalarKind::Uint64)),
    );
    t.field(conf, 5, FieldKind::Singular(ValueKind::String));
    for f in [1, 3, 4, 5] {
        t.field(enc, f, FieldKind::Singular(ValueKind::String));
    }
    t.field(
        enc,
        2,
        FieldKind::Singular(ValueKind::Scalar(ScalarKind::Uint64)),
    );
    t.field(enc, 6, FieldKind::Singular(ValueKind::Bytes));
    for f in [1, 3, 4] {
        t.field(obs, f, FieldKind::Singular(ValueKind::String));
    }
    t.field(
        obs,
        2,
        FieldKind::Singular(ValueKind::Scalar(ScalarKind::Double)),
    );
    t.field(
        obs,
        5,
        FieldKind::Singular(ValueKind::Scalar(ScalarKind::Uint64)),
    );
    t.field(sec, 1, FieldKind::Singular(ValueKind::String));
    t.field(sec, 2, FieldKind::Singular(ValueKind::String));
    t.field(
        sec,
        3,
        FieldKind::Singular(ValueKind::Scalar(ScalarKind::Uint64)),
    );
    t.field(sec, 4, FieldKind::Singular(ValueKind::String));
    t.field(sec, 5, FieldKind::Singular(ValueKind::Bytes));
    t
}

fn build_fhir_record(target_kb: usize, num_sections: usize) -> (fhir_prost::PatientRecord, Vec<u8>) {
    let mut rec = fhir_prost::PatientRecord {
        demographics: Some(fhir_prost::PatientDemographics {
            patient_id: "pat-0001".into(),
            mrn: "MRN-88412".into(),
            given_name: "Alice".into(),
            family_name: "Rivera".into(),
            birth_date: "1986-04-12".into(),
            gender: "F".into(),
            clinic_id: "clinic-west".into(),
        }),
        billing: Some(fhir_prost::BillingAccount {
            payer_id: "payer-42".into(),
            plan_code: "GOLD-PPO".into(),
            balance_cents: 125_000,
            copay_cents: 2_500,
            billing_notes: "standard-account".into(),
        }),
        confidential: Some(fhir_prost::ConfidentialNotes {
            behavioral_health_note: "restricted-behavioral-note".into(),
            substance_use_note: "none".into(),
            vip_restricted: true,
            confidential_revision: 1,
            audit_tag: "hipaa-42cfr2".into(),
        }),
        version: 1,
        tenant_id: "tenant-prod-01".into(),
        encounters: Vec::new(),
        observations: Vec::new(),
        sections: HashMap::new(),
    };

    if target_kb > 0 {
        for i in 0..20usize {
            rec.observations.push(fhir_prost::ClinicalObservation {
                code: format!("LOINC-{i:04}"),
                value: 98.0 + (i as f64) * 0.25,
                unit: "mg/dL".into(),
                panel: "metabolic".into(),
                observed_at: 1_765_000_000 + i as u64,
            });
        }
        let target_bytes = target_kb * 1024;
        let per_sec = (target_bytes / num_sections.max(1)).saturating_sub(80);
        for s in 0..num_sections {
            let key = format!("sec_{s:03}");
            let mut att = vec![0u8; per_sec];
            for (j, b) in att.iter_mut().enumerate() {
                *b = ((s.wrapping_mul(31) + j.wrapping_mul(17)) & 0xff) as u8;
            }
            rec.sections.insert(
                key.clone(),
                fhir_prost::ClinicalSection {
                    section_id: key,
                    role_class: format!("role_{:02}", s % 16),
                    revision: 1,
                    narrative: format!("Clinical narrative for section {s:03}"),
                    attachment: att,
                },
            );
        }
    }

    let wire = rec.encode_to_vec();
    (rec, wire)
}

fn build_chain_state(num_accounts: usize) -> Vec<u8> {
    let mut accounts = HashMap::with_capacity(num_accounts);
    for a in 0..num_accounts {
        let addr = format!("0x{:040x}", a + 1);
        let mut storage_slots = HashMap::with_capacity(4);
        for s in 0..4usize {
            storage_slots.insert(format!("slot_{s:02}"), vec![((a + s) & 0xff) as u8; 64]);
        }
        accounts.insert(
            addr.clone(),
            chain_prost::AccountState {
                address: addr,
                nonce: (a as u64) + 1,
                balance_gwei: 1_000_000_000 + (a as u64) * 1000,
                code_hash: vec![0xab; 32],
                storage_slots,
            },
        );
    }
    let state = chain_prost::ChainState {
        block_height: 1,
        parent_hash: vec![0x11; 32],
        timestamp_epoch: 1_765_000_000,
        accounts,
    };
    state.encode_to_vec()
}

fn main() {
    let fhir_schema = load_compiled(FHIR_FDS, "protoarc.paper.v2.PatientRecord");
    let chain_schema = load_compiled(CHAIN_FDS, "protoarc.chain.v2.ChainState");
    let reps = 5usize;

    println!("# ProtoArc v0.3 Standalone Micro-Reproduction\n");

    // ── 1. Headline Crossover (§4, Fig. 2) ───────────────────────────────────
    println!("## 1. Headline Crossover (§4): 180 B Control vs. 256 KB x V=64 Versions");
    let (_p0, w0) = build_fhir_record(0, 0);
    let mut t_prost_ctl = Vec::new();
    let mut t_buffa_ctl = Vec::new();
    let mut t_pa_ctl = Vec::new();
    for _ in 0..reps {
        let iters = 500u64;
        let t0 = Instant::now();
        for _ in 0..iters {
            black_box(fhir_prost::PatientRecord::decode(w0.as_slice()).unwrap());
        }
        t_prost_ctl.push(t0.elapsed().as_nanos() as u64 / iters);

        let t0 = Instant::now();
        for _ in 0..iters {
            black_box(fhir_buffa::PatientRecordView::decode_view(w0.as_slice()).unwrap());
        }
        t_buffa_ctl.push(t0.elapsed().as_nanos() as u64 / iters);

        let t0 = Instant::now();
        for _ in 0..iters {
            black_box(ProtoArc::decode_wire(&fhir_schema, &w0).unwrap());
        }
        t_pa_ctl.push(t0.elapsed().as_nanos() as u64 / iters);
    }
    println!(
        "- Single-message control ({} B): Buffa view = {:.2} us | Prost = {:.2} us | ProtoArc = {:.2} us",
        w0.len(),
        median_us(t_buffa_ctl),
        median_us(t_prost_ctl),
        median_us(t_pa_ctl)
    );

    let (p256, w256) = build_fhir_record(256, 64);
    let b256 = fhir_buffa::PatientRecord::decode_from_slice(&w256).unwrap();
    let pa256 = ProtoArc::decode_wire(&fhir_schema, &w256).unwrap();
    let _ = pa256.tree_hash();
    let v_count = 64usize;

    let diffs: Vec<FieldDiff> = (0..v_count)
        .map(|v| {
            FieldDiff::new(vec![
                FieldEdit {
                    path: FieldPath::fields(&[4]),
                    op: EditOp::Set(FieldValue::Scalar(Scalar::Uint64(v as u64 + 2))),
                },
                FieldEdit {
                    path: FieldPath::fields(&[2, 3]),
                    op: EditOp::Set(FieldValue::Scalar(Scalar::Int64(125_000 + v as i64 * 100))),
                },
                FieldEdit {
                    path: FieldPath::fields(&[3, 4]),
                    op: EditOp::Set(FieldValue::Scalar(Scalar::Uint64(v as u64 + 2))),
                },
            ])
        })
        .collect();

    let (mut tp, mut tb, mut tr, mut tpa) = (Vec::new(), Vec::new(), Vec::new(), Vec::new());
    let (mut hp, mut hb, mut hr, mut hpa) = (0i64, 0i64, 0i64, 0i64);
    for _ in 0..reps {
        let ((dt, hist), heap) = measure_live_heap(|| {
            let t0 = Instant::now();
            let mut cur = p256.clone();
            let mut h = Vec::with_capacity(v_count);
            for v in 0..v_count {
                let mut next = cur.clone();
                next.version = v as u64 + 2;
                next.billing.as_mut().unwrap().balance_cents = 125_000 + v as i64 * 100;
                next.confidential.as_mut().unwrap().confidential_revision = v as u64 + 2;
                cur = next.clone();
                h.push(next);
            }
            (t0.elapsed().as_nanos() as u64 / v_count as u64, h)
        });
        tp.push(dt);
        hp = heap;
        black_box(hist);

        let ((dt, hist), heap) = measure_live_heap(|| {
            let t0 = Instant::now();
            let mut cur = b256.clone();
            let mut h = Vec::with_capacity(v_count);
            for v in 0..v_count {
                let mut next = cur.clone();
                next.version = v as u64 + 2;
                next.billing.get_or_insert_default().balance_cents = 125_000 + v as i64 * 100;
                next.confidential.get_or_insert_default().confidential_revision = v as u64 + 2;
                cur = next.clone();
                h.push(next);
            }
            (t0.elapsed().as_nanos() as u64 / v_count as u64, h)
        });
        tb.push(dt);
        hb = heap;
        black_box(hist);

        let ((dt, hist), heap) = measure_live_heap(|| {
            let t0 = Instant::now();
            let mut cur = Arc::new(p256.clone());
            let mut h = Vec::with_capacity(v_count);
            for v in 0..v_count {
                let mut next = Arc::clone(&cur);
                let m = Arc::make_mut(&mut next);
                m.version = v as u64 + 2;
                m.billing.as_mut().unwrap().balance_cents = 125_000 + v as i64 * 100;
                m.confidential.as_mut().unwrap().confidential_revision = v as u64 + 2;
                cur = Arc::clone(&next);
                h.push(next);
            }
            (t0.elapsed().as_nanos() as u64 / v_count as u64, h)
        });
        tr.push(dt);
        hr = heap;
        black_box(hist);

        let ((dt, hist), heap) = measure_live_heap(|| {
            let t0 = Instant::now();
            let mut cur = pa256.clone();
            let mut h = Vec::with_capacity(v_count);
            for d in &diffs {
                cur = cur.fork(d).unwrap();
                h.push(cur.clone());
            }
            (t0.elapsed().as_nanos() as u64 / v_count as u64, h)
        });
        tpa.push(dt);
        hpa = heap;
        black_box(hist);
    }
    println!(
        "- 256 KB x V=64 nested edits: Prost = {:.2} us ({:.2} MiB) | Buffa = {:.2} us ({:.2} MiB) | Root-COW = {:.2} us ({:.2} MiB) | ProtoArc Hot = {:.2} us ({:.1} KiB, {:.1}x heap savings)\n",
        median_us(tp),
        hp as f64 / 1_048_576.0,
        median_us(tb),
        hb as f64 / 1_048_576.0,
        median_us(tr),
        hr as f64 / 1_048_576.0,
        median_us(tpa),
        hpa as f64 / 1024.0,
        hp as f64 / hpa.max(1) as f64
    );

    // ── 2. Speculative Deferred Hashing (§4) ─────────────────────────────────
    println!("## 2. Speculative Deferred Hashing (§4): 64 Candidates on 256 KB FHIR");
    for committed in [0usize, 1, 8, 64] {
        let mut samples = Vec::new();
        for _ in 0..reps {
            let t0 = Instant::now();
            let mut cands = Vec::with_capacity(64);
            for d in &diffs {
                cands.push(pa256.fork(d).unwrap());
            }
            for c in cands.iter().take(committed) {
                black_box(c.tree_hash());
            }
            samples.push(t0.elapsed().as_nanos() as u64);
            black_box(cands);
        }
        println!("- {committed:2}/64 roots committed: {:.2} us", median_us(samples));
    }
    println!();

    // ── 3. Selective Cold Hydration (§5) ─────────────────────────────────────
    println!("## 3. Selective Cold Hydration (§5): 256 KB Record (100 Sections, 0-Byte Wire Parity)");
    let (p100, w100) = build_fhir_record(256, 100);
    let pa100 = ProtoArc::decode_wire(&fhir_schema, &w100).unwrap();
    let store = CountingBlockStore::new(MemStore::new());
    let root_h = pa100.dehydrate(&store).unwrap();
    let cold_root = ProtoArc::from_cold(root_h, &store, protoarc::RedactionMode::None).unwrap();
    let kinds = fhir_field_kinds();

    for pct in [1usize, 10, 25, 50, 100] {
        let mut paths = vec![
            FieldPath::fields(&[1]),
            FieldPath::fields(&[4]),
            FieldPath::fields(&[5]),
        ];
        for s in 0..pct {
            paths.push(FieldPath::new(vec![PathStep {
                field_number: 8,
                subscript: Some(Subscript::Key(MapKey::String(format!("sec_{s:03}")))),
            }]));
        }
        // Reference prost projection
        let mut ref_rec = fhir_prost::PatientRecord::decode(w100.as_slice()).unwrap();
        ref_rec.billing = None;
        ref_rec.confidential = None;
        ref_rec.encounters.clear();
        ref_rec.observations.clear();
        ref_rec.sections.retain(|k, _| {
            k.strip_prefix("sec_")
                .and_then(|n| n.parse::<usize>().ok())
                .is_some_and(|i| i < pct)
        });
        let ref_wire = ref_rec.encode_to_vec();

        let (mut t_pr, mut t_untr, mut t_tr) = (Vec::new(), Vec::new(), Vec::new());
        let mut fetched_bytes = 0u64;
        for _ in 0..reps {
            let t0 = Instant::now();
            let mut r = fhir_prost::PatientRecord::decode(w100.as_slice()).unwrap();
            r.billing = None;
            r.confidential = None;
            r.encounters.clear();
            r.observations.clear();
            r.sections.retain(|k, _| {
                k.strip_prefix("sec_")
                    .and_then(|n| n.parse::<usize>().ok())
                    .is_some_and(|i| i < pct)
            });
            black_box(r.encode_to_vec());
            t_pr.push(t0.elapsed().as_nanos() as u64);

            store.reset_counters();
            let t0 = Instant::now();
            let sel = cold_root
                .select_hydrating(&paths, &kinds, &store, &DecodeOptions::untrusted())
                .unwrap();
            let out_w = to_wire_compiled(&fhir_schema, &sel.into_arc()).unwrap();
            t_untr.push(t0.elapsed().as_nanos() as u64);
            assert_eq!(out_w.len(), ref_wire.len(), "0-byte wire parity at {pct}%");
            fetched_bytes = store.counters().bytes_read;

            let t0 = Instant::now();
            let sel2 = cold_root
                .select_hydrating(&paths, &kinds, &store, &DecodeOptions::trusted())
                .unwrap();
            black_box(to_wire_compiled(&fhir_schema, &sel2.into_arc()).unwrap());
            t_tr.push(t0.elapsed().as_nanos() as u64);
        }
        let _ = &p100;
        println!(
            "- {pct:3}% vis ({:6} B disclosed): Prost = {:6.2} us | ProtoArc Untrusted = {:6.2} us | Trusted = {:6.2} us | Fetched = {:6} B ({:.2}x amp)",
            ref_wire.len(),
            median_us(t_pr),
            median_us(t_untr),
            median_us(t_tr),
            fetched_bytes,
            fetched_bytes as f64 / ref_wire.len() as f64
        );
    }
    println!();

    // ── 4. Compact 16-Way MerkleMap (§7.2) ───────────────────────────────────
    println!("## 4. Compact 16-Way MerkleMap (§7.2): 1,024 Keys, P=64 Concurrent Forks");
    let mm_base = MerkleMap::from_entries((0..1024usize).map(|i| {
        (
            MapKey::String(format!("key_{i:04}")),
            FieldValue::Bytes(vec![(i & 0xff) as u8; 64].into()),
        )
    }))
    .unwrap();
    let _ = mm_base.tree_hash();
    for u in [1usize, 8] {
        let batches: Vec<Vec<(MapKey, Option<FieldValue>)>> = (0..64)
            .map(|f| {
                (0..u)
                    .map(|j| {
                        let idx = (f * 13 + j * 97) % 1024;
                        (
                            MapKey::String(format!("key_{idx:04}")),
                            Some(FieldValue::Bytes(vec![((f + j) & 0xff) as u8; 64].into())),
                        )
                    })
                    .collect()
            })
            .collect();
        let (mut t_sha, mut t_lazy) = (Vec::new(), Vec::new());
        let mut heap_b = 0i64;
        for _ in 0..reps {
            let ((dt, maps), h) = measure_live_heap(|| {
                let t0 = Instant::now();
                let mut out = Vec::with_capacity(64);
                for b in &batches {
                    let m = mm_base.fork_batch(b).unwrap();
                    black_box(m.tree_hash());
                    out.push(m);
                }
                (t0.elapsed().as_nanos() as u64 / 64, out)
            });
            t_sha.push(dt);
            heap_b = h;
            black_box(maps);

            let t0 = Instant::now();
            let mut out = Vec::with_capacity(64);
            for b in &batches {
                out.push(mm_base.fork_batch(b).unwrap());
            }
            t_lazy.push(t0.elapsed().as_nanos() as u64 / 64);
            black_box(out);
        }
        println!(
            "- U={u}: SHA-256 = {:.2} us/fork | Deferred = {:.2} us/fork | Retained heap (64 forks) = {:.1} KiB",
            median_us(t_sha),
            median_us(t_lazy),
            heap_b as f64 / 1024.0
        );
    }
    println!();

    // ── 5. PARC3 v1 -> v2 Profile Evolution (Appendix A) ─────────────────────
    println!("## 5. PARC3 v1 (Inline 0x0F) vs. PARC3 v2 (Radix16V1 0x12) (Appendix A)");
    let v2_scheme = MapScheme::Radix16V1 {
        threshold: MAP_COLLECTION_THRESHOLD,
    };
    let chain_wire = build_chain_state(256);
    let c_v1 = ProtoArc::decode_wire(&chain_schema, &chain_wire).unwrap();
    let _ = c_v1.tree_hash();
    let c_v2 = c_v1.with_map_scheme(v2_scheme).unwrap();
    let _ = c_v2.tree_hash();
    assert_eq!(
        to_wire_compiled(&chain_schema, &c_v1).unwrap(),
        to_wire_compiled(&chain_schema, &c_v2).unwrap()
    );

    for &(label, u_accts, sibling) in &[
        ("Chain256 Sibling Scalar", 0usize, true),
        ("Chain256 1-Account Fork", 1usize, false),
        ("Chain256 8-Account Fork", 8usize, false),
    ] {
        let cdiffs: Vec<FieldDiff> = (0..64)
            .map(|f| {
                let mut edits = Vec::new();
                if sibling {
                    edits.push(FieldEdit {
                        path: FieldPath::fields(&[1]),
                        op: EditOp::Set(FieldValue::Scalar(Scalar::Uint64(1000 + f as u64))),
                    });
                } else {
                    for u in 0..u_accts {
                        let addr = format!("0x{:040x}", ((f * 7 + u * 19) % 256) + 1);
                        edits.push(FieldEdit {
                            path: FieldPath::new(vec![
                                PathStep {
                                    field_number: 4,
                                    subscript: Some(Subscript::Key(MapKey::String(addr))),
                                },
                                PathStep {
                                    field_number: 3,
                                    subscript: None,
                                },
                            ]),
                            op: EditOp::Set(FieldValue::Scalar(Scalar::Uint64(
                                2_000_000_000 + (f * 100 + u) as u64,
                            ))),
                        });
                    }
                }
                FieldDiff::new(edits)
            })
            .collect();

        // 0-byte wire equivalence check across profiles
        assert_eq!(
            to_wire_compiled(&chain_schema, &c_v1.fork(&cdiffs[0]).unwrap()).unwrap(),
            to_wire_compiled(&chain_schema, &c_v2.fork(&cdiffs[0]).unwrap()).unwrap()
        );

        let (mut tv1, mut tv2) = (Vec::new(), Vec::new());
        let (mut hv1, mut hv2) = (0i64, 0i64);
        for _ in 0..reps {
            let ((dt, out), h) = measure_live_heap(|| {
                let t0 = Instant::now();
                let mut v = Vec::with_capacity(64);
                for d in &cdiffs {
                    let f = c_v1.fork(d).unwrap();
                    black_box(f.tree_hash());
                    v.push(f);
                }
                (t0.elapsed().as_nanos() as u64 / 64, v)
            });
            tv1.push(dt);
            hv1 = h;
            black_box(out);

            let ((dt, out), h) = measure_live_heap(|| {
                let t0 = Instant::now();
                let mut v = Vec::with_capacity(64);
                for d in &cdiffs {
                    let f = c_v2.fork(d).unwrap();
                    black_box(f.tree_hash());
                    v.push(f);
                }
                (t0.elapsed().as_nanos() as u64 / 64, v)
            });
            tv2.push(dt);
            hv2 = h;
            black_box(out);
        }
        let m1 = median_us(tv1);
        let m2 = median_us(tv2);
        println!(
            "- {label:24}: PARC3 v1 = {:6.2} us ({:6.1} KiB) | PARC3 v2 = {:6.2} us ({:5.1} KiB) | {:.1}x faster, {:.1}x heap",
            m1,
            hv1 as f64 / 1024.0,
            m2,
            hv2 as f64 / 1024.0,
            m1 / m2.max(0.001),
            hv1 as f64 / hv2.max(1) as f64
        );
    }
}
