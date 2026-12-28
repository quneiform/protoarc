// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Track 2: Speculative Branching Ladder (GPT Astra #2, #3, #8 — Matched 4,096 Branches).
//!
//! Directly measures 5 matched representations across three orthogonal workloads:
//! 1. **Workload A (`50.4KiB-partial-edit`, Astra #2):** Every branch edits 2 bytes of a 50.4 KiB
//!    memo inside one record of a `base_records`-entry collection, isolating realistic 4 KiB chunk
//!    CAS deduplication on untouched chunks.
//! 2. **Workload B (`50.4KiB-full-random`, Astra #2 worst-case entropy):** Every branch overwrites
//!    every 4 KiB chunk of the 50.4 KiB memo uniquely via xorshift64 so no two branch chunks share
//!    a digest.
//! 3. **Workload C (`nested-scalar-edit`, Astra #3 isolation):** Every branch edits a single
//!    8-byte scalar field inside a record carrying an untouched 50.4 KiB memo — isolating
//!    field-decomposed nested sharing (`ProtoArc`) from generic opaque persistent maps (`rpds`).
//!
//! Representations:
//! 1. `Flat Clone (Deep Copy)` (capped at `min(branches, 32)` live copies to prevent >50 GiB OOM;
//!    exact per-branch heap/latency reported alongside `sampled_branches`).
//! 2. `Bare HAMT (rpds)` (immutable opaque record bytes, full `branches`).
//! 3. `PA 0.5 COW (No Hash)` (real `MapScheme::Radix16V1` `MerkleMap` `ProtoArc`, unhashed).
//! 4. `PA 0.5 Hashed COW` (real `MapScheme::Radix16V1` `MerkleMap` `ProtoArc` + SHA-256
//!    `promoted_root_hash` / `root_hash`).
//! 5. `PA 0.5 CasArena+Epoch (Hashed)` (real `MapScheme::Radix16V1` `MerkleMap` `ProtoArc`
//!    incrementally dehydrated into `CasArena` + `EpochScope`).

use std::collections::BTreeMap;
use std::hint::black_box;
use std::sync::Arc;
use std::time::Instant;

use bytes::Bytes;
use protoarc::provider::{PublishedManifest, StorageProvider, SyncMode, WriteTransaction};
use protoarc::{
    CasArena, CasArenaConfig, FieldDiff, FieldEdit, FieldPath, FieldValue, IndexingProfile,
    MAP_COLLECTION_THRESHOLD, MapKey, MapScheme, MemProvider, MerkleMap, NodeRef, PathStep,
    ProtoArc, ProtoNode, ReaderAsBlockStore, RedactionMode, Scalar, Sha256Alg, dehydrate_into_tx,
};
use rpds::HashTrieMapSync;
use serde::Serialize;

use crate::config::BranchingConfig;
use crate::{live_heap_bytes, peak_heap_bytes, reset_peak_heap};

#[derive(Clone, Debug, Serialize)]
pub struct BranchingMtRow {
    pub track: &'static str,
    pub workload: &'static str,
    pub representation: &'static str,
    pub arc_isolation: &'static str,
    pub threads: usize,
    pub branches: usize,
    pub wall_us_per_branch: f64,
    pub live_kib_per_branch: f64,
    pub peak_mib_delta: f64,
    pub reclaim_us: f64,
}

#[derive(Clone, Debug)]
pub struct BranchingReport {
    pub rows: Vec<BranchingRow>,
    pub mt_rows: Vec<BranchingMtRow>,
}

const FLAT_CLONE_CAP: usize = 32;
const MT_THREADS: [usize; 5] = [1, 2, 4, 8, 16];

#[derive(Clone, Debug, Serialize)]
pub struct BranchingRow {
    pub track: &'static str,
    pub workload: &'static str,
    pub representation: &'static str,
    pub branches: usize,
    pub sampled_branches: usize,
    pub init_ms: f64,
    pub fork_us_per_branch: f64,
    pub live_kib_per_branch: f64,
    pub peak_mib_delta: f64,
    pub hist_read_ns: f64,
    pub mixed_rw_us: f64,
    pub reclaim_us: f64,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum MemoEditMode {
    /// Edit 2 bytes of a 50.4 KiB memo, leaving remaining 4 KiB chunks identical to base.
    Partial,
    /// Overwrite every 4 KiB chunk uniquely per branch via xorshift64 (worst-case entropy).
    FullRandom,
    /// Edit only the 8-byte scalar balance field, leaving the 50.4 KiB memo untouched.
    ScalarOnly,
}

fn fill_xorshift64(buf: &mut [u8], seed: u64) {
    let mut s = seed ^ 0x9E37_79B9_7F4A_7C15;
    if s == 0 {
        s = 0xD1B5_4A32_D192_ED03;
    }
    let (chunks, rem) = buf.as_chunks_mut::<8>();
    for chunk in chunks {
        s ^= s << 13;
        s ^= s >> 7;
        s ^= s << 17;
        *chunk = s.to_le_bytes();
    }
    if !rem.is_empty() {
        s ^= s << 13;
        s ^= s >> 7;
        s ^= s << 17;
        rem.copy_from_slice(&s.to_le_bytes()[..rem.len()]);
    }
}

fn apply_memo_edit(buf: &mut [u8], mode: MemoEditMode, seed: u64) {
    match mode {
        MemoEditMode::Partial => {
            if !buf.is_empty() {
                buf[0] = (seed & 0xFF) as u8;
            }
            if buf.len() > 1 {
                buf[1] = ((seed >> 8) & 0xFF) as u8;
            }
        }
        MemoEditMode::FullRandom => fill_xorshift64(buf, seed),
        MemoEditMode::ScalarOnly => {}
    }
}

#[derive(Clone)]
struct FlatRecord {
    id: u64,
    balance: u64,
    memo: Vec<u8>,
}

pub(crate) fn make_record_node(id: u64, balance: u64, memo: Bytes) -> Arc<ProtoNode> {
    let mut fields = BTreeMap::new();
    fields.insert(1, FieldValue::Scalar(Scalar::Uint64(id)));
    fields.insert(2, FieldValue::Scalar(Scalar::Uint64(balance)));
    fields.insert(3, FieldValue::Bytes(memo));
    Arc::new(ProtoNode::new(RedactionMode::None, fields, Vec::new()))
}

pub(crate) fn build_radix_record_arc(
    base_records: usize,
    memo_bytes: usize,
    distinct_payloads: bool,
) -> ProtoArc {
    let shared_memo = (!distinct_payloads).then(|| Bytes::from(vec![0x42u8; memo_bytes]));
    let entries = (0..base_records as u64).map(|i| {
        let memo = if let Some(ref shared) = shared_memo {
            shared.clone()
        } else {
            let mut payload = vec![0x33u8; memo_bytes];
            if memo_bytes >= 8 {
                payload[..8].copy_from_slice(&i.to_le_bytes());
            }
            Bytes::from(payload)
        };
        (
            MapKey::Uint(i),
            FieldValue::Message(NodeRef::Hot(make_record_node(i, 1000 + i, memo))),
        )
    });
    let mm = MerkleMap::from_entries(entries).expect("build Radix16V1 MerkleMap");
    let mut fields = BTreeMap::new();
    fields.insert(1, FieldValue::MerkleMap(Arc::new(mm)));
    ProtoArc::from_node(Arc::new(ProtoNode::new(
        RedactionMode::None,
        fields,
        Vec::new(),
    )))
    .with_map_scheme(MapScheme::Radix16V1 {
        threshold: MAP_COLLECTION_THRESHOLD,
    })
    .expect("attach Radix16V1 map scheme")
}

pub(crate) fn record_key_step(target: u64) -> PathStep {
    PathStep::key(1, MapKey::Uint(target))
}

pub(crate) fn record_scalar_edit_diff(target: u64, new_balance: u64) -> FieldDiff {
    FieldDiff::new(vec![FieldEdit::set(
        FieldPath::new(vec![record_key_step(target), PathStep::field(2)]),
        FieldValue::Scalar(Scalar::Uint64(new_balance)),
    )])
}

fn record_edit_diff(
    target: u64,
    new_balance: u64,
    memo_bytes: usize,
    mode: MemoEditMode,
    seed: u64,
) -> FieldDiff {
    if mode == MemoEditMode::ScalarOnly {
        return record_scalar_edit_diff(target, new_balance);
    }
    let key_step = record_key_step(target);
    let mut m = match mode {
        MemoEditMode::Partial => vec![0x42u8; memo_bytes],
        MemoEditMode::FullRandom => vec![0u8; memo_bytes],
        MemoEditMode::ScalarOnly => unreachable!(),
    };
    apply_memo_edit(&mut m, mode, seed);
    FieldDiff::new(vec![
        FieldEdit::set(
            FieldPath::new(vec![key_step.clone(), PathStep::field(2)]),
            FieldValue::Scalar(Scalar::Uint64(new_balance)),
        ),
        FieldEdit::set(
            FieldPath::new(vec![key_step, PathStep::field(3)]),
            FieldValue::Bytes(Bytes::from(m)),
        ),
    ])
}

fn read_merkle_record(arc: &ProtoArc, target: u64) -> usize {
    let Some(FieldValue::MerkleMap(mm)) = arc.root().get_field(1) else {
        unreachable!("field 1 must be a Radix16V1 MerkleMap");
    };
    let Some(FieldValue::Message(NodeRef::Hot(rec))) = mm.get(&MapKey::Uint(target)) else {
        unreachable!("target record missing");
    };
    let bal = match rec.get_field(2) {
        Some(FieldValue::Scalar(Scalar::Uint64(v))) => *v as usize,
        _ => 0,
    };
    let memo_len = match rec.get_field(3) {
        Some(FieldValue::Bytes(b)) => b.len(),
        _ => 0,
    };
    bal.wrapping_add(memo_len)
}

fn make_opaque_record(id: u64, balance: u64, memo: &[u8]) -> Arc<[u8]> {
    let mut out = Vec::with_capacity(16 + memo.len());
    out.extend_from_slice(&id.to_le_bytes());
    out.extend_from_slice(&balance.to_le_bytes());
    out.extend_from_slice(memo);
    Arc::from(out)
}

fn bench_flat_clone(
    workload: &'static str,
    cfg: &BranchingConfig,
    mode: MemoEditMode,
) -> BranchingRow {
    let base_records = cfg.base_records;
    let sampled = cfg.branches.min(FLAT_CLONE_CAP);
    let memo_bytes = cfg.memo_bytes;

    let t_init = Instant::now();
    let mut base: BTreeMap<u64, FlatRecord> = BTreeMap::new();
    for i in 0..base_records as u64 {
        base.insert(
            i,
            FlatRecord {
                id: i,
                balance: 1000 + i,
                memo: vec![0x42u8; memo_bytes],
            },
        );
    }
    let init_ms = t_init.elapsed().as_secs_f64() * 1e3;

    let before_live = reset_peak_heap();
    let t_fork = Instant::now();
    let mut forks = Vec::with_capacity(sampled);
    for b in 0..sampled as u64 {
        let mut cloned = base.clone();
        let target = b % (base_records as u64);
        let rec = cloned.get_mut(&target).unwrap();
        rec.balance = 2000 + b;
        apply_memo_edit(&mut rec.memo, mode, b + 1);
        forks.push(cloned);
    }
    let fork_us_per_branch = (t_fork.elapsed().as_secs_f64() * 1e6) / sampled as f64;
    let after_live = live_heap_bytes();
    let peak_delta = (peak_heap_bytes() - before_live).max(0) as f64 / (1024.0 * 1024.0);
    let live_kib_per_branch = (after_live - before_live).max(0) as f64 / (1024.0 * sampled as f64);

    let t_r = Instant::now();
    let mut sum = 0usize;
    for i in 0..cfg.hist_reads {
        let f = &forks[i % forks.len()];
        let rec = f.get(&((i as u64) % (base_records as u64))).unwrap();
        sum = sum.wrapping_add(rec.id as usize + rec.balance as usize + rec.memo.len());
    }
    black_box(sum);
    let hist_read_ns = (t_r.elapsed().as_secs_f64() * 1e9) / cfg.hist_reads as f64;

    // 50/50 mixed random reads + nested edits (capped ops so deep copy stays fast).
    let mixed_ops = 64usize;
    let t_mix = Instant::now();
    let mut mix_acc = 0usize;
    for i in 0..mixed_ops {
        let idx = (i * 7 + 3) % forks.len();
        let target = ((i * 13 + 5) % base_records) as u64;
        if i % 2 == 0 {
            let rec = forks[idx].get(&target).unwrap();
            mix_acc = mix_acc.wrapping_add(rec.balance as usize + rec.memo.len());
        } else {
            let mut next = forks[idx].clone();
            let rec = next.get_mut(&target).unwrap();
            rec.balance = 9000 + i as u64;
            apply_memo_edit(&mut rec.memo, mode, 1_000_000 + i as u64);
            forks[idx] = next;
        }
    }
    black_box(mix_acc);
    let mixed_rw_us = (t_mix.elapsed().as_secs_f64() * 1e6) / mixed_ops as f64;

    let t_drop = Instant::now();
    drop(forks);
    let reclaim_us = t_drop.elapsed().as_secs_f64() * 1e6;

    BranchingRow {
        track: "branching",
        workload,
        representation: "Flat Clone",
        branches: cfg.branches,
        sampled_branches: sampled,
        init_ms,
        fork_us_per_branch,
        live_kib_per_branch,
        peak_mib_delta: peak_delta,
        hist_read_ns,
        mixed_rw_us,
        reclaim_us,
    }
}

fn bench_hamt(workload: &'static str, cfg: &BranchingConfig, mode: MemoEditMode) -> BranchingRow {
    let base_records = cfg.base_records;
    let branches = cfg.branches;
    let memo_bytes = cfg.memo_bytes;

    let t_init = Instant::now();
    let base_memo = vec![0x42u8; memo_bytes];
    let mut base = HashTrieMapSync::new_sync();
    for i in 0..base_records as u64 {
        base.insert_mut(i, make_opaque_record(i, 1000 + i, &base_memo));
    }
    let init_ms = t_init.elapsed().as_secs_f64() * 1e3;

    let before_live = reset_peak_heap();
    let t_fork = Instant::now();
    let mut forks = Vec::with_capacity(branches);
    let mut new_memo = vec![0x42u8; memo_bytes];
    for b in 0..branches as u64 {
        let target = b % (base_records as u64);
        let updated = match mode {
            MemoEditMode::Partial | MemoEditMode::FullRandom => {
                apply_memo_edit(&mut new_memo, mode, b + 1);
                make_opaque_record(target, 2000 + b, &new_memo)
            }
            MemoEditMode::ScalarOnly => {
                // Opaque blob HAMT must re-serialize the entire record (including untouched 50.4 KiB memo)
                // when a nested scalar field changes.
                let old = base.get(&target).unwrap();
                make_opaque_record(target, 2000 + b, &old[16..])
            }
        };
        forks.push(base.insert(target, updated));
    }
    let fork_us_per_branch = (t_fork.elapsed().as_secs_f64() * 1e6) / branches as f64;
    let after_live = live_heap_bytes();
    let peak_delta = (peak_heap_bytes() - before_live).max(0) as f64 / (1024.0 * 1024.0);
    let live_kib_per_branch = (after_live - before_live).max(0) as f64 / (1024.0 * branches as f64);

    let t_r = Instant::now();
    let mut sum = 0usize;
    for i in 0..cfg.hist_reads {
        let f = &forks[i % forks.len().min(256)];
        let rec = f.get(&((i as u64) % (base_records as u64))).unwrap();
        let bal = u64::from_le_bytes(rec[8..16].try_into().unwrap()) as usize;
        sum = sum.wrapping_add(bal + rec.len());
    }
    black_box(sum);
    let hist_read_ns = (t_r.elapsed().as_secs_f64() * 1e9) / cfg.hist_reads as f64;

    let mixed_ops = cfg.hist_reads.min(1000);
    let t_mix = Instant::now();
    let mut mix_acc = 0usize;
    for i in 0..mixed_ops {
        let idx = (i * 31 + 7) % forks.len();
        let target = ((i * 17 + 3) % base_records) as u64;
        if i % 2 == 0 {
            let rec = forks[idx].get(&target).unwrap();
            let bal = u64::from_le_bytes(rec[8..16].try_into().unwrap()) as usize;
            mix_acc = mix_acc.wrapping_add(bal + rec.len());
        } else {
            let updated = match mode {
                MemoEditMode::Partial | MemoEditMode::FullRandom => {
                    apply_memo_edit(&mut new_memo, mode, 1_000_000 + i as u64);
                    make_opaque_record(target, 9000 + i as u64, &new_memo)
                }
                MemoEditMode::ScalarOnly => {
                    let old = forks[idx].get(&target).unwrap();
                    make_opaque_record(target, 9000 + i as u64, &old[16..])
                }
            };
            forks[idx] = forks[idx].insert(target, updated);
        }
    }
    black_box(mix_acc);
    let mixed_rw_us = (t_mix.elapsed().as_secs_f64() * 1e6) / mixed_ops as f64;

    let t_drop = Instant::now();
    drop(forks);
    let reclaim_us = t_drop.elapsed().as_secs_f64() * 1e6;

    BranchingRow {
        track: "branching",
        workload,
        representation: "Bare HAMT (rpds)",
        branches,
        sampled_branches: branches,
        init_ms,
        fork_us_per_branch,
        live_kib_per_branch,
        peak_mib_delta: peak_delta,
        hist_read_ns,
        mixed_rw_us,
        reclaim_us,
    }
}

fn bench_protoarc_cow(
    workload: &'static str,
    cfg: &BranchingConfig,
    mode: MemoEditMode,
    hashed: bool,
) -> BranchingRow {
    let base_records = cfg.base_records;
    let branches = cfg.branches;
    let memo_bytes = cfg.memo_bytes;
    let alg = Sha256Alg::default();

    let t_init = Instant::now();
    let base_arc = build_radix_record_arc(base_records, memo_bytes, false);
    if hashed {
        // Populate base MerkleMap + large-Bytes leaf digest caches once during init.
        let _ = base_arc.root_hash(&alg).unwrap();
    }
    let init_ms = t_init.elapsed().as_secs_f64() * 1e3;

    let before_live = reset_peak_heap();
    let t_fork = Instant::now();
    let mut forks = Vec::with_capacity(branches);
    let mut hash_xor = 0u8;
    for b in 0..branches as u64 {
        let target = b % (base_records as u64);
        let diff = record_edit_diff(target, 2000 + b, memo_bytes, mode, b + 1);
        let forked = base_arc.fork(&diff).unwrap();
        if hashed {
            let root = forked.root_hash(&alg).unwrap();
            hash_xor ^= root.as_bytes()[0];
        }
        forks.push(forked);
    }
    black_box(hash_xor);
    let fork_us_per_branch = (t_fork.elapsed().as_secs_f64() * 1e6) / branches as f64;
    let after_live = live_heap_bytes();
    let peak_delta = (peak_heap_bytes() - before_live).max(0) as f64 / (1024.0 * 1024.0);
    let live_kib_per_branch = (after_live - before_live).max(0) as f64 / (1024.0 * branches as f64);

    let t_r = Instant::now();
    let mut sum = 0usize;
    for i in 0..cfg.hist_reads {
        let f = &forks[i % forks.len().min(256)];
        sum = sum.wrapping_add(read_merkle_record(f, (i as u64) % (base_records as u64)));
    }
    black_box(sum);
    let hist_read_ns = (t_r.elapsed().as_secs_f64() * 1e9) / cfg.hist_reads as f64;

    let mixed_ops = cfg.hist_reads.min(1000);
    let t_mix = Instant::now();
    let mut mix_acc = 0usize;
    for i in 0..mixed_ops {
        let idx = (i * 31 + 7) % forks.len();
        let target = ((i * 17 + 3) % base_records) as u64;
        if i % 2 == 0 {
            mix_acc = mix_acc.wrapping_add(read_merkle_record(&forks[idx], target));
        } else {
            let diff = record_edit_diff(
                target,
                9000 + i as u64,
                memo_bytes,
                mode,
                1_000_000 + i as u64,
            );
            let next = forks[idx].fork(&diff).unwrap();
            if hashed {
                let root = next.root_hash(&alg).unwrap();
                mix_acc = mix_acc.wrapping_add(root.as_bytes()[0] as usize);
            }
            forks[idx] = next;
        }
    }
    black_box(mix_acc);
    let mixed_rw_us = (t_mix.elapsed().as_secs_f64() * 1e6) / mixed_ops as f64;

    let t_drop = Instant::now();
    drop(forks);
    let reclaim_us = t_drop.elapsed().as_secs_f64() * 1e6;

    BranchingRow {
        track: "branching",
        workload,
        representation: if hashed {
            "ProtoArc (Eager Hash)"
        } else {
            "ProtoArc (Unhashed COW)"
        },
        branches,
        sampled_branches: branches,
        init_ms,
        fork_us_per_branch,
        live_kib_per_branch,
        peak_mib_delta: peak_delta,
        hist_read_ns,
        mixed_rw_us,
        reclaim_us,
    }
}

fn bench_protoarc_cas_epoch(
    workload: &'static str,
    cfg: &BranchingConfig,
    mode: MemoEditMode,
) -> BranchingRow {
    let base_records = cfg.base_records;
    let branches = cfg.branches;
    let memo_bytes = cfg.memo_bytes;
    let alg = Sha256Alg::default();
    let base_prov = Arc::new(MemProvider::new());

    let t_init = Instant::now();
    let base_arc = build_radix_record_arc(base_records, memo_bytes, false);
    {
        let s0 = base_prov.snapshot().unwrap();
        let mut tx = base_prov.begin_write().unwrap();
        let r0 = dehydrate_into_tx(&base_arc, &alg, &s0, &mut tx).unwrap();
        tx.publish_manifest(
            "base",
            &PublishedManifest::new(1, "b/1", vec![r0], b"".as_slice()),
        )
        .unwrap();
        tx.commit(SyncMode::Synced).unwrap();
    }
    let init_ms = t_init.elapsed().as_secs_f64() * 1e3;

    let base_snap = Arc::new(base_prov.snapshot().unwrap());
    let arena = Arc::new(CasArena::new(CasArenaConfig {
        max_live_bytes: 1024 * 1024 * 1024,
        slab_capacity_bytes: 4 * 1024 * 1024,
    }));

    let before_live = reset_peak_heap();
    let t_fork = Instant::now();
    let epoch = arena.begin_epoch();
    let mut fork_handles = Vec::with_capacity(branches);
    let mut roots = Vec::with_capacity(branches);
    for b in 0..branches as u64 {
        let target = b % (base_records as u64);
        let diff = record_edit_diff(target, 2000 + b, memo_bytes, mode, b + 1);
        let forked = base_arc.fork(&diff).unwrap();
        let mut fh = epoch.open_fork(Arc::clone(&base_snap));
        let root = fh.dehydrate(&forked, &alg).unwrap();
        roots.push(root);
        fork_handles.push(fh);
    }
    let fork_us_per_branch = (t_fork.elapsed().as_secs_f64() * 1e6) / branches as f64;
    let stats = arena.stats();
    let peak_delta = (peak_heap_bytes() - before_live).max(0) as f64 / (1024.0 * 1024.0);
    let live_kib_per_branch = stats.live_bytes as f64 / (1024.0 * branches as f64);

    // Random historical reads through cold `ForkHandle` root + hydrated key path.
    let opts = IndexingProfile::beam_explorer().decode_options(MapScheme::Radix16V1 {
        threshold: MAP_COLLECTION_THRESHOLD,
    });
    let t_r = Instant::now();
    let mut sum = 0usize;
    for i in 0..cfg.hist_reads {
        let idx = i % fork_handles.len().min(256);
        let target = (i as u64) % (base_records as u64);
        let store = ReaderAsBlockStore(&fork_handles[idx]);
        let cold = ProtoArc::from_cold_with(roots[idx], &store, &opts, RedactionMode::None)
            .expect("from_cold");
        let path = FieldPath::new(vec![record_key_step(target), PathStep::field(2)]);
        let hyd = cold.hydrate_path_with(&path, &store, &opts).unwrap();
        if let Some(FieldValue::Scalar(Scalar::Uint64(bal))) = hyd.get(&path).unwrap() {
            sum = sum.wrapping_add(*bal as usize);
        }
    }
    black_box(sum);
    let hist_read_ns = (t_r.elapsed().as_secs_f64() * 1e9) / cfg.hist_reads as f64;

    // 50/50 mixed random reads + nested edits over cold `CasArena` branches.
    let mixed_ops = cfg.hist_reads.min(1000);
    let t_mix = Instant::now();
    let mut mix_acc = 0usize;
    for i in 0..mixed_ops {
        let idx = (i * 31 + 7) % fork_handles.len();
        let target = ((i * 17 + 3) % base_records) as u64;
        let path_bal = FieldPath::new(vec![record_key_step(target), PathStep::field(2)]);
        if i % 2 == 0 {
            let store = ReaderAsBlockStore(&fork_handles[idx]);
            let cold =
                ProtoArc::from_cold_with(roots[idx], &store, &opts, RedactionMode::None).unwrap();
            let hyd = cold.hydrate_path_with(&path_bal, &store, &opts).unwrap();
            if let Some(FieldValue::Scalar(Scalar::Uint64(bal))) = hyd.get(&path_bal).unwrap() {
                mix_acc = mix_acc.wrapping_add(*bal as usize);
            }
        } else {
            let hydrated = {
                let store = ReaderAsBlockStore(&fork_handles[idx]);
                let cold = ProtoArc::from_cold_with(roots[idx], &store, &opts, RedactionMode::None)
                    .unwrap();
                cold.hydrate_path_with(&path_bal, &store, &opts).unwrap()
            };
            let diff = record_edit_diff(
                target,
                9000 + i as u64,
                memo_bytes,
                mode,
                1_000_000 + i as u64,
            );
            let next = hydrated.fork(&diff).unwrap();
            let new_root = fork_handles[idx].dehydrate(&next, &alg).unwrap();
            roots[idx] = new_root;
            mix_acc = mix_acc.wrapping_add(new_root.as_bytes()[0] as usize);
        }
    }
    black_box(mix_acc);
    let mixed_rw_us = (t_mix.elapsed().as_secs_f64() * 1e6) / mixed_ops as f64;

    // O(slabs) epoch teardown!
    let t_drop = Instant::now();
    drop(fork_handles);
    epoch.finish().unwrap();
    let reclaim_us = t_drop.elapsed().as_secs_f64() * 1e6;
    assert_eq!(arena.stats().live_bytes, 0);

    BranchingRow {
        track: "branching",
        workload,
        representation: "ProtoArc (CasArena+Epoch)",
        branches,
        sampled_branches: branches,
        init_ms,
        fork_us_per_branch,
        live_kib_per_branch,
        peak_mib_delta: peak_delta,
        hist_read_ns,
        mixed_rw_us,
        reclaim_us,
    }
}

fn run_mt_scoped<P, B, F>(
    workload: &'static str,
    representation: &'static str,
    arc_isolation: &'static str,
    threads: usize,
    branches: usize,
    build_parent: B,
    run_branch: F,
) -> BranchingMtRow
where
    P: Send + Sync,
    B: Fn() -> P + Sync,
    F: Fn(&P, u64) -> P + Sync,
{
    let independent = arc_isolation == "independent_parent";
    let shared_parent = (!independent).then(&build_parent);
    let per_thread = branches.div_ceil(threads);

    let ready_bar = std::sync::Barrier::new(threads + 1);
    let start_bar = std::sync::Barrier::new(threads + 1);
    let end_bar = std::sync::Barrier::new(threads + 1);

    let mut before_live = 0i64;
    let mut wall_us = 0.0f64;

    let results: Vec<(Vec<P>, Option<P>)> = std::thread::scope(|s| {
        let shared_ref = &shared_parent;
        let build_ref = &build_parent;
        let run_ref = &run_branch;
        let r_ref = &ready_bar;
        let s_ref = &start_bar;
        let e_ref = &end_bar;
        let mut handles = Vec::with_capacity(threads);
        for tid in 0..threads {
            let start = tid * per_thread;
            let end = (start + per_thread).min(branches);
            handles.push(s.spawn(move || {
                let local_parent = independent.then(build_ref);
                let pref = local_parent
                    .as_ref()
                    .or(shared_ref.as_ref())
                    .expect("parent exists");
                let mut local = Vec::with_capacity(end.saturating_sub(start));
                r_ref.wait();
                s_ref.wait();
                for b in start..end {
                    local.push(run_ref(pref, b as u64));
                }
                e_ref.wait();
                (local, local_parent)
            }));
        }
        ready_bar.wait();
        before_live = reset_peak_heap();
        start_bar.wait();
        let t0 = Instant::now();
        end_bar.wait();
        wall_us = t0.elapsed().as_secs_f64() * 1e6;
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    });

    let after_live = live_heap_bytes();
    let peak_delta = (peak_heap_bytes() - before_live).max(0) as f64 / (1024.0 * 1024.0);
    let live_kib_per_branch = (after_live - before_live).max(0) as f64 / (1024.0 * branches as f64);

    let (forks, local_parents): (Vec<Vec<P>>, Vec<Option<P>>) = results.into_iter().unzip();
    let t_drop = Instant::now();
    drop(forks);
    let reclaim_us = t_drop.elapsed().as_secs_f64() * 1e6;
    drop(local_parents);
    drop(shared_parent);

    BranchingMtRow {
        track: "branching_mt",
        workload,
        representation,
        arc_isolation,
        threads,
        branches,
        wall_us_per_branch: wall_us / branches as f64,
        live_kib_per_branch,
        peak_mib_delta: peak_delta,
        reclaim_us,
    }
}

fn run_multithread(cfg: &BranchingConfig) -> Vec<BranchingMtRow> {
    let base_records = cfg.base_records;
    let branches = cfg.branches;
    let memo_bytes = cfg.memo_bytes;
    let mut mt_rows = Vec::new();

    println!(
        "--- Track 2B: Multithread Branch Scaling (Exact Track 2A Setup: {} branches, {} records × {:.1} KiB memo) ---",
        branches,
        base_records,
        memo_bytes as f64 / 1024.0
    );

    for (workload, mode) in [
        ("nested-scalar-edit", MemoEditMode::ScalarOnly),
        ("50.4KiB-partial-edit", MemoEditMode::Partial),
    ] {
        for &arc_isolation in &["shared_parent", "independent_parent"] {
            for &threads in &MT_THREADS {
                mt_rows.push(run_mt_scoped(
                    workload,
                    "Bare HAMT (rpds)",
                    arc_isolation,
                    threads,
                    branches,
                    || {
                        let base_memo = vec![0x42u8; memo_bytes];
                        let mut base = HashTrieMapSync::new_sync();
                        for i in 0..base_records as u64 {
                            base.insert_mut(i, make_opaque_record(i, 1000 + i, &base_memo));
                        }
                        base
                    },
                    |base, b| {
                        let target = b % (base_records as u64);
                        let updated = match mode {
                            MemoEditMode::Partial | MemoEditMode::FullRandom => {
                                let mut buf = vec![0x42u8; memo_bytes];
                                apply_memo_edit(&mut buf, mode, b + 1);
                                make_opaque_record(target, 2000 + b, &buf)
                            }
                            MemoEditMode::ScalarOnly => {
                                let old = base.get(&target).unwrap();
                                make_opaque_record(target, 2000 + b, &old[16..])
                            }
                        };
                        let f = base.insert(target, updated);
                        let rk = ((b * 13) + 7) % (base_records as u64);
                        black_box(f.get(&rk));
                        f
                    },
                ));

                mt_rows.push(run_mt_scoped(
                    workload,
                    "ProtoArc (Unhashed COW)",
                    arc_isolation,
                    threads,
                    branches,
                    || build_radix_record_arc(base_records, memo_bytes, false),
                    |base_arc, b| {
                        let target = b % (base_records as u64);
                        let diff = record_edit_diff(target, 2000 + b, memo_bytes, mode, b + 1);
                        let f = base_arc.fork(&diff).unwrap();
                        let rk = ((b * 13) + 7) % (base_records as u64);
                        black_box(read_merkle_record(&f, rk));
                        f
                    },
                ));

                mt_rows.push(run_mt_scoped(
                    workload,
                    "ProtoArc (Eager Hash)",
                    arc_isolation,
                    threads,
                    branches,
                    || {
                        let alg = Sha256Alg::default();
                        let arc = build_radix_record_arc(base_records, memo_bytes, false);
                        let _ = arc.root_hash(&alg).unwrap();
                        arc
                    },
                    |base_arc, b| {
                        let alg = Sha256Alg::default();
                        let target = b % (base_records as u64);
                        let diff = record_edit_diff(target, 2000 + b, memo_bytes, mode, b + 1);
                        let f = base_arc.fork(&diff).unwrap();
                        let root = f.root_hash(&alg).unwrap();
                        black_box(root);
                        f
                    },
                ));
            }
        }
    }

    println!(
        "{:<21} {:<24} {:<19} {:>3} {:>10} {:>11} {:>9} {:>10}",
        "Workload",
        "Representation",
        "ParentMode",
        "T",
        "Wall/br",
        "Live/br",
        "PeakΔMiB",
        "Reclaim"
    );
    println!("{}", "-".repeat(116));
    for r in &mt_rows {
        println!(
            "{:<21} {:<24} {:<19} {:>3} {:>8.2}µs {:>8.2}KiB {:>9.1} {:>8.1}µs",
            r.workload,
            r.representation,
            r.arc_isolation,
            r.threads,
            r.wall_us_per_branch,
            r.live_kib_per_branch,
            r.peak_mib_delta,
            r.reclaim_us
        );
    }
    println!();
    mt_rows
}

pub fn run(cfg: &BranchingConfig) -> BranchingReport {
    println!(
        "--- Track 2A: Speculative Branching Ladder (Matched {} branches, {} records × {:.1} KiB memo, Radix16V1 MerkleMap) ---",
        cfg.branches,
        cfg.base_records,
        cfg.memo_bytes as f64 / 1024.0
    );
    let mut rows = Vec::with_capacity(15);
    for (workload, mode) in [
        ("50.4KiB-partial-edit", MemoEditMode::Partial),
        ("50.4KiB-full-random", MemoEditMode::FullRandom),
        ("nested-scalar-edit", MemoEditMode::ScalarOnly),
    ] {
        rows.push(bench_flat_clone(workload, cfg, mode));
        rows.push(bench_hamt(workload, cfg, mode));
        rows.push(bench_protoarc_cow(workload, cfg, mode, false));
        rows.push(bench_protoarc_cow(workload, cfg, mode, true));
        rows.push(bench_protoarc_cas_epoch(workload, cfg, mode));
    }

    println!(
        "{:<21} {:<28} {:>7} {:>8} {:>9} {:>11} {:>9} {:>9} {:>9} {:>10}",
        "Workload",
        "Representation",
        "Sample",
        "Init ms",
        "Fork/br",
        "Live/br",
        "PeakΔMiB",
        "Read/op",
        "Mix50/50",
        "Reclaim"
    );
    println!("{}", "-".repeat(133));
    for r in &rows {
        println!(
            "{:<21} {:<28} {:>7} {:>7.1}ms {:>7.1}µs {:>8.2}KiB {:>9.1} {:>7.0}ns {:>7.1}µs {:>8.1}µs",
            r.workload,
            r.representation,
            r.sampled_branches,
            r.init_ms,
            r.fork_us_per_branch,
            r.live_kib_per_branch,
            r.peak_mib_delta,
            r.hist_read_ns,
            r.mixed_rw_us,
            r.reclaim_us
        );
    }
    println!(
        "  Note: Flat Clone capped at {} live branches to avoid >50 GiB OOM; all persistent/ProtoArc arms execute full {} branches.\n",
        cfg.branches.min(FLAT_CLONE_CAP),
        cfg.branches
    );

    let mt_rows = run_multithread(cfg);
    BranchingReport { rows, mt_rows }
}
