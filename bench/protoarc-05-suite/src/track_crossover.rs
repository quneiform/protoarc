// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Track 3: Write-Amplification vs. CPU Crossover & Complexity Decomposition (Astra #6 & #8).
//!
//! - **Part A (Astra #6 Crossover Sweep):** Sweeps record payload sizes
//!   `[256, 1024, 4096, 16384, 65536]` bytes on a 1,024-record keyed map when mutating a single
//!   8-byte scalar field and dehydrating into a `CountingBlockStore<MemStore>`. Compares:
//!   - **Opaque Merkle KV** (16-way SHA-256 radix trie over opaque serialized record blobs — must
//!     re-serialize, re-hash, and rewrite the entire record blob + path blocks on every edit).
//!   - **ProtoArc 0.5 Field-Decomposed COW** (`MapScheme::Radix16V1` `MerkleMap` of `ProtoNode`s —
//!     shares untouched chunked payload bytes above `inline_bytes_threshold = 256` bytes).
//! - **Part B (Astra #8 Complexity Decomposition):**
//!   - Single-key edit breakdown: `patch_emit_ns`, `fork_copy_ns`, `hash_commit_ns`.
//!   - Version-depth sweep (`depth ∈ [1, 16, 64, 256]` at fixed `N = 2048`): verifies $O(1)$ read
//!     latency independent of sequential cut depth.
//!   - Collection-size sweep (`N ∈ [256, 2048, 16384]` at fixed `depth = 16`): shows $O(\log_{16} N)$
//!     scaling transparently.

use std::hint::black_box;
use std::sync::{Arc, OnceLock};
use std::time::Instant;

use bytes::Bytes;
use protoarc::{
    BlockStore, CountingBlockStore, FieldValue, HasherAlg, MapKey, MemStore, NodeRef, ProtoArc,
    Scalar, Sha256Alg, TreeHash,
};
use serde::Serialize;

use crate::config::CrossoverConfig;
use crate::track_branching::{build_radix_record_arc, record_scalar_edit_diff};

const PAYLOAD_SIZES: [usize; 10] = [256, 512, 1024, 2048, 4096, 8192, 12288, 16384, 32768, 65536];
const DEPTH_SWEEP: [usize; 4] = [1, 16, 64, 256];
const SIZE_SWEEP: [usize; 3] = [256, 2048, 16384];

#[derive(Clone, Debug, Serialize)]
pub struct CrossoverRow {
    pub track: &'static str,
    pub payload_bytes: usize,
    pub opaque_bytes_per_edit: f64,
    pub protoarc_bytes_per_edit: f64,
    pub write_amp_ratio: f64,
    pub opaque_us_per_edit: f64,
    pub protoarc_us_per_edit: f64,
    pub cpu_speedup_x: f64,
}

#[derive(Clone, Debug, Serialize)]
pub struct DecompositionRow {
    pub track: &'static str,
    pub records: usize,
    pub edits: usize,
    pub patch_emit_ns: f64,
    pub fork_copy_ns: f64,
    pub hash_commit_ns: f64,
    pub total_edit_ns: f64,
}

#[derive(Clone, Debug, Serialize)]
pub struct DepthRow {
    pub track: &'static str,
    pub records: usize,
    pub version_depth: usize,
    pub tip_read_ns: f64,
    pub base_read_ns: f64,
    pub fork_ns: f64,
    pub hash_commit_ns: f64,
}

#[derive(Clone, Debug, Serialize)]
pub struct SizeRow {
    pub track: &'static str,
    pub version_depth: usize,
    pub collection_size: usize,
    pub tip_read_ns: f64,
    pub fork_ns: f64,
    pub hash_commit_ns: f64,
    pub bytes_written_per_edit: f64,
}

#[derive(Clone, Debug, Serialize)]
pub struct CrossoverReport {
    pub crossover_rows: Vec<CrossoverRow>,
    pub decomposition: DecompositionRow,
    pub depth_rows: Vec<DepthRow>,
    pub size_rows: Vec<SizeRow>,
}

// ---------------------------------------------------------------------------
// Block-Persisting Opaque 16-Way Merkle KV (Baseline for Astra #6)
// ---------------------------------------------------------------------------

#[derive(Clone, Default)]
struct OpaqueMerkleKv {
    root: Option<Arc<OpaqueNode>>,
}

struct OpaqueNode {
    prefix: Vec<u8>,
    value: Option<Bytes>,
    children: [Option<Arc<OpaqueNode>>; 16],
    hash_cache: OnceLock<TreeHash>,
}

impl Clone for OpaqueNode {
    fn clone(&self) -> Self {
        Self {
            prefix: self.prefix.clone(),
            value: self.value.clone(),
            children: self.children.clone(),
            hash_cache: OnceLock::new(),
        }
    }
}

impl OpaqueNode {
    fn leaf(prefix: Vec<u8>, value: Bytes) -> Self {
        Self {
            prefix,
            value: Some(value),
            children: std::array::from_fn(|_| None),
            hash_cache: OnceLock::new(),
        }
    }

    fn encode_and_hash(&self, alg: &Sha256Alg) -> (TreeHash, Vec<u8>) {
        let mut buf = Vec::with_capacity(64 + self.value.as_ref().map_or(0, Bytes::len));
        buf.extend_from_slice(b"OMK1");
        buf.extend_from_slice(&(self.prefix.len() as u32).to_le_bytes());
        buf.extend_from_slice(&self.prefix);
        match &self.value {
            Some(v) => {
                buf.push(1);
                buf.extend_from_slice(&(v.len() as u32).to_le_bytes());
                buf.extend_from_slice(v);
            }
            None => buf.push(0),
        }
        for (nibble, ch) in self.children.iter().enumerate() {
            if let Some(child) = ch {
                let h = *child.hash_cache.get().expect("child hashed bottom-up");
                buf.push(nibble as u8);
                buf.extend_from_slice(h.as_bytes());
            }
        }
        let hash = alg.hash_parts(&[buf.as_slice()]);
        (hash, buf)
    }

    fn dehydrate(&self, alg: &Sha256Alg, store: &CountingBlockStore<MemStore>) -> TreeHash {
        if let Some(&cached) = self.hash_cache.get()
            && store.contains(&cached).unwrap()
        {
            return cached;
        }
        for child in self.children.iter().flatten() {
            let _ = child.dehydrate(alg, store);
        }
        let (hash, block) = self.encode_and_hash(alg);
        let _ = self.hash_cache.set(hash);
        if !store.contains(&hash).unwrap() {
            store.put(hash, Bytes::from(block)).unwrap();
        }
        hash
    }
}

fn key_nibbles(id: u64) -> [u8; 16] {
    let be = id.to_be_bytes();
    let mut out = [0u8; 16];
    for (i, &b) in be.iter().enumerate() {
        out[i * 2] = b >> 4;
        out[i * 2 + 1] = b & 0x0F;
    }
    out
}

fn opaque_insert(node: &Arc<OpaqueNode>, key: &[u8], val: Bytes) -> Arc<OpaqueNode> {
    let cpl = node
        .prefix
        .iter()
        .zip(key.iter())
        .take_while(|(a, b)| a == b)
        .count();
    if cpl < node.prefix.len() {
        let mut parent = OpaqueNode {
            prefix: node.prefix[..cpl].to_vec(),
            value: None,
            children: std::array::from_fn(|_| None),
            hash_cache: OnceLock::new(),
        };
        let old_nib = node.prefix[cpl];
        let mut shifted = (**node).clone();
        shifted.prefix = node.prefix[cpl + 1..].to_vec();
        parent.children[old_nib as usize] = Some(Arc::new(shifted));
        if cpl == key.len() {
            parent.value = Some(val);
        } else {
            let new_nib = key[cpl];
            parent.children[new_nib as usize] =
                Some(Arc::new(OpaqueNode::leaf(key[cpl + 1..].to_vec(), val)));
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
        None => Arc::new(OpaqueNode::leaf(rest.to_vec(), val)),
        Some(c) => opaque_insert(c, rest, val),
    };
    next.children[nib] = Some(child);
    Arc::new(next)
}

fn opaque_get<'a>(node: &'a OpaqueNode, key: &[u8]) -> Option<&'a Bytes> {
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
        .and_then(|c| opaque_get(c, &rest[1..]))
}

impl OpaqueMerkleKv {
    fn insert(&self, id: u64, val: Bytes) -> Self {
        let nibs = key_nibbles(id);
        let root = match &self.root {
            None => Arc::new(OpaqueNode::leaf(nibs.to_vec(), val)),
            Some(n) => opaque_insert(n, &nibs, val),
        };
        Self { root: Some(root) }
    }

    fn get(&self, id: u64) -> Option<&Bytes> {
        let nibs = key_nibbles(id);
        self.root.as_deref().and_then(|n| opaque_get(n, &nibs))
    }

    fn dehydrate(&self, alg: &Sha256Alg, store: &CountingBlockStore<MemStore>) -> TreeHash {
        self.root.as_deref().map_or_else(
            || alg.hash_parts(&[b"OMK1-EMPTY"]),
            |n| n.dehydrate(alg, store),
        )
    }
}

fn encode_opaque_record(id: u64, balance: u64, payload: &[u8]) -> Bytes {
    let mut out = Vec::with_capacity(16 + payload.len());
    out.extend_from_slice(&id.to_le_bytes());
    out.extend_from_slice(&balance.to_le_bytes());
    out.extend_from_slice(payload);
    Bytes::from(out)
}

// ---------------------------------------------------------------------------
// ProtoArc Helpers for Crossover & Complexity Decomposition
// ---------------------------------------------------------------------------

fn point_read_balance(arc: &ProtoArc, key: u64) -> u64 {
    let Some(FieldValue::MerkleMap(mm)) = arc.root().get_field(1) else {
        unreachable!();
    };
    let Some(FieldValue::Message(NodeRef::Hot(rec))) = mm.get(&MapKey::Uint(key)) else {
        unreachable!();
    };
    match rec.get_field(2) {
        Some(FieldValue::Scalar(Scalar::Uint64(v))) => *v,
        _ => unreachable!(),
    }
}

// ---------------------------------------------------------------------------
// Part A: Write-Amplification vs CPU Crossover (Astra #6)
// ---------------------------------------------------------------------------

fn run_crossover_sweep(cfg: &CrossoverConfig) -> Vec<CrossoverRow> {
    let alg = Sha256Alg::default();
    let n = cfg.base_records;
    let edits = cfg.edits_per_size;
    let mut rows = Vec::with_capacity(PAYLOAD_SIZES.len());

    for payload_bytes in PAYLOAD_SIZES {
        // 1. Opaque Merkle KV arm
        let mut opaque = OpaqueMerkleKv::default();
        for i in 0..n as u64 {
            let mut payload = vec![0x33u8; payload_bytes];
            if payload_bytes >= 8 {
                payload[..8].copy_from_slice(&i.to_le_bytes());
            }
            opaque = opaque.insert(i, encode_opaque_record(i, 1000 + i, &payload));
        }
        let opaque_store = CountingBlockStore::new(MemStore::new());
        let _ = opaque.dehydrate(&alg, &opaque_store);
        opaque_store.reset_counters();

        let t_op = Instant::now();
        let mut op_xor = 0u8;
        for e in 0..edits as u64 {
            let target = (e * 17) % (n as u64);
            let old = opaque.get(target).unwrap();
            let updated = encode_opaque_record(target, 5000 + e, &old[16..]);
            let next = opaque.insert(target, updated);
            let h = next.dehydrate(&alg, &opaque_store);
            op_xor ^= h.as_bytes()[0];
        }
        black_box(op_xor);
        let opaque_us_per_edit = (t_op.elapsed().as_secs_f64() * 1e6) / edits as f64;
        let opaque_bytes_per_edit = opaque_store.counters().bytes_written as f64 / edits as f64;

        // 2. ProtoArc 0.5 Field-Decomposed COW arm
        let pa_base = build_radix_record_arc(n, payload_bytes, true);
        let pa_store = CountingBlockStore::new(MemStore::new());
        let _ = pa_base.dehydrate(&pa_store).unwrap();
        pa_store.reset_counters();

        let t_pa = Instant::now();
        let mut pa_xor = 0u8;
        for e in 0..edits as u64 {
            let target = (e * 17) % (n as u64);
            let diff = record_scalar_edit_diff(target, 5000 + e);
            let next = pa_base.fork(&diff).unwrap();
            let h = next.dehydrate(&pa_store).unwrap();
            pa_xor ^= h.as_bytes()[0];
        }
        black_box(pa_xor);
        let protoarc_us_per_edit = (t_pa.elapsed().as_secs_f64() * 1e6) / edits as f64;
        let protoarc_bytes_per_edit = pa_store.counters().bytes_written as f64 / edits as f64;

        rows.push(CrossoverRow {
            track: "crossover",
            payload_bytes,
            opaque_bytes_per_edit,
            protoarc_bytes_per_edit,
            write_amp_ratio: opaque_bytes_per_edit / protoarc_bytes_per_edit.max(1.0),
            opaque_us_per_edit,
            protoarc_us_per_edit,
            cpu_speedup_x: opaque_us_per_edit / protoarc_us_per_edit.max(0.001),
        });
    }
    rows
}

// ---------------------------------------------------------------------------
// Part B: Complexity Decomposition (Astra #8)
// ---------------------------------------------------------------------------

fn run_decomposition(cfg: &CrossoverConfig) -> DecompositionRow {
    let n = cfg.decomp_records;
    let edits = cfg.decomp_edits;
    let base = build_radix_record_arc(n, 4096, true);
    let store = CountingBlockStore::new(MemStore::new());
    let _ = base.dehydrate(&store).unwrap();

    let mut patch_ns_sum = 0.0f64;
    let mut fork_ns_sum = 0.0f64;
    let mut commit_ns_sum = 0.0f64;
    let mut xor_acc = 0u8;

    for e in 0..edits as u64 {
        let target = (e * 29 + 7) % (n as u64);

        let t0 = Instant::now();
        let diff = black_box(record_scalar_edit_diff(target, 10_000 + e));
        patch_ns_sum += t0.elapsed().as_secs_f64() * 1e9;

        let t1 = Instant::now();
        let forked = black_box(base.fork(&diff).unwrap());
        fork_ns_sum += t1.elapsed().as_secs_f64() * 1e9;

        let t2 = Instant::now();
        let root = forked.dehydrate(&store).unwrap();
        commit_ns_sum += t2.elapsed().as_secs_f64() * 1e9;
        xor_acc ^= root.as_bytes()[0];
    }
    black_box(xor_acc);

    let patch_emit_ns = patch_ns_sum / edits as f64;
    let fork_copy_ns = fork_ns_sum / edits as f64;
    let hash_commit_ns = commit_ns_sum / edits as f64;

    DecompositionRow {
        track: "complexity-decomp",
        records: n,
        edits,
        patch_emit_ns,
        fork_copy_ns,
        hash_commit_ns,
        total_edit_ns: patch_emit_ns + fork_copy_ns + hash_commit_ns,
    }
}

fn build_depth_chain(
    base: &ProtoArc,
    n: usize,
    depth: usize,
    store: &CountingBlockStore<MemStore>,
) -> ProtoArc {
    let mut tip = base.clone();
    for d in 0..depth as u64 {
        let target = (d * 31 + 11) % (n as u64);
        let diff = record_scalar_edit_diff(target, 20_000 + d);
        tip = tip.fork(&diff).unwrap();
        let _ = tip.dehydrate(store).unwrap();
    }
    tip
}

fn run_depth_sweep(cfg: &CrossoverConfig) -> Vec<DepthRow> {
    let n = cfg.decomp_records;
    let base = build_radix_record_arc(n, 4096, true);
    let mut rows = Vec::with_capacity(DEPTH_SWEEP.len());

    for depth in DEPTH_SWEEP {
        let store = CountingBlockStore::new(MemStore::new());
        let _ = base.dehydrate(&store).unwrap();
        let tip = build_depth_chain(&base, n, depth, &store);

        let t_tip = Instant::now();
        let mut acc = 0u64;
        for i in 0..cfg.read_iters as u64 {
            acc = acc.wrapping_add(point_read_balance(&tip, (i * 19) % (n as u64)));
        }
        black_box(acc);
        let tip_read_ns = (t_tip.elapsed().as_secs_f64() * 1e9) / cfg.read_iters as f64;

        let t_base = Instant::now();
        let mut acc_b = 0u64;
        for i in 0..cfg.read_iters as u64 {
            acc_b = acc_b.wrapping_add(point_read_balance(&base, (i * 19) % (n as u64)));
        }
        black_box(acc_b);
        let base_read_ns = (t_base.elapsed().as_secs_f64() * 1e9) / cfg.read_iters as f64;

        let sample_edits = 64u64;
        let mut fork_ns_sum = 0.0;
        let mut commit_ns_sum = 0.0;
        let mut cur = tip;
        for e in 0..sample_edits {
            let diff = record_scalar_edit_diff((e * 37) % (n as u64), 30_000 + e);
            let t_f = Instant::now();
            let next = cur.fork(&diff).unwrap();
            fork_ns_sum += t_f.elapsed().as_secs_f64() * 1e9;
            let t_c = Instant::now();
            let _ = next.dehydrate(&store).unwrap();
            commit_ns_sum += t_c.elapsed().as_secs_f64() * 1e9;
            cur = next;
        }

        rows.push(DepthRow {
            track: "complexity-depth",
            records: n,
            version_depth: depth,
            tip_read_ns,
            base_read_ns,
            fork_ns: fork_ns_sum / sample_edits as f64,
            hash_commit_ns: commit_ns_sum / sample_edits as f64,
        });
    }
    rows
}

fn run_size_sweep(cfg: &CrossoverConfig) -> Vec<SizeRow> {
    const FIXED_DEPTH: usize = 16;
    let mut rows = Vec::with_capacity(SIZE_SWEEP.len());

    for n in SIZE_SWEEP {
        let base = build_radix_record_arc(n, 4096, true);
        let store = CountingBlockStore::new(MemStore::new());
        let _ = base.dehydrate(&store).unwrap();
        let tip = build_depth_chain(&base, n, FIXED_DEPTH, &store);

        let t_tip = Instant::now();
        let mut acc = 0u64;
        for i in 0..cfg.read_iters as u64 {
            acc = acc.wrapping_add(point_read_balance(&tip, (i * 19) % (n as u64)));
        }
        black_box(acc);
        let tip_read_ns = (t_tip.elapsed().as_secs_f64() * 1e9) / cfg.read_iters as f64;

        store.reset_counters();
        let sample_edits = 64u64;
        let mut fork_ns_sum = 0.0;
        let mut commit_ns_sum = 0.0;
        let mut cur = tip;
        for e in 0..sample_edits {
            let diff = record_scalar_edit_diff((e * 37) % (n as u64), 40_000 + e);
            let t_f = Instant::now();
            let next = cur.fork(&diff).unwrap();
            fork_ns_sum += t_f.elapsed().as_secs_f64() * 1e9;
            let t_c = Instant::now();
            let _ = next.dehydrate(&store).unwrap();
            commit_ns_sum += t_c.elapsed().as_secs_f64() * 1e9;
            cur = next;
        }
        let bytes_written_per_edit = store.counters().bytes_written as f64 / sample_edits as f64;

        rows.push(SizeRow {
            track: "complexity-size",
            version_depth: FIXED_DEPTH,
            collection_size: n,
            tip_read_ns,
            fork_ns: fork_ns_sum / sample_edits as f64,
            hash_commit_ns: commit_ns_sum / sample_edits as f64,
            bytes_written_per_edit,
        });
    }
    rows
}

pub fn run(cfg: &CrossoverConfig) -> CrossoverReport {
    println!(
        "--- Track 3A: Write-Amplification vs. CPU Crossover ({} records, 1× 8B scalar edit, {} edits/size) ---",
        cfg.base_records, cfg.edits_per_size
    );
    let crossover_rows = run_crossover_sweep(cfg);
    println!(
        "{:<10} {:>12} {:>12} {:>10} {:>11} {:>11} {:>10}",
        "Payload",
        "Opaque B/ed",
        "PA 0.7.1 B/ed",
        "WriteAmp×",
        "Opaque µs",
        "PA 0.7.1 µs",
        "CPU Ratio"
    );
    println!("{}", "-".repeat(82));
    for r in &crossover_rows {
        println!(
            "{:<10} {:>10.0} B {:>10.0} B {:>9.2}× {:>9.1}µs {:>9.1}µs {:>9.2}×",
            format!("{} B", r.payload_bytes),
            r.opaque_bytes_per_edit,
            r.protoarc_bytes_per_edit,
            r.write_amp_ratio,
            r.opaque_us_per_edit,
            r.protoarc_us_per_edit,
            r.cpu_speedup_x
        );
    }
    println!();

    println!(
        "--- Track 3B: Single-Key Edit Complexity Decomposition (N = {}, {} edits) ---",
        cfg.decomp_records, cfg.decomp_edits
    );
    let decomposition = run_decomposition(cfg);
    println!(
        "  patch_emit: {:>7.1} ns | fork_copy: {:>8.1} ns | hash_commit (dehydrate): {:>9.1} ns | total: {:>9.1} ns\n",
        decomposition.patch_emit_ns,
        decomposition.fork_copy_ns,
        decomposition.hash_commit_ns,
        decomposition.total_edit_ns
    );

    println!(
        "--- Track 3C: Version-Depth Invariance Sweep (N = {}, chained sequential cuts) ---",
        cfg.decomp_records
    );
    let depth_rows = run_depth_sweep(cfg);
    println!(
        "{:<8} {:>11} {:>11} {:>11} {:>14}",
        "Depth", "Tip Read", "Base Read", "Fork Copy", "Hash+Dehydrate"
    );
    println!("{}", "-".repeat(60));
    for r in &depth_rows {
        println!(
            "{:<8} {:>9.1}ns {:>9.1}ns {:>9.1}ns {:>12.1}ns",
            r.version_depth, r.tip_read_ns, r.base_read_ns, r.fork_ns, r.hash_commit_ns
        );
    }
    println!();

    println!("--- Track 3D: Collection-Size Scaling Sweep (depth = 16, Radix16V1 O(log_16 N)) ---");
    let size_rows = run_size_sweep(cfg);
    println!(
        "{:<10} {:>11} {:>11} {:>14} {:>12}",
        "N Records", "Tip Read", "Fork Copy", "Hash+Dehydrate", "Bytes/Edit"
    );
    println!("{}", "-".repeat(64));
    for r in &size_rows {
        println!(
            "{:<10} {:>9.1}ns {:>9.1}ns {:>12.1}ns {:>10.0} B",
            r.collection_size, r.tip_read_ns, r.fork_ns, r.hash_commit_ns, r.bytes_written_per_edit
        );
    }
    println!();

    CrossoverReport {
        crossover_rows,
        decomposition,
        depth_rows,
        size_rows,
    }
}
