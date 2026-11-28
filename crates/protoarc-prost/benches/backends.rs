#[path = "../tests/common/mod.rs"]
mod common;

use std::alloc::{GlobalAlloc, Layout, System};
use std::hint::black_box;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use prost::Message as _;
use protoarc_prost::ProstTree;
use protoarc_tree::{
    CountingBlockStore, FieldDiff, FieldEdit, FieldPath, FieldValue, MapKey, PathStep, ProtoArc,
    ProtoTree, RootedTree, Scalar, ShardedBlockStore, StoreBackedTree, TreeHash, WireCodec,
};
use protoarc_wire::{BuffaTree, ProtoSchema};

use common::{
    TypedSnapshot, buffa_snapshot_descriptor, prost_snapshot_descriptor, sample_snapshot,
};

// ── Allocation tracking global allocator ─────────────────────────────────────

struct CountingAlloc;

static ALLOC_COUNT: AtomicUsize = AtomicUsize::new(0);
static ALLOC_BYTES: AtomicUsize = AtomicUsize::new(0);

#[global_allocator]
static GLOBAL: CountingAlloc = CountingAlloc;

unsafe impl GlobalAlloc for CountingAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        ALLOC_COUNT.fetch_add(1, Ordering::Relaxed);
        ALLOC_BYTES.fetch_add(layout.size(), Ordering::Relaxed);
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        ALLOC_COUNT.fetch_add(1, Ordering::Relaxed);
        ALLOC_BYTES.fetch_add(new_size, Ordering::Relaxed);
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[derive(Clone, Copy)]
struct Metrics {
    ns_per_op: f64,
    allocs_per_op: f64,
    bytes_per_op: f64,
}

fn measure<F, R>(iters: usize, mut f: F) -> Metrics
where
    F: FnMut() -> R,
{
    // Warmup
    for _ in 0..3 {
        black_box(f());
    }
    let a0 = ALLOC_COUNT.load(Ordering::Relaxed);
    let b0 = ALLOC_BYTES.load(Ordering::Relaxed);
    let t0 = Instant::now();
    for _ in 0..iters {
        black_box(f());
    }
    let elapsed: Duration = t0.elapsed();
    let a1 = ALLOC_COUNT.load(Ordering::Relaxed);
    let b1 = ALLOC_BYTES.load(Ordering::Relaxed);
    Metrics {
        ns_per_op: elapsed.as_nanos() as f64 / iters as f64,
        allocs_per_op: (a1 - a0) as f64 / iters as f64,
        bytes_per_op: (b1 - b0) as f64 / iters as f64,
    }
}

struct BackendReport {
    name: &'static str,
    wire_decode: Option<Metrics>,
    point_get_3: Metrics,
    batch_get_8: Metrics,
    fork_1: Metrics,
    fork_64_history: Metrics,
    tree_hash_cold: Metrics,
    tree_hash_after_fork: Metrics,
    wire_encode: Option<Metrics>,
}

fn bench_paths() -> (Vec<FieldPath>, Vec<FieldPath>, FieldDiff) {
    let p_height = FieldPath::new(vec![PathStep::field(1), PathStep::field(2)]);
    let p_proposer = FieldPath::new(vec![PathStep::field(1), PathStep::field(7)]);
    let p_tx_payload = FieldPath::new(vec![PathStep::index(2, 17), PathStep::field(4)]);
    let p_acct = |i: usize| {
        FieldPath::new(vec![
            PathStep::key(3, MapKey::String(format!("acct_{i:04}"))),
            PathStep::field(1),
        ])
    };
    let p_tag = FieldPath::new(vec![PathStep::field(5)]);

    let point_3 = vec![p_height.clone(), p_tx_payload.clone(), p_acct(25)];
    let batch_8 = vec![
        p_height.clone(),
        p_proposer,
        p_tx_payload,
        p_acct(0),
        p_acct(15),
        p_acct(31),
        p_acct(47),
        p_tag,
    ];
    let diff = FieldDiff::new(vec![FieldEdit::set(
        p_height,
        FieldValue::Scalar(Scalar::Uint64(1_000_001)),
    )]);
    (point_3, batch_8, diff)
}

fn bench_generic_backend<T, S>(
    name: &'static str,
    schema: &S,
    wire_bytes: &[u8],
    point_3: &[FieldPath],
    batch_8: &[FieldPath],
    diff: &FieldDiff,
) -> (BackendReport, TreeHash)
where
    T: ProtoTree + RootedTree + WireCodec<S>,
    S: ?Sized,
{
    let wire_decode = measure(100, || T::decode_wire(schema, wire_bytes).unwrap());
    let base = T::decode_wire(schema, wire_bytes).unwrap();
    let root = base.try_tree_hash().unwrap();

    let point_get_3 = measure(500, || {
        let mut count = 0usize;
        for p in point_3 {
            if base.get(p).unwrap().is_some() {
                count += 1;
            }
        }
        count
    });

    let batch_get_8 = measure(500, || base.get_many(batch_8).unwrap().len());

    let fork_1 = measure(500, || base.fork(diff).unwrap());

    let fork_64_history = measure(25, || {
        let mut history = Vec::with_capacity(64);
        let mut cur = base.clone();
        for step in 0..64u64 {
            let d = FieldDiff::new(vec![FieldEdit::set(
                FieldPath::new(vec![PathStep::field(1), PathStep::field(2)]),
                FieldValue::Scalar(Scalar::Uint64(1_000_001 + step)),
            )]);
            cur = cur.fork(&d).unwrap();
            history.push(cur.clone());
        }
        history
    });

    let tree_hash_cold = measure(50, || {
        let fresh = T::decode_wire(schema, wire_bytes).unwrap();
        fresh.try_tree_hash().unwrap()
    });

    // Warm base hash once, then fork 1 field and hash the forked snapshot.
    let _ = base.try_tree_hash().unwrap();
    let tree_hash_after_fork = measure(100, || {
        let next = base.fork(diff).unwrap();
        next.try_tree_hash().unwrap()
    });

    let wire_encode = measure(100, || base.encode_wire(schema).unwrap());

    (
        BackendReport {
            name,
            wire_decode: Some(wire_decode),
            point_get_3,
            batch_get_8,
            fork_1,
            fork_64_history,
            tree_hash_cold,
            tree_hash_after_fork,
            wire_encode: Some(wire_encode),
        },
        root,
    )
}

fn fmt_cell(m: Option<Metrics>) -> String {
    match m {
        None => "n/a".into(),
        Some(m) => {
            let time = if m.ns_per_op >= 1_000_000.0 {
                format!("{:.2}ms", m.ns_per_op / 1_000_000.0)
            } else if m.ns_per_op >= 1_000.0 {
                format!("{:.1}us", m.ns_per_op / 1_000.0)
            } else {
                format!("{:.0}ns", m.ns_per_op)
            };
            let kb = m.bytes_per_op / 1024.0;
            if kb >= 1.0 {
                format!("{time} ({:.0}a / {:.1}KB)", m.allocs_per_op, kb)
            } else {
                format!("{time} ({:.0}a / {:.0}B)", m.allocs_per_op, m.bytes_per_op)
            }
        }
    }
}

fn main() {
    let snapshot = sample_snapshot(64, 64, 512);
    let wire_bytes = snapshot.encode_to_vec();
    let buffa_desc = buffa_snapshot_descriptor();
    let buffa_schema = ProtoSchema(buffa_desc.clone());
    let prost_desc = prost_snapshot_descriptor();
    let (point_3, batch_8, diff) = bench_paths();

    println!(
        "# ProtoArc Multi-Backend Benchmark\n\nWorkload: `bench.v1.Snapshot` (64 txs x 512B payload, 64 accounts map, 4KB extra_data, wire size = {} bytes)\n",
        wire_bytes.len()
    );

    let (r_arc, h_arc) = bench_generic_backend::<ProtoArc, _>(
        "ProtoArc (hot COW)",
        &buffa_schema,
        &wire_bytes,
        &point_3,
        &batch_8,
        &diff,
    );
    let (r_buffa, h_buffa) = bench_generic_backend::<BuffaTree, _>(
        "BuffaTree (DynamicMessage)",
        &buffa_schema,
        &wire_bytes,
        &point_3,
        &batch_8,
        &diff,
    );
    let (r_prost, h_prost) = bench_generic_backend::<ProstTree, _>(
        "ProstTree (prost-reflect)",
        &prost_desc,
        &wire_bytes,
        &point_3,
        &batch_8,
        &diff,
    );
    let (r_typed, h_typed) = bench_generic_backend::<TypedSnapshot, _>(
        "TypedSnapshot (prost struct)",
        &(),
        &wire_bytes,
        &point_3,
        &batch_8,
        &diff,
    );

    // 5th backend: StoreBackedTree over 16-shard BlockStore
    let arc_base = ProtoArc::decode_wire(&buffa_schema, &wire_bytes).unwrap();
    let store = Arc::new(CountingBlockStore::new(ShardedBlockStore::in_memory(16)));
    let remote = StoreBackedTree::from_proto_arc(&arc_base, Arc::clone(&store)).unwrap();
    let h_remote = remote.try_tree_hash().unwrap();
    let initial_blocks = store.inner().total_blocks();

    assert_eq!(h_arc, h_buffa);
    assert_eq!(h_arc, h_prost);
    assert_eq!(h_arc, h_typed);
    assert_eq!(h_arc, h_remote);

    store.reset_counters();
    let r_remote_point = measure(200, || {
        let mut count = 0usize;
        for p in &point_3 {
            if remote.get(p).unwrap().is_some() {
                count += 1;
            }
        }
        count
    });
    let io_point = store.counters();

    store.reset_counters();
    let r_remote_batch = measure(200, || remote.get_many(&batch_8).unwrap().len());

    store.reset_counters();
    let r_remote_fork1 = measure(100, || remote.fork(&diff).unwrap());
    let io_fork1 = store.counters();

    let r_remote_fork64 = measure(10, || {
        let mut history = Vec::with_capacity(64);
        let mut cur = remote.clone();
        for step in 0..64u64 {
            let d = FieldDiff::new(vec![FieldEdit::set(
                FieldPath::new(vec![PathStep::field(1), PathStep::field(2)]),
                FieldValue::Scalar(Scalar::Uint64(1_000_001 + step)),
            )]);
            cur = cur.fork(&d).unwrap();
            history.push(cur.clone());
        }
        history
    });

    let r_remote_hash = measure(1000, || remote.try_tree_hash().unwrap());
    let r_remote_hash_fork = measure(100, || {
        let next = remote.fork(&diff).unwrap();
        next.try_tree_hash().unwrap()
    });

    let r_remote = BackendReport {
        name: "StoreBackedTree (16 shards)",
        wire_decode: None,
        point_get_3: r_remote_point,
        batch_get_8: r_remote_batch,
        fork_1: r_remote_fork1,
        fork_64_history: r_remote_fork64,
        tree_hash_cold: r_remote_hash,
        tree_hash_after_fork: r_remote_hash_fork,
        wire_encode: None,
    };

    let reports = [r_arc, r_remote, r_buffa, r_prost, r_typed];

    println!("All 5 backends verified identical SHA-256 TreeHash: `{h_arc}`\n");
    println!(
        "| Backend | wire_decode | point_get (3) | get_many (8) | fork (1) | fork (64 kept) | hash (cold) | hash (post-fork) | wire_encode |"
    );
    println!("|---|---:|---:|---:|---:|---:|---:|---:|---:|");
    for r in &reports {
        println!(
            "| {} | {} | {} | {} | {} | {} | {} | {} | {} |",
            r.name,
            fmt_cell(r.wire_decode),
            fmt_cell(Some(r.point_get_3)),
            fmt_cell(Some(r.batch_get_8)),
            fmt_cell(Some(r.fork_1)),
            fmt_cell(Some(r.fork_64_history)),
            fmt_cell(Some(r.tree_hash_cold)),
            fmt_cell(Some(r.tree_hash_after_fork)),
            fmt_cell(r.wire_encode),
        );
    }

    println!(
        "\n### Sharded Store I/O (`StoreBackedTree`, 16 shards, {initial_blocks} total blocks in tree)"
    );
    println!(
        "- `point_get (3)` avg per op: {:.1} block gets ({:.1} KB read)",
        io_point.gets as f64 / 203.0,
        io_point.bytes_read as f64 / (203.0 * 1024.0)
    );
    println!(
        "- `fork (1)` avg per op: {:.1} block gets, {:.1} block puts ({:.1} KB read, {:.1} KB written)",
        io_fork1.gets as f64 / 103.0,
        io_fork1.puts as f64 / 103.0,
        io_fork1.bytes_read as f64 / (103.0 * 1024.0),
        io_fork1.bytes_written as f64 / (103.0 * 1024.0)
    );
}
