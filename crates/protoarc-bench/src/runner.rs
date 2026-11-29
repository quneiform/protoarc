use protoarc::{
    FieldDiff, FieldEdit, FieldValue, ProtoTree, RootedTree, Scalar, TreeHash, WireCodec,
};

use crate::alloc::{Metrics, measure, measure_with_result};
use crate::fixture::{BenchIters, BenchWorkload};

pub struct BackendReport {
    pub name: &'static str,
    pub wire_decode: Option<Metrics>,
    pub point_get_3: Metrics,
    pub batch_get_8: Metrics,
    pub fork_1: Metrics,
    pub fork_64_history: Metrics,
    pub tree_hash_cold: Metrics,
    pub tree_hash_after_fork: Metrics,
    pub wire_encode: Option<Metrics>,
}

/// Benchmark any [`ProtoTree`] + [`RootedTree`] backend through one generic code path.
pub fn bench_tree<T>(
    name: &'static str,
    base: &T,
    mut make_cold: impl FnMut() -> T,
    workload: &BenchWorkload,
    iters: &BenchIters,
) -> (BackendReport, TreeHash, TreeHash)
where
    T: ProtoTree + RootedTree,
{
    let initial_root = base.try_tree_hash().unwrap();

    let point_get_3 = measure(iters.get.0, iters.get.1, || {
        let mut count = 0usize;
        for p in &workload.point_3 {
            if base.get(p).unwrap().is_some() {
                count += 1;
            }
        }
        count
    });

    let batch_get_8 = measure(iters.get.0, iters.get.1, || {
        base.get_many(&workload.batch_8).unwrap().len()
    });
    let fork_1 = measure(iters.fork_1.0, iters.fork_1.1, || {
        base.fork(&workload.diff).unwrap()
    });

    let (fork_64_history, final_history) =
        measure_with_result(iters.fork_64.0, iters.fork_64.1, || {
            let mut history = Vec::with_capacity(64);
            let mut cur = base.clone();
            for step in 0..64u64 {
                let d = FieldDiff::new(vec![FieldEdit::set(
                    workload.chain_edit_path.clone(),
                    FieldValue::Scalar(Scalar::Uint64(1_000_001 + step)),
                )]);
                cur = cur.fork(&d).unwrap();
                history.push(cur.clone());
            }
            history
        });
    let final_root = final_history.last().unwrap().try_tree_hash().unwrap();
    drop(final_history);

    let tree_hash_cold = measure(iters.hash_cold.0, iters.hash_cold.1, || {
        let fresh = make_cold();
        fresh.try_tree_hash().unwrap()
    });

    let _ = base.try_tree_hash().unwrap();
    let tree_hash_after_fork = measure(iters.hash_fork.0, iters.hash_fork.1, || {
        let next = base.fork(&workload.diff).unwrap();
        next.try_tree_hash().unwrap()
    });

    (
        BackendReport {
            name,
            wire_decode: None,
            point_get_3,
            batch_get_8,
            fork_1,
            fork_64_history,
            tree_hash_cold,
            tree_hash_after_fork,
            wire_encode: None,
        },
        initial_root,
        final_root,
    )
}

/// Benchmark any [`WireCodec`] backend, delegating tree/hash metrics to [`bench_tree`].
pub fn bench_wired<T, S>(
    name: &'static str,
    schema: &S,
    wire_bytes: &[u8],
    workload: &BenchWorkload,
    iters: &BenchIters,
) -> (BackendReport, TreeHash, TreeHash)
where
    T: ProtoTree + RootedTree + WireCodec<S>,
    S: ?Sized,
{
    let (wire_decode, base) = measure_with_result(iters.decode.0, iters.decode.1, || {
        T::decode_wire(schema, wire_bytes).unwrap()
    });
    let (mut report, initial_root, final_root) = bench_tree(
        name,
        &base,
        || T::decode_wire(schema, wire_bytes).unwrap(),
        workload,
        iters,
    );
    let wire_encode = measure(iters.encode.0, iters.encode.1, || {
        base.encode_wire(schema).unwrap()
    });
    report.wire_decode = Some(wire_decode);
    report.wire_encode = Some(wire_encode);
    (report, initial_root, final_root)
}

pub fn fmt_time(ns: f64) -> String {
    if ns >= 1_000_000_000.0 {
        format!("{:.2}s", ns / 1_000_000_000.0)
    } else if ns >= 1_000_000.0 {
        format!("{:.2}ms", ns / 1_000_000.0)
    } else if ns >= 1_000.0 {
        format!("{:.1}us", ns / 1_000.0)
    } else {
        format!("{:.0}ns", ns)
    }
}

pub fn fmt_bytes(bytes: f64) -> String {
    if bytes >= 1024.0 * 1024.0 * 1024.0 {
        format!("{:.2}GB", bytes / (1024.0 * 1024.0 * 1024.0))
    } else if bytes >= 1024.0 * 1024.0 {
        format!("{:.2}MB", bytes / (1024.0 * 1024.0))
    } else if bytes >= 1024.0 {
        format!("{:.1}KB", bytes / 1024.0)
    } else {
        format!("{:.0}B", bytes)
    }
}

pub fn fmt_cell(m: Option<Metrics>) -> String {
    match m {
        None => "n/a".into(),
        Some(m) => format!(
            "{} ({:.0}a / {})",
            fmt_time(m.ns_per_op),
            m.allocs_per_op,
            fmt_bytes(m.bytes_per_op)
        ),
    }
}

pub fn print_report_table(reports: &[BackendReport]) {
    println!(
        "| Backend | wire_decode | point_get (3) | get_many (8) | fork (1) | fork (64 kept) [peak heap] | hash (cold) | hash (post-fork) | wire_encode |"
    );
    println!("|---|---:|---:|---:|---:|---:|---:|---:|---:|");
    for r in reports {
        let fork_64 = format!(
            "{} [{}]",
            fmt_cell(Some(r.fork_64_history)),
            fmt_bytes(r.fork_64_history.peak_live_delta as f64)
        );
        println!(
            "| {} | {} | {} | {} | {} | {} | {} | {} | {} |",
            r.name,
            fmt_cell(r.wire_decode),
            fmt_cell(Some(r.point_get_3)),
            fmt_cell(Some(r.batch_get_8)),
            fmt_cell(Some(r.fork_1)),
            fork_64,
            fmt_cell(Some(r.tree_hash_cold)),
            fmt_cell(Some(r.tree_hash_after_fork)),
            fmt_cell(r.wire_encode),
        );
    }
}
