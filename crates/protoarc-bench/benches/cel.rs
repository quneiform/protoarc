use std::sync::Arc;

use buffa::Message as _;
use buffa_descriptor::{
    DescriptorPool, DynamicMessage, ReflectMessage as _, ReflectMessageMut as _,
    Value as ReflectValue,
};
use protoarc::{FieldDiff, FieldEdit, FieldPath, FieldValue, PathStep, RedactionMode, Scalar};
use protoarc_bench::alloc::{PeakCountingAlloc, measure};
use protoarc_bench::fixture::{BenchShape, build_fixture, build_snapshot_fds_bytes, profile_for};
use protoarc_bench::runner::{fmt_bytes, fmt_cell, fmt_time};
use protoarc_cel::cel_core::Value as CelValue;
use protoarc_cel::{
    BuffaMessageValue, CEL_EXPR_FDS, CelEvalCache, CelProgram, ProtoArcMessageValue,
    ast_to_checked_expr, diff_protoarc_paths, eval_checked_expr, protoarc_cel_env,
};
use protoarc_wire::from_wire;

#[global_allocator]
static ALLOC: PeakCountingAlloc = PeakCountingAlloc;

fn snapshot_pool() -> Arc<DescriptorPool> {
    let mut fds = buffa_descriptor::generated::descriptor::FileDescriptorSet::decode_from_slice(
        &build_snapshot_fds_bytes(),
    )
    .unwrap();
    let cel_fds =
        buffa_descriptor::generated::descriptor::FileDescriptorSet::decode_from_slice(CEL_EXPR_FDS)
            .unwrap();
    fds.file.extend(cel_fds.file);
    Arc::new(DescriptorPool::new(fds).unwrap())
}

fn diff_dynamic_paths(prefix: &str, a: &DynamicMessage, b: &DynamicMessage, out: &mut Vec<String>) {
    if a == b {
        return;
    }
    for f in a.message_descriptor().fields() {
        let va = a.field_by_number(f.number());
        let vb = b.field_by_number(f.number());
        let name = if prefix.is_empty() {
            f.name().to_string()
        } else {
            format!("{prefix}.{}", f.name())
        };
        match (va, vb) {
            (Some(ReflectValue::Message(am)), Some(ReflectValue::Message(bm))) => {
                diff_dynamic_paths(&name, am, bm, out);
            }
            (x, y) if x == y => {}
            _ => out.push(name),
        }
    }
}

fn bench_case(pool: &Arc<DescriptorPool>, shape: BenchShape, size: &str) {
    let (policy_src, guard_src, edit_path) = match shape {
        BenchShape::Wide => (
            "state.header.height > 0u && has(state.accounts) && state.accounts['acct_0001'].balance > 0u",
            "changed_paths(before, after).all(p, p == 'header.height' || p == 'tag')",
            FieldPath::new(vec![PathStep::field(1), PathStep::field(2)]),
        ),
        BenchShape::Deep => (
            "state.left.right.left.id > 0u && has(state.left.right.label)",
            "changed_paths(before, after).all(p, p == 'id')",
            FieldPath::new(vec![PathStep::field(1)]),
        ),
        BenchShape::Blob => unreachable!(),
    };
    let (_, wire, _) = build_fixture(shape, profile_for(size));
    let msg_name = shape.message_name();
    let msg_idx = pool.message_index(msg_name).unwrap();
    let desc = pool.message(msg_idx);
    let dyn_base = DynamicMessage::decode(Arc::clone(pool), msg_idx, wire.as_slice()).unwrap();
    let arc_base = from_wire(pool, desc, &wire, RedactionMode::None).unwrap();
    let buffa_mv = CelValue::Message(Box::new(BuffaMessageValue::new(dyn_base.clone())));
    let arc_mv =
        ProtoArcMessageValue::new(arc_base.clone(), Arc::clone(pool), msg_idx).into_cel_value();

    let state_ty = protoarc_cel::cel_core::proto_message_to_cel_type(msg_name);
    let ast = protoarc_cel_env(pool)
        .with_variable("state", state_ty.clone())
        .compile(policy_src)
        .unwrap();
    let checked = ast_to_checked_expr(&ast).unwrap();
    let prog =
        CelProgram::compile_source(policy_src, &[("state", state_ty.clone())], pool).unwrap();
    let guard = CelProgram::compile_source(
        guard_src,
        &[("before", state_ty.clone()), ("after", state_ty)],
        pool,
    )
    .unwrap();

    assert_eq!(
        eval_checked_expr(&checked, &[("state", buffa_mv.clone())], pool).unwrap(),
        CelValue::Bool(true)
    );
    assert_eq!(
        prog.eval(&[("state", arc_mv.clone())]).unwrap(),
        CelValue::Bool(true)
    );

    let (warm, iters, fork_iters) = match size {
        "L" => (3usize, 100usize, 10usize),
        "XL" => (2, 40, 6),
        _ => (1, 10, 3),
    };

    let uncached = measure(1, iters.min(12), || {
        eval_checked_expr(&checked, &[("state", buffa_mv.clone())], pool).unwrap()
    });
    let buffa_read = measure(warm, iters, || {
        prog.eval(&[("state", buffa_mv.clone())]).unwrap()
    });
    let arc_read = measure(warm, iters, || {
        prog.eval(&[("state", arc_mv.clone())]).unwrap()
    });

    let diffs: Vec<FieldDiff> = (0..64u64)
        .map(|i| {
            FieldDiff::new(vec![FieldEdit::set(
                edit_path.clone(),
                FieldValue::Scalar(Scalar::Uint64(1_000_000 + (i % 32))),
            )])
        })
        .collect();
    let buffa_rollout = measure(1, fork_iters, || {
        let mut ok = 0usize;
        for i in 0..64u64 {
            let mut forked = dyn_base.clone();
            if shape == BenchShape::Wide {
                if let Some(ReflectValue::Message(h)) = forked.field_by_number_mut(1) {
                    let h_idx = h.message_index();
                    let fd = pool.message(h_idx).field(2).unwrap();
                    h.set(fd, ReflectValue::U64(1_000_000 + (i % 32)));
                }
            } else {
                let fd = desc.field(1).unwrap();
                forked.set(fd, ReflectValue::U64(1_000_000 + (i % 32)));
            }
            let v = CelValue::Message(Box::new(BuffaMessageValue::new(forked)));
            if prog.eval(&[("state", v)]).unwrap() == CelValue::Bool(true) {
                ok += 1;
            }
        }
        ok
    });
    let arc_rollout = measure(1, fork_iters, || {
        let mut ok = 0usize;
        for d in &diffs {
            let forked = arc_base.fork(d).unwrap();
            let v =
                ProtoArcMessageValue::new(forked, Arc::clone(pool), msg_idx).into_cel_value();
            if prog.eval(&[("state", v)]).unwrap() == CelValue::Bool(true) {
                ok += 1;
            }
        }
        ok
    });
    let cache = CelEvalCache::new(1024);
    let _ = prog.eval_cached(
        arc_base.tree_hash(),
        1,
        &[("state", arc_mv.clone())],
        &cache,
    );
    let arc_cached = measure(1, fork_iters, || {
        let mut ok = 0usize;
        for d in &diffs {
            let forked = arc_base.fork(d).unwrap();
            let h = forked.tree_hash();
            let v =
                ProtoArcMessageValue::new(forked, Arc::clone(pool), msg_idx).into_cel_value();
            if prog.eval_cached(h, 1, &[("state", v)], &cache).unwrap() == CelValue::Bool(true) {
                ok += 1;
            }
        }
        ok
    });
    let cstats = cache.stats();

    let mut dyn_after = dyn_base.clone();
    if shape == BenchShape::Wide {
        if let Some(ReflectValue::Message(h)) = dyn_after.field_by_number_mut(1) {
            let h_idx = h.message_index();
            let fd = pool.message(h_idx).field(2).unwrap();
            h.set(fd, ReflectValue::U64(9_999_999));
        }
    } else {
        let fd = desc.field(1).unwrap();
        dyn_after.set(fd, ReflectValue::U64(9_999_999));
    }
    let arc_after = arc_base.fork(&diffs[1]).unwrap();
    let arc_pm = ProtoArcMessageValue::new(arc_base.clone(), Arc::clone(pool), msg_idx);
    let after_pm = ProtoArcMessageValue::new(arc_after.clone(), Arc::clone(pool), msg_idx);
    let mut dyn_paths = Vec::new();
    diff_dynamic_paths("", &dyn_base, &dyn_after, &mut dyn_paths);
    assert_eq!(diff_protoarc_paths(&arc_pm, &after_pm).unwrap(), dyn_paths);

    let dyn_diff_m = measure(1, fork_iters, || {
        let mut out = Vec::new();
        diff_dynamic_paths("", &dyn_base, &dyn_after, &mut out);
        out.len()
    });
    let arc_diff_m = measure(warm, iters, || {
        guard
            .eval(&[
                ("before", arc_mv.clone()),
                ("after", after_pm.clone().into_cel_value()),
            ])
            .unwrap()
    });

    println!(
        "## {} Size {size} (wire = {})\n",
        shape.label(),
        fmt_bytes(wire.len() as f64)
    );
    println!("| Workload | Buffa Dynamic | ProtoArc | Speedup / Note |");
    println!("|---|---:|---:|---|");
    println!(
        "| Selective policy read | {} -> {} | {} | {:.1}x vs uncached CheckedExpr |",
        fmt_time(uncached.ns_per_op),
        fmt_cell(Some(buffa_read)),
        fmt_cell(Some(arc_read)),
        uncached.ns_per_op / arc_read.ns_per_op,
    );
    println!(
        "| 64-fork rollout (cold -> cached) | {} [{}] | {} -> {} [{}] | {:.1}x faster, CelEvalCache hit={:.1}% |",
        fmt_cell(Some(buffa_rollout)),
        fmt_bytes(buffa_rollout.peak_live_delta as f64),
        fmt_cell(Some(arc_rollout)),
        fmt_cell(Some(arc_cached)),
        fmt_bytes(arc_cached.peak_live_delta as f64),
        buffa_rollout.ns_per_op / arc_cached.ns_per_op,
        cstats.hit_rate() * 100.0,
    );
    println!(
        "| Differential audit (`changed_paths`) | {} | {} | {:.0}x faster (O(k log N) vs O(N)) |\n",
        fmt_cell(Some(dyn_diff_m)),
        fmt_cell(Some(arc_diff_m)),
        dyn_diff_m.ns_per_op / arc_diff_m.ns_per_op,
    );
}

fn main() {
    let pool = snapshot_pool();
    println!("# ProtoArc CEL Evaluation Benchmark\n");
    for shape in [BenchShape::Wide, BenchShape::Deep] {
        for size in ["L", "XL", "XXXXL"] {
            bench_case(&pool, shape, size);
        }
    }
}
