use std::sync::Arc;

use protoarc::{
    BuffaTree, CachedBlockStore, CachedNode, CompiledSchema, CountingBlockStore, NodeCache,
    NoopObserver, ObservedTree, ProtoArc, ProtoSchema, RedactionMode, Sha256Alg, ShardedBlockStore,
    StoreBackedTree, WireCodec, provisional_chunk_config,
};
use protoarc_bench::alloc::{PeakCountingAlloc, measure};
use protoarc_bench::fixture::{
    BenchShape, SizeProfile, adjust_iters_for_shape, buffa_descriptor, build_fixture,
    prost_descriptor, select_profiles, select_shapes,
};
use protoarc_bench::runner::{bench_tree, bench_wired, fmt_bytes, fmt_time, print_report_table};
use protoarc_prost::ProstTree;

#[global_allocator]
static ALLOC: PeakCountingAlloc = PeakCountingAlloc;

const CACHE_BUDGET_BYTES: usize = 64 * 1024 * 1024;

struct ShapeSchemas {
    buffa_schema: ProtoSchema,
    compiled_schema: CompiledSchema,
    prost_desc: prost_reflect::MessageDescriptor,
}

impl ShapeSchemas {
    fn for_message(full_name: &str) -> Self {
        let buffa_schema = buffa_descriptor(full_name);
        let compiled_schema =
            CompiledSchema::from_descriptor(buffa_schema.pool(), buffa_schema.descriptor())
                .unwrap();
        Self {
            buffa_schema,
            compiled_schema,
            prost_desc: prost_descriptor(full_name),
        }
    }
}

fn flag_or_env(flag: &str, env_var: &str) -> Option<String> {
    let prefix = format!("{flag}=");
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        if let Some(rest) = arg.strip_prefix(&prefix) {
            return Some(rest.to_owned());
        }
        if arg == flag {
            return args.next();
        }
    }
    std::env::var(env_var).ok()
}

fn run_shape_size(shape: BenchShape, profile: &SizeProfile, schemas: &ShapeSchemas) {
    let iters = adjust_iters_for_shape(shape, &profile.iters);
    let (sample_msg, wire_bytes, workload) = build_fixture(shape, profile);
    let heading = format!(
        "## {} Size {} (wire = {})",
        shape.label(),
        profile.label,
        fmt_bytes(wire_bytes.len() as f64)
    );
    println!("{heading}\n");

    let (r_arc_desc, h_arc, f_arc) = bench_wired::<ProtoArc, _>(
        "ProtoArc (Descriptor)",
        &schemas.buffa_schema,
        &wire_bytes,
        &workload,
        &iters,
    );
    let (r_arc_table, h_table, f_table) = bench_wired::<ProtoArc, _>(
        "ProtoArc (Table)",
        &schemas.compiled_schema,
        &wire_bytes,
        &workload,
        &iters,
    );
    let (r_obs, h_obs, f_obs) = bench_wired::<ObservedTree<ProtoArc, NoopObserver>, _>(
        "ObservedTree<ProtoArc, Noop>",
        &schemas.compiled_schema,
        &wire_bytes,
        &workload,
        &iters,
    );

    let arc_base = ProtoArc::decode_wire(&schemas.compiled_schema, &wire_bytes).unwrap();

    let cold_store = Arc::new(CountingBlockStore::new(ShardedBlockStore::in_memory(16)));
    let remote_cold = StoreBackedTree::from_proto_arc(&arc_base, Arc::clone(&cold_store)).unwrap();
    let initial_blocks = cold_store.inner().total_blocks();

    cold_store.reset_counters();
    let (r_cold, h_cold, f_cold) = bench_tree(
        "StoreBackedTree (cold)",
        &remote_cold,
        || remote_cold.clone(),
        &workload,
        &iters,
    );
    let io_cold = cold_store.counters();

    let cached_backing = Arc::new(CountingBlockStore::new(ShardedBlockStore::in_memory(16)));
    let cached_blocks = Arc::new(CachedBlockStore::new(
        Arc::clone(&cached_backing),
        CACHE_BUDGET_BYTES,
    ));
    let node_cache = Arc::new(NodeCache::new(CACHE_BUDGET_BYTES));
    let remote_cached = StoreBackedTree::from_proto_arc(&arc_base, Arc::clone(&cached_blocks))
        .unwrap()
        .with_node_cache(Arc::clone(&node_cache));

    cached_backing.reset_counters();
    let (r_cached, h_cached, f_cached) = bench_tree(
        "StoreBackedTree (cached)",
        &remote_cached,
        || remote_cached.clone(),
        &workload,
        &iters,
    );
    let io_cached = cached_backing.counters();
    let node_stats = node_cache.stats();
    let block_stats = cached_blocks.stats();

    let (r_buffa_dyn, h_buffa_dyn, f_buffa_dyn) = bench_wired::<BuffaTree, _>(
        "Buffa (Dynamic)",
        &schemas.buffa_schema,
        &wire_bytes,
        &workload,
        &iters,
    );
    let (r_prost_dyn, h_prost_dyn, f_prost_dyn) = bench_wired::<ProstTree, _>(
        "Prost (Dynamic)",
        &schemas.prost_desc,
        &wire_bytes,
        &workload,
        &iters,
    );

    for (label, h, f) in [
        ("ProtoArc (Table)", h_table, f_table),
        ("ObservedTree", h_obs, f_obs),
        ("StoreBackedTree (cold)", h_cold, f_cold),
        ("StoreBackedTree (cached)", h_cached, f_cached),
        ("Buffa (Dynamic)", h_buffa_dyn, f_buffa_dyn),
        ("Prost (Dynamic)", h_prost_dyn, f_prost_dyn),
    ] {
        assert_eq!(h_arc, h, "{heading} base TreeHash mismatch for {label}");
        assert_eq!(
            f_arc, f,
            "{heading} post-64-fork TreeHash mismatch for {label}"
        );
    }

    let sha = Sha256Alg::new();
    let cfg = provisional_chunk_config();
    assert_eq!(
        h_arc,
        sample_msg.compiled_tree_hash_in(&sha, &cfg, RedactionMode::None),
        "{heading} compiled NodeView hash mismatch"
    );

    let compiled_cold = measure(iters.hash_cold.0, iters.hash_cold.1, || {
        sample_msg.compiled_tree_hash_in(&sha, &cfg, RedactionMode::None)
    });
    let compiled_cached_time =
        if let protoarc_bench::fixture::SampleMessage::Wide(snap) = &sample_msg {
            let cached_node = CachedNode::new(snap.clone());
            let _ = cached_node.tree_hash().unwrap();
            Some(measure(20, iters.get.1, || {
                cached_node.tree_hash().unwrap()
            }))
        } else {
            None
        };

    let obs_point_base = measure(20, iters.get.1, || {
        workload
            .point_3
            .iter()
            .filter(|p| arc_base.get(p).unwrap().is_some())
            .count()
    });
    let obs_point_noop = measure(20, iters.get.1, || {
        workload
            .point_3
            .iter()
            .filter(|p| arc_base.get_observed(p, &NoopObserver).unwrap().is_some())
            .count()
    });
    let obs_fork_base = measure(10, iters.fork_1.1, || {
        arc_base.fork(&workload.diff).unwrap()
    });
    let obs_fork_noop = measure(10, iters.fork_1.1, || {
        arc_base
            .fork_observed(&workload.diff, &NoopObserver)
            .unwrap()
    });
    println!(
        "Verified identical base (`{h_arc}`) & post-64-fork SHA-256 TreeHash; compiled NodeView cold={}{}; NoopObserver delta: get={:+.2}%, fork={:+.2}%\n",
        fmt_time(compiled_cold.ns_per_op),
        compiled_cached_time
            .map(|m| format!(", CachedNode hit={}", fmt_time(m.ns_per_op)))
            .unwrap_or_default(),
        ((obs_point_noop.ns_per_op - obs_point_base.ns_per_op) / obs_point_base.ns_per_op) * 100.0,
        ((obs_fork_noop.ns_per_op - obs_fork_base.ns_per_op) / obs_fork_base.ns_per_op) * 100.0,
    );

    print_report_table(&[
        r_arc_desc,
        r_arc_table,
        r_obs,
        r_cold,
        r_cached,
        r_buffa_dyn,
        r_prost_dyn,
    ]);

    println!(
        "\nStore I/O ({initial_blocks} blocks): cold={} gets ({}), cached backing={} gets ({}); NodeCache hit={:.1}% ({}), BlockCache hit={:.1}% ({})\n",
        io_cold.gets,
        fmt_bytes(io_cold.bytes_read as f64),
        io_cached.gets,
        fmt_bytes(io_cached.bytes_read as f64),
        node_stats.hit_rate() * 100.0,
        fmt_bytes(node_stats.bytes_used as f64),
        block_stats.hit_rate() * 100.0,
        fmt_bytes(block_stats.bytes_used as f64),
    );
}

fn main() {
    let shape_filter = flag_or_env("--shapes", "PROTOARC_BENCH_SHAPES");
    let size_filter = flag_or_env("--sizes", "PROTOARC_BENCH_SIZES");
    let shapes = select_shapes(shape_filter.as_deref());
    let profiles = select_profiles(size_filter.as_deref());

    println!("# ProtoArc Multi-Shape / Multi-Backend Benchmark Report\n");
    for &shape in &shapes {
        let schemas = ShapeSchemas::for_message(shape.message_name());
        for &profile in &profiles {
            run_shape_size(shape, profile, &schemas);
        }
    }
}
