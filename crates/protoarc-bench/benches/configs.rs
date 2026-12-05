use std::sync::Arc;

use protoarc::{
    Blake3Alg, CachedBlockStore, CanonicalScheme, ChunkTreeConfig, CompiledSchema,
    CosmosAdr027Scheme, CountingBlockStore, DecodeOptions, EncodingScheme, ExactScheme, NodeCache,
    NodeKind, ProtoArc, ProtoArcWireExt, ProtoNode, ProtoTree, RedactionMode, Sha256Alg,
    ShardedBlockStore, StoreBackedTree, WireCodec, from_wire, from_wire_with_scheme,
    provisional_chunk_config, root_from_wire_with, root_from_wire_with_scheme, roots_from_wire,
};
use protoarc_bench::alloc::{PeakCountingAlloc, measure};
use protoarc_bench::fixture::{BenchShape, buffa_descriptor, build_fixture, profile_for};
use protoarc_bench::runner::{fmt_bytes, fmt_time};

#[global_allocator]
static ALLOC: PeakCountingAlloc = PeakCountingAlloc;

fn print_kv_table(headers: &[&str], rows: &[Vec<String>]) {
    println!("| {} |", headers.join(" | "));
    println!(
        "|{}|",
        headers
            .iter()
            .enumerate()
            .map(|(i, _)| if i == 0 { "---" } else { "---:" })
            .collect::<Vec<_>>()
            .join("|")
    );
    for r in rows {
        println!("| {} |", r.join(" | "));
    }
    println!();
}

fn bench_hash_algs_and_modes() {
    println!("## 1. Hash Algorithm x RedactionMode Sweep (SHA-256 vs BLAKE3 vs Dual One-Pass)\n");
    let (sha, b3, cfg) = (
        Sha256Alg::new(),
        Blake3Alg::new(),
        provisional_chunk_config(),
    );
    let mut rows = Vec::new();
    for (shape, sz, warm, iters) in [
        (BenchShape::Wide, "XL", 2usize, 8usize),
        (BenchShape::Deep, "XL", 2, 10),
        (BenchShape::Blob, "XL", 2, 8),
        (BenchShape::Blob, "XXXXL", 1, 3),
    ] {
        let msg = shape.message_name();
        let proto_schema = buffa_descriptor(msg);
        let (pool, desc) = (proto_schema.pool(), proto_schema.descriptor());
        let schema = CompiledSchema::from_descriptor(pool, desc).unwrap();
        let (_, wire, workload) = build_fixture(shape, profile_for(sz));

        for mode in [RedactionMode::None, RedactionMode::PlainHash] {
            let arc = protoarc::from_wire_compiled(&schema, &wire, mode).unwrap();
            let h_sha = arc.root().hash_for(&sha).unwrap();
            let h_b3 = arc.root().hash_for(&b3).unwrap();
            assert_eq!(
                h_sha,
                root_from_wire_with(pool, desc, &wire, &sha, &cfg, mode).unwrap()
            );
            assert_eq!(
                h_b3,
                root_from_wire_with(pool, desc, &wire, &b3, &cfg, mode).unwrap()
            );

            let wf_sha = measure(warm, iters, || {
                root_from_wire_with(pool, desc, &wire, &sha, &cfg, mode).unwrap()
            });
            let wf_b3 = measure(warm, iters, || {
                root_from_wire_with(pool, desc, &wire, &b3, &cfg, mode).unwrap()
            });
            let wf_dual = measure(warm, iters, || {
                roots_from_wire(pool, desc, &wire, &[&sha, &b3], &cfg, mode).unwrap()
            });
            let pf_sha = measure(warm, iters * 4, || {
                arc.fork(&workload.diff)
                    .unwrap()
                    .root()
                    .hash_for(&sha)
                    .unwrap()
            });
            let pf_b3 = measure(warm, iters * 4, || {
                arc.fork(&workload.diff)
                    .unwrap()
                    .root()
                    .hash_for(&b3)
                    .unwrap()
            });
            rows.push(vec![
                format!(
                    "{} {sz} [{mode:?}] ({})",
                    shape.label(),
                    fmt_bytes(wire.len() as f64)
                ),
                fmt_time(wf_sha.ns_per_op),
                fmt_time(wf_b3.ns_per_op),
                fmt_time(wf_dual.ns_per_op),
                format!("{:.2}x", wf_sha.ns_per_op / wf_b3.ns_per_op),
                fmt_time(pf_sha.ns_per_op),
                fmt_time(pf_b3.ns_per_op),
            ]);
        }
    }
    print_kv_table(
        &[
            "Shape / Mode",
            "wire_root SHA-256",
            "wire_root BLAKE3",
            "wire_root Dual",
            "BLAKE3 / SHA256",
            "post-fork SHA-256",
            "post-fork BLAKE3",
        ],
        &rows,
    );
}

fn bench_chunk_configs() {
    println!("## 2. ChunkTreeConfig Sweep on Blob (v3 PA3* blocks)\n");
    let proto_schema = buffa_descriptor("bench.v1.BlobBundle");
    let (pool, desc) = (proto_schema.pool(), proto_schema.descriptor());
    let schema = CompiledSchema::from_descriptor(pool, desc).unwrap();
    let sha = Sha256Alg::new();
    let configs = [
        ("256B / 4KB / arity 4", 256, 4096, 4),
        ("256B / 64KB / arity 4", 256, 65536, 4),
        ("4KB / 256KB / arity 16", 4096, 262_144, 16),
    ];
    let mut rows = Vec::new();
    for (sz, warm, iters) in [("XL", 2usize, 8usize), ("XXXXL", 1, 3)] {
        let (_, wire, workload) = build_fixture(BenchShape::Blob, profile_for(sz));
        let base_arc = ProtoArc::decode_wire(&schema, &wire).unwrap();
        for &(name, inline, chunk, arity) in &configs {
            let c_cfg = ChunkTreeConfig::new(inline, chunk, arity).unwrap();
            let node = ProtoNode::with_chunk_config(
                NodeKind::Message,
                RedactionMode::None,
                base_arc.root().fields().clone(),
                base_arc.root().unknown().to_vec(),
                c_cfg,
            )
            .unwrap();
            let arc = ProtoArc::from_node(Arc::new(node));
            let store = Arc::new(CountingBlockStore::new(ShardedBlockStore::in_memory(16)));
            let cold = StoreBackedTree::from_proto_arc(&arc, Arc::clone(&store)).unwrap();
            let blocks = store.inner().total_blocks();

            let h_cold = measure(warm, iters, || {
                root_from_wire_with(pool, desc, &wire, &sha, &c_cfg, RedactionMode::None).unwrap()
            });
            store.reset_counters();
            let cold_get = measure(1, iters, || {
                workload
                    .point_3
                    .iter()
                    .filter(|p| cold.get(p).unwrap().is_some())
                    .count()
            });
            let cold_many = measure(1, iters, || cold.get_many(&workload.batch_8).unwrap().len());
            let io = store.counters();

            let bcache = Arc::new(CachedBlockStore::new(Arc::clone(&store), 64 * 1024 * 1024));
            let ncache = Arc::new(NodeCache::new(64 * 1024 * 1024));
            let cached = StoreBackedTree::new(
                cold.root(),
                bcache,
                DecodeOptions::untrusted(),
                c_cfg,
                RedactionMode::None,
            )
            .with_node_cache(ncache);
            let cached_get = measure(warm, iters * 4, || {
                workload
                    .point_3
                    .iter()
                    .filter(|p| cached.get(p).unwrap().is_some())
                    .count()
            });
            let cached_many = measure(warm, iters * 2, || {
                cached.get_many(&workload.batch_8).unwrap().len()
            });
            rows.push(vec![
                format!("Blob {sz} — {name}"),
                blocks.to_string(),
                fmt_time(h_cold.ns_per_op),
                fmt_time(cold_get.ns_per_op),
                fmt_time(cached_get.ns_per_op),
                fmt_time(cold_many.ns_per_op),
                fmt_time(cached_many.ns_per_op),
                format!("{} ({})", io.gets, fmt_bytes(io.bytes_read as f64)),
            ]);
        }
    }
    print_kv_table(
        &[
            "Blob / ChunkTreeConfig",
            "Blocks",
            "cold wire_root",
            "cold get(3)",
            "cached get(3)",
            "cold many(8)",
            "cached many(8)",
            "cold backing I/O",
        ],
        &rows,
    );
}

fn bench_store_cache_modes() {
    println!("## 3. Store Verification (`verify_hash`) & Cache Pressure Sweep\n");
    let cfg = provisional_chunk_config();
    let mut rows = Vec::new();
    for shape in [BenchShape::Wide, BenchShape::Blob] {
        let proto_schema = buffa_descriptor(shape.message_name());
        let schema =
            CompiledSchema::from_descriptor(proto_schema.pool(), proto_schema.descriptor())
                .unwrap();
        let (_, wire, workload) = build_fixture(shape, profile_for("XL"));
        let arc = ProtoArc::decode_wire(&schema, &wire).unwrap();
        let backing = Arc::new(CountingBlockStore::new(ShardedBlockStore::in_memory(16)));
        let root = arc.dehydrate(&*backing).unwrap();

        let modes: &[(&str, DecodeOptions, Option<usize>)] = &[
            ("cold (verify=true)", DecodeOptions::untrusted(), None),
            ("cold (verify=false)", DecodeOptions::trusted(), None),
            (
                "cache 1MB (verify=true)",
                DecodeOptions::untrusted(),
                Some(1024 * 1024),
            ),
            (
                "cache 64MB (verify=true)",
                DecodeOptions::untrusted(),
                Some(64 * 1024 * 1024),
            ),
            (
                "cache 64MB (verify=false)",
                DecodeOptions::trusted(),
                Some(64 * 1024 * 1024),
            ),
        ];
        for &(mode_label, opts, budget) in modes {
            backing.reset_counters();
            let (g, f, nhit, bhit, evicts) = if let Some(b) = budget {
                let bcache = Arc::new(CachedBlockStore::new(Arc::clone(&backing), b));
                let ncache = Arc::new(NodeCache::new(b));
                let t =
                    StoreBackedTree::new(root, Arc::clone(&bcache), opts, cfg, RedactionMode::None)
                        .with_node_cache(ncache);
                let g = measure(2, 40, || {
                    workload
                        .point_3
                        .iter()
                        .filter(|p| t.get(p).unwrap().is_some())
                        .count()
                });
                let f = measure(2, 16, || t.fork(&workload.diff).unwrap());
                let ns = t.node_cache().unwrap().stats();
                let bs = bcache.stats();
                (
                    g,
                    f,
                    format!("{:.1}%", ns.hit_rate() * 100.0),
                    format!("{:.1}%", bs.hit_rate() * 100.0),
                    format!("{}/{}", ns.evictions, bs.evictions),
                )
            } else {
                let t = StoreBackedTree::new(
                    root,
                    Arc::clone(&backing),
                    opts,
                    cfg,
                    RedactionMode::None,
                );
                let g = measure(1, 10, || {
                    workload
                        .point_3
                        .iter()
                        .filter(|p| t.get(p).unwrap().is_some())
                        .count()
                });
                let f = measure(1, 8, || t.fork(&workload.diff).unwrap());
                (g, f, "-".into(), "-".into(), "-".into())
            };
            let io = backing.counters();
            rows.push(vec![
                format!("{} XL — {mode_label}", shape.label()),
                fmt_time(g.ns_per_op),
                fmt_time(f.ns_per_op),
                io.gets.to_string(),
                nhit,
                bhit,
                evicts,
            ]);
        }
    }
    print_kv_table(
        &[
            "Workload / Mode",
            "point_get (3)",
            "fork (1)",
            "backing gets",
            "NodeCache",
            "BlockCache",
            "evicts (N/B)",
        ],
        &rows,
    );
}

fn bench_schemes() {
    println!("## 4. Wire `EncodingScheme` Sweep (Exact vs Canonical vs CosmosAdr027)\n");
    let (cfg, sha) = (provisional_chunk_config(), Sha256Alg::new());
    let mut rows = Vec::new();
    let cases: &[(BenchShape, &[&dyn EncodingScheme])] = &[
        (
            BenchShape::Deep,
            &[&ExactScheme, &CanonicalScheme, &CosmosAdr027Scheme],
        ),
        (BenchShape::Wide, &[&ExactScheme, &CanonicalScheme]),
    ];
    for &(shape, schemes) in cases {
        let proto_schema = buffa_descriptor(shape.message_name());
        let (pool, desc) = (proto_schema.pool(), proto_schema.descriptor());
        let (_, raw_wire, _) = build_fixture(shape, profile_for("XL"));
        let base_arc = from_wire(pool, desc, &raw_wire, RedactionMode::None).unwrap();
        let expected =
            root_from_wire_with(pool, desc, &raw_wire, &sha, &cfg, RedactionMode::None).unwrap();
        for &scheme in schemes {
            let canon = base_arc.to_wire_with_scheme(scheme, pool, desc).unwrap();
            assert_eq!(
                root_from_wire_with_scheme(
                    scheme,
                    pool,
                    desc,
                    &canon,
                    &[&sha],
                    &cfg,
                    RedactionMode::None
                )
                .unwrap()[0],
                expected
            );
            let dec = measure(2, 12, || {
                from_wire_with_scheme(scheme, pool, desc, &canon, RedactionMode::None).unwrap()
            });
            let enc = measure(2, 12, || {
                base_arc.to_wire_with_scheme(scheme, pool, desc).unwrap()
            });
            let root_m = measure(2, 12, || {
                root_from_wire_with_scheme(
                    scheme,
                    pool,
                    desc,
                    &canon,
                    &[&sha],
                    &cfg,
                    RedactionMode::None,
                )
                .unwrap()
            });
            rows.push(vec![
                format!("{} XL — {}", shape.label(), scheme.name()),
                fmt_bytes(canon.len() as f64),
                fmt_time(dec.ns_per_op),
                fmt_time(enc.ns_per_op),
                fmt_time(root_m.ns_per_op),
            ]);
        }
    }
    print_kv_table(
        &[
            "Workload / Scheme",
            "wire bytes",
            "from_wire",
            "to_wire",
            "root_from_wire",
        ],
        &rows,
    );
}

fn main() {
    println!("# ProtoArc Backend Configuration Sweep\n");
    bench_hash_algs_and_modes();
    bench_chunk_configs();
    bench_store_cache_modes();
    bench_schemes();
}
