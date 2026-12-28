// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::sync::Arc;
use std::time::Instant;

use bytes::Bytes;
use protoarc_tree::{
    CrepId, EditOp, FieldDiff, FieldEdit, FieldPath, FieldValue, JsonRepParams, MapKey,
    MemProvider, PathStep, RedactionMode, RepArena, RepId, Scalar, SyncMode,
};
use protoarc_wire::json::{
    JsonDecodeOptions, JsonEncodeOptions, JsonReuseMode, from_json, from_json_multirep,
    schema_fingerprint, to_json, to_json_multirep, to_json_with_options,
};
use protoarc_wire::{CanonicalScheme, EncodingScheme};

const BENCH_PROTO: &str = r#"
edition = "2023";
package bench.editcost;

message Record {
  string id = 1;
  string title = 2;
  int64 balance = 3;
  string note = 4;
}

message Workspace {
  string name = 1;
  uint64 rev = 2;
  map<string, Record> by_id = 3;
  repeated Record items = 4;
}
"#;

fn compile_pool() -> buffa_descriptor::DescriptorPool {
    let tmp = std::env::temp_dir().join(format!("protoarc_editcost_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).unwrap();
    let proto_path = tmp.join("editcost.proto");
    let fds_path = tmp.join("editcost.fds");
    std::fs::write(&proto_path, BENCH_PROTO).unwrap();

    let protoc = protoc_bin_vendored::protoc_bin_path().unwrap();
    let out = std::process::Command::new(protoc)
        .arg(format!("--proto_path={}", tmp.display()))
        .arg(format!("--descriptor_set_out={}", fds_path.display()))
        .arg("editcost.proto")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "protoc failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let fds = std::fs::read(&fds_path).unwrap();
    let _ = std::fs::remove_dir_all(&tmp);
    buffa_descriptor::DescriptorPool::decode(&fds).unwrap()
}

fn build_map_json(n: usize, note_len: usize) -> Bytes {
    let pad: String = "x".repeat(note_len);
    let mut s = String::with_capacity(n * (note_len + 72) + 64);
    s.push_str(r#"{"name":"ws","rev":"1","byId":{"#);
    for i in 0..n {
        if i > 0 {
            s.push(',');
        }
        use std::fmt::Write as _;
        let _ = write!(
            s,
            r#""r{i:05}":{{"id":"r{i:05}","title":"Item {i}","balance":"{bal}","note":"{pad}"}}"#,
            bal = (i as i64) * 100
        );
    }
    s.push_str("}}");
    Bytes::from(s.into_bytes())
}

fn median_us(iters: usize, mut f: impl FnMut(usize)) -> f64 {
    // Warmup
    for i in 0..3.min(iters) {
        f(i);
    }
    let mut samples = Vec::with_capacity(iters);
    for i in 0..iters {
        let t = Instant::now();
        f(i + 100);
        samples.push(t.elapsed().as_secs_f64() * 1e6);
    }
    samples.sort_by(|a, b| a.total_cmp(b));
    samples[samples.len() / 2]
}

fn main() {
    let pool = compile_pool();
    let ws_desc = pool.message_by_name("bench.editcost.Workspace").unwrap();
    let rec_desc = pool.message_by_name("bench.editcost.Record").unwrap();
    let ws_fp = schema_fingerprint(&pool, ws_desc);
    let rec_fp = schema_fingerprint(&pool, rec_desc);

    let opts_camel = JsonEncodeOptions::new()
        .use_proto_names(false)
        .emit_int64_as_strings(true)
        .reuse_mode(JsonReuseMode::CanonicalOnly)
        .cache_canonical_in_arena(true);
    let opts_snake = JsonEncodeOptions::new()
        .use_proto_names(true)
        .emit_int64_as_strings(false)
        .reuse_mode(JsonReuseMode::CanonicalOnly)
        .cache_canonical_in_arena(true);
    let opts_raw_splice = JsonEncodeOptions::new()
        .reuse_mode(JsonReuseMode::CanonicalOrRaw)
        .cache_canonical_in_arena(false);

    for &(note_len, label) in &[
        (64usize, "Small records (~130 B/record)"),
        (2048usize, "Medium records (~2.1 KiB/record)"),
    ] {
        println!("\n======================================================================");
        println!("WORKLOAD: {label} — 1 field edit inside map<string, Record>");
        println!("======================================================================");

        // Table A: Pure edit + 1-repr emission (Plain vs MultiRep)
        println!(
            "\n{:<7} {:>10} {:>11} {:>13} {:>14} {:>14} {:>12} {:>10}",
            "N",
            "plain_fork",
            "mr_fork",
            "plain+1json",
            "mr+raw_splice",
            "mr+canon_hit",
            "plain+1wire",
            "splice_x"
        );
        println!("(all timings are median µs/op; splice_x = plain+1json / mr+raw_splice)");

        for &n in &[16usize, 128, 1_024, 4_096] {
            let iters = if n >= 4_096 {
                15
            } else if n >= 1_024 {
                25
            } else {
                80
            };
            let raw = build_map_json(n, note_len);
            let plain_arc = from_json(&pool, ws_desc, &raw, RedactionMode::None).unwrap();

            // MultiRep without arena (pure shadow-tree raw slice splicing)
            let mr_no_arena = from_json_multirep(
                &pool,
                ws_desc,
                raw.clone(),
                RedactionMode::None,
                &JsonDecodeOptions::new(),
            )
            .unwrap();

            // MultiRep with warm RepArena (pre-warmed camelCase + snake_case CanonicalOnly caches!)
            let arena = Arc::new(RepArena::new());
            let mr_warm = from_json_multirep(
                &pool,
                ws_desc,
                raw.clone(),
                RedactionMode::None,
                &JsonDecodeOptions::new().with_arena(Arc::clone(&arena)),
            )
            .unwrap();
            let _ = to_json_multirep(&pool, ws_desc, &mr_warm, &opts_camel).unwrap();
            let _ = to_json_multirep(&pool, ws_desc, &mr_warm, &opts_snake).unwrap();

            let target_key = MapKey::String(format!("r{:05}", n / 2));
            let make_diff = |step: usize| {
                FieldDiff::new(vec![FieldEdit {
                    path: FieldPath::new(vec![
                        PathStep::key(3, target_key.clone()),
                        PathStep::field(3),
                    ]),
                    op: EditOp::Set(FieldValue::Scalar(Scalar::Int64(900_000 + step as i64))),
                }])
            };

            let t_plain_fork = median_us(iters, |s| {
                let d = make_diff(s);
                std::hint::black_box(plain_arc.fork(&d).unwrap());
            });

            let t_mr_fork = median_us(iters, |s| {
                let d = make_diff(s);
                std::hint::black_box(mr_no_arena.fork_multirep(&d).unwrap());
            });

            let t_plain_1json = median_us(iters, |s| {
                let d = make_diff(s);
                let f = plain_arc.fork(&d).unwrap();
                std::hint::black_box(to_json(&pool, ws_desc, f.root()).unwrap());
            });

            let t_mr_raw_splice = median_us(iters, |s| {
                let d = make_diff(s);
                let f = mr_no_arena.fork_multirep(&d).unwrap();
                let (b, st) = to_json_multirep(&pool, ws_desc, &f, &opts_raw_splice).unwrap();
                debug_assert_eq!(st.subtrees_reused, n - 1);
                std::hint::black_box(b);
            });

            let t_mr_canon_hit = median_us(iters, |s| {
                let d = make_diff(s);
                let f = mr_warm.fork_multirep(&d).unwrap();
                let (b, st) = to_json_multirep(
                    &pool,
                    ws_desc,
                    &f,
                    &JsonEncodeOptions::new()
                        .reuse_mode(JsonReuseMode::CanonicalOnly)
                        .cache_canonical_in_arena(false),
                )
                .unwrap();
                debug_assert_eq!(st.subtrees_reused, n - 1);
                std::hint::black_box(b);
            });

            let t_plain_1wire = median_us(iters, |s| {
                let d = make_diff(s);
                let f = plain_arc.fork(&d).unwrap();
                std::hint::black_box(
                    CanonicalScheme
                        .encode_node(&pool, ws_desc, f.root())
                        .unwrap(),
                );
            });

            println!(
                "{:<7} {:>10.1} {:>11.1} {:>13.1} {:>14.1} {:>14.1} {:>12.1} {:>9.2}x",
                n,
                t_plain_fork,
                t_mr_fork,
                t_plain_1json,
                t_mr_raw_splice,
                t_mr_canon_hit,
                t_plain_1wire,
                t_plain_1json / t_mr_raw_splice,
            );
        }

        // Table B: Marginal cost per additional representation (K = 0, 1, 2, 3 reprs) at N = 1,024!
        let n = 1_024usize;
        let iters = 25usize;
        let raw = build_map_json(n, note_len);
        let plain_arc = from_json(&pool, ws_desc, &raw, RedactionMode::None).unwrap();
        let arena = Arc::new(RepArena::new());
        let mr_warm = from_json_multirep(
            &pool,
            ws_desc,
            raw.clone(),
            RedactionMode::None,
            &JsonDecodeOptions::new().with_arena(Arc::clone(&arena)),
        )
        .unwrap();
        let _ = to_json_multirep(&pool, ws_desc, &mr_warm, &opts_camel).unwrap();
        let _ = to_json_multirep(&pool, ws_desc, &mr_warm, &opts_snake).unwrap();
        let provider = MemProvider::new();
        let _ = arena
            .commit_to_provider(&provider, "rep/editcost", SyncMode::Buffered)
            .unwrap();

        let target_key = MapKey::String(format!("r{:05}", n / 2));
        let make_diff = |step: usize| {
            FieldDiff::new(vec![FieldEdit {
                path: FieldPath::new(vec![
                    PathStep::key(3, target_key.clone()),
                    PathStep::field(3),
                ]),
                op: EditOp::Set(FieldValue::Scalar(Scalar::Int64(500_000 + step as i64))),
            }])
        };

        let opts_camel_nocache = JsonEncodeOptions::new()
            .use_proto_names(false)
            .emit_int64_as_strings(true)
            .reuse_mode(JsonReuseMode::CanonicalOnly)
            .cache_canonical_in_arena(false);
        let opts_snake_nocache = JsonEncodeOptions::new()
            .use_proto_names(true)
            .emit_int64_as_strings(false)
            .reuse_mode(JsonReuseMode::CanonicalOnly)
            .cache_canonical_in_arena(false);

        let p0 = median_us(iters, |s| {
            std::hint::black_box(plain_arc.fork(&make_diff(s)).unwrap());
        });
        let p1 = median_us(iters, |s| {
            let f = plain_arc.fork(&make_diff(s)).unwrap();
            std::hint::black_box(
                to_json_with_options(&pool, ws_desc, f.root(), &opts_camel_nocache).unwrap(),
            );
        });
        let p2 = median_us(iters, |s| {
            let f = plain_arc.fork(&make_diff(s)).unwrap();
            std::hint::black_box(
                to_json_with_options(&pool, ws_desc, f.root(), &opts_camel_nocache).unwrap(),
            );
            std::hint::black_box(
                to_json_with_options(&pool, ws_desc, f.root(), &opts_snake_nocache).unwrap(),
            );
        });
        let p3 = median_us(iters, |s| {
            let f = plain_arc.fork(&make_diff(s)).unwrap();
            std::hint::black_box(
                to_json_with_options(&pool, ws_desc, f.root(), &opts_camel_nocache).unwrap(),
            );
            std::hint::black_box(
                to_json_with_options(&pool, ws_desc, f.root(), &opts_snake_nocache).unwrap(),
            );
            std::hint::black_box(
                CanonicalScheme
                    .encode_node(&pool, ws_desc, f.root())
                    .unwrap(),
            );
        });

        let m0 = median_us(iters, |s| {
            std::hint::black_box(mr_warm.fork_multirep(&make_diff(s)).unwrap());
        });
        let m1_raw = median_us(iters, |s| {
            let f = mr_warm.fork_multirep(&make_diff(s)).unwrap();
            std::hint::black_box(to_json_multirep(&pool, ws_desc, &f, &opts_raw_splice).unwrap());
        });
        let m1_canon = median_us(iters, |s| {
            let f = mr_warm.fork_multirep(&make_diff(s)).unwrap();
            std::hint::black_box(
                to_json_multirep(&pool, ws_desc, &f, &opts_camel_nocache).unwrap(),
            );
        });
        let m2_canon = median_us(iters, |s| {
            let f = mr_warm.fork_multirep(&make_diff(s)).unwrap();
            std::hint::black_box(
                to_json_multirep(&pool, ws_desc, &f, &opts_camel_nocache).unwrap(),
            );
            std::hint::black_box(
                to_json_multirep(&pool, ws_desc, &f, &opts_snake_nocache).unwrap(),
            );
        });
        let m3_mixed = median_us(iters, |s| {
            let f = mr_warm.fork_multirep(&make_diff(s)).unwrap();
            std::hint::black_box(
                to_json_multirep(&pool, ws_desc, &f, &opts_camel_nocache).unwrap(),
            );
            std::hint::black_box(
                to_json_multirep(&pool, ws_desc, &f, &opts_snake_nocache).unwrap(),
            );
            std::hint::black_box(
                CanonicalScheme
                    .encode_node(&pool, ws_desc, f.as_arc().root())
                    .unwrap(),
            );
        });
        // Subtree-granular arena update (only re-encode & index the 1 mutated Record into RepArena + commit!)
        let m_subtree_1rep_commit = median_us(iters, |s| {
            let d = make_diff(s);
            let f = mr_warm.fork_multirep(&d).unwrap();
            let rec_node = match f.as_arc().root().fields().get(&3).unwrap() {
                FieldValue::Map(m) => match m.get(&target_key).unwrap() {
                    FieldValue::Message(protoarc_tree::NodeRef::Hot(n)) => n,
                    _ => unreachable!(),
                },
                _ => unreachable!(),
            };
            let j1 = Bytes::from(
                to_json_with_options(&pool, rec_desc, rec_node, &opts_camel_nocache).unwrap(),
            );
            let h = rec_node.try_tree_hash().unwrap();
            arena.attach(
                CrepId::proto_message_with_schema("bench.editcost.Record", rec_fp, h),
                RepId::ProtoJson(JsonRepParams::default()),
                j1,
            );
            let _ = arena
                .commit_to_provider(&provider, "rep/editcost", SyncMode::Buffered)
                .unwrap();
            let _ = ws_fp;
        });

        println!("\nMarginal cost per representation at N = {n} ({label}):");
        println!(
            "{:<38} {:>12} {:>12} {:>10}",
            "Operation", "Plain (µs)", "MultiRep (µs)", "Speedup"
        );
        println!(
            "{:<38} {:>12.1} {:>12.1} {:>9.2}x",
            "0 reprs (COW fork only)",
            p0,
            m0,
            p0 / m0
        );
        println!(
            "{:<38} {:>12.1} {:>12.1} {:>9.2}x",
            "1 repr (ProtoJSON camel, raw splice)",
            p1,
            m1_raw,
            p1 / m1_raw
        );
        println!(
            "{:<38} {:>12.1} {:>12.1} {:>9.2}x",
            "1 repr (ProtoJSON camel, canon arena)",
            p1,
            m1_canon,
            p1 / m1_canon
        );
        println!(
            "{:<38} {:>12.1} {:>12.1} {:>9.2}x",
            "2 reprs (camel + snake ProtoJSON)",
            p2,
            m2_canon,
            p2 / m2_canon
        );
        println!(
            "{:<38} {:>12.1} {:>12.1} {:>9.2}x",
            "3 reprs (2 JSON + 1 ProtoWire)",
            p3,
            m3_mixed,
            p3 / m3_mixed
        );
        println!(
            "{:<38} {:>12} {:>12.1} {:>10}",
            "1-record update + RepArena commit", "-", m_subtree_1rep_commit, "-"
        );
        println!(
            "Marginal delta per JSON repr: Plain = +{:.1} µs/repr | MultiRep(canon) = +{:.1} µs/repr ({:.2}x lower marginal cost)",
            p2 - p1,
            m2_canon - m1_canon,
            (p2 - p1) / (m2_canon - m1_canon)
        );
    }
}
