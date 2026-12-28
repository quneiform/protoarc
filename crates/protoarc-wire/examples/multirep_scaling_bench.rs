// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::time::Instant;

use bytes::Bytes;
use protoarc_tree::{
    CrepId, MemProvider, RedactionMode, RepArena, RepId, SnapshotView, StorageProvider, SyncMode,
    TreeHash,
};
use protoarc_wire::json::{
    JsonDecodeOptions, from_json, from_json_multirep, from_json_value_multirep,
};

const BENCH_PROTO: &str = r#"
edition = "2023";
package bench.multirep;

message Item {
  string title = 1;
  int64 balance = 2;
}

message Container {
  string id = 1;
  repeated Item items = 2;
}
"#;

fn compile_bench_pool() -> buffa_descriptor::DescriptorPool {
    let tmp = std::env::temp_dir().join(format!("protoarc_multirep_bench_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).unwrap();
    let proto_path = tmp.join("bench.proto");
    let fds_path = tmp.join("bench.fds");
    std::fs::write(&proto_path, BENCH_PROTO).unwrap();

    let protoc = protoc_bin_vendored::protoc_bin_path().unwrap();
    let out = std::process::Command::new(protoc)
        .arg(format!("--proto_path={}", tmp.display()))
        .arg(format!("--descriptor_set_out={}", fds_path.display()))
        .arg("bench.proto")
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

fn build_siblings_json(n: usize) -> Bytes {
    let mut s = String::with_capacity(n * 44 + 32);
    s.push_str(r#"{"id":"bench","items":["#);
    for i in 0..n {
        if i > 0 {
            s.push(',');
        }
        use std::fmt::Write as _;
        let _ = write!(s, r#"{{"title":"item-{i}","balance":"{i}"}}"#);
    }
    s.push_str("]}");
    Bytes::from(s.into_bytes())
}

fn synthetic_hash(i: u64) -> TreeHash {
    let mut bytes = [0u8; 32];
    bytes[..8].copy_from_slice(&i.to_be_bytes());
    bytes[8..16].copy_from_slice(&(i.wrapping_mul(0x9E37_79B9_7F4A_7C15)).to_be_bytes());
    TreeHash::sha256(bytes)
}

fn main() {
    let pool = compile_bench_pool();
    let desc = pool.message_by_name("bench.multirep.Container").unwrap();

    println!("=== Benchmark 1: Sibling Construction Scaling (1K / 10K / 100K siblings) ===");
    println!(
        "{:<10} {:>12} {:>14} {:>14} {:>14}",
        "siblings", "from_json_ms", "multirep_ms", "jsonval_mr_ms", "us_per_sib"
    );
    for &n in &[1_000usize, 10_000, 100_000] {
        let raw = build_siblings_json(n);

        let t0 = Instant::now();
        let plain = from_json(&pool, desc, &raw, RedactionMode::None).unwrap();
        let plain_ms = t0.elapsed().as_secs_f64() * 1e3;
        std::hint::black_box(&plain);

        let t1 = Instant::now();
        let mr = from_json_multirep(
            &pool,
            desc,
            raw.clone(),
            RedactionMode::None,
            &JsonDecodeOptions::new(),
        )
        .unwrap();
        let mr_ms = t1.elapsed().as_secs_f64() * 1e3;
        assert_eq!(mr.count_resident_subtrees(&RepId::JsonRaw), n + 1);

        let t2 = Instant::now();
        let jv = from_json_value_multirep(raw, RedactionMode::None, None).unwrap();
        let jv_ms = t2.elapsed().as_secs_f64() * 1e3;
        std::hint::black_box(&jv);

        println!(
            "{:<10} {:>12.2} {:>14.2} {:>14.2} {:>14.3}",
            n,
            plain_ms,
            mr_ms,
            jv_ms,
            (mr_ms * 1e3) / (n as f64)
        );
    }

    println!();
    println!("=== Benchmark 2: Single-Edit Incremental Commit vs. Retained History Size ===");
    println!(
        "{:<12} {:>14} {:>14} {:>14} {:>14}",
        "retained", "commit_us", "mreps_staged", "blocks_written", "pinned_roots"
    );
    let arena = RepArena::new();
    let provider = MemProvider::new();
    let mut current = 0usize;
    for &target in &[1_000usize, 10_000, 50_000] {
        for i in current..target {
            let crep = CrepId::opaque_bytes(synthetic_hash(i as u64));
            let payload = Bytes::from(format!(r#"{{"record":{i},"payload":"rep-data-{i}"}}"#));
            arena.attach(crep, RepId::JsonRaw, payload);
        }
        current = target;
        // Bootstrap/catch-up commit for this history size.
        let _ = arena
            .commit_to_provider(&provider, "rep/bench", SyncMode::Buffered)
            .unwrap();

        // Measure 50 single-edit incremental commits and report median latency + exact block counts.
        let mut times_us = Vec::with_capacity(50);
        let mut last_receipt = None;
        for step in 0..50usize {
            let id = 10_000_000 + (target as u64) * 100 + step as u64;
            let crep = CrepId::opaque_bytes(synthetic_hash(id));
            let payload = Bytes::from(format!(r#"{{"edit":{id}}}"#));
            let t = Instant::now();
            arena.attach(crep, RepId::JsonRaw, payload);
            let receipt = arena
                .commit_to_provider(&provider, "rep/bench", SyncMode::Buffered)
                .unwrap();
            times_us.push(t.elapsed().as_secs_f64() * 1e6);
            last_receipt = Some(receipt);
        }
        times_us.sort_by(|a, b| a.total_cmp(b));
        let median_us = times_us[times_us.len() / 2];
        let r = last_receipt.unwrap();
        let snap = provider.snapshot().unwrap();
        let manifest = snap.get_manifest("rep/bench").unwrap().unwrap();
        println!(
            "{:<12} {:>14.1} {:>14} {:>14} {:>14}",
            target,
            median_us,
            r.mreps_staged,
            r.commit.blocks_written,
            manifest.pinned_roots.len()
        );
        assert_eq!(r.mreps_staged, 1);
        assert_eq!(manifest.pinned_roots.len(), 2);
    }

    println!();
    println!("=== Benchmark 3: Bulk Unlink (O(N log N)) & Zero-Alloc Dedup Intern ===");
    for &n in &[1_000usize, 10_000, 50_000] {
        let a = RepArena::new();
        let mut pairs = Vec::with_capacity(n);
        for i in 0..n {
            let crep = CrepId::opaque_bytes(synthetic_hash(i as u64));
            let payload = Bytes::from(format!("buf-{i}"));
            let mrep = a.attach(crep.clone(), RepId::JsonRaw, payload);
            pairs.push((crep, mrep));
        }
        let sample_buf = Bytes::from("buf-0");
        let t_dedup = Instant::now();
        for _ in 0..10_000 {
            let _ = std::hint::black_box(a.intern_mrep(RepId::JsonRaw, sample_buf.clone()));
        }
        let dedup_ns = t_dedup.elapsed().as_nanos() as f64 / 10_000.0;

        let t_unlink = Instant::now();
        for (c, m) in &pairs {
            assert!(a.unlink(c, m));
        }
        let unlink_ms = t_unlink.elapsed().as_secs_f64() * 1e3;
        println!(
            "n={:<6} unlink_ms={:>8.2} ({:>6.3} us/link)  dedup_intern_hit={:>6.1} ns/op",
            n,
            unlink_ms,
            (unlink_ms * 1e3) / (n as f64),
            dedup_ns
        );
    }
}
