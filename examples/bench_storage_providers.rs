// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Matched single-variable storage provider benchmark across all 5 ProtoArc 0.5 engines:
//! - `MemProvider` (in-memory baseline)
//! - `ProtectedSlabProvider` (immutable `0444` mmap slabs + `active.wal` + `PASG`)
//! - `RedbProvider` (shadow-paged COW B-tree)
//! - `SqliteProvider` (bundled WAL B-tree)
//! - `FjallProvider` (pure-Rust LSM-tree)
//!
//! Run:
//!   cargo run --release --features mmap-protected-slab --example bench_storage_providers

use std::fs;
use std::ops::Bound;
use std::path::Path;
use std::time::{Duration, Instant};

use bytes::Bytes;
use protoarc::provider::{
    DynBorrowedBlockReader, PublishedManifest, ReclaimOptions, StorageProvider, SyncMode,
    VerifyMode, WriteTransaction,
};
use protoarc::{
    DecodeOptions, MemProvider, MortonBox, OrderedDelta, OrderedKey, OrderedMapView,
    OrderedProtoMap, ProtectedSlabProvider, Sha256Alg, SnapshotOrderedView, SpatialIndexView,
    dehydrate_into_tx,
};
use protoarc_store_fjall::FjallProvider;
use protoarc_store_redb::RedbProvider;
use protoarc_store_sqlite::SqliteProvider;
use protoarc_tree::conformance::build_sample_arc;

fn dir_bytes(dir: &Path) -> u64 {
    let mut total = 0u64;
    if let Ok(entries) = fs::read_dir(dir) {
        for e in entries.flatten() {
            let p = e.path();
            if p.is_dir() {
                total += dir_bytes(&p);
            } else if let Ok(meta) = p.metadata() {
                total += meta.len();
            }
        }
    }
    total
}

fn percentile(sorted: &[Duration], pct: f64) -> Duration {
    if sorted.is_empty() {
        return Duration::ZERO;
    }
    let idx = ((sorted.len() as f64 - 1.0) * pct).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

struct BenchRow {
    name: &'static str,
    synced_p50_us: f64,
    synced_p95_us: f64,
    batched_avg_us: f64,
    read_avg_ns: f64,
    range1d_us: f64,
    morton2d_us: f64,
    native_idx: bool,
    gc_us: f64,
    reclaimed: usize,
    disk_kib: f64,
}

fn bench_provider<P: StorageProvider>(
    name: &'static str,
    provider: &P,
    disk_dir: Option<&Path>,
) -> BenchRow {
    let alg = Sha256Alg::default();
    let opts = DecodeOptions::default();

    // -----------------------------------------------------------------------
    // 1. Synced single-cut commits (40 commits, 4 KiB payload each)
    // -----------------------------------------------------------------------
    let mut synced_times = Vec::with_capacity(40);
    let mut all_roots = Vec::with_capacity(40);
    for gen_i in 1u64..=40 {
        let arc = build_sample_arc(gen_i, 4_096);
        let t0 = Instant::now();
        let snap = provider.snapshot().unwrap();
        let mut tx = provider.begin_write().unwrap();
        let root = dehydrate_into_tx(&arc, &alg, &snap, &mut tx).unwrap();
        drop(snap);
        tx.publish_manifest(
            "bench/head",
            &PublishedManifest::new(gen_i, "b/1", vec![root], b"synced".as_slice()),
        )
        .unwrap();
        tx.commit(SyncMode::Synced).unwrap();
        synced_times.push(t0.elapsed());
        all_roots.push(root);
    }
    synced_times.sort_unstable();
    let synced_p50_us = percentile(&synced_times, 0.50).as_secs_f64() * 1e6;
    let synced_p95_us = percentile(&synced_times, 0.95).as_secs_f64() * 1e6;

    // -----------------------------------------------------------------------
    // 2. Batched group commits (200 cuts, syncing every 20th = 10 fsyncs)
    // -----------------------------------------------------------------------
    let t_batch = Instant::now();
    for i in 1u64..=200 {
        let gen_i = 40 + i;
        let arc = build_sample_arc(gen_i, 4_096);
        let snap = provider.snapshot().unwrap();
        let mut tx = provider.begin_write().unwrap();
        let root = dehydrate_into_tx(&arc, &alg, &snap, &mut tx).unwrap();
        drop(snap);
        tx.publish_manifest(
            "bench/head",
            &PublishedManifest::new(gen_i, "b/1", vec![root], b"batched".as_slice()),
        )
        .unwrap();
        let sync = if i % 20 == 0 {
            SyncMode::Synced
        } else {
            SyncMode::Buffered
        };
        tx.commit(sync).unwrap();
        all_roots.push(root);
    }
    let batched_avg_us = (t_batch.elapsed().as_secs_f64() * 1e6) / 200.0;

    // -----------------------------------------------------------------------
    // 3. Zero-copy borrowed point reads (2,000 reads across live + historical roots)
    // -----------------------------------------------------------------------
    let snap = provider.snapshot().unwrap();
    let latest_root = *all_roots.last().unwrap();
    let mut checksum = 0usize;
    let t_read = Instant::now();
    for _ in 0..2_000 {
        snap.get_with(&latest_root, &mut |bytes| {
            checksum = checksum.wrapping_add(bytes.len());
        })
        .unwrap();
    }
    let read_avg_ns = (t_read.elapsed().as_secs_f64() * 1e9) / 2_000.0;
    assert!(checksum > 0);
    drop(snap);

    // -----------------------------------------------------------------------
    // 4. Ordered 1D range scan (500 temporal observations) & 2D Morton box (64x64 grid = 4,096)
    // -----------------------------------------------------------------------
    let mut delta_1d = OrderedDelta::new();
    for ts in 0u64..500 {
        let k = OrderedKey::from_pair_u64(1_700_000_000 + ts * 10, ts);
        delta_1d.insert(k.into_bytes(), Bytes::from(format!("obs:{ts}")));
    }
    let mut delta_morton = OrderedDelta::new();
    for t in 0u64..64 {
        for p in 0u64..64 {
            let k = OrderedKey::from_morton([t, p]);
            delta_morton.insert(k.into_bytes(), Bytes::from(format!("m:{t}:{p}")));
        }
    }

    let (root_1d, root_morton) = {
        let snap0 = provider.snapshot().unwrap();
        let mut tx = provider.begin_write().unwrap();
        let (_, r1d) = delta_1d
            .commit_into_tx(&OrderedProtoMap::new(), "bench.1d", &alg, &snap0, &mut tx)
            .unwrap();
        let (_, rm) = delta_morton
            .commit_into_tx(
                &OrderedProtoMap::new(),
                "bench.morton",
                &alg,
                &snap0,
                &mut tx,
            )
            .unwrap();
        tx.publish_manifest(
            "bench/indexes",
            &PublishedManifest::new(1, "idx/1", vec![r1d, rm], b"".as_slice()),
        )
        .unwrap();
        tx.commit(SyncMode::Synced).unwrap();
        (r1d, rm)
    };

    let snap_idx = provider.snapshot().unwrap();
    let view_1d = SnapshotOrderedView::open(&snap_idx, "bench.1d", root_1d, &alg, opts).unwrap();
    let view_morton =
        SnapshotOrderedView::open(&snap_idx, "bench.morton", root_morton, &alg, opts).unwrap();
    let native_idx = view_1d.is_native();

    let lo_1d = OrderedKey::from_pair_u64(1_700_001_000, 0);
    let hi_1d = OrderedKey::from_pair_u64(1_700_002_000, u64::MAX);
    let t_1d = Instant::now();
    for _ in 0..50 {
        let rows = view_1d
            .range(
                Bound::Included(lo_1d.as_bytes()),
                Bound::Included(hi_1d.as_bytes()),
            )
            .unwrap();
        assert_eq!(rows.len(), 101);
    }
    let range1d_us = (t_1d.elapsed().as_secs_f64() * 1e6) / 50.0;

    let qbox = MortonBox::new([16, 20], [31, 35]).unwrap();
    let t_morton = Instant::now();
    for _ in 0..50 {
        let res = view_morton.query_box(&qbox, 16).unwrap();
        assert_eq!(res.entries.len(), 256);
    }
    let morton2d_us = (t_morton.elapsed().as_secs_f64() * 1e6) / 50.0;
    drop(snap_idx);

    // -----------------------------------------------------------------------
    // 5. Closed-index GC (`reclaim_unreachable` over 239 superseded cuts)
    // -----------------------------------------------------------------------
    let t_gc = Instant::now();
    let gc_report = provider
        .reclaim_unreachable(ReclaimOptions::default())
        .unwrap();
    let gc_us = t_gc.elapsed().as_secs_f64() * 1e6;

    let disk_kib = disk_dir.map_or(0.0, |d| dir_bytes(d) as f64 / 1024.0);

    BenchRow {
        name,
        synced_p50_us,
        synced_p95_us,
        batched_avg_us,
        read_avg_ns,
        range1d_us,
        morton2d_us,
        native_idx,
        gc_us,
        reclaimed: gc_report.blocks_reclaimed,
        disk_kib,
    }
}

fn main() {
    let base = std::env::temp_dir().join(format!("protoarc-05-bench-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(&base).unwrap();

    let mut rows = Vec::new();

    let mem = MemProvider::new();
    rows.push(bench_provider("MemProvider", &mem, None));

    let d_sealed = base.join("sealed");
    let sealed = ProtectedSlabProvider::open(&d_sealed).unwrap();
    rows.push(bench_provider(
        "ProtectedSlabProvider",
        &sealed,
        Some(&d_sealed),
    ));
    drop(sealed);

    let d_redb = base.join("redb");
    let redb = RedbProvider::open_with(&d_redb, VerifyMode::TrustedMetadata).unwrap();
    rows.push(bench_provider("RedbProvider", &redb, Some(&d_redb)));
    drop(redb);

    let d_sqlite = base.join("sqlite");
    let sqlite = SqliteProvider::open_with(&d_sqlite, VerifyMode::TrustedMetadata).unwrap();
    rows.push(bench_provider("SqliteProvider", &sqlite, Some(&d_sqlite)));
    drop(sqlite);

    let d_fjall = base.join("fjall");
    let fjall = FjallProvider::open_with(&d_fjall, VerifyMode::TrustedMetadata).unwrap();
    rows.push(bench_provider("FjallProvider", &fjall, Some(&d_fjall)));
    drop(fjall);

    println!(
        "{:<15} {:>10} {:>10} {:>11} {:>10} {:>10} {:>11} {:>7} {:>9} {:>9} {:>10}",
        "Provider",
        "Sync p50",
        "Sync p95",
        "Batch/20",
        "Read/op",
        "1D Range",
        "2D Morton",
        "Native?",
        "GC time",
        "Reclaimed",
        "Disk KiB"
    );
    println!("{}", "-".repeat(122));
    for r in &rows {
        println!(
            "{:<15} {:>8.1}µs {:>8.1}µs {:>9.1}µs {:>8.0}ns {:>8.1}µs {:>9.1}µs {:>7} {:>7.1}µs {:>9} {:>9.1}",
            r.name,
            r.synced_p50_us,
            r.synced_p95_us,
            r.batched_avg_us,
            r.read_avg_ns,
            r.range1d_us,
            r.morton2d_us,
            if r.native_idx { "yes" } else { "cold" },
            r.gc_us,
            r.reclaimed,
            r.disk_kib
        );
    }

    let _ = fs::remove_dir_all(&base);
}
