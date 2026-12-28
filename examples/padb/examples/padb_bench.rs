// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! ProtoArc 0.9.2 + PaDB Comprehensive Benchmark Suite:
//!
//! 1. **Track 1 — Cold-Spine 0.9.2 (`commit_cold_into_tx` / `ColdOrderedPatch` / `OrderedBucketCache`)
//!    vs. Hot 0.9.1 (`commit_into_tx`):**
//!    Measures single-key ordered index update latency and PA3B I/O across N = 256, 1,024, 4,096,
//!    and 16,384 keys on MemProvider, RedbProvider, SqliteProvider, and FjallProvider — plus
//!    `FunctorDemand` (`OrderedIndexCatalog`) disjoint-write short-circuiting.
//! 2. **Track 2 — PaDB vs. Matched In-Process Comparators (Bare BTreeMap, SQLite `:memory:`,
//!    SQLite WAL on disk, and Native Redb/Fjall Accelerated `SnapshotOrderedView`):**
//!    Exact same 1,024-record 32x32 spatial geo-ledger across 3 hard disclosure planes (`public`,
//!    `eu_residency`, `enclave_notes`): single-split writes, 3-plane 2PC + domain AEAD writes, point
//!    reads, localized 2D bounding-box queries across 1 vs. 4 dynamic Morton splits, bounded-stale
//!    follower reads, and 0-RPC speculative COW forks.
//! 3. **Track 3 — Split-Invariant Folding & Cryptographic Proofs (verifiable capabilities):**
//!    `fold_cold_roots` across 1, 2, 4, and 8 dynamic splits (SHA-256, BLAKE3, Keccak-256),
//!    offline `MortonBoxProof<2>` + `verify_morton_box_proof`, entity `ProofEnvelope` +
//!    `protoarc-rule` verification, and independent domain crypto-shredding.
//!
//! Run:
//!   cargo run --release -p protoarc-padb-example --example padb_bench

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use bytes::Bytes;
use protoarc::prelude::*;
use protoarc::{
    MortonBox, OrderedDelta, OrderedIndexCatalog, OrderedIndexSpec, OrderedKey, OrderedProtoMap,
    SpatialIndexView, encode_proof_envelope, verify_morton_box_proof,
};
use protoarc_padb_example::{
    AuthContext, ClusterConfig, EnclaveNotesInput, GeoRecordInput, PLANE_ENCLAVE_NOTES,
    PLANE_PUBLIC, PaDb, PlacementDomain, ResidentIdentityInput, RootScope, geo_fields,
};
use protoarc_store_fjall::FjallProvider;
use protoarc_store_redb::RedbProvider;
use protoarc_store_sqlite::SqliteProvider;
use rusqlite::{Connection, params};

fn percentile(sorted: &[Duration], pct: f64) -> Duration {
    if sorted.is_empty() {
        return Duration::ZERO;
    }
    let idx = ((sorted.len() as f64 - 1.0) * pct).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

fn us(d: Duration) -> f64 {
    d.as_secs_f64() * 1e6
}

fn ns(d: Duration) -> f64 {
    d.as_secs_f64() * 1e9
}

struct TempDir(PathBuf);
impl TempDir {
    fn new(label: &str) -> Self {
        let p = std::env::temp_dir().join(format!(
            "protoarc-092-padb-bench-{label}-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).expect("mkdir");
        Self(p)
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn make_record(id: u64, x: u64, y: u64, multi_plane: bool) -> GeoRecordInput {
    GeoRecordInput {
        tenant_id: 1,
        record_id: id,
        coord_x: x,
        coord_y: y,
        cohort_flags: 0x07,
        category: format!("tile-{x}-{y}"),
        eu_identity: multi_plane.then(|| ResidentIdentityInput {
            legal_name: format!("Resident {id}"),
            national_id: format!("EU-{id:06}"),
            region_code: "DE".into(),
        }),
        enclave_notes: multi_plane.then(|| EnclaveNotesInput {
            clinical_summary: format!("confidential-enclave-note-{id}"),
            attachment: vec![(id & 0xFF) as u8; 64],
        }),
    }
}

fn bench_track1_cold_vs_hot_ordered() {
    println!(
        "=== Track 1: 0.9.2 Cold-Spine `commit_cold_into_tx` vs. 0.9.1 Hot `commit_into_tx` ==="
    );
    println!(
        "{:<10} {:>12} {:>12} {:>10} {:>10} {:>10} {:>10}",
        "Entries N", "Hot p50", "Cold p50", "Cold/Hot", "PA3B Rd", "PA3B Wr", "Reused"
    );
    println!("{}", "-".repeat(80));

    let alg = Sha256Alg::new();
    let profile = IndexingProfile::reactive_indexed().with_verify_mode(VerifyMode::OnRead);
    let opts = profile.decode_options(MapScheme::Inline);

    for &n in &[256u64, 1_024, 4_096, 16_384] {
        let side = (n as f64).sqrt().round() as u64;
        let mut init = OrderedDelta::new();
        for i in 0..n {
            let x = (i / side) * 4;
            let y = (i % side) * 4;
            let k = OrderedKey::from_morton_with_tie([x, y], i + 1);
            init.insert(k.into_bytes(), Bytes::from(format!("ptr:{i:08}")));
        }

        // Seed hot baseline provider (0.9.1)
        let prov_hot = MemProvider::new();
        let mut hot_map = {
            let s = prov_hot.snapshot().unwrap();
            let mut tx = prov_hot.begin_write().unwrap();
            let (m, r) = init
                .commit_into_tx(&OrderedProtoMap::new(), "idx", &alg, &s, &mut tx)
                .unwrap();
            tx.publish_manifest(
                "idx",
                &PublishedManifest::new(1, "h/1", vec![r], Bytes::new()),
            )
            .unwrap();
            drop(s);
            tx.commit(SyncMode::Synced).unwrap();
            m
        };

        // Seed cold-spine provider (0.9.2)
        let prov_cold = MemProvider::new();
        let mut cold_root = {
            let s = prov_cold.snapshot().unwrap();
            let mut tx = prov_cold.begin_write().unwrap();
            let (r, _) = init
                .commit_cold_into_tx(None, "idx", &alg, &s, &mut tx, &opts)
                .unwrap();
            tx.publish_manifest(
                "idx",
                &PublishedManifest::new(1, "c/1", vec![r], Bytes::new()),
            )
            .unwrap();
            drop(s);
            tx.commit(SyncMode::Synced).unwrap();
            r
        };

        // Measure 50 single-key updates (insert + overwrite mix)
        let iters = 50u64;
        let mut hot_times = Vec::with_capacity(iters as usize);
        let mut cold_times = Vec::with_capacity(iters as usize);
        let mut total_rd = 0usize;
        let mut total_wr = 0usize;
        let mut total_reused = 0usize;

        for step in 0..iters {
            let mut d = OrderedDelta::new();
            let k = OrderedKey::from_morton_with_tie([step * 5, step * 3], 1_000_000 + step);
            d.insert(k.into_bytes(), Bytes::from(format!("upd:{step:08}")));

            let t0 = Instant::now();
            {
                let s = prov_hot.snapshot().unwrap();
                let mut tx = prov_hot.begin_write().unwrap();
                let (m, r) = d
                    .commit_into_tx(&hot_map, "idx", &alg, &s, &mut tx)
                    .unwrap();
                tx.publish_manifest(
                    "idx",
                    &PublishedManifest::new(2 + step, "h/1", vec![r], Bytes::new()),
                )
                .unwrap();
                drop(s);
                tx.commit(SyncMode::Synced).unwrap();
                hot_map = m;
            }
            hot_times.push(t0.elapsed());

            let t1 = Instant::now();
            {
                let s = prov_cold.snapshot().unwrap();
                let mut tx = prov_cold.begin_write().unwrap();
                let (r, st) = d
                    .commit_cold_into_tx(Some(cold_root), "idx", &alg, &s, &mut tx, &opts)
                    .unwrap();
                tx.publish_manifest(
                    "idx",
                    &PublishedManifest::new(2 + step, "c/1", vec![r], Bytes::new()),
                )
                .unwrap();
                drop(s);
                tx.commit(SyncMode::Synced).unwrap();
                cold_root = r;
                total_rd += st.blocks_read;
                total_wr += st.blocks_written;
                total_reused += st.cold_subtrees_reused;
            }
            cold_times.push(t1.elapsed());
        }

        assert_eq!(cold_root, hot_map.root_hash(&alg).unwrap());
        hot_times.sort_unstable();
        cold_times.sort_unstable();
        let h50 = us(percentile(&hot_times, 0.50));
        let c50 = us(percentile(&cold_times, 0.50));
        println!(
            "{:<10} {:>10.1}µs {:>10.1}µs {:>9.2}x {:>10.1} {:>10.1} {:>10.1}",
            n,
            h50,
            c50,
            c50 / h50.max(0.01),
            total_rd as f64 / iters as f64,
            total_wr as f64 / iters as f64,
            total_reused as f64 / iters as f64
        );
    }

    // Measure FunctorDemand disjoint-write short-circuiting cost (editing unindexed field 6)
    let prov = MemProvider::new();
    let mut cat = OrderedIndexCatalog::new();
    let coord_mask = RegionMask::from_path(&FieldPath::fields(&[geo_fields::COORD_X])).union(
        &RegionMask::from_path(&FieldPath::fields(&[geo_fields::COORD_Y])),
    );
    let unindexed_mask = RegionMask::from_path(&FieldPath::fields(&[geo_fields::CATEGORY]));
    let (idx_id, _) = cat.register(OrderedIndexSpec::new(
        "public/morton_2d",
        coord_mask,
        AlgorithmId::SHA256,
    ));
    let mut dummy = OrderedDelta::new();
    dummy.insert(b"k".to_vec(), Bytes::from_static(b"v"));
    let snap = prov.snapshot().unwrap();
    let mut tx = prov.begin_write().unwrap();
    let t_skip = Instant::now();
    for _ in 0..10_000 {
        let skipped = cat
            .stage_delta_into_tx(idx_id, &unindexed_mask, &dummy, &alg, &snap, &mut tx, &opts)
            .unwrap();
        assert!(skipped.is_none());
    }
    let skip_ns = ns(t_skip.elapsed()) / 10_000.0;
    println!(
        "FunctorDemand disjoint-write skip (non-indexed field): {skip_ns:.0} ns/op (0 PA3B reads, 0 PA3B writes)\n"
    );

    // Embedded Disk Storage Providers (0.9.2 cold-spine + native OrderedWriter + SnapshotOrderedView)
    println!(
        "=== Track 1b: 0.9.2 Cold-Spine + Native Acceleration on Disk Providers (N = 1,024) ==="
    );
    println!(
        "{:<16} {:>13} {:>13} {:>13} {:>10}",
        "Provider", "1-key Buffered", "1-key Synced", "2D Box (64pt)", "Native?"
    );
    println!("{}", "-".repeat(70));

    let mut seed_1k = OrderedDelta::new();
    for x in 0u64..32 {
        for y in 0u64..32 {
            let id = x * 32 + y + 1;
            let k = OrderedKey::from_morton_with_tie([x * 8, y * 8], id);
            seed_1k.insert(k.into_bytes(), Bytes::from(format!("p:{id:06}")));
        }
    }
    let qbox_1k = MortonBox::new([0, 0], [56, 56]).unwrap(); // 8x8 = 64 points

    let run_disk_provider = |label: &str, prov: &dyn StorageProviderDyn| {
        let (buf_us, sync_us, box_us, is_native) = prov.bench_cold_ordered(&seed_1k, &qbox_1k);
        println!(
            "{:<16} {:>11.1}µs {:>11.1}µs {:>11.1}µs {:>10}",
            label,
            buf_us,
            sync_us,
            box_us,
            if is_native { "yes" } else { "cold" }
        );
    };

    let mem = MemProvider::new();
    run_disk_provider("MemProvider", &mem);

    let disk_profile = IndexingProfile::reactive_indexed();
    let d_redb = TempDir::new("redb");
    let redb = RedbProvider::open_with(&d_redb.0, disk_profile.verify_mode()).unwrap();
    run_disk_provider("RedbProvider", &redb);

    let d_sqlite = TempDir::new("sqlite");
    let sqlite = SqliteProvider::open_with(&d_sqlite.0, disk_profile.verify_mode()).unwrap();
    run_disk_provider("SqliteProvider", &sqlite);

    let d_fjall = TempDir::new("fjall");
    let fjall = FjallProvider::open_with(&d_fjall.0, disk_profile.verify_mode()).unwrap();
    run_disk_provider("FjallProvider", &fjall);
    println!();
}

trait StorageProviderDyn {
    fn bench_cold_ordered(&self, seed: &OrderedDelta, qbox: &MortonBox<2>)
    -> (f64, f64, f64, bool);
}

impl<P: StorageProvider> StorageProviderDyn for P {
    fn bench_cold_ordered(
        &self,
        seed: &OrderedDelta,
        qbox: &MortonBox<2>,
    ) -> (f64, f64, f64, bool) {
        let alg = Sha256Alg::new();
        let profile = IndexingProfile::reactive_indexed().with_verify_mode(VerifyMode::OnRead);
        let opts = profile.decode_options(MapScheme::Inline);
        let mask = RegionMask::all();
        let mut cat = OrderedIndexCatalog::new();
        let (id, _) = cat.register(OrderedIndexSpec::new(
            "bench_geo",
            mask.clone(),
            AlgorithmId::SHA256,
        ));

        {
            let s = self.snapshot().unwrap();
            let mut tx = self.begin_write().unwrap();
            let st = cat
                .stage_delta_into_tx(id, &mask, seed, &alg, &s, &mut tx, &opts)
                .unwrap()
                .unwrap();
            tx.publish_manifest(
                "h",
                &PublishedManifest::new(1, "b/1", vec![st.new_root], Bytes::new()),
            )
            .unwrap();
            drop(s);
            tx.commit(SyncMode::Synced).unwrap();
            cat.apply_committed(st);
        }

        // 20 buffered single-key updates
        let mut buf_times = Vec::with_capacity(20);
        for i in 0u64..20 {
            let mut d = OrderedDelta::new();
            d.insert(
                OrderedKey::from_morton_with_tie([128 + i, 128 + i], 50_000 + i).into_bytes(),
                Bytes::from(format!("b:{i}")),
            );
            let t0 = Instant::now();
            let s = self.snapshot().unwrap();
            let mut tx = self.begin_write().unwrap();
            let st = cat
                .stage_delta_into_tx(id, &mask, &d, &alg, &s, &mut tx, &opts)
                .unwrap()
                .unwrap();
            tx.publish_manifest(
                "h",
                &PublishedManifest::new(2 + i, "b/1", vec![st.new_root], Bytes::new()),
            )
            .unwrap();
            drop(s);
            tx.commit(SyncMode::Buffered).unwrap();
            cat.apply_committed(st);
            buf_times.push(t0.elapsed());
        }

        // 10 synced single-key updates
        let mut sync_times = Vec::with_capacity(10);
        for i in 0u64..10 {
            let mut d = OrderedDelta::new();
            d.insert(
                OrderedKey::from_morton_with_tie([160 + i, 160 + i], 60_000 + i).into_bytes(),
                Bytes::from(format!("s:{i}")),
            );
            let t0 = Instant::now();
            let s = self.snapshot().unwrap();
            let mut tx = self.begin_write().unwrap();
            let st = cat
                .stage_delta_into_tx(id, &mask, &d, &alg, &s, &mut tx, &opts)
                .unwrap()
                .unwrap();
            tx.publish_manifest(
                "h",
                &PublishedManifest::new(30 + i, "b/1", vec![st.new_root], Bytes::new()),
            )
            .unwrap();
            drop(s);
            tx.commit(SyncMode::Synced).unwrap();
            cat.apply_committed(st);
            sync_times.push(t0.elapsed());
        }

        let snap = self.snapshot().unwrap();
        let view = cat.open_view(&snap, id, &alg, opts).unwrap().unwrap();
        let is_native = view.is_native();
        let mut box_times = Vec::with_capacity(50);
        for _ in 0..50 {
            let t0 = Instant::now();
            let res = view.query_box(qbox, 8).unwrap();
            assert_eq!(res.entries.len(), 64);
            box_times.push(t0.elapsed());
        }
        buf_times.sort_unstable();
        sync_times.sort_unstable();
        box_times.sort_unstable();
        (
            us(percentile(&buf_times, 0.50)),
            us(percentile(&sync_times, 0.50)),
            us(percentile(&box_times, 0.50)),
            is_native,
        )
    }
}

fn setup_sqlite_geo(conn: &Connection) {
    conn.execute_batch(
        "CREATE TABLE pub_geo (
            record_id INTEGER PRIMARY KEY,
            coord_x INTEGER NOT NULL,
            coord_y INTEGER NOT NULL,
            cohort_flags INTEGER NOT NULL,
            category TEXT NOT NULL
        );
        CREATE INDEX idx_pub_xy ON pub_geo(coord_x, coord_y);
        CREATE TABLE eu_geo (
            record_id INTEGER PRIMARY KEY,
            legal_name TEXT NOT NULL,
            national_id TEXT NOT NULL,
            region_code TEXT NOT NULL
        );
        CREATE TABLE enclave_geo (
            record_id INTEGER PRIMARY KEY,
            clinical_summary TEXT NOT NULL,
            attachment BLOB NOT NULL
        );",
    )
    .unwrap();
}

fn bench_sqlite_comparator(label: &str, conn: &Connection, records: &[GeoRecordInput]) {
    setup_sqlite_geo(conn);
    {
        let tx = conn.unchecked_transaction().unwrap();
        for r in records {
            tx.execute(
                "INSERT INTO pub_geo VALUES (?1, ?2, ?3, ?4, ?5)",
                params![
                    r.record_id as i64,
                    r.coord_x as i64,
                    r.coord_y as i64,
                    r.cohort_flags as i64,
                    &r.category
                ],
            )
            .unwrap();
            if let Some(eu) = &r.eu_identity {
                tx.execute(
                    "INSERT INTO eu_geo VALUES (?1, ?2, ?3, ?4)",
                    params![
                        r.record_id as i64,
                        &eu.legal_name,
                        &eu.national_id,
                        &eu.region_code
                    ],
                )
                .unwrap();
            }
            if let Some(enc) = &r.enclave_notes {
                tx.execute(
                    "INSERT INTO enclave_geo VALUES (?1, ?2, ?3)",
                    params![r.record_id as i64, &enc.clinical_summary, &enc.attachment],
                )
                .unwrap();
            }
        }
        tx.commit().unwrap();
    }

    // 1-plane write (20 iters)
    let mut w1 = Vec::with_capacity(20);
    for i in 0u64..20 {
        let r = make_record(10_000 + i, 128 + i, 128 + i, false);
        let t0 = Instant::now();
        let tx = conn.unchecked_transaction().unwrap();
        tx.execute(
            "INSERT OR REPLACE INTO pub_geo VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                r.record_id as i64,
                r.coord_x as i64,
                r.coord_y as i64,
                r.cohort_flags as i64,
                &r.category
            ],
        )
        .unwrap();
        tx.commit().unwrap();
        w1.push(t0.elapsed());
    }

    // 3-plane atomic write (20 iters)
    let mut w3 = Vec::with_capacity(20);
    for i in 0u64..20 {
        let r = make_record(20_000 + i, 160 + i, 160 + i, true);
        let t0 = Instant::now();
        let tx = conn.unchecked_transaction().unwrap();
        tx.execute(
            "INSERT OR REPLACE INTO pub_geo VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                r.record_id as i64,
                r.coord_x as i64,
                r.coord_y as i64,
                r.cohort_flags as i64,
                &r.category
            ],
        )
        .unwrap();
        let eu = r.eu_identity.as_ref().unwrap();
        tx.execute(
            "INSERT OR REPLACE INTO eu_geo VALUES (?1, ?2, ?3, ?4)",
            params![
                r.record_id as i64,
                &eu.legal_name,
                &eu.national_id,
                &eu.region_code
            ],
        )
        .unwrap();
        let enc = r.enclave_notes.as_ref().unwrap();
        tx.execute(
            "INSERT OR REPLACE INTO enclave_geo VALUES (?1, ?2, ?3)",
            params![r.record_id as i64, &enc.clinical_summary, &enc.attachment],
        )
        .unwrap();
        tx.commit().unwrap();
        w3.push(t0.elapsed());
    }

    // Point read (100 iters)
    let mut pt_pub = Vec::with_capacity(100);
    let mut pt_all = Vec::with_capacity(100);
    for i in 1u64..=100 {
        let t0 = Instant::now();
        let cat: String = conn
            .query_row(
                "SELECT category FROM pub_geo WHERE record_id = ?1",
                params![i as i64],
                |row| row.get(0),
            )
            .unwrap();
        assert!(!cat.is_empty());
        pt_pub.push(t0.elapsed());

        let t1 = Instant::now();
        let (c1, c2, c3): (String, String, String) = conn
            .query_row(
                "SELECT p.category, e.national_id, n.clinical_summary
                 FROM pub_geo p
                 JOIN eu_geo e ON p.record_id = e.record_id
                 JOIN enclave_geo n ON p.record_id = n.record_id
                 WHERE p.record_id = ?1",
                params![i as i64],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .unwrap();
        assert!(!c1.is_empty() && !c2.is_empty() && !c3.is_empty());
        pt_all.push(t1.elapsed());
    }

    // Localized 2D box [0..=56] x [0..=56] (8x8 = 64 rows, 50 iters)
    let mut box_t = Vec::with_capacity(50);
    let mut stmt = conn
        .prepare("SELECT record_id FROM pub_geo WHERE coord_x BETWEEN ?1 AND ?2 AND coord_y BETWEEN ?3 AND ?4")
        .unwrap();
    for _ in 0..50 {
        let t0 = Instant::now();
        let cnt = stmt
            .query_map(params![0i64, 56i64, 0i64, 56i64], |row| {
                row.get::<_, i64>(0)
            })
            .unwrap()
            .count();
        assert_eq!(cnt, 64);
        box_t.push(t0.elapsed());
    }

    w1.sort_unstable();
    w3.sort_unstable();
    pt_pub.sort_unstable();
    pt_all.sort_unstable();
    box_t.sort_unstable();
    println!(
        "{:<25} {:>10.1}µs {:>10.1}µs {:>10.1}µs {:>10.1}µs {:>10.1}µs {:>12}",
        label,
        us(percentile(&w1, 0.50)),
        us(percentile(&w3, 0.50)),
        us(percentile(&pt_pub, 0.50)),
        us(percentile(&pt_all, 0.50)),
        us(percentile(&box_t, 0.50)),
        "N/A (no COW)"
    );
}

fn bench_padb_local_flavor(
    label: &str,
    config: ClusterConfig,
    records: &[GeoRecordInput],
    sync: SyncMode,
    expect_two_pc_on_3plane: bool,
) {
    let db = PaDb::open(config).unwrap();
    let admin = db.full_auth(Some("local"));
    let pub_auth = AuthContext::new()
        .with_domain(PLANE_PUBLIC)
        .with_caller_zone("local");

    {
        let mut tx = db.begin_write(&admin).unwrap();
        for r in records {
            tx.put_record(r).unwrap();
        }
        // Flush initial 1,024-row dataset to backing storage so disk providers measure real
        // persisted reads and incremental buffered WAL mutations rather than in-RAM bulk state.
        tx.commit(SyncMode::Synced).unwrap();
    }

    let mut w1 = Vec::with_capacity(20);
    for i in 0u64..20 {
        let r = make_record(10_000 + i, 128 + i, 128 + i, false);
        let t0 = Instant::now();
        let mut tx = db.begin_write(&pub_auth).unwrap();
        tx.put_record(&r).unwrap();
        let rcpt = tx.commit(sync).unwrap();
        assert!(!rcpt.used_two_pc);
        w1.push(t0.elapsed());
    }

    let mut w3 = Vec::with_capacity(20);
    for i in 0u64..20 {
        let r = make_record(20_000 + i, 160 + i, 160 + i, true);
        let t0 = Instant::now();
        let mut tx = db.begin_write(&admin).unwrap();
        tx.put_record(&r).unwrap();
        let rcpt = tx.commit(sync).unwrap();
        assert_eq!(rcpt.used_two_pc, expect_two_pc_on_3plane);
        w3.push(t0.elapsed());
    }

    let snap_pub = db.snapshot(&pub_auth).unwrap();
    let snap_all = db.snapshot(&admin).unwrap();
    let mut pt1 = Vec::with_capacity(100);
    let mut pt3 = Vec::with_capacity(100);
    for r in &records[..100] {
        let t0 = Instant::now();
        let e = snap_pub
            .entity(r.coord_x, r.coord_y, r.record_id)
            .unwrap()
            .unwrap();
        assert_eq!(e.withheld_fields().len(), 2);
        pt1.push(t0.elapsed());

        let t1 = Instant::now();
        let e_all = snap_all
            .entity(r.coord_x, r.coord_y, r.record_id)
            .unwrap()
            .unwrap();
        assert!(e_all.withheld_fields().is_empty());
        pt3.push(t1.elapsed());
    }

    let qbox = MortonBox::new([0, 0], [56, 56]).unwrap();
    let mut box_t = Vec::with_capacity(50);
    for _ in 0..50 {
        let t0 = Instant::now();
        let res = snap_pub
            .query_morton_box_2d(PLANE_PUBLIC, &qbox, 8)
            .unwrap();
        assert_eq!(res.entries.len(), 64);
        box_t.push(t0.elapsed());
    }

    let entity = snap_pub.entity(0, 0, 1).unwrap().unwrap();
    let diff = FieldDiff::new(vec![FieldEdit {
        path: FieldPath::fields(&[geo_fields::COHORT_FLAGS]),
        op: EditOp::Set(FieldValue::Scalar(Scalar::Uint32(0xFF))),
    }]);
    let mut fork_t = Vec::with_capacity(100);
    for _ in 0..100 {
        let t0 = Instant::now();
        let forked = entity.fork(&diff).unwrap();
        assert_ne!(
            forked.proto_arc().tree_hash(),
            entity.proto_arc().tree_hash()
        );
        fork_t.push(t0.elapsed());
    }

    w1.sort_unstable();
    w3.sort_unstable();
    pt1.sort_unstable();
    pt3.sort_unstable();
    box_t.sort_unstable();
    fork_t.sort_unstable();
    println!(
        "{:<25} {:>10.1}µs {:>10.1}µs {:>10.1}µs {:>10.1}µs {:>10.1}µs {:>10.2}µs",
        label,
        us(percentile(&w1, 0.50)),
        us(percentile(&w3, 0.50)),
        us(percentile(&pt1, 0.50)),
        us(percentile(&pt3, 0.50)),
        us(percentile(&box_t, 0.50)),
        us(percentile(&fork_t, 0.50))
    );
}

fn bench_track2_and_track3_padb() {
    println!(
        "=== Track 2: PaDB Flavors vs. Matched In-Process Comparators (1,024 rows, 32x32 grid, 3 planes) ==="
    );
    println!(
        "{:<25} {:>12} {:>12} {:>12} {:>12} {:>12} {:>12}",
        "Engine", "1-Plane Wr", "3-Plane Wr", "Pt (1-Pln)", "Pt (3-Pln)", "2D Box 64pt", "COW Fork"
    );
    println!("{}", "-".repeat(103));

    let mut records = Vec::with_capacity(1_024);
    for x in 0u64..32 {
        for y in 0u64..32 {
            let id = x * 32 + y + 1;
            records.push(make_record(id, x * 8, y * 8, true));
        }
    }

    // 1. Bare BTreeMap comparator (raw in-memory lower bound, zero crypto/Merkle/AEAD)
    {
        let mut pub_m: BTreeMap<Vec<u8>, (u64, u64, u64, String)> = BTreeMap::new();
        let mut eu_m: BTreeMap<Vec<u8>, String> = BTreeMap::new();
        let mut enc_m: BTreeMap<Vec<u8>, String> = BTreeMap::new();
        for r in &records {
            let k = r.morton_key().into_bytes();
            pub_m.insert(
                k.clone(),
                (r.record_id, r.coord_x, r.coord_y, r.category.clone()),
            );
            eu_m.insert(
                k.clone(),
                r.eu_identity.as_ref().unwrap().national_id.clone(),
            );
            enc_m.insert(
                k,
                r.enclave_notes.as_ref().unwrap().clinical_summary.clone(),
            );
        }
        let mut w1 = Vec::with_capacity(20);
        for i in 0u64..20 {
            let r = make_record(10_000 + i, 128 + i, 128 + i, false);
            let t0 = Instant::now();
            pub_m.insert(
                r.morton_key().into_bytes(),
                (r.record_id, r.coord_x, r.coord_y, r.category),
            );
            w1.push(t0.elapsed());
        }
        let mut w3 = Vec::with_capacity(20);
        for i in 0u64..20 {
            let r = make_record(20_000 + i, 160 + i, 160 + i, true);
            let t0 = Instant::now();
            let k = r.morton_key().into_bytes();
            pub_m.insert(k.clone(), (r.record_id, r.coord_x, r.coord_y, r.category));
            eu_m.insert(k.clone(), r.eu_identity.unwrap().national_id);
            enc_m.insert(k, r.enclave_notes.unwrap().clinical_summary);
            w3.push(t0.elapsed());
        }
        let mut pt1 = Vec::with_capacity(100);
        let mut pt3 = Vec::with_capacity(100);
        for r in &records[..100] {
            let k = r.morton_key().into_bytes();
            let t0 = Instant::now();
            assert!(!pub_m.get(&k).unwrap().3.is_empty());
            pt1.push(t0.elapsed());
            let t1 = Instant::now();
            assert!(
                !pub_m.get(&k).unwrap().3.is_empty()
                    && !eu_m.get(&k).unwrap().is_empty()
                    && !enc_m.get(&k).unwrap().is_empty()
            );
            pt3.push(t1.elapsed());
        }
        let mut box_t = Vec::with_capacity(50);
        for _ in 0..50 {
            let t0 = Instant::now();
            let cnt = pub_m
                .values()
                .filter(|(_, x, y, _)| *x <= 56 && *y <= 56)
                .count();
            assert_eq!(cnt, 64);
            box_t.push(t0.elapsed());
        }
        let mut fork_t = Vec::with_capacity(50);
        for _ in 0..50 {
            let t0 = Instant::now();
            let cloned = pub_m.clone();
            assert_eq!(cloned.len(), pub_m.len());
            fork_t.push(t0.elapsed());
        }
        w1.sort_unstable();
        w3.sort_unstable();
        pt1.sort_unstable();
        pt3.sort_unstable();
        box_t.sort_unstable();
        fork_t.sort_unstable();
        println!(
            "{:<25} {:>10.2}µs {:>10.2}µs {:>10.2}µs {:>10.2}µs {:>10.2}µs {:>10.1}µs",
            "Bare BTreeMap (no crypto)",
            us(percentile(&w1, 0.50)),
            us(percentile(&w3, 0.50)),
            us(percentile(&pt1, 0.50)),
            us(percentile(&pt3, 0.50)),
            us(percentile(&box_t, 0.50)),
            us(percentile(&fork_t, 0.50))
        );
    }

    // 2. Plain SQLite :memory: comparator & matched PaDB :memory: single-store / 3-domain flavors
    {
        let conn = Connection::open_in_memory().unwrap();
        bench_sqlite_comparator("SQLite :memory: (B-tree)", &conn, &records);
    }
    bench_padb_local_flavor(
        "PaDB :memory: (1-store)",
        ClusterConfig::single_store_in_memory(),
        &records,
        SyncMode::Buffered,
        false,
    );
    bench_padb_local_flavor(
        "PaDB :memory: (3-dom 2PC)",
        ClusterConfig::local_3plane_in_memory(),
        &records,
        SyncMode::Buffered,
        true,
    );

    // 3. Plain SQLite WAL on disk comparator & matched on-disk PaDB WAL flavors (`SyncMode::Buffered`)
    {
        let dir = TempDir::new("sqlite-wal-comp");
        let conn = Connection::open(dir.0.join("geo.db")).unwrap();
        conn.execute_batch("PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL;")
            .unwrap();
        bench_sqlite_comparator("SQLite WAL disk (NORMAL)", &conn, &records);
    }
    {
        let dir = TempDir::new("padb-sqlite-wal");
        bench_padb_local_flavor(
            "PaDB Disk (SQLite buf)",
            ClusterConfig::single_store_sqlite(&dir.0),
            &records,
            SyncMode::Buffered,
            false,
        );
    }
    {
        let dir = TempDir::new("padb-fjall-wal");
        bench_padb_local_flavor(
            "PaDB Disk (Fjall buf)",
            ClusterConfig::single_store_fjall(&dir.0),
            &records,
            SyncMode::Buffered,
            false,
        );
    }

    // 4. PaDB Cluster (0.9.2 cold-spine + FunctorDemand + 3 hard planes + domain AEAD + 4 Morton splits)
    let db = PaDb::open(ClusterConfig {
        clock_epsilon_ns: 0, // disable simulated wall-clock wait so we measure pure engine latency
        ..ClusterConfig::default()
    })
    .unwrap();
    let admin = db.full_auth(Some("eu-central"));
    let pub_auth = AuthContext::new()
        .with_domain(PLANE_PUBLIC)
        .with_caller_zone("eu-central");

    {
        let mut tx = db.begin_write(&admin).unwrap();
        for r in &records {
            tx.put_record(r).unwrap();
        }
        tx.commit(SyncMode::Synced).unwrap();
    }

    // Split `public` into 4 dynamic 2D Morton tablets
    let s0 = db.active_splits(PLANE_PUBLIC).unwrap()[0].0;
    let (s1, s2) = db.split_tablet(PLANE_PUBLIC, s0, &pub_auth).unwrap();
    let (s3, s4) = db.split_tablet(PLANE_PUBLIC, s1, &pub_auth).unwrap();
    let (s5, s6) = db.split_tablet(PLANE_PUBLIC, s2, &pub_auth).unwrap();
    assert_eq!(db.active_splits(PLANE_PUBLIC).unwrap().len(), 4);

    // 1-plane fast-path writes (0 2PC, 0 global roots, 3 replicas, SHA-256 + BLAKE3 PA3B cold-spine)
    let mut w1 = Vec::with_capacity(20);
    for i in 0u64..20 {
        let r = make_record(10_000 + i, 128 + i, 128 + i, false);
        let t0 = Instant::now();
        let mut tx = db.begin_write(&pub_auth).unwrap();
        tx.put_record(&r).unwrap();
        let rcpt = tx.commit(SyncMode::Synced).unwrap();
        assert!(!rcpt.used_two_pc);
        w1.push(t0.elapsed());
    }

    // 3-plane 2PC writes (public + eu_residency + domain AEAD enclave_notes + SaltedRecordTree proof)
    let mut w3 = Vec::with_capacity(20);
    for i in 0u64..20 {
        let r = make_record(20_000 + i, 160 + i, 160 + i, true);
        let t0 = Instant::now();
        let mut tx = db.begin_write(&admin).unwrap();
        tx.put_record(&r).unwrap();
        let rcpt = tx.commit(SyncMode::Synced).unwrap();
        assert!(rcpt.used_two_pc);
        w3.push(t0.elapsed());
    }

    db.clock().advance(5_000_000);
    db.heartbeat_safe_time();

    // Point reads: 1-plane (public-only, 0 reads on eu/enclave) vs 3-plane (incl. domain AEAD verify)
    let snap_pub = db.snapshot_bounded_stale(1_000_000, &pub_auth).unwrap();
    let snap_all = db.snapshot(&admin).unwrap();
    let mut pt1 = Vec::with_capacity(100);
    let mut pt3 = Vec::with_capacity(100);
    for r in &records[..100] {
        let t0 = Instant::now();
        let e = snap_pub
            .entity(r.coord_x, r.coord_y, r.record_id)
            .unwrap()
            .unwrap();
        assert_eq!(e.withheld_fields().len(), 2);
        pt1.push(t0.elapsed());

        let t1 = Instant::now();
        let e_all = snap_all
            .entity(r.coord_x, r.coord_y, r.record_id)
            .unwrap()
            .unwrap();
        assert!(e_all.withheld_fields().is_empty());
        pt3.push(t1.elapsed());
    }

    // Localized 2D box [0..=56] x [0..=56] across 4 splits (touches strictly 1/4 splits via local follower!)
    let qbox = MortonBox::new([0, 0], [56, 56]).unwrap();
    let mut box_t = Vec::with_capacity(50);
    for _ in 0..50 {
        let t0 = Instant::now();
        let res = snap_pub
            .query_morton_box_2d(PLANE_PUBLIC, &qbox, 8)
            .unwrap();
        assert_eq!(res.entries.len(), 64);
        assert_eq!(res.splits_touched, 1);
        assert!(res.served_by_follower);
        box_t.push(t0.elapsed());
    }

    // Speculative 0-RPC COW fork
    let entity = snap_pub.entity(0, 0, 1).unwrap().unwrap();
    let diff = FieldDiff::new(vec![FieldEdit {
        path: FieldPath::fields(&[geo_fields::COHORT_FLAGS]),
        op: EditOp::Set(FieldValue::Scalar(Scalar::Uint32(0xFF))),
    }]);
    let mut fork_t = Vec::with_capacity(100);
    for _ in 0..100 {
        let t0 = Instant::now();
        let forked = entity.fork(&diff).unwrap();
        assert_ne!(
            forked.proto_arc().tree_hash(),
            entity.proto_arc().tree_hash()
        );
        fork_t.push(t0.elapsed());
    }

    w1.sort_unstable();
    w3.sort_unstable();
    pt1.sort_unstable();
    pt3.sort_unstable();
    box_t.sort_unstable();
    fork_t.sort_unstable();
    println!(
        "{:<25} {:>10.1}µs {:>10.1}µs {:>10.1}µs {:>10.1}µs {:>10.1}µs {:>10.2}µs\n",
        "PaDB Cluster (3-rep/AEAD)",
        us(percentile(&w1, 0.50)),
        us(percentile(&w3, 0.50)),
        us(percentile(&pt1, 0.50)),
        us(percentile(&pt3, 0.50)),
        us(percentile(&box_t, 0.50)),
        us(percentile(&fork_t, 0.50))
    );

    // -----------------------------------------------------------------------
    // Track 3: Split-Invariant Cold Folding, Offline Proofs, and Shredding
    // -----------------------------------------------------------------------
    println!("=== Track 3: Split-Invariant Cold Folding, Offline Proofs & Crypto-Shredding ===");
    let sha = Sha256Alg::new();
    let b3 = Blake3Alg::new();
    let kec = Keccak256Alg::new();
    let dom_scope = RootScope::Domain {
        domain: PlacementDomain::new(PLANE_PUBLIC),
    };

    // Split further from 4 -> 8 dynamic tablets, register dynamic FunctorDemand for Keccak-256
    for sid in [s3, s4, s5, s6] {
        let _ = db.split_tablet(PLANE_PUBLIC, sid, &pub_auth).unwrap();
    }
    assert_eq!(db.active_splits(PLANE_PUBLIC).unwrap().len(), 8);
    db.register_index_demand(PLANE_PUBLIC, &kec, &pub_auth)
        .unwrap();

    let snap8 = db.snapshot(&pub_auth).unwrap();
    println!(
        "{:<14} {:>10} {:>10} {:>10} {:>12} {:>12} {:>12}",
        "Algorithm",
        "Fold 8-spl",
        "Blocks Rd",
        "Reused",
        "Prove 64pt",
        "Verify 64pt",
        "Proof ranges"
    );
    println!("{}", "-".repeat(86));

    for (name, alg) in [
        ("SHA-256", &sha as &dyn HasherAlg),
        ("BLAKE3", &b3 as &dyn HasherAlg),
        ("Keccak-256", &kec as &dyn HasherAlg),
    ] {
        let t_fold = Instant::now();
        let cut = snap8.mint_root(dom_scope.clone(), alg).unwrap();
        let fold_us = us(t_fold.elapsed());

        let t_prove = Instant::now();
        let proof = cut.prove_morton_box_2d(&qbox, 8, alg).unwrap();
        let prove_us = us(t_prove.elapsed());

        let t_ver = Instant::now();
        let verified = verify_morton_box_proof(cut.root_hash(), &qbox, &proof, alg).unwrap();
        let ver_us = us(t_ver.elapsed());
        assert_eq!(verified.entries.len(), 64);

        println!(
            "{:<14} {:>8.1}µs {:>10} {:>10} {:>10.1}µs {:>10.1}µs {:>12}",
            name,
            fold_us,
            cut.fold_stats.blocks_read,
            cut.fold_stats.cold_subtrees_reused,
            prove_us,
            ver_us,
            proof.range_proofs.len()
        );
    }

    // Single-entity ProofEnvelope (canonical proof.proto wire bytes)
    let ent_scope = RootScope::Entity {
        domain: PlacementDomain::new(PLANE_PUBLIC),
        coord_x: 0,
        coord_y: 0,
        record_id: 1,
    };
    let ent_cut = snap8.mint_root(ent_scope, &sha).unwrap();
    let t_ep = Instant::now();
    let (fp, env) = ent_cut
        .prove_field(&FieldPath::fields(&[geo_fields::CATEGORY]), &sha)
        .unwrap();
    let wire = encode_proof_envelope(&env);
    let ep_us = us(t_ep.elapsed());
    let t_ev = Instant::now();
    assert!(verify_proof(ent_cut.root_hash(), &fp, RedactionMode::None));
    let ev_us = us(t_ev.elapsed());

    // Independent crypto-shredding of enclave_notes
    let t_shred = Instant::now();
    db.shred_domain(PLANE_ENCLAVE_NOTES).unwrap();
    let shred_us = us(t_shred.elapsed());
    assert!(verify_proof(ent_cut.root_hash(), &fp, RedactionMode::None));

    println!(
        "\nEntity ProofEnvelope: prove+encode {ep_us:.1}µs ({} B) | offline verify {ev_us:.1}µs | \
         shred_domain(enclave_notes) {shred_us:.1}µs (public proof still valid)",
        wire.len()
    );
}

fn main() {
    bench_track1_cold_vs_hot_ordered();
    bench_track2_and_track3_padb();
}
