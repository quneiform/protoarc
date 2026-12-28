// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Track 1: Distance-from-Free — Four matched tiers driven strictly from canonical TOML config:
//! 1. **Raw DB (Floor):** bespoke raw `redb` / `sqlite` / `fjall` (unhashed, no traits).
//! 2. **`CleverBare<P>`:** minimal generic Rust over ProtoArc 0.5's exposed `StorageProvider` +
//!    `OrderedReader` / `OrderedWriter` + `PublishedManifest` (unhashed, zero backend code).
//! 3. **`CleverBareHashed<P>`:** minimal generic Rust over `StorageProvider` + `OrderedWriter`
//!    with a persistent 16-way SHA-256 `FlatMerkleKv` root per commit (hashed, zero schema
//!    awareness, zero masking, zero `CasArena`).
//! 4. **PA 0.5 Provable (`PA3B`):** full canonical `OrderedProtoMap` Merkle blocks +
//!    `SnapshotOrderedView` + verifiable range/Morton proofs + masking.

use std::fs;
use std::ops::Bound;
use std::path::Path;
use std::time::Instant;

use bytes::Bytes;
use fjall::{Database as FjallDb, KeyspaceCreateOptions, PersistMode, Readable as FjallReadable};
use protoarc::provider::{
    PublishedManifest, StorageProvider, SyncMode, VerifyMode, WriteTransaction,
};
use protoarc::{
    IndexingProfile, MapScheme, MortonBox, OrderedDelta, OrderedKey, OrderedMapView,
    OrderedProtoMap, ProtectedSlabProvider, Sha256Alg, SnapshotOrderedView, SpatialIndexView,
};
use protoarc_store_fjall::FjallProvider;
use protoarc_store_redb::RedbProvider;
use protoarc_store_sqlite::SqliteProvider;
use redb::{Database as RedbDb, Durability, ReadableDatabase, TableDefinition};
use rusqlite::{Connection, OptionalExtension, params};
use serde::Serialize;

use crate::clever_bare::{CleverBare, CleverBareHashed};
use crate::config::DistanceConfig;
use crate::{dir_bytes, percentile};

const BARE_TBL: TableDefinition<&[u8], &[u8]> = TableDefinition::new("bare");

fn prefixed_bytes(prefix: u8, bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + bytes.len());
    out.push(prefix);
    out.extend_from_slice(bytes);
    out
}

fn make_prefixed_1d_key(hi: u64, lo: u64) -> Vec<u8> {
    prefixed_bytes(b'1', OrderedKey::from_pair_u64(hi, lo).as_bytes())
}

fn make_prefixed_morton_key(t: u64, p: u64) -> Vec<u8> {
    prefixed_bytes(b'm', OrderedKey::from_morton([t, p]).as_bytes())
}

fn probe_1d_key(n_rows: usize) -> OrderedKey {
    OrderedKey::from_pair_u64(1_000_000 + (n_rows / 2) as u64, (n_rows / 2) as u64)
}

fn range_1d_bounds(cfg: &DistanceConfig) -> (OrderedKey, OrderedKey) {
    (
        OrderedKey::from_pair_u64(1_000_100, 0),
        OrderedKey::from_pair_u64(1_000_100 + cfg.range_span, u64::MAX),
    )
}

fn morton_query_box(cfg: &DistanceConfig) -> MortonBox<2> {
    MortonBox::new(
        [16, 20],
        [16 + cfg.morton_box_side - 1, 20 + cfg.morton_box_side - 1],
    )
    .unwrap()
}

#[derive(Clone, Debug, Serialize)]
pub struct DistanceRow {
    pub track: &'static str,
    pub engine: String,
    pub tier: &'static str,
    pub hashed: bool,
    pub point_read_ns: f64,
    pub range1d_us: f64,
    pub morton2d_us: f64,
    pub sync_write_p50_us: f64,
    pub batch_write_us: f64,
    pub disk_kib: f64,
}

fn bench_bare_redb(dir: &Path, cfg: &DistanceConfig) -> DistanceRow {
    fs::create_dir_all(dir).unwrap();
    let db = RedbDb::create(dir.join("bare.redb")).unwrap();
    let grid = cfg.grid_side;
    let n_rows = grid * grid;
    let expected_range = (cfg.range_span + 1) as usize;
    let expected_morton = (cfg.morton_box_side * cfg.morton_box_side) as usize;

    {
        let mut tx = db.begin_write().unwrap();
        tx.set_durability(Durability::Immediate).unwrap();
        {
            let mut tbl = tx.open_table(BARE_TBL).unwrap();
            for i in 0..n_rows {
                let t = (i / grid) as u64;
                let p = (i % grid) as u64;
                let k1_pref = make_prefixed_1d_key(1_000_000 + i as u64, i as u64);
                let val = format!("bare:val:{t}:{p}:{i}");
                tbl.insert(k1_pref.as_slice(), val.as_bytes()).unwrap();

                let km_pref = make_prefixed_morton_key(t, p);
                tbl.insert(km_pref.as_slice(), val.as_bytes()).unwrap();
            }
        }
        tx.commit().unwrap();
    }

    let probe = prefixed_bytes(b'1', probe_1d_key(n_rows).as_bytes());
    let read_tx = db.begin_read().unwrap();
    let tbl = read_tx.open_table(BARE_TBL).unwrap();
    let mut sum = 0usize;
    let t_r = Instant::now();
    for _ in 0..cfg.point_reads {
        let g = tbl.get(probe.as_slice()).unwrap().unwrap();
        sum += g.value().len();
    }
    let point_read_ns = (t_r.elapsed().as_secs_f64() * 1e9) / cfg.point_reads as f64;
    assert!(sum > 0);

    let (lo1_key, hi1_key) = range_1d_bounds(cfg);
    let lo1 = prefixed_bytes(b'1', lo1_key.as_bytes());
    let hi1 = prefixed_bytes(b'1', hi1_key.as_bytes());
    let t_1d = Instant::now();
    for _ in 0..cfg.range_iters {
        let mut count = 0usize;
        for row in tbl.range::<&[u8]>(lo1.as_slice()..=hi1.as_slice()).unwrap() {
            let _ = row.unwrap();
            count += 1;
        }
        assert_eq!(count, expected_range);
    }
    let range1d_us = (t_1d.elapsed().as_secs_f64() * 1e6) / cfg.range_iters as f64;

    let qbox = morton_query_box(cfg);
    let ranges = qbox.decompose_ranges(16);
    let t_m = Instant::now();
    for _ in 0..cfg.range_iters {
        let mut count = 0usize;
        for r in &ranges {
            let (s, e_opt) = r.range_bounds();
            let sp = prefixed_bytes(b'm', &s);
            let ep = prefixed_bytes(b'm', e_opt.as_deref().unwrap());
            for row in tbl.range::<&[u8]>(sp.as_slice()..ep.as_slice()).unwrap() {
                let (k, _) = row.unwrap();
                if protoarc::morton_decode::<2>(&k.value()[1..]).is_some_and(|c| qbox.contains(c)) {
                    count += 1;
                }
            }
        }
        assert_eq!(count, expected_morton);
    }
    let morton2d_us = (t_m.elapsed().as_secs_f64() * 1e6) / cfg.range_iters as f64;
    drop(tbl);
    drop(read_tx);

    let payload = vec![0xABu8; cfg.payload_bytes];
    let mut sync_times = Vec::with_capacity(cfg.sync_write_iters);
    for i in 0..cfg.sync_write_iters {
        let k = OrderedKey::from_pair_u64(9_000_000, i as u64);
        let t0 = Instant::now();
        let mut tx = db.begin_write().unwrap();
        tx.set_durability(Durability::Immediate).unwrap();
        {
            let mut tbl = tx.open_table(BARE_TBL).unwrap();
            tbl.insert(k.as_bytes(), payload.as_slice()).unwrap();
        }
        tx.commit().unwrap();
        sync_times.push(t0.elapsed());
    }
    sync_times.sort_unstable();
    let sync_write_p50_us = percentile(&sync_times, 0.50).as_secs_f64() * 1e6;

    let total_batch_writes = cfg.batch_size * cfg.batch_count;
    let t_b = Instant::now();
    for b in 0..cfg.batch_count {
        let mut tx = db.begin_write().unwrap();
        tx.set_durability(Durability::Immediate).unwrap();
        {
            let mut tbl = tx.open_table(BARE_TBL).unwrap();
            for j in 0..cfg.batch_size {
                let k = OrderedKey::from_pair_u64(9_100_000, (b * cfg.batch_size + j) as u64);
                tbl.insert(k.as_bytes(), payload.as_slice()).unwrap();
            }
        }
        tx.commit().unwrap();
    }
    let batch_write_us = (t_b.elapsed().as_secs_f64() * 1e6) / total_batch_writes as f64;
    drop(db);

    DistanceRow {
        track: "distance",
        engine: "Redb".into(),
        tier: "Raw DB (Floor)",
        hashed: false,
        point_read_ns,
        range1d_us,
        morton2d_us,
        sync_write_p50_us,
        batch_write_us,
        disk_kib: dir_bytes(dir) as f64 / 1024.0,
    }
}

fn bench_bare_sqlite(dir: &Path, cfg: &DistanceConfig) -> DistanceRow {
    fs::create_dir_all(dir).unwrap();
    let mut conn = Connection::open(dir.join("bare.sqlite")).unwrap();
    conn.pragma_update(None, "journal_mode", "WAL").unwrap();
    conn.pragma_update(None, "synchronous", "FULL").unwrap();
    conn.pragma_update(None, "fullfsync", "ON").unwrap();
    conn.execute_batch("CREATE TABLE bare (k BLOB PRIMARY KEY, v BLOB NOT NULL) WITHOUT ROWID;")
        .unwrap();
    let grid = cfg.grid_side;
    let n_rows = grid * grid;
    let expected_range = (cfg.range_span + 1) as usize;
    let expected_morton = (cfg.morton_box_side * cfg.morton_box_side) as usize;

    {
        let tx = conn.transaction().unwrap();
        let mut ins = tx
            .prepare("INSERT INTO bare (k, v) VALUES (?1, ?2)")
            .unwrap();
        for i in 0..n_rows {
            let t = (i / grid) as u64;
            let p = (i % grid) as u64;
            let k1 = make_prefixed_1d_key(1_000_000 + i as u64, i as u64);
            let val = format!("bare:val:{t}:{p}:{i}");
            ins.execute(params![k1.as_slice(), val.as_bytes()]).unwrap();

            let km = make_prefixed_morton_key(t, p);
            ins.execute(params![km.as_slice(), val.as_bytes()]).unwrap();
        }
        drop(ins);
        tx.commit().unwrap();
    }

    let probe = prefixed_bytes(b'1', probe_1d_key(n_rows).as_bytes());
    let mut sum = 0usize;
    let t_r = Instant::now();
    {
        let mut stmt = conn.prepare("SELECT v FROM bare WHERE k = ?1").unwrap();
        for _ in 0..cfg.point_reads {
            let v: Vec<u8> = stmt
                .query_row(params![probe.as_slice()], |r| r.get(0))
                .optional()
                .unwrap()
                .unwrap();
            sum += v.len();
        }
    }
    let point_read_ns = (t_r.elapsed().as_secs_f64() * 1e9) / cfg.point_reads as f64;
    assert!(sum > 0);

    let (lo1_key, hi1_key) = range_1d_bounds(cfg);
    let lo1 = prefixed_bytes(b'1', lo1_key.as_bytes());
    let hi1 = prefixed_bytes(b'1', hi1_key.as_bytes());
    let t_1d = Instant::now();
    {
        let mut stmt = conn
            .prepare("SELECT k, v FROM bare WHERE k >= ?1 AND k <= ?2 ORDER BY k ASC")
            .unwrap();
        for _ in 0..cfg.range_iters {
            let rows = stmt
                .query_map(params![lo1.as_slice(), hi1.as_slice()], |r| {
                    Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, Vec<u8>>(1)?))
                })
                .unwrap();
            assert_eq!(rows.count(), expected_range);
        }
    }
    let range1d_us = (t_1d.elapsed().as_secs_f64() * 1e6) / cfg.range_iters as f64;

    let qbox = morton_query_box(cfg);
    let ranges = qbox.decompose_ranges(16);
    let t_m = Instant::now();
    {
        let mut stmt = conn
            .prepare("SELECT k, v FROM bare WHERE k >= ?1 AND k < ?2 ORDER BY k ASC")
            .unwrap();
        for _ in 0..cfg.range_iters {
            let mut count = 0usize;
            for r in &ranges {
                let (s, e_opt) = r.range_bounds();
                let sp = prefixed_bytes(b'm', &s);
                let ep = prefixed_bytes(b'm', e_opt.as_deref().unwrap());
                let rows = stmt
                    .query_map(params![sp.as_slice(), ep.as_slice()], |row| {
                        Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, Vec<u8>>(1)?))
                    })
                    .unwrap();
                for row in rows {
                    let (k, _) = row.unwrap();
                    if protoarc::morton_decode::<2>(&k[1..]).is_some_and(|c| qbox.contains(c)) {
                        count += 1;
                    }
                }
            }
            assert_eq!(count, expected_morton);
        }
    }
    let morton2d_us = (t_m.elapsed().as_secs_f64() * 1e6) / cfg.range_iters as f64;

    let payload = vec![0xABu8; cfg.payload_bytes];
    let mut sync_times = Vec::with_capacity(cfg.sync_write_iters);
    for i in 0..cfg.sync_write_iters {
        let k = OrderedKey::from_pair_u64(9_000_000, i as u64);
        let t0 = Instant::now();
        let tx = conn.transaction().unwrap();
        tx.execute(
            "INSERT OR REPLACE INTO bare (k, v) VALUES (?1, ?2)",
            params![k.as_bytes(), payload.as_slice()],
        )
        .unwrap();
        tx.commit().unwrap();
        sync_times.push(t0.elapsed());
    }
    sync_times.sort_unstable();
    let sync_write_p50_us = percentile(&sync_times, 0.50).as_secs_f64() * 1e6;

    let total_batch_writes = cfg.batch_size * cfg.batch_count;
    let t_b = Instant::now();
    for batch in 0..cfg.batch_count {
        let tx = conn.transaction().unwrap();
        for j in 0..cfg.batch_size {
            let k = OrderedKey::from_pair_u64(9_100_000, (batch * cfg.batch_size + j) as u64);
            tx.execute(
                "INSERT OR REPLACE INTO bare (k, v) VALUES (?1, ?2)",
                params![k.as_bytes(), payload.as_slice()],
            )
            .unwrap();
        }
        tx.commit().unwrap();
    }
    let batch_write_us = (t_b.elapsed().as_secs_f64() * 1e6) / total_batch_writes as f64;
    drop(conn);

    DistanceRow {
        track: "distance",
        engine: "SQLite".into(),
        tier: "Raw DB (Floor)",
        hashed: false,
        point_read_ns,
        range1d_us,
        morton2d_us,
        sync_write_p50_us,
        batch_write_us,
        disk_kib: dir_bytes(dir) as f64 / 1024.0,
    }
}

fn bench_bare_fjall(dir: &Path, cfg: &DistanceConfig) -> DistanceRow {
    fs::create_dir_all(dir).unwrap();
    let db = FjallDb::builder(dir).open().unwrap();
    let ks = db.keyspace("bare", KeyspaceCreateOptions::default).unwrap();
    let grid = cfg.grid_side;
    let n_rows = grid * grid;
    let expected_range = (cfg.range_span + 1) as usize;
    let expected_morton = (cfg.morton_box_side * cfg.morton_box_side) as usize;

    {
        let mut batch = db.batch().durability(Some(PersistMode::SyncAll));
        for i in 0..n_rows {
            let t = (i / grid) as u64;
            let p = (i % grid) as u64;
            let k1 = make_prefixed_1d_key(1_000_000 + i as u64, i as u64);
            let val = format!("bare:val:{t}:{p}:{i}");
            batch.insert(&ks, k1.as_slice(), val.as_bytes());

            let km = make_prefixed_morton_key(t, p);
            batch.insert(&ks, km.as_slice(), val.as_bytes());
        }
        batch.commit().unwrap();
    }

    let snap = db.snapshot();
    let probe = prefixed_bytes(b'1', probe_1d_key(n_rows).as_bytes());
    let mut sum = 0usize;
    let t_r = Instant::now();
    for _ in 0..cfg.point_reads {
        let g = snap.get(&ks, probe.as_slice()).unwrap().unwrap();
        sum += g.len();
    }
    let point_read_ns = (t_r.elapsed().as_secs_f64() * 1e9) / cfg.point_reads as f64;
    assert!(sum > 0);

    let (lo1_key, hi1_key) = range_1d_bounds(cfg);
    let lo1 = prefixed_bytes(b'1', lo1_key.as_bytes());
    let hi1 = prefixed_bytes(b'1', hi1_key.as_bytes());
    let t_1d = Instant::now();
    for _ in 0..cfg.range_iters {
        let count = snap.range(&ks, lo1.as_slice()..=hi1.as_slice()).count();
        assert_eq!(count, expected_range);
    }
    let range1d_us = (t_1d.elapsed().as_secs_f64() * 1e6) / cfg.range_iters as f64;

    let qbox = morton_query_box(cfg);
    let ranges = qbox.decompose_ranges(16);
    let t_m = Instant::now();
    for _ in 0..cfg.range_iters {
        let mut count = 0usize;
        for r in &ranges {
            let (s, e_opt) = r.range_bounds();
            let sp = prefixed_bytes(b'm', &s);
            let ep = prefixed_bytes(b'm', e_opt.as_deref().unwrap());
            for guard in snap.range(&ks, sp.as_slice()..ep.as_slice()) {
                let (k, _) = guard.into_inner().unwrap();
                if protoarc::morton_decode::<2>(&k.as_ref()[1..]).is_some_and(|c| qbox.contains(c))
                {
                    count += 1;
                }
            }
        }
        assert_eq!(count, expected_morton);
    }
    let morton2d_us = (t_m.elapsed().as_secs_f64() * 1e6) / cfg.range_iters as f64;
    drop(snap);

    let payload = vec![0xABu8; cfg.payload_bytes];
    let mut sync_times = Vec::with_capacity(cfg.sync_write_iters);
    for i in 0..cfg.sync_write_iters {
        let k = OrderedKey::from_pair_u64(9_000_000, i as u64);
        let t0 = Instant::now();
        let mut b = db.batch().durability(Some(PersistMode::SyncAll));
        b.insert(&ks, k.as_bytes(), payload.as_slice());
        b.commit().unwrap();
        sync_times.push(t0.elapsed());
    }
    sync_times.sort_unstable();
    let sync_write_p50_us = percentile(&sync_times, 0.50).as_secs_f64() * 1e6;

    let total_batch_writes = cfg.batch_size * cfg.batch_count;
    let t_b = Instant::now();
    for batch in 0..cfg.batch_count {
        let mut b = db.batch().durability(Some(PersistMode::SyncAll));
        for j in 0..cfg.batch_size {
            let k = OrderedKey::from_pair_u64(9_100_000, (batch * cfg.batch_size + j) as u64);
            b.insert(&ks, k.as_bytes(), payload.as_slice());
        }
        b.commit().unwrap();
    }
    let batch_write_us = (t_b.elapsed().as_secs_f64() * 1e6) / total_batch_writes as f64;
    drop(db);

    DistanceRow {
        track: "distance",
        engine: "Fjall".into(),
        tier: "Raw DB (Floor)",
        hashed: false,
        point_read_ns,
        range1d_us,
        morton2d_us,
        sync_write_p50_us,
        batch_write_us,
        disk_kib: dir_bytes(dir) as f64 / 1024.0,
    }
}

fn bench_clever_bare_provider<P: StorageProvider>(
    engine: &str,
    provider: &P,
    dir: &Path,
    cfg: &DistanceConfig,
) -> DistanceRow {
    let grid = cfg.grid_side;
    let n_rows = grid * grid;
    let expected_range = (cfg.range_span + 1) as usize;
    let expected_morton = (cfg.morton_box_side * cfg.morton_box_side) as usize;
    let mut cb = CleverBare::new(provider, "cb");

    let mut owned_keys: Vec<(Vec<u8>, Vec<u8>, Vec<u8>)> = Vec::with_capacity(n_rows);
    for i in 0..n_rows {
        let t = (i / grid) as u64;
        let p = (i % grid) as u64;
        let k1 = OrderedKey::from_pair_u64(1_000_000 + i as u64, i as u64).into_bytes();
        let km = OrderedKey::from_morton([t, p]).into_bytes();
        let val = format!("bare:val:{t}:{p}:{i}").into_bytes();
        owned_keys.push((k1, km, val));
    }
    {
        let mut batch: Vec<(&str, &[u8], &[u8])> = Vec::with_capacity(n_rows * 2);
        for (k1, km, val) in &owned_keys {
            batch.push(("d1", k1.as_slice(), val.as_slice()));
            batch.push(("dm", km.as_slice(), val.as_slice()));
        }
        cb.put_multi_batch(&batch, SyncMode::Synced);
    }

    let snap = cb.snapshot();

    let probe = probe_1d_key(n_rows);
    let mut sum = 0usize;
    let t_r = Instant::now();
    for _ in 0..cfg.point_reads {
        let v = snap.get("d1", probe.as_bytes()).unwrap();
        sum += v.len();
    }
    let point_read_ns = (t_r.elapsed().as_secs_f64() * 1e9) / cfg.point_reads as f64;
    assert!(sum > 0);

    let (lo1, hi1) = range_1d_bounds(cfg);
    let t_1d = Instant::now();
    for _ in 0..cfg.range_iters {
        let rows = snap.range(
            "d1",
            Bound::Included(lo1.as_bytes()),
            Bound::Included(hi1.as_bytes()),
        );
        assert_eq!(rows.len(), expected_range);
    }
    let range1d_us = (t_1d.elapsed().as_secs_f64() * 1e6) / cfg.range_iters as f64;

    let qbox = morton_query_box(cfg);
    let t_m = Instant::now();
    for _ in 0..cfg.range_iters {
        let res = snap.query_box("dm", &qbox, 16);
        assert_eq!(res.entries.len(), expected_morton);
    }
    let morton2d_us = (t_m.elapsed().as_secs_f64() * 1e6) / cfg.range_iters as f64;
    drop(snap);

    let payload = vec![0xABu8; cfg.payload_bytes];
    let mut sync_times = Vec::with_capacity(cfg.sync_write_iters);
    for i in 0..cfg.sync_write_iters {
        let k = OrderedKey::from_pair_u64(9_000_000, i as u64);
        let t0 = Instant::now();
        cb.put_one("d1", k.as_bytes(), &payload, SyncMode::Synced);
        sync_times.push(t0.elapsed());
    }
    sync_times.sort_unstable();
    let sync_write_p50_us = percentile(&sync_times, 0.50).as_secs_f64() * 1e6;

    let total_batch_writes = cfg.batch_size * cfg.batch_count;
    let t_b = Instant::now();
    for batch in 0..cfg.batch_count {
        let keys: Vec<OrderedKey> = (0..cfg.batch_size)
            .map(|j| OrderedKey::from_pair_u64(9_100_000, (batch * cfg.batch_size + j) as u64))
            .collect();
        let writes: Vec<(&str, &[u8], &[u8])> = keys
            .iter()
            .map(|k| ("d1", k.as_bytes(), payload.as_slice()))
            .collect();
        cb.put_multi_batch(&writes, SyncMode::Synced);
    }
    let batch_write_us = (t_b.elapsed().as_secs_f64() * 1e6) / total_batch_writes as f64;

    DistanceRow {
        track: "distance",
        engine: engine.into(),
        tier: "CleverBare<P>",
        hashed: false,
        point_read_ns,
        range1d_us,
        morton2d_us,
        sync_write_p50_us,
        batch_write_us,
        disk_kib: dir_bytes(dir) as f64 / 1024.0,
    }
}

fn bench_clever_bare_hashed_provider<P: StorageProvider>(
    engine: &str,
    provider: &P,
    dir: &Path,
    cfg: &DistanceConfig,
) -> DistanceRow {
    let grid = cfg.grid_side;
    let n_rows = grid * grid;
    let expected_range = (cfg.range_span + 1) as usize;
    let expected_morton = (cfg.morton_box_side * cfg.morton_box_side) as usize;
    let mut cbh = CleverBareHashed::new(provider, "cbh");

    let mut owned_keys: Vec<(Vec<u8>, Vec<u8>, Vec<u8>)> = Vec::with_capacity(n_rows);
    for i in 0..n_rows {
        let t = (i / grid) as u64;
        let p = (i % grid) as u64;
        let k1 = OrderedKey::from_pair_u64(1_000_000 + i as u64, i as u64).into_bytes();
        let km = OrderedKey::from_morton([t, p]).into_bytes();
        let val = format!("bare:val:{t}:{p}:{i}").into_bytes();
        owned_keys.push((k1, km, val));
    }
    {
        let w1: Vec<(&[u8], &[u8])> = owned_keys
            .iter()
            .map(|(k1, _, v)| (k1.as_slice(), v.as_slice()))
            .collect();
        let _ = cbh.commit_batch("d1", &w1, SyncMode::Synced);
        // Also populate 2D Morton index for spatial query comparison.
        let mut cb_m = CleverBare::new(provider, "cbh-m");
        let wm: Vec<(&str, &[u8], &[u8])> = owned_keys
            .iter()
            .map(|(_, km, v)| ("dm", km.as_slice(), v.as_slice()))
            .collect();
        cb_m.put_multi_batch(&wm, SyncMode::Synced);
    }

    let snap = cbh.snapshot();
    let probe = probe_1d_key(n_rows);
    let mut sum = 0usize;
    let t_r = Instant::now();
    for _ in 0..cfg.point_reads {
        let v = snap.get("d1", probe.as_bytes()).unwrap();
        sum += v.len();
    }
    let point_read_ns = (t_r.elapsed().as_secs_f64() * 1e9) / cfg.point_reads as f64;
    assert!(sum > 0);

    let (lo1, hi1) = range_1d_bounds(cfg);
    let t_1d = Instant::now();
    for _ in 0..cfg.range_iters {
        let rows = snap.range(
            "d1",
            Bound::Included(lo1.as_bytes()),
            Bound::Included(hi1.as_bytes()),
        );
        assert_eq!(rows.len(), expected_range);
    }
    let range1d_us = (t_1d.elapsed().as_secs_f64() * 1e6) / cfg.range_iters as f64;

    let qbox = morton_query_box(cfg);
    let t_m = Instant::now();
    for _ in 0..cfg.range_iters {
        let res = snap.query_box("dm", &qbox, 16);
        assert_eq!(res.entries.len(), expected_morton);
    }
    let morton2d_us = (t_m.elapsed().as_secs_f64() * 1e6) / cfg.range_iters as f64;
    drop(snap);

    let payload = vec![0xABu8; cfg.payload_bytes];
    let mut sync_times = Vec::with_capacity(cfg.sync_write_iters);
    for i in 0..cfg.sync_write_iters {
        let k = OrderedKey::from_pair_u64(9_000_000, i as u64);
        let t0 = Instant::now();
        let _ = cbh.commit_batch(
            "d1",
            &[(k.as_bytes(), payload.as_slice())],
            SyncMode::Synced,
        );
        sync_times.push(t0.elapsed());
    }
    sync_times.sort_unstable();
    let sync_write_p50_us = percentile(&sync_times, 0.50).as_secs_f64() * 1e6;

    let total_batch_writes = cfg.batch_size * cfg.batch_count;
    let t_b = Instant::now();
    for batch in 0..cfg.batch_count {
        let keys: Vec<OrderedKey> = (0..cfg.batch_size)
            .map(|j| OrderedKey::from_pair_u64(9_100_000, (batch * cfg.batch_size + j) as u64))
            .collect();
        let writes: Vec<(&[u8], &[u8])> = keys
            .iter()
            .map(|k| (k.as_bytes(), payload.as_slice()))
            .collect();
        let _ = cbh.commit_batch("d1", &writes, SyncMode::Synced);
    }
    let batch_write_us = (t_b.elapsed().as_secs_f64() * 1e6) / total_batch_writes as f64;

    DistanceRow {
        track: "distance",
        engine: engine.into(),
        tier: "CleverBareHashed<P>",
        hashed: true,
        point_read_ns,
        range1d_us,
        morton2d_us,
        sync_write_p50_us,
        batch_write_us,
        disk_kib: dir_bytes(dir) as f64 / 1024.0,
    }
}

fn bench_protoarc_provider<P: StorageProvider>(
    engine: &str,
    tier: &'static str,
    provider: &P,
    dir: &Path,
    cfg: &DistanceConfig,
) -> DistanceRow {
    let alg = Sha256Alg::default();
    let opts = IndexingProfile::protected_slab().decode_options(MapScheme::Inline);
    let grid = cfg.grid_side;
    let n_rows = grid * grid;
    let expected_range = (cfg.range_span + 1) as usize;
    let expected_morton = (cfg.morton_box_side * cfg.morton_box_side) as usize;

    let mut d1 = OrderedDelta::new();
    let mut dm = OrderedDelta::new();
    for i in 0..n_rows {
        let t = (i / grid) as u64;
        let p = (i % grid) as u64;
        let val = Bytes::from(format!("bare:val:{t}:{p}:{i}"));
        d1.insert(
            OrderedKey::from_pair_u64(1_000_000 + i as u64, i as u64).into_bytes(),
            val.clone(),
        );
        dm.insert(OrderedKey::from_morton([t, p]).into_bytes(), val);
    }

    let (mut map1, r1, rm) = {
        let snap0 = provider.snapshot().unwrap();
        let mut tx = provider.begin_write().unwrap();
        let (m1, r1) = d1
            .commit_into_tx(&OrderedProtoMap::new(), "d1", &alg, &snap0, &mut tx)
            .unwrap();
        let (_, rm) = dm
            .commit_into_tx(&OrderedProtoMap::new(), "dm", &alg, &snap0, &mut tx)
            .unwrap();
        tx.publish_manifest(
            "bench",
            &PublishedManifest::new(1, "d/1", vec![r1, rm], b"".as_slice()),
        )
        .unwrap();
        tx.commit(SyncMode::Synced).unwrap();
        (m1, r1, rm)
    };

    let snap = provider.snapshot().unwrap();
    let v1 = SnapshotOrderedView::open(&snap, "d1", r1, &alg, opts).unwrap();
    let vm = SnapshotOrderedView::open(&snap, "dm", rm, &alg, opts).unwrap();

    let probe = probe_1d_key(n_rows);
    let mut sum = 0usize;
    let t_r = Instant::now();
    for _ in 0..cfg.point_reads {
        let v = v1.get(probe.as_bytes()).unwrap().unwrap();
        sum += v.len();
    }
    let point_read_ns = (t_r.elapsed().as_secs_f64() * 1e9) / cfg.point_reads as f64;
    assert!(sum > 0);

    let (lo1, hi1) = range_1d_bounds(cfg);
    let t_1d = Instant::now();
    for _ in 0..cfg.range_iters {
        let rows = v1
            .range(
                Bound::Included(lo1.as_bytes()),
                Bound::Included(hi1.as_bytes()),
            )
            .unwrap();
        assert_eq!(rows.len(), expected_range);
    }
    let range1d_us = (t_1d.elapsed().as_secs_f64() * 1e6) / cfg.range_iters as f64;

    let qbox = morton_query_box(cfg);
    let t_m = Instant::now();
    for _ in 0..cfg.range_iters {
        let res = vm.query_box(&qbox, 16).unwrap();
        assert_eq!(res.entries.len(), expected_morton);
    }
    let morton2d_us = (t_m.elapsed().as_secs_f64() * 1e6) / cfg.range_iters as f64;
    drop(snap);

    let payload = Bytes::from(vec![0xABu8; cfg.payload_bytes]);
    let mut sync_times = Vec::with_capacity(cfg.sync_write_iters);
    for i in 0..cfg.sync_write_iters {
        let k = OrderedKey::from_pair_u64(9_000_000, i as u64);
        let t0 = Instant::now();
        let snap_w = provider.snapshot().unwrap();
        let mut tx = provider.begin_write().unwrap();
        let mut delta = OrderedDelta::new();
        delta.insert(k.into_bytes(), payload.clone());
        let (next_m, next_r) = delta
            .commit_into_tx(&map1, "d1", &alg, &snap_w, &mut tx)
            .unwrap();
        map1 = next_m;
        drop(snap_w);
        tx.publish_manifest(
            "bench",
            &PublishedManifest::new(2 + i as u64, "d/1", vec![next_r, rm], b"".as_slice()),
        )
        .unwrap();
        tx.commit(SyncMode::Synced).unwrap();
        sync_times.push(t0.elapsed());
    }
    sync_times.sort_unstable();
    let sync_write_p50_us = percentile(&sync_times, 0.50).as_secs_f64() * 1e6;

    // Matched batch commit: `batch_count` synced transactions of `batch_size` writes each.
    let total_batch_writes = cfg.batch_size * cfg.batch_count;
    let t_b = Instant::now();
    for batch in 0..cfg.batch_count {
        let snap_w = provider.snapshot().unwrap();
        let mut tx = provider.begin_write().unwrap();
        let mut delta = OrderedDelta::new();
        for j in 0..cfg.batch_size {
            let k = OrderedKey::from_pair_u64(9_100_000, (batch * cfg.batch_size + j) as u64);
            delta.insert(k.into_bytes(), payload.clone());
        }
        let (next_m, next_r) = delta
            .commit_into_tx(&map1, "d1", &alg, &snap_w, &mut tx)
            .unwrap();
        map1 = next_m;
        drop(snap_w);
        tx.publish_manifest(
            "bench",
            &PublishedManifest::new(200 + batch as u64, "d/1", vec![next_r, rm], b"".as_slice()),
        )
        .unwrap();
        tx.commit(SyncMode::Synced).unwrap();
    }
    let batch_write_us = (t_b.elapsed().as_secs_f64() * 1e6) / total_batch_writes as f64;

    DistanceRow {
        track: "distance",
        engine: engine.into(),
        tier,
        hashed: true,
        point_read_ns,
        range1d_us,
        morton2d_us,
        sync_write_p50_us,
        batch_write_us,
        disk_kib: dir_bytes(dir) as f64 / 1024.0,
    }
}

pub fn run(base_dir: &Path, cfg: &DistanceConfig) -> Vec<DistanceRow> {
    let n_rows = cfg.grid_side * cfg.grid_side;
    println!(
        "--- Track 1: Distance-from-Free (Raw DB vs. CleverBare vs. CleverBareHashed vs. PA 0.5 Provable; {n_rows} rows, batch={}×{}) ---",
        cfg.batch_count, cfg.batch_size
    );
    let mut rows = Vec::new();

    // Redb
    {
        let d = base_dir.join("bare-redb");
        rows.push(bench_bare_redb(&d, cfg));
        let _ = fs::remove_dir_all(&d);
    }
    {
        let d = base_dir.join("cb-redb");
        {
            let p = RedbProvider::open_with(&d, VerifyMode::TrustedMetadata).unwrap();
            rows.push(bench_clever_bare_provider("Redb", &p, &d, cfg));
        }
        let _ = fs::remove_dir_all(&d);
    }
    {
        let d = base_dir.join("cbh-redb");
        {
            let p = RedbProvider::open_with(&d, VerifyMode::TrustedMetadata).unwrap();
            rows.push(bench_clever_bare_hashed_provider("Redb", &p, &d, cfg));
        }
        let _ = fs::remove_dir_all(&d);
    }
    {
        let d = base_dir.join("pa-redb-provable");
        {
            let p = RedbProvider::open_with(&d, VerifyMode::TrustedMetadata).unwrap();
            rows.push(bench_protoarc_provider(
                "Redb",
                "PA 0.5 Provable (PA3B)",
                &p,
                &d,
                cfg,
            ));
        }
        let _ = fs::remove_dir_all(&d);
    }

    // SQLite
    {
        let d = base_dir.join("bare-sqlite");
        rows.push(bench_bare_sqlite(&d, cfg));
        let _ = fs::remove_dir_all(&d);
    }
    {
        let d = base_dir.join("cb-sqlite");
        {
            let p = SqliteProvider::open_with(&d, VerifyMode::TrustedMetadata).unwrap();
            rows.push(bench_clever_bare_provider("SQLite", &p, &d, cfg));
        }
        let _ = fs::remove_dir_all(&d);
    }
    {
        let d = base_dir.join("cbh-sqlite");
        {
            let p = SqliteProvider::open_with(&d, VerifyMode::TrustedMetadata).unwrap();
            rows.push(bench_clever_bare_hashed_provider("SQLite", &p, &d, cfg));
        }
        let _ = fs::remove_dir_all(&d);
    }
    {
        let d = base_dir.join("pa-sqlite-provable");
        {
            let p = SqliteProvider::open_with(&d, VerifyMode::TrustedMetadata).unwrap();
            rows.push(bench_protoarc_provider(
                "SQLite",
                "PA 0.5 Provable (PA3B)",
                &p,
                &d,
                cfg,
            ));
        }
        let _ = fs::remove_dir_all(&d);
    }

    // Fjall
    {
        let d = base_dir.join("bare-fjall");
        rows.push(bench_bare_fjall(&d, cfg));
        let _ = fs::remove_dir_all(&d);
    }
    {
        let d = base_dir.join("cb-fjall");
        {
            let p = FjallProvider::open_with(&d, VerifyMode::TrustedMetadata).unwrap();
            rows.push(bench_clever_bare_provider("Fjall", &p, &d, cfg));
        }
        let _ = fs::remove_dir_all(&d);
    }
    {
        let d = base_dir.join("cbh-fjall");
        {
            let p = FjallProvider::open_with(&d, VerifyMode::TrustedMetadata).unwrap();
            rows.push(bench_clever_bare_hashed_provider("Fjall", &p, &d, cfg));
        }
        let _ = fs::remove_dir_all(&d);
    }
    {
        let d = base_dir.join("pa-fjall-provable");
        {
            let p = FjallProvider::open_with(&d, VerifyMode::TrustedMetadata).unwrap();
            rows.push(bench_protoarc_provider(
                "Fjall",
                "PA 0.5 Provable (PA3B)",
                &p,
                &d,
                cfg,
            ));
        }
        let _ = fs::remove_dir_all(&d);
    }

    // MmapProtectedSlab (ProtoArc native 0444 PROT_READ mmap CAS slab)
    {
        let d = base_dir.join("pa-mmapslab-provable");
        {
            let p = ProtectedSlabProvider::open(&d).unwrap();
            rows.push(bench_protoarc_provider(
                "MmapProtSlab*",
                "PA 0.5 Provable (PA3B)",
                &p,
                &d,
                cfg,
            ));
        }
        let _ = fs::remove_dir_all(&d);
    }

    println!(
        "{:<10} {:<23} {:>6} {:>9} {:>9} {:>10} {:>10} {:>10} {:>9}",
        "Backend",
        "Tier",
        "Hash?",
        "Read/op",
        "1D Range",
        "2D Morton",
        "Sync p50",
        "Batch/op",
        "Disk KiB"
    );
    let mut prev_engine = String::new();
    for r in &rows {
        if r.engine != prev_engine {
            println!("{}", "-".repeat(106));
            prev_engine = r.engine.clone();
        }
        println!(
            "{:<10} {:<23} {:>6} {:>7.0}ns {:>7.1}µs {:>8.1}µs {:>8.1}µs {:>8.1}µs {:>9.1}",
            r.engine,
            r.tier,
            if r.hashed { "yes" } else { "no" },
            r.point_read_ns,
            r.range1d_us,
            r.morton2d_us,
            r.sync_write_p50_us,
            r.batch_write_us,
            r.disk_kib
        );
    }
    println!(
        "  *MmapProtSlab = ProtoArc native MmapProtectedSlab (0444 PROT_READ mmap CAS slab + WAL; no native KV index baseline)\n"
    );
    rows
}
