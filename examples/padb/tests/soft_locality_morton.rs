// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Soft-locality acceptance suite (S1–S4) over 2D Morton (Z-order) maps:
//! - S1/S2: 2D spatial clustering along Z-order splits — localized bounding-box queries touch a
//!   strict subset of splits instead of broadcasting to all splits.
//! - S3: Intra-split soft shard affinity via `LocalityHint::key_prefix` clusters spatially
//!   adjacent records into a single 4x4 spatial tile shard bucket.
//! - S4: Bounded-stale follower reads serve from a same-zone local follower with 0 leader RPCs.

use protoarc::MortonBox;
use protoarc::prelude::*;
use protoarc_padb_example::{AuthContext, ClusterConfig, GeoRecordInput, PLANE_PUBLIC, PaDb};

fn public_record(id: u64, x: u64, y: u64) -> GeoRecordInput {
    GeoRecordInput {
        tenant_id: 1,
        record_id: id,
        coord_x: x,
        coord_y: y,
        cohort_flags: 1,
        category: format!("cell-{x}-{y}"),
        eu_identity: None,
        enclave_notes: None,
    }
}

#[test]
fn s1_s3_morton_2d_soft_shard_clustering_and_minimal_split_fanout() {
    let db = PaDb::open(ClusterConfig {
        active_high_byte: 14, // top 4 active bits of 8-bit x,y -> 4x4 spatial tile (16 shards)
        ..ClusterConfig::default()
    })
    .unwrap();
    let pub_auth = AuthContext::new().with_domain(PLANE_PUBLIC);

    // Populate a 16x16 grid covering [0..256) x [0..256) = 256 points across all 16 4x4 tiles.
    let mut tx = db.begin_write(&pub_auth).unwrap();
    let mut id = 1u64;
    for x in (0u64..256).step_by(16) {
        for y in (0u64..256).step_by(16) {
            tx.put_record(&public_record(id, x, y)).unwrap();
            id += 1;
        }
    }
    tx.commit(SyncMode::Synced).unwrap();

    // All 16 soft Z-order shard buckets should have received balanced writes!
    let m_after_write = db.domain_metrics(PLANE_PUBLIC).unwrap();
    assert_eq!(
        m_after_write.active_write_shards(),
        16,
        "uniform 16x16 2D grid should spread writes across all 16 soft Morton shards"
    );

    // Dynamically split into 4 Z-order tablets covering the 4 top-level 2D Morton quadrants!
    let s0 = db.active_splits(PLANE_PUBLIC).unwrap()[0].0;
    let (s1, s2) = db.split_tablet(PLANE_PUBLIC, s0, &pub_auth).unwrap();
    let _ = db.split_tablet(PLANE_PUBLIC, s1, &pub_auth).unwrap();
    let _ = db.split_tablet(PLANE_PUBLIC, s2, &pub_auth).unwrap();
    assert_eq!(db.active_splits(PLANE_PUBLIC).unwrap().len(), 4);

    // Query a localized 2D box strictly inside tile (0, 0): [0..=48] x [0..=48] (4x4 = 16 points).
    let before = db.domain_metrics(PLANE_PUBLIC).unwrap();
    let snap = db.snapshot(&pub_auth).unwrap();
    let local_box = MortonBox::new([0, 0], [48, 48]).unwrap();
    let res = snap
        .query_morton_box_2d(PLANE_PUBLIC, &local_box, 8)
        .unwrap();

    assert_eq!(res.entries.len(), 16);
    assert_eq!(res.total_splits, 4);
    assert_eq!(
        res.splits_touched, 1,
        "localized 2D Morton box in quadrant 0 should touch strictly 1 of 4 splits"
    );

    // Soft shard locality (S3): every single entity read hit ONLY shard 0 (1 of 16 shards)!
    let after = db.domain_metrics(PLANE_PUBLIC).unwrap();
    let touched_read_shards: Vec<usize> = after
        .shard_reads
        .iter()
        .zip(&before.shard_reads)
        .enumerate()
        .filter_map(|(i, (&a, &b))| (a > b).then_some(i))
        .collect();
    assert_eq!(
        touched_read_shards,
        vec![0],
        "2D Morton box [0..=48] x [0..=48] must hit strictly soft shard 0"
    );
}

#[test]
fn s4_bounded_stale_local_follower_reads_zero_leader_rpcs() {
    let db = PaDb::open(ClusterConfig::default()).unwrap();
    // `"public"` has replicas in ["us-east" (leader), "eu-central" (follower), "ap-south" (follower)].
    let eu_caller = AuthContext::new()
        .with_domain(PLANE_PUBLIC)
        .with_caller_zone("eu-central");

    let mut tx = db.begin_write(&eu_caller).unwrap();
    for i in 0u64..16 {
        tx.put_record(&public_record(i + 1, i * 8, i * 8)).unwrap();
    }
    tx.commit(SyncMode::Synced).unwrap();

    // Advance clock and broadcast leader safe-time heartbeat so the local eu-central follower's
    // safe_ts covers `now - max_staleness`.
    db.clock().advance(10_000_000);
    db.heartbeat_safe_time();

    let before = db.domain_metrics(PLANE_PUBLIC).unwrap();
    let stale = db.snapshot_bounded_stale(1_000_000, &eu_caller).unwrap();
    let q = MortonBox::new([0, 0], [64, 64]).unwrap();
    let res = stale.query_morton_box_2d(PLANE_PUBLIC, &q, 8).unwrap();
    let after = db.domain_metrics(PLANE_PUBLIC).unwrap();

    assert!(res.served_by_follower);
    assert_eq!(res.entries.len(), 9);
    assert_eq!(
        after.leader_reads, before.leader_reads,
        "bounded-stale read from eu-central must incur 0 leader RPCs"
    );
    assert!(
        after.follower_reads > before.follower_reads,
        "bounded-stale read must be served by the local eu-central follower"
    );
}

#[test]
fn speculative_cow_fork_zero_rpcs_and_zero_storage_writes() {
    let db = PaDb::open(ClusterConfig::default()).unwrap();
    let pub_auth = AuthContext::new().with_domain(PLANE_PUBLIC);

    let mut tx = db.begin_write(&pub_auth).unwrap();
    tx.put_record(&public_record(1, 12, 24)).unwrap();
    tx.commit(SyncMode::Synced).unwrap();

    let snap = db.snapshot(&pub_auth).unwrap();
    let entity = snap.entity(12, 24, 1).unwrap().unwrap();

    let writes_before = db.domain_metrics(PLANE_PUBLIC).unwrap().block_writes;
    let reads_before = db.domain_metrics(PLANE_PUBLIC).unwrap().block_reads;

    let diff = FieldDiff::new(vec![FieldEdit {
        path: FieldPath::fields(&[protoarc_padb_example::geo_fields::COHORT_FLAGS]),
        op: EditOp::Set(FieldValue::Scalar(Scalar::Uint32(0xFF))),
    }]);
    let forked = entity.fork(&diff).unwrap();
    assert_ne!(
        entity.proto_arc().tree_hash(),
        forked.proto_arc().tree_hash()
    );
    assert_eq!(
        db.domain_metrics(PLANE_PUBLIC).unwrap().block_writes,
        writes_before
    );
    assert_eq!(
        db.domain_metrics(PLANE_PUBLIC).unwrap().block_reads,
        reads_before
    );
}
