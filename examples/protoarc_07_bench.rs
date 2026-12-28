// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! ProtoArc 0.7+ benchmark comparing:
//! 1. Single-page `FieldProof`, `MapFieldAbsenceProof`, and `FieldByteRangeProof` over
//!    `Radix16V1` `map<uint64, bytes>` (4 KiB pages at 1k and 4k pages).
//! 2. Masked fixed-layout byte-column transform over 4 KiB memory pages:
//!    - One-by-one `ProtoArc::fork` baseline
//!    - `masked_map_fixed_bytes` (`ScalarInPlace`, `ColumnarBatch`, `ParallelColumnar`)
//! 3. `IncrementalMapFold` `O(|dirty|)` delta update vs full recompute.
//!
//! Run:
//!   cargo run --release --example protoarc_07_bench

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Instant;

use bytes::Bytes;
use protoarc::{
    ByteColumnKernels, ByteRange, EditOp, ExecutionHint, FieldDiff, FieldEdit, FieldPath,
    FieldValue, IncrementalMapFold, MapKey, MerkleMap, PathStep, ProtoArc, ProtoNode,
    RedactionMode, RegionMask, Sha256Alg, masked_map_fixed_bytes, verify_field_byte_range_proof,
    verify_map_field_absence, verify_proof,
};

fn build_pages(count: u64, page_size: usize) -> ProtoArc {
    let entries: Vec<(MapKey, FieldValue)> = (0..count)
        .map(|pid| {
            let mut page = vec![0u8; page_size];
            for s in 0..(page_size / 8) {
                let v = (pid << 20) ^ (s as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15);
                page[s * 8..(s + 1) * 8].copy_from_slice(&v.to_le_bytes());
            }
            (MapKey::Uint(pid), FieldValue::Bytes(Bytes::from(page)))
        })
        .collect();
    let mm = MerkleMap::from_entries(entries).expect("build Radix16V1 map");
    let arc = ProtoArc::from_node(Arc::new(ProtoNode::new_with_map_scheme(
        RedactionMode::None,
        protoarc::MapScheme::Radix16V1 {
            threshold: protoarc::MAP_COLLECTION_THRESHOLD,
        },
        BTreeMap::from([(1u32, FieldValue::MerkleMap(Arc::new(mm)))]),
        Vec::new(),
    )));
    let _ = arc.tree_hash();
    arc
}

fn main() {
    let sha = Sha256Alg::new();
    println!("=== ProtoArc 0.7 Benchmark ===");

    // 1. Radix16V1 proofs & single-page byte-range proofs.
    for &count in &[1024u64, 4096u64] {
        let arc = build_pages(count, 4096);
        let root = arc.tree_hash();
        let target = FieldPath::new(vec![PathStep::key(1, count / 2)]);
        let map_path = FieldPath::fields(&[1]);
        let br = ByteRange::bounded(64, 128);

        let t0 = Instant::now();
        let fp = arc.prove_with(&target, &sha).unwrap();
        let prove_us = t0.elapsed().as_micros();
        let t1 = Instant::now();
        assert!(verify_proof(root, &fp, RedactionMode::None));
        let verify_us = t1.elapsed().as_micros();

        let t2 = Instant::now();
        let fbr = arc.prove_byte_range_with(&target, br, &sha).unwrap();
        let br_prove_us = t2.elapsed().as_micros();
        let t3 = Instant::now();
        assert!(verify_field_byte_range_proof(
            root,
            &fbr,
            RedactionMode::None
        ));
        let br_verify_us = t3.elapsed().as_micros();

        let t4 = Instant::now();
        let abs = arc
            .prove_map_absence(&map_path, &MapKey::Uint(count + 999), &sha)
            .unwrap();
        let abs_prove_us = t4.elapsed().as_micros();
        assert!(verify_map_field_absence(root, &abs));

        println!(
            "Radix16V1 ({count} x 4 KiB pages): FieldProof {prove_us} us / verify {verify_us} us | \
             FieldByteRangeProof [64..128) {br_prove_us} us / verify {br_verify_us} us ({} chunks opened) | \
             Absence {abs_prove_us} us",
            fbr.range_proof.chunks.len()
        );
    }

    // 2. Masked fixed-layout multi-page map: scalar fork vs ColumnarBatch vs ParallelColumnar.
    for &count in &[512u64, 2048u64, 4096u64] {
        let arc = build_pages(count, 4096);
        let slice_range = ByteRange::bounded(64, 128);
        let mask = RegionMask::from_path(&FieldPath::new(vec![
            PathStep::wildcard(1).with_byte_range(slice_range),
        ]))
        .difference(&RegionMask::from_path(&FieldPath::new(vec![
            PathStep::key(1, 7u64).with_byte_range(slice_range),
        ])));

        // Baseline: one-by-one fork.
        let t0 = Instant::now();
        let mut cur = arc.clone();
        for pid in 0..count {
            if pid == 7 {
                continue;
            }
            let p = FieldPath::new(vec![PathStep::key(1, pid)]);
            let FieldValue::Bytes(orig) = cur.get(&p).unwrap().unwrap() else {
                unreachable!()
            };
            let mut buf = orig.to_vec();
            ByteColumnKernels::scale_clamp_u32_le(&mut buf[64..128], 3, 17, 1_000_000);
            cur = cur
                .fork(&FieldDiff::new(vec![FieldEdit {
                    path: p,
                    op: EditOp::Set(FieldValue::Bytes(Bytes::from(buf))),
                }]))
                .unwrap();
        }
        let h_one_by_one = cur.tree_hash();
        let one_by_one_ms = t0.elapsed().as_secs_f64() * 1e3;

        let t1 = Instant::now();
        let (a_col, _) = masked_map_fixed_bytes(
            &arc,
            1,
            &mask,
            slice_range,
            ExecutionHint::columnar(),
            |slab| ByteColumnKernels::scale_clamp_u32_le(slab, 3, 17, 1_000_000),
        )
        .unwrap();
        let h_col = a_col.tree_hash();
        let col_ms = t1.elapsed().as_secs_f64() * 1e3;

        let t2 = Instant::now();
        let (a_par, _) = masked_map_fixed_bytes(
            &arc,
            1,
            &mask,
            slice_range,
            ExecutionHint::parallel(4),
            |slab| ByteColumnKernels::scale_clamp_u32_le(slab, 3, 17, 1_000_000),
        )
        .unwrap();
        let h_par = a_par.tree_hash();
        let par_ms = t2.elapsed().as_secs_f64() * 1e3;

        assert_eq!(h_one_by_one, h_col);
        assert_eq!(h_one_by_one, h_par);
        println!(
            "MaskedMap ({count} x 4 KiB pages, 64B col, minus page 7): \
             one-by-one fork {one_by_one_ms:.2} ms | ColumnarBatch {col_ms:.2} ms ({:.1}x) | \
             ParallelColumnar(4) {par_ms:.2} ms ({:.1}x) [root bit-exact]",
            one_by_one_ms / col_ms,
            one_by_one_ms / par_ms,
        );
    }

    // 3. IncrementalMapFold O(|dirty|) vs full recompute at 4096 pages (16 dirty pages).
    let arc0 = build_pages(4096, 4096);
    let read_region = RegionMask::from_path(&FieldPath::new(vec![
        PathStep::wildcard(1).with_byte_range(ByteRange::bounded(0, 64)),
    ]));
    let extract = |_k: &MapKey, fv: &FieldValue, ranges: &[ByteRange]| -> i64 {
        let FieldValue::Bytes(b) = fv else { return 0 };
        let mut s = 0i64;
        for br in ranges {
            let r = br.resolve(b.len());
            for c in b[r].as_chunks::<8>().0 {
                s = s.wrapping_add(u64::from_le_bytes(*c) as i64);
            }
        }
        s
    };
    let (init_sum, _) =
        IncrementalMapFold::compute_initial(&arc0, 1, &read_region, extract).unwrap();
    let mut dirty_region = RegionMask::empty();
    let mut dirty_keys = Vec::new();
    for k in (0..16u64).map(|i| i * 251) {
        dirty_keys.push(MapKey::Uint(k));
        dirty_region = dirty_region.union(&RegionMask::from_path(&FieldPath::new(vec![
            PathStep::key(1, k).with_byte_range(ByteRange::bounded(0, 64)),
        ])));
    }
    let (arc1, _) = masked_map_fixed_bytes(
        &arc0,
        1,
        &dirty_region,
        ByteRange::bounded(0, 64),
        ExecutionHint::scalar(),
        |slab| ByteColumnKernels::add_u64_le(slab, 42),
    )
    .unwrap();

    let t_full = Instant::now();
    let (full_sum, _) =
        IncrementalMapFold::compute_initial(&arc1, 1, &read_region, extract).unwrap();
    let full_us = t_full.elapsed().as_micros();

    let t_inc = Instant::now();
    let (inc_sum, _) = IncrementalMapFold::apply_delta(
        &init_sum,
        &arc0,
        &arc1,
        1,
        &read_region,
        &dirty_keys,
        extract,
    )
    .unwrap();
    let inc_us = t_inc.elapsed().as_micros();
    assert_eq!(full_sum, inc_sum);
    println!(
        "IncrementalMapFold (16/4096 dirty pages): full {full_us} us vs incremental {inc_us} us ({:.1}x)",
        full_us as f64 / inc_us.max(1) as f64
    );
}
