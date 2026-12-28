// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! ProtoArc 0.7 comprehensive oracle & integration test suite:
//! 1. Byte ranges in `FieldPath`, `RegionMask`, `MaskTree<A>`, and `CommittedMaskTree`
//!    (including Möbius `-1` exclusions and byte-range overlap disjointness).
//! 2. `BytesChunkLevels` incremental dirty-chunk rehash & `ByteRangeProof` soundness
//!    (inline + chunked `bytes`/`string`, SHA-256 + BLAKE3 + Keccak-256, tamper rejection).
//! 3. `Radix16V1` (`MerkleMap`) `FieldProof` inclusion, `MapFieldAbsenceProof` absence,
//!    nested message proofs, and single-page `FieldByteRangeProof` against the top-level root.
//! 4. Safe `MaskTree` annotation maps (`map_homomorphic` vs `map_effective` +
//!    `verify_homomorphism`).
//! 5. `FunctorDemand`, `DerivedCache` structural sharing across forks, and
//!    `IncrementalMapFold` `O(|dirty|)` delta equivalence.
//! 6. End-to-end 0.7 canonical test case: vectorized masked map over fixed-layout 4 KiB
//!    memory pages in a `Radix16V1` `MerkleMap` with Möbius exclusions, verified bit-exact
//!    against a plain one-by-one scalar reference across SHA-256 / BLAKE3 / Keccak-256,
//!    followed by a verified single-page `FieldByteRangeProof` on modified and untouched pages.

use std::collections::BTreeMap;
use std::sync::Arc;

use bytes::Bytes;
use protoarc_rule::{
    Blake3Alg, ByteRange, ChunkTreeConfig, FieldPath, HasherAlg, Keccak256Alg, MapKey, PathStep,
    RedactionMode, Scalar, Sha256Alg, hash_bytes_leaf, hash_string_leaf,
};
use protoarc_tree::{
    ByteColumnKernels, BytesChunkLevels, CommittedMaskTreeMeta, DerivationId, DerivedCache, EditOp,
    ExecutionHint, ExecutionStrategy, FieldDiff, FieldEdit, FieldValue, FunctorDemand,
    IncrementalMapFold, MaskTree, MerkleMap, NodeRef, ProtoArc, ProtoNode, RegionMask,
    masked_map_fixed_bytes, masked_map_values, prove_bytes_range, provisional_chunk_config,
    verify_byte_range_proof, verify_field_byte_range_proof, verify_homomorphism,
    verify_map_field_absence, verify_proof,
};

fn build_page_arc(page_count: u64, page_size: usize) -> ProtoArc {
    let entries: Vec<(MapKey, FieldValue)> = (0..page_count)
        .map(|pid| {
            let mut page = vec![0u8; page_size];
            // Write deterministic 8-byte header & per-page fixed-layout fields.
            for slot in 0..(page_size / 8) {
                let val = (pid << 20) ^ (slot as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15);
                page[slot * 8..(slot + 1) * 8].copy_from_slice(&val.to_le_bytes());
            }
            (MapKey::Uint(pid), FieldValue::Bytes(Bytes::from(page)))
        })
        .collect();
    let mm = MerkleMap::from_entries(entries).expect("build Radix16V1 page map");
    let mut fields = BTreeMap::new();
    fields.insert(1u32, FieldValue::MerkleMap(Arc::new(mm)));
    fields.insert(2u32, FieldValue::Scalar(Scalar::Uint64(page_count)));
    ProtoArc::from_node(Arc::new(ProtoNode::new_with_map_scheme(
        RedactionMode::None,
        protoarc_rule::MapScheme::Radix16V1 {
            threshold: protoarc_rule::MAP_COLLECTION_THRESHOLD,
        },
        fields,
        Vec::new(),
    )))
}

#[test]
fn byte_range_field_path_overlap_and_region_mask_mobius_algebra() {
    // Disjoint byte slices on the same page do not overlap.
    let p_a = FieldPath::new(vec![
        PathStep::key(1, 42u64).with_byte_range(ByteRange::bounded(0, 64)),
    ]);
    let p_b = FieldPath::new(vec![
        PathStep::key(1, 42u64).with_byte_range(ByteRange::bounded(64, 128)),
    ]);
    let p_c = FieldPath::new(vec![
        PathStep::key(1, 42u64).with_byte_range(ByteRange::bounded(32, 96)),
    ]);
    assert!(!p_a.overlaps(&p_b));
    assert!(p_a.overlaps(&p_c));
    assert!(p_b.overlaps(&p_c));

    // RegionMask algebra over wildcard pages + Möbius -1 byte-range exclusions.
    let all_pages_col = RegionMask::from_path(&FieldPath::new(vec![
        PathStep::wildcard(1).with_byte_range(ByteRange::bounded(64, 128)),
    ]));
    let page7_col = RegionMask::from_path(&FieldPath::new(vec![
        PathStep::key(1, 7u64).with_byte_range(ByteRange::bounded(64, 128)),
    ]));
    let page7_mid = RegionMask::from_path(&FieldPath::new(vec![
        PathStep::key(1, 7u64).with_byte_range(ByteRange::bounded(80, 96)),
    ]));

    let minus_page7 = all_pages_col.difference(&page7_col);
    assert!(minus_page7.has_byte_ranges());
    assert!(minus_page7.has_exclusions());
    assert_eq!(
        minus_page7.byte_ranges_for(&FieldPath::new(vec![PathStep::key(1, 42u64)])),
        vec![ByteRange::bounded(64, 128)]
    );
    assert_eq!(
        minus_page7.byte_ranges_for(&FieldPath::new(vec![PathStep::key(1, 7u64)])),
        Vec::<ByteRange>::new()
    );

    // Sub-slice hole inside page 7: [64..128) \ [80..96) == [64..80) U [96..128).
    let hole_page7 = all_pages_col.difference(&page7_mid);
    assert_eq!(
        hole_page7.byte_ranges_for(&FieldPath::new(vec![PathStep::key(1, 7u64)])),
        vec![ByteRange::bounded(64, 80), ByteRange::bounded(96, 128)]
    );
    assert_eq!(
        hole_page7.byte_ranges_for(&FieldPath::new(vec![PathStep::key(1, 99u64)])),
        vec![ByteRange::bounded(64, 128)]
    );

    // Intersection & union identities.
    assert_eq!(hole_page7.union(&page7_mid), all_pages_col);
    assert_eq!(hole_page7.intersect(&page7_mid), RegionMask::empty());
    assert!(hole_page7.is_subset(&all_pages_col));
    assert!(!all_pages_col.is_subset(&hole_page7));

    // CommittedMaskTree ProtoArc roundtrip preserves byte ranges and exact TreeHash.
    let meta = CommittedMaskTreeMeta {
        target_schema: "vmm.MachineMemory".to_string(),
        annotation_schema: "protoarc.RegionWeight".to_string(),
        algebra_descriptor_digest: vec![0x07; 32],
    };
    let committed = hole_page7.to_proto_arc(&meta);
    let (decoded, decoded_meta) =
        RegionMask::from_proto_arc(&committed).expect("decode CommittedMaskTree with byte_ranges");
    assert_eq!(decoded, hole_page7);
    assert_eq!(decoded_meta, meta);
    assert_eq!(
        decoded.root_hash(&meta, &Sha256Alg::new()).unwrap(),
        hole_page7.root_hash(&meta, &Sha256Alg::new()).unwrap()
    );
}

#[test]
fn bytes_chunk_levels_incremental_update_and_range_proofs_all_algorithms() {
    let cfg = provisional_chunk_config();
    let orig: Vec<u8> = (0..18_500u32)
        .map(|i| (i.wrapping_mul(31) ^ (i >> 5)) as u8)
        .collect();

    let algs: Vec<Box<dyn HasherAlg>> = vec![
        Box::new(Sha256Alg::new()),
        Box::new(Blake3Alg::new()),
        Box::new(Keccak256Alg::new()),
    ];

    for alg in &algs {
        let mut levels =
            BytesChunkLevels::build(&orig, false, cfg, alg.as_ref()).expect("build levels");
        let full_root =
            protoarc_rule::hash_bytes_chunk_tree_dyn(alg.as_ref(), &orig, &cfg).unwrap();
        assert_eq!(levels.root_hash(), full_root);

        // Prove single-chunk, cross-chunk, tail-chunk, and open-ended ranges.
        for req in [
            ByteRange::bounded(0, 64),
            ByteRange::bounded(4090, 4120),
            ByteRange::bounded(12_288, 16_384),
            ByteRange::from(18_000),
            ByteRange::bounded(500, 500),
        ] {
            let proof = levels.prove_range(&orig, req).expect("prove range");
            assert!(verify_byte_range_proof(full_root, &proof));
            let resolved = req.resolve(orig.len());
            assert_eq!(proof.extract_bytes().unwrap(), orig[resolved]);

            // Tamper checks: flip a byte, alter total_len, alter opened bounds -> all rejected.
            let mut bad_byte = proof.clone();
            bad_byte.chunks[0][0] ^= 0x01;
            assert!(!verify_byte_range_proof(full_root, &bad_byte));

            let mut bad_len = proof.clone();
            bad_len.total_len += 1;
            assert!(!verify_byte_range_proof(full_root, &bad_len));

            if !proof.levels.is_empty() && !proof.levels[0].right.is_empty() {
                let mut bad_sib = proof.clone();
                let orig_h = bad_sib.levels[0].right[0];
                let mut raw = *orig_h.as_bytes();
                raw[0] ^= 0xff;
                bad_sib.levels[0].right[0] =
                    protoarc_tree::TreeHash::with_algorithm_id(orig_h.algorithm_id(), raw);
                assert!(!verify_byte_range_proof(full_root, &bad_sib));
            }
        }

        // Incremental in-place update touching 2 chunks out of 5: matches full rehash bit-exact!
        let mut buf = orig.clone();
        let patch = vec![0xABu8; 64];
        let (updated_root, dirty_leaves) = levels
            .update_in_place(&mut buf, 4080, &patch, alg.as_ref())
            .expect("incremental update");
        assert_eq!(dirty_leaves, 2);
        let expected_root =
            protoarc_rule::hash_bytes_chunk_tree_dyn(alg.as_ref(), &buf, &cfg).unwrap();
        assert_eq!(updated_root, expected_root);
    }

    // Inline bytes and string byte-range proofs (<= inline_bytes_threshold).
    let small_bytes = b"hello protoarc 0.7 byte ranges";
    let small_digest = hash_bytes_leaf(small_bytes, &cfg).unwrap();
    let inline_proof = prove_bytes_range(
        small_bytes,
        false,
        ByteRange::bounded(6, 14),
        &cfg,
        &Sha256Alg::new(),
    )
    .unwrap();
    assert!(inline_proof.inline);
    assert!(verify_byte_range_proof(small_digest, &inline_proof));
    assert_eq!(inline_proof.extract_bytes().unwrap(), b"protoarc");

    let small_str = "utf8-range-proof-check";
    let str_digest = hash_string_leaf(small_str, &cfg).unwrap();
    let str_proof = prove_bytes_range(
        small_str.as_bytes(),
        true,
        ByteRange::bounded(5, 16),
        &cfg,
        &Sha256Alg::new(),
    )
    .unwrap();
    assert!(verify_byte_range_proof(str_digest, &str_proof));
    assert_eq!(str_proof.extract_bytes().unwrap(), b"range-proof");
}

#[test]
fn radix16_field_proof_absence_and_single_page_byte_range_proof() {
    // 512 × 4 KiB pages stored in a Radix16V1 MerkleMap (> inline_bytes_threshold = 1024).
    let arc = build_page_arc(512, 4096);
    let algs: Vec<Box<dyn HasherAlg>> = vec![
        Box::new(Sha256Alg::new()),
        Box::new(Blake3Alg::new()),
        Box::new(Keccak256Alg::new()),
    ];

    for alg in &algs {
        let root = arc.root_hash(alg.as_ref()).unwrap();

        // 1. Inclusion FieldProof directly into promoted Radix16V1 map.
        let page42_path = FieldPath::new(vec![PathStep::key(1, 42u64)]);
        let fp = arc
            .prove_with(&page42_path, alg.as_ref())
            .expect("FieldProof into Radix16V1 map");
        assert!(verify_proof(root, &fp, RedactionMode::None));

        // 2. Absence MapFieldAbsenceProof for a missing page in Radix16V1 map.
        let map_path = FieldPath::fields(&[1]);
        let abs = arc
            .prove_map_absence(&map_path, &MapKey::Uint(999_999), alg.as_ref())
            .expect("MapFieldAbsenceProof on Radix16V1 map");
        assert!(verify_map_field_absence(root, &abs));

        // 3. Composed FieldByteRangeProof proving bytes [2048..2112) of page 42 directly
        // against the top-level ProtoArc root WITHOUT disclosing untouched chunks!
        let br = ByteRange::bounded(2048, 2112);
        let br_path = FieldPath::new(vec![PathStep::key(1, 42u64).with_byte_range(br)]);
        let fbr = arc
            .prove_byte_range_path_with(&br_path, alg.as_ref())
            .expect("FieldByteRangeProof on Radix16V1 page");
        assert!(!fbr.range_proof.inline);
        assert_eq!(fbr.range_proof.chunks.len(), 1);
        assert!(verify_field_byte_range_proof(
            root,
            &fbr,
            RedactionMode::None
        ));

        let FieldValue::Bytes(full_page42) = arc.get(&page42_path).unwrap().unwrap() else {
            panic!("expected bytes");
        };
        assert_eq!(
            fbr.range_proof.extract_bytes().unwrap(),
            full_page42[2048..2112]
        );

        // Tampering with extracted chunk fails verification.
        let mut tampered = fbr.clone();
        tampered.range_proof.chunks[0][0] ^= 0x80;
        assert!(!verify_field_byte_range_proof(
            root,
            &tampered,
            RedactionMode::None
        ));
    }

    // 4. Nested Message inside a Radix16V1 MerkleMap: FieldProof descends through the map
    // into a field of the child message!
    let msg_entries: Vec<(MapKey, FieldValue)> = (0..128u64)
        .map(|k| {
            let child = Arc::new(ProtoNode::new(
                RedactionMode::None,
                BTreeMap::from([
                    (1u32, FieldValue::Scalar(Scalar::Uint64(k * 100))),
                    (
                        2u32,
                        FieldValue::Bytes(Bytes::from(vec![(k as u8).wrapping_add(1); 2048])),
                    ),
                ]),
                Vec::new(),
            ));
            (MapKey::Uint(k), FieldValue::Message(NodeRef::Hot(child)))
        })
        .collect();
    let msg_arc = ProtoArc::from_node(Arc::new(ProtoNode::new(
        RedactionMode::None,
        BTreeMap::from([(
            1u32,
            FieldValue::MerkleMap(Arc::new(MerkleMap::from_entries(msg_entries).unwrap())),
        )]),
        Vec::new(),
    )));
    let root = msg_arc.tree_hash();
    let deep_scalar_path = FieldPath::new(vec![PathStep::key(1, 77u64), PathStep::field(1)]);
    let deep_fp = msg_arc.prove(&deep_scalar_path).unwrap();
    assert!(verify_proof(root, &deep_fp, RedactionMode::None));

    let deep_bytes_path = FieldPath::new(vec![PathStep::key(1, 77u64), PathStep::field(2)]);
    let deep_br = msg_arc
        .prove_byte_range(&deep_bytes_path, ByteRange::bounded(100, 200))
        .unwrap();
    assert!(verify_field_byte_range_proof(
        root,
        &deep_br,
        RedactionMode::None
    ));
    assert_eq!(
        deep_br.range_proof.extract_bytes().unwrap(),
        vec![78u8; 100]
    );
}

#[test]
fn mask_tree_annotation_maps_homomorphic_vs_non_homomorphic_exact() {
    // Build overlapping coverage counts:
    // - field 1: +1
    // - field 1[10]: +1 (effective = 2)
    // - field 1[10][bytes 0..64]: +1 (effective = 3)
    // - field 2: +1 (effective = 1)
    let mut counts: MaskTree<i64> = MaskTree::new();
    counts.insert(&FieldPath::fields(&[1]), 1);
    counts.insert(&FieldPath::new(vec![PathStep::key(1, 10u64)]), 1);
    counts.insert(
        &FieldPath::new(vec![
            PathStep::key(1, 10u64).with_byte_range(ByteRange::bounded(0, 64)),
        ]),
        1,
    );
    counts.insert(&FieldPath::fields(&[2]), 1);

    let samples = [-2i64, -1, 0, 1, 2, 3];

    // Linear scaling f(x) = 3 * x IS a homomorphism: map_homomorphic == map_effective.
    let scale3 = |x: &i64| x.wrapping_mul(3);
    assert!(verify_homomorphism(&samples, scale3));
    let h_mapped = counts.map_homomorphic(scale3);
    let e_mapped = counts.map_effective(scale3);
    for p in [
        FieldPath::fields(&[1]),
        FieldPath::new(vec![PathStep::key(1, 10u64)]),
        FieldPath::new(vec![
            PathStep::key(1, 10u64).with_byte_range(ByteRange::bounded(0, 64)),
        ]),
        FieldPath::new(vec![
            PathStep::key(1, 10u64).with_byte_range(ByteRange::bounded(64, 128)),
        ]),
        FieldPath::fields(&[2]),
        FieldPath::fields(&[3]),
    ] {
        assert_eq!(h_mapped.effective_at(&p), counts.effective_at(&p) * 3);
        assert_eq!(e_mapped.effective_at(&p), counts.effective_at(&p) * 3);
    }

    // Threshold g(x) = if x >= 2 { 1 } else { 0 } is NOT a homomorphism!
    let overlap_flag = |x: &i64| i64::from(*x >= 2);
    assert!(!verify_homomorphism(&samples, overlap_flag));

    // Naive node-local map_homomorphic gets field 1[10] WRONG (0 + 0 = 0 instead of 1!),
    // whereas map_effective is 100% exact at every path including byte ranges.
    let naive_wrong = counts.map_homomorphic(overlap_flag);
    assert_eq!(
        naive_wrong.effective_at(&FieldPath::new(vec![PathStep::key(1, 10u64)])),
        0
    );

    let exact = counts.map_effective(overlap_flag);
    assert_eq!(exact.effective_at(&FieldPath::fields(&[1])), 0);
    assert_eq!(
        exact.effective_at(&FieldPath::new(vec![PathStep::key(1, 10u64)])),
        1
    );
    assert_eq!(
        exact.effective_at(&FieldPath::new(vec![
            PathStep::key(1, 10u64).with_byte_range(ByteRange::bounded(0, 64)),
        ])),
        1
    );
    assert_eq!(exact.effective_at(&FieldPath::fields(&[2])), 0);
}

#[test]
fn functor_demand_derived_cache_and_incremental_map_fold() {
    let mut demand = FunctorDemand::new();
    let d_soa = DerivationId::from_name("pack_soa_page_headers");
    let d_checksum = DerivationId::from_name("page_column_checksum");

    let all_hdrs = RegionMask::from_path(&FieldPath::new(vec![
        PathStep::wildcard(1).with_byte_range(ByteRange::bounded(0, 64)),
    ]));
    let page5_body = RegionMask::from_path(&FieldPath::new(vec![
        PathStep::key(1, 5u64).with_byte_range(ByteRange::bounded(64, 128)),
    ]));

    assert_eq!(demand.register(&all_hdrs, d_soa), all_hdrs);
    assert_eq!(demand.register(&page5_body, d_checksum), page5_body);

    // Writing to page 5 bytes [64..128) affects ONLY `d_checksum`, NOT `d_soa`!
    let write_body = RegionMask::from_path(&FieldPath::new(vec![
        PathStep::key(1, 5u64).with_byte_range(ByteRange::bounded(64, 80)),
    ]));
    let affected = demand.affected_derivations(&write_body);
    assert_eq!(affected.len(), 1);
    assert!(affected.contains_key(&d_checksum));
    assert!(!affected.contains_key(&d_soa));
    assert_eq!(affected[&d_checksum], write_body);

    // DerivedCache shares unchanged subtrees across forks by TreeHash.
    let arc0 = build_page_arc(64, 512);
    let mut cache: DerivedCache<u64> = DerivedCache::new();
    let r0 = arc0.tree_hash();
    let (&v0, hit0) = cache.get_or_compute(r0, d_soa, || 12345);
    assert!(!hit0);
    assert_eq!(v0, 12345);
    let (&v0_again, hit1) = cache.get_or_compute(r0, d_soa, || panic!("should hit cache"));
    assert!(hit1);
    assert_eq!(v0_again, 12345);

    // IncrementalMapFold updates an abelian-group sum in O(|dirty_keys|) matching full scan!
    let extract_u64 = |_k: &MapKey, fv: &FieldValue, ranges: &[ByteRange]| -> i64 {
        let FieldValue::Bytes(b) = fv else { return 0 };
        let mut sum = 0i64;
        for br in ranges {
            let r = br.resolve(b.len());
            for c in b[r].as_chunks::<8>().0 {
                let v = u64::from_le_bytes(*c);
                sum = sum.wrapping_add(v as i64);
            }
        }
        sum
    };

    let (init_sum, visited) =
        IncrementalMapFold::compute_initial(&arc0, 1, &all_hdrs, extract_u64).unwrap();
    assert_eq!(visited, 64);

    // Mutate only 3 pages using masked_map_fixed_bytes.
    let three_pages = RegionMask::from_path(&FieldPath::new(vec![
        PathStep::key(1, 2u64).with_byte_range(ByteRange::bounded(0, 64)),
    ]))
    .union(&RegionMask::from_path(&FieldPath::new(vec![
        PathStep::key(1, 19u64).with_byte_range(ByteRange::bounded(0, 64)),
    ])))
    .union(&RegionMask::from_path(&FieldPath::new(vec![
        PathStep::key(1, 61u64).with_byte_range(ByteRange::bounded(0, 64)),
    ])));
    let (arc1, stats) = masked_map_fixed_bytes(
        &arc0,
        1,
        &three_pages,
        ByteRange::bounded(0, 64),
        ExecutionHint::scalar(),
        |slab| ByteColumnKernels::add_u64_le(slab, 7),
    )
    .unwrap();
    assert_eq!(stats.values_modified, 3);

    let (delta_sum, delta_touched) = IncrementalMapFold::apply_delta(
        &init_sum,
        &arc0,
        &arc1,
        1,
        &all_hdrs,
        &[MapKey::Uint(2), MapKey::Uint(19), MapKey::Uint(61)],
        extract_u64,
    )
    .unwrap();
    assert_eq!(delta_touched, 3);

    let (full_recompute, _) =
        IncrementalMapFold::compute_initial(&arc1, 1, &all_hdrs, extract_u64).unwrap();
    assert_eq!(delta_sum, full_recompute);
}

#[test]
fn canonical_07_vectorized_masked_map_over_memory_pages_matches_scalar_oracle_and_proves() {
    // Canonical ProtoArc 0.7 test case combining all three pillars:
    // 1. 512 × 4 KiB fixed-layout memory pages in a Radix16V1 MerkleMap.
    // 2. Mask = pages[*][bytes 64..128] \ pages[7][bytes 64..128] (wildcard + Möbius exclusion).
    // 3. Apply a fixed-layout columnar batch kernel via Scalar, ColumnarBatch, and
    //    ParallelColumnar(4) AND compare against a plain one-by-one ProtoArc::fork reference.
    // 4. Verify bit-identical TreeHash across SHA-256, BLAKE3, and Keccak-256.
    // 5. Prove page 42 bytes [64..128) (modified) AND page 7 bytes [64..128) (untouched)
    //    directly against the updated ProtoArc root hash with FieldByteRangeProof!
    let page_count = 512u64;
    let slice_range = ByteRange::bounded(64, 128);
    let base = build_page_arc(page_count, 4096);

    let mask = RegionMask::from_path(&FieldPath::new(vec![
        PathStep::wildcard(1).with_byte_range(slice_range),
    ]))
    .difference(&RegionMask::from_path(&FieldPath::new(vec![
        PathStep::key(1, 7u64).with_byte_range(slice_range),
    ])));

    // Reference oracle: plain one-by-one scalar ProtoArc::fork over every unexcluded page.
    let mut oracle_edits = Vec::new();
    for pid in 0..page_count {
        if pid == 7 {
            continue;
        }
        let path = FieldPath::new(vec![PathStep::key(1, pid)]);
        let FieldValue::Bytes(orig) = base.get(&path).unwrap().unwrap() else {
            panic!("expected bytes");
        };
        let mut buf = orig.to_vec();
        ByteColumnKernels::scale_clamp_u32_le(&mut buf[64..128], 3, 17, 1_000_000);
        oracle_edits.push(FieldEdit {
            path,
            op: EditOp::Set(FieldValue::Bytes(Bytes::from(buf))),
        });
    }
    let oracle_arc = base.fork(&FieldDiff::new(oracle_edits)).unwrap();

    // Run masked_map_values (general shape-preserving mapper) AND all 3 execution strategies
    // of masked_map_fixed_bytes.
    let (gen_arc, gen_stats) = masked_map_values(
        &base,
        &mask,
        |_, _| None,
        |_path, _br, slice| {
            ByteColumnKernels::scale_clamp_u32_le(slice, 3, 17, 1_000_000);
            true
        },
    )
    .unwrap();
    assert_eq!(gen_stats.values_modified, (page_count - 1) as usize);
    assert_eq!(gen_stats.bytes_transformed, (page_count - 1) as usize * 64);

    let (scalar_arc, s_stats) = masked_map_fixed_bytes(
        &base,
        1,
        &mask,
        slice_range,
        ExecutionHint::scalar(),
        |slab| ByteColumnKernels::scale_clamp_u32_le(slab, 3, 17, 1_000_000),
    )
    .unwrap();
    assert_eq!(s_stats.strategy, ExecutionStrategy::ScalarInPlace);

    let (col_arc, c_stats) = masked_map_fixed_bytes(
        &base,
        1,
        &mask,
        slice_range,
        ExecutionHint::columnar(),
        |slab| ByteColumnKernels::scale_clamp_u32_le(slab, 3, 17, 1_000_000),
    )
    .unwrap();
    assert_eq!(c_stats.strategy, ExecutionStrategy::ColumnarBatch);

    let (par_arc, p_stats) = masked_map_fixed_bytes(
        &base,
        1,
        &mask,
        slice_range,
        ExecutionHint::parallel(4),
        |slab| ByteColumnKernels::scale_clamp_u32_le(slab, 3, 17, 1_000_000),
    )
    .unwrap();
    assert_eq!(
        p_stats.strategy,
        ExecutionStrategy::ParallelColumnar { threads: 4 }
    );
    assert_eq!(p_stats.values_modified, (page_count - 1) as usize);
    assert_eq!(p_stats.bytes_transformed, (page_count - 1) as usize * 64);

    // Every execution mode must yield the EXACT SAME TreeHash as the plain oracle under
    // SHA-256, BLAKE3, and Keccak-256!
    let algs: Vec<Box<dyn HasherAlg>> = vec![
        Box::new(Sha256Alg::new()),
        Box::new(Blake3Alg::new()),
        Box::new(Keccak256Alg::new()),
    ];
    for alg in &algs {
        let h_oracle = oracle_arc.root_hash(alg.as_ref()).unwrap();
        assert_eq!(gen_arc.root_hash(alg.as_ref()).unwrap(), h_oracle);
        assert_eq!(scalar_arc.root_hash(alg.as_ref()).unwrap(), h_oracle);
        assert_eq!(col_arc.root_hash(alg.as_ref()).unwrap(), h_oracle);
        assert_eq!(par_arc.root_hash(alg.as_ref()).unwrap(), h_oracle);
    }

    // Prove updated slice on page 42 AND untouched slice on excluded page 7 directly against
    // the new root hash!
    let new_root = par_arc.tree_hash();
    let p42_proof = par_arc
        .prove_byte_range(&FieldPath::new(vec![PathStep::key(1, 42u64)]), slice_range)
        .unwrap();
    assert!(verify_field_byte_range_proof(
        new_root,
        &p42_proof,
        RedactionMode::None
    ));
    let FieldValue::Bytes(base_p42) = base
        .get(&FieldPath::new(vec![PathStep::key(1, 42u64)]))
        .unwrap()
        .unwrap()
    else {
        panic!("expected bytes");
    };
    let mut expected_p42_slice = base_p42[64..128].to_vec();
    ByteColumnKernels::scale_clamp_u32_le(&mut expected_p42_slice, 3, 17, 1_000_000);
    assert_eq!(
        p42_proof.range_proof.extract_bytes().unwrap(),
        expected_p42_slice
    );

    let p7_proof = par_arc
        .prove_byte_range(&FieldPath::new(vec![PathStep::key(1, 7u64)]), slice_range)
        .unwrap();
    assert!(verify_field_byte_range_proof(
        new_root,
        &p7_proof,
        RedactionMode::None
    ));
    let FieldValue::Bytes(base_p7) = base
        .get(&FieldPath::new(vec![PathStep::key(1, 7u64)]))
        .unwrap()
        .unwrap()
    else {
        panic!("expected bytes");
    };
    assert_eq!(
        p7_proof.range_proof.extract_bytes().unwrap(),
        base_p7[64..128]
    );
}

#[test]
fn custom_chunk_config_byte_range_proof_matches_multi_level_tree() {
    let cfg = ChunkTreeConfig::new(32, 64, 2).unwrap();
    let payload: Vec<u8> = (0..1000u32).map(|i| (i & 0xff) as u8).collect();
    let sha = Sha256Alg::new();
    let levels = BytesChunkLevels::build(&payload, false, cfg, &sha).unwrap();
    let root = levels.root_hash();
    let proof = levels
        .prove_range(&payload, ByteRange::bounded(200, 350))
        .unwrap();
    assert!(protoarc_rule::verify_byte_range_proof(root, &proof, &cfg));
    assert_eq!(proof.extract_bytes().unwrap(), payload[200..350]);
    // Proof opened only chunks covering [192..384) = 3 chunks out of 16!
    assert_eq!(proof.opened, ByteRange::bounded(192, 384));
    assert_eq!(proof.chunks.len(), 3);
}

#[test]
fn whole_value_operations_fail_closed_on_byte_range_paths() {
    let arc = build_page_arc(64, 512);
    let br_path = FieldPath::new(vec![
        PathStep::key(1, 5u64).with_byte_range(ByteRange::bounded(0, 64)),
    ]);

    assert!(matches!(
        arc.get(&br_path),
        Err(protoarc_tree::ArcError::ByteRangeNotSupported { field_number: 1 })
    ));
    assert!(matches!(
        arc.prove(&br_path),
        Err(protoarc_tree::ArcError::ByteRangeNotSupported { field_number: 1 })
    ));
    let diff = FieldDiff::new(vec![FieldEdit {
        path: br_path.clone(),
        op: EditOp::Set(FieldValue::Bytes(Bytes::from_static(b"nope"))),
    }]);
    assert!(matches!(
        arc.fork(&diff),
        Err(protoarc_tree::ArcError::ByteRangeNotSupported { field_number: 1 })
    ));
    assert!(matches!(
        diff.encode(),
        Err(protoarc_tree::DiffCodecError::ByteRangeNotSupported { field_number: 1 })
    ));

    // P1 regression: `prove_byte_range_path_with` MUST refuse illegal ancestor byte_ranges!
    let illegal_ancestor = FieldPath::new(vec![
        PathStep::field(1).with_byte_range(ByteRange::bounded(0, 4)),
        PathStep::field(2).with_byte_range(ByteRange::bounded(0, 8)),
    ]);
    assert!(matches!(
        arc.prove_byte_range_path_with(&illegal_ancestor, &Sha256Alg::new()),
        Err(protoarc_tree::ArcError::ByteRangeNotSupported { field_number: 1 })
    ));
}

#[test]
fn functor_demand_sublinear_affected_matches_linear_scan_and_derived_cache_retention() {
    let mut demand = FunctorDemand::new();
    let d_global = DerivationId::from_name("global_header_index");
    let global_hdr = RegionMask::from_path(&FieldPath::new(vec![
        PathStep::wildcard(1).with_byte_range(ByteRange::bounded(0, 32)),
    ]));
    demand.register(&global_hdr, d_global);

    for i in 0..512u64 {
        let id = DerivationId::from_name(&format!("page_consumer_{i}"));
        let r = RegionMask::from_path(&FieldPath::new(vec![
            PathStep::key(1, i).with_byte_range(ByteRange::bounded(32, 128)),
        ]));
        demand.register(&r, id);
    }

    for write_mask in [
        RegionMask::from_path(&FieldPath::new(vec![
            PathStep::key(1, 42u64).with_byte_range(ByteRange::bounded(64, 96)),
        ])),
        RegionMask::from_path(&FieldPath::new(vec![
            PathStep::key(1, 42u64).with_byte_range(ByteRange::bounded(0, 64)),
        ])),
        RegionMask::from_path(&FieldPath::fields(&[99])),
    ] {
        let fast = demand.affected_derivations(&write_mask);
        let linear = demand.affected_derivations_linear_scan(&write_mask);
        assert_eq!(fast, linear);
    }

    // DerivedCache cut-pinned retention & bounded unpinned capacity eviction.
    let mut cache: DerivedCache<u64> = DerivedCache::with_max_entries(2);
    let sha = Sha256Alg::new();
    let r0 = sha.hash_parts(&[b"r0"]);
    let r1 = sha.hash_parts(&[b"r1"]);
    let r2 = sha.hash_parts(&[b"r2"]);
    let r3 = sha.hash_parts(&[b"r3"]);

    // Pin r0 and r1 under cut 10; r2 and r3 are unpinned.
    cache.pin_cut(10, r0);
    cache.pin_cut(10, r1);
    assert_eq!(cache.pinned_root_count(), 2);

    cache.get_or_compute(r0, d_global, || 10);
    cache.get_or_compute(r1, d_global, || 20);
    // Inserting unpinned r2 does not evict pinned r0/r1.
    cache.get_or_compute(r2, d_global, || 30);
    assert!(cache.peek(r0, d_global).is_some());
    assert!(cache.peek(r1, d_global).is_some());
    assert!(cache.peek(r2, d_global).is_some());

    // Inserting unpinned r3 evicts oldest unpinned (r2), keeping pinned r0/r1 + fresh r3!
    cache.get_or_compute(r3, d_global, || 40);
    assert!(cache.peek(r0, d_global).is_some());
    assert!(cache.peek(r1, d_global).is_some());
    assert!(cache.peek(r2, d_global).is_none());
    assert!(cache.peek(r3, d_global).is_some());
    assert_eq!(cache.evictions(), 1);

    // Releasing cut 10 automatically reclaims pinned r0 and r1!
    let reclaimed = cache.release_cut(10);
    assert_eq!(reclaimed, 2);
    assert!(cache.peek(r0, d_global).is_none());
    assert!(cache.peek(r1, d_global).is_none());
    assert!(cache.peek(r3, d_global).is_some());
    assert_eq!(cache.reclaim_unpinned(), 1);
    assert!(cache.is_empty());
}

#[test]
fn prove_map_absence_hydrating_avoids_full_merkle_map_hydration() {
    use protoarc_rule::verify_map_field_absence;
    use protoarc_tree::{
        BlockStore, DecodeOptions, MapScheme, MemStore, ProtoArc, RedactionMode, StoreError,
    };
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct CountingStore {
        inner: MemStore,
        gets: AtomicUsize,
    }
    impl BlockStore for CountingStore {
        fn get(&self, hash: &protoarc_tree::TreeHash) -> Result<Option<Bytes>, StoreError> {
            self.gets.fetch_add(1, Ordering::Relaxed);
            self.inner.get(hash)
        }
        fn put(&self, hash: protoarc_tree::TreeHash, bytes: Bytes) -> Result<(), StoreError> {
            self.inner.put(hash, bytes)
        }
        fn contains(&self, hash: &protoarc_tree::TreeHash) -> Result<bool, StoreError> {
            self.inner.contains(hash)
        }
    }

    let arc = build_page_arc(256, 4096);
    let alg = Sha256Alg::new();
    let root_hash = arc.root_hash(&alg).unwrap();

    let store = CountingStore {
        inner: MemStore::new(),
        gets: AtomicUsize::new(0),
    };
    let stored_root = arc.dehydrate(&store).unwrap();
    assert_eq!(stored_root, root_hash);

    let opts = DecodeOptions::untrusted().with_map_scheme(MapScheme::Radix16V1 { threshold: 16 });
    let cold = ProtoArc::from_cold_with(stored_root, &store, &opts, RedactionMode::None).unwrap();
    store.gets.store(0, Ordering::Relaxed);

    let map_path = FieldPath::new(vec![PathStep::field(1)]);
    let missing_key = MapKey::Uint(99_999);
    let proof = cold
        .prove_map_absence_hydrating(&map_path, &missing_key, &store)
        .expect("hydrating map absence proof");
    let reads = store.gets.load(Ordering::Relaxed);
    assert!(
        reads <= 8,
        "hydrating map absence should read only O(log_16 N) blocks, read {reads}"
    );

    assert!(
        verify_map_field_absence(
            root_hash,
            &proof,
            &protoarc_tree::provisional_chunk_config()
        ),
        "verify hydrating map absence proof"
    );

    // Confirm bit-for-bit parity with hot absence proof.
    let hot_proof = arc
        .prove_map_absence(&map_path, &missing_key, &alg)
        .unwrap();
    assert_eq!(proof, hot_proof);
}
