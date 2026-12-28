// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! ProtoArc 0.7.1 integration tests for:
//! 1. Canonical `ProtoArc::region_hash` / `region_hash_with_alg` / `region_hash_hydrating*`
//!    (empty/all fast paths, Frame Law non-interference, Hot-vs-Cold parity with zero sibling
//!    and zero boundary-leaf fetches, partial `ByteRange` chunk-selective cold reads,
//!    `Radix16V1` `MerkleMap`, `ColdRepeated`, and multi-algorithm SHA-256 / BLAKE3 / Keccak-256).
//! 2. Region-hash-keyed `DerivedCache<V>` singleflight coalescing, Harvard Stele
//!    `ClosureDigest = region_hash(RX_reachable ∪ RO_reachable ∪ R_f)`, confluent fork
//!    recombination, 16-thread barrier concurrency, error propagation, and panic recovery.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Barrier, Mutex};
use std::time::Duration;

use bytes::Bytes;
use protoarc_tree::{
    ArcError, Blake3Alg, BlockStore, ByteRange, COLLECTION_THRESHOLD, CountingBlockStore,
    DecodeOptions, DerivedCache, EditOp, FieldDiff, FieldEdit, FieldPath, FieldValue, HasherAlg,
    Keccak256Alg, MAP_COLLECTION_THRESHOLD, MapKey, MapScheme, MemStore, MemoizeError, MerkleMap,
    NodeRef, PathStep, ProtoArc, RedactionMode, RegionMask, Scalar, Sha256Alg, StoreError,
    TreeHash,
};

/// Recording `BlockStore` wrapper tracking the exact set of fetched block hashes so tests can
/// assert both fetch counts and exact block exclusion (zero sibling / zero boundary-leaf reads).
struct RecordingBlockStore<'a, S: BlockStore> {
    inner: &'a S,
    fetched: Mutex<Vec<TreeHash>>,
}

impl<'a, S: BlockStore> RecordingBlockStore<'a, S> {
    fn new(inner: &'a S) -> Self {
        Self {
            inner,
            fetched: Mutex::new(Vec::new()),
        }
    }

    fn fetched_hashes(&self) -> Vec<TreeHash> {
        self.fetched.lock().unwrap().clone()
    }

    fn fetched_set(&self) -> BTreeSet<TreeHash> {
        self.fetched.lock().unwrap().iter().copied().collect()
    }

    fn clear_fetched(&self) {
        self.fetched.lock().unwrap().clear();
    }
}

impl<S: BlockStore> BlockStore for RecordingBlockStore<'_, S> {
    fn get(&self, hash: &TreeHash) -> Result<Option<bytes::Bytes>, StoreError> {
        self.fetched.lock().unwrap().push(*hash);
        self.inner.get(hash)
    }

    fn put(&self, hash: TreeHash, bytes: bytes::Bytes) -> Result<(), StoreError> {
        self.inner.put(hash, bytes)
    }

    fn contains(&self, hash: &TreeHash) -> Result<bool, StoreError> {
        self.inner.contains(hash)
    }
}

fn diff(edits: Vec<(FieldPath, EditOp)>) -> FieldDiff {
    FieldDiff::new(
        edits
            .into_iter()
            .map(|(path, op)| FieldEdit { path, op })
            .collect(),
    )
}

fn msg(fields: impl IntoIterator<Item = (u32, FieldValue)>) -> ProtoArc {
    let map: BTreeMap<u32, FieldValue> = fields.into_iter().collect();
    ProtoArc::new(RedactionMode::None, map, Vec::new())
}

fn hot_msg(fields: impl IntoIterator<Item = (u32, FieldValue)>) -> FieldValue {
    FieldValue::Message(NodeRef::Hot(Arc::clone(msg(fields).root())))
}

fn radix_scheme() -> MapScheme {
    MapScheme::Radix16V1 {
        threshold: MAP_COLLECTION_THRESHOLD,
    }
}

// ── 1. Empty, Universal & Multi-Algorithm Fast Paths ────────────────────────

#[test]
fn region_hash_empty_and_all_fast_paths_across_algorithms() {
    let sub = msg([
        (1, FieldValue::Scalar(Scalar::Uint64(42))),
        (2, FieldValue::bytes(vec![0xAB; 512])),
    ]);
    let arc = msg([
        (1, FieldValue::Message(NodeRef::Hot(Arc::clone(sub.root())))),
        (2, FieldValue::Scalar(Scalar::Int64(-7))),
    ]);

    let sha = Sha256Alg::new();
    let b3 = Blake3Alg::new();
    let k256 = Keccak256Alg::new();
    let algs: [&dyn HasherAlg; 3] = [&sha, &b3, &k256];

    let empty = RegionMask::empty();
    let all = RegionMask::all();

    let mut empty_digests = BTreeSet::new();
    for alg in &algs {
        // Empty mask yields deterministic digest independent of tree contents.
        let h_empty_1 = arc.region_hash_with_alg(&empty, *alg).unwrap();
        let h_empty_2 = ProtoArc::empty(RedactionMode::None)
            .region_hash_with_alg(&empty, *alg)
            .unwrap();
        assert_eq!(h_empty_1, h_empty_2);
        assert_eq!(h_empty_1.algorithm_id(), alg.algorithm_id());
        empty_digests.insert(h_empty_1);

        // Universal mask returns root_hash directly in O(1) without descending.
        let h_all = arc.region_hash_with_alg(&all, *alg).unwrap();
        assert_eq!(h_all, arc.root_hash(*alg).unwrap());
        assert_ne!(h_all, h_empty_1);

        // Dehydrate into cold store and verify `all` makes ZERO store fetches even on cold root.
        let store = MemStore::new();
        let root_hash = arc.dehydrate_with(&[*alg], &store).unwrap()[&alg.algorithm_id()];
        let opts = DecodeOptions::untrusted();
        let cold =
            ProtoArc::from_cold_with_alg(root_hash, *alg, &store, &opts, RedactionMode::None)
                .unwrap();
        let counting = CountingBlockStore::new(store);
        assert_eq!(
            cold.region_hash_hydrating_with_alg(&all, *alg, &counting, &opts)
                .unwrap(),
            h_all
        );
        assert_eq!(counting.counters().gets, 0);
    }
    assert_eq!(empty_digests.len(), 3);
}

// ── 2. Frame Law / Non-Interference ─────────────────────────────────────────

#[test]
fn region_hash_frame_law_non_interference_and_cache_hit() {
    let mut map_entries = BTreeMap::new();
    for i in 0u64..48 {
        let mut page = vec![0u8; 256];
        page[0..8].copy_from_slice(&i.to_le_bytes());
        page[64..72].copy_from_slice(&(i * 10).to_le_bytes());
        map_entries.insert(MapKey::Uint(i), FieldValue::bytes(page));
    }
    let mm = MerkleMap::from_entries(map_entries).unwrap();

    let base = msg([
        (1, FieldValue::MerkleMap(Arc::new(mm))),
        (2, FieldValue::Scalar(Scalar::Uint64(100))),
        (
            3,
            hot_msg([
                (1, FieldValue::Scalar(Scalar::Uint64(11))),
                (2, FieldValue::Scalar(Scalar::Uint64(22))),
            ]),
        ),
        (4, FieldValue::bytes((0u8..=255).collect::<Vec<u8>>())),
    ])
    .with_map_scheme(radix_scheme())
    .unwrap();

    // Demand mask: key 3 (whole), key 5 (bytes 64..72), field 3.1, and field 4 bytes 16..32.
    let mask = RegionMask::from_path(&FieldPath::new(vec![PathStep::key(1, 3u64)]))
        .union(&RegionMask::from_path(&FieldPath::new(vec![
            PathStep::key(1, 5u64).with_byte_range(ByteRange::bounded(64, 72)),
        ])))
        .union(&RegionMask::from_path(&FieldPath::new(vec![
            PathStep::field(3),
            PathStep::field(1),
        ])))
        .union(&RegionMask::from_path(&FieldPath::new(vec![
            PathStep::byte_range(4, ByteRange::bounded(16, 32)),
        ])));

    let h0 = base.region_hash(&mask).unwrap();
    let h0_b3 = base.region_hash_with_alg(&mask, &Blake3Alg::new()).unwrap();
    let h0_k256 = base
        .region_hash_with_alg(&mask, &Keccak256Alg::new())
        .unwrap();

    let cache: DerivedCache<String> = DerivedCache::new();
    let evals = AtomicUsize::new(0);
    let (v0, hit0, k0) = cache
        .memoize_for_mask(&base, &mask, || -> Result<String, ()> {
            evals.fetch_add(1, Ordering::SeqCst);
            Ok("derived-v0".to_string())
        })
        .unwrap();
    assert!(!hit0);
    assert_eq!(k0, h0);
    assert_eq!(evals.load(Ordering::SeqCst), 1);

    // Mutate everything strictly OUTSIDE `mask`:
    // - sibling Radix16V1 key 40
    // - untouched bytes 0..16 of key 5 (mask only reads 64..72)
    // - sibling scalar field 2
    // - sibling nested field 3.2
    // - untouched bytes 100..200 of field 4 (mask only reads 16..32)
    // - newly added unrelated field 99
    let mut mutated_page5 = vec![0xEE; 256];
    mutated_page5[64..72].copy_from_slice(&(5u64 * 10).to_le_bytes());
    let mut mutated_f4: Vec<u8> = (0u8..=255).collect();
    for b in &mut mutated_f4[100..200] {
        *b ^= 0xFF;
    }
    let mutated = base
        .fork(&diff(vec![
            (
                FieldPath::new(vec![PathStep::key(1, 40u64)]),
                EditOp::Set(FieldValue::bytes(vec![0x99; 256])),
            ),
            (
                FieldPath::new(vec![PathStep::key(1, 5u64)]),
                EditOp::Set(FieldValue::bytes(mutated_page5)),
            ),
            (
                FieldPath::new(vec![PathStep::field(2)]),
                EditOp::Set(FieldValue::Scalar(Scalar::Uint64(999_999))),
            ),
            (
                FieldPath::new(vec![PathStep::field(3), PathStep::field(2)]),
                EditOp::Set(FieldValue::Scalar(Scalar::Uint64(888))),
            ),
            (
                FieldPath::new(vec![PathStep::field(4)]),
                EditOp::Set(FieldValue::bytes(mutated_f4)),
            ),
            (
                FieldPath::new(vec![PathStep::field(99)]),
                EditOp::Set(FieldValue::string("brand-new-sibling")),
            ),
        ]))
        .unwrap();

    assert_ne!(base.tree_hash(), mutated.tree_hash());
    assert_eq!(mutated.region_hash(&mask).unwrap(), h0);
    assert_eq!(
        mutated
            .region_hash_with_alg(&mask, &Blake3Alg::new())
            .unwrap(),
        h0_b3
    );
    assert_eq!(
        mutated
            .region_hash_with_alg(&mask, &Keccak256Alg::new())
            .unwrap(),
        h0_k256
    );

    // DerivedCache hits with zero recomputation and identical Arc pointer.
    let (v1, hit1, k1) = cache
        .memoize_for_mask(&mutated, &mask, || -> Result<String, ()> {
            evals.fetch_add(1, Ordering::SeqCst);
            Ok("should-not-run".to_string())
        })
        .unwrap();
    assert!(hit1);
    assert_eq!(k1, h0);
    assert!(Arc::ptr_eq(&v0, &v1));
    assert_eq!(evals.load(Ordering::SeqCst), 1);

    // Now mutate a single byte INSIDE `mask` (byte 65 of key 5) -> hash MUST change & miss.
    let mut dirty_page5 = vec![0xEE; 256];
    dirty_page5[64..72].copy_from_slice(&(5u64 * 10).to_le_bytes());
    dirty_page5[65] ^= 0x01;
    let dirty = mutated
        .fork(&diff(vec![(
            FieldPath::new(vec![PathStep::key(1, 5u64)]),
            EditOp::Set(FieldValue::bytes(dirty_page5)),
        )]))
        .unwrap();
    let h_dirty = dirty.region_hash(&mask).unwrap();
    assert_ne!(h_dirty, h0);

    let (v2, hit2, k2) = cache
        .memoize_for_mask(&dirty, &mask, || -> Result<String, ()> {
            evals.fetch_add(1, Ordering::SeqCst);
            Ok("derived-v2".to_string())
        })
        .unwrap();
    assert!(!hit2);
    assert_eq!(k2, h_dirty);
    assert_eq!(*v2, "derived-v2");
    assert_eq!(evals.load(Ordering::SeqCst), 2);
}

#[test]
fn region_hash_exclusion_masks_and_absent_parent_invariance() {
    let base = msg([
        (1, FieldValue::Scalar(Scalar::Uint64(1))),
        (2, FieldValue::Scalar(Scalar::Uint64(2))),
        (3, FieldValue::Scalar(Scalar::Uint64(3))),
    ]);

    // Root minus field 2.
    let mask_no_f2 = RegionMask::all().difference(&RegionMask::from_path(&FieldPath::new(vec![
        PathStep::field(2),
    ])));

    let h0 = base.region_hash(&mask_no_f2).unwrap();
    let mut_f2 = base
        .fork(&diff(vec![(
            FieldPath::new(vec![PathStep::field(2)]),
            EditOp::Set(FieldValue::Scalar(Scalar::Uint64(999))),
        )]))
        .unwrap();
    assert_eq!(mut_f2.region_hash(&mask_no_f2).unwrap(), h0);

    let mut_f3 = base
        .fork(&diff(vec![(
            FieldPath::new(vec![PathStep::field(3)]),
            EditOp::Set(FieldValue::Scalar(Scalar::Uint64(333))),
        )]))
        .unwrap();
    assert_ne!(mut_f3.region_hash(&mask_no_f2).unwrap(), h0);

    // Absent nested path `#5.#1`: adding sibling `#5.#2` must NOT change region_hash(`#5.#1`).
    let mask_nested = RegionMask::from_path(&FieldPath::new(vec![
        PathStep::field(5),
        PathStep::field(1),
    ]));
    let h_absent = base.region_hash(&mask_nested).unwrap();
    let with_sibling_only = base
        .fork(&diff(vec![(
            FieldPath::new(vec![PathStep::field(5)]),
            EditOp::Set(hot_msg([(2, FieldValue::Scalar(Scalar::Uint64(77)))])),
        )]))
        .unwrap();
    assert_eq!(
        with_sibling_only.region_hash(&mask_nested).unwrap(),
        h_absent
    );

    // Setting `#5.#1` changes it.
    let with_target = with_sibling_only
        .fork(&diff(vec![(
            FieldPath::new(vec![PathStep::field(5), PathStep::field(1)]),
            EditOp::Set(FieldValue::Scalar(Scalar::Uint64(55))),
        )]))
        .unwrap();
    assert_ne!(with_target.region_hash(&mask_nested).unwrap(), h_absent);
}

// ── 3. Hot-vs-Cold Parity & Zero Sibling / Zero Boundary-Leaf Fetches ───────

#[test]
fn region_hash_hot_vs_cold_parity_and_minimal_store_fetches() {
    // Construct a tree with:
    // - field 1: `spine_msg` (partially covered by mask):
    //     - 1.1: `covered_leaf_msg` (WHOLLY covered -> cold boundary hash O(1), NEVER fetched!)
    //     - 1.2: `sibling_leaf_msg` (DISJOINT -> NEVER fetched!)
    //     - 1.3: `covered_cold_bytes` (16 KiB, WHOLLY covered -> cold digest O(1), NEVER fetched!)
    // - field 2: `disjoint_branch_msg` (DISJOINT subtree -> NEVER fetched!)
    // - field 3: 64-entry `Radix16V1` `MerkleMap` of nested `Message`s (only key 7 wholly covered ->
    //            only spine PA3X + PA3B path to key 7 fetched; key 7's Message leaf NEVER fetched;
    //            sibling PA3B buckets NEVER fetched!)
    // - field 4: 32 KiB `Bytes` (8 × 4 KiB chunks) queried on `[bytes 4096..4160]` (chunk 1 only!)
    // - field 5: `Repeated` above COLLECTION_THRESHOLD (WHOLLY covered -> `ColdRepeated` O(1)!)
    // - field 6: `Repeated` above COLLECTION_THRESHOLD (partially covered index 2!)
    let covered_leaf = msg([
        (1, FieldValue::Scalar(Scalar::Uint64(111))),
        (2, FieldValue::bytes(vec![0x11; 2048])),
    ]);
    let sibling_leaf = msg([
        (1, FieldValue::Scalar(Scalar::Uint64(222))),
        (2, FieldValue::bytes(vec![0x22; 2048])),
    ]);
    let disjoint_branch = msg([
        (1, FieldValue::Scalar(Scalar::Uint64(333))),
        (2, hot_msg([(1, FieldValue::bytes(vec![0x33; 4096]))])),
    ]);
    let covered_large_bytes = Bytes::from(vec![0x44; 16 * 1024]);

    let mut mm_entries = BTreeMap::new();
    let mut key7_msg_arc: Option<ProtoArc> = None;
    let mut key42_msg_arc: Option<ProtoArc> = None;
    for i in 0u64..64 {
        let entry_arc = msg([
            (1, FieldValue::Scalar(Scalar::Uint64(i * 100))),
            (2, FieldValue::bytes(vec![(i as u8).wrapping_add(1); 1024])),
        ]);
        if i == 7 {
            key7_msg_arc = Some(entry_arc.clone());
        }
        if i == 42 {
            key42_msg_arc = Some(entry_arc.clone());
        }
        mm_entries.insert(
            MapKey::Uint(i),
            FieldValue::Message(NodeRef::Hot(Arc::clone(entry_arc.root()))),
        );
    }
    let mm = MerkleMap::from_entries(mm_entries).unwrap();

    let mut chunked_blob = vec![0u8; 32 * 1024];
    for (idx, b) in chunked_blob.iter_mut().enumerate() {
        *b = ((idx / 4096) as u8)
            .wrapping_mul(17)
            .wrapping_add((idx % 251) as u8);
    }

    let list_len = COLLECTION_THRESHOLD + 8;
    let whole_list: Vec<FieldValue> = (0..list_len)
        .map(|i| FieldValue::Scalar(Scalar::Uint64(i as u64)))
        .collect();
    let partial_list: Vec<FieldValue> = (0..list_len)
        .map(|i| FieldValue::Scalar(Scalar::Uint64((i as u64) * 10)))
        .collect();

    let hot_arc = msg([
        (
            1,
            hot_msg([
                (
                    1,
                    FieldValue::Message(NodeRef::Hot(Arc::clone(covered_leaf.root()))),
                ),
                (
                    2,
                    FieldValue::Message(NodeRef::Hot(Arc::clone(sibling_leaf.root()))),
                ),
                (3, FieldValue::Bytes(covered_large_bytes.clone())),
            ]),
        ),
        (
            2,
            FieldValue::Message(NodeRef::Hot(Arc::clone(disjoint_branch.root()))),
        ),
        (3, FieldValue::MerkleMap(Arc::new(mm))),
        (4, FieldValue::Bytes(Bytes::from(chunked_blob))),
        (5, FieldValue::repeated(whole_list)),
        (6, FieldValue::repeated(partial_list)),
    ])
    .with_map_scheme(radix_scheme())
    .unwrap();

    let mask = RegionMask::from_path(&FieldPath::new(vec![
        PathStep::field(1),
        PathStep::field(1),
    ]))
    .union(&RegionMask::from_path(&FieldPath::new(vec![
        PathStep::field(1),
        PathStep::field(3),
    ])))
    .union(&RegionMask::from_path(&FieldPath::new(vec![
        PathStep::key(3, 7u64),
    ])))
    .union(&RegionMask::from_path(&FieldPath::new(vec![
        PathStep::byte_range(4, ByteRange::bounded(4096, 4160)),
    ])))
    .union(&RegionMask::from_path(&FieldPath::new(vec![
        PathStep::field(5),
    ])))
    .union(&RegionMask::from_path(&FieldPath::new(vec![
        PathStep::index(6, 2),
    ])));

    let opts = DecodeOptions::untrusted().with_map_scheme(radix_scheme());

    for alg in [
        &Sha256Alg::new() as &dyn HasherAlg,
        &Blake3Alg::new(),
        &Keccak256Alg::new(),
    ] {
        let hot_digest = hot_arc.region_hash_with_alg(&mask, alg).unwrap();

        let store = MemStore::new();
        let root_hash = hot_arc.dehydrate_with(&[alg], &store).unwrap()[&alg.algorithm_id()];
        let cold_arc =
            ProtoArc::from_cold_with_alg(root_hash, alg, &store, &opts, RedactionMode::None)
                .unwrap();

        // Without a store, `region_hash_with_alg` MUST fail closed on the cold spine (`#1`).
        let err = cold_arc.region_hash_with_alg(&mask, alg).unwrap_err();
        assert!(
            matches!(err, ArcError::ColdNode(_)),
            "expected ColdNode error on cold spine, got {err:?}"
        );

        // Also verify fail-closed ColdBytes on a partial ByteRange alone.
        let range_only = RegionMask::from_path(&FieldPath::new(vec![PathStep::byte_range(
            4,
            ByteRange::bounded(4096, 4160),
        )]));
        let bytes_err = cold_arc.region_hash_with_alg(&range_only, alg).unwrap_err();
        assert!(
            matches!(bytes_err, ArcError::ColdBytes(_)),
            "expected ColdBytes error on partial ByteRange without store, got {bytes_err:?}"
        );

        // Also verify fail-closed ColdList on a partial repeated index alone.
        let list_idx_only = RegionMask::from_path(&FieldPath::new(vec![PathStep::index(6, 2)]));
        let list_err = cold_arc
            .region_hash_with_alg(&list_idx_only, alg)
            .unwrap_err();
        assert!(
            matches!(list_err, ArcError::ColdList(_)),
            "expected ColdList error on partial ColdRepeated without store, got {list_err:?}"
        );

        // With `RecordingBlockStore`, `region_hash_hydrating_with_alg` MUST equal `hot_digest`!
        let rec = RecordingBlockStore::new(&store);
        let cold_digest = cold_arc
            .region_hash_hydrating_with_alg(&mask, alg, &rec, &opts)
            .unwrap();
        assert_eq!(
            cold_digest,
            hot_digest,
            "hot vs cold region_hash parity mismatch for {:?}",
            alg.algorithm_id()
        );

        let fetched = rec.fetched_set();
        // NEVER fetched: fully-covered Cold boundary Message leaves!
        let covered_leaf_h = covered_leaf.root_hash(alg).unwrap();
        let key7_leaf_h = key7_msg_arc.as_ref().unwrap().root_hash(alg).unwrap();
        assert!(
            !fetched.contains(&covered_leaf_h),
            "fully-covered boundary leaf #1.#1 must NOT be fetched"
        );
        assert!(
            !fetched.contains(&key7_leaf_h),
            "fully-covered map boundary leaf #3[7u] must NOT be fetched"
        );

        // NEVER fetched: disjoint sibling subtrees!
        let sibling_leaf_h = sibling_leaf.root_hash(alg).unwrap();
        let disjoint_branch_h = disjoint_branch.root_hash(alg).unwrap();
        let key42_leaf_h = key42_msg_arc.as_ref().unwrap().root_hash(alg).unwrap();
        assert!(
            !fetched.contains(&sibling_leaf_h),
            "disjoint sibling #1.#2 must NOT be fetched"
        );
        assert!(
            !fetched.contains(&disjoint_branch_h),
            "disjoint sibling #2 must NOT be fetched"
        );
        assert!(
            !fetched.contains(&key42_leaf_h),
            "disjoint map sibling #3[42u] must NOT be fetched"
        );

        // NEVER fetched: fully-covered ColdBytes (#1.#3) and ColdRepeated (#5)!
        let covered_bytes_h = protoarc_rule::hash_bytes_chunk_tree_dyn(
            alg,
            &covered_large_bytes,
            hot_arc.root().chunk_config(),
        )
        .unwrap();
        assert!(
            !fetched.contains(&covered_bytes_h),
            "fully-covered ColdBytes #1.#3 must NOT be fetched"
        );
        if let Some(FieldValue::ColdRepeated(cold_list5)) = cold_arc.root().get_field(5) {
            let list5_h = cold_list5.get(alg.algorithm_id()).unwrap();
            assert!(
                !fetched.contains(&list5_h),
                "fully-covered ColdRepeated #5 must NOT be fetched"
            );
        } else {
            panic!("expected field 5 to be ColdRepeated");
        }

        // Verify chunk-selective cold reads on field 4 (32 KiB = 8 chunks, reading ONLY chunk 1):
        rec.clear_fetched();
        let hot_range = hot_arc.region_hash_with_alg(&range_only, alg).unwrap();
        let cold_range = cold_arc
            .region_hash_hydrating_with_alg(&range_only, alg, &rec, &opts)
            .unwrap();
        assert_eq!(cold_range, hot_range);
        // 8 chunks with arity 4: root (1) + level-2 node (1) + level-1 node for chunks 0..4 (1) +
        // chunk 1 leaf (1) = 4 fetches total (chunks 0, 2, 3, 4, 5, 6, 7 and right subtree NEVER read!).
        assert_eq!(
            rec.fetched_hashes().len(),
            4,
            "chunk-selective ByteRange read should fetch only 4 blocks (root + 2 internal + 1 leaf), got {}",
            rec.fetched_hashes().len()
        );
    }
}

// ── 4. Harvard Stele (code_root ⊥ data_root) + ClosureDigest + Fork Recombination ──

#[test]
fn harvard_stele_closure_digest_and_confluent_fork_recombination() {
    // Field 1: `code_root` (Radix16V1 map of 64 code pages; RX_reachable = {0, 1})
    // Field 2: `ro_root`   (RO constant pool; RO_reachable = field 2.1)
    // Field 3: `data_root` (RW state map; R_f = key 10, scratch = key 99)
    let mut code_pages = BTreeMap::new();
    for p in 0u64..64 {
        code_pages.insert(
            MapKey::Uint(p),
            FieldValue::bytes(vec![(p as u8).wrapping_mul(3).wrapping_add(1); 128]),
        );
    }
    let mut data_pages = BTreeMap::new();
    for p in 0u64..64 {
        data_pages.insert(MapKey::Uint(p), FieldValue::Scalar(Scalar::Uint64(p * 10)));
    }

    let stele = msg([
        (
            1,
            FieldValue::MerkleMap(Arc::new(MerkleMap::from_entries(code_pages).unwrap())),
        ),
        (
            2,
            hot_msg([
                (1, FieldValue::Scalar(Scalar::Uint64(0xCAFE))), // RO_reachable
                (2, FieldValue::Scalar(Scalar::Uint64(0xBEEF))), // RO_unreachable
            ]),
        ),
        (
            3,
            FieldValue::MerkleMap(Arc::new(MerkleMap::from_entries(data_pages).unwrap())),
        ),
    ])
    .with_map_scheme(radix_scheme())
    .unwrap();

    let rx_reachable = RegionMask::from_path(&FieldPath::new(vec![PathStep::key(1, 0u64)])).union(
        &RegionMask::from_path(&FieldPath::new(vec![PathStep::key(1, 1u64)])),
    );
    let ro_reachable = RegionMask::from_path(&FieldPath::new(vec![
        PathStep::field(2),
        PathStep::field(1),
    ]));
    let r_f = RegionMask::from_path(&FieldPath::new(vec![PathStep::key(3, 10u64)]));

    // Unified ClosureDigest + input demand: RX_reachable ∪ RO_reachable ∪ R_f.
    let demand = rx_reachable.union(&ro_reachable).union(&r_f);

    let cache: DerivedCache<u64> = DerivedCache::new();
    let evals = AtomicUsize::new(0);
    let eval_stele = |arc: &ProtoArc| -> Result<(Arc<u64>, bool, TreeHash), MemoizeError<()>> {
        cache.memoize_for_mask(arc, &demand, || {
            let n = evals.fetch_add(1, Ordering::SeqCst) as u64 + 1;
            let x = match arc
                .get(&FieldPath::new(vec![PathStep::key(3, 10u64)]))
                .unwrap()
                .unwrap()
            {
                FieldValue::Scalar(Scalar::Uint64(v)) => *v,
                _ => 0,
            };
            Ok(x * 1_000 + n)
        })
    };

    let (out0, hit0, key0) = eval_stele(&stele).unwrap();
    assert!(!hit0);
    assert_eq!(evals.load(Ordering::SeqCst), 1);

    // 1. Mutate UNREACHABLE code page (page 50), UNREACHABLE RO constant (2.2), and UNRELATED
    //    RW scratch key (3[55u]) -> ClosureDigest + input unchanged -> CACHE HIT!
    let untouched_mut = stele
        .fork(&diff(vec![
            (
                FieldPath::new(vec![PathStep::key(1, 50u64)]),
                EditOp::Set(FieldValue::bytes(vec![0xFF; 128])),
            ),
            (
                FieldPath::new(vec![PathStep::field(2), PathStep::field(2)]),
                EditOp::Set(FieldValue::Scalar(Scalar::Uint64(0xDEAD))),
            ),
            (
                FieldPath::new(vec![PathStep::key(3, 55u64)]),
                EditOp::Set(FieldValue::Scalar(Scalar::Uint64(999_999))),
            ),
        ]))
        .unwrap();
    assert_ne!(stele.tree_hash(), untouched_mut.tree_hash());
    let (out1, hit1, key1) = eval_stele(&untouched_mut).unwrap();
    assert!(hit1);
    assert_eq!(key1, key0);
    assert!(Arc::ptr_eq(&out0, &out1));
    assert_eq!(evals.load(Ordering::SeqCst), 1);

    // 2. Mutate REACHABLE code page (page 1) -> ClosureDigest changes -> MISS!
    let code_mut = untouched_mut
        .fork(&diff(vec![(
            FieldPath::new(vec![PathStep::key(1, 1u64)]),
            EditOp::Set(FieldValue::bytes(vec![0x77; 128])),
        )]))
        .unwrap();
    let (_, hit2, key2) = eval_stele(&code_mut).unwrap();
    assert!(!hit2);
    assert_ne!(key2, key0);
    assert_eq!(evals.load(Ordering::SeqCst), 2);

    // 3. Mutate RO_reachable constant (2.1) -> ClosureDigest changes -> MISS!
    let ro_mut = code_mut
        .fork(&diff(vec![(
            FieldPath::new(vec![PathStep::field(2), PathStep::field(1)]),
            EditOp::Set(FieldValue::Scalar(Scalar::Uint64(0x1234))),
        )]))
        .unwrap();
    let (_, hit3, key3) = eval_stele(&ro_mut).unwrap();
    assert!(!hit3);
    assert_ne!(key3, key2);
    assert_eq!(evals.load(Ordering::SeqCst), 3);

    // 4. Mutate RW input leaf (3[10u]) -> digest changes -> MISS!
    let rw_mut = ro_mut
        .fork(&diff(vec![(
            FieldPath::new(vec![PathStep::key(3, 10u64)]),
            EditOp::Set(FieldValue::Scalar(Scalar::Uint64(42))),
        )]))
        .unwrap();
    let (_, hit4, key4) = eval_stele(&rw_mut).unwrap();
    assert!(!hit4);
    assert_ne!(key4, key3);
    assert_eq!(evals.load(Ordering::SeqCst), 4);

    // 5. Confluent Fork Recombination:
    //    Fork A and Fork B diverge along different histories (different scratch mutations),
    //    then both converge to `3[10u] = 777` on the same code/RO closure.
    let fork_a = ro_mut
        .fork(&diff(vec![
            (
                FieldPath::new(vec![PathStep::key(3, 20u64)]),
                EditOp::Set(FieldValue::Scalar(Scalar::Uint64(1111))),
            ),
            (
                FieldPath::new(vec![PathStep::key(3, 10u64)]),
                EditOp::Set(FieldValue::Scalar(Scalar::Uint64(777))),
            ),
        ]))
        .unwrap();
    let fork_b = ro_mut
        .fork(&diff(vec![
            (
                FieldPath::new(vec![PathStep::key(3, 21u64)]),
                EditOp::Set(FieldValue::Scalar(Scalar::Uint64(2222))),
            ),
            (
                FieldPath::new(vec![PathStep::key(3, 10u64)]),
                EditOp::Set(FieldValue::Scalar(Scalar::Uint64(777))),
            ),
        ]))
        .unwrap();
    assert_ne!(fork_a.tree_hash(), fork_b.tree_hash());
    assert_eq!(
        fork_a.region_hash(&demand).unwrap(),
        fork_b.region_hash(&demand).unwrap()
    );

    let (val_a, hit_a, key_a) = eval_stele(&fork_a).unwrap();
    let (val_b, hit_b, key_b) = eval_stele(&fork_b).unwrap();
    assert!(!hit_a);
    assert!(hit_b, "convergent fork B must hit fork A's memoized entry");
    assert_eq!(key_a, key_b);
    assert!(Arc::ptr_eq(&val_a, &val_b));
    assert_eq!(evals.load(Ordering::SeqCst), 5);
}

// ── 5. 16-Thread Singleflight Coalescing, Error Propagation & Panic Recovery ─

#[test]
fn derived_cache_16_thread_singleflight_coalescing() {
    const THREADS: usize = 16;

    let arc = msg([(1, FieldValue::Scalar(Scalar::Uint64(12345)))]);
    let mask = RegionMask::from_path(&FieldPath::new(vec![PathStep::field(1)]));
    let region_key = arc.region_hash(&mask).unwrap();

    let cache = Arc::new(DerivedCache::<Vec<u64>>::new());
    let eval_count = Arc::new(AtomicUsize::new(0));
    let barrier = Arc::new(Barrier::new(THREADS));

    let results: Vec<(Arc<Vec<u64>>, bool)> = std::thread::scope(|s| {
        let handles: Vec<_> = (0..THREADS)
            .map(|_| {
                let cache = Arc::clone(&cache);
                let eval_count = Arc::clone(&eval_count);
                let barrier = Arc::clone(&barrier);
                s.spawn(move || {
                    barrier.wait();
                    cache
                        .get_or_compute_by_region(
                            region_key,
                            || -> Result<Vec<u64>, &'static str> {
                                eval_count.fetch_add(1, Ordering::SeqCst);
                                std::thread::sleep(Duration::from_millis(25));
                                Ok(vec![1, 2, 3, 4, 5])
                            },
                        )
                        .unwrap()
                })
            })
            .collect();
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    });

    assert_eq!(
        eval_count.load(Ordering::SeqCst),
        1,
        "exactly ONE thread must execute compute across 16 concurrent callers"
    );
    let misses = results.iter().filter(|(_, hit)| !*hit).count();
    let hits = results.iter().filter(|(_, hit)| *hit).count();
    assert_eq!(misses, 1);
    assert_eq!(hits, THREADS - 1);

    let first = &results[0].0;
    for (val, _) in &results {
        assert!(
            Arc::ptr_eq(first, val),
            "all 16 threads must share the exact same Arc<V> instance"
        );
    }
    assert_eq!(cache.region_len(), 1);
    assert_eq!(cache.region_misses(), 1);
    assert_eq!(cache.region_hits(), (THREADS - 1) as u64);
    assert!(cache.region_coalesced() > 0);
    assert!(Arc::ptr_eq(
        first,
        &cache.get_by_region(region_key).unwrap()
    ));
}

#[test]
fn derived_cache_singleflight_error_propagation_without_deadlock() {
    const THREADS: usize = 16;

    let key = TreeHash::sha256([0x5A; 32]);
    let cache = Arc::new(DerivedCache::<u64>::new());
    let barrier = Arc::new(Barrier::new(THREADS));

    let outcomes: Vec<Result<(Arc<u64>, bool), &'static str>> = std::thread::scope(|s| {
        let handles: Vec<_> = (0..THREADS)
            .map(|_| {
                let cache = Arc::clone(&cache);
                let barrier = Arc::clone(&barrier);
                s.spawn(move || {
                    barrier.wait();
                    cache.get_or_compute_by_region(key, || {
                        std::thread::sleep(Duration::from_millis(2));
                        Err("compute-failed")
                    })
                })
            })
            .collect();
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    });

    assert_eq!(outcomes.len(), THREADS);
    for r in outcomes {
        assert_eq!(r, Err("compute-failed"));
    }
    assert!(cache.get_by_region(key).is_none());

    // Subsequent call after errors must cleanly compute and cache without stale in-flight state.
    let (val, hit) = cache
        .get_or_compute_by_region(key, || -> Result<u64, &'static str> { Ok(99) })
        .unwrap();
    assert!(!hit);
    assert_eq!(*val, 99);
    let (val2, hit2) = cache
        .get_or_compute_by_region(key, || -> Result<u64, &'static str> { Ok(100) })
        .unwrap();
    assert!(hit2);
    assert!(Arc::ptr_eq(&val, &val2));
}

#[test]
fn derived_cache_singleflight_panic_recovery_without_deadlock() {
    const THREADS: usize = 8;

    let key = TreeHash::sha256([0xA5; 32]);
    let cache = Arc::new(DerivedCache::<u64>::new());
    let barrier = Arc::new(Barrier::new(THREADS));
    let first_entered = Arc::new(AtomicUsize::new(0));
    let success_evals = Arc::new(AtomicUsize::new(0));

    type ThreadOutcome = std::thread::Result<Result<(Arc<u64>, bool), ()>>;
    let outcomes: Vec<ThreadOutcome> = std::thread::scope(|s| {
        let handles: Vec<_> = (0..THREADS)
            .map(|_| {
                let cache = Arc::clone(&cache);
                let barrier = Arc::clone(&barrier);
                let first_entered = Arc::clone(&first_entered);
                let success_evals = Arc::clone(&success_evals);
                s.spawn(move || {
                    barrier.wait();
                    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        cache.get_or_compute_by_region(key, || {
                            if first_entered.fetch_add(1, Ordering::SeqCst) == 0 {
                                std::thread::sleep(Duration::from_millis(15));
                                panic!("simulated leader panic");
                            }
                            success_evals.fetch_add(1, Ordering::SeqCst);
                            std::thread::sleep(Duration::from_millis(10));
                            Ok(4242)
                        })
                    }))
                })
            })
            .collect();
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    });

    let panicked = outcomes.iter().filter(|r| r.is_err()).count();
    let succeeded: Vec<(Arc<u64>, bool)> = outcomes
        .into_iter()
        .filter_map(|r| r.ok())
        .map(|r| r.unwrap())
        .collect();
    assert_eq!(panicked, 1, "exactly one leader should panic");
    assert_eq!(succeeded.len(), THREADS - 1);
    assert_eq!(
        success_evals.load(Ordering::SeqCst),
        1,
        "after leader panic, exactly one recovered leader should compute the result"
    );
    let first = &succeeded[0].0;
    for (v, _) in &succeeded {
        assert_eq!(**v, 4242);
        assert!(Arc::ptr_eq(first, v));
    }
}

#[test]
fn derived_cache_region_insert_remove_and_capacity_eviction() {
    let cache: DerivedCache<u64> = DerivedCache::with_max_entries(2);
    let k1 = TreeHash::sha256([1; 32]);
    let k2 = TreeHash::sha256([2; 32]);
    let k3 = TreeHash::sha256([3; 32]);

    cache.insert_by_region(k1, Arc::new(10));
    cache.insert_by_region(k2, Arc::new(20));
    // Touch k1 so k2 becomes LRU.
    assert_eq!(*cache.get_by_region(k1).unwrap(), 10);
    // Inserting k3 evicts k2.
    cache.insert_by_region(k3, Arc::new(30));

    assert_eq!(cache.region_len(), 2);
    assert!(cache.get_by_region(k1).is_some());
    assert!(cache.get_by_region(k2).is_none());
    assert!(cache.get_by_region(k3).is_some());
    assert_eq!(*cache.remove_by_region(k1).unwrap(), 10);
    assert_eq!(cache.region_len(), 1);
}

#[test]
fn memoize_for_mask_hydrating_cold_harvard_stele() {
    let mut code_pages = BTreeMap::new();
    for p in 0u64..32 {
        code_pages.insert(
            MapKey::Uint(p),
            FieldValue::bytes(vec![(p as u8).wrapping_add(5); 4096]),
        );
    }
    let mut data_pages = BTreeMap::new();
    for p in 0u64..32 {
        data_pages.insert(
            MapKey::Uint(p),
            FieldValue::bytes(vec![(p as u8).wrapping_mul(7); 4096]),
        );
    }
    let hot_stele = msg([
        (
            1,
            FieldValue::MerkleMap(Arc::new(MerkleMap::from_entries(code_pages).unwrap())),
        ),
        (
            2,
            FieldValue::MerkleMap(Arc::new(MerkleMap::from_entries(data_pages).unwrap())),
        ),
    ])
    .with_map_scheme(radix_scheme())
    .unwrap();

    let demand = RegionMask::from_path(&FieldPath::new(vec![PathStep::key(1, 0u64)])).union(
        &RegionMask::from_path(&FieldPath::new(vec![PathStep::key(2, 3u64)])),
    );

    let store = MemStore::new();
    let sha = Sha256Alg::new();
    let root_hash = hot_stele.dehydrate_with(&[&sha], &store).unwrap()[&sha.algorithm_id()];
    let opts = DecodeOptions::untrusted().with_map_scheme(radix_scheme());
    let cold_stele =
        ProtoArc::from_cold_with_alg(root_hash, &sha, &store, &opts, RedactionMode::None).unwrap();

    // Without a store, memoize_for_mask fails closed with MemoizeError::RegionHash(ColdNode).
    let cache: DerivedCache<usize> = DerivedCache::new();
    let err = cache
        .memoize_for_mask(&cold_stele, &demand, || -> Result<usize, ()> { Ok(1) })
        .unwrap_err();
    assert!(matches!(
        err,
        MemoizeError::RegionHash(ArcError::ColdNode(_))
    ));

    // Hydrating memoization succeeds on the cold tree and matches the hot digest.
    let rec = RecordingBlockStore::new(&store);
    let (v_cold, hit_cold, k_cold) = cache
        .memoize_for_mask_hydrating(
            &cold_stele,
            &demand,
            &rec,
            &opts,
            || -> Result<usize, ()> { Ok(42) },
        )
        .unwrap();
    assert!(!hit_cold);
    assert_eq!(k_cold, hot_stele.region_hash(&demand).unwrap());

    // Calling again on the HOT tree hits the exact cached entry computed from the COLD tree!
    let (v_hot, hit_hot, k_hot) = cache
        .memoize_for_mask(&hot_stele, &demand, || -> Result<usize, ()> { Ok(999) })
        .unwrap();
    assert!(hit_hot);
    assert_eq!(k_hot, k_cold);
    assert!(Arc::ptr_eq(&v_cold, &v_hot));

    // Neither the unreachable code page 25 nor the covered 4 KiB leaf bytes of code page 0 were fetched!
    let fetched = rec.fetched_set();
    let cfg = hot_stele.root().chunk_config();
    let page0_bytes_h =
        protoarc_rule::hash_bytes_chunk_tree_dyn(&sha, &vec![5u8; 4096], cfg).unwrap();
    let page25_bytes_h =
        protoarc_rule::hash_bytes_chunk_tree_dyn(&sha, &vec![30u8; 4096], cfg).unwrap();
    assert!(!fetched.contains(&page0_bytes_h));
    assert!(!fetched.contains(&page25_bytes_h));
}

#[test]
fn region_hash_multi_range_bytes_and_string_hot_cold_parity() {
    let raw_bytes: Vec<u8> = (0..10_000).map(|i| (i % 251) as u8).collect();
    let raw_string: String = (0..10_000)
        .map(|i| (b'a' + (i % 26) as u8) as char)
        .collect();
    let mut inline_map = BTreeMap::new();
    inline_map.insert(
        MapKey::String("alpha".into()),
        FieldValue::bytes(raw_bytes.clone()),
    );
    inline_map.insert(
        MapKey::String("beta".into()),
        FieldValue::bytes(vec![0xCC; 8192]),
    );

    let hot = msg([
        (1, FieldValue::bytes(raw_bytes)),
        (2, FieldValue::string(raw_string)),
        (3, FieldValue::map(inline_map)),
    ]);

    // Multi-interval + exclusion mask:
    // - field 1: [0..8192) \ [1000..5000)  => [0..1000) ∪ [5000..8192)
    // - field 2: [6000..∞) (open-ended tail)
    // - field 3["alpha"]: [bytes 4090..4110] (crosses chunk 0/1 boundary!)
    let f1_mask = RegionMask::from_path(&FieldPath::new(vec![PathStep::byte_range(
        1,
        ByteRange::bounded(0, 8192),
    )]))
    .difference(&RegionMask::from_path(&FieldPath::new(vec![
        PathStep::byte_range(1, ByteRange::bounded(1000, 5000)),
    ])));
    let f2_mask = RegionMask::from_path(&FieldPath::new(vec![PathStep::byte_range(
        2,
        ByteRange::from(6000),
    )]));
    let f3_mask = RegionMask::from_path(&FieldPath::new(vec![
        PathStep::key(3, "alpha").with_byte_range(ByteRange::bounded(4090, 4110)),
    ]));
    let mask = f1_mask.union(&f2_mask).union(&f3_mask);

    let sha = Sha256Alg::new();
    let store = MemStore::new();
    let root_hash = hot.dehydrate_with(&[&sha], &store).unwrap()[&sha.algorithm_id()];
    let opts = DecodeOptions::untrusted();
    let cold =
        ProtoArc::from_cold_with_alg(root_hash, &sha, &store, &opts, RedactionMode::None).unwrap();

    let h_hot = hot.region_hash(&mask).unwrap();
    let h_cold = cold.region_hash_hydrating(&mask, &store, &opts).unwrap();
    assert_eq!(h_hot, h_cold);

    // Mutate inside the excluded hole [1000..5000) of field 1 and sibling key "beta" of field 3:
    // region_hash MUST remain bit-identical!
    let mut patched_f1: Vec<u8> = (0..10_000).map(|i| (i % 251) as u8).collect();
    for b in &mut patched_f1[1000..5000] {
        *b ^= 0xAA;
    }
    let hot2 = hot
        .fork(&diff(vec![
            (
                FieldPath::new(vec![PathStep::field(1)]),
                EditOp::Set(FieldValue::bytes(patched_f1)),
            ),
            (
                FieldPath::new(vec![PathStep::key(3, "beta")]),
                EditOp::Set(FieldValue::bytes(vec![0xDD; 8192])),
            ),
        ]))
        .unwrap();
    assert_eq!(hot2.region_hash(&mask).unwrap(), h_hot);
}

#[test]
fn bounded_region_memo_preserves_cut_pinned_entries_under_lru_overflow() {
    let sha = Sha256Alg::new();
    let rh1 = sha.hash_parts(&[b"region-1"]);
    let rh2 = sha.hash_parts(&[b"region-2"]);
    let rh3 = sha.hash_parts(&[b"region-3"]);

    let mut cache: DerivedCache<u64> = DerivedCache::with_max_entries(2);
    cache.pin_cut(10, rh1);
    cache.pin_cut(20, rh1);

    let (v1, hit1) = cache
        .get_or_compute_by_region(rh1, || Ok::<u64, ()>(111))
        .unwrap();
    assert_eq!((*v1, hit1), (111, false));

    let (v2, hit2) = cache
        .get_or_compute_by_region(rh2, || Ok::<u64, ()>(222))
        .unwrap();
    assert_eq!((*v2, hit2), (222, false));

    // Inserting a 3rd entry overflows capacity 2: `rh1` is oldest by LRU clock,
    // but Cut 10 and Cut 20 pin `rh1`, so unpinned `rh2` MUST be evicted instead!
    let (v3, hit3) = cache
        .get_or_compute_by_region(rh3, || Ok::<u64, ()>(333))
        .unwrap();
    assert_eq!((*v3, hit3), (333, false));
    assert_eq!(cache.get_by_region(rh1).as_deref(), Some(&111));
    assert_eq!(cache.get_by_region(rh2), None);
    assert_eq!(cache.get_by_region(rh3).as_deref(), Some(&333));

    // Releasing only Cut 10 keeps `rh1` pinned by Cut 20 across another capacity insertion.
    assert_eq!(cache.release_cut(10), 0);
    let rh4 = sha.hash_parts(&[b"region-4"]);
    cache.insert_by_region(rh4, Arc::new(444));
    assert_eq!(cache.get_by_region(rh1).as_deref(), Some(&111));
    assert_eq!(cache.get_by_region(rh3), None);
    assert_eq!(cache.get_by_region(rh4).as_deref(), Some(&444));

    // Releasing Cut 20 drops `rh1`'s pin count to 0 and reclaims `rh1` immediately.
    assert_eq!(cache.release_cut(20), 1);
    assert_eq!(cache.get_by_region(rh1), None);
}
