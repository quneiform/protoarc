// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Regression tests for custom `MapScheme::Radix16V1 { threshold }` (especially `threshold: 0`
//! with `<= 16` entries) across:
//! 1. `StorageProvider::reclaim_unreachable` / `extract_protoarc_children` (zero manual GC edges).
//! 2. Mixed-threshold blocks coexisting in one `StorageProvider`.
//! 3. `hydrate_region` on cold `threshold: 0` trees with nested `threshold: 0` child nodes.
//! 4. `project_regional_hold` descending into cold `threshold: 0` Cut roots with `<= 16` entries.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use protoarc_rule::{MapKey, MapScheme, RedactionMode, Scalar, Sha256Alg, TreeHash};
use protoarc_tree::provider::extract_protoarc_children;
use protoarc_tree::{
    BlockReader, BlockStore, BorrowedBlock, DecodeOptions, FieldPath, FieldValue, MemProvider,
    MemStore, MerkleMap, NodeRef, PathStep, ProtoArc, ProtoNode, PublishedManifest, ReclaimOptions,
    RegionMask, StorageProvider, StoreError, Subscript, SyncMode, VerifyMode, WriteTransaction,
    hydrate_region, project_regional_hold,
};

struct RecordingStore {
    inner: MemStore,
    recorded: Mutex<Vec<(TreeHash, Arc<[u8]>)>>,
}

impl RecordingStore {
    fn new() -> Self {
        Self {
            inner: MemStore::new(),
            recorded: Mutex::new(Vec::new()),
        }
    }

    fn blocks(&self) -> Vec<(TreeHash, Arc<[u8]>)> {
        self.recorded.lock().unwrap().clone()
    }
}

impl BlockStore for RecordingStore {
    fn put(&self, hash: TreeHash, bytes: Arc<[u8]>) -> Result<(), StoreError> {
        self.inner.put(hash, Arc::clone(&bytes))?;
        self.recorded.lock().unwrap().push((hash, bytes));
        Ok(())
    }

    fn get(&self, hash: &TreeHash) -> Result<Option<Arc<[u8]>>, StoreError> {
        BlockStore::get(&self.inner, hash)
    }

    fn contains(&self, hash: &TreeHash) -> Result<bool, StoreError> {
        BlockStore::contains(&self.inner, hash)
    }
}

struct ReadOnlySnapStore<'a, R: BlockReader>(&'a R);

impl<R: BlockReader> BlockStore for ReadOnlySnapStore<'_, R> {
    fn get(&self, hash: &TreeHash) -> Result<Option<Arc<[u8]>>, StoreError> {
        self.0.get(hash)
    }

    fn put(&self, _hash: TreeHash, _bytes: Arc<[u8]>) -> Result<(), StoreError> {
        unreachable!("read-only snapshot store")
    }
}

fn build_threshold_zero_cut(count: usize, payload_len: usize) -> ProtoArc {
    let mut mm = MerkleMap::empty();
    for i in 0..count {
        let mut thing_fields = BTreeMap::new();
        thing_fields.insert(1, FieldValue::Scalar(Scalar::Uint64(i as u64)));
        let blob = vec![(i as u8).wrapping_mul(37).wrapping_add(11); payload_len];
        thing_fields.insert(2, FieldValue::Bytes(Bytes::from(blob)));

        // Nested threshold: 0 MerkleMap inside the Thing (2 entries <= 16) to test recursive
        // cold child hydration and GC reachability across nested threshold: 0 nodes.
        let mut nested_mm = MerkleMap::empty();
        nested_mm = nested_mm
            .insert(
                MapKey::String("alpha".into()),
                FieldValue::Scalar(Scalar::Uint64(100 + i as u64)),
            )
            .unwrap();
        nested_mm = nested_mm
            .insert(
                MapKey::String("beta".into()),
                FieldValue::Scalar(Scalar::Uint64(200 + i as u64)),
            )
            .unwrap();
        thing_fields.insert(3, FieldValue::MerkleMap(Arc::new(nested_mm)));

        let thing_node = ProtoNode::new_with_map_scheme(
            RedactionMode::None,
            MapScheme::Radix16V1 { threshold: 0 },
            thing_fields,
            Vec::new(),
        );
        mm = mm
            .insert(
                MapKey::String(format!("thing-{i:03}")),
                FieldValue::Message(NodeRef::hot(thing_node)),
            )
            .unwrap();
    }

    let mut cut_fields = BTreeMap::new();
    cut_fields.insert(1, FieldValue::MerkleMap(Arc::new(mm)));
    let root = ProtoNode::new_with_map_scheme(
        RedactionMode::None,
        MapScheme::Radix16V1 { threshold: 0 },
        cut_fields,
        Vec::new(),
    );
    ProtoArc::from_node(Arc::new(root))
}

#[test]
fn reclaim_unreachable_traces_threshold_zero_merkle_maps_without_manual_edges() {
    let alg = Sha256Alg::new();

    // Test entry counts <= MAP_COLLECTION_THRESHOLD (1, 3, and 16) — previously every one of
    // these caused extract_protoarc_children to return 0 children and delete the entire MerkleMap.
    for count in [1usize, 3, 16] {
        let provider = MemProvider::new();
        let cut = build_threshold_zero_cut(count, 80 * 1024);
        let dead = build_threshold_zero_cut(2, 70 * 1024);

        let rec_cut = RecordingStore::new();
        let cut_root = cut.dehydrate(&rec_cut).unwrap();
        let rec_dead = RecordingStore::new();
        let dead_root = dead.dehydrate(&rec_dead).unwrap();

        let mut tx = provider.begin_write().unwrap();
        for (h, b) in rec_cut.blocks() {
            // BorrowedBlock::new has EMPTY manual `children` — GC must trace natively!
            tx.put_block(BorrowedBlock::new(h, &b)).unwrap();
        }
        for (h, b) in rec_dead.blocks() {
            tx.put_block(BorrowedBlock::new(h, &b)).unwrap();
        }
        tx.publish_manifest(
            "frontier/head",
            &PublishedManifest::new(1, "test-cut/1", vec![cut_root], Bytes::new()),
        )
        .unwrap();
        tx.commit(SyncMode::Synced).unwrap();

        // Verify extract_protoarc_children directly finds the MapRoot child from the Cut root.
        let cut_bytes = provider
            .snapshot()
            .unwrap()
            .get(&cut_root)
            .unwrap()
            .unwrap();
        let mut direct_children = Vec::new();
        extract_protoarc_children(cut_root, &cut_bytes, &mut direct_children);
        assert!(
            !direct_children.is_empty(),
            "count={count}: extract_protoarc_children must extract threshold:0 MapCollection root"
        );

        // Run GC anchoring ONLY the live Cut root via PublishedManifest (zero manual edges).
        let gc = provider
            .reclaim_unreachable(ReclaimOptions::default())
            .unwrap();
        assert!(
            gc.blocks_reclaimed > 0,
            "count={count}: unreachable dead blocks must be reclaimed"
        );
        assert!(
            provider
                .snapshot()
                .unwrap()
                .get(&dead_root)
                .unwrap()
                .is_none(),
            "count={count}: dead root must be reclaimed"
        );

        // Full store integrity verification + cold recovery of Thing payload & nested threshold:0 map.
        let verify = provider.verify(VerifyMode::FullScan).unwrap();
        assert!(verify.blocks_checked >= rec_cut.inner.len());

        let snap = provider.snapshot().unwrap();
        let ro_store = ReadOnlySnapStore(&snap);
        let opts = DecodeOptions::default().with_map_scheme(MapScheme::Radix16V1 { threshold: 0 });
        let cold =
            ProtoArc::from_cold_with(cut_root, &ro_store, &opts, RedactionMode::None).unwrap();
        let target_key = MapKey::String(format!("thing-{:03}", count - 1));
        let p_blob = FieldPath::new(vec![
            PathStep {
                field_number: 1,
                subscript: Some(Subscript::Key(target_key.clone())),
                byte_range: None,
            },
            PathStep::field(2),
        ]);
        let p_nested = FieldPath::new(vec![
            PathStep {
                field_number: 1,
                subscript: Some(Subscript::Key(target_key.clone())),
                byte_range: None,
            },
            PathStep {
                field_number: 3,
                subscript: Some(Subscript::Key(MapKey::String("beta".into()))),
                byte_range: None,
            },
        ]);
        let mask = RegionMask::from_path(&p_blob).union(&RegionMask::from_path(&p_nested));
        let hydrated = hydrate_region(&cold, &mask, &ro_store).unwrap();
        assert_eq!(hydrated.root_hash(&alg).unwrap(), cut_root);

        let FieldValue::MerkleMap(mm) = hydrated.root().fields().get(&1).unwrap() else {
            panic!("expected MerkleMap at field 1");
        };
        let FieldValue::Message(NodeRef::Hot(thing)) = mm.get(&target_key).unwrap() else {
            panic!("expected hydrated Thing message");
        };
        let FieldValue::Bytes(blob) = thing.fields().get(&2).unwrap() else {
            panic!("expected hydrated Bytes payload");
        };
        assert_eq!(blob.len(), 80 * 1024);
        let FieldValue::MerkleMap(nested) = thing.fields().get(&3).unwrap() else {
            panic!("expected nested MerkleMap at field 3");
        };
        assert_eq!(
            nested.get(&MapKey::String("beta".into())),
            Some(&FieldValue::Scalar(Scalar::Uint64(
                200 + (count - 1) as u64
            )))
        );
    }
}

#[test]
fn extract_protoarc_children_handles_mixed_inline_and_promoted_maps_in_one_node() {
    // Construct a single Message block containing BOTH an inline Map (len 2, pointing to a child
    // message digest) AND a promoted MapCollection (len 2 <= 16, pointing to a MapRoot digest).
    let alg = Sha256Alg::new();
    let inline_child = ProtoArc::from_node(Arc::new(ProtoNode::new(
        RedactionMode::None,
        BTreeMap::from([(1, FieldValue::Scalar(Scalar::Uint64(42)))]),
        Vec::new(),
    )));
    let inline_child_hash = inline_child.root_hash(&alg).unwrap();

    let mut promoted = MerkleMap::empty();
    promoted = promoted
        .insert(MapKey::Uint(1), FieldValue::Scalar(Scalar::Uint64(7)))
        .unwrap();
    promoted = promoted
        .insert(MapKey::Uint(2), FieldValue::Scalar(Scalar::Uint64(9)))
        .unwrap();
    let promoted_root = promoted.promoted_root_hash(&alg).unwrap();

    let mut fields = BTreeMap::new();
    fields.insert(
        1,
        FieldValue::Map(Arc::new(BTreeMap::from([
            (
                MapKey::String("child".into()),
                FieldValue::Message(NodeRef::cold(inline_child_hash)),
            ),
            (
                MapKey::String("num".into()),
                FieldValue::Scalar(Scalar::Uint64(1)),
            ),
        ]))),
    );
    fields.insert(2, FieldValue::MerkleMap(Arc::new(promoted)));

    let node = ProtoNode::new_with_map_scheme(
        RedactionMode::None,
        MapScheme::Radix16V1 { threshold: 0 },
        fields,
        Vec::new(),
    );
    let store = MemStore::new();
    let root = ProtoArc::from_node(Arc::new(node))
        .dehydrate(&store)
        .unwrap();
    let raw = BlockStore::get(&store, &root).unwrap().unwrap();

    let mut children = Vec::new();
    extract_protoarc_children(root, &raw, &mut children);
    assert!(
        children.contains(&inline_child_hash),
        "must extract child inside inline Map"
    );
    assert!(
        children.contains(&promoted_root),
        "must extract promoted MapCollection root even with len <= 16"
    );
}

#[test]
fn project_regional_hold_descends_into_threshold_zero_cut_with_few_entries() {
    let cut = build_threshold_zero_cut(3, 80 * 1024);
    let provider = MemProvider::new();
    let rec = RecordingStore::new();
    let cut_root = cut.dehydrate(&rec).unwrap();
    let total_blocks = rec.inner.len();

    let mut tx = provider.begin_write().unwrap();
    for (h, b) in rec.blocks() {
        tx.put_block(BorrowedBlock::new(h, &b)).unwrap();
    }
    tx.publish_manifest(
        "frontier/head",
        &PublishedManifest::new(1, "test-cut/1", vec![cut_root], Bytes::new()),
    )
    .unwrap();
    tx.commit(SyncMode::Synced).unwrap();
    let snap = provider.snapshot().unwrap();

    // Hold only thing-001 (1 of 3 entries in a threshold:0 Cut root).
    let hold_path = FieldPath::new(vec![PathStep {
        field_number: 1,
        subscript: Some(Subscript::Key(MapKey::String("thing-001".into()))),
        byte_range: None,
    }]);
    let hold_region = RegionMask::from_path(&hold_path);

    let projection = project_regional_hold(cut_root, &hold_region, &snap).unwrap();
    assert!(
        projection.spine_hashes.contains(&cut_root),
        "cut_root must be on the spine"
    );
    assert!(
        !projection.held_subtree_roots.contains(&cut_root),
        "threshold:0 cut_root must NOT be misclassified as an opaque leaf"
    );
    assert!(
        projection.all_hashes.len() < total_blocks,
        "regional hold on 1/3 Things must retain strictly fewer than all {total_blocks} blocks (got {})",
        projection.all_hashes.len()
    );
    for h in &projection.all_hashes {
        assert!(snap.get(h).unwrap().is_some());
    }
}
