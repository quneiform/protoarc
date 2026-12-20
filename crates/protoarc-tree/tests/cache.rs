// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::collections::BTreeMap;
use std::sync::Arc;

use bytes::Bytes;
use protoarc_rule::{COLLECTION_THRESHOLD, FieldKindTag, RedactionMode, SubscriptKind};
use protoarc_tree::{
    ArcError, BlockStore, CachedBlockStore, CountingBlockStore, DecodeOptions, EditOp, FieldDiff,
    FieldEdit, FieldKind, FieldKindTable, FieldPath, FieldValue, IndexRange, Mask, MemStore,
    NodeCache, NodeRef, PathStep, ProtoArc, ProtoNode, ProtoTree, ProvableTree, RootedTree, Scalar,
    ScalarKind, ShardedBlockStore, StoreBackedTree, ValueKind, ValueView, hash_bytes_leaf,
    provisional_chunk_config,
};

fn build_sample_tree() -> (ProtoArc, FieldPath, FieldPath, FieldPath) {
    let mut left_leaf = BTreeMap::new();
    left_leaf.insert(1, FieldValue::Scalar(Scalar::Uint64(42)));
    left_leaf.insert(2, FieldValue::Bytes(Bytes::from(vec![0xCDu8; 24 * 1024])));
    let left = Arc::new(ProtoNode::new(RedactionMode::None, left_leaf, Vec::new()));

    let mut right_leaf = BTreeMap::new();
    right_leaf.insert(1, FieldValue::Scalar(Scalar::Uint64(99)));
    right_leaf.insert(2, FieldValue::String("beta".into()));
    let right = Arc::new(ProtoNode::new(RedactionMode::None, right_leaf, Vec::new()));

    let mut root = BTreeMap::new();
    root.insert(1, FieldValue::Message(NodeRef::Hot(left)));
    root.insert(2, FieldValue::Message(NodeRef::Hot(right)));
    root.insert(3, FieldValue::String("root-tag".into()));

    let arc = ProtoArc::from_node(Arc::new(ProtoNode::new(
        RedactionMode::None,
        root,
        Vec::new(),
    )));
    let p_count = FieldPath::new(vec![PathStep::field(1), PathStep::field(1)]);
    let p_blob = FieldPath::new(vec![PathStep::field(1), PathStep::field(2)]);
    let p_right = FieldPath::new(vec![PathStep::field(2), PathStep::field(2)]);
    (arc, p_count, p_blob, p_right)
}

#[test]
fn cached_block_store_tracks_hits_misses_evictions_and_batch_reads() {
    let backing = Arc::new(CountingBlockStore::new(MemStore::new()));
    let (arc, _, _, _) = build_sample_tree();
    let root_hash = arc.dehydrate(&*backing).unwrap();

    // Small cache on shard=1 to exercise LRU eviction deterministically.
    let small = CachedBlockStore::with_shards(Arc::clone(&backing), 160, 1);
    backing.reset_counters();

    assert!(small.get(&root_hash).unwrap().is_some());
    assert_eq!(small.stats().misses, 1);
    assert_eq!(backing.counters().gets, 1);

    // Hit should not call backing store.
    assert!(small.get(&root_hash).unwrap().is_some());
    assert_eq!(small.stats().hits, 1);
    assert_eq!(backing.counters().gets, 1);

    // Oversized block (> 160B) passes through cleanly without panicking or evicting root.
    let big_bytes: Arc<[u8]> = Arc::from(vec![0xABu8; 512]);
    let big_hash = hash_bytes_leaf(&big_bytes);
    small.put(big_hash, Arc::clone(&big_bytes)).unwrap();
    assert_eq!(small.stats().evictions, 0);
    assert!(small.get(&root_hash).unwrap().is_some());

    // Batch get_many mixes cached hit + uncached fetch.
    let other_bytes: Arc<[u8]> = Arc::from(vec![1u8; 100]);
    let other_hash = hash_bytes_leaf(&other_bytes);
    backing.put(other_hash, Arc::clone(&other_bytes)).unwrap();

    backing.reset_counters();
    let batch = small.get_many(&[root_hash, other_hash]).unwrap();
    assert!(batch[0].is_some());
    assert!(batch[1].is_some());
    assert_eq!(backing.counters().gets, 1);

    // Inserting another 100B block into the 160B single-shard cache forces an eviction.
    let third_bytes: Arc<[u8]> = Arc::from(vec![2u8; 100]);
    let third_hash = hash_bytes_leaf(&third_bytes);
    small.put(third_hash, third_bytes).unwrap();
    assert!(small.stats().evictions >= 1);
    assert!(small.stats().bytes_used <= 160);
    assert!(small.stats().hit_rate() > 0.0);
}

#[test]
fn store_backed_tree_with_node_cache_gives_warm_zero_store_reads_and_exact_parity() {
    let (arc, p_count, p_blob, p_right) = build_sample_tree();
    let backing = Arc::new(CountingBlockStore::new(ShardedBlockStore::in_memory(16)));
    let cached_blocks = Arc::new(CachedBlockStore::new(
        Arc::clone(&backing),
        16 * 1024 * 1024,
    ));
    let node_cache = Arc::new(NodeCache::new(16 * 1024 * 1024));

    let cached_tree = StoreBackedTree::from_proto_arc(&arc, Arc::clone(&cached_blocks))
        .unwrap()
        .with_node_cache(Arc::clone(&node_cache));

    backing.reset_counters();
    cached_blocks.clear();

    // Cold pass warms NodeCache + CachedBlockStore.
    assert_eq!(
        cached_tree.get(&p_count).unwrap(),
        Some(ValueView::Scalar(Scalar::Uint64(42)))
    );
    let cold_gets = backing.counters().gets;
    assert!(cold_gets >= 2);
    assert!(node_cache.stats().misses >= 2);

    // Warm reads across the same nodes make 0 backing-store calls.
    backing.reset_counters();
    for _ in 0..5 {
        assert_eq!(
            cached_tree.get(&p_count).unwrap(),
            Some(ValueView::Scalar(Scalar::Uint64(42)))
        );
    }
    assert_eq!(backing.counters().gets, 0);
    assert!(node_cache.stats().hits >= 10);

    // Chunked blob (> 16KB) hydrates on first read, then hits CachedBlockStore with 0 backing reads.
    let blob1 = cached_tree.get(&p_blob).unwrap().unwrap();
    assert_eq!(blob1.as_bytes().unwrap().len(), 24 * 1024);
    backing.reset_counters();
    let blob2 = cached_tree.get(&p_blob).unwrap().unwrap();
    assert_eq!(blob2.as_bytes().unwrap().len(), 24 * 1024);
    assert_eq!(backing.counters().gets, 0);

    // Fork writes through to backing store and caches the new root hot; unchanged siblings stay warm.
    let diff = FieldDiff::new(vec![FieldEdit::set(
        p_count.clone(),
        FieldValue::Scalar(Scalar::Uint64(777)),
    )]);
    let hot_fork = arc.fork(&diff).unwrap();
    let cold_fork = cached_tree.fork(&diff).unwrap();
    assert_eq!(
        hot_fork.try_tree_hash().unwrap(),
        cold_fork.try_tree_hash().unwrap()
    );

    backing.reset_counters();
    assert_eq!(
        cold_fork.get(&p_count).unwrap(),
        Some(ValueView::Scalar(Scalar::Uint64(777)))
    );
    assert_eq!(backing.counters().gets, 0);
    assert_eq!(
        cold_fork
            .get(&p_right)
            .unwrap()
            .and_then(|v| v.as_str().map(str::to_owned)),
        Some("beta".to_owned())
    );
    assert_eq!(backing.counters().gets, 1);
    backing.reset_counters();
    assert_eq!(
        cold_fork
            .get_many(&[p_count.clone(), p_right])
            .unwrap()
            .len(),
        2
    );
    assert_eq!(backing.counters().gets, 0);
    assert_eq!(
        hot_fork.prove(&p_count).unwrap(),
        cold_fork.prove(&p_count).unwrap()
    );
    assert_eq!(EditOp::Remove, EditOp::Remove);
}

#[test]
fn node_cache_enforces_verify_hash_flag() {
    let (arc, _, _, _) = build_sample_tree();
    let store = Arc::new(MemStore::new());
    let root = arc.dehydrate(&*store).unwrap();
    let cfg = provisional_chunk_config();
    let cache = Arc::new(NodeCache::new(1024 * 1024));

    let trusted_tree = StoreBackedTree::new(
        root,
        Arc::clone(&store),
        DecodeOptions::trusted(),
        cfg,
        RedactionMode::None,
    )
    .with_node_cache(Arc::clone(&cache));
    let _ = trusted_tree
        .get(&FieldPath::new(vec![PathStep::field(3)]))
        .unwrap();
    assert_eq!(cache.stats().inserts, 1);

    // Untrusted caller must NOT reuse a trusted (unverified) cache entry.
    let untrusted_tree = StoreBackedTree::new(
        root,
        Arc::clone(&store),
        DecodeOptions::untrusted(),
        cfg,
        RedactionMode::None,
    )
    .with_node_cache(Arc::clone(&cache));
    let _ = untrusted_tree
        .get(&FieldPath::new(vec![PathStep::field(3)]))
        .unwrap();
    assert_eq!(cache.stats().misses, 2);

    // Now entry is verified, so a second untrusted lookup hits!
    let _ = untrusted_tree
        .get(&FieldPath::new(vec![PathStep::field(3)]))
        .unwrap();
    assert_eq!(cache.stats().hits, 1);
}

#[test]
fn cached_store_backed_tree_handles_cold_repeated_plain_hash_stubs_and_inexact_paths() {
    let n = COLLECTION_THRESHOLD + 8;
    let items: Vec<FieldValue> = (0..n)
        .map(|i| {
            let mut m = BTreeMap::new();
            m.insert(1, FieldValue::Scalar(Scalar::Uint64(i as u64 * 10)));
            m.insert(2, FieldValue::string(format!("elem-{i}")));
            FieldValue::Message(NodeRef::hot(ProtoNode::new(
                RedactionMode::None,
                m,
                Vec::new(),
            )))
        })
        .collect();
    let mut root_fields = BTreeMap::new();
    root_fields.insert(1, FieldValue::repeated(items));
    root_fields.insert(2, FieldValue::Scalar(Scalar::Uint64(99)));
    let big_arc = ProtoArc::new(RedactionMode::None, root_fields, Vec::new());

    let backing = Arc::new(CountingBlockStore::new(MemStore::new()));
    let cached_blocks = Arc::new(CachedBlockStore::new(Arc::clone(&backing), 8 * 1024 * 1024));
    let node_cache = Arc::new(NodeCache::new(8 * 1024 * 1024));

    let cached_tree = StoreBackedTree::from_proto_arc(&big_arc, Arc::clone(&cached_blocks))
        .unwrap()
        .with_node_cache(Arc::clone(&node_cache));

    // Whole ColdRepeated reads Repeated(len) and element path hydrates element cleanly.
    assert_eq!(
        cached_tree
            .get(&FieldPath::new(vec![PathStep::field(1)]))
            .unwrap(),
        Some(ValueView::Repeated(n))
    );
    let idx = COLLECTION_THRESHOLD + 3;
    assert_eq!(
        cached_tree
            .get(&FieldPath::new(vec![
                PathStep::index(1, idx),
                PathStep::field(2)
            ]))
            .unwrap()
            .and_then(|v| v.as_str().map(str::to_owned)),
        Some(format!("elem-{idx}"))
    );
    assert_eq!(
        cached_tree
            .get(&FieldPath::new(vec![PathStep::index(1, n + 5)]))
            .unwrap(),
        None
    );

    // Wildcard and Range refuse with InexactSubscript BEFORE any backing-store read.
    backing.reset_counters();
    let wildcard_path = FieldPath::new(vec![PathStep::wildcard(1)]);
    let range_path = FieldPath::new(vec![PathStep::range(
        1,
        IndexRange {
            start: Some(0),
            end: Some(2),
            inclusive: false,
        },
    )]);
    assert!(matches!(
        cached_tree.get(&wildcard_path),
        Err(ArcError::InexactSubscript {
            field_number: 1,
            kind: SubscriptKind::Wildcard,
        })
    ));
    assert!(matches!(
        cached_tree.get_many(&[FieldPath::new(vec![PathStep::field(2)]), range_path]),
        Err(ArcError::InexactSubscript {
            field_number: 1,
            kind: SubscriptKind::Range,
        })
    ));
    assert_eq!(backing.counters().gets, 0);

    // PlainHash stubs (scalar -> Stub, message -> ColdMessage without stored block) & mode isolation.
    let mut ph_child = BTreeMap::new();
    ph_child.insert(1, FieldValue::Scalar(Scalar::Uint64(5)));
    let mut ph_fields = BTreeMap::new();
    ph_fields.insert(1, FieldValue::Scalar(Scalar::Uint64(7)));
    ph_fields.insert(
        2,
        FieldValue::Message(NodeRef::hot(ProtoNode::new(
            RedactionMode::PlainHash,
            ph_child,
            Vec::new(),
        ))),
    );
    ph_fields.insert(3, FieldValue::Scalar(Scalar::Uint64(42)));
    let ph_arc = ProtoArc::new(RedactionMode::PlainHash, ph_fields, Vec::new());

    let mut kinds = FieldKindTable::new();
    let root_id = kinds.root();
    let sub_id = kinds.message();
    kinds
        .field(
            root_id,
            1,
            FieldKind::Singular(ValueKind::Scalar(ScalarKind::Uint64)),
        )
        .unwrap();
    kinds
        .field(root_id, 2, FieldKind::Singular(ValueKind::Message(sub_id)))
        .unwrap();
    kinds
        .field(
            root_id,
            3,
            FieldKind::Singular(ValueKind::Scalar(ScalarKind::Uint64)),
        )
        .unwrap();
    kinds
        .field(
            sub_id,
            1,
            FieldKind::Singular(ValueKind::Scalar(ScalarKind::Uint64)),
        )
        .unwrap();

    let masked = ph_arc
        .apply(
            &Mask::selecting(vec![FieldPath::new(vec![PathStep::field(1)])]),
            &kinds,
        )
        .unwrap()
        .into_arc();

    let cached_ph = StoreBackedTree::from_proto_arc(&masked, Arc::clone(&cached_blocks))
        .unwrap()
        .with_node_cache(Arc::clone(&node_cache));

    assert_eq!(
        cached_ph
            .get(&FieldPath::new(vec![PathStep::field(1)]))
            .unwrap(),
        Some(ValueView::Scalar(Scalar::Uint64(7)))
    );
    assert!(matches!(
        cached_ph.get(&FieldPath::new(vec![PathStep::field(2)])),
        Ok(Some(ValueView::ColdMessage(_)))
    ));
    assert!(matches!(
        cached_ph.get(&FieldPath::new(vec![
            PathStep::field(2),
            PathStep::field(1)
        ])),
        Err(ArcError::MissingBlock(_))
    ));
    assert!(matches!(
        cached_ph.get(&FieldPath::new(vec![PathStep::field(3)])),
        Ok(Some(ValueView::Stub {
            kind: protoarc_tree::StubKind::Value(FieldKindTag::Uint64),
            ..
        }))
    ));
    assert!(matches!(
        cached_ph.get(&FieldPath::new(vec![
            PathStep::field(3),
            PathStep::field(1)
        ])),
        Err(ArcError::NotAMessage { field_number: 3 })
    ));

    // Mode mismatch still triggers even when NodeCache is attached.
    let wrong_mode_tree = StoreBackedTree::new(
        cached_ph.root(),
        cached_blocks,
        DecodeOptions::untrusted(),
        provisional_chunk_config(),
        RedactionMode::None,
    )
    .with_node_cache(node_cache);
    assert!(matches!(
        wrong_mode_tree.get(&FieldPath::new(vec![PathStep::field(1)])),
        Err(ArcError::RedactionModeMismatch {
            expected: RedactionMode::None,
            found: RedactionMode::PlainHash,
        })
    ));
}
