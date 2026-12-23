// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Compatibility, canonical promotion, and multi-algorithm proof tests for `PARC3` v2 / `PATD` v3
//! (`MapScheme::Radix16V1`, `FieldKindTag::MapCollection = 0x12`, domain `protoarc:v3:map:radix16:v1`).

use std::collections::BTreeMap;
use std::sync::Arc;

use protoarc_rule::{
    Blake3Hasher, FieldKindTag, MapScheme, PROFILE_VERSION, PROFILE_VERSION_V2, ProtoArcProfile,
    RedactionMode, RuleError, Sha256Hasher, decode_node_body_for_profile,
    verify_radix16_v1_absence_with, verify_radix16_v1_inclusion_with,
};
use protoarc_tree::{
    AlgorithmId, Blake3Alg, EditOp, FieldDiff, FieldEdit, FieldPath, FieldValue,
    MAP_COLLECTION_THRESHOLD, MapKey, MerkleMap, NodeKind, PathStep, ProtoArc, ProtoNode, Scalar,
    Sha256Alg, Subscript, TREE_DESC_VERSION, TREE_DESC_VERSION_V3, TreeDesc,
    encode_node_block_with, provisional_chunk_config,
};

fn map_path(field: u32, key: u64) -> FieldPath {
    FieldPath::new(vec![PathStep {
        field_number: field,
        subscript: Some(Subscript::Key(MapKey::Uint(key))),
    }])
}

#[test]
fn parc3_v2_and_patd_v3_descriptors_roundtrip_and_coexist_with_v1() {
    let cfg = provisional_chunk_config();
    let v1 = ProtoArcProfile::sha256_blake3(RedactionMode::None, cfg).unwrap();
    let v2 = v1.with_map_scheme(MapScheme::Radix16V1 {
        threshold: MAP_COLLECTION_THRESHOLD,
    });

    assert_eq!(v1.version(), PROFILE_VERSION);
    assert_eq!(v2.version(), PROFILE_VERSION_V2);
    assert_eq!(ProtoArcProfile::decode(&v1.encode()).unwrap(), v1);
    assert_eq!(ProtoArcProfile::decode(&v2.encode()).unwrap(), v2);

    // Algorithm-set digest is invariant across v1/v2; full_profile_digest distinguishes them.
    assert_eq!(
        v1.algorithm_set_digest::<Sha256Hasher>(),
        v2.algorithm_set_digest::<Sha256Hasher>()
    );
    assert_ne!(
        v1.full_profile_digest::<Sha256Hasher>(),
        v2.full_profile_digest::<Sha256Hasher>()
    );

    // PATD v2 <-> PARC3 v1 and PATD v3 <-> PARC3 v2 lockstep.
    let d1 = TreeDesc::from_profile(&v1, AlgorithmId::SHA256).unwrap();
    let d2 = TreeDesc::from_profile(&v2, AlgorithmId::BLAKE3).unwrap();
    assert_eq!(d1.version(), TREE_DESC_VERSION);
    assert_eq!(d2.version(), TREE_DESC_VERSION_V3);
    assert_eq!(TreeDesc::decode(&d1.encode()).unwrap(), d1);
    assert_eq!(TreeDesc::decode(&d2.encode()).unwrap(), d2);
    assert_eq!(d2.to_profile().unwrap().map_scheme(), v2.map_scheme());
}

#[test]
fn threshold_oscillation_insertion_order_and_reinsertion_are_canonical() {
    let scheme = MapScheme::Radix16V1 { threshold: 16 };

    // Build 16 entries (at threshold: stays inline 0x0F).
    let mut entries = BTreeMap::new();
    for i in 0..16u64 {
        entries.insert(MapKey::Uint(i), FieldValue::Scalar(Scalar::Uint64(i * 10)));
    }
    let mut fields = BTreeMap::new();
    fields.insert(1u32, FieldValue::map(entries));
    let arc16 = ProtoArc::from_node(Arc::new(ProtoNode::new(
        RedactionMode::None,
        fields,
        vec![],
    )))
    .with_map_scheme(scheme)
    .unwrap();
    assert!(matches!(
        arc16.root().get_field(1),
        Some(FieldValue::Map(_))
    ));

    // 16 -> 17 promotes to FieldValue::MerkleMap (0x12).
    let d_add = FieldDiff::new(vec![FieldEdit {
        path: map_path(1, 16),
        op: EditOp::Set(FieldValue::Scalar(Scalar::Uint64(160))),
    }]);
    let arc17 = arc16.fork(&d_add).unwrap();
    assert!(matches!(
        arc17.root().get_field(1),
        Some(FieldValue::MerkleMap(_))
    ));

    // 17 -> 16 demotes back to inline FieldValue::Map (0x0F) with identical root hash!
    let d_rm = FieldDiff::new(vec![FieldEdit {
        path: map_path(1, 16),
        op: EditOp::Remove,
    }]);
    let back16 = arc17.fork(&d_rm).unwrap();
    assert!(matches!(
        back16.root().get_field(1),
        Some(FieldValue::Map(_))
    ));
    assert_eq!(back16.tree_hash(), arc16.tree_hash());

    // Reverse insertion order + deletion/reinsertion produces byte-identical v2 root!
    let base_rev = ProtoArc::from_node(Arc::new(ProtoNode::empty(RedactionMode::None)))
        .with_map_scheme(scheme)
        .unwrap();
    let rev_edits: Vec<FieldEdit> = (0..17u64)
        .rev()
        .map(|i| FieldEdit {
            path: map_path(1, i),
            op: EditOp::Set(FieldValue::Scalar(Scalar::Uint64(i * 10))),
        })
        .collect();
    let rev_arc = base_rev.fork(&FieldDiff::new(rev_edits)).unwrap();
    assert!(matches!(
        rev_arc.root().get_field(1),
        Some(FieldValue::MerkleMap(_))
    ));
    assert_eq!(rev_arc.tree_hash(), arc17.tree_hash());
}

#[test]
fn canonical_reader_enforces_map_promotion_threshold_in_both_modes() {
    let sha = Sha256Alg::new();
    let scheme_v2 = MapScheme::Radix16V1 { threshold: 16 };

    for mode in [RedactionMode::None, RedactionMode::PlainHash] {
        // 17-entry inline map (valid under PARC3 v1, MUST be rejected under PARC3 v2).
        let mut entries = BTreeMap::new();
        for i in 0..17u64 {
            entries.insert(MapKey::Uint(i), FieldValue::Scalar(Scalar::Uint64(i)));
        }
        let mut fields = BTreeMap::new();
        fields.insert(1u32, FieldValue::map(entries));
        let inline_node = ProtoNode::new(mode, fields, vec![]);
        let inline_block = encode_node_block_with(&sha, &inline_node).unwrap();

        assert!(
            decode_node_body_for_profile(
                NodeKind::Message,
                mode,
                &inline_block[4..],
                None,
                MapScheme::Inline
            )
            .is_ok()
        );
        assert_eq!(
            decode_node_body_for_profile(
                NodeKind::Message,
                mode,
                &inline_block[4..],
                None,
                scheme_v2
            ),
            Err(RuleError::InvalidCollectionShape)
        );

        // 17-entry promoted MapCollection (valid under PARC3 v2, MUST be rejected under PARC3 v1).
        let promoted_node = inline_node.with_map_scheme(scheme_v2).unwrap();
        let promoted_block = encode_node_block_with(&sha, &promoted_node).unwrap();
        assert!(
            decode_node_body_for_profile(
                NodeKind::Message,
                mode,
                &promoted_block[4..],
                None,
                scheme_v2
            )
            .is_ok()
        );
        assert_eq!(
            decode_node_body_for_profile(
                NodeKind::Message,
                mode,
                &promoted_block[4..],
                None,
                MapScheme::Inline
            ),
            Err(RuleError::InvalidCollectionShape)
        );
    }
}

#[test]
fn radix16_v1_separates_sha256_routing_from_blake3_commitments_and_proofs() {
    let cfg = provisional_chunk_config();
    let sha = Sha256Alg::new();
    let blake = Blake3Alg::new();

    let mm = MerkleMap::from_entries(
        (0..64u64).map(|i| (MapKey::Uint(i), FieldValue::Scalar(Scalar::Uint64(i * 7)))),
    )
    .unwrap();

    // Dedicated domain differs from legacy standalone MerkleMap::root_hash.
    let sha_promoted = mm.promoted_root_hash(&sha).unwrap();
    let blake_promoted = mm.promoted_root_hash(&blake).unwrap();
    assert_ne!(sha_promoted, mm.root_hash(&sha).unwrap());
    assert_ne!(blake_promoted, mm.root_hash(&blake).unwrap());
    assert_eq!(sha_promoted.algorithm_id(), AlgorithmId::SHA256);
    assert_eq!(blake_promoted.algorithm_id(), AlgorithmId::BLAKE3);

    // One physical trie topology verifies inclusion & absence proofs under BOTH SHA-256 and BLAKE3!
    let sha_inc = mm
        .prove_radix16_v1_inclusion(&MapKey::Uint(42), &sha)
        .unwrap();
    let blake_inc = mm
        .prove_radix16_v1_inclusion(&MapKey::Uint(42), &blake)
        .unwrap();
    assert_eq!(sha_inc.steps.len(), blake_inc.steps.len());

    let conv_inc = |p: &protoarc_tree::KeyedMapInclusionProof<protoarc_tree::TreeHash>| {
        protoarc_rule::KeyedMapInclusionProof {
            key: p.key.clone(),
            value: match &p.value {
                protoarc_rule::ProofValue::Scalar(s) => protoarc_rule::ProofValue::Scalar(*s),
                _ => unreachable!(),
            },
            sibling_entries: BTreeMap::new(),
            steps: p
                .steps
                .iter()
                .map(|s| protoarc_rule::KeyedMapStep {
                    nibble: s.nibble,
                    sibling_slots: s
                        .sibling_slots
                        .iter()
                        .map(|(&slot, v)| match v {
                            protoarc_rule::ProofValue::MessageDigest(h) => (
                                slot,
                                protoarc_rule::ProofValue::MessageDigest(*h.as_bytes()),
                            ),
                            _ => unreachable!(),
                        })
                        .collect(),
                })
                .collect(),
            len: p.len,
            inner_root: *p.inner_root.as_bytes(),
        }
    };
    assert!(verify_radix16_v1_inclusion_with::<Sha256Hasher>(
        *sha_promoted.as_bytes(),
        &conv_inc(&sha_inc),
        &cfg
    ));
    assert!(verify_radix16_v1_inclusion_with::<Blake3Hasher>(
        *blake_promoted.as_bytes(),
        &conv_inc(&blake_inc),
        &cfg
    ));

    // Absence proof under BLAKE3 on the exact same SHA-256-routed trie!
    let blake_abs = mm
        .prove_radix16_v1_absence(&MapKey::Uint(999), &blake)
        .unwrap();
    let conv_abs = match blake_abs {
        protoarc_rule::KeyedMapAbsenceProof::EmptySlot {
            key,
            steps,
            len,
            inner_root,
        } => protoarc_rule::KeyedMapAbsenceProof::EmptySlot {
            key,
            steps: steps
                .into_iter()
                .map(|s| protoarc_rule::KeyedMapStep {
                    nibble: s.nibble,
                    sibling_slots: s
                        .sibling_slots
                        .into_iter()
                        .map(|(slot, v)| match v {
                            protoarc_rule::ProofValue::MessageDigest(h) => (
                                slot,
                                protoarc_rule::ProofValue::MessageDigest(*h.as_bytes()),
                            ),
                            _ => unreachable!(),
                        })
                        .collect(),
                })
                .collect(),
            len,
            inner_root: *inner_root.as_bytes(),
        },
        protoarc_rule::KeyedMapAbsenceProof::LeafMismatch {
            key,
            leaf_entries,
            steps,
            len,
            inner_root,
        } => protoarc_rule::KeyedMapAbsenceProof::LeafMismatch {
            key,
            leaf_entries: leaf_entries
                .into_iter()
                .map(|(k, v)| match v {
                    protoarc_rule::ProofValue::Scalar(s) => {
                        (k, protoarc_rule::ProofValue::Scalar(s))
                    }
                    _ => unreachable!(),
                })
                .collect(),
            steps: steps
                .into_iter()
                .map(|s| protoarc_rule::KeyedMapStep {
                    nibble: s.nibble,
                    sibling_slots: s
                        .sibling_slots
                        .into_iter()
                        .map(|(slot, v)| match v {
                            protoarc_rule::ProofValue::MessageDigest(h) => (
                                slot,
                                protoarc_rule::ProofValue::MessageDigest(*h.as_bytes()),
                            ),
                            _ => unreachable!(),
                        })
                        .collect(),
                })
                .collect(),
            len,
            inner_root: *inner_root.as_bytes(),
        },
        _ => protoarc_rule::KeyedMapAbsenceProof::Empty,
    };
    assert!(verify_radix16_v1_absence_with::<Blake3Hasher>(
        *blake_promoted.as_bytes(),
        &conv_abs,
        &cfg
    ));
    let _ = FieldKindTag::MapCollection;
}

#[test]
fn parc3_v2_cold_dehydrate_hydrate_and_batched_delta_sharing() {
    use protoarc_tree::{BlockStore, DecodeOptions, MemStore, NodeRef, StoreError, TreeHash};
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct BatchMeterStore {
        inner: MemStore,
        put_calls: AtomicUsize,
        put_many_calls: AtomicUsize,
        blocks_written: AtomicUsize,
    }
    impl BatchMeterStore {
        fn new() -> Self {
            Self {
                inner: MemStore::new(),
                put_calls: AtomicUsize::new(0),
                put_many_calls: AtomicUsize::new(0),
                blocks_written: AtomicUsize::new(0),
            }
        }
    }
    impl BlockStore for BatchMeterStore {
        fn get(&self, hash: &TreeHash) -> Result<Option<Arc<[u8]>>, StoreError> {
            self.inner.get(hash)
        }
        fn put(&self, hash: TreeHash, bytes: Arc<[u8]>) -> Result<(), StoreError> {
            self.put_calls.fetch_add(1, Ordering::Relaxed);
            self.blocks_written.fetch_add(1, Ordering::Relaxed);
            self.inner.put(hash, bytes)
        }
        fn put_many(&self, blocks: &[(TreeHash, Arc<[u8]>)]) -> Result<(), StoreError> {
            self.put_many_calls.fetch_add(1, Ordering::Relaxed);
            self.blocks_written
                .fetch_add(blocks.len(), Ordering::Relaxed);
            self.inner.put_many(blocks)
        }
    }

    let scheme = MapScheme::Radix16V1 {
        threshold: MAP_COLLECTION_THRESHOLD,
    };

    // Build a 64-entry map of nested messages.
    let mut entries = BTreeMap::new();
    for i in 0..64u64 {
        let child = ProtoNode::new(
            RedactionMode::None,
            BTreeMap::from([(1u32, FieldValue::Scalar(Scalar::Uint64(1000 + i)))]),
            vec![],
        );
        entries.insert(
            MapKey::Uint(i),
            FieldValue::Message(NodeRef::Hot(Arc::new(child))),
        );
    }
    let arc = ProtoArc::from_node(Arc::new(ProtoNode::new(
        RedactionMode::None,
        BTreeMap::from([(1u32, FieldValue::map(entries))]),
        vec![],
    )))
    .with_map_scheme(scheme)
    .unwrap();
    assert!(matches!(
        arc.root().get_field(1),
        Some(FieldValue::MerkleMap(_))
    ));

    let store = BatchMeterStore::new();
    let root = arc.dehydrate(&store).expect("dehydrate v2");
    assert_eq!(root, arc.tree_hash());
    assert_eq!(
        store.put_calls.load(Ordering::Relaxed),
        0,
        "dehydrate must flush through put_many, not single-block put"
    );
    assert_eq!(
        store.put_many_calls.load(Ordering::Relaxed),
        1,
        "dehydrate must flush in one put_many batch"
    );
    let seed_blocks = store.blocks_written.load(Ordering::Relaxed);
    assert!(
        seed_blocks > 64,
        "expected >64 seed blocks, got {seed_blocks}"
    );

    // Default v1 reader must reject 0x12 MapCollection blocks.
    assert!(
        ProtoArc::from_cold_with(
            root,
            &store,
            &DecodeOptions::untrusted(),
            RedactionMode::None
        )
        .is_err()
    );

    // v2 reader loads cleanly, verifies every PA3X/PA3B hash, and matches root hash.
    let v2_opts = DecodeOptions::untrusted().with_map_scheme(scheme);
    let loaded = ProtoArc::from_cold_with(root, &store, &v2_opts, RedactionMode::None)
        .expect("from_cold v2");
    assert_eq!(loaded.tree_hash(), root);
    let FieldValue::MerkleMap(mm) = loaded.root().get_field(1).unwrap() else {
        panic!("expected MerkleMap after v2 cold load");
    };
    assert_eq!(mm.len(), 64);

    // Mutate 1 of 64 entries and dehydrate again: only O(log_16 N) blocks written!
    let updated_child = ProtoNode::new(
        RedactionMode::None,
        BTreeMap::from([(1u32, FieldValue::Scalar(Scalar::Uint64(999_999)))]),
        vec![],
    );
    let arc2 = arc
        .fork(&FieldDiff::new(vec![FieldEdit {
            path: map_path(1, 17),
            op: EditOp::Set(FieldValue::Message(NodeRef::Hot(Arc::new(updated_child)))),
        }]))
        .unwrap();
    let before = store.blocks_written.load(Ordering::Relaxed);
    let root2 = arc2.dehydrate(&store).expect("dehydrate v2 delta");
    let delta_blocks = store.blocks_written.load(Ordering::Relaxed) - before;
    assert!(
        delta_blocks <= 8,
        "1-of-64 edit should write <= 8 blocks (O(log_16 N)), wrote {delta_blocks}"
    );
    assert_eq!(store.put_many_calls.load(Ordering::Relaxed), 2);

    let loaded2 = ProtoArc::from_cold_with(root2, &store, &v2_opts, RedactionMode::None)
        .expect("from_cold v2 delta");
    assert_eq!(loaded2.tree_hash(), root2);
}

#[test]
fn dehydrator_session_isolates_algorithms_and_stores_for_v2_merkle_maps() {
    use protoarc_tree::{
        Blake3Alg, CountingBlockStore, DecodeOptions, Dehydrator, MemStore, NodeRef, Sha256Alg,
    };

    let scheme = MapScheme::Radix16V1 {
        threshold: MAP_COLLECTION_THRESHOLD,
    };
    let mut entries = BTreeMap::new();
    for i in 0..32u64 {
        let child = ProtoNode::new(
            RedactionMode::None,
            BTreeMap::from([(1u32, FieldValue::Scalar(Scalar::Uint64(i * 7)))]),
            vec![],
        );
        entries.insert(
            MapKey::Uint(i),
            FieldValue::Message(NodeRef::Hot(Arc::new(child))),
        );
    }
    let arc = ProtoArc::from_node(Arc::new(
        ProtoNode::new(
            RedactionMode::None,
            BTreeMap::from([(1u32, FieldValue::map(entries))]),
            vec![],
        )
        .with_map_scheme(scheme)
        .unwrap(),
    ));

    let sha = Sha256Alg::default();
    let blake = Blake3Alg::default();
    let v2_opts = DecodeOptions::untrusted().with_map_scheme(scheme);

    // 1. Dehydrate under SHA-256 via borrowed Dehydrator; repeat MUST be a 0-put / 0-lookup hit.
    let store_a = CountingBlockStore::new(MemStore::new());
    let mut sess_a = Dehydrator::new(&store_a);
    let sha_root = sess_a.dehydrate_with(&arc, &sha).unwrap();
    let c0 = store_a.counters();
    assert_eq!(sess_a.dehydrate_with(&arc, &sha).unwrap(), sha_root);
    let c1 = store_a.counters();
    assert_eq!(c1.puts - c0.puts, 0);
    assert_eq!(c1.contains - c0.contains, 0);

    // 2. Dehydrate the SAME arc under BLAKE3 via the SAME Dehydrator:
    //    TreeHash carries AlgorithmId, so SHA-256 residency MUST NOT skip BLAKE3 blocks.
    let blake_root = sess_a.dehydrate_with(&arc, &blake).unwrap();
    assert_ne!(blake_root, sha_root);
    let loaded_blake =
        ProtoArc::from_cold_with_alg(blake_root, &blake, &store_a, &v2_opts, RedactionMode::None)
            .expect("BLAKE3 cold load must find every MerkleMap block");
    assert_eq!(loaded_blake.root_hash(&blake).unwrap(), blake_root);

    // 3. Dehydrate the SAME arc under SHA-256 via a SECOND Dehydrator for store_b:
    //    immutable ProtoNodes carry zero store metadata, so store_b writes cleanly.
    let store_b = CountingBlockStore::new(MemStore::new());
    let mut sess_b = Dehydrator::new(&store_b);
    let sha_root_b = sess_b.dehydrate_with(&arc, &sha).unwrap();
    assert_eq!(sha_root_b, sha_root);
    let loaded_b = ProtoArc::from_cold_with(sha_root_b, &store_b, &v2_opts, RedactionMode::None)
        .expect("store_b cold load must find every block");
    assert_eq!(loaded_b.tree_hash(), sha_root);
}

#[test]
fn lazy_merkle_map_zero_reads_on_from_cold_and_log_reads_on_key_hydrate() {
    use protoarc_tree::{
        ArcError, Blake3Alg, BlockStore, CountingBlockStore, DecodeOptions, MemStore, NodeRef,
        Sha256Alg,
    };

    let scheme = MapScheme::Radix16V1 {
        threshold: MAP_COLLECTION_THRESHOLD,
    };
    let v2_opts = DecodeOptions::untrusted().with_map_scheme(scheme);
    let sha = Sha256Alg::new();
    let blake = Blake3Alg::new();

    // Build a 4,096-entry Radix16V1 ProtoArc of nested message leaves.
    let mut entries = BTreeMap::new();
    for i in 0..4096u64 {
        let child = ProtoNode::new(
            RedactionMode::None,
            BTreeMap::from([(1u32, FieldValue::Scalar(Scalar::Uint64(10_000 + i)))]),
            vec![],
        );
        entries.insert(
            MapKey::Uint(i),
            FieldValue::Message(NodeRef::Hot(Arc::new(child))),
        );
    }
    let hot_arc = ProtoArc::from_node(Arc::new(
        ProtoNode::new(
            RedactionMode::None,
            BTreeMap::from([(1u32, FieldValue::map(entries))]),
            vec![],
        )
        .with_map_scheme(scheme)
        .unwrap(),
    ));

    let store = CountingBlockStore::new(MemStore::new());
    let root = hot_arc.dehydrate(&store).expect("dehydrate 4096-entry v2");
    assert_eq!(root, hot_arc.tree_hash());

    // 1. Cold load MUST perform ONLY 1 get (root ProtoNode), ZERO PA3X/PA3B reads!
    store.reset_counters();
    let cold = ProtoArc::from_cold_with(root, &store, &v2_opts, RedactionMode::None)
        .expect("lazy from_cold_with");
    assert_eq!(
        store.counters().gets,
        1,
        "from_cold_with must read ONLY the root ProtoNode (0 PA3X/PA3B reads)"
    );
    assert_eq!(cold.tree_hash(), root);
    assert_eq!(
        store.counters().gets,
        1,
        "tree_hash on ColdRoot must perform 0 additional store reads"
    );
    let FieldValue::MerkleMap(cold_mm) = cold.root().get_field(1).unwrap() else {
        panic!("expected MerkleMap");
    };
    assert_eq!(cold_mm.len(), 4096);
    assert!(cold_mm.has_cold_structure());

    // Pick a key at trie depth <= 3 (canonical 16^3 = 4096 level) and verify exact read count.
    let FieldValue::MerkleMap(hot_mm) = hot_arc.root().get_field(1).unwrap() else {
        panic!("expected hot MerkleMap");
    };
    let existing_key = (0..4096u64)
        .find(|&k| {
            hot_mm
                .prove_radix16_v1_inclusion(&MapKey::Uint(k), &sha)
                .unwrap()
                .steps
                .len()
                <= 3
        })
        .expect("4096-entry radix-16 trie has depth <= 3 keys");
    let expected_trie_nodes = hot_mm
        .prove_radix16_v1_inclusion(&MapKey::Uint(existing_key), &sha)
        .unwrap()
        .steps
        .len() as u64
        + 1;
    let existing_path = map_path(1, existing_key);
    assert!(matches!(
        cold.get(&existing_path),
        Err(ArcError::ColdNode(_))
    ));
    let new_val_node = Arc::new(ProtoNode::new(
        RedactionMode::None,
        BTreeMap::from([(1u32, FieldValue::Scalar(Scalar::Uint64(777_777)))]),
        vec![],
    ));
    assert!(matches!(
        cold.fork(&FieldDiff::new(vec![FieldEdit {
            path: existing_path.clone(),
            op: EditOp::Set(FieldValue::Message(NodeRef::Hot(Arc::clone(&new_val_node)))),
        }])),
        Err(ArcError::ColdNode(_))
    ));

    // Dehydrating a ColdRoot into an empty store MUST fail closed with MissingBlock.
    let empty_store = MemStore::new();
    assert!(matches!(
        cold.dehydrate(&empty_store),
        Err(ArcError::MissingBlock(_))
    ));

    // 2. Hydrating 1 existing key MUST perform exact O(log_16 N) reads:
    //    1 PA3X + (trie_depth + 1) PA3B + 1 leaf PA3M <= 6 gets (NOT hundreds!).
    store.reset_counters();
    let hydrated = cold
        .hydrate_path_with(&existing_path, &store, &v2_opts)
        .expect("hydrate 1 existing key");
    let single_key_gets = store.counters().gets;
    assert_eq!(
        single_key_gets,
        1 + expected_trie_nodes + 1,
        "expected exact 1 PA3X + {expected_trie_nodes} PA3B + 1 leaf PA3M gets, got {single_key_gets}"
    );
    assert!(
        single_key_gets <= 6,
        "expected <= 6 gets for 1-of-4096 key hydrate, got {single_key_gets}"
    );
    assert_eq!(hydrated.tree_hash(), root);
    let existing_val_path = FieldPath::new(vec![
        PathStep {
            field_number: 1,
            subscript: Some(Subscript::Key(MapKey::Uint(existing_key))),
        },
        PathStep::field(1),
    ]);
    assert_eq!(
        hydrated.get(&existing_val_path).unwrap(),
        Some(&FieldValue::Scalar(Scalar::Uint64(10_000 + existing_key)))
    );
    // Untouched siblings remain Cold.
    let FieldValue::MerkleMap(part_mm) = hydrated.root().get_field(1).unwrap() else {
        panic!("expected MerkleMap");
    };
    assert!(part_mm.has_cold_structure());

    // 3. Mutating that 1 key MUST match the fully hot reference root bit-for-bit!
    let edit_existing = FieldDiff::new(vec![FieldEdit {
        path: existing_path.clone(),
        op: EditOp::Set(FieldValue::Message(NodeRef::Hot(Arc::clone(&new_val_node)))),
    }]);
    let mutated_lazy = hydrated.fork(&edit_existing).expect("fork hydrated key");
    let mutated_hot = hot_arc.fork(&edit_existing).expect("fork hot reference");
    assert_eq!(mutated_lazy.tree_hash(), mutated_hot.tree_hash());

    // Incremental dehydrate of mutated lazy tree writes O(log_16 N) blocks and verifies Cold siblings.
    store.reset_counters();
    let mutated_root = mutated_lazy
        .dehydrate(&store)
        .expect("dehydrate mutated lazy");
    assert_eq!(mutated_root, mutated_hot.tree_hash());
    assert!(
        store.counters().puts <= 8,
        "expected <= 8 puts for 1-key lazy dehydrate, got {}",
        store.counters().puts
    );
    // Partially hydrated tree fails closed when dehydrating into an empty store (Cold PA3B missing).
    assert!(matches!(
        mutated_lazy.dehydrate(&empty_store),
        Err(ArcError::MissingBlock(_))
    ));

    // 4. Hydrating an ABSENT key + inserting it MUST succeed and match hot reference bit-for-bit!
    let absent_key = (100_000..101_000u64)
        .find(|&k| {
            let steps_len = match hot_mm
                .prove_radix16_v1_absence(&MapKey::Uint(k), &sha)
                .unwrap()
            {
                protoarc_rule::KeyedMapAbsenceProof::EmptySlot { steps, .. }
                | protoarc_rule::KeyedMapAbsenceProof::LeafMismatch { steps, .. } => steps.len(),
                _ => 0,
            };
            steps_len <= 3
        })
        .expect("absent key at depth <= 3");
    let absent_path = map_path(1, absent_key);
    store.reset_counters();
    let hydrated_absent = cold
        .hydrate_path_with(&absent_path, &store, &v2_opts)
        .expect("hydrate absent key");
    let absent_gets = store.counters().gets;
    assert!(
        absent_gets <= 6,
        "expected <= 6 gets for absent key hydrate, got {absent_gets}"
    );
    assert_eq!(hydrated_absent.get(&absent_path).unwrap(), None);
    let edit_insert = FieldDiff::new(vec![FieldEdit {
        path: absent_path,
        op: EditOp::Set(FieldValue::Message(NodeRef::Hot(Arc::clone(&new_val_node)))),
    }]);
    let inserted_lazy = hydrated_absent
        .fork(&edit_insert)
        .expect("fork insert on absent-hydrated path");
    let inserted_hot = hot_arc.fork(&edit_insert).expect("hot insert reference");
    assert_eq!(inserted_lazy.tree_hash(), inserted_hot.tree_hash());
    let FieldValue::MerkleMap(ins_mm) = inserted_lazy.root().get_field(1).unwrap() else {
        panic!("expected MerkleMap");
    };
    assert_eq!(ins_mm.len(), 4097);

    // 5. Lazy removal:
    //    - Direct `fork(Remove)` on a key whose parent Internal has 1 Cold sibling MUST fail
    //      closed with `ArcError::ColdNode` (collapse status unknown).
    //    - `fork_with_store(Remove)` hydrates the single sibling on demand and matches hot root!
    let two_child_key = (0..4096u64)
        .find(|&k| {
            hot_mm
                .prove_radix16_v1_inclusion(&MapKey::Uint(k), &sha)
                .unwrap()
                .steps
                .last()
                .is_some_and(|s| s.sibling_slots.len() == 1)
        })
        .expect("4096-entry trie has a 2-child leaf parent");
    let two_child_path = map_path(1, two_child_key);
    let hydrated_two_child = cold
        .hydrate_path_with(&two_child_path, &store, &v2_opts)
        .expect("hydrate 2-child key");
    let edit_remove_two = FieldDiff::new(vec![FieldEdit {
        path: two_child_path,
        op: EditOp::Remove,
    }]);
    assert!(
        matches!(
            hydrated_two_child.fork(&edit_remove_two),
            Err(ArcError::ColdNode(_))
        ),
        "removing a key from a 2-child Internal with a Cold sibling must fail closed with ColdNode"
    );
    let removed_lazy = cold
        .fork_with_store(&edit_remove_two, &sha, &store, &v2_opts)
        .expect("fork_with_store remove on lazy MerkleMap");
    let removed_hot = hot_arc
        .fork(&edit_remove_two)
        .expect("hot remove reference");
    assert_eq!(removed_lazy.tree_hash(), removed_hot.tree_hash());
    let FieldValue::MerkleMap(rm_mm) = removed_lazy.root().get_field(1).unwrap() else {
        panic!("expected MerkleMap");
    };
    assert_eq!(rm_mm.len(), 4095);

    // 6. Hydrating the whole map field (no subscript) materializes the full PA3X/PA3B tree.
    let hydrated_all = cold
        .hydrate_path_with(&FieldPath::fields(&[1]), &store, &v2_opts)
        .expect("hydrate_all map field");
    let FieldValue::MerkleMap(all_mm) = hydrated_all.root().get_field(1).unwrap() else {
        panic!("expected MerkleMap");
    };
    assert!(!all_mm.has_cold_structure());
    assert_eq!(all_mm.collect_entries_checked().unwrap().len(), 4096);
    assert_eq!(hydrated_all.tree_hash(), root);

    // 6. Multi-algorithm (BLAKE3) cold load (1 get) + 1-key hydrate (<= 6 gets) + mutation parity!
    let blake_roots = hot_arc
        .dehydrate_with(&[&blake], &store)
        .expect("dehydrate blake3");
    let blake_root = blake_roots[&AlgorithmId::BLAKE3];
    store.reset_counters();
    let cold_blake =
        ProtoArc::from_cold_with_alg(blake_root, &blake, &store, &v2_opts, RedactionMode::None)
            .expect("from_cold blake3");
    assert_eq!(store.counters().gets, 1);
    assert_eq!(cold_blake.root_hash(&blake).unwrap(), blake_root);
    assert_eq!(store.counters().gets, 1);
    assert!(matches!(
        cold_blake.root_hash(&sha),
        Err(ArcError::MissingAlgorithmHash {
            algorithm: AlgorithmId::SHA256
        })
    ));

    store.reset_counters();
    let hydrated_blake = cold_blake
        .hydrate_path_with_alg(&existing_path, &blake, &store, &v2_opts)
        .expect("hydrate 1 key blake3");
    let blake_gets = store.counters().gets;
    assert!(
        blake_gets <= 6,
        "expected <= 6 gets for BLAKE3 1-key hydrate, got {blake_gets}"
    );
    let mutated_blake = hydrated_blake
        .fork(&edit_existing)
        .expect("fork blake3 hydrated key");
    assert_eq!(
        mutated_blake.root_hash(&blake).unwrap(),
        mutated_hot.root_hash(&blake).unwrap()
    );

    // 7. Corrupt PA3X block fails closed with CorruptBlock on demand when hydrating.
    let FieldValue::MerkleMap(mm_for_corrupt) = cold.root().get_field(1).unwrap() else {
        panic!("expected MerkleMap");
    };
    let pa3x_hash = mm_for_corrupt.promoted_root_hash(&sha).unwrap();
    let corrupt_store = MemStore::new();
    let orig_pa3x = store.get(&pa3x_hash).unwrap().unwrap();
    let mut bad_pa3x = orig_pa3x.to_vec();
    let last_idx = bad_pa3x.len() - 1;
    bad_pa3x[last_idx] ^= 0xff;
    corrupt_store.put(pa3x_hash, Arc::from(bad_pa3x)).unwrap();
    assert!(matches!(
        cold.hydrate_path_with(&existing_path, &corrupt_store, &v2_opts),
        Err(ArcError::CorruptBlock { expected, .. }) if expected == pa3x_hash
    ));
}
