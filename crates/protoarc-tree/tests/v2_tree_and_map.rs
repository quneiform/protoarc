// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use protoarc_rule::{
    AlgorithmId, ChunkTreeConfig, HasherAlg, KeyedMapSiblingProof, RuleError, RuleHasher,
    RuleHasherAlg, Sha256Alg, TreeHash,
};
use protoarc_tree::{
    ArcError, BlockStore, ColdRef, DecodeOptions, EditOp, FieldDiff, FieldEdit, FieldKind,
    FieldKindTable, FieldPath, FieldValue, MapKey, Mask, MemStore, MerkleCollection, MerkleMap,
    NodeRef, PathStep, ProtoArc, ProtoNode, RedactionMode, Scalar, ScalarKind, ValueKind,
    decode_node_block, decode_node_block_with_config, encode_node_block, encode_node_block_with,
    verify_and_update_batch, verify_and_update_keyed_map, verify_and_update_root,
    verify_keyed_map_absence, verify_keyed_map_inclusion, verify_map_field_absence, verify_proof,
};
use sha2::Digest as _;

#[derive(Debug, Clone)]
struct AltTestHasher(sha2::Sha256);

impl RuleHasher for AltTestHasher {
    type Digest = [u8; 32];
    const ALGORITHM_ID: AlgorithmId = match AlgorithmId::from_u8(2) {
        Ok(id) => id,
        Err(_) => unreachable!(),
    };

    fn new() -> Self {
        let mut h = sha2::Sha256::new();
        h.update(b"alt-test-alg-2:");
        Self(h)
    }

    fn update(&mut self, data: &[u8]) {
        self.0.update(data);
    }

    fn finalize(self) -> [u8; 32] {
        self.0.finalize().into()
    }
}

struct CountingAlg {
    calls: AtomicUsize,
    inner: RuleHasherAlg<AltTestHasher>,
}

impl CountingAlg {
    fn new() -> Self {
        Self {
            calls: AtomicUsize::new(0),
            inner: RuleHasherAlg::new(),
        }
    }
}

impl HasherAlg for CountingAlg {
    fn algorithm_id(&self) -> AlgorithmId {
        self.inner.algorithm_id()
    }

    fn hash_parts(&self, parts: &[&[u8]]) -> TreeHash {
        self.calls.fetch_add(1, Ordering::Relaxed);
        self.inner.hash_parts(parts)
    }

    fn hash_chunk_node_raw(
        &self,
        tag: &[u8],
        count_varint: &[u8],
        children: &[TreeHash],
    ) -> TreeHash {
        self.calls.fetch_add(1, Ordering::Relaxed);
        self.inner.hash_chunk_node_raw(tag, count_varint, children)
    }
}

/// The hot child message at field 2.
fn child_of(arc: &ProtoArc) -> Arc<ProtoNode> {
    match arc.root().get_field(2) {
        Some(FieldValue::Message(NodeRef::Hot(c))) => Arc::clone(c),
        other => panic!("expected a hot child, got {other:?}"),
    }
}

#[test]
fn multi_algorithm_on_demand_cache_cold_ref_and_plain_hash_select() {
    let sha = Sha256Alg::new();
    let alt = CountingAlg::new();

    let mut child_f = BTreeMap::new();
    child_f.insert(1, FieldValue::string("child-value"));
    let child = ProtoNode::new(RedactionMode::None, child_f, vec![]);

    let mut root_f = BTreeMap::new();
    root_f.insert(1, FieldValue::Scalar(Scalar::Int32(7)));
    root_f.insert(2, FieldValue::Message(NodeRef::hot(child)));
    let arc = ProtoArc::new(RedactionMode::None, root_f, vec![]);

    // Lazy: neither SHA-256 nor Alt has run yet on construction!
    assert_eq!(alt.calls.load(Ordering::Relaxed), 0);
    assert!(arc.root().cached_hashes().is_empty());

    // Querying SHA-256 populates only SHA-256.
    let h_sha = arc.tree_hash();
    assert_eq!(alt.calls.load(Ordering::Relaxed), 0);
    assert_eq!(arc.root().cached_hashes().len(), 1);

    // Querying Alt computes Alt once and caches it; subsequent calls hit cache.
    let h_alt = arc.root_hash(&alt).unwrap();
    let first_calls = alt.calls.load(Ordering::Relaxed);
    assert!(first_calls >= 2);
    assert_eq!(arc.root_hash(&alt).unwrap(), h_alt);
    assert_eq!(alt.calls.load(Ordering::Relaxed), first_calls);

    let roots = arc.roots(&[&sha, &alt]).unwrap();
    assert_eq!(roots.get(&AlgorithmId::SHA256), Some(&h_sha));
    assert_eq!(roots.get(&alt.algorithm_id()), Some(&h_alt));

    // Was project_with collapsing the untouched child to a ColdRef carrying both algorithm
    // hashes: a PLAIN_HASH select of field 1 under both algorithms hides the
    // child as a stub carrying both digests, and both roots are unchanged.
    let ph = arc.rebuilt_in(RedactionMode::PlainHash).unwrap();
    let ph_roots = ph.roots(&[&sha, &alt]).unwrap();
    let mut kinds = FieldKindTable::new();
    let root_kind = kinds.root();
    kinds
        .field(
            root_kind,
            1,
            FieldKind::Singular(ValueKind::Scalar(ScalarKind::Int32)),
        )
        .unwrap();
    let selected = ph
        .apply_with(
            &Mask::selecting(vec![FieldPath::fields(&[1])]),
            &kinds,
            &[&sha, &alt],
        )
        .unwrap();
    assert_eq!(selected.roots(&[&sha, &alt]).unwrap(), ph_roots);
    let FieldValue::Stub(stub) = selected.get(&FieldPath::fields(&[2])).unwrap().unwrap() else {
        panic!("expected a stub of the child");
    };
    assert_eq!(stub.digest().hashes().len(), 2);
    assert_eq!(
        stub.get(AlgorithmId::SHA256),
        Some(child_of(&ph).hash_for(&sha).unwrap())
    );

    // ColdRef::multi rejects empty or conflicting hashes.
    assert_eq!(ColdRef::multi([]).unwrap_err(), ArcError::EmptyColdRef);
    assert!(matches!(
        ColdRef::multi([h_sha, TreeHash::sha256([0x11; 32])]),
        Err(ArcError::ConflictingColdHashes { .. })
    ));

    // Single-algorithm ColdRef returns MissingAlgorithmHash for another algorithm.
    let single_cold = ProtoArc::new(
        RedactionMode::None,
        BTreeMap::from([(1, FieldValue::Message(NodeRef::cold(h_sha)))]),
        vec![],
    );
    assert!(matches!(
        single_cold.root_hash(&alt),
        Err(ArcError::MissingAlgorithmHash { .. })
    ));
}

#[test]
fn large_bytes_and_string_chunk_tree_dehydrate_from_cold_and_hydrate_path() {
    let cfg = ChunkTreeConfig::new(32, 16, 2).unwrap();
    let big_bytes: Vec<u8> = (0..100u8).collect();
    let big_string: String = "abcd1234".repeat(12); // 96 bytes > 32

    let mut fields = BTreeMap::new();
    fields.insert(1, FieldValue::Scalar(Scalar::Uint32(55)));
    fields.insert(2, FieldValue::bytes(&big_bytes));
    fields.insert(3, FieldValue::string(&big_string));

    let node = ProtoNode::with_chunk_config(
        protoarc_tree::NodeKind::Message,
        RedactionMode::None,
        fields,
        vec![],
        cfg,
    )
    .unwrap();
    let arc = ProtoArc::from_node(Arc::new(node));

    let store = MemStore::new();
    let sha = Sha256Alg::new();
    let alt = CountingAlg::new();
    let roots = arc.dehydrate_with(&[&sha, &alt], &store).unwrap();
    let sha_root = roots[&AlgorithmId::SHA256];
    let alt_root = roots[&alt.algorithm_id()];

    // Loading from cold keeps large Bytes/String as ColdBytes/ColdString!
    let cold_sha = ProtoArc::from_cold_with_alg(
        sha_root,
        &sha,
        &store,
        &DecodeOptions::untrusted(),
        RedactionMode::None,
    )
    .unwrap();
    assert_eq!(cold_sha.tree_hash(), sha_root);
    assert!(matches!(
        cold_sha.get(&FieldPath::fields(&[2])).unwrap(),
        Some(FieldValue::ColdBytes(_))
    ));
    assert!(matches!(
        cold_sha.get(&FieldPath::fields(&[3])).unwrap(),
        Some(FieldValue::ColdString(_))
    ));

    // Hydrating field 2 restores exact Bytes while field 3 stays ColdString!
    let hyd_bytes = cold_sha
        .hydrate_path_with_alg(
            &FieldPath::fields(&[2]),
            &sha,
            &store,
            &DecodeOptions::untrusted(),
        )
        .unwrap();
    assert_eq!(
        hyd_bytes.get(&FieldPath::fields(&[2])).unwrap(),
        Some(&FieldValue::bytes(&big_bytes))
    );
    assert!(matches!(
        hyd_bytes.get(&FieldPath::fields(&[3])).unwrap(),
        Some(FieldValue::ColdString(_))
    ));

    // Hydrating field 3 under Alt algorithm restores exact String and preserves Alt root!
    let cold_alt = ProtoArc::from_cold_with_alg(
        alt_root,
        &alt,
        &store,
        &DecodeOptions::untrusted(),
        RedactionMode::None,
    )
    .unwrap();
    let hyd_str = cold_alt
        .hydrate_path_with_alg(
            &FieldPath::fields(&[3]),
            &alt,
            &store,
            &DecodeOptions::untrusted(),
        )
        .unwrap();
    assert_eq!(
        hyd_str.get(&FieldPath::fields(&[3])).unwrap(),
        Some(&FieldValue::string(&big_string))
    );
    assert_eq!(hyd_str.root_hash(&alt).unwrap(), alt_root);
}

#[test]
fn untrusted_load_verifies_message_block_body_directly_before_decode() {
    let store = MemStore::new();
    let fake_hash = TreeHash::sha256([0x42; 32]);
    // Corrupt block with invalid/descending field numbers: untrusted load catches hash mismatch
    // directly before decoding, returning CorruptBlock rather than DecodeBlock!
    let bad_order_block = b"PA3M\x02\x02\x01\x01\x01\x01\x01\x00".to_vec();
    store
        .put(fake_hash, bytes::Bytes::from(bad_order_block.clone()))
        .unwrap();
    assert!(matches!(
        ProtoArc::from_cold(fake_hash, &store, RedactionMode::None),
        Err(ArcError::CorruptBlock { expected, .. }) if expected == fake_hash
    ));
    // Trusted mode skips hash check and still rejects descending fields on decode!
    assert!(matches!(
        ProtoArc::from_cold_with(fake_hash, &store, &DecodeOptions::trusted(), RedactionMode::None),
        Err(ArcError::DecodeBlock(msg)) if msg.contains("strictly ascending")
    ));

    // Also verify encode_node_block / decode_node_block roundtrip.
    let node = ProtoNode::new(
        RedactionMode::None,
        BTreeMap::from([(1, FieldValue::Scalar(Scalar::Int32(99)))]),
        vec![],
    );
    let encoded = encode_node_block(&node);
    let decoded = decode_node_block(&encoded).unwrap();
    assert_eq!(decoded.tree_hash(), node.tree_hash());
}

#[test]
fn merkle_map_order_independent_sharing_proofs_absence_and_witnesses() {
    let sha = Sha256Alg::new();

    // Empty MerkleMap absence proof
    let empty = MerkleMap::empty();
    let abs_empty = empty.prove_absence(&MapKey::from("missing"), &sha).unwrap();
    assert!(verify_keyed_map_absence(empty.tree_hash(), &abs_empty));

    // Insertion order independence
    let mut m1 = MerkleMap::empty();
    for i in 0..40i64 {
        m1 = m1
            .insert(MapKey::Int(i), FieldValue::Scalar(Scalar::Int64(i * 10)))
            .unwrap();
    }
    let mut m2 = MerkleMap::empty();
    for i in (0..40i64).rev() {
        m2 = m2
            .insert(MapKey::Int(i), FieldValue::Scalar(Scalar::Int64(i * 10)))
            .unwrap();
    }
    assert_eq!(m1.len(), 40);
    assert_eq!(m1.tree_hash(), m2.tree_hash());
    assert_eq!(m1, m2);

    // Removing keys restores exact prior root hash
    let m1_plus = m1
        .insert(MapKey::Int(999), FieldValue::Scalar(Scalar::Int64(9990)))
        .unwrap();
    assert_eq!(
        m1_plus.remove(&MapKey::Int(999)).tree_hash(),
        m1.tree_hash()
    );

    // Batch edit shares untouched branches and matches sequential edits
    let m1_batch = m1
        .fork_batch(&[
            (MapKey::Int(5), Some(FieldValue::Scalar(Scalar::Int64(555)))),
            (
                MapKey::Int(100),
                Some(FieldValue::Scalar(Scalar::Int64(1000))),
            ),
            (MapKey::Int(12), None),
        ])
        .unwrap();
    let expected = m1
        .insert(MapKey::Int(5), FieldValue::Scalar(Scalar::Int64(555)))
        .unwrap()
        .insert(MapKey::Int(100), FieldValue::Scalar(Scalar::Int64(1000)))
        .unwrap()
        .remove(&MapKey::Int(12));
    assert_eq!(m1_batch.tree_hash(), expected.tree_hash());
    assert_eq!(
        m1_batch.get(&MapKey::Int(5)),
        Some(&FieldValue::Scalar(Scalar::Int64(555)))
    );
    assert_eq!(m1_batch.get(&MapKey::Int(12)), None);

    // Inclusion proof
    let inc = m1.prove_inclusion(&MapKey::Int(7), &sha).unwrap();
    assert!(verify_keyed_map_inclusion(m1.tree_hash(), &inc));
    assert!(!verify_keyed_map_inclusion(m1_batch.tree_hash(), &inc));

    // Absence proofs across multiple absent keys (covering EmptySlot and/or LeafMismatch)
    for absent_k in [41i64, 42, 43, 44, 45, 500, -1, -999] {
        let abs = m1.prove_absence(&MapKey::Int(absent_k), &sha).unwrap();
        assert!(verify_keyed_map_absence(m1.tree_hash(), &abs));
    }

    // Update witness (replace existing key 7, remove existing key 8)
    let w_rep = m1
        .witness_update(
            &MapKey::Int(7),
            Some(&FieldValue::Scalar(Scalar::Int64(777))),
            &sha,
        )
        .unwrap();
    let next_root = verify_and_update_keyed_map(m1.tree_hash(), &w_rep).unwrap();
    assert_eq!(
        next_root,
        m1.insert(MapKey::Int(7), FieldValue::Scalar(Scalar::Int64(777)))
            .unwrap()
            .tree_hash()
    );

    let w_rem = m1.witness_update(&MapKey::Int(8), None, &sha).unwrap();
    let rem_root = verify_and_update_keyed_map(m1.tree_hash(), &w_rem).unwrap();
    assert_eq!(rem_root, m1.remove(&MapKey::Int(8)).tree_hash());

    // ProtoArc map absence & update witnesses
    let sub = ProtoNode::new(
        RedactionMode::None,
        BTreeMap::from([(
            1,
            FieldValue::map(BTreeMap::from([
                (MapKey::from("a"), FieldValue::Scalar(Scalar::Int32(1))),
                (MapKey::from("c"), FieldValue::Scalar(Scalar::Int32(3))),
            ])),
        )]),
        vec![],
    );
    let arc = ProtoArc::new(
        RedactionMode::None,
        BTreeMap::from([
            (1, FieldValue::Scalar(Scalar::Int32(5))),
            (2, FieldValue::Message(NodeRef::hot(sub))),
        ]),
        vec![],
    );
    let map_abs = arc
        .prove_map_absence(&FieldPath::fields(&[2, 1]), &MapKey::from("b"), &sha)
        .unwrap();
    assert!(verify_map_field_absence(arc.tree_hash(), &map_abs));

    let diff = FieldDiff::new(vec![
        FieldEdit::set(
            FieldPath::fields(&[1]),
            FieldValue::Scalar(Scalar::Int32(9)),
        ),
        FieldEdit::set(
            FieldPath::new(vec![PathStep::field(2), PathStep::key(1, "b")]),
            FieldValue::Scalar(Scalar::Int32(2)),
        ),
    ]);
    let w_single = arc
        .witness_update(
            &FieldPath::fields(&[1]),
            &EditOp::Set(FieldValue::Scalar(Scalar::Int32(9))),
            &sha,
        )
        .unwrap();
    let forked_single = arc
        .fork(&FieldDiff::new(vec![FieldEdit::set(
            FieldPath::fields(&[1]),
            FieldValue::Scalar(Scalar::Int32(9)),
        )]))
        .unwrap();
    assert_eq!(
        verify_and_update_root(arc.tree_hash(), &w_single).unwrap(),
        forked_single.tree_hash()
    );

    let w_batch = arc.witness_batch(&diff, &sha).unwrap();
    let forked_batch = arc.fork(&diff).unwrap();
    assert_eq!(
        verify_and_update_batch(arc.tree_hash(), &w_batch).unwrap(),
        forked_batch.tree_hash()
    );

    // Proof & MerkleCollection multi-algorithm parity
    let alt = CountingAlg::new();
    let col = MerkleCollection::from_leaves(vec![
        ProtoNode::new(
            RedactionMode::None,
            BTreeMap::from([(1, FieldValue::Scalar(Scalar::Int32(1)))]),
            vec![],
        ),
        ProtoNode::new(
            RedactionMode::None,
            BTreeMap::from([(1, FieldValue::Scalar(Scalar::Int32(2)))]),
            vec![],
        ),
    ])
    .unwrap();
    assert_eq!(col.root_hash(&sha).unwrap(), col.tree_hash());
    let alt_col_root = col.root_hash(&alt).unwrap();
    assert_ne!(alt_col_root, col.tree_hash());
    let p0 = arc.prove(&FieldPath::fields(&[2, 1])).unwrap();
    assert!(verify_proof(arc.tree_hash(), &p0, RedactionMode::None));
}

#[cfg(feature = "mmap")]
#[test]
fn mmap_slab_push_bytes_with_agrees_with_protonode_chunk_tree() {
    use protoarc_tree::{SlabBuilder, provisional_chunk_config};

    let cfg = provisional_chunk_config();
    let payload: Vec<u8> = (0u8..=255).cycle().take(1024).collect();
    let mut builder = SlabBuilder::new().unwrap();
    let r = builder
        .push_bytes_with(&payload, &Sha256Alg::new(), &cfg)
        .unwrap();
    let slab = builder.seal().unwrap();
    let frozen = slab.leaf(r).unwrap();

    let node = ProtoNode::new(
        RedactionMode::None,
        BTreeMap::from([(1, FieldValue::frozen_bytes(frozen.clone()))]),
        vec![],
    );
    let node_inline = ProtoNode::new(
        RedactionMode::None,
        BTreeMap::from([(1, FieldValue::bytes(&payload))]),
        vec![],
    );
    assert_eq!(node.tree_hash(), node_inline.tree_hash());
    assert_eq!(frozen.tree_hash(), protoarc_tree::hash_bytes_leaf(&payload));
}

#[test]
fn bug1_repeated_and_map_cold_bytes_and_string_use_active_hasher_alg() {
    let cfg = ChunkTreeConfig::new(8, 4, 2).unwrap();
    let sha = Sha256Alg::new();
    let alt2 = RuleHasherAlg::<AltTestHasher>::new();

    let big_bytes = vec![0xABu8; 32];
    let big_str = "wxyz".repeat(8); // 32 bytes > 8

    let hot = ProtoNode::with_chunk_config(
        protoarc_tree::NodeKind::Message,
        RedactionMode::None,
        BTreeMap::from([
            (1, FieldValue::repeated(vec![FieldValue::bytes(&big_bytes)])),
            (
                2,
                FieldValue::map(BTreeMap::from([(
                    MapKey::from("k"),
                    FieldValue::string(&big_str),
                )])),
            ),
        ]),
        vec![],
        cfg,
    )
    .unwrap();
    let hot_arc = ProtoArc::from_node(Arc::new(hot));

    // Dehydrate under alt2 only, reload cold under alt2, and re-encode under alt2.
    let store = MemStore::new();
    let alt_root = hot_arc.dehydrate_with(&[&alt2], &store).unwrap()[&alt2.algorithm_id()];
    let cold_alt = ProtoArc::from_cold_with_alg_and_config(
        alt_root,
        &alt2,
        &store,
        &DecodeOptions::untrusted(),
        cfg,
        RedactionMode::None,
    )
    .unwrap();
    let encoded_alt = encode_node_block_with(&alt2, cold_alt.root()).unwrap();
    assert_eq!(
        encoded_alt,
        encode_node_block_with(&alt2, hot_arc.root()).unwrap()
    );
    assert_eq!(
        cold_alt.root_hash(&alt2).unwrap(),
        hot_arc.root_hash(&alt2).unwrap()
    );

    // Multi-alg ColdRef inside Repeated and Map must hash using alt2, not SHA-256!
    let sha_bytes_digest =
        protoarc_rule::hash_bytes_chunk_tree_dyn(&sha, &big_bytes, &cfg).unwrap();
    let alt_bytes_digest =
        protoarc_rule::hash_bytes_chunk_tree_dyn(&alt2, &big_bytes, &cfg).unwrap();
    let sha_str_digest = protoarc_rule::hash_string_chunk_tree_dyn(&sha, &big_str, &cfg).unwrap();
    let alt_str_digest = protoarc_rule::hash_string_chunk_tree_dyn(&alt2, &big_str, &cfg).unwrap();

    let multi_cold = ProtoNode::with_chunk_config(
        protoarc_tree::NodeKind::Message,
        RedactionMode::None,
        BTreeMap::from([
            (
                1,
                FieldValue::repeated(vec![FieldValue::ColdBytes(
                    ColdRef::multi([sha_bytes_digest, alt_bytes_digest]).unwrap(),
                )]),
            ),
            (
                2,
                FieldValue::map(BTreeMap::from([(
                    MapKey::from("k"),
                    FieldValue::ColdString(
                        ColdRef::multi([sha_str_digest, alt_str_digest]).unwrap(),
                    ),
                )])),
            ),
        ]),
        vec![],
        cfg,
    )
    .unwrap();
    assert_eq!(
        multi_cold.hash_for(&alt2).unwrap(),
        hot_arc.root_hash(&alt2).unwrap()
    );
    assert_eq!(
        encode_node_block_with(&alt2, &multi_cold).unwrap(),
        encoded_alt
    );
}

#[test]
fn bug2_merkle_map_witness_update_2_to_1_and_3_to_2_colliding_prefix_removals() {
    let sha = Sha256Alg::new();

    // 2 -> 1 removal
    let m2 = MerkleMap::from_entries([
        (MapKey::Int(1), FieldValue::Scalar(Scalar::Int64(10))),
        (MapKey::Int(2), FieldValue::Scalar(Scalar::Int64(20))),
    ])
    .unwrap();
    let w2 = m2.witness_update(&MapKey::Int(2), None, &sha).unwrap();
    assert_eq!(
        verify_and_update_keyed_map(m2.tree_hash(), &w2).unwrap(),
        m2.remove(&MapKey::Int(2)).tree_hash()
    );

    // 3 -> 2 colliding depth-0 prefix removal AND 3 -> 2 non-collapsing removal
    let k_a = MapKey::Int(0);
    let nib_at = |k: &MapKey, depth: usize| -> u8 {
        let rk = protoarc_rule::keyed_map_radix::<protoarc_rule::Sha256Hasher>(k);
        let b = rk[depth / 2];
        if depth.is_multiple_of(2) {
            b >> 4
        } else {
            b & 0x0f
        }
    };
    let n0 = nib_at(&k_a, 0);
    let n1 = nib_at(&k_a, 1);
    let mut i = 1i64;
    let k_b = loop {
        let cand = MapKey::Int(i);
        if nib_at(&cand, 0) == n0 && nib_at(&cand, 1) != n1 {
            break cand;
        }
        i += 1;
    };
    let k_c = loop {
        let cand = MapKey::Int(i);
        if nib_at(&cand, 0) != n0 {
            break cand;
        }
        i += 1;
    };
    let m3 = MerkleMap::from_entries([
        (k_a.clone(), FieldValue::Scalar(Scalar::Int64(1))),
        (k_b.clone(), FieldValue::Scalar(Scalar::Int64(2))),
        (k_c.clone(), FieldValue::Scalar(Scalar::Int64(3))),
    ])
    .unwrap();
    let w3_b = m3.witness_update(&k_b, None, &sha).unwrap();
    assert_eq!(
        verify_and_update_keyed_map(m3.tree_hash(), &w3_b).unwrap(),
        m3.remove(&k_b).tree_hash()
    );
    let w3_c = m3.witness_update(&k_c, None, &sha).unwrap();
    assert_eq!(
        verify_and_update_keyed_map(m3.tree_hash(), &w3_c).unwrap(),
        m3.remove(&k_c).tree_hash()
    );

    // 3 -> 2 with 2-level colliding prefix (k_a, k_b2 collide at depth 0 and 1, differ at depth 2)
    let n2 = nib_at(&k_a, 2);
    let mut j = 1000i64;
    let k_b2 = loop {
        let cand = MapKey::Int(j);
        if nib_at(&cand, 0) == n0 && nib_at(&cand, 1) == n1 && nib_at(&cand, 2) != n2 {
            break cand;
        }
        j += 1;
    };
    let m3_deep = MerkleMap::from_entries([
        (k_a.clone(), FieldValue::Scalar(Scalar::Int64(1))),
        (k_b2.clone(), FieldValue::Scalar(Scalar::Int64(2))),
        (k_c.clone(), FieldValue::Scalar(Scalar::Int64(3))),
    ])
    .unwrap();
    let w3_deep = m3_deep.witness_update(&k_b2, None, &sha).unwrap();
    assert_eq!(
        verify_and_update_keyed_map(m3_deep.tree_hash(), &w3_deep).unwrap(),
        m3_deep.remove(&k_b2).tree_hash()
    );
}

#[test]
fn bug3_custom_chunk_config_from_cold_hydrate_fork_and_redehydrate() {
    let cfg = ChunkTreeConfig::new(16, 4, 2).unwrap();
    let sha = Sha256Alg::new();
    let alt2 = RuleHasherAlg::<AltTestHasher>::new();

    let b32 = vec![0x32u8; 32];
    let b300 = vec![0x77u8; 300];
    let node = ProtoNode::with_chunk_config(
        protoarc_tree::NodeKind::Message,
        RedactionMode::None,
        BTreeMap::from([
            (1, FieldValue::bytes(&b32)),
            (2, FieldValue::bytes(&b300)),
            (3, FieldValue::Scalar(Scalar::Int32(10))),
        ]),
        vec![],
        cfg,
    )
    .unwrap();
    let arc = ProtoArc::from_node(Arc::new(node));

    let store1 = MemStore::new();
    let roots = arc.dehydrate_with(&[&sha, &alt2], &store1).unwrap();
    let sha_root = roots[&AlgorithmId::SHA256];
    let alt_root = roots[&alt2.algorithm_id()];

    // Also check decode_node_block_with_config preserves custom ChunkTreeConfig.
    let block_bytes = encode_node_block_with(&sha, arc.root()).unwrap();
    let decoded =
        decode_node_block_with_config(&block_bytes, &DecodeOptions::untrusted(), cfg).unwrap();
    assert_eq!(decoded.chunk_config(), &cfg);
    assert_eq!(decoded.tree_hash(), sha_root);

    // Load with custom config, hydrate fields 1 & 2, verify alt2 matches, fork field 3, re-dehydrate.
    let cold = ProtoArc::from_cold_with_config(
        sha_root,
        &store1,
        &DecodeOptions::untrusted(),
        cfg,
        RedactionMode::None,
    )
    .unwrap();
    assert_eq!(cold.root().chunk_config(), &cfg);
    let hyd1 = cold
        .hydrate_path_with_config(
            &FieldPath::fields(&[1]),
            &store1,
            &DecodeOptions::untrusted(),
            cfg,
        )
        .unwrap();
    assert_eq!(hyd1.tree_hash(), sha_root);
    // Field 2 is still ColdBytes(SHA-256 only) until hydrated.
    assert!(matches!(
        hyd1.root_hash(&alt2),
        Err(ArcError::MissingAlgorithmHash { algorithm }) if algorithm == alt2.algorithm_id()
    ));

    let hyd12 = hyd1
        .hydrate_path_with_config(
            &FieldPath::fields(&[2]),
            &store1,
            &DecodeOptions::untrusted(),
            cfg,
        )
        .unwrap();
    assert_eq!(hyd12.root_hash(&alt2).unwrap(), alt_root);

    let forked = hyd12
        .fork(&FieldDiff::new(vec![FieldEdit::set(
            FieldPath::fields(&[3]),
            FieldValue::Scalar(Scalar::Int32(99)),
        )]))
        .unwrap();
    assert_eq!(forked.root().chunk_config(), &cfg);

    let store2 = MemStore::new();
    let root2 = forked.dehydrate(&store2).unwrap();
    let reloaded = ProtoArc::from_cold_with_config(
        root2,
        &store2,
        &DecodeOptions::untrusted(),
        cfg,
        RedactionMode::None,
    )
    .unwrap();
    let rehydrated = reloaded
        .hydrate_path_with_config(
            &FieldPath::fields(&[2]),
            &store2,
            &DecodeOptions::untrusted(),
            cfg,
        )
        .unwrap();
    assert_eq!(
        rehydrated.get(&FieldPath::fields(&[2])).unwrap(),
        Some(&FieldValue::bytes(&b300))
    );
    assert_eq!(rehydrated.tree_hash(), forked.tree_hash());
}

#[test]
fn bug4_witness_batch_matches_fork_across_sequential_same_field_edits() {
    let sha = Sha256Alg::new();

    // Case 1: [Remove(1[0]), Set(1[0], 99)] on Repeated([10, 20])
    let arc_rep = ProtoArc::new(
        RedactionMode::None,
        BTreeMap::from([(
            1,
            FieldValue::repeated(vec![
                FieldValue::Scalar(Scalar::Int32(10)),
                FieldValue::Scalar(Scalar::Int32(20)),
            ]),
        )]),
        vec![],
    );
    let diff1 = FieldDiff::new(vec![
        FieldEdit::remove(FieldPath::new(vec![PathStep::index(1, 0)])),
        FieldEdit::set(
            FieldPath::new(vec![PathStep::index(1, 0)]),
            FieldValue::Scalar(Scalar::Int32(99)),
        ),
    ]);
    let f1 = arc_rep.fork(&diff1).unwrap();
    let w1 = arc_rep.witness_batch(&diff1, &sha).unwrap();
    assert_eq!(
        verify_and_update_batch(arc_rep.tree_hash(), &w1).unwrap(),
        f1.tree_hash()
    );

    // Case 2: [Set(1[0], 99), Remove(1[0])] on Repeated([10, 20])
    let diff2 = FieldDiff::new(vec![
        FieldEdit::set(
            FieldPath::new(vec![PathStep::index(1, 0)]),
            FieldValue::Scalar(Scalar::Int32(99)),
        ),
        FieldEdit::remove(FieldPath::new(vec![PathStep::index(1, 0)])),
    ]);
    let f2 = arc_rep.fork(&diff2).unwrap();
    let w2 = arc_rep.witness_batch(&diff2, &sha).unwrap();
    assert_eq!(
        verify_and_update_batch(arc_rep.tree_hash(), &w2).unwrap(),
        f2.tree_hash()
    );

    // Case 3: [Set(1, Map({"a": 1})), Set(1["b"], 2)] on empty ProtoArc
    let empty = ProtoArc::empty(RedactionMode::None);
    let diff3 = FieldDiff::new(vec![
        FieldEdit::set(
            FieldPath::fields(&[1]),
            FieldValue::map(BTreeMap::from([(
                MapKey::from("a"),
                FieldValue::Scalar(Scalar::Int32(1)),
            )])),
        ),
        FieldEdit::set(
            FieldPath::new(vec![PathStep::key(1, "b")]),
            FieldValue::Scalar(Scalar::Int32(2)),
        ),
    ]);
    let f3 = empty.fork(&diff3).unwrap();
    let w3 = empty.witness_batch(&diff3, &sha).unwrap();
    assert_eq!(
        verify_and_update_batch(empty.tree_hash(), &w3).unwrap(),
        f3.tree_hash()
    );

    // Case 4: Auto-vivifying missing intermediate message on Set + overwriting Scalar with Map
    let scalar_arc = ProtoArc::new(
        RedactionMode::None,
        BTreeMap::from([(2, FieldValue::Scalar(Scalar::Int32(7)))]),
        vec![],
    );
    let diff4 = FieldDiff::new(vec![
        FieldEdit::set(
            FieldPath::fields(&[1, 3]),
            FieldValue::Scalar(Scalar::Int32(55)),
        ),
        FieldEdit::remove(FieldPath::fields(&[2])),
        FieldEdit::set(
            FieldPath::new(vec![PathStep::key(2, "k")]),
            FieldValue::Scalar(Scalar::Int32(8)),
        ),
    ]);
    let f4 = scalar_arc.fork(&diff4).unwrap();
    let w4 = scalar_arc.witness_batch(&diff4, &sha).unwrap();
    assert_eq!(
        verify_and_update_batch(scalar_arc.tree_hash(), &w4).unwrap(),
        f4.tree_hash()
    );

    // Case 5: Nested repeated message remove + descend in same batch
    let child_a = ProtoNode::new(
        RedactionMode::None,
        BTreeMap::from([(1, FieldValue::Scalar(Scalar::Int32(1)))]),
        vec![],
    );
    let child_b = ProtoNode::new(
        RedactionMode::None,
        BTreeMap::from([(1, FieldValue::Scalar(Scalar::Int32(2)))]),
        vec![],
    );
    let rep_msg_arc = ProtoArc::new(
        RedactionMode::None,
        BTreeMap::from([(
            1,
            FieldValue::repeated(vec![
                FieldValue::Message(NodeRef::hot(child_a)),
                FieldValue::Message(NodeRef::hot(child_b)),
            ]),
        )]),
        vec![],
    );
    let diff5 = FieldDiff::new(vec![
        FieldEdit::remove(FieldPath::new(vec![PathStep::index(1, 0)])),
        FieldEdit::set(
            FieldPath::new(vec![PathStep::index(1, 0), PathStep::field(1)]),
            FieldValue::Scalar(Scalar::Int32(42)),
        ),
    ]);
    let f5 = rep_msg_arc.fork(&diff5).unwrap();
    let w5 = rep_msg_arc.witness_batch(&diff5, &sha).unwrap();
    assert_eq!(
        verify_and_update_batch(rep_msg_arc.tree_hash(), &w5).unwrap(),
        f5.tree_hash()
    );
}

#[test]
fn bug5_node_ref_and_proto_arc_partial_eq_never_panics_on_non_sha256_cold_refs() {
    let alt2 = RuleHasherAlg::<AltTestHasher>::new();
    let alt_digest = alt2.hash_chunk_root(
        false,
        32,
        TreeHash::with_algorithm_id(alt2.algorithm_id(), [0x55; 32]),
    );
    let node = ProtoNode::new(
        RedactionMode::None,
        BTreeMap::from([(1, FieldValue::ColdBytes(ColdRef::single(alt_digest)))]),
        vec![],
    );
    let nr1 = NodeRef::hot(node.clone());
    let nr2 = NodeRef::hot(node.clone());
    assert_eq!(nr1, nr2);

    let arc1 = ProtoArc::from_node(Arc::new(node.clone()));
    let arc2 = ProtoArc::from_node(Arc::new(node));
    assert_eq!(arc1, arc2);
    assert!(arc1.try_tree_hash().is_err());

    // After caching alt2 hash on one side, equality still works without panicking.
    let h_alt = arc1.root_hash(&alt2).unwrap();
    assert_eq!(arc1, arc2);
    let cold_sha = NodeRef::cold(TreeHash::sha256([0x11; 32]));
    assert_ne!(nr1, cold_sha);
    let cold_alt = NodeRef::cold(h_alt);
    assert_eq!(NodeRef::Hot(Arc::clone(arc1.root())), cold_alt);
}

#[test]
fn r3_keyed_map_witness_sole_sibling_authentication_and_forgery_rejection() {
    let sha = Sha256Alg::new();
    let nib_at = |k: &MapKey, depth: usize| -> u8 {
        let rk = protoarc_rule::keyed_map_radix::<protoarc_rule::Sha256Hasher>(k);
        let b = rk[depth / 2];
        if depth.is_multiple_of(2) {
            b >> 4
        } else {
            b & 0x0f
        }
    };

    let k_a = MapKey::Int(0);
    let n0_a = nib_at(&k_a, 0);
    let n1_a = nib_at(&k_a, 1);
    let n2_a = nib_at(&k_a, 2);

    let mut i = 1i64;
    let k_b = loop {
        let cand = MapKey::Int(i);
        if nib_at(&cand, 0) == n0_a && nib_at(&cand, 1) != n1_a {
            break cand;
        }
        i += 1;
    };
    let k_c = loop {
        let cand = MapKey::Int(i);
        if nib_at(&cand, 0) != n0_a {
            break cand;
        }
        i += 1;
    };
    let n0_c = nib_at(&k_c, 0);
    let k_d = loop {
        let cand = MapKey::Int(i);
        if nib_at(&cand, 0) == n0_c && nib_at(&cand, 1) != nib_at(&k_c, 1) {
            break cand;
        }
        i += 1;
    };

    // 3 -> 2: {k_a, k_b, k_c}.
    let m3 = MerkleMap::from_entries([
        (k_a.clone(), FieldValue::Scalar(Scalar::Int64(1))),
        (k_b.clone(), FieldValue::Scalar(Scalar::Int64(2))),
        (k_c.clone(), FieldValue::Scalar(Scalar::Int64(3))),
    ])
    .unwrap();

    // Case 1: 3 -> 2 removing k_b where sole sibling is SingleLeaf(k_a) (must collapse).
    let w3_b = m3.witness_update(&k_b, None, &sha).unwrap();
    assert!(matches!(
        w3_b.sibling_proof,
        Some(KeyedMapSiblingProof::SingleLeaf(_))
    ));
    assert_eq!(
        verify_and_update_keyed_map(m3.tree_hash(), &w3_b).unwrap(),
        m3.remove(&k_b).tree_hash()
    );

    let mut forged_3_none = w3_b.clone();
    forged_3_none.sibling_proof = None;
    assert_eq!(
        verify_and_update_keyed_map(m3.tree_hash(), &forged_3_none),
        Err(RuleError::WitnessMismatch)
    );

    let mut forged_3_internal_1slot = w3_b.clone();
    forged_3_internal_1slot.sibling_proof = Some(KeyedMapSiblingProof::InternalSlots(
        BTreeMap::from([(2, TreeHash::ZERO)]),
    ));
    assert_eq!(
        verify_and_update_keyed_map(m3.tree_hash(), &forged_3_internal_1slot),
        Err(RuleError::WitnessMismatch)
    );

    let mut forged_3_internal_2slots = w3_b;
    forged_3_internal_2slots.sibling_proof =
        Some(KeyedMapSiblingProof::InternalSlots(BTreeMap::from([
            (2, TreeHash::ZERO),
            (3, TreeHash::sha256([1u8; 32])),
        ])));
    assert_eq!(
        verify_and_update_keyed_map(m3.tree_hash(), &forged_3_internal_2slots),
        Err(RuleError::WitnessMismatch)
    );

    // Case 2: 3 -> 2 removing k_c where sole sibling IS an Internal 2-entry bucket (stays uncollapsed).
    let w3_c = m3.witness_update(&k_c, None, &sha).unwrap();
    assert!(matches!(
        w3_c.sibling_proof,
        Some(KeyedMapSiblingProof::InternalSlots(ref slots)) if slots.len() == 2
    ));
    assert_eq!(
        verify_and_update_keyed_map(m3.tree_hash(), &w3_c).unwrap(),
        m3.remove(&k_c).tree_hash()
    );
    let mut forged_3_c_none = w3_c.clone();
    forged_3_c_none.sibling_proof = None;
    assert_eq!(
        verify_and_update_keyed_map(m3.tree_hash(), &forged_3_c_none),
        Err(RuleError::WitnessMismatch)
    );

    // Case 3: 4 -> 3 removing k_b where sole sibling is SingleLeaf(k_a) (must collapse).
    let m4 = m3
        .insert(k_d.clone(), FieldValue::Scalar(Scalar::Int64(4)))
        .unwrap();
    let w4_b = m4.witness_update(&k_b, None, &sha).unwrap();
    assert!(matches!(
        w4_b.sibling_proof,
        Some(KeyedMapSiblingProof::SingleLeaf(_))
    ));
    assert_eq!(
        verify_and_update_keyed_map(m4.tree_hash(), &w4_b).unwrap(),
        m4.remove(&k_b).tree_hash()
    );
    let mut forged_4_none = w4_b.clone();
    forged_4_none.sibling_proof = None;
    assert_eq!(
        verify_and_update_keyed_map(m4.tree_hash(), &forged_4_none),
        Err(RuleError::WitnessMismatch)
    );
    let mut forged_4_bad_internal = w4_b;
    forged_4_bad_internal.sibling_proof =
        Some(KeyedMapSiblingProof::InternalSlots(BTreeMap::from([
            (2, TreeHash::ZERO),
            (3, TreeHash::ZERO),
        ])));
    assert_eq!(
        verify_and_update_keyed_map(m4.tree_hash(), &forged_4_bad_internal),
        Err(RuleError::WitnessMismatch)
    );

    // Case 4: 4 -> 3 removing a leaf whose sole sibling IS an Internal 2-entry bucket.
    // Put k_a, k_a2 sharing nibbles 0 & 1 (diverging at nibble 2) and k_b under n0_a (diverging at nibble 1),
    // plus k_c at n0_c. Removing k_b leaves depth-1 under n0_a with sole sibling Internal({k_a, k_a2}).
    let mut j = 10_000i64;
    let k_a2 = loop {
        let cand = MapKey::Int(j);
        if nib_at(&cand, 0) == n0_a && nib_at(&cand, 1) == n1_a && nib_at(&cand, 2) != n2_a {
            break cand;
        }
        j += 1;
    };
    let m4_int = MerkleMap::from_entries([
        (k_a, FieldValue::Scalar(Scalar::Int64(1))),
        (k_a2, FieldValue::Scalar(Scalar::Int64(2))),
        (k_b.clone(), FieldValue::Scalar(Scalar::Int64(3))),
        (k_c, FieldValue::Scalar(Scalar::Int64(4))),
    ])
    .unwrap();
    let w4_int = m4_int.witness_update(&k_b, None, &sha).unwrap();
    assert!(matches!(
        w4_int.sibling_proof,
        Some(KeyedMapSiblingProof::InternalSlots(ref slots)) if slots.len() == 2
    ));
    assert_eq!(
        verify_and_update_keyed_map(m4_int.tree_hash(), &w4_int).unwrap(),
        m4_int.remove(&k_b).tree_hash()
    );
    let mut forged_4_int_none = w4_int;
    forged_4_int_none.sibling_proof = None;
    assert_eq!(
        verify_and_update_keyed_map(m4_int.tree_hash(), &forged_4_int_none),
        Err(RuleError::WitnessMismatch)
    );
}

#[test]
fn r4_keyed_map_witness_3_to_2_with_1_slot_internal_slots_sibling() {
    let sha = Sha256Alg::new();
    let nib_at = |k: &MapKey, depth: usize| -> u8 {
        let rk = protoarc_rule::keyed_map_radix::<protoarc_rule::Sha256Hasher>(k);
        let b = rk[depth / 2];
        if depth.is_multiple_of(2) {
            b >> 4
        } else {
            b & 0x0f
        }
    };

    // k1 and k2 share radix nibbles 0 and 1 (diverging at nibble 2); k3 diverges at nibble 0.
    let k1 = MapKey::Int(0);
    let n0_1 = nib_at(&k1, 0);
    let n1_1 = nib_at(&k1, 1);
    let n2_1 = nib_at(&k1, 2);

    let mut i = 1i64;
    let k2 = loop {
        let cand = MapKey::Int(i);
        if nib_at(&cand, 0) == n0_1 && nib_at(&cand, 1) == n1_1 && nib_at(&cand, 2) != n2_1 {
            break cand;
        }
        i += 1;
    };
    let k3 = loop {
        let cand = MapKey::Int(i);
        if nib_at(&cand, 0) != n0_1 {
            break cand;
        }
        i += 1;
    };

    // Positive: removing k3 leaves a 1-slot Internal sibling ({n1_1+2: depth2_hash}).
    let m3 = MerkleMap::from_entries([
        (k1.clone(), FieldValue::Scalar(Scalar::Int64(10))),
        (k2, FieldValue::Scalar(Scalar::Int64(20))),
        (k3.clone(), FieldValue::Scalar(Scalar::Int64(30))),
    ])
    .unwrap();
    let w3_k3 = m3.witness_update(&k3, None, &sha).unwrap();
    assert!(matches!(
        w3_k3.sibling_proof,
        Some(KeyedMapSiblingProof::InternalSlots(ref slots)) if slots.len() == 1
    ));
    assert_eq!(
        verify_and_update_keyed_map(m3.tree_hash(), &w3_k3).unwrap(),
        m3.remove(&k3).tree_hash()
    );

    // Negative 1: empty InternalSlots MUST be rejected.
    let mut w_empty_internal = w3_k3.clone();
    w_empty_internal.sibling_proof = Some(KeyedMapSiblingProof::InternalSlots(BTreeMap::new()));
    assert_eq!(
        verify_and_update_keyed_map(m3.tree_hash(), &w_empty_internal),
        Err(RuleError::WitnessMismatch)
    );

    // Negative 2: 1-slot InternalSlots forged over a SingleLeaf old root MUST be rejected.
    let k_sib = loop {
        let cand = MapKey::Int(i);
        if nib_at(&cand, 0) == n0_1 && nib_at(&cand, 1) != n1_1 {
            break cand;
        }
        i += 1;
    };
    let m3_single_sib = MerkleMap::from_entries([
        (k1, FieldValue::Scalar(Scalar::Int64(10))),
        (k_sib.clone(), FieldValue::Scalar(Scalar::Int64(25))),
        (k3, FieldValue::Scalar(Scalar::Int64(30))),
    ])
    .unwrap();
    let mut w_single_sib = m3_single_sib.witness_update(&k_sib, None, &sha).unwrap();
    assert!(matches!(
        w_single_sib.sibling_proof,
        Some(KeyedMapSiblingProof::SingleLeaf(_))
    ));
    w_single_sib.sibling_proof = Some(KeyedMapSiblingProof::InternalSlots(BTreeMap::from([(
        u32::from(n1_1) + 2,
        m3_single_sib.tree_hash(),
    )])));
    assert_eq!(
        verify_and_update_keyed_map(m3_single_sib.tree_hash(), &w_single_sib),
        Err(RuleError::WitnessMismatch)
    );
}

#[test]
fn t2_f02_05_direct_proto_node_view_under_alt_alg_rejects_sha256_child_hash() {
    let sha = Sha256Alg::new();
    let alt2 = RuleHasherAlg::<AltTestHasher>::new();
    let cfg = protoarc_tree::provisional_chunk_config();

    let leaf = ProtoNode::new(
        RedactionMode::None,
        BTreeMap::from([(1, FieldValue::Scalar(Scalar::Int32(42)))]),
        vec![],
    );
    let parent = ProtoNode::new(
        RedactionMode::None,
        BTreeMap::from([
            (1, FieldValue::Message(NodeRef::hot(leaf.clone()))),
            (
                2,
                FieldValue::repeated(vec![FieldValue::Message(NodeRef::hot(leaf.clone()))]),
            ),
            (
                3,
                FieldValue::map(BTreeMap::from([(
                    MapKey::from("k"),
                    FieldValue::Message(NodeRef::hot(leaf)),
                )])),
            ),
        ]),
        vec![],
    );

    // ProtoNode::hash_for and protoarc_tree::encode_node_block_with resolve children under alt2.
    assert!(parent.hash_for(&alt2).is_ok());
    assert!(encode_node_block_with(&alt2, &parent).is_ok());

    // Calling protoarc_rule::{hash_node_dyn, encode_node_block_with} directly on ProtoNode's
    // SHA-256 NodeView<TreeHash> impl under alt2 MUST reject the SHA-256 child TreeHash!
    assert_eq!(
        protoarc_rule::hash_node_dyn(&alt2, &cfg, RedactionMode::None, &parent),
        Err(RuleError::InvalidAlgorithmId(1))
    );
    assert_eq!(
        protoarc_rule::encode_node_block_with(&alt2, &parent, &cfg, RedactionMode::None),
        Err(RuleError::InvalidAlgorithmId(1))
    );

    // Matching SHA-256 succeeds.
    assert_eq!(
        protoarc_rule::hash_node_dyn(&sha, &cfg, RedactionMode::None, &parent).unwrap(),
        parent.try_tree_hash().unwrap()
    );
    assert_eq!(
        protoarc_rule::encode_node_block_with(&sha, &parent, &cfg, RedactionMode::None).unwrap(),
        encode_node_block(&parent)
    );
}

#[cfg(feature = "mmap")]
#[test]
fn mmap_slab_push_bytes_with_honors_custom_chunk_config_for_sha256_and_custom_alg() {
    use protoarc_tree::{NodeKind, SlabBuilder};

    let sha = Sha256Alg::new();
    let alt2 = RuleHasherAlg::<AltTestHasher>::new();

    // Case 1: 256 < payload.len() <= cfg_large.inline_bytes_threshold (300 <= 512)
    // Must hash inline under cfg_large instead of chunking under provisional 256.
    let cfg_large = ChunkTreeConfig::new(512, 64, 2).unwrap();
    let payload_large = vec![0xABu8; 300];
    let mut builder = SlabBuilder::new().unwrap();
    let ref_sha_large = builder
        .push_bytes_with(&payload_large, &sha, &cfg_large)
        .unwrap();
    let ref_alt_large = builder
        .push_bytes_with(&payload_large, &alt2, &cfg_large)
        .unwrap();
    let slab = builder.seal().unwrap();
    let frozen_sha_large = slab.leaf(ref_sha_large).unwrap();
    let frozen_alt_large = slab.leaf(ref_alt_large).unwrap();

    assert_eq!(
        frozen_sha_large.tree_hash(),
        protoarc_rule::hash_bytes_leaf(&payload_large, &cfg_large).unwrap()
    );
    assert_ne!(
        frozen_sha_large.tree_hash(),
        protoarc_tree::hash_bytes_leaf(&payload_large)
    );
    assert_eq!(
        frozen_alt_large.tree_hash(),
        TreeHash::with_algorithm_id(
            AltTestHasher::ALGORITHM_ID,
            protoarc_rule::hash_bytes_value::<AltTestHasher>(&payload_large, &cfg_large).unwrap(),
        )
    );

    let hot_large = ProtoNode::with_chunk_config(
        NodeKind::Message,
        RedactionMode::None,
        BTreeMap::from([(1, FieldValue::bytes(&payload_large))]),
        vec![],
        cfg_large,
    )
    .unwrap();
    let frozen_bytes_large = ProtoNode::with_chunk_config(
        NodeKind::Message,
        RedactionMode::None,
        BTreeMap::from([(1, FieldValue::frozen_bytes(frozen_sha_large.clone()))]),
        vec![],
        cfg_large,
    )
    .unwrap();
    assert_eq!(
        frozen_bytes_large.hash_for(&sha).unwrap(),
        hot_large.hash_for(&sha).unwrap()
    );
    assert_eq!(
        frozen_bytes_large.hash_for(&alt2).unwrap(),
        hot_large.hash_for(&alt2).unwrap()
    );

    // Case 2: cfg_small.inline_bytes_threshold < payload.len() < 256 (16 < 40 < 256)
    // Must chunk-tree hash under cfg_small instead of inlining under provisional 256.
    let cfg_small = ChunkTreeConfig::new(16, 7, 3).unwrap();
    let payload_small = vec![0xCDu8; 40];
    let mut builder_small = SlabBuilder::new().unwrap();
    let ref_sha_small = builder_small
        .push_bytes_with(&payload_small, &sha, &cfg_small)
        .unwrap();
    let ref_alt_small = builder_small
        .push_bytes_with(&payload_small, &alt2, &cfg_small)
        .unwrap();
    let slab_small = builder_small.seal().unwrap();
    let frozen_sha_small = slab_small.leaf(ref_sha_small).unwrap();
    let frozen_alt_small = slab_small.leaf(ref_alt_small).unwrap();

    assert_eq!(
        frozen_sha_small.tree_hash(),
        protoarc_rule::hash_bytes_leaf(&payload_small, &cfg_small).unwrap()
    );
    assert_ne!(
        frozen_sha_small.tree_hash(),
        protoarc_tree::hash_bytes_leaf(&payload_small)
    );
    assert_eq!(
        frozen_alt_small.tree_hash(),
        protoarc_rule::hash_bytes_chunk_tree_dyn(&alt2, &payload_small, &cfg_small).unwrap()
    );

    let hot_small = ProtoNode::with_chunk_config(
        NodeKind::Message,
        RedactionMode::None,
        BTreeMap::from([(1, FieldValue::bytes(&payload_small))]),
        vec![],
        cfg_small,
    )
    .unwrap();
    let cold_small = ProtoNode::with_chunk_config(
        NodeKind::Message,
        RedactionMode::None,
        BTreeMap::from([(
            1,
            FieldValue::ColdBytes(
                ColdRef::multi([frozen_sha_small.tree_hash(), frozen_alt_small.tree_hash()])
                    .unwrap(),
            ),
        )]),
        vec![],
        cfg_small,
    )
    .unwrap();
    assert_eq!(
        cold_small.hash_for(&sha).unwrap(),
        hot_small.hash_for(&sha).unwrap()
    );
    assert_eq!(
        cold_small.hash_for(&alt2).unwrap(),
        hot_small.hash_for(&alt2).unwrap()
    );
}

#[test]
fn protonode_nodeview_ignores_cached_leaf_digests_under_custom_chunk_config() {
    use protoarc_rule::{
        DecodedValue, decode_node_block as rule_decode_node_block,
        encode_node_block as rule_encode_node_block, hash_node_dyn, verify_stored_block_sha256,
    };

    let sha = Sha256Alg::new();
    let alt2 = CountingAlg::new();
    let small_cfg = ChunkTreeConfig::new(16, 64, 2).unwrap();
    let large_cfg = ChunkTreeConfig::new(512, 4096, 4).unwrap();

    let payload_257 = vec![0xA5u8; 257];
    let text_257 = "x".repeat(257);
    let payload_300 = vec![0x5Au8; 300];
    let text_300 = "y".repeat(300);

    let child_direct = ProtoNode::new(
        RedactionMode::None,
        BTreeMap::from([(1, FieldValue::bytes(&payload_257))]),
        vec![],
    );
    let child_repeated = ProtoNode::new(
        RedactionMode::None,
        BTreeMap::from([(1, FieldValue::string(&text_257))]),
        vec![],
    );
    let child_map = ProtoNode::new(
        RedactionMode::None,
        BTreeMap::from([(1, FieldValue::bytes(&payload_300))]),
        vec![],
    );

    let arc = ProtoArc::new(
        RedactionMode::None,
        BTreeMap::from([
            (1, FieldValue::bytes(&payload_257)),
            (2, FieldValue::string(&text_257)),
            (3, FieldValue::Message(NodeRef::hot(child_direct))),
            (
                4,
                FieldValue::repeated(vec![FieldValue::Message(NodeRef::hot(child_repeated))]),
            ),
            (
                5,
                FieldValue::map(BTreeMap::from([(
                    MapKey::String("k".into()),
                    FieldValue::Message(NodeRef::hot(child_map)),
                )])),
            ),
        ]),
        vec![],
    );

    // Compute custom_cfg hash and block BEFORE arc.tree_hash() populates provisional cache.
    let h_sha_before =
        hash_node_dyn(&sha, &small_cfg, RedactionMode::None, arc.root().as_ref()).unwrap();
    let block_before =
        rule_encode_node_block(arc.root().as_ref(), &small_cfg, RedactionMode::None).unwrap();
    verify_stored_block_sha256(*h_sha_before.as_bytes(), &block_before, RedactionMode::None)
        .unwrap();

    // Populate provisional_chunk_config() caches on root and all hot children.
    let _ = arc.tree_hash();
    let first_alt_calls = alt2.calls.load(Ordering::Relaxed);
    let prov_alt = arc.root_hash(&alt2).unwrap();
    let after_first_alt_calls = alt2.calls.load(Ordering::Relaxed);
    assert!(after_first_alt_calls > first_alt_calls);
    // Repeated hash_for under &self.chunk_config uses the cache with zero additional hash calls.
    assert_eq!(arc.root_hash(&alt2).unwrap(), prov_alt);
    assert_eq!(alt2.calls.load(Ordering::Relaxed), after_first_alt_calls);

    // Custom_cfg NodeView evaluation AFTER tree_hash() must match BEFORE bit-for-bit.
    let h_sha_after =
        hash_node_dyn(&sha, &small_cfg, RedactionMode::None, arc.root().as_ref()).unwrap();
    let block_after =
        rule_encode_node_block(arc.root().as_ref(), &small_cfg, RedactionMode::None).unwrap();
    assert_eq!(h_sha_before, h_sha_after);
    assert_eq!(block_before, block_after);
    verify_stored_block_sha256(*h_sha_after.as_bytes(), &block_after, RedactionMode::None).unwrap();

    let decoded_small = rule_decode_node_block(&block_after, None).unwrap();
    assert!(matches!(
        decoded_small.fields.get(&1),
        Some(DecodedValue::BytesTree(_))
    ));
    assert!(matches!(
        decoded_small.fields.get(&2),
        Some(DecodedValue::StringTree(_))
    ));

    // Scenario b: 300-byte fields hashed under large_cfg (threshold 512) AFTER tree_hash()
    // must still encode inline Bytes/String per SPEC.md rather than cached provisional digests.
    let arc_300 = ProtoArc::new(
        RedactionMode::None,
        BTreeMap::from([
            (1, FieldValue::bytes(&payload_300)),
            (2, FieldValue::string(&text_300)),
        ]),
        vec![],
    );
    let h_300_before = hash_node_dyn(
        &sha,
        &large_cfg,
        RedactionMode::None,
        arc_300.root().as_ref(),
    )
    .unwrap();
    let block_300_before =
        rule_encode_node_block(arc_300.root().as_ref(), &large_cfg, RedactionMode::None).unwrap();

    let _ = arc_300.tree_hash();

    let h_300_after = hash_node_dyn(
        &sha,
        &large_cfg,
        RedactionMode::None,
        arc_300.root().as_ref(),
    )
    .unwrap();
    let block_300_after =
        rule_encode_node_block(arc_300.root().as_ref(), &large_cfg, RedactionMode::None).unwrap();
    assert_eq!(h_300_before, h_300_after);
    assert_eq!(block_300_before, block_300_after);
    verify_stored_block_sha256(
        *h_300_after.as_bytes(),
        &block_300_after,
        RedactionMode::None,
    )
    .unwrap();

    let decoded_large = rule_decode_node_block(&block_300_after, None).unwrap();
    assert_eq!(
        decoded_large.fields.get(&1),
        Some(&DecodedValue::BytesInline(payload_300))
    );
    assert_eq!(
        decoded_large.fields.get(&2),
        Some(&DecodedValue::StringInline(text_300))
    );
}

#[test]
fn keyed_map_caches_alternate_digests_across_repeated_reads() {
    let alt = CountingAlg::new();
    let map = MerkleMap::from_entries(
        (0..64).map(|i| (MapKey::Uint(i), FieldValue::Scalar(Scalar::Uint64(i)))),
    )
    .unwrap();
    let sha = map.tree_hash();
    let root = map.root_hash(&alt).unwrap();
    let before = alt.calls.load(Ordering::Relaxed);
    assert!(before > 1);
    assert_eq!(root, map.root_hash(&alt).unwrap());
    // Only the length-bound outer collection root may be recomputed.
    assert!(alt.calls.load(Ordering::Relaxed) - before <= 1);
    assert_eq!(map.tree_hash(), sha);
}
