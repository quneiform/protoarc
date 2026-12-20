// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::collections::BTreeMap;
use std::sync::Arc;

use bytes::Bytes;
use protoarc_tree::{
    BlockStore, EditOp, FieldDiff, FieldEdit, FieldPath, FieldValue, MemStore, NodeRef,
    NoopObserver, ObservedTree, PathStep, ProtoArc, ProtoNode, ProtoTree, ProvableTree,
    RecordingObserver, RedactionMode, RootedTree, Scalar, Sha256Alg, StoreBackedTree, ValueView,
    encode_node_block_with,
};

fn build_sample_tree() -> (ProtoArc, FieldPath, FieldPath, FieldPath) {
    let mut leaf = BTreeMap::new();
    leaf.insert(1, FieldValue::Scalar(Scalar::Uint64(42)));
    leaf.insert(2, FieldValue::Bytes(Bytes::from(vec![0xABu8; 16 * 1024])));
    let child = Arc::new(ProtoNode::new(RedactionMode::None, leaf, Vec::new()));

    let mut root = BTreeMap::new();
    root.insert(1, FieldValue::Message(NodeRef::Hot(child)));
    root.insert(2, FieldValue::String("alpha".into()));
    let arc = ProtoArc::from_node(Arc::new(ProtoNode::new(
        RedactionMode::None,
        root,
        Vec::new(),
    )));

    let p_count = FieldPath::new(vec![PathStep::field(1), PathStep::field(1)]);
    let p_blob = FieldPath::new(vec![PathStep::field(1), PathStep::field(2)]);
    let p_missing = FieldPath::new(vec![PathStep::field(99)]);
    (arc, p_count, p_blob, p_missing)
}

#[test]
fn observers_preserve_tree_hash_blocks_and_proofs() {
    let (arc, p_count, p_blob, p_missing) = build_sample_tree();
    let alg = Sha256Alg::new();
    let diff = FieldDiff::new(vec![FieldEdit::set(
        p_count.clone(),
        FieldValue::Scalar(Scalar::Uint64(77)),
    )]);

    // 1. Hot ProtoArc parity across unobserved / NoopObserver / RecordingObserver.
    let rec = RecordingObserver::new();
    let base_val = arc.get(&p_count).unwrap().cloned();
    assert_eq!(
        arc.get_observed(&p_count, &NoopObserver).unwrap().cloned(),
        base_val
    );
    assert_eq!(arc.get_observed(&p_count, &rec).unwrap().cloned(), base_val);
    assert!(arc.get_observed(&p_missing, &rec).unwrap().is_none());

    let fork_plain = arc.fork(&diff).unwrap();
    let fork_noop = arc.fork_observed(&diff, &NoopObserver).unwrap();
    let fork_rec = arc.fork_observed(&diff, &rec).unwrap();

    assert_eq!(
        fork_plain.try_tree_hash().unwrap(),
        fork_noop.try_tree_hash().unwrap()
    );
    assert_eq!(
        fork_plain.try_tree_hash().unwrap(),
        fork_rec.try_tree_hash().unwrap()
    );
    assert_eq!(
        encode_node_block_with(&alg, fork_plain.root()).unwrap(),
        encode_node_block_with(&alg, fork_rec.root()).unwrap(),
    );
    assert_eq!(
        fork_plain.prove(&p_count).unwrap(),
        fork_rec.prove(&p_count).unwrap(),
    );

    let snap = rec.snapshot();
    assert_eq!(snap.gets, 2);
    assert_eq!(snap.get_hits, 1);
    assert_eq!(snap.forks, 1);
    assert_eq!(snap.fork_edits, 1);
    assert_eq!(snap.cold_fetches, 0);

    // 2. StoreBackedTree parity & cold/chunk observation.
    let store_a = Arc::new(MemStore::new());
    let store_b = Arc::new(MemStore::new());
    let remote_a = StoreBackedTree::from_proto_arc(&arc, Arc::clone(&store_a)).unwrap();
    let remote_b = StoreBackedTree::from_proto_arc(&arc, Arc::clone(&store_b)).unwrap();

    let rec_remote = RecordingObserver::new();
    let plain_blob = remote_a.get(&p_blob).unwrap();
    let obs_blob = remote_b.get_observed(&p_blob, &rec_remote).unwrap();
    let noop_blob = remote_b.get_observed(&p_blob, &NoopObserver).unwrap();
    assert_eq!(plain_blob, obs_blob);
    assert_eq!(plain_blob, noop_blob);

    let r_plain = remote_a.fork(&diff).unwrap();
    let r_noop = remote_b.fork_observed(&diff, &NoopObserver).unwrap();
    let r_rec = remote_b.fork_observed(&diff, &rec_remote).unwrap();
    assert_eq!(
        r_plain.try_tree_hash().unwrap(),
        r_noop.try_tree_hash().unwrap()
    );
    assert_eq!(
        r_plain.try_tree_hash().unwrap(),
        r_rec.try_tree_hash().unwrap()
    );
    assert_eq!(
        r_plain.prove_with(&p_count, &alg).unwrap(),
        r_rec.prove_with(&p_count, &alg).unwrap(),
    );
    assert_eq!(
        store_a.get(&r_plain.root()).unwrap(),
        store_b.get(&r_rec.root()).unwrap(),
    );

    let r_snap = rec_remote.snapshot();
    assert_eq!(r_snap.gets, 1);
    assert_eq!(r_snap.get_hits, 1);
    assert_eq!(r_snap.forks, 1);
    assert_eq!(r_snap.fork_edits, 1);
    assert!(
        r_snap.cold_fetches > 0,
        "expected cold fetches during sparse hydration"
    );
    assert_eq!(r_snap.cold_fetch_hits, r_snap.cold_fetches);
    assert!(r_snap.cold_fetch_bytes > 0);
    assert!(
        r_snap.chunk_reads > 0,
        "expected chunk block reads for 16KB payload"
    );
    assert!(r_snap.chunk_read_bytes > 16 * 1024);

    // Ensure EditOp import works if needed for witness equivalence check
    let _ = EditOp::Remove;

    // 3. ObservedTree<T, O> generic wrapper parity across ProtoArc & StoreBackedTree.
    fn verify_observed_tree<T: ProtoTree + RootedTree>(
        wrapped: &T,
        expected_hash: &protoarc_tree::TreeHash,
        p_count: &FieldPath,
        diff: &FieldDiff,
    ) {
        assert_eq!(&wrapped.try_tree_hash().unwrap(), expected_hash);
        assert_eq!(
            wrapped.get(p_count).unwrap(),
            Some(ValueView::Scalar(Scalar::Uint64(42)))
        );
        let forked = wrapped.fork(diff).unwrap();
        assert_eq!(
            forked.get(p_count).unwrap(),
            Some(ValueView::Scalar(Scalar::Uint64(77)))
        );
    }

    let obs_noop = ObservedTree::new(arc.clone(), NoopObserver);
    verify_observed_tree(&obs_noop, &arc.try_tree_hash().unwrap(), &p_count, &diff);

    let shared_rec = Arc::new(RecordingObserver::new());
    let store_c = Arc::new(MemStore::new());
    let remote_c = StoreBackedTree::from_proto_arc(&arc, store_c).unwrap();
    let obs_remote = ObservedTree::new(remote_c, Arc::clone(&shared_rec));
    verify_observed_tree(&obs_remote, &arc.try_tree_hash().unwrap(), &p_count, &diff);
    let shared_snap = shared_rec.snapshot();
    assert_eq!(shared_snap.gets, 2);
    assert_eq!(shared_snap.get_hits, 2);
    assert_eq!(shared_snap.forks, 1);
    assert_eq!(shared_snap.fork_edits, 1);
}
