mod common;

use std::collections::BTreeMap;
use std::sync::Arc;

use prost::Message as _;
use protoarc_prost::ProstTree;
use protoarc_tree::{
    CountingBlockStore, FieldDiff, FieldEdit, FieldPath, FieldValue, MapKey, NodeRef, PathStep,
    ProtoArc, ProtoNode, ProtoTree, ProvableTree, RootedTree, Scalar, Sha256Alg, ShardedBlockStore,
    StoreBackedTree, TreeHash, ValueView, WireCodec, verify_proof,
};
use protoarc_wire::{BuffaTree, ProtoSchema};

use common::{
    TypedSnapshot, buffa_snapshot_descriptor, prost_snapshot_descriptor, sample_snapshot,
};

fn path_height() -> FieldPath {
    FieldPath::new(vec![PathStep::field(1), PathStep::field(2)])
}

fn path_proposer() -> FieldPath {
    FieldPath::new(vec![PathStep::field(1), PathStep::field(7)])
}

fn path_tx_payload(idx: usize) -> FieldPath {
    FieldPath::new(vec![PathStep::index(2, idx), PathStep::field(4)])
}

fn path_account_balance(key: &str) -> FieldPath {
    FieldPath::new(vec![
        PathStep::key(3, MapKey::String(key.into())),
        PathStep::field(1),
    ])
}

fn path_tag() -> FieldPath {
    FieldPath::new(vec![PathStep::field(5)])
}

fn sample_diff() -> FieldDiff {
    let mut new_acct = BTreeMap::new();
    new_acct.insert(1, FieldValue::Scalar(Scalar::Uint64(777_777)));
    new_acct.insert(2, FieldValue::Scalar(Scalar::Uint64(9)));
    new_acct.insert(4, FieldValue::string("Inserted Account"));

    FieldDiff::new(vec![
        FieldEdit::set(path_height(), FieldValue::Scalar(Scalar::Uint64(1_000_001))),
        FieldEdit::set(
            path_account_balance("acct_0003"),
            FieldValue::Scalar(Scalar::Uint64(999_999)),
        ),
        FieldEdit::set(
            FieldPath::new(vec![PathStep::key(3, MapKey::String("acct_new".into()))]),
            FieldValue::Message(NodeRef::Hot(Arc::new(ProtoNode::new(new_acct, Vec::new())))),
        ),
        FieldEdit::remove(path_tag()),
    ])
}

struct ParitySummary {
    initial_root: TreeHash,
    forked_root: TreeHash,
}

fn run_generic_tree_checks<T>(tree: &T) -> ParitySummary
where
    T: ProtoTree + RootedTree,
{
    let initial_root = tree.try_tree_hash().expect("initial root_hash");

    // Point reads
    assert_eq!(
        tree.get(&path_height()).expect("get height"),
        Some(ValueView::Scalar(Scalar::Uint64(1_000_000)))
    );
    assert_eq!(
        tree.get(&path_proposer())
            .expect("get proposer")
            .as_ref()
            .and_then(ValueView::as_str),
        Some("validator-alpha-01")
    );
    assert_eq!(
        tree.get(&path_account_balance("acct_0003"))
            .expect("get balance"),
        Some(ValueView::Scalar(Scalar::Uint64(53_000)))
    );
    assert_eq!(
        tree.get(&path_tx_payload(2))
            .expect("get tx payload")
            .as_ref()
            .and_then(ValueView::as_bytes)
            .map(<[u8]>::len),
        Some(256)
    );

    // Batch read
    let many = tree
        .get_many(&[path_height(), path_proposer(), path_tag()])
        .expect("get_many");
    assert_eq!(many.len(), 3);
    assert_eq!(many[0], Some(ValueView::Scalar(Scalar::Uint64(1_000_000))));
    assert_eq!(
        many[2].as_ref().and_then(ValueView::as_str),
        Some("epoch-05-baseline")
    );

    // Atomic fork
    let forked = tree.fork(&sample_diff()).expect("fork");
    let forked_root = forked.try_tree_hash().expect("forked root_hash");
    assert_ne!(initial_root, forked_root);
    // Original unchanged
    assert_eq!(
        tree.get(&path_height()).expect("orig height"),
        Some(ValueView::Scalar(Scalar::Uint64(1_000_000)))
    );
    // Forked reflects all 4 edits
    assert_eq!(
        forked.get(&path_height()).expect("forked height"),
        Some(ValueView::Scalar(Scalar::Uint64(1_000_001)))
    );
    assert_eq!(
        forked
            .get(&path_account_balance("acct_0003"))
            .expect("forked balance"),
        Some(ValueView::Scalar(Scalar::Uint64(999_999)))
    );
    assert_eq!(
        forked
            .get(&path_account_balance("acct_new"))
            .expect("inserted account balance"),
        Some(ValueView::Scalar(Scalar::Uint64(777_777)))
    );
    assert_eq!(forked.get(&path_tag()).expect("removed tag"), None);

    ParitySummary {
        initial_root,
        forked_root,
    }
}

#[test]
fn all_five_backends_produce_identical_roots_and_semantics() {
    let typed = sample_snapshot(8, 12, 256);
    let wire_bytes = typed.encode_to_vec();

    let buffa_desc = buffa_snapshot_descriptor();
    let buffa_schema = ProtoSchema(buffa_desc.clone());
    let prost_desc = prost_snapshot_descriptor();

    let arc = ProtoArc::decode_wire(&buffa_schema, &wire_bytes).expect("ProtoArc decode");
    let buffa = BuffaTree::decode_wire(&buffa_schema, &wire_bytes).expect("BuffaTree decode");
    let prost = ProstTree::decode_wire(&prost_desc, &wire_bytes).expect("ProstTree decode");
    let typed_decoded = TypedSnapshot::decode_wire(&(), &wire_bytes).expect("TypedSnapshot decode");

    // Sharded 16-shard content-addressed store simulating remote/KV/Spanner storage
    let sharded = Arc::new(CountingBlockStore::new(ShardedBlockStore::in_memory(16)));
    let remote = StoreBackedTree::from_proto_arc(&arc, Arc::clone(&sharded))
        .expect("dehydrate into sharded store");

    // Confirm blocks actually spread across multiple shards
    let non_empty_shards = (0..16)
        .filter(|&i| !sharded.inner().shard(i).is_empty())
        .count();
    assert!(
        non_empty_shards >= 4,
        "expected blocks distributed across shards, got only {non_empty_shards}"
    );
    let total_initial_blocks = sharded.inner().total_blocks();

    let s_arc = run_generic_tree_checks(&arc);
    let s_buffa = run_generic_tree_checks(&buffa);
    let s_prost = run_generic_tree_checks(&prost);
    let s_typed = run_generic_tree_checks(&typed_decoded);

    // Track remote store I/O for a single deep read & proof
    sharded.reset_counters();
    let s_remote = run_generic_tree_checks(&remote);

    assert_eq!(
        s_arc.initial_root, s_buffa.initial_root,
        "ProtoArc vs BuffaTree initial root"
    );
    assert_eq!(
        s_arc.initial_root, s_prost.initial_root,
        "ProtoArc vs ProstTree initial root"
    );
    assert_eq!(
        s_arc.initial_root, s_typed.initial_root,
        "ProtoArc vs TypedSnapshot initial root"
    );
    assert_eq!(
        s_arc.initial_root, s_remote.initial_root,
        "ProtoArc vs StoreBackedTree initial root"
    );

    assert_eq!(
        s_arc.forked_root, s_buffa.forked_root,
        "ProtoArc vs BuffaTree forked root"
    );
    assert_eq!(
        s_arc.forked_root, s_prost.forked_root,
        "ProtoArc vs ProstTree forked root"
    );
    assert_eq!(
        s_arc.forked_root, s_typed.forked_root,
        "ProtoArc vs TypedSnapshot forked root"
    );
    assert_eq!(
        s_arc.forked_root, s_remote.forked_root,
        "ProtoArc vs StoreBackedTree forked root"
    );

    // Prove a field directly from the sharded remote store without loading unrelated blocks,
    // and verify that proof against BuffaTree's and ProstTree's root hash!
    sharded.reset_counters();
    let proof = remote
        .prove_with(&path_height(), &Sha256Alg::new())
        .expect("remote prove_with");
    let proof_io = sharded.counters();
    assert!(
        (proof_io.gets as usize) < total_initial_blocks,
        "remote prove fetched {} blocks out of {} — expected sparse shard access",
        proof_io.gets,
        total_initial_blocks
    );
    assert!(
        verify_proof(s_buffa.initial_root, &proof),
        "verify remote proof against BuffaTree root"
    );
    assert!(
        verify_proof(s_prost.initial_root, &proof),
        "verify remote proof against ProstTree root"
    );

    // Wire round-trip check across dynamic backends
    let arc_re = arc.encode_wire(&buffa_schema).expect("ProtoArc encode");
    let buffa_re = buffa.encode_wire(&buffa_schema).expect("BuffaTree encode");
    let prost_re = prost.encode_wire(&prost_desc).expect("ProstTree encode");
    assert_eq!(
        ProtoArc::decode_wire(&buffa_schema, &arc_re)
            .unwrap()
            .try_tree_hash()
            .unwrap(),
        s_arc.initial_root
    );
    assert_eq!(
        ProtoArc::decode_wire(&buffa_schema, &buffa_re)
            .unwrap()
            .try_tree_hash()
            .unwrap(),
        s_arc.initial_root
    );
    assert_eq!(
        ProtoArc::decode_wire(&buffa_schema, &prost_re)
            .unwrap()
            .try_tree_hash()
            .unwrap(),
        s_arc.initial_root
    );
}
