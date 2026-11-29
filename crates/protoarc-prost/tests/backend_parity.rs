mod common;

use protoarc_tree::RedactionMode;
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
            FieldValue::Message(NodeRef::Hot(Arc::new(ProtoNode::new(
                RedactionMode::None,
                new_acct,
                Vec::new(),
            )))),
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
        verify_proof(s_buffa.initial_root, &proof, RedactionMode::None),
        "verify remote proof against BuffaTree root"
    );
    assert!(
        verify_proof(s_prost.initial_root, &proof, RedactionMode::None),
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

// ── core/E5.0.2, E5.A3 (b): list collections in every backend ────────────────

mod lists {
    use super::RedactionMode;
    use buffa::Message as _;
    use buffa_descriptor::generated::descriptor::FileDescriptorSet as BuffaFds;
    use bytes::Bytes;
    use prost::Message as _;
    use prost_types::field_descriptor_proto::{Label, Type};
    use prost_types::{
        DescriptorProto, FieldDescriptorProto, FileDescriptorProto, FileDescriptorSet,
    };
    use protoarc::{
        BuffaTree, COLLECTION_THRESHOLD, ProtoSchema, RootedTree, Sha256Alg, TreeDesc, WireCodec,
        provisional_chunk_config,
    };
    use protoarc_prost::ProstTree;

    fn f(
        name: &str,
        number: i32,
        label: Label,
        ty: Type,
        type_name: Option<&str>,
    ) -> FieldDescriptorProto {
        FieldDescriptorProto {
            name: Some(name.into()),
            number: Some(number),
            label: Some(label as i32),
            r#type: Some(ty as i32),
            type_name: type_name.map(Into::into),
            json_name: Some(name.into()),
            ..Default::default()
        }
    }

    fn lists_fds_bytes() -> Vec<u8> {
        let item = DescriptorProto {
            name: Some("Item".into()),
            field: vec![
                f("id", 1, Label::Optional, Type::Uint64, None),
                f("name", 2, Label::Optional, Type::String, None),
            ],
            ..Default::default()
        };
        let lists = DescriptorProto {
            name: Some("Lists".into()),
            field: vec![
                f("varints", 1, Label::Repeated, Type::Int64, None),
                f("fixeds", 2, Label::Repeated, Type::Fixed64, None),
                f("names", 3, Label::Repeated, Type::String, None),
                f("blobs", 4, Label::Repeated, Type::Bytes, None),
                f("big_blobs", 5, Label::Repeated, Type::Bytes, None),
                f(
                    "items",
                    6,
                    Label::Repeated,
                    Type::Message,
                    Some(".lists.Item"),
                ),
            ],
            ..Default::default()
        };
        FileDescriptorSet {
            file: vec![FileDescriptorProto {
                name: Some("lists.proto".into()),
                package: Some("lists".into()),
                syntax: Some("proto3".into()),
                message_type: vec![item, lists],
                ..Default::default()
            }],
        }
        .encode_to_vec()
    }

    const LISTS: [&str; 6] = ["varints", "fixeds", "names", "blobs", "big_blobs", "items"];

    #[test]
    fn every_backend_computes_the_same_root_for_every_list_kind_and_length() {
        let fds = lists_fds_bytes();
        let buffa_pool = buffa_reflect::DescriptorPool::from_file_descriptor_set(
            BuffaFds::decode_from_slice(&fds).unwrap(),
        )
        .unwrap();
        let buffa_desc = buffa_pool.get_message_by_name("lists.Lists").unwrap();
        let item_desc = buffa_pool.get_message_by_name("lists.Item").unwrap();
        let prost_pool = prost_reflect::DescriptorPool::decode(fds.as_slice()).unwrap();
        let prost_desc = prost_pool.get_message_by_name("lists.Lists").unwrap();
        let _schema = ProtoSchema(buffa_desc.clone());
        let sha = Sha256Alg::new();
        let blake = protoarc::Blake3Alg::new();

        // core/E5.1.1: both redaction modes, both algorithms.
        for mode in [RedactionMode::None, RedactionMode::PlainHash] {
            let tree_desc = TreeDesc::sha256(mode, provisional_chunk_config());
            for n in [COLLECTION_THRESHOLD, COLLECTION_THRESHOLD + 1, 10_000] {
                for name in LISTS {
                    let values: Vec<buffa_reflect::Value> =
                        (0..n)
                            .map(|i| match name {
                                "varints" => buffa_reflect::Value::I64(i as i64 * 7919 + 1),
                                "fixeds" => buffa_reflect::Value::U64(i as u64 * 31 + 1),
                                "names" => buffa_reflect::Value::String(format!("line {i}")),
                                "blobs" => buffa_reflect::Value::Bytes(Bytes::from(
                                    (i as u32 + 1).to_le_bytes().to_vec(),
                                )),
                                "big_blobs" => buffa_reflect::Value::Bytes(Bytes::from(vec![
                                    (i % 251) as u8 + 1;
                                    300
                                ])),
                                _ => {
                                    let mut item =
                                        buffa_reflect::DynamicMessage::new(item_desc.clone());
                                    item.set_field_by_name(
                                        "id",
                                        buffa_reflect::Value::U64(i as u64 + 1),
                                    );
                                    item.set_field_by_name(
                                        "name",
                                        buffa_reflect::Value::String(format!("item-{i}")),
                                    );
                                    buffa_reflect::Value::Message(item)
                                }
                            })
                            .collect();
                    let mut msg = buffa_reflect::DynamicMessage::new(buffa_desc.clone());
                    msg.set_field_by_name(name, buffa_reflect::Value::List(values));
                    let wire = msg.encode_to_vec();

                    let arc = protoarc::from_wire(&buffa_desc, &wire, mode).unwrap();
                    let buffa = <BuffaTree as WireCodec<_>>::decode_wire(
                        &(buffa_desc.clone(), tree_desc),
                        &wire,
                    )
                    .unwrap();
                    let prost = <ProstTree as WireCodec<_>>::decode_wire(
                        &(prost_desc.clone(), tree_desc),
                        &wire,
                    )
                    .unwrap();
                    let root = arc.root_hash(&sha).unwrap();
                    assert_eq!(
                        buffa.root_hash(&sha).unwrap(),
                        root,
                        "BuffaTree {name} x{n}"
                    );
                    assert_eq!(
                        prost.root_hash(&sha).unwrap(),
                        root,
                        "ProstTree {name} x{n}"
                    );
                    let root_blake = arc.root_hash(&blake).unwrap();
                    assert_eq!(
                        buffa.root_hash(&blake).unwrap(),
                        root_blake,
                        "{mode} {name} x{n}"
                    );
                    assert_eq!(
                        prost.root_hash(&blake).unwrap(),
                        root_blake,
                        "{mode} {name} x{n}"
                    );
                    assert_eq!(
                        arc.root()
                            .list_levels(
                                &sha,
                                (LISTS.iter().position(|l| *l == name).unwrap() + 1) as u32
                            )
                            .unwrap()
                            .is_some(),
                        n > COLLECTION_THRESHOLD
                    );
                }
            }
        }
    }
}
