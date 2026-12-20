// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Cross-backend parity tests for production crates (`protoarc-wire` / `protoarc-tree`).
//!
//! Covers `ProtoArc`, `BuffaTree`, and `StoreBackedTree` (over an in-memory
//! `ShardedBlockStore`) with zero `prost` dependency so `cargo test --workspace`
//! verifies parity directly in the production dependency graph.

use std::collections::BTreeMap;
use std::sync::Arc;

use buffa_descriptor::generated::descriptor::field_descriptor_proto::{Label, Type as FType};
use buffa_descriptor::generated::descriptor::{
    DescriptorProto, FieldDescriptorProto, FileDescriptorProto, FileDescriptorSet, MessageOptions,
};
use buffa_descriptor::{
    DescriptorPool, DynamicMessage, MapKey as BuffaMapKey, MapValue, MessageIndex,
    ReflectMessageMut, Value as BuffaValue,
};
use protoarc_rule::{FieldPath, MapKey, PathStep, Scalar, Sha256Alg, TreeHash};
use protoarc_tree::{
    CountingBlockStore, DecodeOptions, FieldDiff, FieldEdit, FieldValue, NodeRef, ProtoArc,
    ProtoNode, ProtoTree, ProvableTree, RedactionMode, RootedTree, ShardedBlockStore,
    StoreBackedTree, ValueView, WireCodec, provisional_chunk_config, verify_proof,
};
use protoarc_wire::{BuffaTree, ProtoSchema};

fn field(
    name: &str,
    number: i32,
    label: Label,
    ftype: FType,
    type_name: Option<&str>,
) -> FieldDescriptorProto {
    FieldDescriptorProto {
        name: Some(name.to_string()),
        number: Some(number),
        label: Some(label),
        r#type: Some(ftype),
        type_name: type_name.map(str::to_string),
        json_name: Some(name.to_string()),
        ..Default::default()
    }
}

fn opt(name: &str, number: i32, ftype: FType) -> FieldDescriptorProto {
    field(name, number, Label::LABEL_OPTIONAL, ftype, None)
}

fn map_entry(name: &str, key: FType, value: FType, value_type: Option<&str>) -> DescriptorProto {
    DescriptorProto {
        name: Some(name.to_string()),
        field: vec![
            opt("key", 1, key),
            field("value", 2, Label::LABEL_OPTIONAL, value, value_type),
        ],
        options: Some(MessageOptions {
            map_entry: Some(true),
            ..Default::default()
        })
        .into(),
        ..Default::default()
    }
}

fn set_by_name(msg: &mut DynamicMessage, name: &str, val: BuffaValue) {
    let pool = Arc::clone(msg.pool());
    let fd = pool
        .message(msg.message_index())
        .field_by_name(name)
        .unwrap();
    msg.set(fd, val);
}

fn snapshot_pool() -> Arc<DescriptorPool> {
    let header_desc = DescriptorProto {
        name: Some("Header".to_string()),
        field: vec![
            opt("chain_id", 1, FType::TYPE_UINT64),
            opt("height", 2, FType::TYPE_UINT64),
            opt("proposer", 7, FType::TYPE_STRING),
        ],
        ..Default::default()
    };
    let tx_desc = DescriptorProto {
        name: Some("Tx".to_string()),
        field: vec![
            opt("hash", 1, FType::TYPE_BYTES),
            opt("payload", 4, FType::TYPE_BYTES),
        ],
        ..Default::default()
    };
    let account_desc = DescriptorProto {
        name: Some("Account".to_string()),
        field: vec![
            opt("balance", 1, FType::TYPE_UINT64),
            opt("nonce", 2, FType::TYPE_UINT64),
            opt("label", 4, FType::TYPE_STRING),
        ],
        ..Default::default()
    };
    let snapshot_desc = DescriptorProto {
        name: Some("Snapshot".to_string()),
        field: vec![
            field(
                "header",
                1,
                Label::LABEL_OPTIONAL,
                FType::TYPE_MESSAGE,
                Some(".parity.Header"),
            ),
            field(
                "txs",
                2,
                Label::LABEL_REPEATED,
                FType::TYPE_MESSAGE,
                Some(".parity.Tx"),
            ),
            field(
                "accounts",
                3,
                Label::LABEL_REPEATED,
                FType::TYPE_MESSAGE,
                Some(".parity.Snapshot.AccountsEntry"),
            ),
            opt("tag", 5, FType::TYPE_STRING),
        ],
        nested_type: vec![map_entry(
            "AccountsEntry",
            FType::TYPE_STRING,
            FType::TYPE_MESSAGE,
            Some(".parity.Account"),
        )],
        ..Default::default()
    };

    let fds = FileDescriptorSet {
        file: vec![FileDescriptorProto {
            name: Some("parity.proto".to_string()),
            package: Some("parity".to_string()),
            syntax: Some("proto3".to_string()),
            message_type: vec![header_desc, tx_desc, account_desc, snapshot_desc],
            ..Default::default()
        }],
        ..Default::default()
    };
    Arc::new(DescriptorPool::new(fds).expect("descriptor pool"))
}

fn sample_wire_bytes(pool: &Arc<DescriptorPool>) -> (ProtoSchema, Vec<u8>) {
    let snap_idx = pool.message_index("parity.Snapshot").expect("Snapshot");
    let header_idx = pool.message_index("parity.Header").expect("Header");
    let tx_idx = pool.message_index("parity.Tx").expect("Tx");
    let acct_idx = pool.message_index("parity.Account").expect("Account");

    let mut header = DynamicMessage::new(Arc::clone(pool), header_idx);
    set_by_name(&mut header, "chain_id", BuffaValue::U64(42));
    set_by_name(&mut header, "height", BuffaValue::U64(1_000_000));
    set_by_name(
        &mut header,
        "proposer",
        BuffaValue::String("validator-alpha-01".to_string()),
    );

    let mut txs = Vec::with_capacity(8);
    for i in 0..8usize {
        let mut tx = DynamicMessage::new(Arc::clone(pool), tx_idx);
        set_by_name(&mut tx, "hash", BuffaValue::Bytes(vec![i as u8; 32]));
        set_by_name(
            &mut tx,
            "payload",
            BuffaValue::Bytes(vec![(i as u8).wrapping_mul(7); 256]),
        );
        txs.push(BuffaValue::Message(tx));
    }

    let mut accounts = Vec::new();
    for i in 0..12usize {
        let mut acct = DynamicMessage::new(Arc::clone(pool), acct_idx);
        set_by_name(
            &mut acct,
            "balance",
            BuffaValue::U64(50_000 + (i as u64) * 1_000),
        );
        set_by_name(&mut acct, "nonce", BuffaValue::U64(i as u64));
        set_by_name(
            &mut acct,
            "label",
            BuffaValue::String(format!("Account {i:04}")),
        );
        accounts.push((
            BuffaMapKey::String(format!("acct_{i:04}")),
            BuffaValue::Message(acct),
        ));
    }

    let mut snapshot = DynamicMessage::new(Arc::clone(pool), snap_idx);
    set_by_name(&mut snapshot, "header", BuffaValue::Message(header));
    set_by_name(&mut snapshot, "txs", BuffaValue::List(txs));
    set_by_name(
        &mut snapshot,
        "accounts",
        BuffaValue::Map(MapValue::from_entries(accounts)),
    );
    set_by_name(
        &mut snapshot,
        "tag",
        BuffaValue::String("epoch-05-baseline".to_string()),
    );
    (
        ProtoSchema::new(Arc::clone(pool), snap_idx),
        snapshot.encode_to_vec(),
    )
}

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

fn run_tree_checks<T: ProtoTree + RootedTree>(tree: &T) -> (TreeHash, TreeHash) {
    let initial_root = tree.try_tree_hash().expect("initial root_hash");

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

    let many = tree
        .get_many(&[path_height(), path_proposer(), path_tag()])
        .expect("get_many");
    assert_eq!(many.len(), 3);
    assert_eq!(many[0], Some(ValueView::Scalar(Scalar::Uint64(1_000_000))));
    assert_eq!(
        many[2].as_ref().and_then(ValueView::as_str),
        Some("epoch-05-baseline")
    );

    let forked = tree.fork(&sample_diff()).expect("fork");
    let forked_root = forked.try_tree_hash().expect("forked root_hash");
    assert_ne!(initial_root, forked_root);
    assert_eq!(
        tree.get(&path_height()).expect("orig height"),
        Some(ValueView::Scalar(Scalar::Uint64(1_000_000)))
    );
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
            .expect("inserted balance"),
        Some(ValueView::Scalar(Scalar::Uint64(777_777)))
    );
    assert_eq!(forked.get(&path_tag()).expect("removed tag"), None);

    (initial_root, forked_root)
}

#[test]
fn production_backends_match_roots_proofs_and_sparse_store_reads() {
    let pool = snapshot_pool();
    let (schema, wire_bytes) = sample_wire_bytes(&pool);

    let arc = ProtoArc::decode_wire(&schema, &wire_bytes).expect("ProtoArc decode");
    let buffa = BuffaTree::decode_wire(&schema, &wire_bytes).expect("BuffaTree decode");

    let sharded = Arc::new(CountingBlockStore::new(ShardedBlockStore::in_memory(16)));
    let remote = StoreBackedTree::from_proto_arc(&arc, Arc::clone(&sharded))
        .expect("dehydrate into sharded store");
    let remote_reopened = StoreBackedTree::new(
        remote.try_tree_hash().expect("remote root"),
        Arc::clone(&sharded),
        DecodeOptions::default(),
        provisional_chunk_config(),
        RedactionMode::None,
    );

    let total_initial_blocks = sharded.inner().total_blocks();
    assert!(total_initial_blocks > 0);

    let (arc_init, arc_fork) = run_tree_checks(&arc);
    let (buffa_init, buffa_fork) = run_tree_checks(&buffa);

    sharded.reset_counters();
    let (remote_init, remote_fork) = run_tree_checks(&remote_reopened);

    assert_eq!(arc_init, buffa_init, "ProtoArc vs BuffaTree initial root");
    assert_eq!(
        arc_init, remote_init,
        "ProtoArc vs StoreBackedTree initial root"
    );
    assert_eq!(arc_fork, buffa_fork, "ProtoArc vs BuffaTree forked root");
    assert_eq!(
        arc_fork, remote_fork,
        "ProtoArc vs StoreBackedTree forked root"
    );

    sharded.reset_counters();
    let proof = remote_reopened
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
        verify_proof(buffa_init, &proof, RedactionMode::None),
        "verify remote proof against BuffaTree root"
    );

    let arc_re = arc.encode_wire(&schema).expect("ProtoArc encode");
    let buffa_re = buffa.encode_wire(&schema).expect("BuffaTree encode");
    assert_eq!(
        ProtoArc::decode_wire(&schema, &arc_re)
            .unwrap()
            .try_tree_hash()
            .unwrap(),
        arc_init
    );
    assert_eq!(
        ProtoArc::decode_wire(&schema, &buffa_re)
            .unwrap()
            .try_tree_hash()
            .unwrap(),
        arc_init
    );
}

// ── List collections: ProtoArc and BuffaTree parity ─────────

fn lists_desc() -> (Arc<DescriptorPool>, MessageIndex, MessageIndex) {
    let item = DescriptorProto {
        name: Some("Item".to_string()),
        field: vec![
            opt("id", 1, FType::TYPE_UINT64),
            opt("name", 2, FType::TYPE_STRING),
        ],
        ..Default::default()
    };
    let rep =
        |name: &str, number: i32, ty: FType| field(name, number, Label::LABEL_REPEATED, ty, None);
    let lists = DescriptorProto {
        name: Some("Lists".to_string()),
        field: vec![
            rep("varints", 1, FType::TYPE_INT64),
            rep("fixeds", 2, FType::TYPE_FIXED64),
            rep("names", 3, FType::TYPE_STRING),
            rep("blobs", 4, FType::TYPE_BYTES),
            rep("big_blobs", 5, FType::TYPE_BYTES),
            field(
                "items",
                6,
                Label::LABEL_REPEATED,
                FType::TYPE_MESSAGE,
                Some(".lists.Item"),
            ),
        ],
        ..Default::default()
    };
    let fds = FileDescriptorSet {
        file: vec![FileDescriptorProto {
            name: Some("lists.proto".to_string()),
            package: Some("lists".to_string()),
            syntax: Some("proto3".to_string()),
            message_type: vec![item, lists],
            ..Default::default()
        }],
        ..Default::default()
    };
    let pool = Arc::new(DescriptorPool::new(fds).expect("descriptor pool"));
    let lists_idx = pool.message_index("lists.Lists").unwrap();
    let item_idx = pool.message_index("lists.Item").unwrap();
    (pool, lists_idx, item_idx)
}

#[test]
fn proto_arc_and_buffa_tree_roots_agree_for_every_list_kind_and_length() {
    use protoarc_tree::{COLLECTION_THRESHOLD, TreeDesc};
    let (pool, lists_idx, item_idx) = lists_desc();
    let schema = ProtoSchema::new(Arc::clone(&pool), lists_idx);
    let tree_desc = TreeDesc::sha256(RedactionMode::None, provisional_chunk_config());
    let sha = Sha256Alg::new();
    let names = ["varints", "fixeds", "names", "blobs", "big_blobs", "items"];
    for n in [COLLECTION_THRESHOLD, COLLECTION_THRESHOLD + 1, 10_000] {
        for (k, name) in names.iter().enumerate() {
            let values: Vec<BuffaValue> = (0..n)
                .map(|i| match *name {
                    "varints" => BuffaValue::I64(i as i64 * 7919 + 1),
                    "fixeds" => BuffaValue::U64(i as u64 * 31 + 1),
                    "names" => BuffaValue::String(format!("line {i}")),
                    "blobs" => BuffaValue::Bytes((i as u32 + 1).to_le_bytes().to_vec()),
                    "big_blobs" => BuffaValue::Bytes(vec![(i % 251) as u8 + 1; 300]),
                    _ => {
                        let mut item = DynamicMessage::new(Arc::clone(&pool), item_idx);
                        set_by_name(&mut item, "id", BuffaValue::U64(i as u64 + 1));
                        set_by_name(&mut item, "name", BuffaValue::String(format!("item-{i}")));
                        BuffaValue::Message(item)
                    }
                })
                .collect();
            let mut msg = DynamicMessage::new(Arc::clone(&pool), lists_idx);
            set_by_name(&mut msg, name, BuffaValue::List(values));
            let wire = msg.encode_to_vec();
            let arc = ProtoArc::decode_wire(&schema, &wire).unwrap();
            let buffa = BuffaTree::from_dynamic(msg, tree_desc);
            let root = arc.root_hash(&sha).unwrap();
            assert_eq!(buffa.root_hash(&sha).unwrap(), root, "{name} x{n}");
            assert_eq!(
                arc.root()
                    .list_levels(&sha, k as u32 + 1)
                    .unwrap()
                    .is_some(),
                n > COLLECTION_THRESHOLD,
                "{name} x{n}"
            );
        }
    }
}

// ── PLAIN_HASH mode across every backend ─────────────────────────────────

/// ProtoArc, BuffaTree and StoreBackedTree compute the same PLAIN_HASH roots, under SHA-256
/// and BLAKE3, for the sample message and every list kind at and above the threshold; and
/// those roots differ from the NONE roots of the same bytes.
#[test]
fn plain_hash_roots_agree_across_backends_under_sha256_and_blake3() {
    use protoarc_rule::{AlgorithmId, Blake3Alg, HasherAlg};
    use protoarc_tree::{COLLECTION_THRESHOLD, MemStore, TreeDesc};
    use protoarc_wire::from_wire;

    let sha = Sha256Alg::new();
    let blake = Blake3Alg::new();
    let algs: [&dyn HasherAlg; 2] = [&sha, &blake];
    let ph = RedactionMode::PlainHash;
    let tree_desc = TreeDesc::sha256(ph, provisional_chunk_config());

    let check = |schema: &ProtoSchema, wire: &[u8], what: &str| {
        let arc = from_wire(schema.pool(), schema.descriptor(), wire, ph).unwrap();
        assert_eq!(arc.mode(), ph);
        let buffa = BuffaTree::decode_wire(&(schema.clone(), tree_desc), wire).unwrap();
        let roots = arc.roots(&algs).unwrap();
        for alg in algs {
            let id = alg.algorithm_id();
            assert_eq!(
                buffa.root_hash(alg).unwrap(),
                roots[&id],
                "{what}: BuffaTree {id}"
            );
        }
        let store = Arc::new(MemStore::new());
        let remote = StoreBackedTree::from_proto_arc(&arc, Arc::clone(&store)).unwrap();
        assert_eq!(remote.mode(), ph);
        // The stored algorithm's root, and BLAKE3's by rehydrating the whole tree.
        assert_eq!(
            remote.root_hash(&sha).unwrap(),
            roots[&AlgorithmId::SHA256],
            "{what}"
        );
        assert_eq!(
            remote.root_hash(&blake).unwrap(),
            roots[&AlgorithmId::BLAKE3],
            "{what}"
        );
        let none = from_wire(
            schema.pool(),
            schema.descriptor(),
            wire,
            RedactionMode::None,
        )
        .unwrap();
        assert_ne!(none.tree_hash(), roots[&AlgorithmId::SHA256], "{what}");
    };

    let pool = snapshot_pool();
    let (schema, wire_bytes) = sample_wire_bytes(&pool);
    check(&schema, &wire_bytes, "snapshot");

    let (pool, lists_idx, item_idx) = lists_desc();
    let lists_schema = ProtoSchema::new(Arc::clone(&pool), lists_idx);
    let names = ["varints", "fixeds", "names", "blobs", "big_blobs", "items"];
    for n in [COLLECTION_THRESHOLD, COLLECTION_THRESHOLD + 1, 1_000] {
        for name in names {
            let values: Vec<BuffaValue> = (0..n)
                .map(|i| match name {
                    "varints" => BuffaValue::I64(i as i64 * 7919 + 1),
                    "fixeds" => BuffaValue::U64(i as u64 * 31 + 1),
                    "names" => BuffaValue::String(format!("line {i}")),
                    "blobs" => BuffaValue::Bytes((i as u32 + 1).to_le_bytes().to_vec()),
                    "big_blobs" => BuffaValue::Bytes(vec![(i % 251) as u8 + 1; 300]),
                    _ => {
                        let mut item = DynamicMessage::new(Arc::clone(&pool), item_idx);
                        set_by_name(&mut item, "id", BuffaValue::U64(i as u64 + 1));
                        set_by_name(&mut item, "name", BuffaValue::String(format!("item-{i}")));
                        BuffaValue::Message(item)
                    }
                })
                .collect();
            let mut msg = DynamicMessage::new(Arc::clone(&pool), lists_idx);
            set_by_name(&mut msg, name, BuffaValue::List(values));
            check(&lists_schema, &msg.encode_to_vec(), &format!("{name} x{n}"));
        }
    }
}
