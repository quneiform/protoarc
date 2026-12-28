// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Redaction modes `NONE` and `PLAIN_HASH`, fixed when a ProtoArc is
//! created and committed in its root, and BLAKE3 beside SHA-256.
//!
//! (a) every constructor takes a mode and `ProtoArc::mode()` returns it; a cold load reads the
//! mode from the root block and refuses a descriptor of another mode. (b) the same value has
//! different roots per mode, and a stored `PLAIN_HASH` tree fails verification as `NONE`.
//! (c) mixing modes is refused by name, including in the mode `NONE` bucket structures
//! `MerkleCollection` and `MerkleMap`. (d) `roots(&[sha256, blake3])` on a `PLAIN_HASH` arc
//! matches pinned vectors. (g) the cost of `PLAIN_HASH` against `NONE`, as an ignored test
//! (`--filter redaction_mode_cost --ignored`).

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Instant;

use protoarc_rule::{BlockKind, RuleError, verify_stored_block};
use protoarc_tree::{
    AlgorithmId, ArcError, Blake3Alg, BlockStore, ChunkReader, ColdTree, ColdView,
    CountingBlockStore, DecodeOptions, FieldDiff, FieldEdit, FieldKindTag, FieldPath, FieldValue,
    HasherAlg, MapKey, MemStore, MerkleCollection, MerkleMap, NodeKind, NodeRef, ProtoArc,
    ProtoNode, ProtoTree, RedactionMode, RootedTree, Scalar, Sha256Alg, StoreBackedTree, Stub,
    StubKind, TreeDesc, TreeHash, ViewError, build_4ary_merkle_tree, provisional_chunk_config,
};

const MODES: [RedactionMode; 2] = [RedactionMode::None, RedactionMode::PlainHash];

fn hex(h: &TreeHash) -> String {
    h.as_bytes().iter().map(|b| format!("{b:02x}")).collect()
}

fn child(mode: RedactionMode, i: i64) -> FieldValue {
    let mut f = BTreeMap::new();
    f.insert(1, FieldValue::Scalar(Scalar::Int64(i)));
    f.insert(2, FieldValue::string(format!("child-{i}")));
    FieldValue::Message(NodeRef::hot(ProtoNode::new(mode, f, Vec::new())))
}

/// One value with every kind of field entry: scalars, an inline string, a large bytes value,
/// a child message, an inline list, a list collection of scalars and one of messages, a map.
fn sample_fields(mode: RedactionMode) -> BTreeMap<u32, FieldValue> {
    let mut f = BTreeMap::new();
    f.insert(1, FieldValue::Scalar(Scalar::Uint64(123_456_789)));
    f.insert(2, FieldValue::string("inline string"));
    f.insert(3, FieldValue::bytes(vec![0xAB; 1000]));
    f.insert(4, child(mode, 4));
    f.insert(
        5,
        FieldValue::repeated(
            (0..5)
                .map(|i| FieldValue::Scalar(Scalar::Int32(i)))
                .collect(),
        ),
    );
    f.insert(
        6,
        FieldValue::repeated(
            (0..40)
                .map(|i| FieldValue::Scalar(Scalar::Int64(i * 3)))
                .collect(),
        ),
    );
    f.insert(
        7,
        FieldValue::repeated((0..20).map(|i| child(mode, i)).collect()),
    );
    let mut map = BTreeMap::new();
    map.insert(MapKey::from("a"), FieldValue::Scalar(Scalar::Bool(true)));
    map.insert(MapKey::from("b"), child(mode, 99));
    f.insert(8, FieldValue::map(map));
    f
}

fn sample(mode: RedactionMode) -> ProtoArc {
    ProtoArc::new(mode, sample_fields(mode), Vec::new())
}

#[test]
fn a_every_constructor_takes_a_mode_and_mode_returns_it() {
    for mode in MODES {
        assert_eq!(ProtoArc::empty(mode).mode(), mode);
        assert_eq!(sample(mode).mode(), mode);
        let node = ProtoNode::with_chunk_config(
            NodeKind::Message,
            mode,
            BTreeMap::new(),
            Vec::new(),
            provisional_chunk_config(),
        )
        .unwrap();
        assert_eq!(ProtoArc::from_node(Arc::new(node)).mode(), mode);
        // A fork keeps the arc's mode.
        let forked = sample(mode)
            .fork(&FieldDiff::new(vec![FieldEdit::set(
                FieldPath::fields(&[1]),
                FieldValue::Scalar(Scalar::Uint64(1)),
            )]))
            .unwrap();
        assert_eq!(forked.mode(), mode);
        assert_eq!(forked.root().mode(), mode);
        // So does a fork that creates a new child message.
        let deep = sample(mode)
            .fork(&FieldDiff::new(vec![FieldEdit::set(
                FieldPath::fields(&[20, 1]),
                FieldValue::Scalar(Scalar::Bool(true)),
            )]))
            .unwrap();
        let Some(FieldValue::Message(NodeRef::Hot(new_child))) =
            deep.get(&FieldPath::fields(&[20])).unwrap()
        else {
            panic!("a hot child");
        };
        assert_eq!(new_child.mode(), mode);
    }
}

#[test]
fn a_a_cold_load_reads_the_mode_from_the_root_block_and_refuses_another() {
    let sha = Sha256Alg::new();
    for mode in MODES {
        let other = if mode == RedactionMode::None {
            RedactionMode::PlainHash
        } else {
            RedactionMode::None
        };
        let arc = sample(mode);
        let store = MemStore::new();
        let root = arc.dehydrate(&store).unwrap();
        let block = store.get(&root).unwrap().unwrap();
        let (kind, _) = BlockKind::split(&block).unwrap();
        assert_eq!(
            kind.mode(),
            Some(mode),
            "the root block's magic names the mode"
        );

        let loaded = ProtoArc::from_cold(root, &store, mode).unwrap();
        assert_eq!(loaded.mode(), mode);
        assert_eq!(loaded.tree_hash(), root);
        let refused = || ArcError::RedactionModeMismatch {
            expected: other,
            found: mode,
        };
        assert_eq!(ProtoArc::from_cold(root, &store, other), Err(refused()));
        // Also when hashes are not verified: the magic is read either way.
        assert_eq!(
            ProtoArc::from_cold_with(root, &store, &DecodeOptions::trusted(), other),
            Err(refused())
        );
        // protoarc#12's ColdTree constructor takes the mode beside its options and config.
        let via_trait = <ProtoArc as ColdTree>::from_cold_with_alg_and_config(
            root,
            &sha,
            &store,
            &DecodeOptions::untrusted(),
            provisional_chunk_config(),
            mode,
        )
        .unwrap();
        assert_eq!(via_trait.mode(), mode);
        assert_eq!(
            <ProtoArc as ColdTree>::from_cold_with_alg_and_config(
                root,
                &sha,
                &store,
                &DecodeOptions::untrusted(),
                provisional_chunk_config(),
                other,
            ),
            Err(refused())
        );
        // So does StoreBackedTree::new.
        let shared = Arc::new(store);
        let backed = StoreBackedTree::new(
            root,
            Arc::clone(&shared),
            DecodeOptions::untrusted(),
            provisional_chunk_config(),
            mode,
        );
        assert_eq!(backed.mode(), mode);
        assert!(backed.get(&FieldPath::fields(&[1])).unwrap().is_some());
        let wrong = StoreBackedTree::new(
            root,
            Arc::clone(&shared),
            DecodeOptions::untrusted(),
            provisional_chunk_config(),
            other,
        );
        assert_eq!(wrong.get(&FieldPath::fields(&[1])), Err(refused()));

        // A ColdView opened with a TreeDesc of another mode is refused.
        struct Reader<'a>(&'a MemStore);
        impl ChunkReader for Reader<'_> {
            fn read_chunk(&self, hash: &TreeHash) -> Option<&[u8]> {
                // MemStore hands out Arc<[u8]>; leak one per read for a borrowed slice.
                self.0
                    .get(hash)
                    .unwrap()
                    .map(|b| &*Box::leak(b.to_vec().into_boxed_slice()))
            }
        }
        let reader = Reader(&shared);
        let desc = TreeDesc::sha256(mode, provisional_chunk_config());
        let mut view = ColdView::open(&reader, root, desc).unwrap();
        assert!(view.get(&FieldPath::fields(&[2])).unwrap().is_some());
        let wrong_desc = TreeDesc::sha256(other, provisional_chunk_config());
        assert_eq!(
            ColdView::open(&reader, root, wrong_desc).err(),
            Some(ViewError::Arc(refused()))
        );
        // TreeDesc carries the mode through its bytes.
        assert_eq!(TreeDesc::decode(&desc.encode()).unwrap(), desc);
    }
}

#[test]
fn a_tree_desc_refuses_an_unknown_mode_byte() {
    let mut bytes = TreeDesc::sha256(RedactionMode::PlainHash, provisional_chunk_config()).encode();
    assert_eq!(&bytes[..7], b"PATD\x02\x01\x01");
    bytes[6] = 9;
    assert_eq!(
        TreeDesc::decode(&bytes),
        Err(ViewError::BadDesc("redaction mode"))
    );
}

#[test]
fn b_the_same_value_has_different_roots_per_mode() {
    let sha = Sha256Alg::new();
    let blake = Blake3Alg::new();
    let algs: [&dyn HasherAlg; 2] = [&sha, &blake];
    let none = sample(RedactionMode::None).roots(&algs).unwrap();
    let plain = sample(RedactionMode::PlainHash).roots(&algs).unwrap();
    assert_ne!(none[&AlgorithmId::SHA256], plain[&AlgorithmId::SHA256]);
    assert_ne!(none[&AlgorithmId::BLAKE3], plain[&AlgorithmId::BLAKE3]);
    // Also for an empty message and for a lone scalar.
    for fields in [BTreeMap::new(), {
        let mut f = BTreeMap::new();
        f.insert(1, FieldValue::Scalar(Scalar::Int32(7)));
        f
    }] {
        let n = ProtoArc::new(RedactionMode::None, fields.clone(), Vec::new());
        let p = ProtoArc::new(RedactionMode::PlainHash, fields, Vec::new());
        assert_ne!(n.tree_hash(), p.tree_hash());
    }
}

#[test]
fn b_a_stored_plain_hash_tree_fails_verification_as_none() {
    let sha = Sha256Alg::new();
    let arc = sample(RedactionMode::PlainHash);
    let store = MemStore::new();
    let root = arc.dehydrate(&store).unwrap();
    let block = store.get(&root).unwrap().unwrap();
    // Verified as PLAIN_HASH, the block holds.
    assert_eq!(
        verify_stored_block(root, &block, &sha, RedactionMode::PlainHash),
        Ok(NodeKind::Message)
    );
    // Verified as NONE, the magic refuses it before anything is hashed...
    assert_eq!(
        verify_stored_block(root, &block, &sha, RedactionMode::None),
        Err(RuleError::RedactionModeMismatch {
            expected: RedactionMode::None,
            found: RedactionMode::PlainHash,
        })
    );
    // ...and with the magic rewritten to NONE's, the NONE rule computes another digest.
    let mut relabelled = block.to_vec();
    relabelled[..4].copy_from_slice(BlockKind::Message.magic());
    assert_eq!(
        verify_stored_block(root, &relabelled, &sha, RedactionMode::None),
        Err(RuleError::BlockDigestMismatch)
    );
    // Loading the relabelled tree as NONE fails verification with an error.
    let store2 = MemStore::new();
    arc.dehydrate(&store2).unwrap();
    store2
        .put(root, bytes::Bytes::copy_from_slice(relabelled.as_slice()))
        .unwrap();
    assert!(matches!(
        ProtoArc::from_cold(root, &store2, RedactionMode::None),
        Err(ArcError::CorruptBlock { expected, .. }) if expected == root
    ));
}

#[test]
fn c_a_fork_or_draft_that_mixes_modes_is_refused() {
    for mode in MODES {
        let other = if mode == RedactionMode::None {
            RedactionMode::PlainHash
        } else {
            RedactionMode::None
        };
        let refused = || ArcError::RedactionModeMismatch {
            expected: mode,
            found: other,
        };
        let arc = sample(mode);
        // A fork setting a child message of the other mode.
        let edit =
            |path: FieldPath, value: FieldValue| FieldDiff::new(vec![FieldEdit::set(path, value)]);
        assert_eq!(
            arc.fork(&edit(FieldPath::fields(&[9]), child(other, 1))),
            Err(refused())
        );
        // As a list element and a map value too.
        assert_eq!(
            arc.fork(&edit(
                FieldPath::fields(&[9]),
                FieldValue::repeated(vec![child(other, 1)])
            )),
            Err(refused())
        );
        assert_eq!(
            arc.fork(&edit(
                FieldPath::new(vec![protoarc_tree::PathStep::key(8, "z")]),
                child(other, 2)
            )),
            Err(refused())
        );
        assert_eq!(
            arc.fork(&edit(
                FieldPath::new(vec![protoarc_tree::PathStep::index(7, 3)]),
                child(other, 3)
            )),
            Err(refused())
        );
        // A draft refuses the edit when it is recorded.
        let mut draft = arc.root().draft();
        assert_eq!(
            draft.set(FieldPath::fields(&[9]), child(other, 1)).err(),
            Some(refused())
        );
        // A node built directly with a child of the other mode cannot be hashed.
        let mut f = BTreeMap::new();
        f.insert(1, child(other, 1));
        let mixed = ProtoArc::new(mode, f, Vec::new());
        assert_eq!(mixed.try_tree_hash(), Err(refused()));
        // Nor can a list collection holding one.
        let mut f = BTreeMap::new();
        f.insert(
            1,
            FieldValue::repeated(
                (0..20)
                    .map(|i| child(if i == 7 { other } else { mode }, i))
                    .collect(),
            ),
        );
        assert_eq!(
            ProtoArc::new(mode, f, Vec::new()).try_tree_hash(),
            Err(refused())
        );
    }
}

/// The pinned roots of `sample(PLAIN_HASH)`. They change only with the format.
const PLAIN_HASH_SHA256: &str = "ce3403bb50dca0dd80ad7bd4e597df87163e4eea5e0888ae05dc9afbe8af0fcd";
const PLAIN_HASH_BLAKE3: &str = "49159305a44f6bf4925503708ca97ceb9b88af7bab43b5f2bbf465d7f404ea7f";
const NONE_SHA256: &str = "6603062543b8e92b4214292bf21d9b075c19cc24b2943c6f879294a82f3bb999";
const NONE_BLAKE3: &str = "e2c19a0a14a91e2ce00e56e065934f6d27e264afd0ab227d192831a969e28309";

/// `MerkleCollection` and `MerkleMap` stay mode `NONE` (rule SPEC §4.2): content of another
/// mode is refused by name when built, not left to panic when hashed.
#[test]
fn c_the_bucket_structures_refuse_content_of_another_mode() {
    let ph_leaf = || ProtoNode::new(RedactionMode::PlainHash, BTreeMap::new(), Vec::new());
    let none_leaf = || ProtoNode::new(RedactionMode::None, BTreeMap::new(), Vec::new());
    let mismatch = || ArcError::RedactionModeMismatch {
        expected: RedactionMode::None,
        found: RedactionMode::PlainHash,
    };
    assert_eq!(
        MerkleCollection::from_leaves(vec![none_leaf(), ph_leaf()]).err(),
        Some(mismatch())
    );
    assert_eq!(
        build_4ary_merkle_tree(vec![ph_leaf()]).err(),
        Some(mismatch())
    );
    let col = MerkleCollection::from_leaves(vec![none_leaf(), none_leaf()]).unwrap();
    assert_eq!(col.len(), 2);
    let _ = col.tree_hash();

    let ph_value = FieldValue::Message(NodeRef::hot(ph_leaf()));
    let k = || MapKey::from("k");
    assert_eq!(
        MerkleMap::from_entries([(k(), ph_value.clone())]).err(),
        Some(mismatch())
    );
    let map = MerkleMap::from_entries([(k(), FieldValue::Scalar(Scalar::Int32(1)))]).unwrap();
    assert_eq!(map.insert(k(), ph_value.clone()).err(), Some(mismatch()));
    assert_eq!(
        map.fork_batch(&[(k(), Some(ph_value))]).err(),
        Some(mismatch())
    );
    let stub = FieldValue::Stub(Stub::value(FieldKindTag::Int32, TreeHash::sha256([1; 32])));
    assert_eq!(
        map.insert(k(), stub).err(),
        Some(ArcError::StubRefused {
            mode: RedactionMode::None,
            field_number: 1,
            kind: StubKind::Value(FieldKindTag::Int32),
        })
    );
    let _ = map.tree_hash();
}

#[test]
fn d_roots_under_sha256_and_blake3_match_pinned_vectors() {
    let sha = Sha256Alg::new();
    let blake = Blake3Alg::new();
    let algs: [&dyn HasherAlg; 2] = [&sha, &blake];
    let plain = sample(RedactionMode::PlainHash).roots(&algs).unwrap();
    let none = sample(RedactionMode::None).roots(&algs).unwrap();
    let got = [
        hex(&plain[&AlgorithmId::SHA256]),
        hex(&plain[&AlgorithmId::BLAKE3]),
        hex(&none[&AlgorithmId::SHA256]),
        hex(&none[&AlgorithmId::BLAKE3]),
    ];
    eprintln!("pinned roots: {got:?}");
    assert_eq!(
        got,
        [
            PLAIN_HASH_SHA256,
            PLAIN_HASH_BLAKE3,
            NONE_SHA256,
            NONE_BLAKE3
        ]
    );
    assert_eq!(
        plain[&AlgorithmId::BLAKE3].algorithm_id(),
        AlgorithmId::BLAKE3
    );
    // A dehydrated tree reloads under BLAKE3 too and gives the same roots.
    let store = MemStore::new();
    let roots = sample(RedactionMode::PlainHash)
        .dehydrate_with(&algs, &store)
        .unwrap();
    assert_eq!(roots, plain);
    let reloaded = ProtoArc::from_cold_with_alg(
        roots[&AlgorithmId::BLAKE3],
        &blake,
        &store,
        &DecodeOptions::untrusted(),
        RedactionMode::PlainHash,
    )
    .unwrap();
    assert_eq!(
        reloaded.root_hash(&blake).unwrap(),
        plain[&AlgorithmId::BLAKE3]
    );
}

// ── Cost of PLAIN_HASH against NONE ──────────────────────────────────────────────────

/// A reference message of a few hundred fields: 300 entries, a mix of scalars, inline
/// strings, small child messages and one map.
fn reference_message(mode: RedactionMode) -> ProtoArc {
    let mut f = BTreeMap::new();
    for n in 1..=300u32 {
        let v = match n % 6 {
            0 => FieldValue::Scalar(Scalar::Int64(i64::from(n) * 1_000_003)),
            1 => FieldValue::Scalar(Scalar::Double(f64::from(n) / 7.0)),
            2 => FieldValue::string(format!("field number {n} with some text")),
            3 => FieldValue::Scalar(Scalar::Bool(n % 2 == 0)),
            4 => child(mode, i64::from(n)),
            _ => FieldValue::repeated(
                (0..4)
                    .map(|i| FieldValue::Scalar(Scalar::Uint32(n + i)))
                    .collect(),
            ),
        };
        f.insert(n, v);
    }
    let mut map = BTreeMap::new();
    for i in 0..10i64 {
        map.insert(MapKey::from(i), FieldValue::string(format!("value {i}")));
    }
    f.insert(301, FieldValue::map(map));
    ProtoArc::new(mode, f, Vec::new())
}

fn long_list(mode: RedactionMode, messages: bool) -> ProtoArc {
    let items = (0..10_000i64)
        .map(|i| {
            if messages {
                child(mode, i)
            } else {
                FieldValue::Scalar(Scalar::Int64(i * 7919))
            }
        })
        .collect();
    let mut f = BTreeMap::new();
    f.insert(1, FieldValue::repeated(items));
    ProtoArc::new(mode, f, Vec::new())
}

fn stored_bytes(arc: &ProtoArc) -> (usize, usize) {
    let store = CountingBlockStore::new(MemStore::new());
    arc.dehydrate(&store).unwrap();
    let c = store.counters();
    (c.puts as usize, c.bytes_written as usize)
}

/// Builds one value in a mode.
type Build = dyn Fn(RedactionMode) -> ProtoArc;

/// Median microseconds to hash a freshly built copy of `build(mode)` under SHA-256.
fn hash_us(build: &Build, mode: RedactionMode, reps: usize) -> f64 {
    let mut samples: Vec<f64> = (0..reps)
        .map(|_| {
            let arc = build(mode);
            let start = Instant::now();
            let _ = arc.tree_hash();
            start.elapsed().as_secs_f64() * 1e6
        })
        .collect();
    samples.sort_by(|a, b| a.partial_cmp(b).unwrap());
    samples[reps / 2]
}

#[test]
#[ignore = "cost measurement, run by hand"]
/// Run with `cargo test -p protoarc-tree --test redaction_modes
/// redaction_mode_cost --ignored --environment PROTOARC_MEASURE_OUT=<file>`, which writes the
/// tables to `<file>` (pass `-- --ignored`).
fn redaction_mode_cost() {
    use std::fmt::Write as _;
    let mut report = String::new();
    let cases: [(&str, &Build, usize); 3] = [
        ("reference message, 301 fields", &reference_message, 31),
        ("10,000-element int64 list", &|m| long_list(m, false), 11),
        ("10,000-element message list", &|m| long_list(m, true), 5),
    ];
    writeln!(report, "| Value | NONE hash µs | PLAIN_HASH hash µs | ratio | NONE stored B (blocks) | PLAIN_HASH stored B (blocks) | ratio |").unwrap();
    writeln!(report, "|---|---|---|---|---|---|---|").unwrap();
    for (name, build, reps) in cases {
        let none_us = hash_us(build, RedactionMode::None, reps);
        let plain_us = hash_us(build, RedactionMode::PlainHash, reps);
        let (none_blocks, none_bytes) = stored_bytes(&build(RedactionMode::None));
        let (plain_blocks, plain_bytes) = stored_bytes(&build(RedactionMode::PlainHash));
        writeln!(report,
            "| {name} | {none_us:.0} | {plain_us:.0} | {:.2} | {none_bytes} ({none_blocks}) | {plain_bytes} ({plain_blocks}) | {:.2} |",
            plain_us / none_us,
            plain_bytes as f64 / none_bytes as f64,
        ).unwrap();
    }

    // A second root on a StoreBackedTree: the stored algorithm's root is free; another
    // algorithm's root hydrates the whole tree and hashes it.
    writeln!(report).unwrap();
    writeln!(
        report,
        "| StoreBackedTree, PLAIN_HASH | root µs | block reads | bytes read |"
    )
    .unwrap();
    writeln!(report, "|---|---|---|---|").unwrap();
    let blake = Blake3Alg::new();
    let sha = Sha256Alg::new();
    for (name, arc) in [
        (
            "reference message",
            reference_message(RedactionMode::PlainHash),
        ),
        (
            "10,000-element int64 list",
            long_list(RedactionMode::PlainHash, false),
        ),
    ] {
        let store = Arc::new(CountingBlockStore::new(MemStore::new()));
        let tree = StoreBackedTree::from_proto_arc(&arc, Arc::clone(&store)).unwrap();
        for (label, alg) in [
            ("SHA-256 (stored)", &sha as &dyn HasherAlg),
            ("BLAKE3 (second)", &blake),
        ] {
            store.reset_counters();
            let start = Instant::now();
            let root = tree.root_hash(alg).unwrap();
            let us = start.elapsed().as_secs_f64() * 1e6;
            let c = store.counters();
            assert_eq!(root, arc.root_hash(alg).unwrap());
            writeln!(
                report,
                "| {name}, {label} | {us:.0} | {} | {} |",
                c.gets, c.bytes_read
            )
            .unwrap();
        }
    }
    print!("{report}");
    if let Ok(out) = std::env::var("PROTOARC_MEASURE_OUT") {
        std::fs::write(out, report).unwrap();
    }
}
