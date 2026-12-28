// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! List collections and threshold measurement: repeated fields above
//! the inline threshold committed as 4-ary Merkle list collections (format v3).

use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Instant;

use protoarc_rule::collection::CollectionParams;
use protoarc_rule::{
    AlgorithmId, COLLECTION_ARITY, COLLECTION_CHUNK_SIZE, COLLECTION_THRESHOLD, CollectionShape,
    HasherAlg, LeafKind, ProofValue, hash_node_dyn,
};
use protoarc_tree::{
    BlockStore, ChunkReader, ColdView, CollectionSiblings, DecodeOptions, EditOp, FieldDiff,
    FieldEdit, FieldPath, FieldValue, NodeRef, PathStep, ProtoArc, ProtoNode, ProtoTree,
    RedactionMode, Scalar, Sha256Alg, StoreBackedTree, StoreError, TreeDesc, TreeHash, ValueView,
    ViewBytes, provisional_chunk_config, verify_proof,
};

const LIST: u32 = 1;
const BIG: usize = 10_000;

#[derive(Debug, Clone, Copy)]
enum Kind {
    VarintScalar,
    FixedScalar,
    InlineString,
    InlineBytes,
    ChunkedBytes,
    Message,
}

const KINDS: [Kind; 6] = [
    Kind::VarintScalar,
    Kind::FixedScalar,
    Kind::InlineString,
    Kind::InlineBytes,
    Kind::ChunkedBytes,
    Kind::Message,
];

fn element(kind: Kind, i: usize) -> FieldValue {
    match kind {
        Kind::VarintScalar => FieldValue::Scalar(Scalar::Int64(i as i64 * 7919 - 13)),
        Kind::FixedScalar => FieldValue::Scalar(Scalar::Double(i as f64 * 0.5)),
        Kind::InlineString => FieldValue::string(format!("line {i}")),
        Kind::InlineBytes => FieldValue::bytes((i as u32).to_le_bytes()),
        // Above the provisional 256-byte inline threshold: a chunk-tree element.
        Kind::ChunkedBytes => FieldValue::bytes(vec![(i % 251) as u8; 300]),
        Kind::Message => FieldValue::Message(NodeRef::hot(message_element(i))),
    }
}

fn message_element(i: usize) -> ProtoNode {
    let mut fields = BTreeMap::new();
    fields.insert(1, FieldValue::Scalar(Scalar::Uint64(i as u64)));
    fields.insert(2, FieldValue::string(format!("item-{i}")));
    ProtoNode::new(RedactionMode::None, fields, Vec::new())
}

fn items(kind: Kind, len: usize) -> Vec<FieldValue> {
    (0..len).map(|i| element(kind, i)).collect()
}

fn arc_with_list(items: Vec<FieldValue>) -> ProtoArc {
    let mut fields = BTreeMap::new();
    fields.insert(LIST, FieldValue::repeated(items));
    ProtoArc::new(RedactionMode::None, fields, Vec::new())
}

fn elem(i: usize) -> FieldPath {
    FieldPath::new(vec![PathStep::index(LIST, i)])
}

/// A store that keeps every block it is given and lends them as slices.
#[derive(Default)]
struct BlockMap(RwLock<HashMap<TreeHash, bytes::Bytes>>);

impl BlockStore for BlockMap {
    fn get(&self, hash: &TreeHash) -> Result<Option<bytes::Bytes>, StoreError> {
        Ok(self.0.read().unwrap().get(hash).cloned())
    }

    fn put(&self, hash: TreeHash, bytes: bytes::Bytes) -> Result<(), StoreError> {
        self.0.write().unwrap().insert(hash, bytes);
        Ok(())
    }
}

/// A frozen copy of a `BlockMap`, lending its blocks to a `ColdView`.
struct Frozen(HashMap<TreeHash, bytes::Bytes>);

impl ChunkReader for Frozen {
    fn read_chunk(&self, hash: &TreeHash) -> Option<&[u8]> {
        self.0.get(hash).map(|b| &b[..])
    }
}

/// The value tag the stored block of `arc`'s root gives field `LIST`.
fn list_tag(arc: &ProtoArc) -> u8 {
    let block = protoarc_tree::encode_node_block(arc.root());
    // magic(4) | field count | field number | tag
    assert_eq!(&block[..4], b"PA3M");
    assert_eq!(block[4], 1, "one field");
    assert_eq!(block[5], LIST as u8);
    block[6]
}

#[test]
fn lists_up_to_the_threshold_stay_inline_longer_lists_are_collections_and_every_element_reads() {
    let desc = TreeDesc::sha256(RedactionMode::None, provisional_chunk_config());
    for kind in KINDS {
        for len in [COLLECTION_THRESHOLD, COLLECTION_THRESHOLD + 1, BIG] {
            let list = items(kind, len);
            let arc = arc_with_list(list.clone());
            let tag = list_tag(&arc);
            if len <= COLLECTION_THRESHOLD {
                assert_eq!(tag, 0x0E, "{kind:?} x{len}: inline repeated");
            } else {
                assert_eq!(tag, 0x10, "{kind:?} x{len}: list collection");
            }

            // Hot reads.
            for (i, expected) in list.iter().enumerate() {
                assert_eq!(
                    arc.get(&elem(i)).unwrap(),
                    Some(expected),
                    "{kind:?} x{len} [{i}]"
                );
            }
            assert_eq!(arc.get(&elem(len)).unwrap(), None);

            // Cold reads: every element through the collection's blocks, one leaf path each.
            let store = BlockMap::default();
            let root = arc.dehydrate(&store).unwrap();
            assert_eq!(root, arc.tree_hash());
            let frozen = Frozen(store.0.read().unwrap().clone());
            let mut view = ColdView::open(&frozen, root, desc).unwrap();
            for (i, expected) in list.iter().enumerate() {
                match kind {
                    Kind::ChunkedBytes => {
                        let Some(ViewBytes::Borrowed(got)) = view.get_bytes(&elem(i)).unwrap()
                        else {
                            panic!("{kind:?} x{len} [{i}]: a chunked element");
                        };
                        let FieldValue::Bytes(want) = expected else {
                            unreachable!()
                        };
                        assert_eq!(got, &want[..], "{kind:?} x{len} [{i}]");
                    }
                    _ => {
                        let got = view.get(&elem(i)).unwrap();
                        assert_eq!(got.as_ref(), Some(expected), "{kind:?} x{len} [{i}]");
                    }
                }
            }
            assert_eq!(view.get(&elem(len)).unwrap(), None);
            assert_eq!(
                view.value_len(&FieldPath::fields(&[LIST])).unwrap(),
                Some(len)
            );

            // A cold load keeps the root; hydrating one element path reads it back.
            let cold = ProtoArc::from_cold(root, &store, RedactionMode::None).unwrap();
            assert_eq!(cold.tree_hash(), root);
            for i in [0, len / 2, len - 1] {
                let hydrated = cold.hydrate_path(&elem(i), &store).unwrap();
                assert_eq!(hydrated.tree_hash(), root);
                let got = hydrated.get(&elem(i)).unwrap().unwrap();
                match (got, &list[i]) {
                    (FieldValue::Message(NodeRef::Hot(n)), FieldValue::Message(want)) => {
                        assert_eq!(n.tree_hash(), want.tree_hash());
                    }
                    (got, want) => assert_eq!(got, want, "{kind:?} x{len} [{i}]"),
                }
            }

            // The store-backed tree reads elements and lengths through the same blocks.
            let tree = StoreBackedTree::new(
                root,
                Arc::new(store),
                DecodeOptions::untrusted(),
                provisional_chunk_config(),
                RedactionMode::None,
            );
            assert_eq!(
                tree.get(&FieldPath::fields(&[LIST])).unwrap(),
                Some(ValueView::Repeated(len))
            );
            let last = tree.get(&elem(len - 1)).unwrap().unwrap();
            match (kind, last) {
                (Kind::Message, ValueView::Message) => {}
                (Kind::ChunkedBytes, ValueView::Bytes(b)) => assert_eq!(b.len(), 300),
                (_, v) => assert_eq!(
                    v,
                    ValueView::from_field_value(&list[len - 1]).into_owned(),
                    "{kind:?} x{len}"
                ),
            }
        }
    }
}

#[test]
fn a_list_collection_of_mixed_messages_and_values_is_refused() {
    let mut list = items(Kind::VarintScalar, COLLECTION_THRESHOLD + 1);
    list[3] = element(Kind::Message, 3);
    let arc = arc_with_list(list.clone());
    let err = arc.try_tree_hash().unwrap_err();
    assert!(err.to_string().contains("either messages"), "{err}");
    // At or below the threshold the list is inline, where v2 allowed a mix; so does v3.
    let inline = arc_with_list(list[..COLLECTION_THRESHOLD].to_vec());
    inline.try_tree_hash().unwrap();
}

fn message_height(len: usize) -> usize {
    CollectionShape::v3(LeafKind::Message, len, RedactionMode::None)
        .unwrap()
        .height()
}

#[test]
fn proof_of_element_7345_carries_at_most_three_sibling_digests_per_level_and_no_other_element() {
    let list = items(Kind::Message, BIG);
    let arc = arc_with_list(list.clone());
    let root = arc.tree_hash();
    let height = message_height(BIG);
    assert_eq!(height, 7, "4^6 < 10,000 <= 4^7");

    let proof = arc.prove(&elem(7345)).unwrap();
    assert!(verify_proof(root, &proof, RedactionMode::None));
    assert_eq!(proof.steps.len(), 1);
    let step = &proof.steps[0];
    assert!(step.sibling_fields.is_empty(), "the list is the only field");
    let CollectionSiblings::Collection(path) = &step.collection_siblings else {
        panic!(
            "expected a collection path, got {:?}",
            step.collection_siblings
        );
    };
    assert_eq!(path.kind, LeafKind::Message);
    assert_eq!(path.len, BIG);
    assert!(path.chunk_before.is_empty() && path.chunk_after.is_empty());
    assert_eq!(path.levels.len(), height);
    assert!(
        path.sibling_digests() <= 3 * height,
        "{} sibling digests for height {height}",
        path.sibling_digests()
    );
    let ProofValue::MessageDigest(d) = proof.value else {
        panic!("the proven element is a message digest");
    };
    assert_eq!(d, list[7345].clone().message_hash());

    // Tampering with a sibling digest, the index or the length breaks the proof. A changed
    // length is caught here by the parent body's `varint(len)`, since 10,000 and 10,001 give
    // the same groups on this path; that the list root binds its own length is tested in
    // protoarc-rule (`the_list_root_commits_its_length_under_both_hashers`).
    let mut bad = proof.clone();
    if let CollectionSiblings::Collection(p) = &mut bad.steps[0].collection_siblings {
        let level = p.levels.iter_mut().find(|l| !l.left.is_empty()).unwrap();
        level.left[0] = TreeHash::sha256([0xEE; 32]);
    }
    assert!(!verify_proof(root, &bad, RedactionMode::None));
    let mut bad = proof.clone();
    bad.path = elem(7346);
    bad.steps[0].step = PathStep::index(LIST, 7346);
    assert!(!verify_proof(root, &bad, RedactionMode::None));
    let mut bad = proof.clone();
    if let CollectionSiblings::Collection(p) = &mut bad.steps[0].collection_siblings {
        p.len = BIG + 1;
    }
    assert!(!verify_proof(root, &bad, RedactionMode::None));

    // A proof through the element into its field verifies as well.
    let deep = FieldPath::new(vec![PathStep::index(LIST, 7345), PathStep::field(2)]);
    let deep_proof = arc.prove(&deep).unwrap();
    assert!(verify_proof(root, &deep_proof, RedactionMode::None));
    assert_eq!(
        deep_proof.value,
        ProofValue::StringInline("item-7345".to_owned())
    );
}

#[test]
fn proof_of_a_scalar_element_carries_its_chunk_and_at_most_three_digests_per_level() {
    let list = items(Kind::VarintScalar, BIG);
    let arc = arc_with_list(list.clone());
    let root = arc.tree_hash();
    let proof = arc.prove(&elem(7345)).unwrap();
    assert!(verify_proof(root, &proof, RedactionMode::None));
    let CollectionSiblings::Collection(path) = &proof.steps[0].collection_siblings else {
        panic!("expected a collection path");
    };
    let shape = CollectionShape::v3(LeafKind::Values, BIG, RedactionMode::None).unwrap();
    assert_eq!(path.kind, LeafKind::Values);
    assert_eq!(path.levels.len(), shape.height());
    assert!(path.sibling_digests() <= 3 * shape.height());
    assert_eq!(
        path.chunk_before.len() + path.chunk_after.len(),
        COLLECTION_CHUNK_SIZE - 1
    );
    assert_eq!(path.chunk_before.len(), 7345 % COLLECTION_CHUNK_SIZE);

    // A wrong element value inside the chunk breaks it.
    let mut bad = proof.clone();
    bad.value = ProofValue::Scalar(Scalar::Int64(1));
    assert!(!verify_proof(root, &bad, RedactionMode::None));
}

/// A SHA-256 [`HasherAlg`] that counts every hash it computes. It reports the SHA-256
/// algorithm id, so it reads and fills the same per-node caches.
#[derive(Default)]
struct CountingSha256 {
    inner: Sha256Alg,
    hashes: AtomicUsize,
}

impl CountingSha256 {
    fn take(&self) -> usize {
        self.hashes.swap(0, Ordering::SeqCst)
    }
}

impl HasherAlg for CountingSha256 {
    fn algorithm_id(&self) -> AlgorithmId {
        AlgorithmId::SHA256
    }

    fn hash_parts(&self, parts: &[&[u8]]) -> TreeHash {
        self.hashes.fetch_add(1, Ordering::SeqCst);
        self.inner.hash_parts(parts)
    }

    fn hash_chunk_node_raw(
        &self,
        tag: &[u8],
        count_varint: &[u8],
        children: &[TreeHash],
    ) -> TreeHash {
        self.hashes.fetch_add(1, Ordering::SeqCst);
        self.inner.hash_chunk_node_raw(tag, count_varint, children)
    }
}

trait MessageHash {
    fn message_hash(self) -> TreeHash;
}

impl MessageHash for FieldValue {
    fn message_hash(self) -> TreeHash {
        match self {
            FieldValue::Message(r) => r.tree_hash(),
            other => panic!("not a message: {other:?}"),
        }
    }
}

#[test]
fn a_fork_changing_one_element_rehashes_only_that_elements_path() {
    // Message list: the element, the 7 collection nodes above it, the list root, the parent.
    let alg = CountingSha256::default();
    let arc = arc_with_list(items(Kind::Message, BIG));
    arc.root_hash(&alg).unwrap();
    let full = alg.take();
    assert!(full > BIG, "a full build hashes every element ({full})");

    let edit = FieldPath::new(vec![PathStep::index(LIST, 5000), PathStep::field(1)]);
    let forked = arc
        .fork(&FieldDiff::new(vec![FieldEdit {
            path: edit,
            op: EditOp::Set(FieldValue::Scalar(Scalar::Uint64(999_999))),
        }]))
        .unwrap();
    let forked_root = forked.root_hash(&alg).unwrap();
    let rehashed = alg.take();
    let height = message_height(BIG);
    assert_eq!(
        rehashed,
        1 + height + 1 + 1,
        "element + {height} nodes + list root + parent"
    );

    // The incremental root is the root of the same content built from scratch.
    let mut rebuilt = items(Kind::Message, BIG);
    let mut changed = message_element(5000);
    changed = {
        let mut f = changed.fields().clone();
        f.insert(1, FieldValue::Scalar(Scalar::Uint64(999_999)));
        let _ = changed;
        ProtoNode::new(RedactionMode::None, f, Vec::new())
    };
    rebuilt[5000] = FieldValue::Message(NodeRef::hot(changed));
    assert_eq!(forked_root, arc_with_list(rebuilt).tree_hash());

    // Value list: one chunk leaf, the nodes above it, the list root, the parent.
    let arc = arc_with_list(items(Kind::VarintScalar, BIG));
    arc.root_hash(&alg).unwrap();
    alg.take();
    let forked = arc
        .fork(&FieldDiff::new(vec![FieldEdit {
            path: elem(5000),
            op: EditOp::Set(FieldValue::Scalar(Scalar::Int64(-1))),
        }]))
        .unwrap();
    let forked_root = forked.root_hash(&alg).unwrap();
    let rehashed = alg.take();
    let shape = CollectionShape::v3(LeafKind::Values, BIG, RedactionMode::None).unwrap();
    assert_eq!(rehashed, 1 + shape.height() + 1 + 1);
    let mut rebuilt = items(Kind::VarintScalar, BIG);
    rebuilt[5000] = FieldValue::Scalar(Scalar::Int64(-1));
    assert_eq!(forked_root, arc_with_list(rebuilt).tree_hash());
}

/// Measurement: hash time and element proof size of lists of 4 to 4,096 elements, inline and
/// as collections, for message and `int64` elements and several chunk sizes. Run with
/// `PROTOARC_MEASURE_OUT=<file> cargo test -p protoarc-tree --test collections collection_threshold_measure -- --ignored`,
/// which writes the table to `<file>`; the run recorded for the chosen constants is in
/// `SPEC.md`.
#[test]
#[ignore = "measurement, run by hand"]
fn collection_threshold_measure() {
    let alg = Sha256Alg::new();
    let cfg = provisional_chunk_config();
    let reps = 20;
    let mut report = String::new();
    report.push_str("kind     n     inline_us  coll_us(c=4/8/16/32)          inline_proof_B  coll_proof_B(c=4/8/16/32)\n");
    for kind in [Kind::Message, Kind::VarintScalar] {
        let mut n = 4;
        while n <= 4096 {
            let node = ProtoNode::new(
                RedactionMode::None,
                BTreeMap::from([(LIST, FieldValue::repeated(items(kind, n)))]),
                Vec::new(),
            );
            // Warm the element caches so only the list itself is timed.
            node.hash_for(&alg).unwrap();
            let time = |params: CollectionParams| {
                let start = Instant::now();
                for _ in 0..reps {
                    protoarc_rule::codec::hash_node_dyn_with_params(
                        &alg,
                        &cfg,
                        RedactionMode::None,
                        &node,
                        params,
                    )
                    .unwrap();
                }
                start.elapsed().as_secs_f64() * 1e6 / reps as f64
            };
            let inline_us = time(CollectionParams {
                threshold: usize::MAX,
                chunk_size: COLLECTION_CHUNK_SIZE,
            });
            let (elem_bytes, leaf_kind) = match kind {
                Kind::Message => (33usize, LeafKind::Message),
                _ => (9usize, LeafKind::Values),
            };
            // Inline: every other element travels with the proof.
            let inline_proof = (n - 1) * elem_bytes;
            let mut coll_us = Vec::new();
            let mut coll_proof = Vec::new();
            for c in [4usize, 8, 16, 32] {
                let params = CollectionParams {
                    threshold: 0,
                    chunk_size: c,
                };
                coll_us.push(time(params));
                let shape = CollectionShape::with_params(leaf_kind, n, RedactionMode::None, params);
                let width = shape.leaf_width();
                let mut worst = 0;
                for leaf in 0..shape.leaf_count() {
                    let (_, count) = shape.leaf_elements(leaf);
                    let mut digests = 0;
                    let mut pos = leaf;
                    for level in 0..shape.height() {
                        let len = shape.level_len(level);
                        let start = pos - pos % COLLECTION_ARITY;
                        digests += (len - start).min(COLLECTION_ARITY) - 1;
                        pos /= COLLECTION_ARITY;
                    }
                    let neighbours = if width == 1 { 0 } else { count - 1 };
                    worst = worst.max(digests * 32 + neighbours * elem_bytes);
                }
                coll_proof.push(worst);
            }
            report.push_str(&format!(
                "{:<8} {:<5} {:>9.1}  {:>6.1} {:>6.1} {:>6.1} {:>6.1}   {:>14}  {:>6} {:>6} {:>6} {:>6}\n",
                format!("{kind:?}").chars().take(8).collect::<String>(),
                n,
                inline_us,
                coll_us[0],
                coll_us[1],
                coll_us[2],
                coll_us[3],
                inline_proof,
                coll_proof[0],
                coll_proof[1],
                coll_proof[2],
                coll_proof[3],
            ));
            n *= 2;
        }
    }
    // The measured tree's default root is unchanged by the measurement hook.
    let node = ProtoNode::new(
        RedactionMode::None,
        BTreeMap::from([(LIST, FieldValue::repeated(items(Kind::Message, 64)))]),
        Vec::new(),
    );
    assert_eq!(
        hash_node_dyn(&alg, &cfg, RedactionMode::None, &node).unwrap(),
        protoarc_rule::codec::hash_node_dyn_with_params(
            &alg,
            &cfg,
            RedactionMode::None,
            &node,
            CollectionParams::V3
        )
        .unwrap()
    );
    println!("{report}");
    if let Ok(out) = std::env::var("PROTOARC_MEASURE_OUT") {
        std::fs::write(out, report).unwrap();
    }
}

/// Every reader and writer that meets a list collection still `Cold` (loaded from a store
/// without its elements): element reads, the store-backed fork, the draft, `select`, the
/// diff codec and proofs.
#[test]
fn cold_list_collections_through_fork_draft_select_diff_codec_and_proofs() {
    use protoarc_tree::{
        ArcError, ColdCollection, FieldKind, FieldKindTable, ProtoDraft, ScalarKind, ValueKind,
    };

    let n = 40;
    let list = items(Kind::VarintScalar, n);
    let arc = arc_with_list(list.clone());
    let store = Arc::new(BlockMap::default());
    let root = arc.dehydrate(&*store).unwrap();
    let cold = ProtoArc::from_cold(root, &*store, RedactionMode::None).unwrap();
    let Some(FieldValue::ColdRepeated(cc)) = cold.get(&FieldPath::fields(&[LIST])).unwrap() else {
        panic!("a list collection loads cold");
    };
    assert_eq!(cc.len(), n);
    assert_eq!(cold.tree_hash(), root);

    // An element read without hydration names the cold list; so do proofs and edits.
    assert!(matches!(cold.get(&elem(3)), Err(ArcError::ColdList(_))));
    assert!(matches!(cold.prove(&elem(3)), Err(ArcError::ColdList(_))));
    let set3 = FieldDiff::new(vec![FieldEdit::set(
        elem(3),
        FieldValue::Scalar(Scalar::Int64(-3)),
    )]);
    assert!(matches!(cold.fork(&set3), Err(ArcError::ColdList(_))));
    // Proving the whole list field carries it by its root and verifies.
    let whole = cold.prove(&FieldPath::fields(&[LIST])).unwrap();
    assert_eq!(
        whole.value,
        ProofValue::Collection {
            len: n,
            digest: cc.get(AlgorithmId::SHA256).unwrap(),
        }
    );
    assert!(verify_proof(root, &whole, RedactionMode::None));

    // The expected result of setting element 3.
    let mut changed = list.clone();
    changed[3] = FieldValue::Scalar(Scalar::Int64(-3));
    let expected = arc_with_list(changed.clone()).tree_hash();

    // The store-backed tree hydrates the list (not the element) and forks it.
    let tree = StoreBackedTree::new(
        root,
        Arc::clone(&store),
        DecodeOptions::untrusted(),
        provisional_chunk_config(),
        RedactionMode::None,
    );
    assert_eq!(tree.fork(&set3).unwrap().root(), expected);

    // `fork_with_store` and the draft decode the cold list when an edit indexes into it.
    let sha = Sha256Alg::new();
    let forked = cold
        .fork_with_store(&set3, &sha, &*store, &DecodeOptions::untrusted())
        .unwrap();
    assert_eq!(forked.tree_hash(), expected);
    let mut draft = ProtoDraft::with_store(cold.root(), &*store, &sha, DecodeOptions::untrusted());
    draft
        .set(elem(3), FieldValue::Scalar(Scalar::Int64(-3)))
        .unwrap();
    let diff = draft.finish();
    assert_eq!(
        cold.fork_with_store(&diff, &sha, &*store, &DecodeOptions::untrusted())
            .unwrap()
            .tree_hash(),
        expected
    );
    // Pushing onto a cold list decodes it first.
    let mut draft = ProtoDraft::with_store(cold.root(), &*store, &sha, DecodeOptions::untrusted());
    draft
        .push(
            FieldPath::fields(&[LIST]),
            FieldValue::Scalar(Scalar::Int64(99)),
        )
        .unwrap();
    let mut pushed = list.clone();
    pushed.push(FieldValue::Scalar(Scalar::Int64(99)));
    assert_eq!(
        cold.fork_with_store(&draft.finish(), &sha, &*store, &DecodeOptions::untrusted())
            .unwrap()
            .tree_hash(),
        arc_with_list(pushed).tree_hash()
    );
    // Without a store the draft refuses by name.
    let mut bare = ProtoDraft::new(cold.root());
    assert!(matches!(
        bare.set(elem(3), FieldValue::Scalar(Scalar::Int64(-3))),
        Err(ArcError::ColdList(_))
    ));

    // `select` loads a selected cold list from the store, and refuses without one.
    let mut kinds = FieldKindTable::new();
    let root_kind = kinds.root();
    kinds
        .field(
            root_kind,
            LIST,
            FieldKind::List(ValueKind::Scalar(ScalarKind::Int64)),
        )
        .unwrap();
    let mask = vec![elem(5)];
    assert!(matches!(
        cold.select(&mask, &kinds),
        Err(ArcError::ColdList(_))
    ));
    let shown = cold
        .select_hydrating(&mask, &kinds, &*store, &DecodeOptions::untrusted())
        .unwrap();
    assert_eq!(shown.get(&elem(5)).unwrap(), Some(&list[5]));

    // The diff codec carries a cold list by its root and length.
    let cold_set = FieldDiff::new(vec![FieldEdit::set(
        FieldPath::fields(&[7]),
        FieldValue::ColdRepeated(ColdCollection::single(
            cc.get(AlgorithmId::SHA256).unwrap(),
            n,
        )),
    )]);
    let bytes = cold_set.encode().unwrap();
    assert_eq!(
        FieldDiff::decode(&bytes, provisional_chunk_config(), RedactionMode::None).unwrap(),
        cold_set
    );
}

// ── Review fixes: canonical lists, exact chunk reuse, hostile stores ─────────

fn set_list(items: Vec<FieldValue>) -> FieldDiff {
    FieldDiff::new(vec![FieldEdit::set(
        FieldPath::fields(&[LIST]),
        FieldValue::repeated(items),
    )])
}

fn varint(mut v: u64) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        let byte = (v & 0x7F) as u8;
        v >>= 7;
        if v == 0 {
            out.push(byte);
            return out;
        }
        out.push(byte | 0x80);
    }
}

/// The stored block and digest of a node whose only field, `LIST`, is a list collection.
fn parent_block(len: usize, root: TreeHash) -> (TreeHash, Vec<u8>) {
    let mut body = vec![1, LIST as u8, 0x10];
    body.extend(varint(len as u64));
    body.extend_from_slice(root.as_bytes());
    body.push(0);
    let hash = Sha256Alg::new().hash_body(protoarc_rule::NodeKind::Message, &body);
    let mut block = b"PA3M".to_vec();
    block.extend_from_slice(&body);
    (hash, block)
}

#[test]
fn a_stored_inline_list_above_the_threshold_is_refused_on_load() {
    // The same 17 values format v3 commits as a collection, written inline (0x0E): a
    // second, non-canonical digest for the content if it were accepted.
    let inline_block = |n: usize| {
        let mut body = vec![1, LIST as u8, 0x0E, n as u8];
        for i in 0..n as i32 {
            body.push(0x02);
            body.extend_from_slice(&i.to_le_bytes());
        }
        body.push(0);
        let hash = Sha256Alg::new().hash_body(protoarc_rule::NodeKind::Message, &body);
        let mut block = b"PA3M".to_vec();
        block.extend_from_slice(&body);
        (hash, block)
    };
    let store = BlockMap::default();
    let (hash, block) = inline_block(COLLECTION_THRESHOLD + 1);
    store.put(hash, bytes::Bytes::from(block.clone())).unwrap();
    let err = ProtoArc::from_cold(hash, &store, RedactionMode::None).unwrap_err();
    assert!(err.to_string().contains("shape its length fixes"), "{err}");
    assert!(protoarc_tree::decode_node_block(&block).is_err());
    let frozen = Frozen(store.0.read().unwrap().clone());
    assert!(
        ColdView::open(
            &frozen,
            hash,
            TreeDesc::sha256(RedactionMode::None, provisional_chunk_config())
        )
        .is_err()
    );

    // At the threshold the inline form is the canonical one and loads with its digest.
    let (hash, block) = inline_block(COLLECTION_THRESHOLD);
    store.put(hash, bytes::Bytes::from(block)).unwrap();
    assert_eq!(
        ProtoArc::from_cold(hash, &store, RedactionMode::None)
            .unwrap()
            .tree_hash(),
        hash
    );
}

#[test]
fn a_fork_flipping_the_sign_of_a_zero_float_rehashes_its_chunk() {
    let doubles = |len: usize| -> Vec<FieldValue> {
        (0..len)
            .map(|i| FieldValue::Scalar(Scalar::Double(i as f64)))
            .collect()
    };
    let floats = |len: usize| -> Vec<FieldValue> {
        (0..len)
            .map(|i| FieldValue::Scalar(Scalar::Float(i as f32)))
            .collect()
    };
    for len in [COLLECTION_THRESHOLD + 1, BIG] {
        for (list, neg) in [
            (doubles(len), FieldValue::Scalar(Scalar::Double(-0.0))),
            (floats(len), FieldValue::Scalar(Scalar::Float(-0.0))),
        ] {
            let arc = arc_with_list(list.clone());
            let before = arc.tree_hash();
            // Element 0 is +0.0; -0.0 compares equal to it but encodes other bits.
            let forked = arc.fork(&FieldDiff::new(vec![FieldEdit::set(elem(0), neg.clone())]));
            let forked = forked.unwrap();
            let mut rebuilt = list.clone();
            rebuilt[0] = neg;
            let fresh = arc_with_list(rebuilt.clone()).tree_hash();
            assert_ne!(fresh, before);
            assert_eq!(forked.tree_hash(), fresh, "x{len}: +0.0 -> -0.0");

            // And back.
            let back = forked
                .fork(&FieldDiff::new(vec![FieldEdit::set(
                    elem(0),
                    list[0].clone(),
                )]))
                .unwrap();
            assert_eq!(back.tree_hash(), before, "x{len}: -0.0 -> +0.0");
        }
    }
}

#[test]
fn a_same_length_list_changing_between_values_and_messages_hashes_as_a_fresh_one() {
    for len in [COLLECTION_THRESHOLD + 1, BIG] {
        let ints = items(Kind::VarintScalar, len);
        let msgs = items(Kind::Message, len);
        for (from, to) in [(&ints, &msgs), (&msgs, &ints)] {
            let arc = arc_with_list(from.clone());
            arc.tree_hash();
            let forked = arc.fork(&set_list(to.clone())).unwrap();
            assert_eq!(
                forked.try_tree_hash().unwrap(),
                arc_with_list(to.clone()).tree_hash(),
                "x{len}"
            );
        }
    }
}

#[test]
fn a_list_length_that_differs_from_its_parents_is_refused_on_every_read_path() {
    use protoarc_tree::{
        ArcError, ColdTree, FieldKind, FieldKindTable, ScalarKind, ValueKind, ViewError,
    };

    let n = 40;
    let arc = arc_with_list(items(Kind::VarintScalar, n));
    let honest = BlockMap::default();
    arc.dehydrate(&honest).unwrap();
    let levels = arc
        .root()
        .list_levels(&Sha256Alg::new(), LIST)
        .unwrap()
        .unwrap();
    let inner = levels.inner_root();

    // (a) The parent says 41 over a root that commits 40.
    // (b) The root is rewritten to commit 41 over the same inner root, re-keyed, and the
    //     parent, still saying 40, points at it.
    let forged_root = Sha256Alg::new()
        .hash_list_root(RedactionMode::None, LeafKind::Values, n + 1, inner)
        .unwrap();
    let forgeries = [
        (parent_block(n + 1, levels.root()), None, n, n + 1),
        (
            parent_block(n, forged_root),
            Some((
                forged_root,
                protoarc_rule::encode_list_root_block(
                    RedactionMode::None,
                    LeafKind::Values,
                    n + 1,
                    &inner,
                ),
            )),
            n + 1,
            n,
        ),
    ];
    for ((root, parent), extra, holds, says) in forgeries {
        let store = Arc::new(BlockMap::default());
        for (h, b) in honest.0.read().unwrap().iter() {
            store.put(*h, b.clone()).unwrap();
        }
        store.put(root, bytes::Bytes::from(parent)).unwrap();
        if let Some((h, b)) = extra {
            store.put(h, bytes::Bytes::from(b)).unwrap();
        }
        let message = format!("holds {holds} elements; its parent says {says}");
        let opts = DecodeOptions::untrusted();
        let check = |err: ArcError| {
            assert!(
                matches!(&err, ArcError::DecodeBlock(m) if m.contains(&message)),
                "{err}"
            );
        };

        let cold = ProtoArc::from_cold(root, &*store, RedactionMode::None).unwrap();
        check(cold.hydrate_path(&elem(3), &*store).unwrap_err());

        let frozen = Frozen(store.0.read().unwrap().clone());
        let mut view = ColdView::open(
            &frozen,
            root,
            TreeDesc::sha256(RedactionMode::None, provisional_chunk_config()),
        )
        .unwrap();
        assert_eq!(
            view.get(&elem(3)),
            Err(ViewError::Malformed(
                "list collection length differs from its parent's"
            ))
        );

        let tree = StoreBackedTree::new(
            root,
            Arc::clone(&store),
            opts,
            provisional_chunk_config(),
            RedactionMode::None,
        );
        check(tree.get(&elem(3)).unwrap_err());
        // The recursive hydration behind `dehydrate_with` and a second algorithm's root.
        check(
            tree.dehydrate_with(&[&Sha256Alg::new()], &BlockMap::default())
                .unwrap_err(),
        );

        let mut kinds = FieldKindTable::new();
        let root_kind = kinds.root();
        kinds
            .field(
                root_kind,
                LIST,
                FieldKind::List(ValueKind::Scalar(ScalarKind::Int64)),
            )
            .unwrap();
        let mask = vec![elem(5)];
        check(
            cold.select_hydrating(&mask, &kinds, &*store, &opts)
                .unwrap_err(),
        );
    }
}

/// Every block of a dehydrated list collection, rewritten in place or re-keyed.
struct Blocks {
    map: HashMap<TreeHash, bytes::Bytes>,
    levels: Arc<protoarc_rule::CollectionLevels>,
}

impl Blocks {
    fn put(&mut self, hash: TreeHash, block: Vec<u8>) -> TreeHash {
        self.map.insert(hash, bytes::Bytes::from(block));
        hash
    }

    /// Store a list root over `inner` and a parent holding it; the new tree root.
    fn rekey_from_inner(&mut self, inner: TreeHash) -> TreeHash {
        let shape = self.levels.shape();
        let len = shape.len;
        let root = Sha256Alg::new()
            .hash_list_root(RedactionMode::None, shape.kind, len, inner)
            .unwrap();
        self.put(
            root,
            protoarc_rule::encode_list_root_block(RedactionMode::None, shape.kind, len, &inner),
        );
        let (hash, block) = parent_block(len, root);
        self.put(hash, block)
    }

    /// Store a node over `children` in place of the inner root, then re-key above it.
    fn rekey_inner_children(&mut self, children: &[TreeHash]) -> TreeHash {
        let inner = Sha256Alg::new().hash_list_node(RedactionMode::None, children);
        self.put(
            inner,
            protoarc_rule::encode_list_node_block(RedactionMode::None, children),
        );
        self.rekey_from_inner(inner)
    }

    /// Replace leaf `leaf` by `new_leaf` and re-key every node on its path.
    fn rekey_from_leaf(&mut self, leaf: usize, new_leaf: TreeHash) -> TreeHash {
        let levels = Arc::clone(&self.levels);
        let mut cur = new_leaf;
        let mut pos = leaf;
        for level in &levels.levels()[..levels.levels().len() - 1] {
            let start = pos - pos % COLLECTION_ARITY;
            let end = (start + COLLECTION_ARITY).min(level.len());
            let mut group = level[start..end].to_vec();
            group[pos - start] = cur;
            cur = Sha256Alg::new().hash_list_node(RedactionMode::None, &group);
            self.put(
                cur,
                protoarc_rule::encode_list_node_block(RedactionMode::None, &group),
            );
            pos /= COLLECTION_ARITY;
        }
        self.rekey_from_inner(cur)
    }

    /// Regroup the last two nodes of `level` (a full group, then a partial one) as one
    /// child fewer and one child more, keeping every leaf and its order, and re-key above.
    /// Only the per-node child counts tell this from the canonical tree.
    fn rekey_regrouped(&mut self, level: usize) -> TreeHash {
        let levels = Arc::clone(&self.levels);
        let below = &levels.levels()[level - 1];
        let mut groups: Vec<Vec<TreeHash>> =
            below.chunks(COLLECTION_ARITY).map(<[_]>::to_vec).collect();
        let n = groups.len();
        assert_eq!(groups[n - 2].len(), COLLECTION_ARITY);
        assert!(groups[n - 1].len() < COLLECTION_ARITY);
        let moved = groups[n - 2].pop().unwrap();
        groups[n - 1].insert(0, moved);
        let mut current: Vec<TreeHash> = groups
            .iter()
            .map(|g| {
                let h = Sha256Alg::new().hash_list_node(RedactionMode::None, g);
                self.put(
                    h,
                    protoarc_rule::encode_list_node_block(RedactionMode::None, g),
                )
            })
            .collect();
        while current.len() > 1 {
            current = current
                .chunks(COLLECTION_ARITY)
                .map(|g| {
                    let h = Sha256Alg::new().hash_list_node(RedactionMode::None, g);
                    self.put(
                        h,
                        protoarc_rule::encode_list_node_block(RedactionMode::None, g),
                    )
                })
                .collect();
        }
        self.rekey_from_inner(current[0])
    }

    fn flip_last_byte(&mut self, hash: TreeHash) {
        let mut block = self.map[&hash].to_vec();
        *block.last_mut().unwrap() ^= 1;
        self.put(hash, block);
    }
}

#[derive(Debug)]
enum Expect {
    Corrupt,
    Shape(&'static str),
}

/// Read element `i` through `ColdView`, `hydrate_path` and `StoreBackedTree` and check each
/// refuses as `expect` says.
fn refused_on_every_path(blocks: &Blocks, root: TreeHash, i: usize, expect: &Expect, case: &str) {
    use protoarc_tree::{ArcError, ViewError};

    let check = |err: ArcError, path: &str| match expect {
        Expect::Corrupt => assert!(
            matches!(err, ArcError::CorruptBlock { .. }),
            "{case} via {path}: {err}"
        ),
        Expect::Shape(_) => assert!(
            matches!(&err, ArcError::DecodeBlock(m) if m.contains("shape its length fixes")),
            "{case} via {path}: {err}"
        ),
    };
    let frozen = Frozen(blocks.map.clone());
    let mut view = ColdView::open(
        &frozen,
        root,
        TreeDesc::sha256(RedactionMode::None, provisional_chunk_config()),
    )
    .unwrap();
    let err = view.get(&elem(i)).unwrap_err();
    match expect {
        Expect::Corrupt => assert!(
            matches!(err, ViewError::Corrupt { .. }),
            "{case} via ColdView: {err}"
        ),
        Expect::Shape(m) => assert_eq!(err, ViewError::Malformed(m), "{case} via ColdView"),
    }

    let store = Arc::new(BlockMap(RwLock::new(blocks.map.clone())));
    let cold = ProtoArc::from_cold(root, &*store, RedactionMode::None).unwrap();
    check(
        cold.hydrate_path(&elem(i), &*store).unwrap_err(),
        "hydrate_path",
    );
    let tree = StoreBackedTree::new(
        root,
        store,
        DecodeOptions::untrusted(),
        provisional_chunk_config(),
        RedactionMode::None,
    );
    check(tree.get(&elem(i)).unwrap_err(), "StoreBackedTree");
}

#[test]
fn corrupt_or_ill_shaped_list_collection_blocks_are_refused_on_every_read_path() {
    let i = 7345;
    for kind in [Kind::VarintScalar, Kind::Message] {
        let arc = arc_with_list(items(kind, BIG));
        let honest = BlockMap::default();
        let root = arc.dehydrate(&honest).unwrap();
        let levels = arc
            .root()
            .list_levels(&Sha256Alg::new(), LIST)
            .unwrap()
            .unwrap();
        let fresh = || Blocks {
            map: honest.0.read().unwrap().clone(),
            levels: Arc::clone(&levels),
        };
        let shape = levels.shape();
        let (leaf, _) = shape.locate(i);
        // Re-keying an unchanged leaf reproduces the root: the helpers are faithful.
        assert_eq!(fresh().rekey_from_leaf(leaf, levels.leaves()[leaf]), root);
        let top = levels.levels()[levels.levels().len() - 2].clone();
        assert!(
            top.len() >= 2,
            "{kind:?}: the inner root has several children"
        );

        // One byte flipped, stored under the old digest.
        let mut targets = vec![
            ("list root", levels.root()),
            ("inner node", levels.inner_root()),
        ];
        if matches!(kind, Kind::VarintScalar) {
            targets.push(("chunk", levels.leaves()[leaf]));
        }
        for (name, target) in targets {
            let mut blocks = fresh();
            blocks.flip_last_byte(target);
            let case = format!("{kind:?}: corrupt {name}");
            refused_on_every_path(&blocks, root, i, &Expect::Corrupt, &case);
        }

        // Validly re-keyed blocks whose shape is wrong for the length.
        let child_count = "list collection node has the wrong child count";
        let mut blocks = fresh();
        let new_root = blocks.rekey_inner_children(&top[..top.len() - 1]);
        let case = format!("{kind:?}: inner node one child short");
        refused_on_every_path(&blocks, new_root, i, &Expect::Shape(child_count), &case);

        let mut blocks = fresh();
        let mut more = top.clone();
        more.push(top[0]);
        assert!(more.len() <= COLLECTION_ARITY);
        let new_root = blocks.rekey_inner_children(&more);
        let case = format!("{kind:?}: inner node one child over");
        refused_on_every_path(&blocks, new_root, i, &Expect::Shape(child_count), &case);

        // The same leaves in the same order, grouped otherwise at the lowest level whose
        // last group is partial; read through the last element, whose path crosses it.
        let level = (1..levels.levels().len())
            .find(|&l| {
                let below = levels.levels()[l - 1].len();
                below > COLLECTION_ARITY && !below.is_multiple_of(COLLECTION_ARITY)
            })
            .unwrap();
        let mut blocks = fresh();
        let new_root = blocks.rekey_regrouped(level);
        let case = format!("{kind:?}: level {level} regrouped");
        refused_on_every_path(
            &blocks,
            new_root,
            BIG - 1,
            &Expect::Shape(child_count),
            &case,
        );

        if matches!(kind, Kind::VarintScalar) {
            // A full chunk of 16 int64 values (tag + 8 bytes each), one dropped.
            let mut blocks = fresh();
            let block = blocks.map[&levels.leaves()[leaf]].to_vec();
            assert_eq!(block.len(), 4 + 1 + COLLECTION_CHUNK_SIZE * 9);
            let mut short = block[..block.len() - 9].to_vec();
            short[4] = (COLLECTION_CHUNK_SIZE - 1) as u8;
            let short_hash = Sha256Alg::new().hash_list_chunk(&short[4..]);
            blocks.put(short_hash, short);
            let new_root = blocks.rekey_from_leaf(leaf, short_hash);
            let case = format!("{kind:?}: chunk one element short");
            let expect = Expect::Shape("list collection chunk has the wrong size");
            refused_on_every_path(&blocks, new_root, i, &expect, &case);
        }
    }
}
