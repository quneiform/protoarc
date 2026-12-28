// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! A wildcard or range subscript is refused by name at every point
//! that resolves exactly one target. Each test goes through a public entry point (or the
//! `ProtoTree` trait), never through the crate-private walkers behind them.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};

use protoarc_tree::{
    ArcError, BlockStore, ChunkReader, ColdView, DecodeOptions, DiffCodecError, EditOp, FieldDiff,
    FieldEdit, FieldPath, FieldValue, IndexRange, MapKey, MemStore, NodeKind, NodeRef, PathStep,
    ProtoArc, ProtoDraft, ProtoNode, ProtoTree, RedactionMode, Sha256Alg, StoreBackedTree,
    StoreError, SubscriptKind, TreeDesc, TreeHash, ViewError, provisional_chunk_config,
};

const LIST: u32 = 1;
const MAP: u32 = 2;
const CHILD: u32 = 3;
const CHILD_LIST: u32 = 1;

fn last_ten() -> IndexRange {
    IndexRange {
        start: Some(-10),
        end: None,
        inclusive: false,
    }
}

/// A tree with a list, a map and a child message holding a list.
fn fixture() -> ProtoArc {
    let cfg = provisional_chunk_config();
    let mut child = BTreeMap::new();
    child.insert(
        CHILD_LIST,
        FieldValue::repeated(vec![FieldValue::string("c0"), FieldValue::string("c1")]),
    );
    let child = ProtoNode::with_chunk_config(
        NodeKind::Message,
        RedactionMode::None,
        child,
        Vec::new(),
        cfg,
    )
    .unwrap();

    let mut map = BTreeMap::new();
    map.insert(MapKey::String("k".into()), FieldValue::string("v"));

    let mut fields = BTreeMap::new();
    fields.insert(
        LIST,
        FieldValue::repeated(
            (0..25)
                .map(|i| FieldValue::string(format!("e{i}")))
                .collect(),
        ),
    );
    fields.insert(MAP, FieldValue::map(map));
    fields.insert(CHILD, FieldValue::Message(NodeRef::hot(child)));
    let root = ProtoNode::with_chunk_config(
        NodeKind::Message,
        RedactionMode::None,
        fields,
        Vec::new(),
        cfg,
    )
    .unwrap();
    ProtoArc::from_node(Arc::new(root))
}

/// The paths every point is checked with: a wildcard and a range on the list, a wildcard on
/// the map, and each kind one level down (through a plain field step).
fn inexact_paths() -> Vec<(FieldPath, u32, SubscriptKind)> {
    vec![
        (
            FieldPath::new(vec![PathStep::wildcard(LIST)]),
            LIST,
            SubscriptKind::Wildcard,
        ),
        (
            FieldPath::new(vec![PathStep::range(LIST, last_ten())]),
            LIST,
            SubscriptKind::Range,
        ),
        (
            FieldPath::new(vec![PathStep::wildcard(MAP)]),
            MAP,
            SubscriptKind::Wildcard,
        ),
        (
            FieldPath::new(vec![PathStep::field(CHILD), PathStep::wildcard(CHILD_LIST)]),
            CHILD_LIST,
            SubscriptKind::Wildcard,
        ),
        (
            FieldPath::new(vec![
                PathStep::field(CHILD),
                PathStep::range(CHILD_LIST, last_ten()),
            ]),
            CHILD_LIST,
            SubscriptKind::Range,
        ),
    ]
}

fn refused(field_number: u32, kind: SubscriptKind) -> ArcError {
    ArcError::InexactSubscript { field_number, kind }
}

#[test]
fn diff_codec_encode_refuses() {
    for (path, field, kind) in inexact_paths() {
        let diff = FieldDiff::new(vec![FieldEdit::set(path.clone(), FieldValue::string("x"))]);
        assert_eq!(
            diff.encode(),
            Err(DiffCodecError::InexactSubscript {
                field_number: field,
                kind
            }),
            "{path:?}"
        );
        let diff = FieldDiff::new(vec![FieldEdit::remove(path.clone())]);
        assert_eq!(
            diff.encode(),
            Err(DiffCodecError::InexactSubscript {
                field_number: field,
                kind
            }),
            "{path:?}"
        );
    }
}

#[test]
fn diff_codec_decode_refuses_the_reserved_tags() {
    // A valid one-edit diff removing field 1[0], with the subscript tag swapped for the
    // reserved wildcard (3) and range (4) tags.
    let good = FieldDiff::new(vec![FieldEdit::remove(FieldPath::new(vec![
        PathStep::index(LIST, 0),
    ]))])
    .encode()
    .unwrap();
    // magic(4) | version(1) | edit count(1) | step count(1) | field number(1) | subscript tag
    let tag_at = 4 + 1 + 1 + 1 + 1;
    assert_eq!(good[tag_at], 1, "fixture: index subscript tag");
    for (tag, kind) in [(3u8, SubscriptKind::Wildcard), (4u8, SubscriptKind::Range)] {
        let mut bytes = good.clone();
        bytes[tag_at] = tag;
        assert_eq!(
            FieldDiff::decode(&bytes, provisional_chunk_config(), RedactionMode::None),
            Err(DiffCodecError::InexactSubscript {
                field_number: LIST,
                kind
            }),
            "tag {tag}"
        );
    }
}

#[test]
fn proto_draft_set_refuses() {
    let arc = fixture();
    for (path, field, kind) in inexact_paths() {
        let mut draft = ProtoDraft::new(arc.root());
        let err = draft
            .set(path.clone(), FieldValue::string("x"))
            .unwrap_err();
        assert_eq!(err, refused(field, kind), "{path:?}");
        assert!(draft.is_empty());
    }
}

#[test]
fn proto_draft_remove_refuses() {
    let arc = fixture();
    for (path, field, kind) in inexact_paths() {
        let mut draft = ProtoDraft::new(arc.root());
        let err = draft.remove(path.clone()).unwrap_err();
        assert_eq!(err, refused(field, kind), "{path:?}");
        assert!(draft.is_empty());
    }
}

#[test]
fn proto_draft_push_and_get_refuse() {
    let arc = fixture();
    // push takes a path whose last step has no subscript; an inexact step before it is
    // refused by name rather than reported as "not repeated".
    let push_path = FieldPath::new(vec![PathStep::wildcard(CHILD), PathStep::field(CHILD_LIST)]);
    let mut draft = ProtoDraft::new(arc.root());
    assert_eq!(
        draft.push(push_path, FieldValue::string("x")).unwrap_err(),
        refused(CHILD, SubscriptKind::Wildcard)
    );
    for (path, field, kind) in inexact_paths() {
        let mut draft = ProtoDraft::new(arc.root());
        assert_eq!(
            draft
                .push(path.clone(), FieldValue::string("x"))
                .unwrap_err(),
            refused(field, kind),
            "{path:?}"
        );
        assert_eq!(
            draft.get(&path).unwrap_err(),
            refused(field, kind),
            "{path:?}"
        );
    }
}

#[test]
fn prove_path_refuses() {
    let arc = fixture();
    let sha = Sha256Alg::new();
    for (path, field, kind) in inexact_paths() {
        assert_eq!(
            arc.prove(&path).unwrap_err(),
            refused(field, kind),
            "{path:?}"
        );
        assert_eq!(
            arc.prove_with(&path, &sha).unwrap_err(),
            refused(field, kind),
            "{path:?}"
        );
        assert_eq!(
            arc.witness_update(&path, &EditOp::Remove, &sha)
                .unwrap_err(),
            refused(field, kind),
            "{path:?}"
        );
        let diff = FieldDiff::new(vec![FieldEdit::remove(path.clone())]);
        assert_eq!(
            arc.witness_batch(&diff, &sha).unwrap_err(),
            refused(field, kind),
            "{path:?}"
        );
    }
    let to_map = FieldPath::new(vec![PathStep::wildcard(CHILD), PathStep::field(MAP)]);
    assert_eq!(
        arc.prove_map_absence(&to_map, &MapKey::String("absent".into()), &sha)
            .unwrap_err(),
        refused(CHILD, SubscriptKind::Wildcard)
    );
}

#[test]
fn hydrate_node_path_refuses() {
    let store = MemStore::new();
    let root = fixture().dehydrate(&store).unwrap();
    let cold = ProtoArc::from_cold(root, &store, RedactionMode::None).unwrap();
    for (path, field, kind) in inexact_paths() {
        assert_eq!(
            cold.hydrate_path(&path, &store).unwrap_err(),
            refused(field, kind),
            "{path:?}"
        );
        assert_eq!(
            cold.hydrate_path_with(&path, &store, &DecodeOptions::untrusted())
                .unwrap_err(),
            refused(field, kind),
            "{path:?}"
        );
    }
}

/// Blocks written by `dehydrate`, then frozen so `read_chunk` can lend slices of them.
#[derive(Default)]
struct Recorder(Mutex<HashMap<TreeHash, bytes::Bytes>>);

impl BlockStore for Recorder {
    fn get(&self, hash: &TreeHash) -> Result<Option<bytes::Bytes>, StoreError> {
        Ok(self.0.lock().unwrap().get(hash).cloned())
    }

    fn put(&self, hash: TreeHash, bytes: bytes::Bytes) -> Result<(), StoreError> {
        self.0.lock().unwrap().insert(hash, bytes);
        Ok(())
    }
}

struct Frozen(HashMap<TreeHash, bytes::Bytes>);

impl ChunkReader for Frozen {
    fn read_chunk(&self, hash: &TreeHash) -> Option<&[u8]> {
        self.0.get(hash).map(|b| &b[..])
    }
}

#[test]
fn chunk_view_element_access_refuses() {
    let cfg = provisional_chunk_config();
    let recorder = Recorder::default();
    let root = fixture().dehydrate(&recorder).unwrap();
    let reader = Frozen(recorder.0.into_inner().unwrap());
    let mut view =
        ColdView::open(&reader, root, TreeDesc::sha256(RedactionMode::None, cfg)).unwrap();
    for (path, field, kind) in inexact_paths() {
        let expect = ViewError::from(refused(field, kind));
        assert_eq!(view.get(&path).unwrap_err(), expect, "get {path:?}");
        assert_eq!(
            view.get_bytes(&path).unwrap_err(),
            expect,
            "get_bytes {path:?}"
        );
        assert_eq!(
            view.value_len(&path).unwrap_err(),
            expect,
            "value_len {path:?}"
        );
        assert_eq!(
            view.value_hash(&path).unwrap_err(),
            expect,
            "value_hash {path:?}"
        );
    }
}

/// `get` and `fork` through the `ProtoTree` trait refuse alike for every backend in this
/// crate. (`BuffaTree` and `ProstTree` are checked in their own crates' tests.)
fn tree_refuses<T: ProtoTree<Error = ArcError>>(tree: &T, backend: &str) {
    for (path, field, kind) in inexact_paths() {
        assert_eq!(
            tree.get(&path).err(),
            Some(refused(field, kind)),
            "{backend} get {path:?}"
        );
        assert_eq!(
            tree.get_many(std::slice::from_ref(&path)).err(),
            Some(refused(field, kind)),
            "{backend} get_many {path:?}"
        );
        let set = FieldDiff::new(vec![FieldEdit::set(path.clone(), FieldValue::string("x"))]);
        assert_eq!(
            tree.fork(&set).err(),
            Some(refused(field, kind)),
            "{backend} fork set {path:?}"
        );
        let remove = FieldDiff::new(vec![FieldEdit::remove(path.clone())]);
        assert_eq!(
            tree.fork(&remove).err(),
            Some(refused(field, kind)),
            "{backend} fork remove {path:?}"
        );
    }
}

#[test]
fn proto_tree_backends_refuse() {
    let arc = fixture();
    tree_refuses(&arc, "ProtoArc");
    let store = Arc::new(MemStore::new());
    let remote = StoreBackedTree::from_proto_arc(&arc, Arc::clone(&store)).unwrap();
    tree_refuses(&remote, "StoreBackedTree");
}

#[test]
fn refusals_do_not_depend_on_presence() {
    // A path through an absent field still names its wildcard: the refusal is about the path,
    // not the data.
    let arc = ProtoArc::empty(RedactionMode::None);
    let path = FieldPath::new(vec![PathStep::field(9), PathStep::wildcard(4)]);
    assert_eq!(
        arc.get(&path).unwrap_err(),
        refused(4, SubscriptKind::Wildcard)
    );
    let diff = FieldDiff::new(vec![FieldEdit::remove(path)]);
    assert_eq!(
        arc.fork(&diff).unwrap_err(),
        refused(4, SubscriptKind::Wildcard)
    );
}

#[test]
fn exact_paths_still_work() {
    let arc = fixture();
    let idx = FieldPath::new(vec![PathStep::index(LIST, 24)]);
    assert_eq!(arc.get(&idx).unwrap(), Some(&FieldValue::string("e24")));
    let mut draft = ProtoDraft::new(arc.root());
    draft.set(idx.clone(), FieldValue::string("last")).unwrap();
    assert_eq!(draft.get(&idx).unwrap(), Some(FieldValue::string("last")));
}
