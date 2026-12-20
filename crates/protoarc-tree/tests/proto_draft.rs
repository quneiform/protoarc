// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! `ProtoDraft` (A4), the canonical `FieldDiff` encoding and the zero-copy `ColdView`.

use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};

use protoarc_tree::{
    AlgorithmId, ArcError, BlockStore, Bytes, ChunkReader, ChunkTreeConfig, ColdView,
    DecodeOptions, EditOp, FieldDiff, FieldEdit, FieldPath, FieldValue, MapKey, MemStore, NodeKind,
    NodeRef, PathStep, ProtoArc, ProtoDraft, ProtoNode, RedactionMode, Scalar, Sha256Alg,
    StoreError, TreeDesc, TreeHash, ViewBytes, ViewError, hash_bytes_leaf,
    provisional_chunk_config,
};

const MIB: usize = 1024 * 1024;

const HOPS: u32 = 1;
const NEXT_ACTOR: u32 = 2;
const LOG: u32 = 3;
const PAYLOAD: u32 = 4;
const META: u32 = 5;
const SCRATCH: u32 = 6;
const LABELS: u32 = 7;

const META_NOTE: u32 = 1;
const META_BLOB: u32 = 2;

fn blob(len: usize, seed: u32) -> Bytes {
    let v: Vec<u8> = (0..len)
        .map(|i| ((i as u32).wrapping_mul(2_654_435_761).wrapping_add(seed) >> 24) as u8)
        .collect();
    Bytes::from(v)
}

fn u64v(v: u64) -> FieldValue {
    FieldValue::Scalar(Scalar::Uint64(v))
}

/// A relay-shaped fixture: a 4 MiB payload, a nested message holding a 64 KiB blob, a log,
/// a scratch field and a map.
fn fixture(cfg: ChunkTreeConfig) -> ProtoArc {
    let mut meta = BTreeMap::new();
    meta.insert(META_NOTE, FieldValue::string("fixture"));
    meta.insert(META_BLOB, FieldValue::from_bytes(blob(64 * 1024, 7)));
    let meta = ProtoNode::with_chunk_config(
        NodeKind::Message,
        RedactionMode::None,
        meta,
        Vec::new(),
        cfg,
    )
    .unwrap();

    let mut labels = BTreeMap::new();
    labels.insert(MapKey::String("lang".into()), FieldValue::string("rust"));

    let mut fields = BTreeMap::new();
    fields.insert(HOPS, u64v(0));
    fields.insert(NEXT_ACTOR, FieldValue::string("rust"));
    fields.insert(LOG, FieldValue::repeated(vec![FieldValue::string("start")]));
    fields.insert(PAYLOAD, FieldValue::from_bytes(blob(4 * MIB, 1)));
    fields.insert(META, FieldValue::Message(NodeRef::hot(meta)));
    fields.insert(SCRATCH, FieldValue::string("tmp"));
    fields.insert(LABELS, FieldValue::map(labels));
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

fn bytes_at(arc: &ProtoArc, path: &[u32]) -> Bytes {
    match arc.get(&FieldPath::fields(path)).unwrap() {
        Some(FieldValue::Bytes(b)) => b.clone(),
        other => panic!("expected bytes at {path:?}, got {other:?}"),
    }
}

/// A `MemStore` that counts every block written, by kind.
#[derive(Default)]
struct CountingStore {
    inner: MemStore,
    chunk_puts: AtomicUsize,
    node_puts: AtomicUsize,
    gets: AtomicUsize,
}

impl BlockStore for CountingStore {
    fn get(&self, hash: &TreeHash) -> Result<Option<Arc<[u8]>>, StoreError> {
        self.gets.fetch_add(1, Ordering::SeqCst);
        self.inner.get(hash)
    }

    fn put(&self, hash: TreeHash, bytes: Arc<[u8]>) -> Result<(), StoreError> {
        match &bytes[..4] {
            b"PA3L" | b"PA3I" | b"PA3R" => self.chunk_puts.fetch_add(1, Ordering::SeqCst),
            _ => self.node_puts.fetch_add(1, Ordering::SeqCst),
        };
        self.inner.put(hash, bytes)
    }

    fn contains(&self, hash: &TreeHash) -> Result<bool, StoreError> {
        self.inner.contains(hash)
    }
}

/// The chunk-tree root hash the stored tree at `root` names for its payload, read from the
/// root node block without touching the payload chunks.
fn payload_chunk_root(store: &CountingStore, root: TreeHash, cfg: ChunkTreeConfig) -> TreeHash {
    let arc = ProtoArc::from_cold_with_config(
        root,
        &store.inner,
        &DecodeOptions::untrusted(),
        cfg,
        RedactionMode::None,
    )
    .unwrap();
    match arc.get(&FieldPath::fields(&[PAYLOAD])).unwrap() {
        Some(FieldValue::ColdBytes(c)) => c.get(AlgorithmId::SHA256).unwrap(),
        other => panic!("payload should be stored as chunks, got {other:?}"),
    }
}

#[test]
fn proto_draft_zero_copy_fork() {
    let cfg = provisional_chunk_config();
    let base = fixture(cfg);
    let payload_before = bytes_at(&base, &[PAYLOAD]);
    let meta_before = match base.get(&FieldPath::fields(&[META])).unwrap() {
        Some(FieldValue::Message(r)) => r.clone(),
        other => panic!("meta: {other:?}"),
    };

    let mut draft = ProtoDraft::new(base.root());
    draft.set_field(HOPS, u64v(1)).unwrap();
    draft.push_field(LOG, FieldValue::string("rust")).unwrap();
    draft
        .set_field(NEXT_ACTOR, FieldValue::string("cpp"))
        .unwrap();
    draft.remove_field(SCRATCH).unwrap();
    draft
        .set(
            FieldPath::new(vec![PathStep::key(LABELS, MapKey::String("hop".into()))]),
            FieldValue::string("1"),
        )
        .unwrap();
    let diff = draft.finish();

    // Minimal and canonical: one edit per touched field, ordered by field number.
    let expected = FieldDiff::new(vec![
        FieldEdit::set(FieldPath::fields(&[HOPS]), u64v(1)),
        FieldEdit::set(FieldPath::fields(&[NEXT_ACTOR]), FieldValue::string("cpp")),
        FieldEdit::set(
            FieldPath::fields(&[LOG]),
            FieldValue::repeated(vec![
                FieldValue::string("start"),
                FieldValue::string("rust"),
            ]),
        ),
        FieldEdit::remove(FieldPath::fields(&[SCRATCH])),
        FieldEdit::set(
            FieldPath::new(vec![PathStep::key(LABELS, MapKey::String("hop".into()))]),
            FieldValue::string("1"),
        ),
    ]);
    assert_eq!(diff, expected);

    // The diff carries no payload bytes at all.
    let encoded = diff.encode().unwrap();
    assert!(encoded.len() < 128, "diff is {} bytes", encoded.len());

    let forked = base.fork(&diff).unwrap();

    // Untouched 4 MiB payload: same pointer, same length.
    let payload_after = bytes_at(&forked, &[PAYLOAD]);
    assert_eq!(payload_after.as_ptr(), payload_before.as_ptr());
    assert_eq!(payload_after.len(), 4 * MIB);

    // Untouched nested message: the same node, by pointer.
    let meta_after = match forked.get(&FieldPath::fields(&[META])).unwrap() {
        Some(FieldValue::Message(r)) => r.clone(),
        other => panic!("meta: {other:?}"),
    };
    assert!(meta_after.ptr_eq(&meta_before));
    assert_eq!(
        bytes_at(&forked, &[META, META_BLOB]).as_ptr(),
        bytes_at(&base, &[META, META_BLOB]).as_ptr()
    );

    // Edited fields read back.
    assert_eq!(
        forked.get(&FieldPath::fields(&[HOPS])).unwrap(),
        Some(&u64v(1))
    );
    assert_eq!(forked.get(&FieldPath::fields(&[SCRATCH])).unwrap(), None);

    // The base is unchanged.
    assert_eq!(
        base.get(&FieldPath::fields(&[HOPS])).unwrap(),
        Some(&u64v(0))
    );

    // Persisting the fork next to the base writes no chunk block: every chunk is reused.
    let store = CountingStore::default();
    let base_root = base.dehydrate(&store).unwrap();
    let chunk_puts_for_base = store.chunk_puts.load(Ordering::SeqCst);
    assert!(chunk_puts_for_base > 1024, "4 MiB in 4 KiB chunks");
    let node_puts_for_base = store.node_puts.load(Ordering::SeqCst);
    let forked_root = forked.dehydrate(&store).unwrap();
    assert_ne!(forked_root, base_root);
    assert_eq!(store.chunk_puts.load(Ordering::SeqCst), chunk_puts_for_base);
    assert_eq!(
        store.node_puts.load(Ordering::SeqCst),
        node_puts_for_base + 1
    );

    // The stored fork names the payload by the same chunk-tree root as the stored base, and
    // that root is the one computed from freshly generated payload bytes.
    let base_payload = payload_chunk_root(&store, base_root, cfg);
    assert_eq!(payload_chunk_root(&store, forked_root, cfg), base_payload);
    assert_eq!(base_payload, hash_bytes_leaf(&blob(4 * MIB, 1)));

    // The same edits applied from decoded diff bytes give the same tree.
    let decoded = FieldDiff::decode(&encoded, cfg, RedactionMode::None).unwrap();
    assert_eq!(base.fork(&decoded).unwrap().tree_hash(), forked.tree_hash());
}

#[test]
fn draft_drops_no_op_and_superseded_edits() {
    let base = fixture(provisional_chunk_config());
    let mut draft = base.draft();
    // Same value as the base: not recorded.
    draft.set_field(HOPS, u64v(0)).unwrap();
    draft
        .set_field(NEXT_ACTOR, FieldValue::string("rust"))
        .unwrap();
    // Absent field removed: not recorded.
    draft.remove_field(99).unwrap();
    assert!(draft.is_empty());

    // Later set at a path drops earlier edits at and below it.
    draft.set_field(HOPS, u64v(5)).unwrap();
    draft.set_field(HOPS, u64v(6)).unwrap();
    draft
        .set(
            FieldPath::fields(&[META, META_NOTE]),
            FieldValue::string("a"),
        )
        .unwrap();
    draft.remove_field(META).unwrap();
    assert_eq!(
        draft.diff(),
        FieldDiff::new(vec![
            FieldEdit::set(FieldPath::fields(&[HOPS]), u64v(6)),
            FieldEdit::remove(FieldPath::fields(&[META])),
        ])
    );

    // Returning a value to its base value drops the edit.
    draft.set_field(HOPS, u64v(0)).unwrap();
    assert_eq!(
        draft.finish(),
        FieldDiff::new(vec![FieldEdit::remove(FieldPath::fields(&[META]))])
    );
}

#[test]
fn draft_folds_edits_under_an_earlier_whole_field_edit() {
    let base = fixture(provisional_chunk_config());
    let mut draft = base.draft();
    draft.push_field(LOG, FieldValue::string("a")).unwrap();
    draft.push_field(LOG, FieldValue::string("b")).unwrap();
    // Two pushes coalesce into one set of the whole list.
    assert_eq!(draft.diff().edits().len(), 1);

    // Index edits below that set fold into it: still one edit, holding the current list.
    let first = FieldPath::new(vec![PathStep::index(LOG, 0)]);
    draft.remove(first.clone()).unwrap();
    draft.remove(first).unwrap();
    let only_b = FieldValue::repeated(vec![FieldValue::string("b")]);
    let diff = draft.finish();
    assert_eq!(
        diff,
        FieldDiff::new(vec![FieldEdit::set(
            FieldPath::fields(&[LOG]),
            only_b.clone()
        )])
    );
    let forked = base.fork(&diff).unwrap();
    assert_eq!(
        forked.get(&FieldPath::fields(&[LOG])).unwrap(),
        Some(&only_b)
    );

    // A fold that brings the field back to its base value drops the edit.
    let mut draft = base.draft();
    draft.push_field(LOG, FieldValue::string("a")).unwrap();
    draft
        .remove(FieldPath::new(vec![PathStep::index(LOG, 1)]))
        .unwrap();
    assert!(draft.is_empty());

    // A nested set under an earlier removal folds into a set of the parent.
    let mut draft = base.draft();
    draft.remove_field(META).unwrap();
    draft
        .set(
            FieldPath::fields(&[META, META_NOTE]),
            FieldValue::string("n"),
        )
        .unwrap();
    let diff = draft.finish();
    assert_eq!(diff.edits().len(), 1);
    assert_eq!(diff.edits()[0].path, FieldPath::fields(&[META]));
    let mut expected = base.draft();
    expected.remove_field(META).unwrap();
    let removed = base.fork(&expected.finish()).unwrap();
    let rebuilt = removed
        .fork(&FieldDiff::new(vec![FieldEdit::set(
            FieldPath::fields(&[META, META_NOTE]),
            FieldValue::string("n"),
        )]))
        .unwrap();
    assert_eq!(base.fork(&diff).unwrap().tree_hash(), rebuilt.tree_hash());
}

#[test]
fn draft_keeps_index_edits_in_order() {
    let base = fixture(provisional_chunk_config());
    let mut draft = base.draft();
    let first = FieldPath::new(vec![PathStep::index(LOG, 0)]);
    draft.set(first.clone(), FieldValue::string("x")).unwrap();
    draft.remove(first.clone()).unwrap();
    let diff = draft.finish();
    assert_eq!(
        diff,
        FieldDiff::new(vec![
            FieldEdit::set(first.clone(), FieldValue::string("x")),
            FieldEdit::remove(first),
        ])
    );
    let forked = base.fork(&diff).unwrap();
    assert_eq!(forked.get(&FieldPath::fields(&[LOG])).unwrap(), None);
}

#[test]
fn draft_field_edit_drops_earlier_subscripted_edits() {
    let base = fixture(provisional_chunk_config());
    let labels = base
        .get(&FieldPath::fields(&[LABELS]))
        .unwrap()
        .cloned()
        .unwrap();

    // A map entry set, then the whole map set back to the base: no net change, no edit.
    let mut draft = base.draft();
    draft
        .set(
            FieldPath::new(vec![PathStep::key(LABELS, MapKey::String("hop".into()))]),
            FieldValue::string("1"),
        )
        .unwrap();
    draft.set_field(LABELS, labels).unwrap();
    assert!(draft.is_empty(), "{:?}", draft.diff());

    // A list element set, then the whole list removed: only the removal.
    let mut draft = base.draft();
    draft
        .set(
            FieldPath::new(vec![PathStep::index(LOG, 0)]),
            FieldValue::string("x"),
        )
        .unwrap();
    draft.remove_field(LOG).unwrap();
    assert_eq!(
        draft.finish(),
        FieldDiff::new(vec![FieldEdit::remove(FieldPath::fields(&[LOG]))])
    );
}

#[test]
fn draft_bytes_do_not_depend_on_the_order_of_independent_edits() {
    let base = fixture(provisional_chunk_config());
    let note = FieldPath::fields(&[META, META_NOTE]);
    let blob_path = FieldPath::fields(&[META, META_BLOB]);
    let key = |k: &str| FieldPath::new(vec![PathStep::key(LABELS, MapKey::String(k.into()))]);

    let mut a = base.draft();
    a.set(note.clone(), FieldValue::string("n")).unwrap();
    a.set(key("b"), FieldValue::string("2")).unwrap();
    a.set(blob_path.clone(), FieldValue::string("small"))
        .unwrap();
    a.set_field(HOPS, u64v(3)).unwrap();
    a.set(key("a"), FieldValue::string("1")).unwrap();

    let mut b = base.draft();
    b.set(key("a"), FieldValue::string("1")).unwrap();
    b.set_field(HOPS, u64v(3)).unwrap();
    b.set(blob_path, FieldValue::string("small")).unwrap();
    b.set(key("b"), FieldValue::string("2")).unwrap();
    b.set(note, FieldValue::string("n")).unwrap();

    let (a, b) = (a.finish(), b.finish());
    assert_eq!(a.edits().len(), 5);
    assert_eq!(a.encode().unwrap(), b.encode().unwrap());
    let paths: Vec<_> = a.edits().iter().map(|e| e.path.clone()).collect();
    let mut sorted = paths.clone();
    sorted.sort();
    assert_eq!(paths, sorted);
    assert_eq!(
        base.fork(&a).unwrap().tree_hash(),
        base.fork(&b).unwrap().tree_hash()
    );
}

#[test]
fn draft_refuses_bad_edits_when_made() {
    let base = fixture(provisional_chunk_config());
    let mut draft = base.draft();
    assert_eq!(
        draft
            .set(FieldPath::new(vec![PathStep::index(LOG, 9)]), u64v(1))
            .unwrap_err(),
        ArcError::IndexOutOfBounds { index: 9, len: 1 }
    );
    assert_eq!(
        draft.push_field(HOPS, u64v(1)).unwrap_err(),
        ArcError::NotRepeated { field_number: HOPS }
    );
    assert_eq!(
        draft
            .set(FieldPath::fields(&[PAYLOAD, 1]), u64v(1))
            .unwrap_err(),
        ArcError::NotAMessage {
            field_number: PAYLOAD
        }
    );
    assert!(draft.is_empty());
}

/// A `ChunkReader` over an in-memory block map, counting reads.
#[derive(Default)]
struct MapReader {
    blocks: RwLock<HashMap<TreeHash, Arc<[u8]>>>,
    reads: AtomicUsize,
}

impl BlockStore for MapReader {
    fn get(&self, hash: &TreeHash) -> Result<Option<Arc<[u8]>>, StoreError> {
        Ok(self.blocks.read().unwrap().get(hash).cloned())
    }

    fn put(&self, hash: TreeHash, bytes: Arc<[u8]>) -> Result<(), StoreError> {
        self.blocks.write().unwrap().insert(hash, bytes);
        Ok(())
    }
}

impl ChunkReader for MapReader {
    fn read_chunk(&self, hash: &TreeHash) -> Option<&[u8]> {
        self.reads.fetch_add(1, Ordering::SeqCst);
        let guard = self.blocks.read().unwrap();
        let block = guard.get(hash)?;
        // SAFETY: no test replaces a block while a slice borrowed from it is alive, and
        // `Arc<[u8]>` data does not move, so the slice lives as long as `self`.
        Some(unsafe { std::slice::from_raw_parts(block.as_ptr(), block.len()) })
    }
}

impl MapReader {
    fn block_ptr(&self, hash: &TreeHash) -> *const u8 {
        self.blocks.read().unwrap()[hash].as_ptr()
    }
}

fn single_chunk_config() -> ChunkTreeConfig {
    ChunkTreeConfig {
        inline_bytes_threshold: 256,
        chunk_size: 8 * MIB,
        arity: 4,
    }
}

#[test]
fn cold_view_borrows_large_values_without_copying() {
    let cfg = single_chunk_config();
    let reader = MapReader::default();
    let root = fixture(cfg).dehydrate(&reader).unwrap();

    let mut view =
        ColdView::open(&reader, root, TreeDesc::sha256(RedactionMode::None, cfg)).unwrap();
    let payload_hash = view
        .value_hash(&FieldPath::fields(&[PAYLOAD]))
        .unwrap()
        .unwrap();
    let Some(ViewBytes::Borrowed(payload)) =
        view.get_bytes(&FieldPath::fields(&[PAYLOAD])).unwrap()
    else {
        panic!("payload should be borrowed");
    };
    assert_eq!(payload.len(), 4 * MIB);
    assert_eq!(&payload[..64], &blob(4 * MIB, 1)[..64]);

    // The slice points into the stored leaf block, past its header.
    let root_block = reader.get(&payload_hash).unwrap().unwrap();
    let leaf_hash = TreeHash::sha256(root_block[root_block.len() - 32..].try_into().unwrap());
    let leaf_ptr = reader.block_ptr(&leaf_hash);
    let leaf_len = reader.get(&leaf_hash).unwrap().unwrap().len();
    assert_eq!(payload.as_ptr(), unsafe {
        leaf_ptr.add(leaf_len - 4 * MIB)
    });

    // Nested cold message: decoded on the way, its blob borrowed too.
    let note = view
        .get_bytes(&FieldPath::fields(&[META, META_NOTE]))
        .unwrap()
        .unwrap();
    assert_eq!(note.as_slice(), b"fixture");
    let meta_blob = view
        .get_bytes(&FieldPath::fields(&[META, META_BLOB]))
        .unwrap()
        .unwrap();
    assert!(matches!(meta_blob, ViewBytes::Borrowed(_)));
    assert_eq!(meta_blob.as_slice(), &blob(64 * 1024, 7)[..]);

    // A second read returns the same pointer.
    let again = view
        .get_bytes(&FieldPath::fields(&[PAYLOAD]))
        .unwrap()
        .unwrap();
    assert_eq!(again.as_slice().as_ptr(), payload.as_ptr());
}

#[test]
fn cold_view_refuses_values_spanning_leaves() {
    let cfg = provisional_chunk_config();
    let reader = MapReader::default();
    let root = fixture(cfg).dehydrate(&reader).unwrap();
    let mut view =
        ColdView::open(&reader, root, TreeDesc::sha256(RedactionMode::None, cfg)).unwrap();
    assert!(matches!(
        view.get_bytes(&FieldPath::fields(&[PAYLOAD])),
        Err(ViewError::NotContiguous(_))
    ));
}

#[test]
fn cold_view_detects_a_corrupt_leaf() {
    let cfg = single_chunk_config();
    let reader = MapReader::default();
    let root = fixture(cfg).dehydrate(&reader).unwrap();
    let mut view =
        ColdView::open(&reader, root, TreeDesc::sha256(RedactionMode::None, cfg)).unwrap();
    let payload_hash = view
        .value_hash(&FieldPath::fields(&[PAYLOAD]))
        .unwrap()
        .unwrap();
    let root_block = reader.get(&payload_hash).unwrap().unwrap();
    let leaf_hash = TreeHash::sha256(root_block[root_block.len() - 32..].try_into().unwrap());
    let mut tampered = reader.get(&leaf_hash).unwrap().unwrap().to_vec();
    let last = tampered.len() - 1;
    tampered[last] ^= 1;
    reader
        .blocks
        .write()
        .unwrap()
        .insert(leaf_hash, Arc::from(tampered));
    assert!(matches!(
        view.get_bytes(&FieldPath::fields(&[PAYLOAD])),
        Err(ViewError::Corrupt { .. })
    ));
}

#[test]
fn cold_view_verifies_again_when_the_reader_lends_another_slice() {
    let cfg = single_chunk_config();
    let reader = MapReader::default();
    let root = fixture(cfg).dehydrate(&reader).unwrap();
    let mut view =
        ColdView::open(&reader, root, TreeDesc::sha256(RedactionMode::None, cfg)).unwrap();
    let path = FieldPath::fields(&[PAYLOAD]);
    let payload_hash = view.value_hash(&path).unwrap().unwrap();
    let first = view.get_bytes(&path).unwrap().unwrap().as_slice().as_ptr();

    let root_block = reader.get(&payload_hash).unwrap().unwrap();
    let leaf_hash = TreeHash::sha256(root_block[root_block.len() - 32..].try_into().unwrap());
    // Held so the slices lent from it stay valid after the reader's map entry is replaced.
    let original = reader.get(&leaf_hash).unwrap().unwrap();

    // An identical copy at another address: verified again, then lent from the copy.
    let copy: Arc<[u8]> = Arc::from(original.to_vec());
    reader
        .blocks
        .write()
        .unwrap()
        .insert(leaf_hash, Arc::clone(&copy));
    let second = view.get_bytes(&path).unwrap().unwrap();
    assert_ne!(second.as_slice().as_ptr(), first);
    assert_eq!(second.as_slice().as_ptr(), unsafe {
        copy.as_ptr().add(copy.len() - 4 * MIB)
    });

    // A changed copy at another address is refused, never lent on the strength of the
    // earlier verification.
    let mut tampered = original.to_vec();
    let last = tampered.len() - 1;
    tampered[last] ^= 1;
    reader
        .blocks
        .write()
        .unwrap()
        .insert(leaf_hash, Arc::from(tampered));
    assert!(matches!(
        view.get_bytes(&path),
        Err(ViewError::Corrupt { .. })
    ));
    drop((original, copy));
}

#[test]
fn tree_desc_round_trips_and_refuses_bad_bytes() {
    let desc = TreeDesc::sha256(RedactionMode::None, single_chunk_config());
    let bytes = desc.encode();
    assert_eq!(TreeDesc::decode(&bytes).unwrap(), desc);
    let mut trailing = bytes.clone();
    trailing.push(0);
    assert!(TreeDesc::decode(&trailing).is_err());
    let zero_arity = TreeDesc::sha256(
        RedactionMode::None,
        ChunkTreeConfig {
            inline_bytes_threshold: 1,
            chunk_size: 1,
            arity: 1,
        },
    )
    .encode();
    assert!(TreeDesc::decode(&zero_arity).is_err());
}

#[test]
fn draft_and_fork_descend_through_cold_messages_without_reading_chunks() {
    let cfg = single_chunk_config();
    let reader = MapReader::default();
    let root = fixture(cfg).dehydrate(&reader).unwrap();
    let view = ColdView::open(&reader, root, TreeDesc::sha256(RedactionMode::None, cfg)).unwrap();
    let store = view.store();
    let sha = Sha256Alg::new();

    // A plain draft cannot reach under the cold META message.
    let mut plain = ProtoDraft::new(view.root().root());
    assert!(matches!(
        plain.set(
            FieldPath::fields(&[META, META_NOTE]),
            FieldValue::string("x")
        ),
        Err(ArcError::ColdNode(_))
    ));

    let mut draft =
        ProtoDraft::with_store(view.root().root(), &store, &sha, DecodeOptions::untrusted());
    draft
        .set(
            FieldPath::fields(&[META, META_NOTE]),
            FieldValue::string("edited"),
        )
        .unwrap();
    draft.set_field(HOPS, u64v(1)).unwrap();
    let diff = draft.finish();
    assert_eq!(diff.edits().len(), 2);
    assert!(matches!(diff.edits()[1].op, EditOp::Set(_)));

    // Fork the cold root against a store: only node blocks are read, never a chunk.
    let cold_root = ProtoArc::from_cold_with_config(
        root,
        &reader,
        &DecodeOptions::untrusted(),
        cfg,
        RedactionMode::None,
    )
    .unwrap();
    let counting = CountingStore::default();
    for (h, b) in reader.blocks.read().unwrap().iter() {
        counting.inner.put(*h, Arc::clone(b)).unwrap();
    }
    let forked = cold_root
        .fork_with_store(&diff, &sha, &counting, &DecodeOptions::untrusted())
        .unwrap();
    assert_eq!(
        counting.gets.load(Ordering::SeqCst),
        1,
        "only META's node block"
    );
    let new_root = forked.dehydrate(&counting).unwrap();
    assert_eq!(counting.chunk_puts.load(Ordering::SeqCst), 0);
    assert_eq!(
        counting.node_puts.load(Ordering::SeqCst),
        2,
        "root and META"
    );

    // The hot computation agrees with the cold one.
    let hot = fixture(cfg).fork(&diff).unwrap();
    assert_eq!(hot.tree_hash(), new_root);
}
