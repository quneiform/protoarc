//! core/E5.1.2, E5.A14 (c): the strict C11 program in `c/collections.c` reads, hashes and
//! pushes into list collections under ABI 2, over a fixture built here.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, RwLock};

use protoarc_c_abi_test::protoarc_collections_run;
use protoarc_tree::{
    BlockStore, ChunkTreeConfig, FieldDiff, FieldEdit, FieldPath, FieldValue, HasherAlg, NodeKind,
    NodeRef, ProtoArc, ProtoNode, RedactionMode, Scalar, Sha256Alg, StoreError, TreeHash,
};

#[derive(Default)]
struct Blocks(RwLock<HashMap<TreeHash, Arc<[u8]>>>);

impl BlockStore for Blocks {
    fn get(&self, hash: &TreeHash) -> Result<Option<Arc<[u8]>>, StoreError> {
        Ok(self.0.read().unwrap().get(hash).cloned())
    }

    fn put(&self, hash: TreeHash, bytes: Arc<[u8]>) -> Result<(), StoreError> {
        self.0.write().unwrap().insert(hash, bytes);
        Ok(())
    }
}

/// Must match `protoarc_desc_encode(SHA256, 8, 64, 4, 16, 16)` in the C program.
fn config() -> ChunkTreeConfig {
    ChunkTreeConfig {
        inline_bytes_threshold: 8,
        chunk_size: 64,
        arity: 4,
    }
}

fn i32s(n: i32) -> FieldValue {
    FieldValue::repeated(
        (0..n)
            .map(|i| FieldValue::Scalar(Scalar::Int32(i)))
            .collect(),
    )
}

fn item(i: i32) -> ProtoNode {
    let mut f = BTreeMap::new();
    f.insert(1, FieldValue::Scalar(Scalar::Int32(i)));
    f.insert(2, FieldValue::string(format!("name-{i}")));
    ProtoNode::with_chunk_config(
        NodeKind::Message,
        RedactionMode::None,
        f,
        Vec::new(),
        config(),
    )
    .unwrap()
}

fn fixture() -> ProtoArc {
    let mut f = BTreeMap::new();
    f.insert(1, i32s(16));
    f.insert(2, i32s(17));
    f.insert(
        3,
        FieldValue::repeated(
            (0..40)
                .map(|i| FieldValue::Message(NodeRef::hot(item(i))))
                .collect(),
        ),
    );
    f.insert(
        4,
        FieldValue::repeated(
            (0..20u8)
                .map(|i| FieldValue::bytes(vec![i; i as usize + 1]))
                .collect(),
        ),
    );
    f.insert(
        5,
        FieldValue::repeated(
            (0..300u64)
                .map(|i| FieldValue::Scalar(Scalar::Uint64(i * 1000)))
                .collect(),
        ),
    );
    ProtoArc::from_node(Arc::new(
        ProtoNode::with_chunk_config(
            NodeKind::Message,
            RedactionMode::None,
            f,
            Vec::new(),
            config(),
        )
        .unwrap(),
    ))
}

/// The diff the C program's two pushes must produce: each push sets the whole list.
fn expected_diff() -> FieldDiff {
    FieldDiff::new(vec![
        FieldEdit::set(FieldPath::fields(&[1]), i32s(17)),
        FieldEdit::set(FieldPath::fields(&[2]), i32s(18)),
    ])
}

fn list_root(tree: &ProtoArc, field: u32) -> TreeHash {
    tree.root()
        .list_levels(&Sha256Alg::new(), field)
        .unwrap()
        .expect("a list collection")
        .root()
}

#[test]
fn c11_reads_hashes_and_pushes_into_list_collections() {
    let tree = fixture();
    let blocks = Blocks::default();
    let root = tree.dehydrate(&blocks).unwrap();
    let forked = tree.fork(&expected_diff()).unwrap();

    let message_7 = item(7).tree_hash();
    // f4[19] is 20 bytes: above the inline threshold of 8, one chunk of at most 64.
    let sha = Sha256Alg::new();
    let bytes_19 = sha.hash_chunk_root(false, 20, sha.hash_chunk_leaf(false, &[19u8; 20]));
    let mut hashes = Vec::new();
    for h in [
        list_root(&tree, 2),
        message_7,
        bytes_19,
        list_root(&tree, 3),
        list_root(&forked, 1),
        list_root(&forked, 2),
    ] {
        hashes.extend_from_slice(h.as_bytes());
    }

    let mut wire = Vec::new();
    for (hash, bytes) in blocks.0.read().unwrap().iter() {
        wire.extend_from_slice(hash.as_bytes());
        wire.extend_from_slice(&(bytes.len() as u64).to_le_bytes());
        wire.extend_from_slice(bytes);
    }
    let expected = expected_diff().encode().unwrap();

    let mut new_root = [0u8; 32];
    let mut report = vec![0u8; 512];
    // SAFETY: every pointer is valid for the stated length for the whole call.
    let rc = unsafe {
        protoarc_collections_run(
            wire.as_ptr(),
            wire.len(),
            root.as_bytes().as_ptr(),
            hashes.as_ptr(),
            hashes.len(),
            expected.as_ptr(),
            expected.len(),
            new_root.as_mut_ptr(),
            report.as_mut_ptr().cast(),
            report.len(),
        )
    };
    let end = report.iter().position(|&b| b == 0).unwrap_or(report.len());
    let report = String::from_utf8_lossy(&report[..end]).into_owned();
    assert_eq!(rc, 0, "collections.c failed at line {rc}: {report}");
    assert!(report.starts_with("ok:"), "{report}");

    // The root the C program forked to is the root of the same pushes made in Rust.
    assert_eq!(forked.tree_hash(), TreeHash::sha256(new_root));
}
