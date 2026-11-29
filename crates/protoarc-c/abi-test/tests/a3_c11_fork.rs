//! A3: the strict C11 program in `c/a3_fork.c`, run over a 4 MiB fixture built here.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, RwLock};

use protoarc_c_abi_test::protoarc_a3_run;
use protoarc_tree::{
    BlockStore, Bytes, ChunkTreeConfig, FieldDiff, FieldEdit, FieldPath, FieldValue, NodeKind,
    NodeRef, ProtoArc, ProtoNode, RedactionMode, Scalar, StoreError, TreeHash,
};

const MIB: usize = 1024 * 1024;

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

/// Must match `protoarc_desc_encode(SHA256, 256, 8 MiB, 4)` in the C program.
fn config() -> ChunkTreeConfig {
    ChunkTreeConfig {
        inline_bytes_threshold: 256,
        chunk_size: 8 * MIB,
        arity: 4,
    }
}

fn fixture() -> ProtoArc {
    let cfg = config();
    let payload: Vec<u8> = (0..4 * MIB)
        .map(|i| ((i as u32).wrapping_mul(2_654_435_761) >> 24) as u8)
        .collect();
    let mut meta = BTreeMap::new();
    meta.insert(1, FieldValue::string("fixture"));
    let meta = ProtoNode::with_chunk_config(
        NodeKind::Message,
        RedactionMode::None,
        meta,
        Vec::new(),
        cfg,
    )
    .unwrap();
    let mut fields = BTreeMap::new();
    fields.insert(1, FieldValue::Scalar(Scalar::Uint64(0)));
    fields.insert(2, FieldValue::string("rust"));
    fields.insert(3, FieldValue::repeated(vec![FieldValue::string("start")]));
    fields.insert(4, FieldValue::from_bytes(Bytes::from(payload)));
    fields.insert(5, FieldValue::Message(NodeRef::hot(meta)));
    ProtoArc::from_node(Arc::new(
        ProtoNode::with_chunk_config(
            NodeKind::Message,
            RedactionMode::None,
            fields,
            Vec::new(),
            cfg,
        )
        .unwrap(),
    ))
}

/// The diff the C program's three edits must produce, built independently here.
fn expected_diff() -> FieldDiff {
    FieldDiff::new(vec![
        FieldEdit::set(
            FieldPath::fields(&[1]),
            FieldValue::Scalar(Scalar::Uint64(1)),
        ),
        FieldEdit::set(FieldPath::fields(&[2]), FieldValue::string("python")),
        FieldEdit::set(
            FieldPath::fields(&[3]),
            FieldValue::repeated(vec![FieldValue::string("start"), FieldValue::string("cpp")]),
        ),
    ])
}

#[test]
fn a3_c11_zero_copy_view_draft_and_fork() {
    let tree = fixture();
    let blocks = Blocks::default();
    let root = tree.dehydrate(&blocks).unwrap();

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
        protoarc_a3_run(
            wire.as_ptr(),
            wire.len(),
            root.as_bytes().as_ptr(),
            expected.as_ptr(),
            expected.len(),
            new_root.as_mut_ptr(),
            report.as_mut_ptr().cast(),
            report.len(),
        )
    };
    let end = report.iter().position(|&b| b == 0).unwrap_or(report.len());
    let report = String::from_utf8_lossy(&report[..end]).into_owned();
    assert_eq!(rc, 0, "a3_fork.c failed at line {rc}: {report}");
    assert!(report.starts_with("ok:"), "{report}");

    // The root the C program forked to is the root of the same edits made in Rust.
    let hot = tree.fork(&expected_diff()).unwrap();
    assert_eq!(hot.tree_hash(), TreeHash::sha256(new_root));
}
