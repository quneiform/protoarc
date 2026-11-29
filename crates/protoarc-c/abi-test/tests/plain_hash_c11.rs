//! core/E5.1.1, E5.A5 (f): the strict C11 program in `c/plain_hash.c` writes a PLAIN_HASH
//! descriptor with `protoarc_desc_encode`, reads a PLAIN_HASH tree built here and builds a
//! new one with `protoarc_fork`, under ABI 2.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, RwLock};

use protoarc_c_abi_test::protoarc_plain_hash_run;
use protoarc_tree::{
    BlockStore, ChunkTreeConfig, FieldDiff, FieldEdit, FieldPath, FieldValue, NodeKind, NodeRef,
    ProtoArc, ProtoNode, RedactionMode, Scalar, Sha256Alg, StoreError, TreeHash,
};

const PH: RedactionMode = RedactionMode::PlainHash;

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

/// Must match `protoarc_desc_encode(SHA256, PLAIN_HASH, 8, 64, 4, 16, 16)` in the C program.
fn config() -> ChunkTreeConfig {
    ChunkTreeConfig {
        inline_bytes_threshold: 8,
        chunk_size: 64,
        arity: 4,
    }
}

fn node(fields: BTreeMap<u32, FieldValue>) -> ProtoNode {
    ProtoNode::with_chunk_config(NodeKind::Message, PH, fields, Vec::new(), config()).unwrap()
}

fn child() -> ProtoNode {
    let mut f = BTreeMap::new();
    f.insert(1, FieldValue::Scalar(Scalar::Int32(4)));
    node(f)
}

fn fixture() -> ProtoArc {
    let mut f = BTreeMap::new();
    f.insert(1, FieldValue::Scalar(Scalar::Uint64(123_456_789)));
    f.insert(2, FieldValue::string("inline string"));
    f.insert(4, FieldValue::Message(NodeRef::hot(child())));
    f.insert(
        6,
        FieldValue::repeated(
            (0..40)
                .map(|i| FieldValue::Scalar(Scalar::Int64(i * 3)))
                .collect(),
        ),
    );
    f.insert(9, FieldValue::Scalar(Scalar::Int64(99)));
    let arc = ProtoArc::from_node(Arc::new(node(f)));
    // Field 9 is hidden: a stub, which keeps the root.
    let hidden = arc
        .stub(&FieldPath::fields(&[9]), &[&Sha256Alg::new()])
        .unwrap();
    assert_eq!(hidden.tree_hash(), arc.tree_hash());
    hidden
}

#[test]
fn c11_reads_and_builds_a_plain_hash_tree() {
    let sha = Sha256Alg::new();
    let tree = fixture();
    let blocks = Blocks::default();
    let root = tree.dehydrate(&blocks).unwrap();
    let forked = tree
        .fork(&FieldDiff::new(vec![
            FieldEdit::set(
                FieldPath::fields(&[1]),
                FieldValue::Scalar(Scalar::Uint64(7)),
            ),
            FieldEdit::set(FieldPath::fields(&[2]), FieldValue::string("edited")),
        ]))
        .unwrap();

    let mut hashes = Vec::new();
    hashes.extend_from_slice(child().hash_for(&sha).unwrap().as_bytes());
    let list_root = tree.root().list_levels(&sha, 6).unwrap().unwrap().root();
    hashes.extend_from_slice(list_root.as_bytes());

    let mut wire = Vec::new();
    for (hash, bytes) in blocks.0.read().unwrap().iter() {
        wire.extend_from_slice(hash.as_bytes());
        wire.extend_from_slice(&(bytes.len() as u64).to_le_bytes());
        wire.extend_from_slice(bytes);
    }

    let mut new_root = [0u8; 32];
    let mut report = vec![0u8; 512];
    // SAFETY: every pointer is valid for the stated length for the whole call.
    let rc = unsafe {
        protoarc_plain_hash_run(
            wire.as_ptr(),
            wire.len(),
            root.as_bytes().as_ptr(),
            hashes.as_ptr(),
            hashes.len(),
            new_root.as_mut_ptr(),
            report.as_mut_ptr().cast(),
            report.len(),
        )
    };
    let end = report.iter().position(|&b| b == 0).unwrap_or(report.len());
    let report = String::from_utf8_lossy(&report[..end]).into_owned();
    assert_eq!(rc, 0, "plain_hash.c failed at line {rc}: {report}");
    assert!(report.starts_with("ok:"), "{report}");

    // The C fork built the PLAIN_HASH root of the same edit made in Rust.
    assert_eq!(forked.mode(), PH);
    assert_eq!(forked.tree_hash(), TreeHash::sha256(new_root));
}
