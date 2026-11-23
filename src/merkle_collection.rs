//! Native 4-ary Merkle collection trees built out of domain-separated [`ProtoNode`] buckets.
//!
//! Grouping `N` leaf [`ProtoNode`]s into balanced 4-ary internal bucket `ProtoNode`s
//! (`NodeKind::Bucket`, using field numbers `1..=4`) yields `O(log_4 N)` copy-on-write
//! `fork` node allocation and `O(log_4 N)` [`crate::CollectionProof`] witnesses.
//!
//! [`MerkleCollection`] wraps `{ root, len }` so its root [`TreeHash`] commits to both the
//! leaf count and the domain-separated bucket tree, preventing collisions between `[]` vs
//! `[empty]` and between trees of different heights (e.g. 5 leaves vs 2 buckets).

use std::collections::BTreeMap;
use std::sync::Arc;

use crate::diff::{EditOp, FieldDiff, FieldEdit};
use crate::digest::{TreeHash, hash_collection_root};
use crate::node::{ArcError, NodeRef, ProtoArc, ProtoNode};
use crate::path::{FieldPath, PathStep};
use crate::proof::CollectionProof;
use crate::value::FieldValue;

/// Arity (branching factor) of each internal Merkle bucket node.
pub const MERKLE_ARITY: usize = 4;

/// A fixed-length balanced 4-ary Merkle collection of [`ProtoNode`] leaves.
///
/// Its [`Self::tree_hash`] commits to `(protoarc:v2:collection, len, inner_root_hash)` and
/// all internal bucket nodes use domain tag `protoarc:v2:bucket`, distinct from leaf
/// `protoarc:v2:message` nodes.
#[derive(Debug, Clone)]
pub struct MerkleCollection {
    root: Option<ProtoArc>,
    len: usize,
}

impl PartialEq for MerkleCollection {
    fn eq(&self, other: &Self) -> bool {
        self.len == other.len && self.tree_hash() == other.tree_hash()
    }
}

impl Eq for MerkleCollection {}

impl MerkleCollection {
    /// Construct an empty `MerkleCollection` (`len == 0`).
    pub fn empty() -> Self {
        Self { root: None, len: 0 }
    }

    /// Build a balanced 4-ary Merkle collection over `leaves`.
    pub fn from_leaves(leaves: Vec<ProtoNode>) -> Self {
        build_4ary_merkle_tree(leaves)
    }

    /// Number of leaves in this collection.
    pub fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` if the collection has no leaves.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// The underlying 4-ary bucket [`ProtoArc`], or `None` when empty.
    pub fn root(&self) -> Option<&ProtoArc> {
        self.root.as_ref()
    }

    /// Domain-separated collection root [`TreeHash`] committing to both `len` and the
    /// inner tree root hash.
    pub fn tree_hash(&self) -> TreeHash {
        hash_collection_root(self.len, self.root.as_ref().map(ProtoArc::tree_hash))
    }

    /// Compute the validated [`FieldPath`] addressing `leaf_tail` inside leaf `index`.
    pub fn path(&self, index: usize, leaf_tail: &[PathStep]) -> Result<FieldPath, ArcError> {
        merkle_4ary_path(self.len, index, leaf_tail)
    }

    /// Read the field value at `leaf_tail` inside leaf `index`.
    pub fn get(
        &self,
        index: usize,
        leaf_tail: &[PathStep],
    ) -> Result<Option<&FieldValue>, ArcError> {
        let path = self.path(index, leaf_tail)?;
        let Some(root) = &self.root else {
            return Err(ArcError::IndexOutOfBounds { index, len: 0 });
        };
        root.get(&path)
    }

    /// Copy-on-write fork applying a single edit at `leaf_tail` inside leaf `index`.
    pub fn fork_leaf(
        &self,
        index: usize,
        leaf_tail: &[PathStep],
        op: EditOp,
    ) -> Result<Self, ArcError> {
        let path = self.path(index, leaf_tail)?;
        let Some(root) = &self.root else {
            return Err(ArcError::IndexOutOfBounds { index, len: 0 });
        };
        let next_root = root.fork(&FieldDiff::new(vec![FieldEdit { path, op }]))?;
        Ok(Self {
            root: Some(next_root),
            len: self.len,
        })
    }

    /// Copy-on-write fork applying a batch of `(index, leaf_tail, op)` edits in one pass.
    pub fn fork_batch(&self, edits: &[(usize, &[PathStep], EditOp)]) -> Result<Self, ArcError> {
        if edits.is_empty() {
            return Ok(self.clone());
        }
        let Some(root) = &self.root else {
            return Err(ArcError::IndexOutOfBounds {
                index: edits[0].0,
                len: 0,
            });
        };
        let mut diff = FieldDiff::default();
        for (idx, tail, op) in edits {
            let path = self.path(*idx, tail)?;
            diff.push(FieldEdit {
                path,
                op: op.clone(),
            });
        }
        let next_root = root.fork(&diff)?;
        Ok(Self {
            root: Some(next_root),
            len: self.len,
        })
    }

    /// Construct a self-contained [`CollectionProof`] for `leaf_tail` inside leaf `index`.
    pub fn prove(&self, index: usize, leaf_tail: &[PathStep]) -> Result<CollectionProof, ArcError> {
        let path = self.path(index, leaf_tail)?;
        let Some(root) = &self.root else {
            return Err(ArcError::IndexOutOfBounds { index, len: 0 });
        };
        let proof = root.prove(&path)?;
        Ok(CollectionProof {
            len: self.len,
            root_hash: root.tree_hash(),
            proof,
        })
    }
}

/// Build a balanced 4-ary Merkle collection over `leaves`, using domain-separated
/// `NodeKind::Bucket` internal [`ProtoNode`]s with field numbers `1..=4`.
pub fn build_4ary_merkle_tree(leaves: Vec<ProtoNode>) -> MerkleCollection {
    let len = leaves.len();
    if len == 0 {
        return MerkleCollection::empty();
    }

    let mut level: Vec<Arc<ProtoNode>> = leaves.into_iter().map(Arc::new).collect();

    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len().div_ceil(MERKLE_ARITY));
        let mut iter = level.into_iter();
        loop {
            let mut fields = BTreeMap::new();
            for slot in 1..=(MERKLE_ARITY as u32) {
                match iter.next() {
                    Some(child) => {
                        fields.insert(slot, FieldValue::Message(NodeRef::Hot(child)));
                    }
                    None => break,
                }
            }
            if fields.is_empty() {
                break;
            }
            next.push(Arc::new(ProtoNode::new_bucket(fields)));
        }
        level = next;
    }

    MerkleCollection {
        root: Some(ProtoArc::from_node(level.pop().expect("non-empty level"))),
        len,
    }
}

/// Compute the [`FieldPath`] addressing `leaf_tail` inside leaf `index` of a 4-ary
/// Merkle collection over `total_leaves` leaves.
///
/// Returns `Err(ArcError::IndexOutOfBounds)` if `index >= total_leaves`.
pub fn merkle_4ary_path(
    total_leaves: usize,
    index: usize,
    leaf_tail: &[PathStep],
) -> Result<FieldPath, ArcError> {
    if index >= total_leaves {
        return Err(ArcError::IndexOutOfBounds {
            index,
            len: total_leaves,
        });
    }
    let height = merkle_4ary_height(total_leaves);
    let mut steps = Vec::with_capacity(height + leaf_tail.len());

    for level in (0..height).rev() {
        let shift = 2 * level;
        let slot = ((index >> shift) & 0x3) as u32 + 1;
        steps.push(PathStep::field(slot));
    }

    steps.extend_from_slice(leaf_tail);
    Ok(FieldPath::new(steps))
}

/// Number of internal 4-ary bucket levels for a tree with `total_leaves` leaves.
fn merkle_4ary_height(total_leaves: usize) -> usize {
    if total_leaves <= 1 {
        return 0;
    }
    let mut height = 0usize;
    let mut capacity = 1usize;
    while capacity < total_leaves {
        capacity = capacity.saturating_mul(MERKLE_ARITY);
        height += 1;
    }
    height
}
