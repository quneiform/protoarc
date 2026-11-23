//! Native 4-ary Merkle collection trees built out of standard [`ProtoNode`] buckets.
//!
//! Grouping `N` leaf [`ProtoNode`]s into balanced 4-ary internal `ProtoNode` buckets
//! (using protobuf field numbers `1..=4`) yields `O(log_4 N)` copy-on-write `fork`
//! node allocation and `O(log_4 N)` [`crate::FieldProof`] witnesses with zero extra
//! node types.

use std::collections::BTreeMap;
use std::sync::Arc;

use crate::node::{NodeRef, ProtoArc, ProtoNode};
use crate::path::{FieldPath, PathStep};
use crate::value::FieldValue;

/// Arity (branching factor) of each internal Merkle bucket node.
pub const MERKLE_ARITY: usize = 4;

/// Build a balanced 4-ary Merkle tree over `leaves`, using protobuf field numbers
/// `1..=4` on internal bucket [`ProtoNode`]s.
///
/// - If `leaves` is empty, returns [`ProtoArc::empty()`].
/// - If `leaves.len() == 1`, returns that single leaf as the root [`ProtoArc`].
/// - For `N > 1`, builds `ceil(log_4 N)` levels of 4-ary bucket nodes bottom-up so
///   editing a single leaf via [`ProtoArc::fork`] clones only `O(log_4 N)` nodes and
///   shares all untouched sibling subtrees by `Arc` pointer.
pub fn build_4ary_merkle_tree(leaves: Vec<ProtoNode>) -> ProtoArc {
    if leaves.is_empty() {
        return ProtoArc::empty();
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
            next.push(Arc::new(ProtoNode::new(fields, Vec::new())));
        }
        level = next;
    }

    ProtoArc::from_node(level.pop().expect("non-empty level"))
}

/// Compute the [`FieldPath`] addressing `leaf_tail` inside leaf `index` of a 4-ary
/// Merkle tree constructed with [`build_4ary_merkle_tree`] over `total_leaves` leaves.
///
/// Each internal bucket level adds one plain field-number step in `1..=4`, followed
/// by `leaf_tail`.
pub fn merkle_4ary_path(total_leaves: usize, index: usize, leaf_tail: &[PathStep]) -> FieldPath {
    let height = merkle_4ary_height(total_leaves);
    let mut steps = Vec::with_capacity(height + leaf_tail.len());

    for level in (0..height).rev() {
        let shift = 2 * level;
        let slot = ((index >> shift) & 0x3) as u32 + 1;
        steps.push(PathStep::field(slot));
    }

    steps.extend_from_slice(leaf_tail);
    FieldPath::new(steps)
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
