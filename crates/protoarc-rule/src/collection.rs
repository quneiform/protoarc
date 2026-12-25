// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! List collections (commitment format v3).
//!
//! A repeated field with more than [`COLLECTION_THRESHOLD`] elements is committed as a
//! 4-ary Merkle collection with its length; at or below the threshold it stays inline in its
//! parent's body as in format v2. Leaves are either messages (each element's own digest) or
//! chunks of up to [`COLLECTION_CHUNK_SIZE`] consecutive non-message elements, so one digest
//! can stand for a run of scalars. The parent body holds `0x10 || varint(len) || root[32]`.
//!
//! ```text
//! chunk leaf  = H(TAG_LIST_CHUNK || varint(n) || value{n})        n <= COLLECTION_CHUNK_SIZE
//! node        = H(TAG_LIST_NODE  || varint(k) || child[32]{k})    1 <= k <= 4
//! root        = H(TAG_LIST_ROOT  || leaf_kind:u8 || varint(len) || inner_root[32])
//! ```
//!
//! The leaves are grouped four at a time, level by level, the last group of a level holding
//! what is left; a level of one digest is the inner root. A message leaf is the element's
//! message digest, unwrapped. The threshold and the chunk size are format constants, written
//! into [`TAG_LIST_ROOT`] and [`TAG_LIST_CHUNK`] so a reader using other values computes
//! other digests rather than a plausible root.

#[cfg(feature = "alloc")]
use alloc::vec::Vec;

use crate::error::RuleError;
#[cfg(feature = "alloc")]
use crate::hasher::HasherAlg;
#[cfg(feature = "alloc")]
use crate::proof::CollectionLevel;
use crate::types::RedactionMode;
#[cfg(feature = "alloc")]
use crate::types::TreeHash;

/// A list with more elements than this is a collection; one with this many or fewer stays
/// inline. Chosen from the measurement recorded in `SPEC.md`.
pub const COLLECTION_THRESHOLD: usize = 16;
/// Most consecutive non-message elements in one chunk leaf.
pub const COLLECTION_CHUNK_SIZE: usize = 16;
/// Children per collection node.
pub const COLLECTION_ARITY: usize = 4;

/// Domain tag of a list collection root; names the threshold (`t16`) and chunk size (`c16`).
pub const TAG_LIST_ROOT: &[u8] = b"protoarc:v3:list:t16:c16";
/// Domain tag of a list collection internal node.
pub const TAG_LIST_NODE: &[u8] = b"protoarc:v3:list:node";
/// Domain tag of a list collection chunk leaf; names the chunk size (`c16`).
pub const TAG_LIST_CHUNK: &[u8] = b"protoarc:v3:list:chunk:c16";

/// Mode `PLAIN_HASH` list collection root tag.
pub const TAG_PH_LIST_ROOT: &[u8] = b"protoarc:v3:ph:list:t16:c16";
/// Mode `PLAIN_HASH` list collection internal node tag.
pub const TAG_PH_LIST_NODE: &[u8] = b"protoarc:v3:ph:list:node";
/// Mode `PLAIN_HASH` list collection chunk leaf tag: the leaf is over its elements' digests.
pub const TAG_PH_LIST_CHUNK: &[u8] = b"protoarc:v3:ph:list:chunk:c16";
/// Store key tag of a mode `PLAIN_HASH` hidden chunk marker: the marker of a chunk stub of
/// digest `d` is stored under `H(TAG_PH_HIDDEN_CHUNK || d)`. No digest uses this tag.
pub const TAG_PH_HIDDEN_CHUNK: &[u8] = b"protoarc:v3:ph:list:hidden";

/// The list root tag under `mode`.
pub const fn list_root_tag(mode: RedactionMode) -> &'static [u8] {
    match mode {
        RedactionMode::None => TAG_LIST_ROOT,
        RedactionMode::PlainHash => TAG_PH_LIST_ROOT,
    }
}

/// The list node tag under `mode`.
pub const fn list_node_tag(mode: RedactionMode) -> &'static [u8] {
    match mode {
        RedactionMode::None => TAG_LIST_NODE,
        RedactionMode::PlainHash => TAG_PH_LIST_NODE,
    }
}

/// The list chunk leaf tag under `mode`.
pub const fn list_chunk_tag(mode: RedactionMode) -> &'static [u8] {
    match mode {
        RedactionMode::None => TAG_LIST_CHUNK,
        RedactionMode::PlainHash => TAG_PH_LIST_CHUNK,
    }
}

/// What a list collection's leaves are.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum LeafKind {
    /// One leaf per element, the element's message digest.
    Message = 1,
    /// Chunks of up to [`COLLECTION_CHUNK_SIZE`] consecutive scalar, `bytes` or `string`
    /// elements (a `bytes`/`string` element above the inline bytes threshold enters a chunk
    /// by its chunk-tree digest).
    Values = 2,
}

impl LeafKind {
    pub const fn from_u8(v: u8) -> Result<Self, RuleError> {
        match v {
            1 => Ok(Self::Message),
            2 => Ok(Self::Values),
            _ => Err(RuleError::InvalidCollectionShape),
        }
    }
}

/// The threshold and chunk size a body encoder uses. Format v3 fixes both
/// ([`CollectionParams::V3`]); other values exist only so the threshold measurement can
/// compare costs, and produce digests no v3 reader accepts.
#[doc(hidden)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct CollectionParams {
    pub threshold: usize,
    pub chunk_size: usize,
}

impl CollectionParams {
    pub const V3: Self = Self {
        threshold: COLLECTION_THRESHOLD,
        chunk_size: COLLECTION_CHUNK_SIZE,
    };
}

/// The shape a list collection's length and leaf kind fix.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct CollectionShape {
    pub kind: LeafKind,
    pub len: usize,
    /// The redaction mode, which picks the node and root tags and the chunk leaf rule.
    pub mode: RedactionMode,
    chunk_size: usize,
}

impl CollectionShape {
    /// The format v3 shape of a list of `len` elements with leaves of `kind`. Refuses a
    /// length at or below the threshold, which is inline rather than a collection.
    pub const fn v3(kind: LeafKind, len: usize, mode: RedactionMode) -> Result<Self, RuleError> {
        if len <= COLLECTION_THRESHOLD {
            return Err(RuleError::InvalidCollectionShape);
        }
        Ok(Self {
            kind,
            len,
            mode,
            chunk_size: COLLECTION_CHUNK_SIZE,
        })
    }

    #[doc(hidden)]
    pub const fn with_params(
        kind: LeafKind,
        len: usize,
        mode: RedactionMode,
        params: CollectionParams,
    ) -> Self {
        Self {
            kind,
            len,
            mode,
            chunk_size: params.chunk_size,
        }
    }

    /// Elements per leaf (1 for message leaves).
    pub const fn leaf_width(&self) -> usize {
        match self.kind {
            LeafKind::Message => 1,
            LeafKind::Values => self.chunk_size,
        }
    }

    /// Number of leaves.
    pub const fn leaf_count(&self) -> usize {
        self.len.div_ceil(self.leaf_width())
    }

    /// Number of digests at `level` (0 = leaves).
    pub const fn level_len(&self, level: usize) -> usize {
        let mut n = self.leaf_count();
        let mut l = 0;
        while l < level {
            n = n.div_ceil(COLLECTION_ARITY);
            l += 1;
        }
        n
    }

    /// Node levels above the leaves (0 when there is a single leaf).
    pub const fn height(&self) -> usize {
        let mut n = self.leaf_count();
        let mut h = 0;
        while n > 1 {
            n = n.div_ceil(COLLECTION_ARITY);
            h += 1;
        }
        h
    }

    /// The leaf holding element `index` and its position inside that leaf.
    pub const fn locate(&self, index: usize) -> (usize, usize) {
        let w = self.leaf_width();
        (index / w, index % w)
    }

    /// The first element and element count of leaf `leaf`.
    pub const fn leaf_elements(&self, leaf: usize) -> (usize, usize) {
        let w = self.leaf_width();
        let start = leaf * w;
        let rest = self.len.saturating_sub(start);
        (start, if rest < w { rest } else { w })
    }

    /// The children count of node `node` at `level` (>= 1): the size of its group in the
    /// level below.
    pub const fn node_children(&self, level: usize, node: usize) -> usize {
        let below = self.level_len(level - 1);
        let start = node * COLLECTION_ARITY;
        let rest = below.saturating_sub(start);
        if rest < COLLECTION_ARITY {
            rest
        } else {
            COLLECTION_ARITY
        }
    }
}

/// Every digest of a list collection, level by level, with its root.
#[cfg(feature = "alloc")]
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct CollectionLevels {
    shape: CollectionShape,
    /// `levels[0]` holds the leaves; the last level holds the inner root alone.
    levels: Vec<Vec<TreeHash>>,
    root: TreeHash,
}

#[cfg(feature = "alloc")]
impl CollectionLevels {
    /// Build every node above `leaves` under `alg`.
    pub fn from_leaves(
        alg: &dyn HasherAlg,
        shape: CollectionShape,
        leaves: Vec<TreeHash>,
    ) -> Result<Self, RuleError> {
        if leaves.len() != shape.leaf_count() || leaves.is_empty() {
            return Err(RuleError::InvalidCollectionShape);
        }
        let mut levels = vec![leaves];
        while levels.last().map_or(0, Vec::len) > 1 {
            let below = levels.last().expect("non-empty");
            let next = below
                .chunks(COLLECTION_ARITY)
                .map(|g| alg.hash_list_node(shape.mode, g))
                .collect();
            levels.push(next);
        }
        let inner = levels.last().expect("non-empty")[0];
        let root = alg.hash_list_root(shape.mode, shape.kind, shape.len, inner)?;
        Ok(Self {
            shape,
            levels,
            root,
        })
    }

    /// The same collection with new leaves (same shape), re-hashing only the nodes whose
    /// children changed: a change to one leaf re-hashes the `height` nodes above it and the
    /// root.
    pub fn with_leaves(
        &self,
        alg: &dyn HasherAlg,
        leaves: Vec<TreeHash>,
    ) -> Result<Self, RuleError> {
        if leaves.len() != self.levels[0].len() {
            return Err(RuleError::InvalidCollectionShape);
        }
        let mut changed: Vec<bool> = leaves
            .iter()
            .zip(&self.levels[0])
            .map(|(a, b)| a != b)
            .collect();
        if !changed.iter().any(|c| *c) {
            return Ok(self.clone());
        }
        let mut levels = vec![leaves];
        for old_level in &self.levels[1..] {
            let below = levels.last().expect("non-empty");
            let mut next = Vec::with_capacity(old_level.len());
            let mut next_changed = Vec::with_capacity(old_level.len());
            for (i, group) in below.chunks(COLLECTION_ARITY).enumerate() {
                let start = i * COLLECTION_ARITY;
                let dirty = changed[start..start + group.len()].iter().any(|c| *c);
                next.push(if dirty {
                    alg.hash_list_node(self.shape.mode, group)
                } else {
                    old_level[i]
                });
                next_changed.push(dirty);
            }
            levels.push(next);
            changed = next_changed;
        }
        let inner = levels.last().expect("non-empty")[0];
        let root = alg.hash_list_root(self.shape.mode, self.shape.kind, self.shape.len, inner)?;
        Ok(Self {
            shape: self.shape,
            levels,
            root,
        })
    }

    pub fn shape(&self) -> CollectionShape {
        self.shape
    }

    /// The collection root, as the parent body holds it.
    pub fn root(&self) -> TreeHash {
        self.root
    }

    /// The top of the node levels, hashed into the root with the length and leaf kind.
    pub fn inner_root(&self) -> TreeHash {
        self.levels.last().expect("non-empty")[0]
    }

    pub fn leaves(&self) -> &[TreeHash] {
        &self.levels[0]
    }

    /// Every level, leaves first.
    pub fn levels(&self) -> &[Vec<TreeHash>] {
        &self.levels
    }

    /// The sibling digests on the path from leaf `leaf` to the inner root, one entry per
    /// node level, each with at most three digests.
    pub fn siblings(&self, leaf: usize) -> Result<Vec<CollectionLevel<TreeHash>>, RuleError> {
        if leaf >= self.levels[0].len() {
            return Err(RuleError::InvalidCollectionShape);
        }
        let mut out = Vec::with_capacity(self.levels.len() - 1);
        let mut pos = leaf;
        for level in &self.levels[..self.levels.len() - 1] {
            let start = pos - pos % COLLECTION_ARITY;
            let end = (start + COLLECTION_ARITY).min(level.len());
            out.push(CollectionLevel {
                left: level[start..pos].to_vec(),
                right: level[pos + 1..end].to_vec(),
            });
            pos /= COLLECTION_ARITY;
        }
        Ok(out)
    }
}
