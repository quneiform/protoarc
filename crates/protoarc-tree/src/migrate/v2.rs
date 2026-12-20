// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Commitment format v2, read only by the v2 → v3 migration ([`super::migrate_v2_to_v3`]):
//! its domain tags, block magics, and readers for its node blocks and byte chunk trees, each
//! block verified under the v2 tags before it is used. This module is private to the
//! migration, so nothing else in protoarc reads format v2; a v3 reader refuses v2 blocks by
//! their magic ([`protoarc_rule::BlockKind::from_magic`]). It will be removed once no supported consumer holds v2 stores.
//!
//! Format v2 has no list collections: its node body grammar is format v3's without the
//! `0x10` kind and without v3's bound on inline lists, so the body is decoded with
//! [`protoarc_rule::decode_node_body_lists_unbounded`] and a `0x10` value refused.

use protoarc_rule::{
    ChunkTreeConfig, DecodedNode, DecodedValue, HasherAlg, NodeKind, RuleError, TreeHash,
    decode_node_body_lists_unbounded, varint,
};

use super::MigrateError;
use crate::store::BlockStore;

const TAG_MESSAGE: &[u8] = b"protoarc:v2:message";
const TAG_BUCKET: &[u8] = b"protoarc:v2:bucket";
const TAG_BYTES_ROOT: &[u8] = b"protoarc:v2:bytes";
const TAG_BYTES_CHUNK_LEAF: &[u8] = b"protoarc:v2:bytes:leaf";
const TAG_BYTES_CHUNK_NODE: &[u8] = b"protoarc:v2:bytes:node";
const TAG_STRING_ROOT: &[u8] = b"protoarc:v2:string";
const TAG_STRING_CHUNK_LEAF: &[u8] = b"protoarc:v2:string:leaf";
const TAG_STRING_CHUNK_NODE: &[u8] = b"protoarc:v2:string:node";

const MAGIC_MESSAGE: &[u8; 4] = b"PAB3";
const MAGIC_BUCKET: &[u8; 4] = b"PABB";
const MAGIC_CHUNK_LEAF: &[u8; 4] = b"PABL";
const MAGIC_CHUNK_NODE: &[u8; 4] = b"PABN";
const MAGIC_CHUNK_ROOT: &[u8; 4] = b"PABR";

fn varint_bytes(v: u64) -> ([u8; 10], usize) {
    let mut buf = [0u8; 10];
    let mut v = v;
    let mut n = 0;
    while v >= 0x80 {
        buf[n] = (v as u8) | 0x80;
        v >>= 7;
        n += 1;
    }
    buf[n] = v as u8;
    (buf, n + 1)
}

fn fetch(
    src: &(impl BlockStore + ?Sized),
    hash: TreeHash,
) -> Result<std::sync::Arc<[u8]>, MigrateError> {
    src.get(&hash)
        .map_err(|e| MigrateError::Store(e.to_string()))?
        .ok_or(MigrateError::MissingBlock(hash))
}

/// Read the v2 node block stored under `hash`, verify it under the v2 tags and decode it.
pub(super) fn read_node(
    src: &(impl BlockStore + ?Sized),
    hash: TreeHash,
    alg: &dyn HasherAlg,
    max_depth: Option<usize>,
) -> Result<DecodedNode, MigrateError> {
    let block = fetch(src, hash)?;
    decode_node_block(hash, &block, alg, max_depth)
}

/// Verify a v2 node block against `expected` under the v2 tags and decode it.
fn decode_node_block(
    expected: TreeHash,
    block: &[u8],
    alg: &dyn HasherAlg,
    max_depth: Option<usize>,
) -> Result<DecodedNode, MigrateError> {
    if block.len() < 4 {
        return Err(MigrateError::NotV2 { hash: expected });
    }
    let (magic, body) = block.split_at(4);
    let (kind, tag) = if magic == MAGIC_MESSAGE {
        (NodeKind::Message, TAG_MESSAGE)
    } else if magic == MAGIC_BUCKET {
        (NodeKind::Bucket, TAG_BUCKET)
    } else {
        return Err(MigrateError::NotV2 { hash: expected });
    };
    if alg.hash_parts(&[tag, body]) != expected {
        return Err(MigrateError::Corrupt { hash: expected });
    }
    let decode = |source| MigrateError::Decode {
        hash: expected,
        source,
    };
    let node = decode_node_body_lists_unbounded(kind, body, max_depth).map_err(decode)?;
    if node
        .fields
        .values()
        .any(|v| matches!(v, DecodedValue::Collection { .. }))
    {
        return Err(decode(RuleError::InvalidFieldKindTag(0x10)));
    }
    Ok(node)
}

/// Read the v2 `bytes` (or, with `is_string`, `string`) chunk tree rooted at `root`, verifying
/// every block under the v2 tags, and return the value's bytes.
///
/// The tree must have the layout `cfg` gives a value of the root's length: leaves of
/// `chunk_size` bytes (the last may be shorter), grouped `arity` at a time level by level up to
/// one top block. Each block is checked against its place in that layout before anything below
/// it is read, so a node never fans out past `arity`, no leaf goes past `chunk_size`, and the
/// bytes read never exceed the length the root commits to.
pub(super) fn read_chunk_tree(
    src: &(impl BlockStore + ?Sized),
    root: TreeHash,
    is_string: bool,
    alg: &dyn HasherAlg,
    cfg: &ChunkTreeConfig,
    max_depth: Option<usize>,
) -> Result<Vec<u8>, MigrateError> {
    let (tag_root, tag_leaf, tag_node) = if is_string {
        (
            TAG_STRING_ROOT,
            TAG_STRING_CHUNK_LEAF,
            TAG_STRING_CHUNK_NODE,
        )
    } else {
        (TAG_BYTES_ROOT, TAG_BYTES_CHUNK_LEAF, TAG_BYTES_CHUNK_NODE)
    };
    let block = fetch(src, root)?;
    let mut cur = block
        .strip_prefix(MAGIC_CHUNK_ROOT.as_slice())
        .ok_or(MigrateError::NotV2 { hash: root })?;
    let total_len = varint::read_varint_usize(&mut cur)
        .map_err(|source| MigrateError::Decode { hash: root, source })?;
    let inner: [u8; 32] = cur.try_into().map_err(|_| MigrateError::Malformed {
        hash: root,
        reason: "chunk root payload is not one digest",
    })?;
    let inner = TreeHash::with_algorithm_id(alg.algorithm_id(), inner);
    let (len_buf, len_len) = varint_bytes(total_len as u64);
    if alg.hash_parts(&[tag_root, &len_buf[..len_len], inner.as_bytes()]) != root {
        return Err(MigrateError::Corrupt { hash: root });
    }
    let layout = Layout::new(total_len, cfg);
    let top = layout.levels.len() - 1;
    if let Some(limit) = max_depth
        && top >= limit
    {
        return Err(MigrateError::TooDeep { limit });
    }
    let walk = ChunkWalk {
        src,
        tag_leaf,
        tag_node,
        alg,
        layout,
    };
    let mut out = Vec::with_capacity(total_len.min(1 << 20));
    walk.subtree(inner, top, 0, &mut out)?;
    debug_assert_eq!(out.len(), total_len);
    Ok(out)
}

/// The chunk tree layout `cfg` gives a value of `total_len` bytes.
struct Layout {
    total_len: usize,
    chunk_size: usize,
    arity: usize,
    /// Blocks per level: `levels[0]` leaves, each next level `arity` times fewer (rounded
    /// up), ending at the one top block.
    levels: Vec<usize>,
}

impl Layout {
    fn new(total_len: usize, cfg: &ChunkTreeConfig) -> Self {
        // An empty value is one empty leaf.
        let mut levels = vec![total_len.div_ceil(cfg.chunk_size).max(1)];
        while let Some(&n) = levels.last()
            && n > 1
        {
            levels.push(n.div_ceil(cfg.arity));
        }
        Self {
            total_len,
            chunk_size: cfg.chunk_size,
            arity: cfg.arity,
            levels,
        }
    }

    /// The length of leaf `index`.
    fn leaf_len(&self, index: usize) -> usize {
        if index + 1 < self.levels[0] {
            self.chunk_size
        } else {
            self.total_len - index * self.chunk_size
        }
    }

    /// The child count of node `index` at `level` (above the leaves).
    fn child_count(&self, level: usize, index: usize) -> usize {
        self.arity.min(self.levels[level - 1] - index * self.arity)
    }
}

const LAYOUT_KIND: &str =
    "a chunk block is not the kind the chunk configuration gives at its height";
const LAYOUT_LEAF: &str = "a chunk leaf's length is not the one the chunk configuration gives";
const LAYOUT_NODE: &str = "a chunk node's child count is not the one the chunk configuration gives";

struct ChunkWalk<'a, S: ?Sized> {
    src: &'a S,
    tag_leaf: &'a [u8],
    tag_node: &'a [u8],
    alg: &'a dyn HasherAlg,
    layout: Layout,
}

impl<S: BlockStore + ?Sized> ChunkWalk<'_, S> {
    /// Read block `index` of `level` (0: the leaves), verify it and its place in the layout,
    /// and append its bytes to `out`.
    fn subtree(
        &self,
        hash: TreeHash,
        level: usize,
        index: usize,
        out: &mut Vec<u8>,
    ) -> Result<(), MigrateError> {
        let block = fetch(self.src, hash)?;
        let decode = |source| MigrateError::Decode { hash, source };
        let layout = |reason| MigrateError::ChunkConfig { hash, reason };
        if let Some(mut cur) = block.strip_prefix(MAGIC_CHUNK_LEAF.as_slice()) {
            let len = varint::read_varint_usize(&mut cur).map_err(decode)?;
            if cur.len() != len {
                return Err(MigrateError::Malformed {
                    hash,
                    reason: "chunk leaf length differs from its header",
                });
            }
            let (len_buf, len_len) = varint_bytes(len as u64);
            if self
                .alg
                .hash_parts(&[self.tag_leaf, &len_buf[..len_len], cur])
                != hash
            {
                return Err(MigrateError::Corrupt { hash });
            }
            if level != 0 {
                return Err(layout(LAYOUT_KIND));
            }
            if len != self.layout.leaf_len(index) {
                return Err(layout(LAYOUT_LEAF));
            }
            out.extend_from_slice(cur);
            Ok(())
        } else if let Some(mut cur) = block.strip_prefix(MAGIC_CHUNK_NODE.as_slice()) {
            let count = varint::read_varint_usize(&mut cur).map_err(decode)?;
            if count == 0 || cur.len() != count.saturating_mul(32) {
                return Err(MigrateError::Malformed {
                    hash,
                    reason: "chunk node child count differs from its body",
                });
            }
            let children: Vec<TreeHash> = cur
                .as_chunks::<32>()
                .0
                .iter()
                .map(|&c| TreeHash::with_algorithm_id(self.alg.algorithm_id(), c))
                .collect();
            let (hdr, hdr_len) = varint_bytes(count as u64);
            if self
                .alg
                .hash_chunk_node_raw(self.tag_node, &hdr[..hdr_len], &children)
                != hash
            {
                return Err(MigrateError::Corrupt { hash });
            }
            if level == 0 {
                return Err(layout(LAYOUT_KIND));
            }
            if count != self.layout.child_count(level, index) {
                return Err(layout(LAYOUT_NODE));
            }
            let first = index * self.layout.arity;
            for (j, child) in children.into_iter().enumerate() {
                self.subtree(child, level - 1, first + j, out)?;
            }
            Ok(())
        } else {
            Err(MigrateError::NotV2 { hash })
        }
    }
}

#[cfg(test)]
mod tests {
    use protoarc_rule::{Scalar, Sha256Alg};

    use super::*;

    /// The v2 message block of `crates/protoarc-tree/tests/v2_refused.rs`.
    const V2_MESSAGE: &str = "5041423302010207000000020ad3a15250aa4f96dfc70b386f007a51357667168f231ce3a5d5a330daafaaed0600";
    const V2_MESSAGE_HASH: &str =
        "5d2be1424b7201718894552cfe45b6dab2b57db0396050940d5d3f7f6d35d234";

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn a_v2_message_block_verifies_and_decodes_under_the_v2_tags() {
        let block = unhex(V2_MESSAGE);
        let hash = TreeHash::sha256(unhex(V2_MESSAGE_HASH).try_into().unwrap());
        let node = decode_node_block(hash, &block, &Sha256Alg::new(), Some(64)).unwrap();
        assert_eq!(node.kind, NodeKind::Message);
        assert_eq!(
            node.fields.get(&1),
            Some(&DecodedValue::Scalar(Scalar::Int32(7)))
        );
        assert!(matches!(
            node.fields.get(&2),
            Some(DecodedValue::BytesTree(_))
        ));
        // The v3 reader refuses the same block by its magic.
        assert_eq!(
            protoarc_rule::decode_node_block(&block, Some(64)),
            Err(RuleError::UnsupportedFormatVersion { version: 2 })
        );
    }

    /// Format v2 has no collections, so its lists of any length are inline; the v3 bound on
    /// inline lists does not apply to a v2 block.
    #[test]
    fn a_v2_block_keeps_an_inline_list_above_the_v3_threshold() {
        let mut body = vec![0x01, 0x01, 0x0E, 0x11];
        for i in 0..17i32 {
            body.push(0x02);
            body.extend_from_slice(&i.to_le_bytes());
        }
        body.push(0);
        let alg = Sha256Alg::new();
        let hash = alg.hash_parts(&[TAG_MESSAGE, &body]);
        let mut block = MAGIC_MESSAGE.to_vec();
        block.extend_from_slice(&body);
        let node = decode_node_block(hash, &block, &alg, Some(64)).unwrap();
        let Some(DecodedValue::Repeated(items)) = node.fields.get(&1) else {
            panic!("an inline list");
        };
        assert_eq!(items.len(), 17);
    }
}
