// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

#[cfg(feature = "alloc")]
use alloc::vec::Vec;

use crate::error::RuleError;
use crate::hasher::{HasherAlg, RuleHasher, Sha256Hasher, encode_varint_stack};
use crate::types::{AlgorithmId, TreeHash};

/// Literal domain-separation tags (fed to the hasher only; never stored in a block or on the
/// wire). Commitment format v3; the list collection tags are in [`crate::collection`].
pub const TAG_MESSAGE: &[u8] = b"protoarc:v3:message";
pub const TAG_BUCKET: &[u8] = b"protoarc:v3:bucket";
/// Length-committed root of the bucket-node structures (`MerkleCollection`, `MerkleMap`);
/// list fields use [`crate::collection::TAG_LIST_ROOT`].
pub const TAG_COLLECTION: &[u8] = b"protoarc:v3:collection";
/// Dedicated domain-separation tag for promoted 16-way radix maps (`PARC3` v2, `MapScheme::Radix16V1`).
pub const TAG_MAP_RADIX16_V1: &[u8] = b"protoarc:v3:map:radix16:v1";
pub const TAG_BYTES_ROOT: &[u8] = b"protoarc:v3:bytes";
pub const TAG_BYTES_CHUNK_LEAF: &[u8] = b"protoarc:v3:bytes:leaf";
pub const TAG_BYTES_CHUNK_NODE: &[u8] = b"protoarc:v3:bytes:node";
pub const TAG_STRING_ROOT: &[u8] = b"protoarc:v3:string";
pub const TAG_STRING_CHUNK_LEAF: &[u8] = b"protoarc:v3:string:leaf";
pub const TAG_STRING_CHUNK_NODE: &[u8] = b"protoarc:v3:string:node";
pub const TAG_UNKNOWN_SECTION: &[u8] = b"protoarc:v3:unknown";

/// Mode `PLAIN_HASH` message node tag, followed by the node's digest form.
pub const TAG_PH_MESSAGE: &[u8] = b"protoarc:v3:ph:message";
/// Mode `PLAIN_HASH` bucket node tag.
pub const TAG_PH_BUCKET: &[u8] = b"protoarc:v3:ph:bucket";
/// Mode `PLAIN_HASH` value digest tag: a field entry's value, an inline list element, a map
/// value, and the digest forms of inline lists and maps.
pub const TAG_PH_VALUE: &[u8] = b"protoarc:v3:ph:value";
/// Mode `PLAIN_HASH` map entry digest tag (key and value digest).
pub const TAG_PH_MAP_ENTRY: &[u8] = b"protoarc:v3:ph:map:entry";

/// Parameterized chunk-tree configuration for large `bytes` and `string` values.
///
/// Deliberately has **no** `Default` implementation in `protoarc-rule`: `inline_bytes_threshold`,
/// `chunk_size`, and `arity` remain unsettled parameters supplied by the caller.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct ChunkTreeConfig {
    pub inline_bytes_threshold: usize,
    pub chunk_size: usize,
    pub arity: usize,
}

impl ChunkTreeConfig {
    /// Validate and construct a [`ChunkTreeConfig`].
    ///
    /// Requires `chunk_size >= 1` and `arity >= 2`.
    pub const fn new(
        inline_bytes_threshold: usize,
        chunk_size: usize,
        arity: usize,
    ) -> Result<Self, RuleError> {
        if chunk_size == 0 || arity < 2 {
            return Err(RuleError::InvalidChunkConfig);
        }
        Ok(Self {
            inline_bytes_threshold,
            chunk_size,
            arity,
        })
    }

    pub const fn validate(&self) -> Result<(), RuleError> {
        if self.chunk_size == 0 || self.arity < 2 {
            Err(RuleError::InvalidChunkConfig)
        } else {
            Ok(())
        }
    }
}

/// Compute a standalone domain-separated bytes digest (`protoarc:v3:bytes`) under `H` for
/// arbitrary byte slices (inline or chunk tree depending on `cfg`).
pub fn hash_bytes_value<H: RuleHasher>(
    bytes: &[u8],
    cfg: &ChunkTreeConfig,
) -> Result<H::Digest, RuleError> {
    cfg.validate()?;
    if bytes.len() <= cfg.inline_bytes_threshold {
        Ok(hash_inline_leaf::<H>(TAG_BYTES_ROOT, bytes))
    } else {
        hash_chunk_tree::<H>(bytes, cfg, false)
    }
}

/// Compute a standalone domain-separated string digest (`protoarc:v3:string`) under `H` for
/// arbitrary UTF-8 strings (inline or chunk tree depending on `cfg`).
pub fn hash_string_value<H: RuleHasher>(
    s: &str,
    cfg: &ChunkTreeConfig,
) -> Result<H::Digest, RuleError> {
    cfg.validate()?;
    let bytes = s.as_bytes();
    if bytes.len() <= cfg.inline_bytes_threshold {
        Ok(hash_inline_leaf::<H>(TAG_STRING_ROOT, bytes))
    } else {
        hash_chunk_tree::<H>(bytes, cfg, true)
    }
}

/// Compute the SHA-256 [`TreeHash`] of a `bytes` leaf or chunk tree under `cfg`.
pub fn hash_bytes_leaf(bytes: &[u8], cfg: &ChunkTreeConfig) -> Result<TreeHash, RuleError> {
    Ok(TreeHash::sha256(hash_bytes_value::<Sha256Hasher>(
        bytes, cfg,
    )?))
}

/// Compute the SHA-256 [`TreeHash`] of a `string` leaf or chunk tree under `cfg`.
pub fn hash_string_leaf(s: &str, cfg: &ChunkTreeConfig) -> Result<TreeHash, RuleError> {
    Ok(TreeHash::sha256(hash_string_value::<Sha256Hasher>(s, cfg)?))
}

/// Compute the dynamic [`TreeHash`] of a `bytes` chunk tree (regardless of `inline_bytes_threshold`).
pub fn hash_bytes_chunk_tree_dyn(
    alg: &dyn HasherAlg,
    bytes: &[u8],
    cfg: &ChunkTreeConfig,
) -> Result<TreeHash, RuleError> {
    cfg.validate()?;
    if bytes.is_empty() {
        let leaf = alg.hash_chunk_leaf(false, &[]);
        return Ok(alg.hash_chunk_root(false, 0, leaf));
    }
    hash_chunk_tree_dyn(alg, bytes, cfg, false)
}

/// Compute the dynamic [`TreeHash`] of a `string` chunk tree (regardless of `inline_bytes_threshold`).
pub fn hash_string_chunk_tree_dyn(
    alg: &dyn HasherAlg,
    s: &str,
    cfg: &ChunkTreeConfig,
) -> Result<TreeHash, RuleError> {
    cfg.validate()?;
    let bytes = s.as_bytes();
    if bytes.is_empty() {
        let leaf = alg.hash_chunk_leaf(true, &[]);
        return Ok(alg.hash_chunk_root(true, 0, leaf));
    }
    hash_chunk_tree_dyn(alg, bytes, cfg, true)
}

/// Compute the domain-separated root digest of a collection under `H`.
pub fn hash_collection_root_with<H: RuleHasher>(
    len: usize,
    inner_root: Option<H::Digest>,
) -> Result<H::Digest, RuleError> {
    let mut len_buf = [0u8; 10];
    let len_len = encode_varint_stack(len as u64, &mut len_buf);
    let mut h = H::new();
    h.update(TAG_COLLECTION);
    h.update(&len_buf[..len_len]);
    match (len, inner_root) {
        (0, None) => Ok(h.finalize()),
        (n, Some(root)) if n > 0 => {
            if let Some(th) = (&root as &dyn core::any::Any).downcast_ref::<TreeHash>()
                && th.algorithm_id() != H::ALGORITHM_ID
            {
                return Err(RuleError::InvalidAlgorithmId(th.algorithm_id().as_u8()));
            }
            h.update(root.as_ref());
            Ok(h.finalize())
        }
        _ => Err(RuleError::InvalidCollectionRoot),
    }
}

/// Compute the SHA-256 domain-separated root [`TreeHash`] of a collection.
pub fn hash_collection_root(
    len: usize,
    root_hash: Option<TreeHash>,
) -> Result<TreeHash, RuleError> {
    if let Some(h) = root_hash
        && h.algorithm_id() != AlgorithmId::SHA256
    {
        return Err(RuleError::InvalidAlgorithmId(h.algorithm_id().as_u8()));
    }
    let inner = root_hash.map(|h| *h.as_bytes());
    let digest = hash_collection_root_with::<Sha256Hasher>(len, inner)?;
    Ok(TreeHash::sha256(digest))
}

/// Compute the domain-separated root digest of a promoted `MapScheme::Radix16V1` map
/// (`protoarc:v3:map:radix16:v1 || varint(len) || inner_root`) under `H`.
pub fn hash_map_radix16_root_with<H: RuleHasher>(
    len: usize,
    inner_root: Option<H::Digest>,
) -> Result<H::Digest, RuleError> {
    let mut len_buf = [0u8; 10];
    let len_len = encode_varint_stack(len as u64, &mut len_buf);
    let mut h = H::new();
    h.update(TAG_MAP_RADIX16_V1);
    h.update(&len_buf[..len_len]);
    match (len, inner_root) {
        (0, None) => Ok(h.finalize()),
        (n, Some(root)) if n > 0 => {
            if let Some(th) = (&root as &dyn core::any::Any).downcast_ref::<TreeHash>()
                && th.algorithm_id() != H::ALGORITHM_ID
            {
                return Err(RuleError::InvalidAlgorithmId(th.algorithm_id().as_u8()));
            }
            h.update(root.as_ref());
            Ok(h.finalize())
        }
        _ => Err(RuleError::InvalidCollectionRoot),
    }
}

/// Compute the dynamic [`TreeHash`] of a promoted `MapScheme::Radix16V1` map under `alg`.
pub fn hash_map_radix16_root_dyn(
    alg: &dyn HasherAlg,
    len: usize,
    inner_root: Option<TreeHash>,
) -> Result<TreeHash, RuleError> {
    let mut len_buf = [0u8; 10];
    let len_len = encode_varint_stack(len as u64, &mut len_buf);
    match (len, inner_root) {
        (0, None) => Ok(alg.hash_parts(&[TAG_MAP_RADIX16_V1, &len_buf[..len_len]])),
        (n, Some(root)) if n > 0 => {
            if root.algorithm_id() != alg.algorithm_id() {
                return Err(RuleError::InvalidAlgorithmId(root.algorithm_id().as_u8()));
            }
            Ok(alg.hash_parts(&[TAG_MAP_RADIX16_V1, &len_buf[..len_len], root.as_bytes()]))
        }
        _ => Err(RuleError::InvalidCollectionRoot),
    }
}

#[inline]
pub(crate) fn hash_inline_leaf<H: RuleHasher>(tag: &[u8], bytes: &[u8]) -> H::Digest {
    let mut len_buf = [0u8; 10];
    let len_len = encode_varint_stack(bytes.len() as u64, &mut len_buf);
    let mut h = H::new();
    h.update(tag);
    h.update(&len_buf[..len_len]);
    h.update(bytes);
    h.finalize()
}

pub(crate) fn hash_chunk_leaf_generic<H: RuleHasher>(is_string: bool, chunk: &[u8]) -> H::Digest {
    let tag = if is_string {
        TAG_STRING_CHUNK_LEAF
    } else {
        TAG_BYTES_CHUNK_LEAF
    };
    hash_inline_leaf::<H>(tag, chunk)
}

pub(crate) fn hash_chunk_node_generic<H: RuleHasher>(
    is_string: bool,
    children: &[H::Digest],
) -> H::Digest {
    let tag = if is_string {
        TAG_STRING_CHUNK_NODE
    } else {
        TAG_BYTES_CHUNK_NODE
    };
    let mut len_buf = [0u8; 10];
    let len_len = encode_varint_stack(children.len() as u64, &mut len_buf);
    let mut h = H::new();
    h.update(tag);
    h.update(&len_buf[..len_len]);
    for c in children {
        h.update(c.as_ref());
    }
    h.finalize()
}

pub(crate) fn hash_chunk_root_generic<H: RuleHasher>(
    is_string: bool,
    total_len: usize,
    inner_root: H::Digest,
) -> H::Digest {
    let tag = if is_string {
        TAG_STRING_ROOT
    } else {
        TAG_BYTES_ROOT
    };
    let mut len_buf = [0u8; 10];
    let len_len = encode_varint_stack(total_len as u64, &mut len_buf);
    let mut h = H::new();
    h.update(tag);
    h.update(&len_buf[..len_len]);
    h.update(inner_root.as_ref());
    h.finalize()
}

/// Chunk-tree hash using `alloc` when available for arbitrary runtime `arity >= 2`,
/// or a stack-bounded reducer in pure `no_std` without `alloc`.
pub fn hash_chunk_tree<H: RuleHasher>(
    bytes: &[u8],
    cfg: &ChunkTreeConfig,
    is_string: bool,
) -> Result<H::Digest, RuleError> {
    cfg.validate()?;
    if bytes.is_empty() {
        let leaf = hash_chunk_leaf_generic::<H>(is_string, &[]);
        return Ok(hash_chunk_root_generic::<H>(is_string, 0, leaf));
    }

    #[cfg(feature = "alloc")]
    {
        let mut level: Vec<H::Digest> = bytes
            .chunks(cfg.chunk_size)
            .map(|c| hash_chunk_leaf_generic::<H>(is_string, c))
            .collect();
        while level.len() > 1 {
            let mut next = Vec::with_capacity(level.len().div_ceil(cfg.arity));
            for group in level.chunks(cfg.arity) {
                next.push(hash_chunk_node_generic::<H>(is_string, group));
            }
            level = next;
        }
        Ok(hash_chunk_root_generic::<H>(
            is_string,
            bytes.len(),
            level[0],
        ))
    }

    #[cfg(not(feature = "alloc"))]
    {
        hash_chunk_tree_no_alloc::<H>(bytes, cfg, is_string)
    }
}

#[cfg(not(feature = "alloc"))]
fn hash_chunk_tree_no_alloc<H: RuleHasher>(
    bytes: &[u8],
    cfg: &ChunkTreeConfig,
    is_string: bool,
) -> Result<H::Digest, RuleError> {
    // Support arities up to 32 on the stack in no-alloc builds; larger arities require `alloc`.
    const MAX_STACK_ARITY: usize = 32;
    const MAX_LEVELS: usize = 64;
    if cfg.arity > MAX_STACK_ARITY {
        return Err(RuleError::InvalidChunkConfig);
    }

    let zero = hash_chunk_leaf_generic::<H>(is_string, &[]);
    let mut levels = [[zero; MAX_STACK_ARITY]; MAX_LEVELS];
    let mut counts = [0usize; MAX_LEVELS];

    for chunk in bytes.chunks(cfg.chunk_size) {
        let mut carry = hash_chunk_leaf_generic::<H>(is_string, chunk);
        let mut lvl = 0usize;
        loop {
            let idx = counts[lvl];
            levels[lvl][idx] = carry;
            counts[lvl] = idx + 1;
            if counts[lvl] < cfg.arity {
                break;
            }
            carry = hash_chunk_node_generic::<H>(is_string, &levels[lvl][..cfg.arity]);
            counts[lvl] = 0;
            lvl += 1;
            if lvl >= MAX_LEVELS {
                return Err(RuleError::LengthOverflow);
            }
        }
    }

    // Flush remaining partial groups from bottom up.
    for lvl in 0..MAX_LEVELS {
        let count = counts[lvl];
        if count == 0 {
            continue;
        }
        let higher_nonempty = counts[lvl + 1..].iter().any(|&c| c > 0);
        if count == 1 && !higher_nonempty {
            return Ok(hash_chunk_root_generic::<H>(
                is_string,
                bytes.len(),
                levels[lvl][0],
            ));
        }
        let parent_digest = hash_chunk_node_generic::<H>(is_string, &levels[lvl][..count]);
        counts[lvl] = 0;
        let mut cur_lvl = lvl + 1;
        let mut carry = parent_digest;
        while cur_lvl < MAX_LEVELS {
            let idx = counts[cur_lvl];
            levels[cur_lvl][idx] = carry;
            counts[cur_lvl] = idx + 1;
            if counts[cur_lvl] < cfg.arity {
                break;
            }
            carry = hash_chunk_node_generic::<H>(is_string, &levels[cur_lvl][..cfg.arity]);
            counts[cur_lvl] = 0;
            cur_lvl += 1;
        }
    }

    Err(RuleError::InvalidChunkConfig)
}

#[cfg(feature = "alloc")]
fn hash_chunk_tree_dyn(
    alg: &dyn HasherAlg,
    bytes: &[u8],
    cfg: &ChunkTreeConfig,
    is_string: bool,
) -> Result<TreeHash, RuleError> {
    let mut level: Vec<TreeHash> = bytes
        .chunks(cfg.chunk_size)
        .map(|c| alg.hash_chunk_leaf(is_string, c))
        .collect();
    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len().div_ceil(cfg.arity));
        for group in level.chunks(cfg.arity) {
            next.push(alg.hash_chunk_node(is_string, group));
        }
        level = next;
    }
    Ok(alg.hash_chunk_root(is_string, bytes.len(), level[0]))
}

#[cfg(not(feature = "alloc"))]
fn hash_chunk_tree_dyn(
    alg: &dyn HasherAlg,
    bytes: &[u8],
    cfg: &ChunkTreeConfig,
    is_string: bool,
) -> Result<TreeHash, RuleError> {
    const MAX_STACK_ARITY: usize = 32;
    const MAX_LEVELS: usize = 64;
    if cfg.arity > MAX_STACK_ARITY {
        return Err(RuleError::InvalidChunkConfig);
    }

    let mut levels = [[TreeHash::ZERO; MAX_STACK_ARITY]; MAX_LEVELS];
    let mut counts = [0usize; MAX_LEVELS];

    for chunk in bytes.chunks(cfg.chunk_size) {
        let mut carry = alg.hash_chunk_leaf(is_string, chunk);
        let mut lvl = 0usize;
        loop {
            let idx = counts[lvl];
            levels[lvl][idx] = carry;
            counts[lvl] = idx + 1;
            if counts[lvl] < cfg.arity {
                break;
            }
            carry = alg.hash_chunk_node(is_string, &levels[lvl][..cfg.arity]);
            counts[lvl] = 0;
            lvl += 1;
            if lvl >= MAX_LEVELS {
                return Err(RuleError::LengthOverflow);
            }
        }
    }

    for lvl in 0..MAX_LEVELS {
        let count = counts[lvl];
        if count == 0 {
            continue;
        }
        let higher_nonempty = counts[lvl + 1..].iter().any(|&c| c > 0);
        if count == 1 && !higher_nonempty {
            return Ok(alg.hash_chunk_root(is_string, bytes.len(), levels[lvl][0]));
        }
        let parent_digest = alg.hash_chunk_node(is_string, &levels[lvl][..count]);
        counts[lvl] = 0;
        let mut cur_lvl = lvl + 1;
        let mut carry = parent_digest;
        while cur_lvl < MAX_LEVELS {
            let idx = counts[cur_lvl];
            levels[cur_lvl][idx] = carry;
            counts[cur_lvl] = idx + 1;
            if counts[cur_lvl] < cfg.arity {
                break;
            }
            carry = alg.hash_chunk_node(is_string, &levels[cur_lvl][..cfg.arity]);
            counts[cur_lvl] = 0;
            cur_lvl += 1;
        }
    }

    Err(RuleError::InvalidChunkConfig)
}
