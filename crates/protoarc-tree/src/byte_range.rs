// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! ProtoArc 0.7 byte-range chunk-tree cache and proof construction.
//!
//! [`BytesChunkLevels`] retains every level of a `bytes` / `string` chunk tree
//! (`protoarc:v3:bytes` / `protoarc:v3:string`) so callers can:
//! - construct minimal [`ByteRangeProof`]s opening only the chunks intersecting a requested
//!   [`ByteRange`] plus `O(log N)` left/right sibling digests per level; and
//! - apply same-length or length-changing byte-slice edits while rehashing only the dirty
//!   chunks and their ancestor spine.

use protoarc_rule::{
    ByteRange, ByteRangeProof, ChunkLevelSiblings, ChunkTreeConfig, HasherAlg, TreeHash,
};

use crate::node::ArcError;

/// Retained levels of a `bytes` or `string` chunk tree (`PA3L` / `PA3I` / `PA3R`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BytesChunkLevels {
    is_string: bool,
    total_len: usize,
    cfg: ChunkTreeConfig,
    /// `levels[0]` are chunk leaf digests; `levels.last()` has length 1 (the inner root).
    levels: Vec<Vec<TreeHash>>,
    root: TreeHash,
}

impl BytesChunkLevels {
    /// Build every level of the chunk tree over `bytes` under `alg` and `cfg`.
    pub fn build(
        bytes: &[u8],
        is_string: bool,
        cfg: ChunkTreeConfig,
        alg: &dyn HasherAlg,
    ) -> Result<Self, ArcError> {
        cfg.validate()?;
        let leaves: Vec<TreeHash> = if bytes.is_empty() {
            vec![alg.hash_chunk_leaf(is_string, &[])]
        } else {
            bytes
                .chunks(cfg.chunk_size)
                .map(|c| alg.hash_chunk_leaf(is_string, c))
                .collect()
        };
        let mut levels = Vec::new();
        levels.push(leaves);
        while levels.last().expect("non-empty levels").len() > 1 {
            let prev = levels.last().expect("non-empty levels");
            let mut next = Vec::with_capacity(prev.len().div_ceil(cfg.arity));
            for group in prev.chunks(cfg.arity) {
                next.push(alg.hash_chunk_node(is_string, group));
            }
            levels.push(next);
        }
        let inner = levels.last().expect("non-empty levels")[0];
        let root = alg.hash_chunk_root(is_string, bytes.len(), inner);
        Ok(Self {
            is_string,
            total_len: bytes.len(),
            cfg,
            levels,
            root,
        })
    }

    /// Total byte length committed by this chunk tree.
    pub fn total_len(&self) -> usize {
        self.total_len
    }

    /// Whether this tree uses `string` (`true`) or `bytes` (`false`) domain tags.
    pub fn is_string(&self) -> bool {
        self.is_string
    }

    /// Chunk-tree configuration.
    pub fn chunk_config(&self) -> ChunkTreeConfig {
        self.cfg
    }

    /// Domain-separated root [`TreeHash`] (`protoarc:v3:bytes` or `protoarc:v3:string`).
    pub fn root_hash(&self) -> TreeHash {
        self.root
    }

    /// Construct a [`ByteRangeProof`] for `requested` against `bytes` (whose length must equal
    /// `self.total_len()`).
    pub fn prove_range(
        &self,
        bytes: &[u8],
        requested: ByteRange,
    ) -> Result<ByteRangeProof<TreeHash>, ArcError> {
        if bytes.len() != self.total_len {
            return Err(ArcError::DecodeBlock(format!(
                "BytesChunkLevels length mismatch: expected {}, got {}",
                self.total_len,
                bytes.len()
            )));
        }
        let chunk_size = self.cfg.chunk_size;
        let arity = self.cfg.arity;
        let num_leaves = self.levels[0].len();
        let req = requested.resolve(self.total_len);
        let (first_chunk, last_chunk_excl) = if req.is_empty() {
            let idx = (req.start / chunk_size).min(num_leaves - 1);
            (idx, idx + 1)
        } else {
            let first = req.start / chunk_size;
            let last_excl = req.end.div_ceil(chunk_size);
            (first, last_excl)
        };
        let opened_start = (first_chunk * chunk_size) as u64;
        let opened_end = (last_chunk_excl * chunk_size).min(self.total_len) as u64;

        let mut chunks = Vec::with_capacity(last_chunk_excl - first_chunk);
        for c_idx in first_chunk..last_chunk_excl {
            let c_start = c_idx * chunk_size;
            let c_end = (c_start + chunk_size).min(self.total_len);
            chunks.push(bytes[c_start..c_end].to_vec());
        }

        let mut level_sibs = Vec::with_capacity(self.levels.len().saturating_sub(1));
        let mut win_start = first_chunk;
        let mut win_end = last_chunk_excl;
        for level in &self.levels[..self.levels.len() - 1] {
            let level_count = level.len();
            let group_start = (win_start / arity) * arity;
            let group_end = (((win_end - 1) / arity) * arity + arity).min(level_count);
            let left = level[group_start..win_start].to_vec();
            let right = level[win_end..group_end].to_vec();
            level_sibs.push(ChunkLevelSiblings { left, right });
            win_start = group_start / arity;
            win_end = (group_end - 1) / arity + 1;
        }

        Ok(ByteRangeProof {
            is_string: self.is_string,
            total_len: self.total_len as u64,
            requested,
            opened: ByteRange::bounded(opened_start, opened_end),
            inline: false,
            chunks,
            levels: level_sibs,
        })
    }

    /// Overwrite `bytes[start..start + replacement.len()]` in-place and incrementally rehash
    /// ONLY the touched chunks and their ancestor spine.
    ///
    /// Returns the updated root [`TreeHash`] and the number of leaf chunks rehashed.
    pub fn update_in_place(
        &mut self,
        bytes: &mut [u8],
        start: usize,
        replacement: &[u8],
        alg: &dyn HasherAlg,
    ) -> Result<(TreeHash, usize), ArcError> {
        if bytes.len() != self.total_len {
            return Err(ArcError::DecodeBlock(format!(
                "BytesChunkLevels length mismatch: expected {}, got {}",
                self.total_len,
                bytes.len()
            )));
        }
        let end = start.checked_add(replacement.len()).ok_or_else(|| {
            ArcError::DecodeBlock("byte-range update offset overflow".to_string())
        })?;
        if end > bytes.len() {
            return Err(ArcError::DecodeBlock(format!(
                "byte-range update {start}..{end} exceeds length {}",
                bytes.len()
            )));
        }
        if replacement.is_empty() {
            return Ok((self.root, 0));
        }
        bytes[start..end].copy_from_slice(replacement);

        let chunk_size = self.cfg.chunk_size;
        let arity = self.cfg.arity;
        let first_chunk = start / chunk_size;
        let last_chunk_excl = end.div_ceil(chunk_size);
        let dirty_leaves = last_chunk_excl - first_chunk;

        for c_idx in first_chunk..last_chunk_excl {
            let c_start = c_idx * chunk_size;
            let c_end = (c_start + chunk_size).min(self.total_len);
            self.levels[0][c_idx] = alg.hash_chunk_leaf(self.is_string, &bytes[c_start..c_end]);
        }

        let mut lo = first_chunk;
        let mut hi = last_chunk_excl;
        for lvl in 1..self.levels.len() {
            let parent_lo = lo / arity;
            let parent_hi = (hi - 1) / arity + 1;
            let (below, above) = self.levels.split_at_mut(lvl);
            let prev = &below[lvl - 1];
            let cur = &mut above[0];
            for (offset, slot) in cur[parent_lo..parent_hi].iter_mut().enumerate() {
                let p_idx = parent_lo + offset;
                let c_lo = p_idx * arity;
                let c_hi = (c_lo + arity).min(prev.len());
                *slot = alg.hash_chunk_node(self.is_string, &prev[c_lo..c_hi]);
            }
            lo = parent_lo;
            hi = parent_hi;
        }

        let inner = self.levels.last().expect("non-empty levels")[0];
        self.root = alg.hash_chunk_root(self.is_string, self.total_len, inner);
        Ok((self.root, dirty_leaves))
    }
}

/// Construct a [`ByteRangeProof`] for `requested` inside `bytes` (either inline when
/// `bytes.len() <= cfg.inline_bytes_threshold`, or chunk-tree backed otherwise).
pub fn prove_bytes_range(
    bytes: &[u8],
    is_string: bool,
    requested: ByteRange,
    cfg: &ChunkTreeConfig,
    alg: &dyn HasherAlg,
) -> Result<ByteRangeProof<TreeHash>, ArcError> {
    cfg.validate()?;
    if bytes.len() <= cfg.inline_bytes_threshold {
        if is_string && core::str::from_utf8(bytes).is_err() {
            return Err(ArcError::DecodeBlock(
                "invalid UTF-8 for string byte-range proof".to_string(),
            ));
        }
        return Ok(ByteRangeProof {
            is_string,
            total_len: bytes.len() as u64,
            requested,
            opened: ByteRange::bounded(0, bytes.len() as u64),
            inline: true,
            chunks: vec![bytes.to_vec()],
            levels: Vec::new(),
        });
    }
    let levels = BytesChunkLevels::build(bytes, is_string, *cfg, alg)?;
    levels.prove_range(bytes, requested)
}
