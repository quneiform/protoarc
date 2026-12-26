// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Proving a byte range inside protoarc's `bytes` chunk tree, and keeping such a tree up to
//! date as its bytes change.
//!
//! The tree is the one [`protoarc_rule::hash_bytes_chunk_tree_dyn`] hashes: chunks of
//! `chunk_size` bytes, the last one shorter when the length does not divide, then nodes over
//! `arity` children, the last one again over fewer, until one digest is left. The root hashes
//! that digest with the total length. An empty value has one empty chunk.
//!
//! A total length and a [`ChunkTreeConfig`] therefore fix the whole shape. [`verify_range`]
//! computes it from those two and compares everything a proof supplies with it.

use core::ops::Range;

use protoarc_rule::{AlgorithmId, ChunkTreeConfig, HasherAlg, RuleError, TreeHash};

use crate::span::{Refusal, StarPath};

fn refuse(at: u64, why: impl Into<String>) -> Refusal {
    Refusal {
        at,
        path: StarPath::default(),
        why: why.into(),
    }
}

fn same_algorithm(at: u64, expected: AlgorithmId, found: AlgorithmId) -> Result<(), Refusal> {
    if expected == found {
        Ok(())
    } else {
        Err(refuse(
            at,
            format!("hash algorithm {found} where {expected} is expected"),
        ))
    }
}

/// What a total length and a configuration fix about a tree.
#[derive(Clone, Debug)]
struct Shape {
    total_len: u64,
    chunk_size: u64,
    /// As the hasher groups children.
    arity: usize,
    /// Digests per level, leaves first. The last is 1. At most 65 entries, since every level
    /// is at most half of the one below, rounded up.
    counts: Vec<u64>,
}

impl Shape {
    fn new(total_len: u64, cfg: &ChunkTreeConfig) -> Result<Self, RuleError> {
        cfg.validate()?;
        let chunk_size = cfg.chunk_size as u64;
        let mut count = total_len.div_ceil(chunk_size).max(1);
        let mut counts = vec![count];
        while count > 1 {
            count = count.div_ceil(cfg.arity as u64);
            counts.push(count);
        }
        Ok(Self {
            total_len,
            chunk_size,
            arity: cfg.arity,
            counts,
        })
    }

    /// The bytes that chunk `index` holds. `index` is below the number of chunks, so the
    /// start is at most `total_len`.
    fn chunk(&self, index: u64) -> Range<u64> {
        let start = index * self.chunk_size;
        start..start.saturating_add(self.chunk_size).min(self.total_len)
    }

    /// The digests beside `window` on `level` that its parents also cover: those to its left,
    /// then those to its right. `window` is not empty and lies inside the level.
    fn siblings(&self, level: usize, window: &Range<u64>) -> (Range<u64>, Range<u64>) {
        let arity = self.arity as u64;
        let first = window.start / arity * arity;
        let end = ((window.end - 1) / arity * arity)
            .saturating_add(arity)
            .min(self.counts[level]);
        (first..window.start, window.end..end)
    }

    /// The parents of `window`, on the level above.
    fn parents(&self, window: &Range<u64>) -> Range<u64> {
        let arity = self.arity as u64;
        window.start / arity..(window.end - 1) / arity + 1
    }
}

/// Every level of a `bytes` chunk tree, so that a range can be proven, or some chunks
/// replaced, without hashing the rest again.
#[derive(Clone, Debug)]
pub struct ChunkLevels {
    shape: Shape,
    /// The digests of each level one after another, leaves first.
    digests: Vec<TreeHash>,
    /// Where each level starts in `digests`.
    starts: Vec<usize>,
    root: TreeHash,
}

impl ChunkLevels {
    /// Hash `bytes` into a tree, keeping every level.
    pub fn build(
        alg: &dyn HasherAlg,
        bytes: &[u8],
        cfg: &ChunkTreeConfig,
    ) -> Result<Self, RuleError> {
        let shape = Shape::new(bytes.len() as u64, cfg)?;
        let mut digests: Vec<TreeHash> = if bytes.is_empty() {
            vec![alg.hash_chunk_leaf(false, &[])]
        } else {
            bytes
                .chunks(cfg.chunk_size)
                .map(|chunk| alg.hash_chunk_leaf(false, chunk))
                .collect()
        };
        let mut starts = vec![0];
        let mut below = 0..digests.len();
        while below.len() > 1 {
            let level: Vec<TreeHash> = digests[below.clone()]
                .chunks(cfg.arity)
                .map(|group| alg.hash_chunk_node(false, group))
                .collect();
            below = below.end..below.end + level.len();
            starts.push(below.start);
            digests.extend(level);
        }
        let root = alg.hash_chunk_root(false, bytes.len(), digests[below.start]);
        Ok(Self {
            shape,
            digests,
            starts,
            root,
        })
    }

    /// The root, equal to [`protoarc_rule::hash_bytes_chunk_tree_dyn`]'s over the same bytes.
    pub fn root(&self) -> TreeHash {
        self.root
    }

    /// Prove the chunks that cover `range` of `bytes`, the bytes this tree is over.
    ///
    /// The chunks are hashed again with `alg` to compare them with the tree. Refuses another
    /// hash algorithm than the tree's, an empty range, one that runs past the end, and `bytes`
    /// whose length or whose covering chunks are not what the tree holds. Bytes outside those
    /// chunks do not enter the proof and are not compared.
    pub fn prove(
        &self,
        alg: &dyn HasherAlg,
        bytes: &[u8],
        range: Range<u64>,
    ) -> Result<RangeProof, Refusal> {
        same_algorithm(0, self.root.algorithm_id(), alg.algorithm_id())?;
        let total_len = self.shape.total_len;
        if range.start >= range.end {
            return Err(refuse(range.start, "the range is empty"));
        }
        if range.end > total_len {
            return Err(refuse(
                range.start.max(total_len),
                format!("the range runs past the end of {total_len} bytes"),
            ));
        }
        let given = bytes.len() as u64;
        if given != total_len {
            return Err(refuse(
                given.min(total_len),
                format!("{given} bytes given for a tree over {total_len}"),
            ));
        }

        let first_chunk = range.start / self.shape.chunk_size;
        let mut window = first_chunk..(range.end - 1) / self.shape.chunk_size + 1;
        let mut chunks = Vec::new();
        for index in window.clone() {
            let held = self.shape.chunk(index);
            let chunk = &bytes[held.start as usize..held.end as usize];
            if alg.hash_chunk_leaf(false, chunk) != self.digest(0, index) {
                return Err(refuse(
                    held.start,
                    format!("chunk {index} is not the one the tree was built or updated with"),
                ));
            }
            chunks.push(chunk.to_vec());
        }
        let mut levels = Vec::new();
        for level in 0..self.shape.counts.len() - 1 {
            let (left, right) = self.shape.siblings(level, &window);
            levels.push(
                left.chain(right)
                    .map(|index| (index, self.digest(level, index)))
                    .collect(),
            );
            window = self.shape.parents(&window);
        }
        Ok(RangeProof {
            total_len,
            first_chunk,
            chunks,
            levels,
        })
    }

    /// Replace whole chunks, given as (index, new bytes) in any order, and hash again only
    /// their ancestors, each once.
    ///
    /// Refuses another hash algorithm than the tree's, an index past the last chunk, an index
    /// given twice, and a chunk of another length than that position holds. A refusal leaves
    /// the tree unchanged. The length of the value never changes.
    pub fn update(&mut self, alg: &dyn HasherAlg, chunks: &[(u64, &[u8])]) -> Result<(), Refusal> {
        same_algorithm(0, self.root.algorithm_id(), alg.algorithm_id())?;
        let count = self.shape.counts[0];
        for &(index, chunk) in chunks {
            if index >= count {
                return Err(refuse(
                    self.shape.total_len,
                    format!("chunk {index} is past the last of {count}"),
                ));
            }
            let held = self.shape.chunk(index);
            if chunk.len() as u64 != held.end - held.start {
                return Err(refuse(
                    held.start,
                    format!(
                        "chunk {index} holds {} bytes, not {}",
                        held.end - held.start,
                        chunk.len()
                    ),
                ));
            }
        }
        let mut changed: Vec<u64> = chunks.iter().map(|&(index, _)| index).collect();
        changed.sort_unstable();
        if let Some(pair) = changed.windows(2).find(|pair| pair[0] == pair[1]) {
            return Err(refuse(
                self.shape.chunk(pair[0]).start,
                format!("chunk {} is given twice", pair[0]),
            ));
        }
        if changed.is_empty() {
            return Ok(());
        }

        // Nothing below refuses.
        for &(index, chunk) in chunks {
            self.digests[index as usize] = alg.hash_chunk_leaf(false, chunk);
        }
        let arity = self.shape.arity;
        for level in 1..self.starts.len() {
            for index in &mut changed {
                *index /= arity as u64;
            }
            changed.dedup();
            let (below, here) = (self.starts[level - 1], self.starts[level]);
            for &index in &changed {
                let first = below + index as usize * arity;
                let end = first.saturating_add(arity).min(here);
                self.digests[here + index as usize] =
                    alg.hash_chunk_node(false, &self.digests[first..end]);
            }
        }
        let top = self.digests[self.digests.len() - 1];
        self.root = alg.hash_chunk_root(false, self.shape.total_len as usize, top);
        Ok(())
    }

    fn digest(&self, level: usize, index: u64) -> TreeHash {
        self.digests[self.starts[level] + index as usize]
    }
}

/// Whole chunks of a value and the digests that lead from them to its root.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RangeProof {
    /// Length of the whole value.
    pub total_len: u64,
    /// Index of the first of `chunks`; the others follow it.
    pub first_chunk: u64,
    pub chunks: Vec<Vec<u8>>,
    /// For each level below the top one, leaves first: the (index, digest) of every digest
    /// that the parents of the proven ones also cover, in ascending order. Empty for a level
    /// where there are none.
    pub levels: Vec<Vec<(u64, TreeHash)>>,
}

impl RangeProof {
    /// Convert this ArcStar chunk-tree [`RangeProof`] into a canonical `no_std`
    /// [`protoarc_rule::ByteRangeProof`] verifiable by [`protoarc_rule::verify_byte_range_proof`].
    pub fn to_protoarc_byte_range_proof(
        &self,
        cfg: &ChunkTreeConfig,
        requested: protoarc_rule::ByteRange,
    ) -> Result<protoarc_rule::ByteRangeProof<TreeHash>, Refusal> {
        let shape = Shape::new(self.total_len, cfg).map_err(|e| refuse(0, e.to_string()))?;
        if self.chunks.is_empty() {
            return Err(refuse(0, "the proof has no chunks"));
        }
        let end_chunk = self
            .first_chunk
            .checked_add(self.chunks.len() as u64)
            .ok_or_else(|| refuse(self.total_len, "chunk index overflow"))?;
        let opened_start = self.first_chunk * shape.chunk_size;
        let opened_end = (end_chunk * shape.chunk_size).min(self.total_len);
        let mut window = self.first_chunk..end_chunk;
        let mut levels = Vec::with_capacity(self.levels.len());
        for level_entries in &self.levels {
            let mut left = Vec::new();
            let mut right = Vec::new();
            for &(idx, digest) in level_entries {
                if idx < window.start {
                    left.push(digest);
                } else {
                    right.push(digest);
                }
            }
            levels.push(protoarc_rule::ChunkLevelSiblings { left, right });
            window = shape.parents(&window);
        }
        Ok(protoarc_rule::ByteRangeProof {
            is_string: false,
            total_len: self.total_len,
            requested,
            opened: protoarc_rule::ByteRange::bounded(opened_start, opened_end),
            inline: false,
            chunks: self.chunks.clone(),
            levels,
        })
    }

    /// Convert a chunk-tree-backed [`protoarc_rule::ByteRangeProof`] (`!inline && !is_string`)
    /// into an ArcStar [`RangeProof`].
    pub fn from_protoarc_byte_range_proof(
        proof: &protoarc_rule::ByteRangeProof<TreeHash>,
        cfg: &ChunkTreeConfig,
    ) -> Result<Self, Refusal> {
        if proof.inline || proof.is_string {
            return Err(refuse(
                0,
                "ArcStar RangeProof requires a non-inline bytes chunk-tree proof",
            ));
        }
        let shape = Shape::new(proof.total_len, cfg).map_err(|e| refuse(0, e.to_string()))?;
        if proof.chunks.is_empty() || !proof.opened.start.is_multiple_of(shape.chunk_size) {
            return Err(refuse(
                proof.opened.start,
                "opened range is not chunk-aligned",
            ));
        }
        let first_chunk = proof.opened.start / shape.chunk_size;
        let end_chunk = first_chunk
            .checked_add(proof.chunks.len() as u64)
            .ok_or_else(|| refuse(proof.total_len, "chunk index overflow"))?;
        if proof.levels.len() != shape.counts.len().saturating_sub(1) {
            return Err(refuse(0, "chunk proof level count mismatch"));
        }
        let mut window = first_chunk..end_chunk;
        let mut levels = Vec::with_capacity(proof.levels.len());
        for (level, sibs) in proof.levels.iter().enumerate() {
            let (left_idx, right_idx) = shape.siblings(level, &window);
            if sibs.left.len() as u64 != left_idx.end - left_idx.start
                || sibs.right.len() as u64 != right_idx.end - right_idx.start
            {
                return Err(refuse(0, "chunk sibling count mismatch"));
            }
            let mut entries = Vec::with_capacity(sibs.left.len() + sibs.right.len());
            for (idx, &d) in left_idx.zip(&sibs.left) {
                entries.push((idx, d));
            }
            for (idx, &d) in right_idx.zip(&sibs.right) {
                entries.push((idx, d));
            }
            levels.push(entries);
            window = shape.parents(&window);
        }
        Ok(Self {
            total_len: proof.total_len,
            first_chunk,
            chunks: proof.chunks.clone(),
            levels,
        })
    }
}

/// Bytes shown to be in a value: whole chunks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProvenBytes {
    /// Position of the first byte in the value.
    pub at: u64,
    pub bytes: Vec<u8>,
}

/// Check `proof` against `root` and return the bytes it proves.
///
/// `root` must be the root of a chunk tree, from [`ChunkLevels::root`] or
/// [`protoarc_rule::hash_bytes_chunk_tree_dyn`], and never the hash of an inline value, such as
/// [`protoarc_rule::hash_bytes_value`] returns up to `inline_bytes_threshold`. protoarc hashes
/// an inline value as `tag, length, bytes` and a chunk tree's root as `tag, length, top digest`,
/// with the same tag, so at length 32 the two coincide: the hash of an inline 32-byte value that
/// equals the leaf digest of 32 other bytes is also the root over those other bytes, and they
/// would verify here. This function cannot tell which kind of hash it is given.
///
/// `cfg` and `root` are the verifier's own; nothing in `proof` is trusted. The caller compares
/// [`ProvenBytes`] with the range it asked about: a valid proof of other chunks also verifies.
///
/// `proof.total_len` is only known to be right once the root matches. Until then it is used to
/// compute the shape, in at most 65 steps, and the work and memory are bounded by the size of
/// the proof. Refusals about a digest are `at` the first proven byte.
pub fn verify_range(
    alg: &dyn HasherAlg,
    cfg: &ChunkTreeConfig,
    root: &TreeHash,
    proof: &RangeProof,
) -> Result<ProvenBytes, Refusal> {
    same_algorithm(0, root.algorithm_id(), alg.algorithm_id())?;
    let shape = Shape::new(proof.total_len, cfg).map_err(|e| refuse(0, e.to_string()))?;
    let total_len = usize::try_from(proof.total_len)
        .map_err(|_| refuse(proof.total_len, "the length does not fit this platform"))?;
    if total_len == 0 {
        return Err(refuse(0, "an empty value has no bytes to prove"));
    }

    if proof.chunks.is_empty() {
        return Err(refuse(0, "the proof has no chunks"));
    }
    let count = shape.counts[0];
    let end = proof
        .first_chunk
        .checked_add(proof.chunks.len() as u64)
        .filter(|&end| end <= count)
        .ok_or_else(|| {
            refuse(
                proof.total_len,
                format!(
                    "{} chunks from {} run past the last of {count}",
                    proof.chunks.len(),
                    proof.first_chunk
                ),
            )
        })?;
    let mut window = proof.first_chunk..end;
    let at = shape.chunk(window.start).start;
    for (index, chunk) in window.clone().zip(&proof.chunks) {
        let held = shape.chunk(index);
        if chunk.len() as u64 != held.end - held.start {
            return Err(refuse(
                held.start,
                format!(
                    "chunk {index} holds {} bytes, not {}",
                    held.end - held.start,
                    chunk.len()
                ),
            ));
        }
    }
    let height = shape.counts.len() - 1;
    if proof.levels.len() != height {
        return Err(refuse(
            at,
            format!(
                "the proof has {} levels of siblings, not {height}",
                proof.levels.len()
            ),
        ));
    }

    let mut digests: Vec<TreeHash> = proof
        .chunks
        .iter()
        .map(|chunk| alg.hash_chunk_leaf(false, chunk))
        .collect();
    for (level, siblings) in proof.levels.iter().enumerate() {
        let (left, right) = shape.siblings(level, &window);
        let before = left.end - left.start;
        let needed = before + (right.end - right.start);
        if siblings.len() as u64 != needed {
            return Err(refuse(
                at,
                format!(
                    "level {level} has {} siblings, not {needed}",
                    siblings.len()
                ),
            ));
        }
        for (&(index, digest), expected) in siblings.iter().zip(left.chain(right)) {
            if index != expected {
                return Err(refuse(
                    at,
                    format!("level {level} has sibling {index} where {expected} belongs"),
                ));
            }
            // A parent hashes its children's bytes, not their algorithm.
            same_algorithm(at, alg.algorithm_id(), digest.algorithm_id())?;
        }
        // `before` is at most the number of siblings, so it fits.
        let (left, right) = siblings.split_at(before as usize);
        // Starts and ends where a parent's children do.
        let row: Vec<TreeHash> = left
            .iter()
            .map(|&(_, digest)| digest)
            .chain(digests)
            .chain(right.iter().map(|&(_, digest)| digest))
            .collect();
        digests = row
            .chunks(shape.arity)
            .map(|group| alg.hash_chunk_node(false, group))
            .collect();
        window = shape.parents(&window);
    }
    // The top level holds one digest, so one is left.
    let [top] = digests[..] else {
        return Err(refuse(at, "the proof does not lead to one digest"));
    };
    if alg.hash_chunk_root(false, total_len, top) != *root {
        return Err(refuse(at, "the proof does not lead to the root"));
    }
    Ok(ProvenBytes {
        at,
        bytes: proof.chunks.concat(),
    })
}

/// The proof's size in bytes: its chunks, 40 for each sibling (index and digest), and 16 for
/// the length and the first chunk's index.
pub fn range_proof_size(proof: &RangeProof) -> usize {
    let chunks: usize = proof.chunks.iter().map(Vec::len).sum();
    let siblings: usize = proof.levels.iter().map(Vec::len).sum();
    chunks + 40 * siblings + 16
}
