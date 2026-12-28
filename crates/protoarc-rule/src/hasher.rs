// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

use core::marker::PhantomData;

use sha2::Digest as _;

use crate::chunk::{
    TAG_BYTES_CHUNK_LEAF, TAG_BYTES_CHUNK_NODE, TAG_BYTES_ROOT, TAG_COLLECTION,
    TAG_STRING_CHUNK_LEAF, TAG_STRING_CHUNK_NODE, TAG_STRING_ROOT,
};
use crate::collection::{LeafKind, list_chunk_tag, list_node_tag, list_root_tag};
use crate::error::RuleError;
use crate::types::{AlgorithmId, NodeKind, RedactionMode, TreeHash};
use crate::varint::write_varint_u64;
use crate::view::ByteSink;

/// Streaming hasher interface parameterized into `protoarc-rule`.
pub trait RuleHasher: Clone {
    type Digest: AsRef<[u8]> + Copy + Eq + core::fmt::Debug + 'static;
    const ALGORITHM_ID: AlgorithmId;

    fn new() -> Self;
    fn update(&mut self, data: &[u8]);
    fn finalize(self) -> Self::Digest;
}

/// Default built-in SHA-256 [`RuleHasher`].
#[derive(Debug, Clone, Default)]
pub struct Sha256Hasher(sha2::Sha256);

impl RuleHasher for Sha256Hasher {
    type Digest = [u8; 32];
    const ALGORITHM_ID: AlgorithmId = AlgorithmId::SHA256;

    #[inline]
    fn new() -> Self {
        Self(sha2::Sha256::new())
    }

    #[inline]
    fn update(&mut self, data: &[u8]) {
        self.0.update(data);
    }

    #[inline]
    fn finalize(self) -> [u8; 32] {
        self.0.finalize().into()
    }
}

/// BLAKE3 [`RuleHasher`] (32-byte output), [`AlgorithmId::BLAKE3`] (`2`).
///
/// The id is proposed on `quneiform/protoarc#3`; vectors use it until that issue
/// records the assignment.
#[cfg(feature = "blake3")]
#[derive(Debug, Clone, Default)]
pub struct Blake3Hasher(blake3::Hasher);

#[cfg(feature = "blake3")]
impl RuleHasher for Blake3Hasher {
    type Digest = [u8; 32];
    const ALGORITHM_ID: AlgorithmId = AlgorithmId::BLAKE3;

    #[inline]
    fn new() -> Self {
        Self(blake3::Hasher::new())
    }

    #[inline]
    fn update(&mut self, data: &[u8]) {
        self.0.update(data);
    }

    #[inline]
    fn finalize(self) -> [u8; 32] {
        *self.0.finalize().as_bytes()
    }
}

/// Keccak-256 [`RuleHasher`] (32-byte output), [`AlgorithmId::KECCAK256`] (`3`).
///
/// Uses original Keccak-256 padding (domain `0x01`), matching Ethereum and Binary Jolt's
/// Keccak-256 precompile. ProtoArc provides the hash primitive only; Ethereum MPT / RLP
/// encoding belongs in the chain layer.
#[cfg(feature = "keccak256")]
#[derive(Debug, Clone, Default)]
pub struct Keccak256Hasher(sha3::Keccak256);

#[cfg(feature = "keccak256")]
impl RuleHasher for Keccak256Hasher {
    type Digest = [u8; 32];
    const ALGORITHM_ID: AlgorithmId = AlgorithmId::KECCAK256;

    #[inline]
    fn new() -> Self {
        Self(sha3::Keccak256::new())
    }

    #[inline]
    fn update(&mut self, data: &[u8]) {
        self.0.update(data);
    }

    #[inline]
    fn finalize(self) -> [u8; 32] {
        self.0.finalize().into()
    }
}

/// [`ByteSink`] adapter feeding bytes directly into any [`RuleHasher`].
pub struct HasherSink<H: RuleHasher>(pub H);

impl<H: RuleHasher> HasherSink<H> {
    #[inline]
    pub fn new() -> Self {
        Self(H::new())
    }

    #[inline]
    pub fn finalize(self) -> H::Digest {
        self.0.finalize()
    }
}

impl<H: RuleHasher> Default for HasherSink<H> {
    fn default() -> Self {
        Self::new()
    }
}

impl<H: RuleHasher> ByteSink for HasherSink<H> {
    #[inline]
    fn write(&mut self, bytes: &[u8]) -> Result<(), RuleError> {
        self.0.update(bytes);
        Ok(())
    }
}

/// Object-safe 32-byte digest algorithm interface for dynamic multi-algorithm cuts in `protoarc-tree` / `protoarc-wire`.
pub trait HasherAlg: Send + Sync {
    fn algorithm_id(&self) -> AlgorithmId;

    /// Hash raw concatenated slices into a [`TreeHash`].
    fn hash_parts(&self, parts: &[&[u8]]) -> TreeHash;

    /// Hash a node body directly with its [`NodeKind`] domain tag (`tag || body`).
    fn hash_body(&self, kind: NodeKind, body: &[u8]) -> TreeHash {
        self.hash_parts(&[kind.domain_tag(), body])
    }

    /// Hash a single bytes/string chunk leaf (`tag || varint(chunk.len()) || chunk`).
    fn hash_chunk_leaf(&self, is_string: bool, chunk: &[u8]) -> TreeHash {
        let mut len_buf = [0u8; 10];
        let len_len = encode_varint_stack(chunk.len() as u64, &mut len_buf);
        let tag = if is_string {
            TAG_STRING_CHUNK_LEAF
        } else {
            TAG_BYTES_CHUNK_LEAF
        };
        self.hash_parts(&[tag, &len_buf[..len_len], chunk])
    }

    /// Hash an internal chunk-tree node (`tag || varint(children.len()) || child_0 || ...`).
    fn hash_chunk_node(&self, is_string: bool, children: &[TreeHash]) -> TreeHash {
        let mut hdr = [0u8; 10];
        let hdr_len = encode_varint_stack(children.len() as u64, &mut hdr);
        let tag = if is_string {
            TAG_STRING_CHUNK_NODE
        } else {
            TAG_BYTES_CHUNK_NODE
        };
        self.hash_chunk_node_raw(tag, &hdr[..hdr_len], children)
    }

    /// Streaming helper for internal chunk-tree nodes with arbitrary child count.
    fn hash_chunk_node_raw(
        &self,
        tag: &[u8],
        count_varint: &[u8],
        children: &[TreeHash],
    ) -> TreeHash;

    /// Hash the outer length-committed chunk-tree root (`tag || varint(total_len) || inner_root`).
    fn hash_chunk_root(&self, is_string: bool, total_len: usize, inner_root: TreeHash) -> TreeHash {
        let mut len_buf = [0u8; 10];
        let len_len = encode_varint_stack(total_len as u64, &mut len_buf);
        let tag = if is_string {
            TAG_STRING_ROOT
        } else {
            TAG_BYTES_ROOT
        };
        self.hash_parts(&[tag, &len_buf[..len_len], inner_root.as_bytes()])
    }

    /// Hash a collection root (`protoarc:v3:collection || varint(len) || [inner_root]`), the
    /// length-committed root of the bucket-node structures (`MerkleCollection`, `MerkleMap`).
    fn hash_collection_root(
        &self,
        len: usize,
        inner_root: Option<TreeHash>,
    ) -> Result<TreeHash, RuleError> {
        let mut len_buf = [0u8; 10];
        let len_len = encode_varint_stack(len as u64, &mut len_buf);
        match (len, inner_root) {
            (0, None) => Ok(self.hash_parts(&[TAG_COLLECTION, &len_buf[..len_len]])),
            (n, Some(root)) if n > 0 => {
                if root.algorithm_id() != self.algorithm_id() {
                    return Err(RuleError::InvalidAlgorithmId(root.algorithm_id().as_u8()));
                }
                Ok(self.hash_parts(&[TAG_COLLECTION, &len_buf[..len_len], root.as_bytes()]))
            }
            _ => Err(RuleError::InvalidCollectionRoot),
        }
    }

    /// Hash a list collection node (`list node tag || varint(k) || child_0 || ...`) under
    /// `mode`'s tag.
    fn hash_list_node(&self, mode: RedactionMode, children: &[TreeHash]) -> TreeHash {
        let mut hdr = [0u8; 10];
        let hdr_len = encode_varint_stack(children.len() as u64, &mut hdr);
        self.hash_chunk_node_raw(list_node_tag(mode), &hdr[..hdr_len], children)
    }

    /// Hash a mode `NONE` list collection chunk leaf from its body (`varint(n) || value{n}`).
    /// A mode `PLAIN_HASH` chunk leaf is over its elements' digests, built from its body by
    /// `codec::hash_list_chunk_body`.
    fn hash_list_chunk(&self, body: &[u8]) -> TreeHash {
        self.hash_parts(&[list_chunk_tag(RedactionMode::None), body])
    }

    /// Hash a list collection root
    /// (`list root tag || leaf_kind || varint(len) || inner_root`) under `mode`'s tag.
    fn hash_list_root(
        &self,
        mode: RedactionMode,
        kind: LeafKind,
        len: usize,
        inner_root: TreeHash,
    ) -> Result<TreeHash, RuleError> {
        if inner_root.algorithm_id() != self.algorithm_id() {
            return Err(RuleError::InvalidAlgorithmId(
                inner_root.algorithm_id().as_u8(),
            ));
        }
        let mut len_buf = [0u8; 10];
        let len_len = encode_varint_stack(len as u64, &mut len_buf);
        if crate::sim::mutated(crate::sim::Canary::SkipCollectionLengthCommit) {
            return Ok(self.hash_parts(&[
                list_root_tag(mode),
                &[kind as u8],
                inner_root.as_bytes(),
            ]));
        }
        Ok(self.hash_parts(&[
            list_root_tag(mode),
            &[kind as u8],
            &len_buf[..len_len],
            inner_root.as_bytes(),
        ]))
    }
}

/// [`HasherAlg`] implementation backed by any [`RuleHasher`] producing 32-byte digests.
#[derive(Debug, Clone, Copy, Default)]
pub struct RuleHasherAlg<H>(PhantomData<fn() -> H>);

impl<H> RuleHasherAlg<H> {
    pub const fn new() -> Self {
        Self(PhantomData)
    }
}

/// Default SHA-256 [`HasherAlg`] instance.
pub type Sha256Alg = RuleHasherAlg<Sha256Hasher>;

/// BLAKE3 [`HasherAlg`] instance ([`AlgorithmId::BLAKE3`]).
#[cfg(feature = "blake3")]
pub type Blake3Alg = RuleHasherAlg<Blake3Hasher>;

/// Keccak-256 [`HasherAlg`] instance ([`AlgorithmId::KECCAK256`]).
#[cfg(feature = "keccak256")]
pub type Keccak256Alg = RuleHasherAlg<Keccak256Hasher>;

impl<H> HasherAlg for RuleHasherAlg<H>
where
    H: RuleHasher<Digest = [u8; 32]> + Send + Sync,
{
    fn algorithm_id(&self) -> AlgorithmId {
        H::ALGORITHM_ID
    }

    fn hash_parts(&self, parts: &[&[u8]]) -> TreeHash {
        let mut h = H::new();
        for p in parts {
            h.update(p);
        }
        TreeHash::with_algorithm_id(H::ALGORITHM_ID, h.finalize())
    }

    fn hash_chunk_node_raw(
        &self,
        tag: &[u8],
        count_varint: &[u8],
        children: &[TreeHash],
    ) -> TreeHash {
        let mut h = H::new();
        h.update(tag);
        h.update(count_varint);
        for c in children {
            h.update(c.as_bytes());
        }
        TreeHash::with_algorithm_id(H::ALGORITHM_ID, h.finalize())
    }
}

/// Helper to encode a varint into a 10-byte stack buffer, returning bytes written.
#[inline]
pub(crate) fn encode_varint_stack(v: u64, buf: &mut [u8; 10]) -> usize {
    struct StackSink<'a> {
        buf: &'a mut [u8; 10],
        pos: usize,
    }
    impl ByteSink for StackSink<'_> {
        fn write(&mut self, bytes: &[u8]) -> Result<(), RuleError> {
            let end = self.pos + bytes.len();
            self.buf[self.pos..end].copy_from_slice(bytes);
            self.pos = end;
            Ok(())
        }
    }
    let mut s = StackSink { buf, pos: 0 };
    let _ = write_varint_u64(v, &mut s);
    s.pos
}

#[cfg(all(test, feature = "keccak256"))]
mod tests {
    use super::*;
    use crate::types::HashAlgorithm;

    #[test]
    fn keccak256_matches_canonical_empty_and_abc_vectors() {
        // Canonical Keccak-256("") (Ethereum / Binary Jolt, original 0x01 padding, not SHA3-256).
        let empty = Keccak256Alg::new().hash_parts(&[]);
        assert_eq!(empty.algorithm_id(), AlgorithmId::KECCAK256);
        assert_eq!(empty.try_algorithm(), Some(HashAlgorithm::Keccak256));
        assert_eq!(HashAlgorithm::Keccak256.as_str(), "keccak256");
        assert_eq!(
            *empty.as_bytes(),
            [
                0xc5, 0xd2, 0x46, 0x01, 0x86, 0xf7, 0x23, 0x3c, 0x92, 0x7e, 0x7d, 0xb2, 0xdc, 0xc7,
                0x03, 0xc0, 0xe5, 0x00, 0xb6, 0x53, 0xca, 0x82, 0x27, 0x3b, 0x7b, 0xfa, 0xd8, 0x04,
                0x5d, 0x85, 0xa4, 0x70,
            ]
        );

        // Canonical Keccak-256("abc").
        let abc = Keccak256Alg::new().hash_parts(&[b"a", b"bc"]);
        assert_eq!(
            *abc.as_bytes(),
            [
                0x4e, 0x03, 0x65, 0x7a, 0xea, 0x45, 0xa9, 0x4f, 0xc7, 0xd4, 0x7b, 0xa8, 0x26, 0xc8,
                0xd6, 0x67, 0xc0, 0xd1, 0xe6, 0xe3, 0x3a, 0x64, 0xa0, 0x36, 0xec, 0x44, 0xf5, 0x8f,
                0xa1, 0x2d, 0x6c, 0x45,
            ]
        );
    }
}
