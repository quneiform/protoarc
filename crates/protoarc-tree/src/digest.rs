// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

pub use protoarc_rule::{
    AlgorithmId, ChunkTreeConfig, HashAlgorithm, HasherAlg, NodeKind, RuleHasher, RuleHasherAlg,
    Sha256Alg, Sha256Hasher, TreeHash,
};

#[cfg(feature = "blake3")]
pub use protoarc_rule::{Blake3Alg, Blake3Hasher};

#[cfg(feature = "keccak256")]
pub use protoarc_rule::{Keccak256Alg, Keccak256Hasher};

/// Provisional chunk-tree configuration used by convenience constructors in `protoarc-tree`.
///
/// The three constants (`inline_bytes_threshold`, `chunk_size`, `arity`) remain **unsettled**
/// in `protoarc-rule` per `quneiform/protoarc#3`; callers requiring specific parameters should
/// supply an explicit [`ChunkTreeConfig`] via [`crate::ProtoNode::with_chunk_config`].
pub const fn provisional_chunk_config() -> ChunkTreeConfig {
    ChunkTreeConfig {
        inline_bytes_threshold: 256,
        chunk_size: 4096,
        arity: 4,
    }
}

/// Convenience helper computing the SHA-256 [`TreeHash`] of a `bytes` value under
/// [`provisional_chunk_config`].
pub fn hash_bytes_leaf(bytes: &[u8]) -> TreeHash {
    protoarc_rule::hash_bytes_leaf(bytes, &provisional_chunk_config())
        .expect("provisional chunk config is valid")
}

/// Convenience helper computing the SHA-256 [`TreeHash`] of a `string` value under
/// [`provisional_chunk_config`].
pub fn hash_string_leaf(s: &str) -> TreeHash {
    protoarc_rule::hash_string_leaf(s, &provisional_chunk_config())
        .expect("provisional chunk config is valid")
}

/// Convenience helper computing the SHA-256 collection root [`TreeHash`].
pub fn hash_collection_root(len: usize, root_hash: Option<TreeHash>) -> TreeHash {
    protoarc_rule::hash_collection_root(len, root_hash)
        .expect("valid collection root (len, root_hash) pair")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Root compatibility lock for ProtoArc 0.5: changing `inline_bytes_threshold` from 256
    /// shifts 257..=4096-byte payloads between `BytesInline` (`0x09`) and `BytesTree` (`0x0A`),
    /// silently altering every existing v0.4 `PARC3` root.
    #[test]
    fn provisional_chunk_config_is_locked_for_v04_root_compatibility() {
        assert_eq!(
            provisional_chunk_config(),
            ChunkTreeConfig {
                inline_bytes_threshold: 256,
                chunk_size: 4096,
                arity: 4,
            }
        );
    }
}
