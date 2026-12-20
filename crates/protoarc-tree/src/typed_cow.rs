// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Promoted compiled COW reference (`TypedNodeRef<T>`) and cached-hash node wrapper (`CachedNode<T>`).
//!
//! Spiked in `compiled_spike` (`10.90x` speedup and `5.30x` peak-heap reduction over `ProtoArc`
//! on 64 retained forks). Intended for hot in-memory trees in [`RedactionMode::None`] with
//! inline/hot lists; depends only on `protoarc-rule` and [`ColdRef`].

use std::sync::{Arc, OnceLock};

use protoarc_rule::{
    AlgorithmId, ChunkTreeConfig, FieldVisitor, HasherAlg, NodeKind, NodeView, RedactionMode,
    RuleError, TreeHash, UnknownVisitor, hash_node_dyn,
};

use crate::digest::provisional_chunk_config;
use crate::node::ColdRef;

/// Typed hot-or-cold node reference enabling `Arc`-shared COW on generated protobuf structs
/// without requiring `T: Clone`.
#[derive(Debug, PartialEq, Eq)]
pub enum TypedNodeRef<T> {
    Hot(Arc<T>),
    Cold(ColdRef),
}

impl<T> Clone for TypedNodeRef<T> {
    #[inline]
    fn clone(&self) -> Self {
        match self {
            Self::Hot(arc) => Self::Hot(Arc::clone(arc)),
            Self::Cold(cold) => Self::Cold(cold.clone()),
        }
    }
}

impl<T> TypedNodeRef<T> {
    /// Wrap a typed node value as a shared `Hot` reference.
    #[inline]
    pub fn hot(value: T) -> Self {
        Self::Hot(Arc::new(value))
    }

    /// Wrap an existing `Arc<T>` as a `Hot` reference.
    #[inline]
    pub fn from_arc(arc: Arc<T>) -> Self {
        Self::Hot(arc)
    }

    /// Wrap a cold reference.
    #[inline]
    pub const fn cold(cold: ColdRef) -> Self {
        Self::Cold(cold)
    }

    /// Borrow the hot inner value, or `None` if cold.
    #[inline]
    pub fn as_hot(&self) -> Option<&T> {
        match self {
            Self::Hot(arc) => Some(arc),
            Self::Cold(_) => None,
        }
    }

    /// Borrow the cold reference, or `None` if hot.
    #[inline]
    pub const fn as_cold(&self) -> Option<&ColdRef> {
        match self {
            Self::Hot(_) => None,
            Self::Cold(cold) => Some(cold),
        }
    }

    /// Borrow a cloneable hot inner value cleanly via copy-on-write when exclusive ownership
    /// is unavailable.
    #[inline]
    pub fn make_mut(&mut self) -> Option<&mut T>
    where
        T: Clone,
    {
        match self {
            Self::Hot(arc) => Some(Arc::make_mut(arc)),
            Self::Cold(_) => None,
        }
    }

    /// Returns `true` if both `Hot` variants point to the exact same `Arc` allocation.
    #[inline]
    pub fn ptr_eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Hot(a), Self::Hot(b)) => Arc::ptr_eq(a, b),
            _ => false,
        }
    }
}

/// Immutable COW node wrapper pairing a generated message `T` with a lazy `OnceLock<TreeHash>`
/// cache for default SHA-256 [`RedactionMode::None`] v3 commitments over hot trees.
#[derive(Debug)]
pub struct CachedNode<T> {
    inner: T,
    sha256_cache: OnceLock<TreeHash>,
}

impl<T: Clone> Clone for CachedNode<T> {
    fn clone(&self) -> Self {
        let sha256_cache = OnceLock::new();
        if let Some(&h) = self.sha256_cache.get() {
            let _ = sha256_cache.set(h);
        }
        Self {
            inner: self.inner.clone(),
            sha256_cache,
        }
    }
}

impl<T: PartialEq> PartialEq for CachedNode<T> {
    fn eq(&self, other: &Self) -> bool {
        self.inner == other.inner
    }
}

impl<T: Eq> Eq for CachedNode<T> {}

impl<T> CachedNode<T> {
    /// Wrap a compiled message node with an empty hash cache.
    #[inline]
    pub const fn new(inner: T) -> Self {
        Self {
            inner,
            sha256_cache: OnceLock::new(),
        }
    }

    /// Borrow the underlying compiled message.
    #[inline]
    pub const fn inner(&self) -> &T {
        &self.inner
    }

    /// Consume the wrapper and return the underlying compiled message.
    #[inline]
    pub fn into_inner(self) -> T {
        self.inner
    }

    /// Return the cached provisional SHA-256 `RedactionMode::None` `TreeHash`, if computed.
    #[inline]
    pub fn cached_sha256(&self) -> Option<TreeHash> {
        self.sha256_cache.get().copied()
    }
}

impl<T: NodeView<TreeHash>> CachedNode<T> {
    /// Compute (or return cached when `mode == RedactionMode::None` and provisional SHA-256)
    /// `TreeHash` under `mode`, `alg`, and `cfg`.
    #[inline]
    pub fn tree_hash_in(
        &self,
        mode: RedactionMode,
        alg: &dyn HasherAlg,
        cfg: &ChunkTreeConfig,
    ) -> Result<TreeHash, RuleError> {
        let is_default_sha = mode == RedactionMode::None
            && alg.algorithm_id() == AlgorithmId::SHA256
            && *cfg == provisional_chunk_config();
        if is_default_sha && let Some(&cached) = self.sha256_cache.get() {
            return Ok(cached);
        }
        let h = hash_node_dyn(alg, cfg, mode, &self.inner)?;
        if is_default_sha {
            let _ = self.sha256_cache.set(h);
        }
        Ok(h)
    }

    /// Compute (or return cached) `TreeHash` under `alg`, `cfg`, and [`RedactionMode::None`].
    #[inline]
    pub fn tree_hash_with(
        &self,
        alg: &dyn HasherAlg,
        cfg: &ChunkTreeConfig,
    ) -> Result<TreeHash, RuleError> {
        self.tree_hash_in(RedactionMode::None, alg, cfg)
    }

    /// Compute and cache the default SHA-256 [`RedactionMode::None`] `TreeHash`.
    #[inline]
    pub fn tree_hash(&self) -> Result<TreeHash, RuleError> {
        self.tree_hash_with(&crate::Sha256Alg::new(), &provisional_chunk_config())
    }
}

impl<T: NodeView<TreeHash>> NodeView<TreeHash> for CachedNode<T> {
    #[inline]
    fn kind(&self) -> NodeKind {
        self.inner.kind()
    }

    #[inline]
    fn field_count(&self) -> usize {
        self.inner.field_count()
    }

    #[inline]
    fn visit_fields<V: FieldVisitor<TreeHash>>(&self, visitor: &mut V) -> Result<(), V::Error> {
        self.inner.visit_fields(visitor)
    }

    #[inline]
    fn unknown_count(&self) -> usize {
        self.inner.unknown_count()
    }

    #[inline]
    fn visit_unknown<V: UnknownVisitor>(&self, visitor: &mut V) -> Result<(), V::Error> {
        self.inner.visit_unknown(visitor)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use protoarc_rule::{HasherAlg, RedactionMode, Scalar, Sha256Alg};

    use super::*;
    use crate::{FieldValue, ProtoArc, ProtoNode};

    struct SamplePair {
        left: TypedNodeRef<CachedNode<ProtoNode>>,
        right: TypedNodeRef<CachedNode<ProtoNode>>,
    }

    impl NodeView<TreeHash> for SamplePair {
        fn kind(&self) -> NodeKind {
            NodeKind::Message
        }

        fn field_count(&self) -> usize {
            2
        }

        fn visit_fields<V: FieldVisitor<TreeHash>>(&self, visitor: &mut V) -> Result<(), V::Error> {
            let alg = Sha256Alg::new();
            let cfg = provisional_chunk_config();
            let lh = self
                .left
                .as_hot()
                .expect("hot")
                .tree_hash_with(&alg, &cfg)
                .map_err(V::Error::from)?;
            visitor.visit_message_digest(1, lh)?;
            let rh = self
                .right
                .as_hot()
                .expect("hot")
                .tree_hash_with(&alg, &cfg)
                .map_err(V::Error::from)?;
            visitor.visit_message_digest(2, rh)?;
            Ok(())
        }

        fn unknown_count(&self) -> usize {
            0
        }

        fn visit_unknown<V: UnknownVisitor>(&self, _visitor: &mut V) -> Result<(), V::Error> {
            Ok(())
        }
    }

    #[test]
    fn typed_node_ref_cow_shares_untouched_arc_and_matches_proto_arc() {
        let mut leaf_a = BTreeMap::new();
        leaf_a.insert(1, FieldValue::Scalar(Scalar::Uint64(10)));
        let node_a = ProtoNode::new(RedactionMode::None, leaf_a, Vec::new());

        let mut leaf_b = BTreeMap::new();
        leaf_b.insert(1, FieldValue::Scalar(Scalar::Uint64(20)));
        let node_b = ProtoNode::new(RedactionMode::None, leaf_b, Vec::new());

        let base = SamplePair {
            left: TypedNodeRef::hot(CachedNode::new(node_a.clone())),
            right: TypedNodeRef::hot(CachedNode::new(node_b.clone())),
        };
        let forked = SamplePair {
            left: base.left.clone(),
            right: TypedNodeRef::hot(CachedNode::new({
                let mut updated = BTreeMap::new();
                updated.insert(1, FieldValue::Scalar(Scalar::Uint64(99)));
                ProtoNode::new(RedactionMode::None, updated, Vec::new())
            })),
        };

        assert!(base.left.ptr_eq(&forked.left));
        assert!(!base.right.ptr_eq(&forked.right));

        let alg: &dyn HasherAlg = &Sha256Alg::new();
        let cfg = provisional_chunk_config();
        let cached_base = CachedNode::new(base);
        let h_first = cached_base.tree_hash_with(alg, &cfg).unwrap();
        assert_eq!(cached_base.cached_sha256(), Some(h_first));

        let plain = cached_base
            .tree_hash_in(RedactionMode::PlainHash, alg, &cfg)
            .unwrap();
        assert_ne!(plain, h_first);

        let mut root_fields = BTreeMap::new();
        root_fields.insert(
            1,
            FieldValue::Message(crate::NodeRef::Hot(Arc::new(node_a))),
        );
        root_fields.insert(
            2,
            FieldValue::Message(crate::NodeRef::Hot(Arc::new(node_b))),
        );
        let arc = ProtoArc::from_node(Arc::new(ProtoNode::new(
            RedactionMode::None,
            root_fields,
            Vec::new(),
        )));
        assert_eq!(arc.root_hash(alg).unwrap(), h_first);
    }
}
