// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::borrow::Cow;
use std::collections::BTreeMap;

use protoarc_rule::{
    AlgorithmId, ChunkTreeConfig, FieldPath, FieldProof, HasherAlg, MapFieldAbsenceProof, MapKey,
    RedactionMode, Scalar, Sha256Alg, TreeHash, UpdateWitness, WitnessNode,
};

use crate::diff::{EditOp, FieldDiff};
use crate::node::NodeRef;
use crate::store::{BlockStore, DecodeOptions};
use crate::value::{FieldValue, StubKind};

/// Borrowed-or-owned view of a field value returned by [`ProtoTree::get`].
///
/// In-memory backends (`ProtoArc`, naive `buffa`/`prost`) return `Cow::Borrowed`
/// with zero heap allocation; remote, sharded, KV, or Spanner-backed trees return
/// `Cow::Owned` without requiring fetched rows to stay pinned to `&self`.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq)]
pub enum ValueView<'a> {
    Scalar(Scalar),
    Bytes(Cow<'a, [u8]>),
    ColdBytes(TreeHash),
    String(Cow<'a, str>),
    ColdString(TreeHash),
    /// A present nested message (descend further via deeper [`FieldPath`]s).
    Message,
    /// A dehydrated nested message represented by its primary [`TreeHash`].
    ColdMessage(TreeHash),
    /// A present repeated field with its element count.
    Repeated(usize),
    /// A present map field with its entry count.
    Map(usize),
    /// A hidden value: what it was and its primary digest.
    Stub {
        kind: StubKind,
        digest: TreeHash,
    },
}

impl<'a> ValueView<'a> {
    /// Construct a zero-copy [`ValueView`] borrowing from a [`FieldValue`].
    pub fn from_field_value(value: &'a FieldValue) -> Self {
        match value {
            FieldValue::Scalar(s) => Self::Scalar(*s),
            FieldValue::Bytes(b) => Self::Bytes(Cow::Borrowed(b.as_ref())),
            FieldValue::ColdBytes(c) => Self::ColdBytes(c.primary()),
            FieldValue::String(s) => Self::String(Cow::Borrowed(s.as_ref())),
            FieldValue::ColdString(c) => Self::ColdString(c.primary()),
            FieldValue::Message(NodeRef::Hot(_)) => Self::Message,
            FieldValue::Message(NodeRef::Cold(c)) => Self::ColdMessage(c.primary()),
            FieldValue::Repeated(items) => Self::Repeated(items.len()),
            FieldValue::ColdRepeated(cold) => Self::Repeated(cold.len()),
            FieldValue::Map(entries) => Self::Map(entries.len()),
            FieldValue::MerkleMap(mm) => Self::Map(mm.len()),
            FieldValue::Stub(stub) => Self::Stub {
                kind: stub.kind(),
                digest: stub.digest().primary(),
            },
        }
    }

    /// Convert into an `'static` owned [`ValueView`].
    pub fn into_owned(self) -> ValueView<'static> {
        match self {
            Self::Scalar(s) => ValueView::Scalar(s),
            Self::Bytes(b) => ValueView::Bytes(Cow::Owned(b.into_owned())),
            Self::ColdBytes(h) => ValueView::ColdBytes(h),
            Self::String(s) => ValueView::String(Cow::Owned(s.into_owned())),
            Self::ColdString(h) => ValueView::ColdString(h),
            Self::Message => ValueView::Message,
            Self::ColdMessage(h) => ValueView::ColdMessage(h),
            Self::Repeated(n) => ValueView::Repeated(n),
            Self::Map(n) => ValueView::Map(n),
            Self::Stub { kind, digest } => ValueView::Stub { kind, digest },
        }
    }

    pub fn as_scalar(&self) -> Option<Scalar> {
        match self {
            Self::Scalar(s) => Some(*s),
            _ => None,
        }
    }

    pub fn as_bytes(&self) -> Option<&[u8]> {
        match self {
            Self::Bytes(b) => Some(b.as_ref()),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(s) => Some(s.as_ref()),
            _ => None,
        }
    }

    /// `true` for a hidden value.
    pub fn is_stub(&self) -> bool {
        matches!(self, Self::Stub { .. })
    }

    pub fn is_cold(&self) -> bool {
        matches!(
            self,
            Self::ColdBytes(_) | Self::ColdString(_) | Self::ColdMessage(_)
        )
    }
}

/// Core protobuf field-tree operations shared across all backends:
/// in-memory COW (`ProtoArc`), remote/sharded stores (`StoreBackedTree`),
/// naive `buffa`/`prost` dynamic messages, and typed structs.
pub trait ProtoTree: Clone + Sized {
    type Error: std::error::Error + Send + Sync + 'static;

    /// Point lookup by numbered [`FieldPath`].
    fn get(&self, path: &FieldPath) -> Result<Option<ValueView<'_>>, Self::Error>;

    /// Batched lookup for multiple paths.
    ///
    /// Defaults to calling [`ProtoTree::get`] per path; remote, KV, or Spanner-backed
    /// implementations override this into a single multi-get or batched RPC.
    fn get_many(&self, paths: &[FieldPath]) -> Result<Vec<Option<ValueView<'_>>>, Self::Error> {
        paths.iter().map(|p| self.get(p)).collect()
    }

    /// Produce a new tree with `diff` applied atomically.
    ///
    /// `ProtoArc` uses `O(depth)` structural-sharing COW; sharded/remote stores write
    /// only dirty blocks or execute one atomic transaction; naive backends clone and mutate.
    fn fork(&self, diff: &FieldDiff) -> Result<Self, Self::Error>;
}

/// Canonical `protoarc-rule` structural tree hashing for any backend.
///
/// Implementations may use lazy per-node caches (`ProtoArc`), direct [`protoarc_rule::NodeView`]
/// traversal (`BuffaTree`, `ProstTree`, typed structs), or cached remote root digests.
pub trait RootedTree {
    type Error: std::error::Error + Send + Sync + 'static;

    /// Structural [`TreeHash`] of the root under `alg`.
    fn root_hash(&self, alg: &dyn HasherAlg) -> Result<TreeHash, Self::Error>;

    /// Structural SHA-256 [`TreeHash`] of the root.
    fn try_tree_hash(&self) -> Result<TreeHash, Self::Error> {
        self.root_hash(&Sha256Alg::new())
    }

    /// Compute one root [`TreeHash`] per algorithm in `algs`.
    fn roots(
        &self,
        algs: &[&dyn HasherAlg],
    ) -> Result<BTreeMap<AlgorithmId, TreeHash>, Self::Error> {
        let mut out = BTreeMap::new();
        for &alg in algs {
            out.insert(alg.algorithm_id(), self.root_hash(alg)?);
        }
        Ok(out)
    }
}

/// Selective-disclosure commitments, Merkle inclusion/absence proofs, and sparse update witnesses.
pub trait ProvableTree: RootedTree + Sized {
    /// Construct a self-contained Merkle inclusion proof for `path` under `alg`.
    fn prove_with(
        &self,
        path: &FieldPath,
        alg: &dyn HasherAlg,
    ) -> Result<FieldProof<TreeHash>, Self::Error>;

    /// Construct a self-contained SHA-256 Merkle inclusion proof for `path`.
    fn prove(&self, path: &FieldPath) -> Result<FieldProof<TreeHash>, Self::Error> {
        self.prove_with(path, &Sha256Alg::new())
    }

    /// Construct a key-absence proof for a `map<K, V>` field at `path_to_map`.
    fn prove_map_absence(
        &self,
        path_to_map: &FieldPath,
        target_key: &MapKey,
        alg: &dyn HasherAlg,
    ) -> Result<MapFieldAbsenceProof<TreeHash>, Self::Error>;

    /// Construct a single-path sparse update witness for applying `(path, op)`.
    fn witness_update(
        &self,
        path: &FieldPath,
        op: &EditOp,
        alg: &dyn HasherAlg,
    ) -> Result<UpdateWitness<TreeHash>, Self::Error>;

    /// Construct a batched sparse update witness for applying `diff`.
    fn witness_batch(
        &self,
        diff: &FieldDiff,
        alg: &dyn HasherAlg,
    ) -> Result<WitnessNode<TreeHash>, Self::Error>;
}

/// Content-addressed dehydration and targeted path hydration against a [`BlockStore`].
pub trait ColdTree: RootedTree + Sized {
    /// Persist reachable `Hot` nodes and chunked byte/string trees into `store` under each `alg`.
    fn dehydrate_with(
        &self,
        algs: &[&dyn HasherAlg],
        store: &(impl BlockStore + ?Sized),
    ) -> Result<BTreeMap<AlgorithmId, TreeHash>, Self::Error>;

    /// Persist reachable `Hot` nodes into `store` under SHA-256.
    fn dehydrate(&self, store: &(impl BlockStore + ?Sized)) -> Result<TreeHash, Self::Error> {
        let sha = Sha256Alg::new();
        let roots = self.dehydrate_with(&[&sha], store)?;
        Ok(roots[&AlgorithmId::SHA256])
    }

    /// Load a root node of redaction `mode` from `store` verifying/decoding under `alg` and
    /// `chunk_config`; a root block of another mode is refused.
    fn from_cold_with_alg_and_config(
        root: TreeHash,
        alg: &dyn HasherAlg,
        store: &(impl BlockStore + ?Sized),
        opts: &DecodeOptions,
        chunk_config: ChunkTreeConfig,
        mode: RedactionMode,
    ) -> Result<Self, Self::Error>;

    /// Hydrate only `Cold` nodes/bytes along `path` from `store`.
    fn hydrate_path_with_alg_and_config(
        &self,
        path: &FieldPath,
        alg: &dyn HasherAlg,
        store: &(impl BlockStore + ?Sized),
        opts: &DecodeOptions,
        chunk_config: ChunkTreeConfig,
    ) -> Result<Self, Self::Error>;
}

/// Protobuf wire serialization and deserialization parameterized by `Schema`.
///
/// Dynamic descriptor backends use a descriptor (`protoarc_wire::ProtoSchema`,
/// `prost_reflect::MessageDescriptor`); compile-time typed structs and raw-wire codecs use `()`.
pub trait WireCodec<Schema: ?Sized = ()>: Sized {
    type Error: std::error::Error + Send + Sync + 'static;

    fn decode_wire(schema: &Schema, bytes: &[u8]) -> Result<Self, Self::Error>;
    fn encode_wire(&self, schema: &Schema) -> Result<Vec<u8>, Self::Error>;
}
