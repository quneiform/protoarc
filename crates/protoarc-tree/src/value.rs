// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::collections::BTreeMap;
use std::sync::Arc;

use bytes::Bytes;

use protoarc_rule::{AlgorithmId, FieldKindTag, TreeHash};
pub use protoarc_rule::{MapKey, MapKeyRef, Scalar, UnknownField, WireType};

use crate::node::{ColdRef, NodeRef};
#[cfg(feature = "mmap")]
use crate::slab::FrozenLeaf;

/// A field value stored inside a `ProtoNode`.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq)]
pub enum FieldValue {
    Scalar(Scalar),
    Bytes(Bytes),
    /// Content-addressed chunk-tree reference to a large `bytes` field not yet hydrated.
    ColdBytes(ColdRef),
    String(Arc<str>),
    /// Content-addressed chunk-tree reference to a large `string` field not yet hydrated.
    ColdString(ColdRef),
    Message(NodeRef),
    Repeated(Arc<[FieldValue]>),
    Map(Arc<BTreeMap<MapKey, FieldValue>>),
    /// A map promoted to a 16-way radix `MerkleMap` under `PARC3` v2 (`MapScheme::Radix16V1`,
    /// tag `0x12`), enabling `O(log_16 N)` structural sharing and incremental hashing on large maps.
    MerkleMap(Arc<crate::merkle_collection::MerkleMap>),
    /// A list above the inline threshold, stored as a list collection and not yet hydrated:
    /// its collection root and length (format v3). Reading an element hydrates it.
    ColdRepeated(ColdCollection),
    /// A hidden value: what it was and its digest, without the value. Under
    /// mode `PLAIN_HASH` any field entry, list element, map value or list collection chunk
    /// can be a stub, and the root does not change. Under mode `NONE` only a value whose
    /// body payload is already a digest (a message, a large `bytes`/`string`) can be.
    Stub(Stub),
}

/// What a [`Stub`] stands for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum StubKind {
    /// One value of this kind: a field entry, a list element or a map value. For a list
    /// field (`Repeated`, `Collection`) or a map field (`Map`) the stub stands for the whole
    /// field.
    Value(FieldKindTag),
    /// One whole chunk of a mode `PLAIN_HASH` list collection of scalar or small values: the
    /// chunk's leaf digest. Every position of the chunk holds the same chunk stub, so the
    /// list keeps its length and every other element keeps its index.
    Chunk,
}

/// A hidden value's kind and its digest under each algorithm in use.
///
/// The digest is the value digest of `SPEC.md` §4.4 (for a message, a large `bytes`/`string`
/// value or a chunk, the digest the parent already commits). A stub holds no plaintext.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stub {
    kind: StubKind,
    digest: ColdRef,
}

impl Stub {
    pub fn new(kind: StubKind, digest: ColdRef) -> Self {
        Self { kind, digest }
    }

    /// A stub of one value of `kind` with one digest.
    pub fn value(kind: FieldKindTag, digest: TreeHash) -> Self {
        Self::new(StubKind::Value(kind), ColdRef::single(digest))
    }

    pub fn kind(&self) -> StubKind {
        self.kind
    }

    /// The digest under each algorithm in use.
    pub fn digest(&self) -> &ColdRef {
        &self.digest
    }

    /// The digest under `alg`, if carried.
    pub fn get(&self, alg: AlgorithmId) -> Option<TreeHash> {
        self.digest.get(alg)
    }
}

/// A dehydrated list collection: one root per algorithm in use, and the list's length.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ColdCollection {
    root: ColdRef,
    len: usize,
}

impl ColdCollection {
    /// A cold list collection of `len` elements (more than the inline threshold).
    pub fn new(root: ColdRef, len: usize) -> Self {
        Self { root, len }
    }

    /// A cold list collection with one root.
    pub fn single(root: TreeHash, len: usize) -> Self {
        Self::new(ColdRef::single(root), len)
    }

    /// The collection root under each algorithm in use.
    pub fn root(&self) -> &ColdRef {
        &self.root
    }

    /// The collection root under `alg`, if carried.
    pub fn get(&self, alg: AlgorithmId) -> Option<TreeHash> {
        self.root.get(alg)
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
}

impl FieldValue {
    pub fn bytes(b: impl AsRef<[u8]>) -> Self {
        Self::Bytes(Bytes::copy_from_slice(b.as_ref()))
    }

    pub fn from_bytes(b: Bytes) -> Self {
        Self::Bytes(b)
    }

    /// Construct a zero-copy `FieldValue::Bytes` backed by a read-only `mmap` [`FrozenLeaf`].
    #[cfg(feature = "mmap")]
    pub fn frozen_bytes(leaf: FrozenLeaf) -> Self {
        Self::Bytes(leaf.into_bytes())
    }

    pub fn string(s: impl AsRef<str>) -> Self {
        Self::String(Arc::from(s.as_ref()))
    }

    pub fn repeated(items: Vec<FieldValue>) -> Self {
        Self::Repeated(Arc::from(items))
    }

    pub fn map(entries: BTreeMap<MapKey, FieldValue>) -> Self {
        Self::Map(Arc::new(entries))
    }
}

#[cfg(feature = "mmap")]
impl From<FrozenLeaf> for FieldValue {
    fn from(leaf: FrozenLeaf) -> Self {
        Self::frozen_bytes(leaf)
    }
}
