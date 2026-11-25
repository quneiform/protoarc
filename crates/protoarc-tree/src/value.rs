use std::collections::BTreeMap;
use std::sync::Arc;

use bytes::Bytes;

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
