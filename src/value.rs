use std::collections::BTreeMap;
use std::sync::Arc;

use crate::node::NodeRef;
#[cfg(feature = "mmap")]
use crate::slab::FrozenLeaf;

/// Protobuf scalar value.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Scalar {
    Bool(bool),
    Int32(i32),
    Int64(i64),
    Uint32(u32),
    Uint64(u64),
    Float(f32),
    Double(f64),
    Enum(i32),
}

impl Scalar {
    /// Returns `true` if this scalar equals its proto3 default value.
    pub fn is_default(&self) -> bool {
        match *self {
            Self::Bool(v) => !v,
            Self::Int32(v) => v == 0,
            Self::Int64(v) => v == 0,
            Self::Uint32(v) => v == 0,
            Self::Uint64(v) => v == 0,
            Self::Float(v) => v == 0.0,
            Self::Double(v) => v == 0.0,
            Self::Enum(v) => v == 0,
        }
    }
}

/// Canonical protobuf map key (ordered deterministically for canonical hashing).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum MapKey {
    Bool(bool),
    Int(i64),
    Uint(u64),
    String(String),
}

impl From<bool> for MapKey {
    fn from(v: bool) -> Self {
        Self::Bool(v)
    }
}

impl From<i64> for MapKey {
    fn from(v: i64) -> Self {
        Self::Int(v)
    }
}

impl From<i32> for MapKey {
    fn from(v: i32) -> Self {
        Self::Int(i64::from(v))
    }
}

impl From<u64> for MapKey {
    fn from(v: u64) -> Self {
        Self::Uint(v)
    }
}

impl From<u32> for MapKey {
    fn from(v: u32) -> Self {
        Self::Uint(u64::from(v))
    }
}

impl From<&str> for MapKey {
    fn from(v: &str) -> Self {
        Self::String(v.to_owned())
    }
}

impl From<String> for MapKey {
    fn from(v: String) -> Self {
        Self::String(v)
    }
}

/// Protobuf wire type (for unknown-field preservation and wire encoding).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum WireType {
    Varint = 0,
    Fixed64 = 1,
    LengthDelimited = 2,
    Fixed32 = 5,
}

impl WireType {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Varint),
            1 => Some(Self::Fixed64),
            2 => Some(Self::LengthDelimited),
            5 => Some(Self::Fixed32),
            _ => None,
        }
    }
}

/// Preserved unknown field in wire order for faithful `from_wire` / `to_wire` round-trips.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnknownField {
    pub field_number: u32,
    pub wire_type: WireType,
    pub raw_bytes: Arc<[u8]>,
}

/// A field value stored inside a `ProtoNode`.
#[derive(Debug, Clone, PartialEq)]
pub enum FieldValue {
    Scalar(Scalar),
    Bytes(Arc<[u8]>),
    #[cfg(feature = "mmap")]
    FrozenBytes(FrozenLeaf),
    String(Arc<str>),
    Message(NodeRef),
    Repeated(Arc<[FieldValue]>),
    Map(BTreeMap<MapKey, FieldValue>),
}

impl FieldValue {
    pub fn bytes(b: impl AsRef<[u8]>) -> Self {
        Self::Bytes(Arc::from(b.as_ref()))
    }

    pub fn string(s: impl AsRef<str>) -> Self {
        Self::String(Arc::from(s.as_ref()))
    }

    pub fn repeated(items: Vec<FieldValue>) -> Self {
        Self::Repeated(Arc::from(items))
    }

    /// Returns `true` if this value should be omitted under proto3 canonical default rules.
    pub fn is_proto3_default(&self) -> bool {
        match self {
            Self::Scalar(s) => s.is_default(),
            Self::Bytes(b) => b.is_empty(),
            #[cfg(feature = "mmap")]
            Self::FrozenBytes(leaf) => leaf.is_empty(),
            Self::String(s) => s.is_empty(),
            Self::Message(_) => false,
            Self::Repeated(items) => items.is_empty(),
            Self::Map(entries) => entries.is_empty(),
        }
    }
}
