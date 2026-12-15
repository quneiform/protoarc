//! `protoarc-schema` — protobuf schemas declared as Rust types.
//!
//! `#[derive(Schema)]` on a struct or an enum gives the type a protobuf descriptor, a wire
//! codec, typed field paths and a schema identity, with no `.proto` file:
//!
//! ```
//! use protoarc_schema::{Described, Schema};
//!
//! /// One pool's figures at a block.
//! #[derive(Schema, Debug, Clone, PartialEq)]
//! #[schema(name = "example.market.v1.Pool")]
//! struct Pool {
//!     /// The pool's price, in parts per billion.
//!     #[schema(tag = 1)]
//!     price_ppb: u64,
//!     #[schema(tag = 2)]
//!     depth: u64,
//! }
//!
//! let pool = Pool { price_ppb: 1_000_000_000, depth: 42 };
//! let bytes = pool.encode();
//! assert_eq!(Pool::decode(&bytes).unwrap(), pool);
//! assert_eq!(Pool::file().name.as_deref(), Some("example/market/v1/pool.proto"));
//! const PRICE: protoarc_schema::Path<Pool, u64> = Pool::paths().price_ppb();
//! assert_eq!(PRICE.to_field_path(), protoarc_rule::FieldPath::fields(&[1]));
//! ```
//!
//! Each type gets its own `edition = "2023"` file with `features.field_presence = IMPLICIT`,
//! the form hand-written protos here take, so a derived schema and its `.proto` twin have one
//! identity. What the derive maps, and what it refuses:
//!
//! | Rust | protobuf |
//! |---|---|
//! | `u32` `u64` `i32` `i64` `bool` `String` `Vec<u8>` | `uint32` `uint64` `int32` `int64` `bool` `string` `bytes`, implicit presence |
//! | a `#[derive(Schema)]` struct | a message field |
//! | a `#[derive(Schema)]` enum of unit variants | an open proto enum (one variant must have tag 0) |
//! | a `#[derive(Schema)]` enum with data variants | a message with one oneof, and one nested message per variant |
//! | `Option<T>` | explicit presence (`features.field_presence = EXPLICIT`) for scalars and enums; a message field's own presence |
//! | `Vec<T>` | `repeated`, packed for numbers, bools and enums |
//!
//! `f32` and `f64` are refused (floats break content addressing; use an integer in fixed
//! units), as are tuples, maps, references, smaller and larger integers, generics, and nested
//! wrappers such as `Option<Vec<T>>`. Every type needs `#[schema(name = "pkg.v1.Name")]`
//! and every field and variant `#[schema(tag = N)]`: numbers are published, never assigned.
//!
//! A derived type lowers to a `ProtoArc` through `protoarc_wire::from_wire` with its own
//! descriptor ([`lower`]), and raises by decoding ([`raise`]).

#![forbid(unsafe_code)]

// The derive names `::protoarc_schema`; this lets the crate's own tests use it.
extern crate self as protoarc_schema;

pub mod descriptor;
pub mod info;
pub mod path;
pub mod refusals;
pub mod wire;

#[cfg(test)]
mod tests;

use buffa_descriptor::DescriptorPool;
use buffa_descriptor::generated::descriptor::{FileDescriptorProto, FileDescriptorSet};
use protoarc_rule::RedactionMode;
use protoarc_tree::ProtoArc;
use protoarc_wire::{ExactScheme, WireError, from_wire, to_wire_with_scheme};
use thiserror::Error;

pub use descriptor::{SchemaError, SchemaIdentity, canonical_set, encode_file_set, identity_of};
pub use info::TypeInfo;
pub use path::{MAX_PATH_DEPTH, Path, Step};
pub use protoarc_derive::Schema;
pub use wire::{DecodeError, MAX_DECODE_DEPTH};

/// A type with a protobuf descriptor: a derived message or proto enum.
pub trait Described {
    const TYPE: &'static TypeInfo;

    /// The `FileDescriptorProto` declaring this type alone.
    fn file() -> FileDescriptorProto {
        descriptor::file_of(Self::TYPE)
    }

    /// This type's file and the files of every type it refers to, dependencies first.
    fn file_set() -> Result<FileDescriptorSet, SchemaError> {
        descriptor::file_set(&[Self::TYPE])
    }

    /// The full name and the SHA-256 of the canonical descriptor set ([`canonical_set`]).
    fn identity() -> Result<SchemaIdentity, SchemaError> {
        identity_of(&Self::file_set()?, Self::TYPE.full_name)
    }
}

/// A derived message: a struct, or a data enum's oneof wrapper.
pub trait Schema: Described + wire::ProtoValue {
    /// Write the message's fields (without a length prefix).
    fn encode_body(&self, out: &mut Vec<u8>);

    /// Read a message from its fields' bytes, `depth` levels below the root.
    fn decode_body(bytes: &[u8], depth: usize) -> Result<Self, DecodeError>;

    fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.encode_body(&mut out);
        out
    }

    fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        Self::decode_body(bytes, 0)
    }
}

/// A derived proto enum: an enum of unit variants.
pub trait SchemaEnum: Described + Sized {
    fn number(&self) -> i32;
    fn from_number(number: i32) -> Option<Self>;
}

/// The path builder of a derived message, which `T::paths()` returns.
pub trait HasPaths: Described {
    type Paths<Root>: Copy;
}

/// The `FileDescriptorSet` holding `types` and everything they refer to, as a Qrate ships it.
/// List each type a reader needs; nothing is registered behind the caller's back.
pub fn file_set(types: &[&'static TypeInfo]) -> Result<FileDescriptorSet, SchemaError> {
    descriptor::file_set(types)
}

/// A descriptor pool holding `T` and everything it refers to.
pub fn pool_of<T: Described>() -> Result<DescriptorPool, SchemaError> {
    DescriptorPool::new(T::file_set()?).map_err(|e| SchemaError::Pool(e.to_string()))
}

/// Why a derived value could not be lowered to or raised from a `ProtoArc`.
#[non_exhaustive]
#[derive(Debug, Error)]
pub enum ArcError {
    #[error(transparent)]
    Schema(#[from] SchemaError),
    #[error("the pool holds no message {0}")]
    NotInPool(&'static str),
    #[error(transparent)]
    Wire(#[from] WireError),
    #[error(transparent)]
    Decode(#[from] DecodeError),
}

/// Lower `value` to a `ProtoArc`: encode it, then `protoarc_wire::from_wire` with `T`'s own
/// descriptor from `pool` (see [`pool_of`]).
pub fn lower<T: Schema>(
    pool: &DescriptorPool,
    value: &T,
    redaction: RedactionMode,
) -> Result<ProtoArc, ArcError> {
    let descriptor = pool
        .message_by_name(T::TYPE.full_name)
        .ok_or(ArcError::NotInPool(T::TYPE.full_name))?;
    Ok(from_wire(pool, descriptor, &value.encode(), redaction)?)
}

/// Raise a `ProtoArc` holding a `T` back to the Rust value: its exact wire bytes, decoded.
pub fn raise<T: Schema>(pool: &DescriptorPool, arc: &ProtoArc) -> Result<T, ArcError> {
    let descriptor = pool
        .message_by_name(T::TYPE.full_name)
        .ok_or(ArcError::NotInPool(T::TYPE.full_name))?;
    let bytes = to_wire_with_scheme(&ExactScheme, pool, descriptor, arc)?;
    Ok(T::decode(&bytes)?)
}

/// Marks the path leaf of a data enum's variant message, which has no Rust type of its own.
pub struct Variant<Enum, const TAG: u32>(std::marker::PhantomData<Enum>);

/// What the derive's generated code names. Not for direct use.
#[doc(hidden)]
pub mod __private {
    pub use crate::info::{
        Cardinality, EnumValueInfo, FieldInfo, ScalarKind, Shape, TypeInfo, ValueKind, type_info_of,
    };
    pub use crate::wire::{
        DecodeError, FieldAt, ProtoValue, Reader, WireType, decode_repeated, decode_singular,
        deeper, encode_optional, encode_repeated, encode_singular, finish_singular,
        put_len_delimited, put_tag, put_varint, read_variant,
    };
    pub use crate::{Described, HasPaths, Path, Schema, SchemaEnum, Variant};
}
