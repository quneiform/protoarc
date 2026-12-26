// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! ArcStar: proto messages that describe values held in another byte encoding.
//!
//! Custom field options ([`Facts`], extension 50871 of `google.protobuf.FieldOptions`) state
//! facts a proto type lacks, and a [`Lowering`] states how a schema appears as bytes, as DER
//! or as a C structure layout. Decoders built on these return a [`Decoded`] tree with the
//! [`Span`] of each field, or a [`Refusal`].
//!
//! [`lowering_root`] is one root for a schema with its lowering, by which a statement names what
//! it is made under. [`check_lowering_root`] checks the two against it. The module
//! [`root`] has the definition.

#![forbid(unsafe_code)]

mod facts;
mod range_proof;
pub mod root;
mod size;
mod span;

/// Generated from `arcstar.proto`, the options a schema imports, and `arcstar_lowering.proto`, which
/// no schema imports. Both are in `proto/protoarc` and in the package `protoarc.arcstar.v0`.
pub mod proto {
    #![allow(clippy::all)]
    include!(concat!(env!("OUT_DIR"), "/mod.rs"));
    pub use self::protoarc::arcstar::v0::*;
}

pub use facts::{StarError, field_facts, is_bit_unit};
pub use proto::{
    Abi, BitOrder, ByteOrder, BytesKind, Case, Der, DerField, DerForm, Facts, Holds, Int, Layout,
    Lowering, Placed, Placement, Pointer, Sized, Tagging,
};
// The oneofs of `Facts`, `Lowering` and `Layout`.
pub use proto::{facts::Kind, layout::Source, lowering::How};
pub use range_proof::{ChunkLevels, ProvenBytes, RangeProof, range_proof_size, verify_range};
pub use root::{RootError, check_lowering_root, lowering_root, schema_root};
pub use size::field_proof_size;
pub use span::{ByteSource, Decoded, Refusal, Span, StarPath, Step};
