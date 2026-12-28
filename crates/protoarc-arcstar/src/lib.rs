// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! ArcStar: proto messages that describe values held in another byte encoding.
//!
//! Custom field and message options state facts a proto type lacks — [`Facts`] (50871),
//! `bit_unit` (50872), packet dissection metadata ([`Display`] 50873, [`Protocol`] 50874), and
//! concise `arc.*` shorthands (50880–50891, 50894–50896) — and a [`Lowering`] states how a schema
//! appears as bytes, as ASN.1 DER, or as a C structure / network packet layout. Decoders built on
//! these return a [`Decoded`] tree with the [`Span`] of each field, or a [`Refusal`].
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

/// Generated from `arcstar.proto`, `arcstar_lowering.proto`, `arcstar_dissect.proto`, and
/// `arc.proto` in `proto/protoarc` (packages `protoarc.arcstar.v0` and `arc`).
pub mod proto {
    #![allow(clippy::all)]
    include!(concat!(env!("OUT_DIR"), "/mod.rs"));
    pub use self::protoarc::arcstar::v0::*;
}

pub use facts::{
    FieldPadding, StarError, field_display, field_facts, field_padding, is_bit_unit, message_align,
    message_protocol,
};
pub use proto::{
    Abi, BitOrder, ByteOrder, BytesKind, Case, Der, DerField, DerForm, Display, DisplayBase, Facts,
    FlagBit, HeaderLength, Holds, Int, Layout, Lowering, NextCase, NextProtocol, Placed, Placement,
    Pointer, Protocol, Sized, Tagging,
};
// The oneofs of `Facts`, `Lowering` and `Layout`.
pub use proto::{facts::Kind, layout::Source, lowering::How};
pub use range_proof::{ChunkLevels, ProvenBytes, RangeProof, range_proof_size, verify_range};
pub use root::{RootError, check_lowering_root, lowering_root, schema_root};
pub use size::field_proof_size;
pub use span::{ByteSource, Decoded, Refusal, Span, StarPath, Step};
