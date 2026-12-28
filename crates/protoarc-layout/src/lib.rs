// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Decodes, encodes, patches, and dissects C structures and network packet layouts as ProtoArc
//! tree nodes (`from_layout`, `to_layout`, `patch_layout`, `patch_field`, `LayoutScheme`,
//! `dissect_layers` / `PacketDissection`, and traced [`view`] lenses).
//!
//! The structure is described by a proto message whose fields carry ArcStar facts
//! ([`protoarc_arcstar::Facts`]), and its layout by a [`protoarc_arcstar::Lowering`]: either the
//! target's ABI, from which offsets are computed, or a placement that states them.
//!
//! # Schema
//!
//! Members are laid out in the order the message declares its fields.
//!
//! | Field | C member |
//! |---|---|
//! | `uint64`, `sint64`, `uint32`, `sint32`, `int32`, `int64`, `fixed32`, `fixed64` | integer (explicit `Int` width of 1 to 64 bits, `c_long`, or native 32/64-bit Protobuf scalar default) |
//! | `bytes` with `Int` | integer of 65 to 256 bits (or fixed-length byte array with `fixed_count`) |
//! | `fixed64` with `Pointer` | pointer; decodes to its value and is not followed |
//! | message | nested structure, or a 32-bit unit of bit-fields if it is a `bit_unit` |
//! | repeated, with `fixed_count` | array |
//!
//! Unsupported shapes return [`LayoutError::Lowering`]: among others a list counted by a sibling,
//! a oneof, a map, and a recursive message.
//!
//! # The tree
//!
//! The same values give the same tree, and so the same root, on every target:
//! - an integer of up to 64 bits is a `Uint64` or `Int64` scalar;
//! - a wider one is `ceil(bits / 8)` bytes, most significant first, in two's complement if signed;
//! - presence is that of protoarc's canonical proto form, so the root is also that of the same
//!   message decoded from canonical proto wire. A scalar of zero is left out of the node if its
//!   field has implicit presence and kept if the field is `optional`. Nested messages are always
//!   present. An array is present with all its entries, zero or not: the canonical form leaves out
//!   only an empty list, which has no layout. An integer above 64 bits is present also when it is
//!   zero, because only empty bytes are a default and it has at least nine.
//!
//! Storage bits above an integer's declared width must repeat its sign bit if it is signed and
//! be zero otherwise.
//!
//! # ABI and placement
//!
//! - Under an ABI, a value that the lowering does not state is an error of the lowering where the
//!   structure needs it: the byte order for anything of more than one byte, the bit-field order for
//!   a unit of bit-fields, and a size or an alignment for the types it is of. No value has a default.
//! - Under an ABI, padding and the unused bits of a bit-field unit must be zero unless
//!   `Abi.ignore_padding` is enabled (in which case padding bytes are skipped and never read from
//!   `ByteSource`).
//! - A placement may leave members out, so bits outside the placed fields are neither read nor
//!   checked, and the tree does not determine them.
//! - A placement describes little-endian bytes, with bit offsets counted from the low bit of
//!   byte 0: it has no byte order of its own.
//! - A placed field's size is that of the whole field, so of all entries of an array. Where the
//!   facts state no width, the placed size is the width. This gives plain `uint64`, `sint64` and
//!   `fixed64` fields a layout, and plain `bytes`, which are taken as they are.

#![forbid(unsafe_code)]

mod abi;
mod decode;
mod dissect;
mod encode;
mod scheme;
mod view;

pub use abi::{offset_of, size_of};
pub use decode::from_layout;
pub use dissect::{DissectedField, DissectedLayer, PacketDissection, dissect_layers};
pub use encode::{patch_field, patch_layout, to_layout};
pub use scheme::{LayoutError, LayoutScheme};
pub use view::view;
