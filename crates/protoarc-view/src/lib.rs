// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Values read out of bytes that a protoarc tree holds, each with the region it was read from.
//!
//! A tree gives every value a path. Inside a `bytes` value the paths stop, whatever format the bytes
//! are in. A **view** goes on from there: it is a message decoded from those bytes, and for each of
//! its fields two [`ByteRegion`]s of the tree:
//!
//! - its **carrier**: the bits that hold the value;
//! - its **read**: every bit that decided what the value is, which is the carrier and also the
//!   lengths, delimiters, page tables or pointers that lead to it.
//!
//! What follows from the read region, for any format:
//!
//! - A write that is disjoint from it leaves the value as it is ([`View::touched`]).
//! - Its bytes are enough to decode the value again, so they are what has to be loaded, kept or proven,
//!   and what showing the value discloses.
//!
//! Decoders read through [`Bytes`]. Bytes found inside other bytes are [`Derived`], which is a
//! [`Bytes`] again, so formats nest: a certificate, in Base64, in a header, in a request, in a tree.

#![forbid(unsafe_code)]

pub mod base64;
pub mod celestia;
pub mod form;
pub mod http;
pub mod json;
mod region;
pub mod rlp;
mod source;
pub mod ssz;
mod view;

pub use region::ByteRegion;
pub use source::{Bytes, ColdInTree, Derived, InTree, Pages, Piece, Refusal, Traced};
pub use view::{Part, PutError, Read, View, put, put_patch, put_patch_hydrating};
