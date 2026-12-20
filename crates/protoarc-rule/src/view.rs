// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

#[cfg(feature = "alloc")]
use alloc::vec::Vec;

use crate::error::RuleError;
use crate::types::{FieldKindTag, MapKeyRef, NodeKind, Scalar, WireType};

/// Fallible byte sink unifying hashing and stored-block serialization.
pub trait ByteSink {
    fn write(&mut self, bytes: &[u8]) -> Result<(), RuleError>;
}

/// Fixed-capacity borrowed slice [`ByteSink`] usable without `alloc`.
pub struct SliceSink<'a> {
    buf: &'a mut [u8],
    pos: usize,
}

impl<'a> SliceSink<'a> {
    pub fn new(buf: &'a mut [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    pub fn written(&self) -> &[u8] {
        &self.buf[..self.pos]
    }
}

impl ByteSink for SliceSink<'_> {
    fn write(&mut self, bytes: &[u8]) -> Result<(), RuleError> {
        let end = self
            .pos
            .checked_add(bytes.len())
            .ok_or(RuleError::BufferOverflow)?;
        if end > self.buf.len() {
            return Err(RuleError::BufferOverflow);
        }
        self.buf[self.pos..end].copy_from_slice(bytes);
        self.pos = end;
        Ok(())
    }
}

/// Owned `Vec<u8>` [`ByteSink`] available under `alloc`.
#[cfg(feature = "alloc")]
#[derive(Debug, Default)]
pub struct VecSink(pub Vec<u8>);

#[cfg(feature = "alloc")]
impl ByteSink for VecSink {
    #[inline]
    fn write(&mut self, bytes: &[u8]) -> Result<(), RuleError> {
        self.0.extend_from_slice(bytes);
        Ok(())
    }
}

/// Read-only interface over any node-like value (`ProtoNode`, `WireMessageView`, or proof nodes).
///
/// Fields MUST be visited in strictly ascending `field_number >= 1` order.
pub trait NodeView<D> {
    fn kind(&self) -> NodeKind;
    fn field_count(&self) -> usize;
    fn visit_fields<V: FieldVisitor<D>>(&self, visitor: &mut V) -> Result<(), V::Error>;
    fn unknown_count(&self) -> usize;
    fn visit_unknown<V: UnknownVisitor>(&self, visitor: &mut V) -> Result<(), V::Error>;
}

/// Visitor receiving a node's known fields in strictly ascending `field_number` order.
pub trait FieldVisitor<D> {
    type Error: From<RuleError>;

    fn visit_scalar(&mut self, field_number: u32, scalar: Scalar) -> Result<(), Self::Error>;
    fn visit_bytes(&mut self, field_number: u32, bytes: &[u8]) -> Result<(), Self::Error>;
    fn visit_bytes_digest(&mut self, field_number: u32, digest: D) -> Result<(), Self::Error>;
    fn visit_string(&mut self, field_number: u32, s: &str) -> Result<(), Self::Error>;
    fn visit_string_digest(&mut self, field_number: u32, digest: D) -> Result<(), Self::Error>;
    fn visit_message_digest(&mut self, field_number: u32, digest: D) -> Result<(), Self::Error>;
    fn visit_message_node<N: NodeView<D>>(
        &mut self,
        field_number: u32,
        child: &N,
    ) -> Result<(), Self::Error>;
    fn visit_repeated<R: RepeatedView<D>>(
        &mut self,
        field_number: u32,
        items: &R,
    ) -> Result<(), Self::Error>;
    fn visit_map<M: MapView<D>>(
        &mut self,
        field_number: u32,
        entries: &M,
    ) -> Result<(), Self::Error>;
    /// A hidden field entry: its value's kind and value digest. Mode
    /// `PLAIN_HASH` accepts a stub of any kind; mode `NONE` only of a kind whose payload is
    /// already a digest (`BytesTree`, `StringTree`, `Message`) and refuses the rest with
    /// [`RuleError::StubRefused`].
    fn visit_stub(
        &mut self,
        field_number: u32,
        kind: FieldKindTag,
        digest: D,
    ) -> Result<(), Self::Error>;
    /// A map field promoted above the inline threshold under `PARC3` v2 (`MapProfile::Radix16`),
    /// committed as `FieldKindTag::MapCollection (0x12) || varint(len) || map_root[32]`.
    fn visit_map_collection(
        &mut self,
        _field_number: u32,
        _len: usize,
        _digest: D,
    ) -> Result<(), Self::Error> {
        Ok(())
    }
}

/// Read-only view over a repeated field's elements.
pub trait RepeatedView<D> {
    fn len(&self) -> usize;
    fn is_empty(&self) -> bool {
        self.len() == 0
    }
    fn visit_items<V: ValueVisitor<D>>(&self, visitor: &mut V) -> Result<(), V::Error>;

    /// The list collection root of this list, already computed, when it has more elements
    /// than the inline threshold (format v3; see [`crate::collection`]). It plays the part
    /// `visit_bytes_digest` plays for a chunked `bytes` value: the body encoder writes it
    /// without visiting the elements. `None` (the default) makes the encoder build the
    /// collection from [`RepeatedView::visit_items`]. Ignored for a list at or below the
    /// threshold, which is always encoded inline from its elements.
    fn collection_digest(&self) -> Option<D> {
        None
    }
}

/// Read-only view over a map field's entries (MUST be visited in strictly ascending uniform [`MapKeyRef`] order).
pub trait MapView<D> {
    fn len(&self) -> usize;
    fn is_empty(&self) -> bool {
        self.len() == 0
    }
    fn visit_entries<V: MapEntryVisitor<D>>(&self, visitor: &mut V) -> Result<(), V::Error>;
}

/// Visitor receiving values inside a `Repeated` or `Map` collection (nested collections rejected).
pub trait ValueVisitor<D> {
    type Error: From<RuleError>;

    fn visit_scalar(&mut self, scalar: Scalar) -> Result<(), Self::Error>;
    fn visit_bytes(&mut self, bytes: &[u8]) -> Result<(), Self::Error>;
    fn visit_bytes_digest(&mut self, digest: D) -> Result<(), Self::Error>;
    fn visit_string(&mut self, s: &str) -> Result<(), Self::Error>;
    fn visit_string_digest(&mut self, digest: D) -> Result<(), Self::Error>;
    fn visit_message_digest(&mut self, digest: D) -> Result<(), Self::Error>;
    fn visit_message_node<N: NodeView<D>>(&mut self, child: &N) -> Result<(), Self::Error>;
    /// A hidden list element or map value: its kind and value digest, under the same rule
    /// as [`FieldVisitor::visit_stub`] (a list or map kind is refused).
    fn visit_stub(&mut self, kind: FieldKindTag, digest: D) -> Result<(), Self::Error>;
    /// A whole hidden chunk of a mode `PLAIN_HASH` list collection: its leaf digest, standing
    /// for the next `count` elements. Accepted only at the start of a chunk and for exactly
    /// the elements that chunk holds ([`RuleError::InvalidChunkStub`] otherwise).
    fn visit_chunk_stub(&mut self, count: usize, digest: D) -> Result<(), Self::Error>;
}

/// Visitor receiving `(key, value)` pairs inside a `Map` field.
pub trait MapEntryVisitor<D>: ValueVisitor<D> {
    fn begin_entry(&mut self, key: MapKeyRef<'_>) -> Result<(), Self::Error>;
}

/// Visitor receiving preserved unknown fields in wire order.
pub trait UnknownVisitor {
    type Error: From<RuleError>;

    fn visit_unknown(
        &mut self,
        field_number: u32,
        wire_type: WireType,
        raw_bytes: &[u8],
    ) -> Result<(), Self::Error>;
}
