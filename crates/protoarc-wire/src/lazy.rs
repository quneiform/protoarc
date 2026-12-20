// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! [`LazyProtoArc`] — Zero-copy `buffa::MessageView` reads over raw protobuf wire bytes
//! with transparent promote-on-write to a structurally shared [`ProtoArc`] field tree.

use buffa_descriptor::{DescriptorPool, MessageDescriptor};
use bytes::Bytes;
use protoarc_rule::{HasherAlg, Sha256Alg, TreeHash};
use protoarc_tree::{FieldDiff, ProtoArc, RedactionMode, provisional_chunk_config};

use crate::compiled_schema::{CompiledSchema, from_wire_compiled, to_wire_compiled};
use crate::wire::{WireError, from_wire, root_from_wire, root_from_wire_with};

#[derive(Debug, Clone)]
enum LazyState {
    Wire { bytes: Bytes, mode: RedactionMode },
    Tree(ProtoArc),
}

/// A Protocol Buffer message held lazily as raw wire bytes until a write or tree operation
/// promotes it to an immutable, structurally shared [`ProtoArc`] tree.
///
/// - **Read-only access ([`decode_view`](Self::decode_view), [`wire_bytes`](Self::wire_bytes)):**
///   Borrows directly from the retained wire buffer as a zero-copy [`buffa::MessageView`],
///   avoiding eager `BTreeMap` tree construction on one-shot or read-only workloads. Callers
///   can retain the returned view across repeated field lookups with zero re-decoding.
/// - **Tree-free commitment ([`root_hash_sha256`](Self::root_hash_sha256),
///   [`root_hash_with`](Self::root_hash_with)):** Computes canonical format-v3 [`TreeHash`]
///   digests in one streaming pass over wire bytes without materializing a tree.
/// - **Promote-on-write ([`fork_compiled`](Self::fork_compiled), [`fork`](Self::fork),
///   [`promote_compiled`](Self::promote_compiled)):** Materializes the [`ProtoArc`] tree on
///   first mutation so subsequent forks share unchanged subtrees in $O(1)$ via `Arc`.
#[derive(Debug, Clone)]
pub struct LazyProtoArc {
    state: LazyState,
}

impl LazyProtoArc {
    /// Wrap raw protobuf wire bytes lazily under [`RedactionMode::None`].
    pub fn from_wire_bytes(bytes: impl Into<Bytes>) -> Self {
        Self::from_wire_bytes_with_mode(bytes, RedactionMode::None)
    }

    /// Wrap raw protobuf wire bytes lazily with an explicit [`RedactionMode`].
    pub fn from_wire_bytes_with_mode(bytes: impl Into<Bytes>, mode: RedactionMode) -> Self {
        Self {
            state: LazyState::Wire {
                bytes: bytes.into(),
                mode,
            },
        }
    }

    /// Wrap an already-materialized [`ProtoArc`].
    pub fn from_arc(arc: ProtoArc) -> Self {
        Self {
            state: LazyState::Tree(arc),
        }
    }

    /// Returns `true` while the message is still held lazily as raw wire bytes.
    pub fn is_lazy(&self) -> bool {
        matches!(self.state, LazyState::Wire { .. })
    }

    /// Returns `true` once the message has been promoted to a [`ProtoArc`] tree.
    pub fn is_promoted(&self) -> bool {
        matches!(self.state, LazyState::Tree(_))
    }

    /// Returns the [`RedactionMode`] configured for this message.
    pub fn redaction_mode(&self) -> RedactionMode {
        match &self.state {
            LazyState::Wire { mode, .. } => *mode,
            LazyState::Tree(arc) => arc.mode(),
        }
    }

    /// Borrow the underlying raw wire bytes if still in the lazy wire state.
    pub fn wire_bytes(&self) -> Option<&[u8]> {
        match &self.state {
            LazyState::Wire { bytes, .. } => Some(bytes.as_ref()),
            LazyState::Tree(_) => None,
        }
    }

    /// Borrow the materialized [`ProtoArc`] if already promoted.
    pub fn as_arc(&self) -> Option<&ProtoArc> {
        match &self.state {
            LazyState::Wire { .. } => None,
            LazyState::Tree(arc) => Some(arc),
        }
    }

    /// Decode a zero-copy [`buffa::MessageView`] borrowing directly from the retained wire
    /// buffer. Retain the returned view across repeated reads to avoid re-decoding.
    ///
    /// Returns `Ok(None)` if this instance has already been promoted to a [`ProtoArc`] tree.
    pub fn decode_view<'a, V: buffa::MessageView<'a>>(
        &'a self,
    ) -> Result<Option<V>, buffa::DecodeError> {
        match &self.state {
            LazyState::Wire { bytes, .. } => V::decode_view(bytes.as_ref()).map(Some),
            LazyState::Tree(_) => Ok(None),
        }
    }

    /// Compute the canonical format-v3 SHA-256 [`TreeHash`].
    ///
    /// While lazy, this runs one-pass tree-free [`root_from_wire`] directly over the retained
    /// wire bytes without constructing a `BTreeMap` tree. Once promoted, it returns the
    /// cached tree root.
    pub fn root_hash_sha256(
        &self,
        pool: &DescriptorPool,
        desc: &MessageDescriptor,
    ) -> Result<TreeHash, WireError> {
        match &self.state {
            LazyState::Wire { bytes, mode } => root_from_wire(pool, desc, bytes.as_ref(), *mode),
            LazyState::Tree(arc) => Ok(arc.root_hash(&Sha256Alg::new())?),
        }
    }

    /// Compute the canonical format-v3 [`TreeHash`] under an arbitrary [`HasherAlg`]
    /// (e.g., SHA-256 or BLAKE3) without materializing a tree while lazy.
    pub fn root_hash_with<H: HasherAlg>(
        &self,
        pool: &DescriptorPool,
        desc: &MessageDescriptor,
        alg: &H,
    ) -> Result<TreeHash, WireError> {
        match &self.state {
            LazyState::Wire { bytes, mode } => root_from_wire_with(
                pool,
                desc,
                bytes.as_ref(),
                alg,
                &provisional_chunk_config(),
                *mode,
            ),
            LazyState::Tree(arc) => Ok(arc.root_hash(alg)?),
        }
    }

    /// Promote in-place to a [`ProtoArc`] tree using a [`CompiledSchema`] (no-op if already
    /// promoted).
    pub fn promote_compiled(&mut self, schema: &CompiledSchema) -> Result<&ProtoArc, WireError> {
        if let LazyState::Wire { bytes, mode } = &self.state {
            let arc = from_wire_compiled(schema, bytes.as_ref(), *mode)?;
            self.state = LazyState::Tree(arc);
        }
        match &self.state {
            LazyState::Tree(arc) => Ok(arc),
            LazyState::Wire { .. } => unreachable!(),
        }
    }

    /// Promote in-place to a [`ProtoArc`] tree using a [`DescriptorPool`] and
    /// [`MessageDescriptor`] (no-op if already promoted).
    pub fn promote(
        &mut self,
        pool: &DescriptorPool,
        desc: &MessageDescriptor,
    ) -> Result<&ProtoArc, WireError> {
        if let LazyState::Wire { bytes, mode } = &self.state {
            let arc = from_wire(pool, desc, bytes.as_ref(), *mode)?;
            self.state = LazyState::Tree(arc);
        }
        match &self.state {
            LazyState::Tree(arc) => Ok(arc),
            LazyState::Wire { .. } => unreachable!(),
        }
    }

    /// Promote (if still lazy) and fork with a [`FieldDiff`] using a [`CompiledSchema`].
    ///
    /// Leaves `&mut self` promoted so subsequent forks share unchanged subtrees in $O(1)$.
    pub fn fork_compiled(
        &mut self,
        schema: &CompiledSchema,
        diff: &FieldDiff,
    ) -> Result<Self, WireError> {
        let base = self.promote_compiled(schema)?;
        Ok(Self::from_arc(base.fork(diff)?))
    }

    /// Promote (if still lazy) and fork with a [`FieldDiff`] using a [`DescriptorPool`] and
    /// [`MessageDescriptor`].
    ///
    /// Leaves `&mut self` promoted so subsequent forks share unchanged subtrees in $O(1)$.
    pub fn fork(
        &mut self,
        pool: &DescriptorPool,
        desc: &MessageDescriptor,
        diff: &FieldDiff,
    ) -> Result<Self, WireError> {
        let base = self.promote(pool, desc)?;
        Ok(Self::from_arc(base.fork(diff)?))
    }

    /// Consume and return the materialized [`ProtoArc`], promoting if still lazy.
    pub fn into_arc_compiled(self, schema: &CompiledSchema) -> Result<ProtoArc, WireError> {
        match self.state {
            LazyState::Wire { bytes, mode } => from_wire_compiled(schema, bytes.as_ref(), mode),
            LazyState::Tree(arc) => Ok(arc),
        }
    }

    /// Consume and return the materialized [`ProtoArc`] using a [`DescriptorPool`] and
    /// [`MessageDescriptor`], promoting if still lazy.
    pub fn into_arc(
        self,
        pool: &DescriptorPool,
        desc: &MessageDescriptor,
    ) -> Result<ProtoArc, WireError> {
        match self.state {
            LazyState::Wire { bytes, mode } => from_wire(pool, desc, bytes.as_ref(), mode),
            LazyState::Tree(arc) => Ok(arc),
        }
    }

    /// Encode to canonical protobuf wire bytes using a [`CompiledSchema`].
    pub fn to_wire_compiled(&self, schema: &CompiledSchema) -> Result<Vec<u8>, WireError> {
        match &self.state {
            LazyState::Wire { bytes, mode } => {
                let arc = from_wire_compiled(schema, bytes.as_ref(), *mode)?;
                to_wire_compiled(schema, &arc)
            }
            LazyState::Tree(arc) => to_wire_compiled(schema, arc),
        }
    }
}

impl From<ProtoArc> for LazyProtoArc {
    fn from(arc: ProtoArc) -> Self {
        Self::from_arc(arc)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use buffa::Message as BuffaMessage;
    use buffa_descriptor::generated::descriptor::{FieldDescriptorProto, FieldDescriptorProtoView};
    use protoarc_rule::Blake3Alg;
    use protoarc_tree::{FieldEdit, FieldPath, FieldValue, PathStep, Scalar};

    fn field_desc_schema() -> (DescriptorPool, MessageDescriptor, CompiledSchema) {
        let pool =
            DescriptorPool::decode(include_bytes!(concat!(env!("OUT_DIR"), "/protoarc.fds")))
                .expect("decode embedded protoarc.fds");
        let desc = pool
            .message_by_name("google.protobuf.FieldDescriptorProto")
            .expect("FieldDescriptorProto descriptor")
            .clone();
        let compiled =
            CompiledSchema::from_descriptor(&pool, &desc).expect("compile FieldDescriptorProto");
        (pool, desc, compiled)
    }

    #[test]
    fn lazy_retained_view_reads_and_tree_free_root_match_promoted_tree() {
        let (pool, desc, compiled) = field_desc_schema();
        let msg = FieldDescriptorProto {
            name: Some("patient_id".to_string()),
            number: Some(7),
            ..Default::default()
        };
        let wire = msg.encode_to_vec();

        let mut lazy = LazyProtoArc::from_wire_bytes(wire.clone());
        assert!(lazy.is_lazy());
        assert!(!lazy.is_promoted());
        assert_eq!(lazy.wire_bytes(), Some(wire.as_slice()));
        assert!(lazy.as_arc().is_none());

        // Retained zero-copy buffa::MessageView across repeated reads.
        let view = lazy
            .decode_view::<FieldDescriptorProtoView<'_>>()
            .expect("decode_view")
            .expect("lazy holds wire bytes");
        for _ in 0..32 {
            assert_eq!(view.name, Some("patient_id"));
            assert_eq!(view.number, Some(7));
        }
        drop(view);

        // Tree-free SHA-256 and BLAKE3 roots match promoted ProtoArc bit-for-bit.
        let lazy_sha = lazy.root_hash_sha256(&pool, &desc).expect("lazy sha256");
        let lazy_b3 = lazy
            .root_hash_with(&pool, &desc, &Blake3Alg::new())
            .expect("lazy blake3");
        assert!(lazy.is_lazy(), "root hashing must not force tree promotion");

        let arc = lazy.promote_compiled(&compiled).expect("promote");
        assert_eq!(lazy_sha, arc.root_hash(&Sha256Alg::new()).unwrap());
        assert_eq!(lazy_b3, arc.root_hash(&Blake3Alg::new()).unwrap());
        assert!(lazy.is_promoted());
        assert!(lazy.wire_bytes().is_none());
        assert!(
            lazy.decode_view::<FieldDescriptorProtoView<'_>>()
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn lazy_fork_promotes_on_first_write_and_shares_base() {
        let (pool, desc, compiled) = field_desc_schema();
        let msg = FieldDescriptorProto {
            name: Some("patient_id".to_string()),
            number: Some(7),
            ..Default::default()
        };
        let mut lazy = LazyProtoArc::from_wire_bytes(msg.encode_to_vec());
        assert!(lazy.is_lazy());

        // Field 3 is `number` (int32) in google.protobuf.FieldDescriptorProto.
        let diff = FieldDiff::new(vec![FieldEdit::set(
            FieldPath::new(vec![PathStep::field(3)]),
            FieldValue::Scalar(Scalar::Int32(42)),
        )]);
        let forked = lazy
            .fork_compiled(&compiled, &diff)
            .expect("promote and fork");
        assert!(lazy.is_promoted());
        assert!(forked.is_promoted());

        let expected = FieldDescriptorProto {
            name: Some("patient_id".to_string()),
            number: Some(42),
            ..Default::default()
        };
        let expected_wire = expected.encode_to_vec();
        let expected_root =
            root_from_wire(&pool, &desc, &expected_wire, RedactionMode::None).unwrap();
        assert_eq!(
            forked.root_hash_sha256(&pool, &desc).unwrap(),
            expected_root
        );
    }

    #[test]
    fn lazy_plain_hash_mode_preserved_across_root_and_promotion() {
        let (pool, desc, compiled) = field_desc_schema();
        let msg = FieldDescriptorProto {
            name: Some("secret_note".to_string()),
            number: Some(9),
            ..Default::default()
        };
        let mut lazy =
            LazyProtoArc::from_wire_bytes_with_mode(msg.encode_to_vec(), RedactionMode::PlainHash);
        assert_eq!(lazy.redaction_mode(), RedactionMode::PlainHash);

        let lazy_root = lazy.root_hash_sha256(&pool, &desc).unwrap();
        let arc = lazy.promote_compiled(&compiled).unwrap();
        assert_eq!(arc.mode(), RedactionMode::PlainHash);
        assert_eq!(lazy_root, arc.root_hash(&Sha256Alg::new()).unwrap());
    }
}
