// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::collections::BTreeMap;

use protoarc_tree::{
    ArcError, FieldDiff, FieldEdit, FieldPath, FieldValue, ProtoArc, ProtoNode, RegionMask,
};

use crate::{ByteRegion, InTree, Refusal};

/// An answer and everything that decided it. That goes for a refusal too: it still holds at a later
/// cut only if nothing in `read` was written.
#[derive(Clone, Debug)]
pub struct Read<T> {
    pub outcome: Result<T, Refusal>,
    pub read: ByteRegion,
}

/// Where one field of a view comes from.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Part {
    /// The bits that hold it.
    pub carrier: ByteRegion,
    /// All that decided it, for a reader that goes straight to it. It contains the carrier.
    pub read: ByteRegion,
}

/// A message decoded from bytes in a tree.
#[derive(Clone, Debug)]
pub struct View {
    pub node: ProtoNode,
    /// The values that are no message and no list, by path in `node`.
    pub parts: BTreeMap<FieldPath, Part>,
    /// What decided which fields there are. After a write elsewhere there are the same.
    pub shape: ByteRegion,
    /// What the format allows and `node` does not say, such as spaces around a header's value. Two
    /// byte strings can have equal nodes only if this is not empty.
    pub rest: ByteRegion,
}

impl View {
    /// The fields that a write to `written` may have changed. All others are as they were, if the bytes
    /// can still be decoded. A write that meets [`Self::shape`] may have added some as well.
    pub fn touched(&self, written: &ByteRegion) -> RegionMask {
        self.parts
            .iter()
            .filter(|(_, part)| !part.read.is_disjoint(written))
            .fold(RegionMask::empty(), |all, (path, _)| {
                all.union(&RegionMask::from_path(path))
            })
    }
}

#[derive(Debug, thiserror::Error)]
pub enum PutError {
    #[error(transparent)]
    Tree(#[from] ArcError),
    #[error("there are no bytes at this path of the tree")]
    NoBytes,
    #[error("the bytes: {0}")]
    Before(Refusal),
    #[error("the view has no such field, or it is not in one piece")]
    NotInOnePiece,
    #[error("the bytes with the new value: {0}")]
    After(Refusal),
    #[error("with the new value in place another field changes too")]
    ChangesMore,
}

/// Writes `new` in place of the field at `field` of the view that `decode` gives of the bytes at
/// `value`, and gives the tree with it.
///
/// No encoder is needed: the result is decoded again, and has to be the same view but for that field.
/// So this refuses what would need another length elsewhere or would add structure, such as a line
/// end in a header's value.
pub fn put(
    tree: &ProtoArc,
    value: &FieldPath,
    decode: impl Fn(&InTree<'_>) -> Read<View>,
    field: &FieldPath,
    new: &[u8],
) -> Result<ProtoArc, PutError> {
    let bytes = InTree::new(tree, value)?.ok_or(PutError::NoBytes)?;
    let before = decode(&bytes).outcome.map_err(PutError::Before)?;
    let carrier = before.parts.get(field).map(|part| part.carrier.iter());
    let mut carrier = carrier.ok_or(PutError::NotInOnePiece)?;
    let (Some((at, bits)), None) = (carrier.next(), carrier.next()) else {
        return Err(PutError::NotInOnePiece);
    };
    if at != value || bits.start % 8 != 0 || bits.end % 8 != 0 {
        return Err(PutError::NotInOnePiece);
    }
    let old = crate::Bytes::read(&bytes, 0..crate::Bytes::len(&bytes)).map_err(PutError::Before)?;
    let (start, end) = ((bits.start / 8) as usize, (bits.end / 8) as usize);
    let changed = [&old[..start], new, &old[end..]].concat();
    let edit = FieldEdit::set(value.clone(), FieldValue::bytes(changed));
    let out = tree.fork(&FieldDiff::new(vec![edit]))?;

    let bytes = InTree::new(&out, value)?.ok_or(PutError::NoBytes)?;
    let after = decode(&bytes).outcome.map_err(PutError::After)?;
    if after.parts.keys().ne(before.parts.keys()) {
        return Err(PutError::ChangesMore);
    }
    let (was, is) = (
        ProtoArc::from_node(before.node.into()),
        ProtoArc::from_node(after.node.into()),
    );
    for path in before.parts.keys() {
        let same = was.get(path)? == is.get(path)?;
        let wanted = path == field;
        let holds_new = match is.get(path)? {
            Some(FieldValue::Bytes(bytes)) => bytes[..] == *new,
            Some(FieldValue::String(text)) => text.as_bytes() == new,
            None => new.is_empty(),
            _ => false,
        };
        if (wanted && !holds_new) || (!wanted && !same) {
            return Err(PutError::ChangesMore);
        }
    }
    Ok(out)
}

/// Lower a derived-field edit into a minimal [`protoarc_tree::PatchTree`] (`PFD2`) carrying
/// ONLY the byte overwrite or splice on `field`'s carrier span (rather than replacing the
/// entire enclosing `bytes` blob), and verify that re-decoding the resulting tree changes
/// ONLY `field`.
///
/// Returns `(patched_tree, patch_tree)`.
pub fn put_patch(
    tree: &ProtoArc,
    value: &FieldPath,
    decode: impl Fn(&InTree<'_>) -> Read<View>,
    field: &FieldPath,
    new: &[u8],
) -> Result<(ProtoArc, protoarc_tree::PatchTree), PutError> {
    let bytes = InTree::new(tree, value)?.ok_or(PutError::NoBytes)?;
    let before = decode(&bytes).outcome.map_err(PutError::Before)?;
    let carrier = before.parts.get(field).map(|part| part.carrier.iter());
    let mut carrier = carrier.ok_or(PutError::NotInOnePiece)?;
    let (Some((at, bits)), None) = (carrier.next(), carrier.next()) else {
        return Err(PutError::NotInOnePiece);
    };
    if at != value || bits.start % 8 != 0 || bits.end % 8 != 0 {
        return Err(PutError::NotInOnePiece);
    }
    let start = bits.start / 8;
    let end = bits.end / 8;
    let mut patch = protoarc_tree::PatchTree::new();
    if new.len() as u64 == end - start && !new.is_empty() {
        patch
            .insert_byte_overwrite(
                value.clone(),
                start,
                protoarc_tree::Bytes::copy_from_slice(new),
            )
            .map_err(|_| PutError::NotInOnePiece)?;
    } else if start != end || !new.is_empty() {
        patch
            .insert_byte_splice(
                value.clone(),
                start,
                end,
                protoarc_tree::Bytes::copy_from_slice(new),
            )
            .map_err(|_| PutError::NotInOnePiece)?;
    }
    let out = tree.fork_patch(&patch).map_err(|e| match e {
        protoarc_tree::PatchError::Arc(a) => PutError::Tree(a),
        _ => PutError::NotInOnePiece,
    })?;

    let bytes = InTree::new(&out, value)?.ok_or(PutError::NoBytes)?;
    let after = decode(&bytes).outcome.map_err(PutError::After)?;
    if after.parts.keys().ne(before.parts.keys()) {
        return Err(PutError::ChangesMore);
    }
    let (was, is) = (
        ProtoArc::from_node(before.node.into()),
        ProtoArc::from_node(after.node.into()),
    );
    for path in before.parts.keys() {
        let same = was.get(path)? == is.get(path)?;
        let wanted = path == field;
        let holds_new = match is.get(path)? {
            Some(FieldValue::Bytes(bytes)) => bytes[..] == *new,
            Some(FieldValue::String(text)) => text.as_bytes() == new,
            None => new.is_empty(),
            _ => false,
        };
        if (wanted && !holds_new) || (!wanted && !same) {
            return Err(PutError::ChangesMore);
        }
    }
    Ok((out, patch))
}

/// Cold-capable counterpart to [`put_patch`]: decodes `value` lazily through
/// [`crate::ColdInTree`] (reading only the 4 KiB chunks touched by `decode`), applies the
/// minimal [`protoarc_tree::PatchTree`] directly against cold chunk trees in `store` via
/// [`ProtoArc::fork_patch_hydrating`], and verifies that re-decoding the patched cold tree
/// changes ONLY `field`.
pub fn put_patch_hydrating<S: protoarc_tree::BlockStore + ?Sized>(
    tree: &ProtoArc,
    store: &S,
    value: &FieldPath,
    decode: impl Fn(&crate::ColdInTree<'_, S>) -> Read<View>,
    field: &FieldPath,
    new: &[u8],
) -> Result<(ProtoArc, protoarc_tree::PatchTree), PutError> {
    let bytes = crate::ColdInTree::new(tree, store, value)?.ok_or(PutError::NoBytes)?;
    let before = decode(&bytes).outcome.map_err(PutError::Before)?;
    let carrier = before.parts.get(field).map(|part| part.carrier.iter());
    let mut carrier = carrier.ok_or(PutError::NotInOnePiece)?;
    let (Some((at, bits)), None) = (carrier.next(), carrier.next()) else {
        return Err(PutError::NotInOnePiece);
    };
    if at != value || bits.start % 8 != 0 || bits.end % 8 != 0 {
        return Err(PutError::NotInOnePiece);
    }
    let start = bits.start / 8;
    let end = bits.end / 8;
    let mut patch = protoarc_tree::PatchTree::new();
    if new.len() as u64 == end - start && !new.is_empty() {
        patch
            .insert_byte_overwrite(
                value.clone(),
                start,
                protoarc_tree::Bytes::copy_from_slice(new),
            )
            .map_err(|_| PutError::NotInOnePiece)?;
    } else if start != end || !new.is_empty() {
        patch
            .insert_byte_splice(
                value.clone(),
                start,
                end,
                protoarc_tree::Bytes::copy_from_slice(new),
            )
            .map_err(|_| PutError::NotInOnePiece)?;
    }
    let out = tree
        .fork_patch_hydrating(&patch, store)
        .map_err(|e| match e {
            protoarc_tree::PatchError::Arc(a) => PutError::Tree(a),
            _ => PutError::NotInOnePiece,
        })?;

    let bytes = crate::ColdInTree::new(&out, store, value)?.ok_or(PutError::NoBytes)?;
    let after = decode(&bytes).outcome.map_err(PutError::After)?;
    if after.parts.keys().ne(before.parts.keys()) {
        return Err(PutError::ChangesMore);
    }
    let (was, is) = (
        ProtoArc::from_node(before.node.into()),
        ProtoArc::from_node(after.node.into()),
    );
    for path in before.parts.keys() {
        let same = was.get(path)? == is.get(path)?;
        let wanted = path == field;
        let holds_new = match is.get(path)? {
            Some(FieldValue::Bytes(bytes)) => bytes[..] == *new,
            Some(FieldValue::String(text)) => text.as_bytes() == new,
            None => new.is_empty(),
            _ => false,
        };
        if (wanted && !holds_new) || (!wanted && !same) {
            return Err(PutError::ChangesMore);
        }
    }
    Ok((out, patch))
}
