// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Canonical `PatchTree` (`PFD2`) — overlap-free, byte-range-capable, composable, and
//! invertible diffs over ProtoArc trees.
//!
//! Unlike flat [`crate::FieldDiff`] (`PFD1`), which can only replace or remove whole field
//! values, a [`PatchTree`]:
//! - keeps structural edits strictly sorted and overlap-free by construction;
//! - supports sub-value [`BytePatchOp::Overwrite`] (same-length write with exact `[start..end)`
//!   effect mask) and [`BytePatchOp::Splice`] (length-changing insert/delete/replace with
//!   `[start..∞)` shift effect mask);
//! - projects directly to its exact [`RegionMask`] via [`PatchTree::write_mask`];
//! - composes sequentially (`a.compose(&b)`) and applies with an exact inverse `PatchTree`
//!   (`apply_with_inverse`) for Differential Dataflow retractions and fork rollbacks; and
//! - encodes deterministically as canonical `PFD2` bytes (`"PAFD" | u8(2) | ...`) while leaving
//!   `PFD1` (`version = 1`) completely frozen and fail-closed on `ByteRange`.

use std::collections::BTreeMap;

use bytes::Bytes;
use protoarc_rule::{ByteRange, ChunkTreeConfig, HasherAlg, RedactionMode, Subscript, varint};
use thiserror::Error;

use crate::byte_range::BytesChunkLevels;
use crate::diff::{EditOp, FieldDiff, FieldEdit};
use crate::diff_codec::{
    DiffCodecError, FIELD_DIFF_MAGIC, FIELD_DIFF_VERSION_V2, decode_path, decode_value,
    encode_path, encode_value, put_len_bytes, put_varint, take, take_len_bytes, take_u8,
};
use crate::mask_tree::{IndexRange as MaskIndexRange, RegionMask};
use crate::node::{ArcError, ColdRef, ProtoArc, hydrate_spine_to_target};
use crate::path::{FieldPath, PathStep};
use crate::store::{
    BlockStore, ColdChunkPatchOutcome, DecodeOptions, dehydrate_chunk_value_to_store,
    hydrate_bytes_from_store, hydrate_string_from_store, patch_cold_chunk_overwrites,
};
use crate::value::FieldValue;

const PFD2_OP_REMOVE: u8 = 0;
const PFD2_OP_SET: u8 = 1;
const PFD2_OP_BYTE_PATCHES: u8 = 2;

const BYTE_PATCH_OVERWRITE: u8 = 0;
const BYTE_PATCH_SPLICE: u8 = 1;

/// Errors when building, composing, encoding, decoding, or applying a [`PatchTree`].
#[non_exhaustive]
#[derive(Debug, Error, PartialEq)]
pub enum PatchError {
    #[error("patch path cannot be empty")]
    EmptyPath,
    #[error("patch path must name an exact target without wildcards, index ranges, or byte ranges")]
    InexactPath,
    #[error("overlapping edit detected inside PatchTree")]
    OverlappingEdit,
    #[error("invalid byte patch range: {0}")]
    InvalidByteRange(&'static str),
    #[error("byte patch [{start}..{end}) out of bounds for leaf of length {len}")]
    OutOfBounds { len: u64, start: u64, end: u64 },
    #[error("target leaf is not a bytes or string value")]
    NotBytesOrString,
    #[error("byte patch produced invalid UTF-8 for string field")]
    NonUtf8StringPatch,
    #[error("cannot compose patch on incompatible prior edit")]
    IncompatibleComposition,
    #[error("PFD2 codec error: {0}")]
    Codec(#[from] DiffCodecError),
    #[error("tree error: {0}")]
    Arc(#[from] ArcError),
}

/// A single pre-image byte-level patch inside a `bytes` or `string` leaf.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BytePatchOp {
    /// Same-length in-place overwrite of `[start .. start + bytes.len())`.
    ///
    /// Exact effect mask is `[start .. start + bytes.len())`; untouched chunks and downstream
    /// byte offsets are completely unaffected.
    Overwrite { start: u64, bytes: Bytes },
    /// Length-changing replacement of `[start .. end)` with `bytes` (`bytes.len() != end - start`).
    ///
    /// Exact effect mask is `[start .. ∞)` because every byte at `>= end` shifts by
    /// `bytes.len() as i64 - (end - start) as i64`.
    Splice { start: u64, end: u64, bytes: Bytes },
}

impl BytePatchOp {
    /// Construct a same-length overwrite (refuses empty `bytes`).
    pub fn overwrite(start: u64, bytes: impl Into<Bytes>) -> Result<Self, PatchError> {
        let bytes = bytes.into();
        if bytes.is_empty() {
            return Err(PatchError::InvalidByteRange("overwrite cannot be empty"));
        }
        start
            .checked_add(bytes.len() as u64)
            .ok_or(PatchError::InvalidByteRange("overwrite end overflow"))?;
        Ok(Self::Overwrite { start, bytes })
    }

    /// Construct a byte splice replacing `[start .. end)` with `bytes`.
    ///
    /// Automatically canonicalizes to [`Self::Overwrite`] when `bytes.len() as u64 == end - start`
    /// and `bytes` is non-empty. Refuses a no-op empty splice (`start == end && bytes.is_empty()`).
    pub fn splice(start: u64, end: u64, bytes: impl Into<Bytes>) -> Result<Self, PatchError> {
        if end < start {
            return Err(PatchError::InvalidByteRange("splice end < start"));
        }
        let bytes = bytes.into();
        let old_len = end - start;
        if old_len == 0 && bytes.is_empty() {
            return Err(PatchError::InvalidByteRange(
                "no-op empty splice at zero-width range",
            ));
        }
        if old_len == bytes.len() as u64 {
            return Ok(Self::Overwrite { start, bytes });
        }
        Ok(Self::Splice { start, end, bytes })
    }

    /// Pre-image start offset (inclusive).
    pub fn start(&self) -> u64 {
        match self {
            Self::Overwrite { start, .. } | Self::Splice { start, .. } => *start,
        }
    }

    /// Pre-image end offset (exclusive).
    pub fn end(&self) -> u64 {
        match self {
            Self::Overwrite { start, bytes } => *start + bytes.len() as u64,
            Self::Splice { end, .. } => *end,
        }
    }

    /// Replacement byte payload.
    pub fn bytes(&self) -> &[u8] {
        match self {
            Self::Overwrite { bytes, .. } | Self::Splice { bytes, .. } => bytes,
        }
    }

    /// Signed length delta (`new_len - old_len`). Zero iff [`Self::Overwrite`].
    pub fn len_delta(&self) -> i128 {
        self.bytes().len() as i128 - (self.end() - self.start()) as i128
    }

    /// Exact effect [`ByteRange`] of this operation on the enclosing leaf.
    pub fn effect_range(&self) -> ByteRange {
        match self {
            Self::Overwrite { start, bytes } => {
                ByteRange::bounded(*start, *start + bytes.len() as u64)
            }
            Self::Splice { start, .. } => ByteRange::from(*start),
        }
    }

    /// Returns `true` when two pre-image byte patches overlap (including two insertions at the
    /// same offset or an insertion strictly inside another patch's pre-image span).
    pub fn overlaps(&self, other: &Self) -> bool {
        let (a1, b1) = (self.start(), self.end());
        let (a2, b2) = (other.start(), other.end());
        if a1 == b1 && a2 == b2 {
            a1 == a2
        } else if a1 == b1 {
            a2 <= a1 && a1 < b2
        } else if a2 == b2 {
            a1 <= a2 && a2 < b1
        } else {
            a1 < b2 && a2 < b1
        }
    }
}

/// Operation stored at one exact leaf/node path inside a [`PatchTree`].
#[derive(Debug, Clone, PartialEq)]
pub enum PatchOp {
    /// Whole-value replacement.
    Set(FieldValue),
    /// Whole-value removal.
    Remove,
    /// Sorted, strictly non-overlapping pre-image byte patches on a `bytes`/`string` leaf.
    BytePatches(Vec<BytePatchOp>),
}

/// Canonical, overlap-free patch trie (`PFD2`) supporting whole-field edits and sub-value byte
/// overwrites/splices with $O(1)$-projected [`RegionMask`] write masks and exact inverses.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct PatchTree {
    entries: BTreeMap<FieldPath, PatchOp>,
}

fn validate_exact_target_path(path: &FieldPath) -> Result<(), PatchError> {
    if path.is_empty() {
        return Err(PatchError::EmptyPath);
    }
    for step in path.steps() {
        if step.field_number == 0 || step.byte_range.is_some() {
            return Err(PatchError::InexactPath);
        }
        if matches!(
            step.subscript,
            Some(Subscript::Wildcard | Subscript::Range(_))
        ) {
            return Err(PatchError::InexactPath);
        }
    }
    Ok(())
}

/// Exact structural prefix overlap between two exact paths (no wildcards/ranges/byte_ranges).
fn exact_paths_overlap(a: &FieldPath, b: &FieldPath) -> bool {
    let sa = a.steps();
    let sb = b.steps();
    let n = sa.len().min(sb.len());
    sa[..n] == sb[..n]
}

fn path_with_terminal_byte_range(path: &FieldPath, range: ByteRange) -> FieldPath {
    let mut steps = path.steps().to_vec();
    if let Some(last) = steps.last_mut() {
        last.byte_range = Some(range);
    }
    FieldPath::new(steps)
}

fn list_removal_effect_mask(path: &FieldPath) -> RegionMask {
    let steps = path.steps();
    if let Some(last) = steps.last()
        && let Some(Subscript::Index(idx)) = last.subscript
    {
        let parent = FieldPath::new(steps[..steps.len() - 1].to_vec());
        return RegionMask::from_index_range(&parent, last.field_number, MaskIndexRange::from(idx));
    }
    RegionMask::from_path(path)
}

impl PatchTree {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn entries(&self) -> &BTreeMap<FieldPath, PatchOp> {
        &self.entries
    }

    /// Check whether `path` has a proper ancestor or descendant already present in `self`.
    fn has_ancestor_or_descendant(&self, path: &FieldPath) -> bool {
        self.entries
            .keys()
            .any(|existing| existing != path && exact_paths_overlap(existing, path))
    }

    /// Insert a whole-value `Set` at `path`, refusing any overlapping edit already in `self`.
    pub fn insert_set(&mut self, path: FieldPath, value: FieldValue) -> Result<(), PatchError> {
        validate_exact_target_path(&path)?;
        if self.entries.contains_key(&path) || self.has_ancestor_or_descendant(&path) {
            return Err(PatchError::OverlappingEdit);
        }
        self.entries.insert(path, PatchOp::Set(value));
        Ok(())
    }

    /// Insert a whole-value `Remove` at `path`, refusing any overlapping edit already in `self`.
    pub fn insert_remove(&mut self, path: FieldPath) -> Result<(), PatchError> {
        validate_exact_target_path(&path)?;
        if self.entries.contains_key(&path) || self.has_ancestor_or_descendant(&path) {
            return Err(PatchError::OverlappingEdit);
        }
        self.entries.insert(path, PatchOp::Remove);
        Ok(())
    }

    /// Insert a same-length byte overwrite at `path` `[start .. start + bytes.len())`.
    ///
    /// Multiple disjoint byte patches on the same leaf path are merged in sorted order; any
    /// overlapping byte range or conflicting whole-field edit returns [`PatchError::OverlappingEdit`].
    pub fn insert_byte_overwrite(
        &mut self,
        path: FieldPath,
        start: u64,
        bytes: impl Into<Bytes>,
    ) -> Result<(), PatchError> {
        let op = BytePatchOp::overwrite(start, bytes)?;
        self.insert_byte_patch(path, op)
    }

    /// Insert a byte splice at `path` replacing `[start .. end)` with `bytes`.
    pub fn insert_byte_splice(
        &mut self,
        path: FieldPath,
        start: u64,
        end: u64,
        bytes: impl Into<Bytes>,
    ) -> Result<(), PatchError> {
        let op = BytePatchOp::splice(start, end, bytes)?;
        self.insert_byte_patch(path, op)
    }

    /// Insert a [`BytePatchOp`] on `path`, maintaining canonical sorted disjoint order.
    pub fn insert_byte_patch(
        &mut self,
        path: FieldPath,
        op: BytePatchOp,
    ) -> Result<(), PatchError> {
        validate_exact_target_path(&path)?;
        if self.has_ancestor_or_descendant(&path) {
            return Err(PatchError::OverlappingEdit);
        }
        match self.entries.get_mut(&path) {
            None => {
                self.entries.insert(path, PatchOp::BytePatches(vec![op]));
                Ok(())
            }
            Some(PatchOp::BytePatches(ops)) => {
                if ops.iter().any(|existing| existing.overlaps(&op)) {
                    return Err(PatchError::OverlappingEdit);
                }
                let pos = ops
                    .binary_search_by_key(&(op.start(), op.end()), |e| (e.start(), e.end()))
                    .unwrap_or_else(|i| i);
                ops.insert(pos, op);
                Ok(())
            }
            Some(PatchOp::Set(_) | PatchOp::Remove) => Err(PatchError::OverlappingEdit),
        }
    }

    /// Construct a [`PatchTree`] from a legacy [`FieldDiff`], rejecting overlapping edits.
    pub fn from_field_diff(diff: &FieldDiff) -> Result<Self, PatchError> {
        let mut tree = Self::new();
        for edit in diff.edits() {
            match &edit.op {
                EditOp::Set(v) => tree.insert_set(edit.path.clone(), v.clone())?,
                EditOp::Remove => tree.insert_remove(edit.path.clone())?,
            }
        }
        Ok(tree)
    }

    /// Compute the exact [`RegionMask`] write effect of this [`PatchTree`]:
    /// - `Set` -> `RegionMask::from_path(path)`
    /// - `Remove` on list index `i` -> `[i..∞)` shift range; otherwise `RegionMask::from_path(path)`
    /// - `BytePatchOp::Overwrite` -> exact `[start .. start + len)` byte interval
    /// - `BytePatchOp::Splice` -> `[start .. ∞)` byte shift interval
    pub fn write_mask(&self) -> RegionMask {
        let mut mask = RegionMask::empty();
        for (path, op) in &self.entries {
            match op {
                PatchOp::Set(_) => {
                    mask = mask.union(&RegionMask::from_path(path));
                }
                PatchOp::Remove => {
                    mask = mask.union(&list_removal_effect_mask(path));
                }
                PatchOp::BytePatches(ops) => {
                    for bp in ops {
                        let p = path_with_terminal_byte_range(path, bp.effect_range());
                        mask = mask.union(&RegionMask::from_path(&p));
                    }
                }
            }
        }
        mask
    }

    /// Map a post-image byte offset on `path` back to its pre-image byte offset if `path` only
    /// shifted downstream spans. Returns `None` if `offset` lies inside a mutated range.
    pub fn shift_span_after(&self, path: &FieldPath, start: u64, end: u64) -> Option<(u64, u64)> {
        let Some(PatchOp::BytePatches(ops)) = self.entries.get(path) else {
            return Some((start, end));
        };
        let mut delta_start = 0i128;
        let mut delta_end = 0i128;
        for op in ops {
            if op.end() <= start {
                delta_start += op.len_delta();
                delta_end += op.len_delta();
            } else if op.start() >= end {
                break;
            } else {
                // Span intersects a modified range.
                return None;
            }
        }
        let new_start = u64::try_from(start as i128 + delta_start).ok()?;
        let new_end = u64::try_from(end as i128 + delta_end).ok()?;
        Some((new_start, new_end))
    }

    /// Compose two sequential patches (`self` applied first, then `next`) into one canonical
    /// [`PatchTree`] such that `arc.fork_patch(&a.compose(&b)?) == arc.fork_patch(&a)?.fork_patch(&b)?`.
    pub fn compose(&self, next: &Self) -> Result<Self, PatchError> {
        let mut out = self.clone();
        for (npath, nop) in &next.entries {
            // If `next` touches an ancestor of entries in `out`, or vice versa:
            match nop {
                PatchOp::Set(val) => {
                    out.entries.retain(|ep, _| !exact_paths_overlap(ep, npath));
                    out.entries.insert(npath.clone(), PatchOp::Set(val.clone()));
                }
                PatchOp::Remove => {
                    out.entries.retain(|ep, _| !exact_paths_overlap(ep, npath));
                    out.entries.insert(npath.clone(), PatchOp::Remove);
                }
                PatchOp::BytePatches(nops) => {
                    if out.has_ancestor_or_descendant(npath) {
                        return Err(PatchError::IncompatibleComposition);
                    }
                    match out.entries.get(npath).cloned() {
                        None => {
                            out.entries
                                .insert(npath.clone(), PatchOp::BytePatches(nops.clone()));
                        }
                        Some(PatchOp::Remove) => {
                            return Err(PatchError::IncompatibleComposition);
                        }
                        Some(PatchOp::Set(FieldValue::Bytes(old))) => {
                            let (patched, _) = apply_byte_patches_to_slice(&old, nops)?;
                            out.entries
                                .insert(npath.clone(), PatchOp::Set(FieldValue::Bytes(patched)));
                        }
                        Some(PatchOp::Set(FieldValue::String(old))) => {
                            let (patched, _) = apply_byte_patches_to_slice(old.as_bytes(), nops)?;
                            let s = std::str::from_utf8(&patched)
                                .map_err(|_| PatchError::NonUtf8StringPatch)?;
                            out.entries
                                .insert(npath.clone(), PatchOp::Set(FieldValue::string(s)));
                        }
                        Some(PatchOp::Set(_)) => {
                            return Err(PatchError::NotBytesOrString);
                        }
                        Some(PatchOp::BytePatches(aops)) => {
                            let merged = compose_byte_patch_lists(&aops, nops)?;
                            if merged.is_empty() {
                                out.entries.remove(npath);
                            } else {
                                out.entries
                                    .insert(npath.clone(), PatchOp::BytePatches(merged));
                            }
                        }
                    }
                }
            }
        }
        Ok(out)
    }

    /// Apply this [`PatchTree`] to `arc`, returning the new forked [`ProtoArc`].
    pub fn apply_to(&self, arc: &ProtoArc) -> Result<ProtoArc, PatchError> {
        let (forked, _) = self.apply_internal(arc, false)?;
        Ok(forked)
    }

    /// Apply this [`PatchTree`] to `arc`, returning `(new_arc, inverse_patch)` where
    /// `new_arc.fork_patch(&inverse_patch)` restores the exact original tree and `TreeHash`.
    pub fn apply_with_inverse(&self, arc: &ProtoArc) -> Result<(ProtoArc, PatchTree), PatchError> {
        self.apply_internal(arc, true)
    }

    /// Apply this [`PatchTree`] to a cold or partially hydrated `arc` backed by `store` (SHA-256),
    /// hydrating only the touched routing spines and updating cold 4 KiB chunk trees in
    /// `O(log_arity(N) + |touched_chunks|)` block reads and writes on same-length overwrites.
    pub fn apply_to_hydrating(
        &self,
        arc: &ProtoArc,
        store: &(impl BlockStore + ?Sized),
    ) -> Result<ProtoArc, PatchError> {
        let opts = DecodeOptions::untrusted().with_map_scheme(arc.map_scheme());
        self.apply_to_hydrating_with(arc, &protoarc_rule::Sha256Alg::new(), store, &opts)
    }

    /// Apply this [`PatchTree`] to a cold or partially hydrated `arc` under explicit `alg` and
    /// `opts`.
    pub fn apply_to_hydrating_with(
        &self,
        arc: &ProtoArc,
        alg: &dyn HasherAlg,
        store: &(impl BlockStore + ?Sized),
        opts: &DecodeOptions,
    ) -> Result<ProtoArc, PatchError> {
        let (forked, _) = self.apply_internal_hydrating(arc, false, alg, store, opts)?;
        Ok(forked)
    }

    /// Apply this [`PatchTree`] to a cold or partially hydrated `arc` under explicit `alg` and
    /// `opts`, returning `(new_arc, inverse_patch)`.
    pub fn apply_with_inverse_hydrating_with(
        &self,
        arc: &ProtoArc,
        alg: &dyn HasherAlg,
        store: &(impl BlockStore + ?Sized),
        opts: &DecodeOptions,
    ) -> Result<(ProtoArc, PatchTree), PatchError> {
        self.apply_internal_hydrating(arc, true, alg, store, opts)
    }

    /// Apply same-length `BytePatches` on `leaf_path` into an existing [`BytesChunkLevels`]
    /// in-place, rehashing only the touched 4 KiB chunks. Returns `Ok(true)` if updated
    /// in-place, or `Ok(false)` if `leaf_path` had a length-changing splice or whole-value edit
    /// requiring a rebuild.
    pub fn update_chunk_levels_in_place(
        &self,
        leaf_path: &FieldPath,
        buf: &mut [u8],
        levels: &mut BytesChunkLevels,
        alg: &dyn HasherAlg,
    ) -> Result<bool, PatchError> {
        let Some(op) = self.entries.get(leaf_path) else {
            return Ok(true);
        };
        let PatchOp::BytePatches(ops) = op else {
            return Ok(false);
        };
        if ops.iter().any(|o| matches!(o, BytePatchOp::Splice { .. })) {
            return Ok(false);
        }
        for o in ops {
            if let BytePatchOp::Overwrite { start, bytes } = o {
                levels.update_in_place(buf, *start as usize, bytes, alg)?;
            }
        }
        Ok(true)
    }

    fn apply_internal(
        &self,
        arc: &ProtoArc,
        build_inverse: bool,
    ) -> Result<(ProtoArc, PatchTree), PatchError> {
        if self.is_empty() {
            return Ok((arc.clone(), PatchTree::new()));
        }
        let mut edits = Vec::with_capacity(self.entries.len());
        let mut inverse = PatchTree::new();

        for (path, op) in &self.entries {
            match op {
                PatchOp::Set(val) => {
                    if build_inverse {
                        match arc.get(path)? {
                            Some(prev) => {
                                inverse
                                    .entries
                                    .insert(path.clone(), PatchOp::Set(prev.clone()));
                            }
                            None => {
                                inverse.entries.insert(path.clone(), PatchOp::Remove);
                            }
                        }
                    }
                    edits.push(FieldEdit::set(path.clone(), val.clone()));
                }
                PatchOp::Remove => {
                    if build_inverse && let Some(prev) = arc.get(path)? {
                        inverse
                            .entries
                            .insert(path.clone(), PatchOp::Set(prev.clone()));
                    }
                    edits.push(FieldEdit::remove(path.clone()));
                }
                PatchOp::BytePatches(ops) => {
                    let prev = arc.get(path)?.ok_or(PatchError::NotBytesOrString)?;
                    match prev {
                        FieldValue::Bytes(old) => {
                            let (patched, inv_ops) = apply_byte_patches_to_slice(old, ops)?;
                            if build_inverse && !inv_ops.is_empty() {
                                inverse
                                    .entries
                                    .insert(path.clone(), PatchOp::BytePatches(inv_ops));
                            }
                            edits.push(FieldEdit::set(path.clone(), FieldValue::Bytes(patched)));
                        }
                        FieldValue::String(old) => {
                            let (patched, inv_ops) =
                                apply_byte_patches_to_slice(old.as_bytes(), ops)?;
                            let new_str = std::str::from_utf8(&patched)
                                .map_err(|_| PatchError::NonUtf8StringPatch)?;
                            if build_inverse && !inv_ops.is_empty() {
                                inverse
                                    .entries
                                    .insert(path.clone(), PatchOp::BytePatches(inv_ops));
                            }
                            edits.push(FieldEdit::set(path.clone(), FieldValue::string(new_str)));
                        }
                        _ => return Err(PatchError::NotBytesOrString),
                    }
                }
            }
        }

        let forked = arc.fork(&FieldDiff::new(edits))?;
        Ok((forked, inverse))
    }

    fn apply_internal_hydrating(
        &self,
        arc: &ProtoArc,
        build_inverse: bool,
        alg: &dyn HasherAlg,
        store: &(impl BlockStore + ?Sized),
        opts: &DecodeOptions,
    ) -> Result<(ProtoArc, PatchTree), PatchError> {
        if self.is_empty() {
            return Ok((arc.clone(), PatchTree::new()));
        }
        let chunk_config = *arc.root().chunk_config();
        let mut spine_root = std::sync::Arc::clone(arc.root());
        for (path, op) in &self.entries {
            let for_remove = matches!(op, PatchOp::Remove);
            spine_root = hydrate_spine_to_target(
                &spine_root,
                path.steps(),
                for_remove,
                alg,
                store,
                opts,
                chunk_config,
            )?;
        }
        let working = ProtoArc::from_node(spine_root);
        let alg_id = alg.algorithm_id();
        let mut edits = Vec::with_capacity(self.entries.len());
        let mut inverse = PatchTree::new();

        for (path, op) in &self.entries {
            match op {
                PatchOp::Set(val) => {
                    if build_inverse {
                        match working.get(path)? {
                            Some(prev) => {
                                inverse
                                    .entries
                                    .insert(path.clone(), PatchOp::Set(prev.clone()));
                            }
                            None => {
                                inverse.entries.insert(path.clone(), PatchOp::Remove);
                            }
                        }
                    }
                    edits.push(FieldEdit::set(path.clone(), val.clone()));
                }
                PatchOp::Remove => {
                    if build_inverse && let Some(prev) = working.get(path)? {
                        inverse
                            .entries
                            .insert(path.clone(), PatchOp::Set(prev.clone()));
                    }
                    edits.push(FieldEdit::remove(path.clone()));
                }
                PatchOp::BytePatches(ops) => {
                    let prev = working.get(path)?.ok_or(PatchError::NotBytesOrString)?;
                    let all_overwrites = ops
                        .iter()
                        .all(|o| matches!(o, BytePatchOp::Overwrite { .. }));
                    match prev {
                        FieldValue::Bytes(old) => {
                            let (patched, inv_ops) = apply_byte_patches_to_slice(old, ops)?;
                            if build_inverse && !inv_ops.is_empty() {
                                inverse
                                    .entries
                                    .insert(path.clone(), PatchOp::BytePatches(inv_ops));
                            }
                            edits.push(FieldEdit::set(path.clone(), FieldValue::Bytes(patched)));
                        }
                        FieldValue::String(old) => {
                            let (patched, inv_ops) =
                                apply_byte_patches_to_slice(old.as_bytes(), ops)?;
                            let new_str = std::str::from_utf8(&patched)
                                .map_err(|_| PatchError::NonUtf8StringPatch)?;
                            if build_inverse && !inv_ops.is_empty() {
                                inverse
                                    .entries
                                    .insert(path.clone(), PatchOp::BytePatches(inv_ops));
                            }
                            edits.push(FieldEdit::set(path.clone(), FieldValue::string(new_str)));
                        }
                        FieldValue::ColdBytes(cold) => {
                            let target = cold
                                .get(alg_id)
                                .ok_or(ArcError::MissingAlgorithmHash { algorithm: alg_id })?;
                            if all_overwrites && cold.hashes().len() == 1 {
                                let pairs: Vec<(u64, &[u8])> =
                                    ops.iter().map(|o| (o.start(), o.bytes())).collect();
                                match patch_cold_chunk_overwrites(
                                    target,
                                    false,
                                    &pairs,
                                    build_inverse,
                                    alg,
                                    store,
                                    opts,
                                    &chunk_config,
                                )? {
                                    ColdChunkPatchOutcome::Patched {
                                        new_root,
                                        old_slices,
                                    } => {
                                        if build_inverse {
                                            let mut inv_ops = Vec::with_capacity(old_slices.len());
                                            for ((start, _), old_slice) in
                                                pairs.iter().zip(old_slices)
                                            {
                                                if let Ok(inv) =
                                                    BytePatchOp::overwrite(*start, old_slice)
                                                {
                                                    inv_ops.push(inv);
                                                }
                                            }
                                            if !inv_ops.is_empty() {
                                                inverse.entries.insert(
                                                    path.clone(),
                                                    PatchOp::BytePatches(inv_ops),
                                                );
                                            }
                                        }
                                        edits.push(FieldEdit::set(
                                            path.clone(),
                                            FieldValue::ColdBytes(ColdRef::single(new_root)),
                                        ));
                                    }
                                    ColdChunkPatchOutcome::OutOfBounds { len, start, end } => {
                                        return Err(PatchError::OutOfBounds { len, start, end });
                                    }
                                    ColdChunkPatchOutcome::InvalidUtf8
                                    | ColdChunkPatchOutcome::NeedsFullStringHydration => {
                                        unreachable!("bytes chunk tree does not validate UTF-8")
                                    }
                                }
                            } else {
                                let old = hydrate_bytes_from_store(target, alg, store, opts)?;
                                let (patched, inv_ops) = apply_byte_patches_to_slice(&old, ops)?;
                                if build_inverse && !inv_ops.is_empty() {
                                    inverse
                                        .entries
                                        .insert(path.clone(), PatchOp::BytePatches(inv_ops));
                                }
                                let fv = if patched.len() > chunk_config.inline_bytes_threshold
                                    && cold.hashes().len() == 1
                                {
                                    let new_root = dehydrate_chunk_value_to_store(
                                        &patched,
                                        false,
                                        &chunk_config,
                                        alg,
                                        store,
                                    )?;
                                    FieldValue::ColdBytes(ColdRef::single(new_root))
                                } else {
                                    FieldValue::Bytes(patched)
                                };
                                edits.push(FieldEdit::set(path.clone(), fv));
                            }
                        }
                        FieldValue::ColdString(cold) => {
                            let target = cold
                                .get(alg_id)
                                .ok_or(ArcError::MissingAlgorithmHash { algorithm: alg_id })?;
                            let mut handled_cold = false;
                            if all_overwrites && cold.hashes().len() == 1 {
                                let pairs: Vec<(u64, &[u8])> =
                                    ops.iter().map(|o| (o.start(), o.bytes())).collect();
                                match patch_cold_chunk_overwrites(
                                    target,
                                    true,
                                    &pairs,
                                    build_inverse,
                                    alg,
                                    store,
                                    opts,
                                    &chunk_config,
                                )? {
                                    ColdChunkPatchOutcome::Patched {
                                        new_root,
                                        old_slices,
                                    } => {
                                        if build_inverse {
                                            let mut inv_ops = Vec::with_capacity(old_slices.len());
                                            for ((start, _), old_slice) in
                                                pairs.iter().zip(old_slices)
                                            {
                                                if let Ok(inv) =
                                                    BytePatchOp::overwrite(*start, old_slice)
                                                {
                                                    inv_ops.push(inv);
                                                }
                                            }
                                            if !inv_ops.is_empty() {
                                                inverse.entries.insert(
                                                    path.clone(),
                                                    PatchOp::BytePatches(inv_ops),
                                                );
                                            }
                                        }
                                        edits.push(FieldEdit::set(
                                            path.clone(),
                                            FieldValue::ColdString(ColdRef::single(new_root)),
                                        ));
                                        handled_cold = true;
                                    }
                                    ColdChunkPatchOutcome::OutOfBounds { len, start, end } => {
                                        return Err(PatchError::OutOfBounds { len, start, end });
                                    }
                                    ColdChunkPatchOutcome::InvalidUtf8 => {
                                        return Err(PatchError::NonUtf8StringPatch);
                                    }
                                    ColdChunkPatchOutcome::NeedsFullStringHydration => {}
                                }
                            }
                            if !handled_cold {
                                let old = hydrate_string_from_store(target, alg, store, opts)?;
                                let (patched, inv_ops) =
                                    apply_byte_patches_to_slice(old.as_bytes(), ops)?;
                                let new_str = std::str::from_utf8(&patched)
                                    .map_err(|_| PatchError::NonUtf8StringPatch)?;
                                if build_inverse && !inv_ops.is_empty() {
                                    inverse
                                        .entries
                                        .insert(path.clone(), PatchOp::BytePatches(inv_ops));
                                }
                                let fv = if new_str.len() > chunk_config.inline_bytes_threshold
                                    && cold.hashes().len() == 1
                                {
                                    let new_root = dehydrate_chunk_value_to_store(
                                        new_str.as_bytes(),
                                        true,
                                        &chunk_config,
                                        alg,
                                        store,
                                    )?;
                                    FieldValue::ColdString(ColdRef::single(new_root))
                                } else {
                                    FieldValue::string(new_str)
                                };
                                edits.push(FieldEdit::set(path.clone(), fv));
                            }
                        }
                        _ => return Err(PatchError::NotBytesOrString),
                    }
                }
            }
        }

        let forked = working.fork(&FieldDiff::new(edits))?;
        Ok((forked, inverse))
    }

    /// Encode this [`PatchTree`] into canonical `PFD2` bytes (`"PAFD" | u8(2) | ...`).
    pub fn encode_pfd2(&self) -> Result<Vec<u8>, DiffCodecError> {
        let mut out = Vec::with_capacity(32);
        out.extend_from_slice(FIELD_DIFF_MAGIC);
        out.push(FIELD_DIFF_VERSION_V2);
        put_varint(&mut out, self.entries.len() as u64);
        for (path, op) in &self.entries {
            encode_path(&mut out, path)?;
            match op {
                PatchOp::Remove => out.push(PFD2_OP_REMOVE),
                PatchOp::Set(v) => {
                    out.push(PFD2_OP_SET);
                    encode_value(&mut out, v)?;
                }
                PatchOp::BytePatches(ops) => {
                    out.push(PFD2_OP_BYTE_PATCHES);
                    put_varint(&mut out, ops.len() as u64);
                    for bp in ops {
                        match bp {
                            BytePatchOp::Overwrite { start, bytes } => {
                                out.push(BYTE_PATCH_OVERWRITE);
                                put_varint(&mut out, *start);
                                put_len_bytes(&mut out, bytes);
                            }
                            BytePatchOp::Splice { start, end, bytes } => {
                                out.push(BYTE_PATCH_SPLICE);
                                put_varint(&mut out, *start);
                                put_varint(&mut out, *end);
                                put_len_bytes(&mut out, bytes);
                            }
                        }
                    }
                }
            }
        }
        Ok(out)
    }

    /// Decode canonical `PFD2` bytes into a [`PatchTree`], strictly refusing non-canonical
    /// ordering, overlapping paths or byte patches, invalid splices, or trailing bytes.
    pub fn decode_pfd2(
        bytes: &[u8],
        chunk_config: ChunkTreeConfig,
        mode: RedactionMode,
    ) -> Result<Self, PatchError> {
        chunk_config.validate().map_err(DiffCodecError::from)?;
        let mut cur = bytes;
        let magic = take(&mut cur, 4)?;
        if magic != FIELD_DIFF_MAGIC {
            return Err(DiffCodecError::BadMagic.into());
        }
        let version = take_u8(&mut cur)?;
        if version != FIELD_DIFF_VERSION_V2 {
            return Err(DiffCodecError::UnsupportedVersion(version).into());
        }
        let count = varint::read_varint_usize(&mut cur).map_err(DiffCodecError::from)?;
        let mut tree = PatchTree::new();
        let mut prev_path: Option<FieldPath> = None;

        for _ in 0..count {
            let path = decode_path(&mut cur)?;
            if let Some(ref prev) = prev_path
                && &path <= prev
            {
                return Err(DiffCodecError::NotAscending("patch paths").into());
            }
            prev_path = Some(path.clone());

            match take_u8(&mut cur)? {
                PFD2_OP_REMOVE => {
                    tree.insert_remove(path)?;
                }
                PFD2_OP_SET => {
                    let val = decode_value(&mut cur, chunk_config, mode, 0)?;
                    tree.insert_set(path, val)?;
                }
                PFD2_OP_BYTE_PATCHES => {
                    let bp_count =
                        varint::read_varint_usize(&mut cur).map_err(DiffCodecError::from)?;
                    if bp_count == 0 {
                        return Err(PatchError::InvalidByteRange("empty BytePatches list"));
                    }
                    let mut prev_key: Option<(u64, u64)> = None;
                    for _ in 0..bp_count {
                        let bp = match take_u8(&mut cur)? {
                            BYTE_PATCH_OVERWRITE => {
                                let start = varint::read_varint_u64(&mut cur)
                                    .map_err(DiffCodecError::from)?;
                                let data = take_len_bytes(&mut cur)?;
                                BytePatchOp::overwrite(start, Bytes::copy_from_slice(data))?
                            }
                            BYTE_PATCH_SPLICE => {
                                let start = varint::read_varint_u64(&mut cur)
                                    .map_err(DiffCodecError::from)?;
                                let end = varint::read_varint_u64(&mut cur)
                                    .map_err(DiffCodecError::from)?;
                                let data = take_len_bytes(&mut cur)?;
                                if end < start || data.len() as u64 == end - start {
                                    return Err(PatchError::InvalidByteRange(
                                        "non-canonical splice (use overwrite for equal length)",
                                    ));
                                }
                                BytePatchOp::Splice {
                                    start,
                                    end,
                                    bytes: Bytes::copy_from_slice(data),
                                }
                            }
                            tag => {
                                return Err(DiffCodecError::UnknownTag {
                                    what: "byte patch",
                                    tag,
                                }
                                .into());
                            }
                        };
                        let key = (bp.start(), bp.end());
                        if let Some(pk) = prev_key
                            && key <= pk
                        {
                            return Err(DiffCodecError::NotAscending("byte patches").into());
                        }
                        prev_key = Some(key);
                        tree.insert_byte_patch(path.clone(), bp)?;
                    }
                }
                tag => {
                    return Err(DiffCodecError::UnknownTag {
                        what: "pfd2 op",
                        tag,
                    }
                    .into());
                }
            }
        }

        if !cur.is_empty() {
            return Err(DiffCodecError::TrailingBytes(cur.len()).into());
        }
        Ok(tree)
    }
}

/// Apply sorted disjoint pre-image `ops` to `old`, returning `(patched_bytes, inverse_ops)`.
fn apply_byte_patches_to_slice(
    old: &[u8],
    ops: &[BytePatchOp],
) -> Result<(Bytes, Vec<BytePatchOp>), PatchError> {
    let old_len = old.len() as u64;
    let mut new_len_i128 = old_len as i128;
    for op in ops {
        if op.end() > old_len {
            return Err(PatchError::OutOfBounds {
                len: old_len,
                start: op.start(),
                end: op.end(),
            });
        }
        new_len_i128 += op.len_delta();
    }

    let mut out = Vec::with_capacity(new_len_i128.max(0) as usize);
    let mut inv_ops = Vec::with_capacity(ops.len());
    let mut cursor = 0usize;

    for op in ops {
        let s = op.start() as usize;
        let e = op.end() as usize;
        out.extend_from_slice(&old[cursor..s]);
        let post_start = out.len() as u64;
        out.extend_from_slice(op.bytes());
        let post_end = out.len() as u64;
        let replaced = Bytes::copy_from_slice(&old[s..e]);
        if let Ok(inv) = BytePatchOp::splice(post_start, post_end, replaced) {
            inv_ops.push(inv);
        }
        cursor = e;
    }
    out.extend_from_slice(&old[cursor..]);
    Ok((Bytes::from(out), inv_ops))
}

/// Compose two sequential sorted disjoint byte-patch lists (`first` on `T0 -> T1`, then
/// `second` on `T1 -> T2`) into a single minimal sorted disjoint list on `T0 -> T2`.
fn compose_byte_patch_lists(
    first: &[BytePatchOp],
    second: &[BytePatchOp],
) -> Result<Vec<BytePatchOp>, PatchError> {
    if first.is_empty() {
        return Ok(second.to_vec());
    }
    if second.is_empty() {
        return Ok(first.to_vec());
    }
    compose_via_connected_spans(first, second)
}

fn compose_via_connected_spans(
    first: &[BytePatchOp],
    second: &[BytePatchOp],
) -> Result<Vec<BytePatchOp>, PatchError> {
    // 1. Build `T1` timeline: alternating `Orig(t0_lo..t0_hi)` and `Lit(t0_lo..t0_hi, bytes)`.
    struct T1Span {
        t1_lo: u64,
        t1_hi: u64,
        t0_lo: u64,
        t0_hi: u64,
        lit: Option<Vec<u8>>, // None => Orig (1:1 copy from T0), Some => literal bytes from `first`
    }

    let max_t1 = second.iter().map(|b| b.end()).max().unwrap_or(0);
    let mut spans: Vec<T1Span> = Vec::new();
    let mut t0 = 0u64;
    let mut t1 = 0u64;
    for a in first {
        if a.start() > t0 {
            let len = a.start() - t0;
            spans.push(T1Span {
                t1_lo: t1,
                t1_hi: t1 + len,
                t0_lo: t0,
                t0_hi: a.start(),
                lit: None,
            });
            t1 += len;
        }
        let len = a.bytes().len() as u64;
        spans.push(T1Span {
            t1_lo: t1,
            t1_hi: t1 + len,
            t0_lo: a.start(),
            t0_hi: a.end(),
            lit: Some(a.bytes().to_vec()),
        });
        t0 = a.end();
        t1 += len;
    }
    if t1 < max_t1 {
        let len = max_t1 - t1;
        spans.push(T1Span {
            t1_lo: t1,
            t1_hi: t1 + len,
            t0_lo: t0,
            t0_hi: t0 + len,
            lit: None,
        });
        t0 += len;
        t1 += len;
    }
    // Sentinel for pure insertions at exact end of timeline.
    let end_t0 = t0;
    let end_t1 = t1;

    // 2. Partition `Orig` spans at every `b.start()` and `b.end()` so every `b` starts and ends
    //    either at a span boundary or inside a `Lit` span.
    let mut cuts: Vec<u64> = Vec::with_capacity(second.len() * 2);
    for b in second {
        cuts.push(b.start());
        cuts.push(b.end());
    }
    cuts.sort_unstable();
    cuts.dedup();

    let mut refined: Vec<T1Span> = Vec::with_capacity(spans.len() + cuts.len());
    for sp in spans {
        if sp.lit.is_some() {
            refined.push(sp);
            continue;
        }
        let mut cur_t1 = sp.t1_lo;
        let mut cur_t0 = sp.t0_lo;
        for &c in &cuts {
            if c > cur_t1 && c < sp.t1_hi {
                let len = c - cur_t1;
                refined.push(T1Span {
                    t1_lo: cur_t1,
                    t1_hi: c,
                    t0_lo: cur_t0,
                    t0_hi: cur_t0 + len,
                    lit: None,
                });
                cur_t1 = c;
                cur_t0 += len;
            }
        }
        if cur_t1 < sp.t1_hi {
            refined.push(T1Span {
                t1_lo: cur_t1,
                t1_hi: sp.t1_hi,
                t0_lo: cur_t0,
                t0_hi: sp.t0_hi,
                lit: None,
            });
        }
    }

    // 3. Emit atomic `T0 -> bytes` chunks by walking `refined` and `second` in lockstep.
    //    Any contiguous run of `Lit` or `second`-affected spans merges into a single `BytePatchOp`.
    struct PendingMod {
        t0_lo: u64,
        t0_hi: u64,
        bytes: Vec<u8>,
    }

    let mut mods: Vec<PendingMod> = Vec::new();
    let push_mod = |mods: &mut Vec<PendingMod>, t0_lo: u64, t0_hi: u64, bytes: &[u8]| {
        if let Some(last) = mods.last_mut()
            && last.t0_hi == t0_lo
        {
            last.t0_hi = t0_hi;
            last.bytes.extend_from_slice(bytes);
            return;
        }
        mods.push(PendingMod {
            t0_lo,
            t0_hi,
            bytes: bytes.to_vec(),
        });
    };

    let mut bi = 0usize;
    let mut si = 0usize;
    while si < refined.len() || bi < second.len() {
        // Handle any `second[bi]` starting at or before current span's `t1_lo` (including pure
        // insertions at `t1_lo` or past `end_t1`).
        let next_t1 = refined.get(si).map_or(end_t1, |s| s.t1_lo);
        if bi < second.len()
            && second[bi].start() == second[bi].end()
            && second[bi].start() <= next_t1
        {
            let ins_t0 = refined.get(si).map_or(end_t0, |s| s.t0_lo);
            push_mod(&mut mods, ins_t0, ins_t0, second[bi].bytes());
            bi += 1;
            continue;
        }

        if si >= refined.len() {
            // Remaining `second` ops past `end_t1` (cannot happen for valid inputs, safe guard).
            break;
        }

        let sp = &refined[si];
        // Case A: `sp` is an `Orig` span. Because we split `Orig` at all `b.start`/`b.end`,
        // either `sp` is completely covered by `second[bi]` or completely untouched!
        if sp.lit.is_none() {
            if bi < second.len() && second[bi].start() <= sp.t1_lo && sp.t1_hi <= second[bi].end() {
                let b_bytes = if second[bi].start() == sp.t1_lo {
                    second[bi].bytes()
                } else {
                    &[]
                };
                push_mod(&mut mods, sp.t0_lo, sp.t0_hi, b_bytes);
                if sp.t1_hi == second[bi].end() {
                    bi += 1;
                }
            }
            // Untouched `Orig` span: emit nothing (breaks adjacency in `mods`).
            si += 1;
            continue;
        }

        // Case B: `sp` is a `Lit` span `[sp.t1_lo .. sp.t1_hi)`. Apply all `second` ops that
        // overlap `sp` (including insertions at `sp.t1_lo < pos < sp.t1_hi` and overwrites/splices
        // that start inside `sp` and may extend past `sp.t1_hi`).
        let lit_bytes = sp.lit.as_ref().unwrap();
        let mut cursor_t1 = sp.t1_lo;
        let mut acc_bytes = Vec::new();
        while bi < second.len() {
            let b = &second[bi];
            if b.start() >= sp.t1_hi {
                break;
            }
            if b.end() <= sp.t1_lo && b.start() != b.end() {
                bi += 1;
                continue;
            }
            // Copy untouched prefix of `lit_bytes` before `b.start()`.
            if b.start() > cursor_t1 {
                let lo = (cursor_t1 - sp.t1_lo) as usize;
                let hi = (b.start().min(sp.t1_hi) - sp.t1_lo) as usize;
                acc_bytes.extend_from_slice(&lit_bytes[lo..hi]);
                cursor_t1 = b.start().min(sp.t1_hi);
            }
            // Emit `b.bytes()` once (at the span containing `b.start()`).
            if b.start() >= sp.t1_lo {
                acc_bytes.extend_from_slice(b.bytes());
            }
            if b.end() <= sp.t1_hi {
                cursor_t1 = cursor_t1.max(b.end());
                bi += 1;
            } else {
                // `b` continues past `sp.t1_hi` into subsequent spans; keep `bi` active!
                cursor_t1 = sp.t1_hi;
                break;
            }
        }
        if cursor_t1 < sp.t1_hi {
            let lo = (cursor_t1 - sp.t1_lo) as usize;
            acc_bytes.extend_from_slice(&lit_bytes[lo..]);
        }
        push_mod(&mut mods, sp.t0_lo, sp.t0_hi, &acc_bytes);
        si += 1;
    }

    let mut out = Vec::with_capacity(mods.len());
    for m in mods {
        if m.t0_lo == m.t0_hi && m.bytes.is_empty() {
            continue;
        }
        out.push(BytePatchOp::splice(m.t0_lo, m.t0_hi, m.bytes)?);
    }
    Ok(out)
}

/// Convenience helper for converting a single `(FieldPath with ByteRange, Bytes)` overwrite into a
/// [`PatchTree`].
pub fn patch_tree_from_byte_range_overwrite(
    path: &FieldPath,
    bytes: impl Into<Bytes>,
) -> Result<PatchTree, PatchError> {
    let steps = path.steps();
    let Some(last) = steps.last() else {
        return Err(PatchError::EmptyPath);
    };
    let Some(br) = last.byte_range else {
        return Err(PatchError::InvalidByteRange("path lacks byte_range"));
    };
    let bytes = bytes.into();
    let Some(end) = br.end else {
        return Err(PatchError::InvalidByteRange(
            "byte overwrite requires a bounded ByteRange",
        ));
    };
    if end < br.start || (end - br.start) != bytes.len() as u64 {
        return Err(PatchError::InvalidByteRange(
            "bytes length does not match ByteRange",
        ));
    }
    let mut base_steps: Vec<PathStep> = steps.to_vec();
    base_steps.last_mut().unwrap().byte_range = None;
    let mut tree = PatchTree::new();
    tree.insert_byte_overwrite(FieldPath::new(base_steps), br.start, bytes)?;
    Ok(tree)
}
