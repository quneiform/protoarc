// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Canonical, domain-separated regional digests (`ProtoArc::region_hash`) over the exact
//! boundary frontier of a [`RegionMask`].
//!
//! `region_hash` satisfies three core invariants:
//!
//! 1. **Frame Law (Non-Interference):** mutating, inserting, or deleting any field, map key,
//!    list element, or byte slice disjoint from `mask` leaves `arc.region_hash(mask)`
//!    bit-identical.
//! 2. **Hot-vs-Cold Parity & $O(1)$ Boundary Short-Circuiting:** any child subtree wholly
//!    covered by `mask` (no exclusions beneath it) contributes its canonical `TreeHash`
//!    directly without descending or hydrating — so `region_hash` on a hot tree produces the
//!    exact same [`TreeHash`] as `region_hash_hydrating` on a dehydrated cold tree while
//!    fetching **zero** sibling subtrees and **zero** fully-covered `Cold` boundary leaves.
//! 3. **Universal & Empty Fast Paths:** `RegionMask::all()` returns `self.root_hash(alg)` in
//!    $O(1)$ without descending; `RegionMask::empty()` returns a deterministic empty-region
//!    digest under `TAG_REGION_HASH`.

use std::ops::Range;
use std::sync::Arc;

use protoarc_rule::{
    BlockKind, ByteRange, COLLECTION_THRESHOLD, ChunkTreeConfig, FieldKindTag, HasherAlg, MapKey,
    MapKeyTag, MapScheme, Scalar, Sha256Alg, TreeHash, hash_bytes_chunk_tree_dyn,
    hash_string_chunk_tree_dyn,
};

use crate::mask_tree::RegionMask;
use crate::node::{ArcError, ColdRef, NodeRef, ProtoArc, ProtoNode};
use crate::store::{
    BlockStore, DecodeOptions, decode_error, expect_block, hydrate_list_from_store,
    load_node_with_alg_and_config,
};
use crate::value::{FieldValue, StubKind};

/// Domain-separation tag for canonical region digests computed by [`ProtoArc::region_hash`].
pub const TAG_REGION_HASH: &[u8] = b"protoarc:v4:region-hash";

const REGION_KIND_EMPTY: u8 = 0x00;
const REGION_KIND_MESSAGE: u8 = 0x01;
const REGION_KIND_WHOLE_MESSAGE: u8 = 0x02;
const REGION_KIND_SCALAR: u8 = 0x03;
const REGION_KIND_WHOLE_BYTES: u8 = 0x04;
const REGION_KIND_BYTES_RANGES: u8 = 0x05;
const REGION_KIND_WHOLE_STRING: u8 = 0x06;
const REGION_KIND_STRING_RANGES: u8 = 0x07;
const REGION_KIND_WHOLE_LIST_INLINE: u8 = 0x08;
const REGION_KIND_WHOLE_LIST_COLLECTION: u8 = 0x09;
const REGION_KIND_PARTIAL_LIST: u8 = 0x0A;
const REGION_KIND_WHOLE_MAP_INLINE: u8 = 0x0B;
const REGION_KIND_WHOLE_MERKLE_MAP: u8 = 0x0C;
const REGION_KIND_PARTIAL_MAP: u8 = 0x0D;
const REGION_KIND_STUB: u8 = 0x0E;

const MAX_CHUNK_TREE_BYTES: usize = 256 * 1024 * 1024;

impl ProtoArc {
    /// Compute the canonical SHA-256 [`TreeHash`] over the exact boundary frontier of `mask`
    /// inside `self`.
    ///
    /// - Returns a deterministic empty-region digest when `mask.is_empty()`.
    /// - Returns `self.root_hash(&Sha256Alg::new())` in $O(1)$ without descending when
    ///   `mask.is_all()`.
    /// - Never visits or clones sibling subtrees disjoint from `mask`.
    /// - Hashes fully-covered child subtrees (`Hot` or `Cold`) in $O(1)$ without descending.
    /// - Fails closed with [`ArcError::ColdNode`], [`ArcError::ColdBytes`], or
    ///   [`ArcError::ColdList`] if `mask` partially intersects a `Cold` node; use
    ///   [`Self::region_hash_hydrating`] to walk cold routing spines from a [`BlockStore`].
    pub fn region_hash(&self, mask: &RegionMask) -> Result<TreeHash, ArcError> {
        self.region_hash_with_alg(mask, &Sha256Alg::new())
    }

    /// Algorithm-generic version of [`Self::region_hash`] parameterized by any [`HasherAlg`].
    pub fn region_hash_with_alg(
        &self,
        mask: &RegionMask,
        alg: &dyn HasherAlg,
    ) -> Result<TreeHash, ArcError> {
        region_hash_arc::<AbsentStore>(self, mask, alg, None)
    }

    /// Compute the canonical SHA-256 [`TreeHash`] over `mask`, lazily loading **only** cold
    /// routing spine nodes along `mask` from `store` while never fetching disjoint sibling
    /// subtrees or fully-covered `Cold` boundary leaves.
    pub fn region_hash_hydrating(
        &self,
        mask: &RegionMask,
        store: &(impl BlockStore + ?Sized),
        opts: &DecodeOptions,
    ) -> Result<TreeHash, ArcError> {
        self.region_hash_hydrating_with_alg(mask, &Sha256Alg::new(), store, opts)
    }

    /// Algorithm-generic version of [`Self::region_hash_hydrating`] parameterized by any
    /// [`HasherAlg`].
    pub fn region_hash_hydrating_with_alg(
        &self,
        mask: &RegionMask,
        alg: &dyn HasherAlg,
        store: &(impl BlockStore + ?Sized),
        opts: &DecodeOptions,
    ) -> Result<TreeHash, ArcError> {
        let ctx = HydrateCtx { store, opts };
        region_hash_arc(self, mask, alg, Some(ctx))
    }
}

struct HydrateCtx<'a, S: BlockStore + ?Sized> {
    store: &'a S,
    opts: &'a DecodeOptions,
}

impl<S: BlockStore + ?Sized> Clone for HydrateCtx<'_, S> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<S: BlockStore + ?Sized> Copy for HydrateCtx<'_, S> {}

impl<S: BlockStore + ?Sized> HydrateCtx<'_, S> {
    fn effective_opts(&self, node_scheme: MapScheme) -> DecodeOptions {
        if matches!(self.opts.map_scheme, MapScheme::Inline)
            && !matches!(node_scheme, MapScheme::Inline)
        {
            self.opts.with_map_scheme(node_scheme)
        } else {
            *self.opts
        }
    }
}

/// Dummy `BlockStore` type used only to satisfy monomorphization for the `None` (no-store)
/// path so `region_hash_with_alg` compiles without needing `dyn BlockStore`.
struct AbsentStore;

impl BlockStore for AbsentStore {
    fn get(&self, _hash: &TreeHash) -> Result<Option<bytes::Bytes>, crate::store::StoreError> {
        unreachable!("AbsentStore is never invoked when hydrate ctx is None")
    }
    fn put(&self, _hash: TreeHash, _bytes: bytes::Bytes) -> Result<(), crate::store::StoreError> {
        unreachable!("AbsentStore is never invoked when hydrate ctx is None")
    }
}

fn region_hash_arc<S: BlockStore + ?Sized>(
    arc: &ProtoArc,
    mask: &RegionMask,
    alg: &dyn HasherAlg,
    hydrate: Option<HydrateCtx<'_, S>>,
) -> Result<TreeHash, ArcError> {
    if mask.is_empty() {
        return Ok(alg.hash_parts(&[TAG_REGION_HASH, &[REGION_KIND_EMPTY]]));
    }
    if mask.is_all() {
        return arc.root_hash(alg);
    }
    match region_hash_node(arc.root(), mask, alg, hydrate)? {
        Some(h) => Ok(h),
        None => {
            let mut buf = Vec::with_capacity(1);
            push_varint(0, &mut buf);
            Ok(alg.hash_parts(&[TAG_REGION_HASH, &[REGION_KIND_MESSAGE], &buf]))
        }
    }
}

// Non-generic entry for `region_hash_with_alg` uses `AbsentStore`.

fn region_hash_node<S: BlockStore + ?Sized>(
    node: &ProtoNode,
    mask: &RegionMask,
    alg: &dyn HasherAlg,
    hydrate: Option<HydrateCtx<'_, S>>,
) -> Result<Option<TreeHash>, ArcError> {
    if mask.is_empty() {
        return Ok(None);
    }
    if mask.is_all() {
        let h = node.hash_for(alg)?;
        return Ok(Some(alg.hash_parts(&[
            TAG_REGION_HASH,
            &[REGION_KIND_WHOLE_MESSAGE],
            h.as_bytes(),
        ])));
    }

    let mut entries: Vec<(u32, TreeHash)> = Vec::new();
    if !mask.covers_root() {
        // Fast path: visit ONLY field numbers explicitly referenced by `mask` (sorted).
        for field_num in mask.referenced_fields() {
            let Some(fv) = node.fields().get(&field_num) else {
                continue;
            };
            if let Some(fh) = region_hash_field(node, field_num, fv, mask, alg, hydrate)? {
                entries.push((field_num, fh));
            }
        }
    } else {
        for (&field_num, fv) in node.fields() {
            if !mask.intersects_field(field_num) {
                continue;
            }
            if let Some(fh) = region_hash_field(node, field_num, fv, mask, alg, hydrate)? {
                entries.push((field_num, fh));
            }
        }
    }

    if entries.is_empty() && !mask.covers_root() {
        return Ok(None);
    }

    let mut buf = Vec::with_capacity(10 + entries.len() * 36);
    push_varint(entries.len() as u64, &mut buf);
    for (field_num, fh) in entries {
        push_varint(u64::from(field_num), &mut buf);
        buf.extend_from_slice(fh.as_bytes());
    }
    Ok(Some(alg.hash_parts(&[
        TAG_REGION_HASH,
        &[REGION_KIND_MESSAGE],
        &buf,
    ])))
}

fn region_hash_field<S: BlockStore + ?Sized>(
    parent: &ProtoNode,
    field_num: u32,
    fv: &FieldValue,
    parent_mask: &RegionMask,
    alg: &dyn HasherAlg,
    hydrate: Option<HydrateCtx<'_, S>>,
) -> Result<Option<TreeHash>, ArcError> {
    let whole_sub = parent_mask.project_field_whole(field_num);
    let has_subscripts = parent_mask.field_has_subscripts(field_num);
    let whole_covered = whole_sub.is_all() && !has_subscripts;

    match fv {
        FieldValue::Repeated(items) => {
            if whole_covered {
                return hash_whole_repeated(parent, field_num, items, alg).map(Some);
            }
            hash_partial_repeated(
                parent,
                field_num,
                items,
                parent_mask,
                &whole_sub,
                alg,
                hydrate,
            )
        }
        FieldValue::ColdRepeated(cold) => {
            let alg_id = alg.algorithm_id();
            let h = cold
                .get(alg_id)
                .ok_or(ArcError::MissingAlgorithmHash { algorithm: alg_id })?;
            if whole_covered {
                let mut buf = Vec::with_capacity(42);
                push_varint(cold.len() as u64, &mut buf);
                buf.extend_from_slice(h.as_bytes());
                return Ok(Some(alg.hash_parts(&[
                    TAG_REGION_HASH,
                    &[REGION_KIND_WHOLE_LIST_COLLECTION],
                    &buf,
                ])));
            }
            let Some(ctx) = hydrate else {
                return Err(ArcError::ColdList(h));
            };
            let eff_opts = ctx.effective_opts(parent.map_scheme());
            let (items, _) =
                hydrate_list_from_store(cold, alg, ctx.store, &eff_opts, parent.mode())?;
            hash_partial_repeated(
                parent,
                field_num,
                &items,
                parent_mask,
                &whole_sub,
                alg,
                hydrate,
            )
        }
        FieldValue::Map(map) => {
            if whole_covered {
                return hash_whole_inline_map(parent, map, alg).map(Some);
            }
            hash_partial_inline_map(
                parent,
                field_num,
                map,
                parent_mask,
                &whole_sub,
                alg,
                hydrate,
            )
        }
        FieldValue::MerkleMap(mm) => {
            if whole_covered {
                let h = mm.promoted_root_hash(alg)?;
                return Ok(Some(alg.hash_parts(&[
                    TAG_REGION_HASH,
                    &[REGION_KIND_WHOLE_MERKLE_MAP],
                    h.as_bytes(),
                ])));
            }
            hash_partial_merkle_map(parent, field_num, mm, parent_mask, &whole_sub, alg, hydrate)
        }
        other => {
            if whole_sub.is_empty() {
                return Ok(None);
            }
            let cached_leaf = parent.cached_leaf_digest(alg.algorithm_id(), field_num);
            region_hash_value(
                parent,
                field_num,
                other,
                &whole_sub,
                cached_leaf,
                alg,
                hydrate,
            )
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn region_hash_value<S: BlockStore + ?Sized>(
    parent: &ProtoNode,
    field_num: u32,
    fv: &FieldValue,
    sub: &RegionMask,
    cached_leaf_digest: Option<TreeHash>,
    alg: &dyn HasherAlg,
    hydrate: Option<HydrateCtx<'_, S>>,
) -> Result<Option<TreeHash>, ArcError> {
    if sub.is_empty() {
        return Ok(None);
    }
    let chunk_cfg = *parent.chunk_config();
    match fv {
        FieldValue::Scalar(s) => {
            if !sub.covers_root() && sub.root_byte_ranges().is_empty() {
                return Ok(None);
            }
            Ok(Some(hash_scalar_value(alg, *s)))
        }
        FieldValue::Bytes(raw) => {
            let ranges = sub.root_byte_ranges();
            if ranges.is_empty() {
                return Ok(None);
            }
            if ranges.len() == 1 && ranges[0] == ByteRange::all() {
                let h = match cached_leaf_digest {
                    Some(h) if raw.len() > chunk_cfg.inline_bytes_threshold => h,
                    _ => hash_bytes_chunk_tree_dyn(alg, raw, &chunk_cfg)?,
                };
                return Ok(Some(alg.hash_parts(&[
                    TAG_REGION_HASH,
                    &[REGION_KIND_WHOLE_BYTES],
                    h.as_bytes(),
                ])));
            }
            hash_hot_byte_ranges(alg, raw, &ranges, false)
        }
        FieldValue::ColdBytes(cref) => {
            let ranges = sub.root_byte_ranges();
            if ranges.is_empty() {
                return Ok(None);
            }
            let h = cold_ref_hash(cref, alg)?;
            if ranges.len() == 1 && ranges[0] == ByteRange::all() {
                return Ok(Some(alg.hash_parts(&[
                    TAG_REGION_HASH,
                    &[REGION_KIND_WHOLE_BYTES],
                    h.as_bytes(),
                ])));
            }
            let Some(ctx) = hydrate else {
                return Err(ArcError::ColdBytes(h));
            };
            let slices =
                read_cold_chunk_ranges(h, false, alg, ctx.store, ctx.opts, &chunk_cfg, &ranges)?;
            Ok(hash_resolved_slices(alg, &slices, false))
        }
        FieldValue::String(s) => {
            let ranges = sub.root_byte_ranges();
            if ranges.is_empty() {
                return Ok(None);
            }
            if ranges.len() == 1 && ranges[0] == ByteRange::all() {
                let h = match cached_leaf_digest {
                    Some(h) if s.len() > chunk_cfg.inline_bytes_threshold => h,
                    _ => hash_string_chunk_tree_dyn(alg, s, &chunk_cfg)?,
                };
                return Ok(Some(alg.hash_parts(&[
                    TAG_REGION_HASH,
                    &[REGION_KIND_WHOLE_STRING],
                    h.as_bytes(),
                ])));
            }
            hash_hot_byte_ranges(alg, s.as_bytes(), &ranges, true)
        }
        FieldValue::ColdString(cref) => {
            let ranges = sub.root_byte_ranges();
            if ranges.is_empty() {
                return Ok(None);
            }
            let h = cold_ref_hash(cref, alg)?;
            if ranges.len() == 1 && ranges[0] == ByteRange::all() {
                return Ok(Some(alg.hash_parts(&[
                    TAG_REGION_HASH,
                    &[REGION_KIND_WHOLE_STRING],
                    h.as_bytes(),
                ])));
            }
            let Some(ctx) = hydrate else {
                return Err(ArcError::ColdBytes(h));
            };
            let slices =
                read_cold_chunk_ranges(h, true, alg, ctx.store, ctx.opts, &chunk_cfg, &ranges)?;
            Ok(hash_resolved_slices(alg, &slices, true))
        }
        FieldValue::Message(nref) => {
            if sub.is_all() {
                let h = nref.hash_for(alg)?;
                return Ok(Some(alg.hash_parts(&[
                    TAG_REGION_HASH,
                    &[REGION_KIND_WHOLE_MESSAGE],
                    h.as_bytes(),
                ])));
            }
            match nref {
                NodeRef::Hot(child) => region_hash_node(child, sub, alg, hydrate),
                NodeRef::Cold(cref) => {
                    let h = cold_ref_hash(cref, alg)?;
                    let Some(ctx) = hydrate else {
                        return Err(ArcError::ColdNode(h));
                    };
                    let eff_opts = ctx.effective_opts(parent.map_scheme());
                    let child = load_node_with_alg_and_config(
                        h,
                        alg,
                        ctx.store,
                        &eff_opts,
                        chunk_cfg,
                        parent.mode(),
                    )?;
                    region_hash_node(&child, sub, alg, hydrate)
                }
            }
        }
        FieldValue::Stub(stub) => {
            if !sub.is_all() {
                return Err(ArcError::HiddenValue {
                    field_number: field_num,
                });
            }
            let alg_id = alg.algorithm_id();
            let h = stub
                .get(alg_id)
                .ok_or(ArcError::MissingAlgorithmHash { algorithm: alg_id })?;
            match stub.kind() {
                StubKind::Value(FieldKindTag::Message) => Ok(Some(alg.hash_parts(&[
                    TAG_REGION_HASH,
                    &[REGION_KIND_WHOLE_MESSAGE],
                    h.as_bytes(),
                ]))),
                StubKind::Value(FieldKindTag::BytesTree) => Ok(Some(alg.hash_parts(&[
                    TAG_REGION_HASH,
                    &[REGION_KIND_WHOLE_BYTES],
                    h.as_bytes(),
                ]))),
                StubKind::Value(FieldKindTag::StringTree) => Ok(Some(alg.hash_parts(&[
                    TAG_REGION_HASH,
                    &[REGION_KIND_WHOLE_STRING],
                    h.as_bytes(),
                ]))),
                StubKind::Value(tag) => Ok(Some(alg.hash_parts(&[
                    TAG_REGION_HASH,
                    &[REGION_KIND_STUB, 0x01, tag as u8],
                    h.as_bytes(),
                ]))),
                StubKind::Chunk => Ok(Some(alg.hash_parts(&[
                    TAG_REGION_HASH,
                    &[REGION_KIND_STUB, 0x02],
                    h.as_bytes(),
                ]))),
            }
        }
        FieldValue::Repeated(_)
        | FieldValue::ColdRepeated(_)
        | FieldValue::Map(_)
        | FieldValue::MerkleMap(_) => {
            // Nested collections cannot occur directly as Protobuf values without an enclosing
            // message; handle defensively by hashing whole if `sub.is_all()`.
            if sub.is_all() {
                region_hash_field(parent, field_num, fv, &RegionMask::all(), alg, hydrate)
            } else {
                Ok(None)
            }
        }
    }
}

fn hash_whole_repeated(
    parent: &ProtoNode,
    field_num: u32,
    items: &Arc<[FieldValue]>,
    alg: &dyn HasherAlg,
) -> Result<TreeHash, ArcError> {
    if items.len() > COLLECTION_THRESHOLD {
        let levels = parent.list_levels_for(alg, field_num, items)?;
        let root = levels.root();
        let mut buf = Vec::with_capacity(42);
        push_varint(items.len() as u64, &mut buf);
        buf.extend_from_slice(root.as_bytes());
        return Ok(alg.hash_parts(&[TAG_REGION_HASH, &[REGION_KIND_WHOLE_LIST_COLLECTION], &buf]));
    }
    let all = RegionMask::all();
    let mut buf = Vec::with_capacity(10 + items.len() * 32);
    push_varint(items.len() as u64, &mut buf);
    for elem in items.iter() {
        let h = region_hash_value::<AbsentStore>(parent, field_num, elem, &all, None, alg, None)?
            .expect("RegionMask::all produces a value digest");
        buf.extend_from_slice(h.as_bytes());
    }
    Ok(alg.hash_parts(&[TAG_REGION_HASH, &[REGION_KIND_WHOLE_LIST_INLINE], &buf]))
}

fn hash_partial_repeated<S: BlockStore + ?Sized>(
    parent: &ProtoNode,
    field_num: u32,
    items: &[FieldValue],
    parent_mask: &RegionMask,
    whole_sub: &RegionMask,
    alg: &dyn HasherAlg,
    hydrate: Option<HydrateCtx<'_, S>>,
) -> Result<Option<TreeHash>, ArcError> {
    let mut entries: Vec<(usize, TreeHash)> = Vec::new();
    if let Some(indices) = parent_mask.explicit_indices(field_num) {
        for idx in indices {
            let Some(elem) = items.get(idx) else {
                continue;
            };
            let sub = parent_mask.project_index(field_num, idx);
            if sub.is_empty() {
                continue;
            }
            if let Some(eh) = region_hash_value(parent, field_num, elem, &sub, None, alg, hydrate)?
            {
                entries.push((idx, eh));
            }
        }
    } else {
        for (idx, elem) in items.iter().enumerate() {
            let sub = parent_mask.project_index(field_num, idx);
            if sub.is_empty() {
                continue;
            }
            if let Some(eh) = region_hash_value(parent, field_num, elem, &sub, None, alg, hydrate)?
            {
                entries.push((idx, eh));
            }
        }
    }

    if entries.is_empty() && !whole_sub.covers_root() {
        return Ok(None);
    }

    let mut buf = Vec::with_capacity(10 + entries.len() * 40);
    push_varint(entries.len() as u64, &mut buf);
    for (idx, eh) in entries {
        push_varint(idx as u64, &mut buf);
        buf.extend_from_slice(eh.as_bytes());
    }
    Ok(Some(alg.hash_parts(&[
        TAG_REGION_HASH,
        &[REGION_KIND_PARTIAL_LIST],
        &buf,
    ])))
}

fn hash_whole_inline_map(
    parent: &ProtoNode,
    map: &std::collections::BTreeMap<MapKey, FieldValue>,
    alg: &dyn HasherAlg,
) -> Result<TreeHash, ArcError> {
    let all = RegionMask::all();
    let mut buf = Vec::with_capacity(10 + map.len() * 48);
    push_varint(map.len() as u64, &mut buf);
    for (k, v) in map {
        encode_map_key(k, &mut buf);
        let h = region_hash_value::<AbsentStore>(parent, 0, v, &all, None, alg, None)?
            .expect("RegionMask::all produces a value digest");
        buf.extend_from_slice(h.as_bytes());
    }
    Ok(alg.hash_parts(&[TAG_REGION_HASH, &[REGION_KIND_WHOLE_MAP_INLINE], &buf]))
}

fn hash_partial_inline_map<S: BlockStore + ?Sized>(
    parent: &ProtoNode,
    field_num: u32,
    map: &std::collections::BTreeMap<MapKey, FieldValue>,
    parent_mask: &RegionMask,
    whole_sub: &RegionMask,
    alg: &dyn HasherAlg,
    hydrate: Option<HydrateCtx<'_, S>>,
) -> Result<Option<TreeHash>, ArcError> {
    let mut entries: Vec<(MapKey, TreeHash)> = Vec::new();
    if let Some(keys) = parent_mask.explicit_map_keys(field_num) {
        for k in keys {
            let Some(v) = map.get(&k) else {
                continue;
            };
            let sub = parent_mask.project_key(field_num, &k);
            if sub.is_empty() {
                continue;
            }
            if let Some(vh) = region_hash_value(parent, field_num, v, &sub, None, alg, hydrate)? {
                entries.push((k, vh));
            }
        }
    } else {
        for (k, v) in map {
            let sub = parent_mask.project_key(field_num, k);
            if sub.is_empty() {
                continue;
            }
            if let Some(vh) = region_hash_value(parent, field_num, v, &sub, None, alg, hydrate)? {
                entries.push((k.clone(), vh));
            }
        }
    }
    finalize_partial_map(alg, &entries, whole_sub.covers_root())
}

fn hash_partial_merkle_map<S: BlockStore + ?Sized>(
    parent: &ProtoNode,
    field_num: u32,
    mm: &crate::merkle_collection::MerkleMap,
    parent_mask: &RegionMask,
    whole_sub: &RegionMask,
    alg: &dyn HasherAlg,
    hydrate: Option<HydrateCtx<'_, S>>,
) -> Result<Option<TreeHash>, ArcError> {
    let mut entries: Vec<(MapKey, TreeHash)> = Vec::new();
    if let Some(keys) = parent_mask.explicit_map_keys(field_num) {
        if let Some(ctx) = hydrate {
            let eff_opts = ctx.effective_opts(parent.map_scheme());
            // Clone is O(1) (`Arc::clone` of root); retaining `cur_mm` across keys reuses
            // already-fetched `PA3X` / upper `PA3B` spine blocks without hitting `store` again.
            let mut cur_mm = mm.clone();
            for k in keys {
                let sub = parent_mask.project_key(field_num, &k);
                if sub.is_empty() {
                    continue;
                }
                let val_opt = match cur_mm.get_checked(&k) {
                    Ok(opt) => opt.cloned(),
                    Err(ArcError::ColdNode(_)) => {
                        cur_mm = cur_mm.hydrate_key_path(&k, alg, ctx.store, &eff_opts)?;
                        cur_mm.get_checked(&k)?.cloned()
                    }
                    Err(e) => return Err(e),
                };
                if let Some(v) = val_opt
                    && let Some(vh) =
                        region_hash_value(parent, field_num, &v, &sub, None, alg, hydrate)?
                {
                    entries.push((k, vh));
                }
            }
        } else {
            for k in keys {
                let sub = parent_mask.project_key(field_num, &k);
                if sub.is_empty() {
                    continue;
                }
                if let Some(v) = mm.get_checked(&k)?
                    && let Some(vh) =
                        region_hash_value(parent, field_num, v, &sub, None, alg, hydrate)?
                {
                    entries.push((k, vh));
                }
            }
        }
    } else {
        let all_entries = match mm.collect_entries_checked() {
            Ok(e) => e,
            Err(ArcError::ColdNode(h)) => {
                let Some(ctx) = hydrate else {
                    return Err(ArcError::ColdNode(h));
                };
                let eff_opts = ctx.effective_opts(parent.map_scheme());
                mm.hydrate_all(alg, ctx.store, &eff_opts)?
                    .collect_entries_checked()?
            }
            Err(e) => return Err(e),
        };
        for (k, v) in all_entries {
            let sub = parent_mask.project_key(field_num, &k);
            if sub.is_empty() {
                continue;
            }
            if let Some(vh) = region_hash_value(parent, field_num, &v, &sub, None, alg, hydrate)? {
                entries.push((k, vh));
            }
        }
    }
    finalize_partial_map(alg, &entries, whole_sub.covers_root())
}

fn finalize_partial_map(
    alg: &dyn HasherAlg,
    entries: &[(MapKey, TreeHash)],
    covers_root: bool,
) -> Result<Option<TreeHash>, ArcError> {
    if entries.is_empty() && !covers_root {
        return Ok(None);
    }
    let mut buf = Vec::with_capacity(10 + entries.len() * 48);
    push_varint(entries.len() as u64, &mut buf);
    for (k, vh) in entries {
        encode_map_key(k, &mut buf);
        buf.extend_from_slice(vh.as_bytes());
    }
    Ok(Some(alg.hash_parts(&[
        TAG_REGION_HASH,
        &[REGION_KIND_PARTIAL_MAP],
        &buf,
    ])))
}

fn cold_ref_hash(cref: &ColdRef, alg: &dyn HasherAlg) -> Result<TreeHash, ArcError> {
    let alg_id = alg.algorithm_id();
    cref.get(alg_id)
        .ok_or(ArcError::MissingAlgorithmHash { algorithm: alg_id })
}

fn hash_scalar_value(alg: &dyn HasherAlg, scalar: Scalar) -> TreeHash {
    let mut buf = [0u8; 9];
    let len = match scalar {
        Scalar::Bool(v) => {
            buf[0] = FieldKindTag::Bool as u8;
            buf[1] = u8::from(v);
            2
        }
        Scalar::Int32(v) => {
            buf[0] = FieldKindTag::Int32 as u8;
            buf[1..5].copy_from_slice(&v.to_le_bytes());
            5
        }
        Scalar::Int64(v) => {
            buf[0] = FieldKindTag::Int64 as u8;
            buf[1..9].copy_from_slice(&v.to_le_bytes());
            9
        }
        Scalar::Uint32(v) => {
            buf[0] = FieldKindTag::Uint32 as u8;
            buf[1..5].copy_from_slice(&v.to_le_bytes());
            5
        }
        Scalar::Uint64(v) => {
            buf[0] = FieldKindTag::Uint64 as u8;
            buf[1..9].copy_from_slice(&v.to_le_bytes());
            9
        }
        Scalar::Float(v) => {
            buf[0] = FieldKindTag::Float as u8;
            buf[1..5].copy_from_slice(&v.to_bits().to_le_bytes());
            5
        }
        Scalar::Double(v) => {
            buf[0] = FieldKindTag::Double as u8;
            buf[1..9].copy_from_slice(&v.to_bits().to_le_bytes());
            9
        }
        Scalar::Enum(v) => {
            buf[0] = FieldKindTag::Enum as u8;
            buf[1..5].copy_from_slice(&v.to_le_bytes());
            5
        }
        other => unreachable!("unhandled Scalar variant in region_hash: {other:?}"),
    };
    alg.hash_parts(&[TAG_REGION_HASH, &[REGION_KIND_SCALAR], &buf[..len]])
}

fn hash_hot_byte_ranges(
    alg: &dyn HasherAlg,
    raw: &[u8],
    ranges: &[ByteRange],
    is_string: bool,
) -> Result<Option<TreeHash>, ArcError> {
    let mut slices: Vec<(usize, &[u8])> = Vec::new();
    for br in ranges {
        let r = br.resolve(raw.len());
        if !r.is_empty() {
            slices.push((r.start, &raw[r]));
        }
    }
    if slices.is_empty() {
        return Ok(None);
    }
    Ok(Some(hash_byte_slice_list(alg, &slices, is_string)))
}

fn hash_resolved_slices(
    alg: &dyn HasherAlg,
    slices: &[(usize, Vec<u8>)],
    is_string: bool,
) -> Option<TreeHash> {
    if slices.is_empty() {
        return None;
    }
    let refs: Vec<(usize, &[u8])> = slices.iter().map(|(s, v)| (*s, v.as_slice())).collect();
    Some(hash_byte_slice_list(alg, &refs, is_string))
}

fn hash_byte_slice_list(
    alg: &dyn HasherAlg,
    slices: &[(usize, &[u8])],
    is_string: bool,
) -> TreeHash {
    let kind = if is_string {
        REGION_KIND_STRING_RANGES
    } else {
        REGION_KIND_BYTES_RANGES
    };
    let total_data: usize = slices.iter().map(|(_, s)| s.len()).sum();
    let mut buf = Vec::with_capacity(10 + slices.len() * 20 + total_data);
    push_varint(slices.len() as u64, &mut buf);
    for &(start, data) in slices {
        push_varint(start as u64, &mut buf);
        push_varint(data.len() as u64, &mut buf);
        buf.extend_from_slice(data);
    }
    alg.hash_parts(&[TAG_REGION_HASH, &[kind], &buf])
}

/// Read and verify ONLY the `ByteChunkRoot` header of a `ColdBytes` / `ColdString` value in `store`,
/// returning `(total_len, inner_root)` in a single block read.
pub(crate) fn read_cold_chunk_root_header<S: BlockStore + ?Sized>(
    target: TreeHash,
    is_string: bool,
    alg: &dyn HasherAlg,
    store: &S,
    opts: &DecodeOptions,
) -> Result<(usize, TreeHash), ArcError> {
    let alg_id = alg.algorithm_id();
    if target.algorithm_id() != alg_id {
        return Err(ArcError::MissingAlgorithmHash { algorithm: alg_id });
    }
    let root_bytes = store
        .get(&target)
        .map_err(|e| ArcError::Store(e.to_string()))?
        .ok_or(ArcError::MissingBlock(target))?;
    let mut cur = expect_block(&root_bytes, BlockKind::ByteChunkRoot)?;
    let total_len = protoarc_rule::varint::read_varint_usize(&mut cur)
        .map_err(|e| ArcError::DecodeBlock(e.to_string()))?;
    if total_len > MAX_CHUNK_TREE_BYTES {
        return Err(ArcError::DecodeBlock(format!(
            "chunk tree total length ({total_len}) exceeds limit ({MAX_CHUNK_TREE_BYTES})"
        )));
    }
    if cur.len() != 32 {
        return Err(ArcError::DecodeBlock("invalid chunk root payload".into()));
    }
    let mut inner_arr = [0u8; 32];
    inner_arr.copy_from_slice(cur);
    let inner_root = TreeHash::with_algorithm_id(alg_id, inner_arr);
    if opts.verify_hash {
        let actual = alg.hash_chunk_root(is_string, total_len, inner_root);
        if actual != target {
            return Err(ArcError::CorruptBlock {
                expected: target,
                actual,
            });
        }
    }
    Ok((total_len, inner_root))
}

/// Construct a [`protoarc_rule::ByteRangeProof`] directly from a cold chunk tree in `store`
/// in `O(log_arity(N) + |opened_chunks|)` block reads without loading untouched chunks.
pub(crate) fn prove_cold_chunk_range<S: BlockStore + ?Sized>(
    target: TreeHash,
    is_string: bool,
    requested: ByteRange,
    alg: &dyn HasherAlg,
    store: &S,
    opts: &DecodeOptions,
    chunk_config: &ChunkTreeConfig,
) -> Result<protoarc_rule::ByteRangeProof<TreeHash>, ArcError> {
    chunk_config.validate()?;
    let (total_len, inner_root) = read_cold_chunk_root_header(target, is_string, alg, store, opts)?;
    let chunk_size = chunk_config.chunk_size;
    let arity = chunk_config.arity;
    let num_leaves = if total_len == 0 {
        1usize
    } else {
        total_len.div_ceil(chunk_size)
    };
    let req = requested.resolve(total_len);
    let (first_chunk, last_chunk_excl) = if req.is_empty() {
        let idx = (req.start / chunk_size).min(num_leaves - 1);
        (idx, idx + 1)
    } else {
        let first = req.start / chunk_size;
        let last_excl = req.end.div_ceil(chunk_size);
        (first, last_excl)
    };

    let mut level_counts = vec![num_leaves];
    while *level_counts.last().expect("non-empty") > 1 {
        let next = level_counts.last().expect("non-empty").div_ceil(arity);
        level_counts.push(next);
    }
    let height = level_counts.len() - 1;
    if let Some(limit) = opts.max_depth
        && height >= limit
    {
        return Err(ArcError::DecodeBlock(format!(
            "chunk tree depth exceeded limit ({limit})"
        )));
    }

    let mut win_starts = Vec::with_capacity(height + 1);
    let mut win_ends = Vec::with_capacity(height + 1);
    let mut group_starts = Vec::with_capacity(height);
    let mut group_ends = Vec::with_capacity(height);
    let mut ws = first_chunk;
    let mut we = last_chunk_excl;
    for &lvl_count in &level_counts[..height] {
        win_starts.push(ws);
        win_ends.push(we);
        let gs = (ws / arity) * arity;
        let ge = (((we - 1) / arity) * arity + arity).min(lvl_count);
        group_starts.push(gs);
        group_ends.push(ge);
        ws = gs / arity;
        we = (ge - 1) / arity + 1;
    }
    win_starts.push(ws);
    win_ends.push(we);

    let alg_id = alg.algorithm_id();
    let mut cur_hashes = vec![inner_root];
    let mut level_sibs_rev = Vec::with_capacity(height);

    for p_lvl in (1..=height).rev() {
        let child_lvl = p_lvl - 1;
        let expected_group_len = group_ends[child_lvl] - group_starts[child_lvl];
        let mut group_digests = Vec::with_capacity(expected_group_len);

        for &node_hash in &cur_hashes {
            let bytes = store
                .get(&node_hash)
                .map_err(|e| ArcError::Store(e.to_string()))?
                .ok_or(ArcError::MissingBlock(node_hash))?;
            let mut cur = expect_block(&bytes, BlockKind::ByteChunkNode)?;
            let count = protoarc_rule::varint::read_varint_usize(&mut cur)
                .map_err(|e| ArcError::DecodeBlock(e.to_string()))?;
            let min_children = if p_lvl == height { 2 } else { 1 };
            if cur.len() != count.saturating_mul(32) || count > arity || count < min_children {
                return Err(ArcError::DecodeBlock("chunk node length mismatch".into()));
            }
            let mut children = Vec::with_capacity(count);
            for &arr in cur.as_chunks::<32>().0 {
                children.push(TreeHash::with_algorithm_id(alg_id, arr));
            }
            if opts.verify_hash {
                let actual = alg.hash_chunk_node(is_string, &children);
                if actual != node_hash {
                    return Err(ArcError::CorruptBlock {
                        expected: node_hash,
                        actual,
                    });
                }
            }
            group_digests.extend_from_slice(&children);
        }

        if group_digests.len() != expected_group_len {
            return Err(ArcError::DecodeBlock(
                "chunk node child count disagrees with canonical chunk-tree shape".into(),
            ));
        }

        let left_len = win_starts[child_lvl] - group_starts[child_lvl];
        let mid_len = win_ends[child_lvl] - win_starts[child_lvl];
        let left = group_digests[..left_len].to_vec();
        let next_hashes = group_digests[left_len..left_len + mid_len].to_vec();
        let right = group_digests[left_len + mid_len..].to_vec();
        level_sibs_rev.push(protoarc_rule::ChunkLevelSiblings { left, right });
        cur_hashes = next_hashes;
    }

    level_sibs_rev.reverse();

    let mut chunks = Vec::with_capacity(last_chunk_excl - first_chunk);
    for (offset, &leaf_hash) in cur_hashes.iter().enumerate() {
        let c_idx = first_chunk + offset;
        let c_start = c_idx * chunk_size;
        let c_end = (c_start + chunk_size).min(total_len);
        let expected_len = c_end - c_start;

        let bytes = store
            .get(&leaf_hash)
            .map_err(|e| ArcError::Store(e.to_string()))?
            .ok_or(ArcError::MissingBlock(leaf_hash))?;
        let mut cur = expect_block(&bytes, BlockKind::ByteChunkLeaf)?;
        let len = protoarc_rule::varint::read_varint_usize(&mut cur)
            .map_err(|e| ArcError::DecodeBlock(e.to_string()))?;
        if cur.len() != len || len != expected_len {
            return Err(ArcError::DecodeBlock("chunk leaf length mismatch".into()));
        }
        if opts.verify_hash {
            let actual = alg.hash_chunk_leaf(is_string, cur);
            if actual != leaf_hash {
                return Err(ArcError::CorruptBlock {
                    expected: leaf_hash,
                    actual,
                });
            }
        }
        chunks.push(cur.to_vec());
    }

    let opened_start = (first_chunk * chunk_size) as u64;
    let opened_end = (last_chunk_excl * chunk_size).min(total_len) as u64;
    Ok(protoarc_rule::ByteRangeProof {
        is_string,
        total_len: total_len as u64,
        requested,
        opened: ByteRange::bounded(opened_start, opened_end),
        inline: false,
        chunks,
        levels: level_sibs_rev,
    })
}

/// Selectively read ONLY the chunks overlapping `ranges` from a `ColdBytes` / `ColdString`
/// chunk tree in `store` (`O(log_arity(N) + |covered_chunks|)` store reads).
pub(crate) fn read_cold_chunk_ranges<S: BlockStore + ?Sized>(
    target: TreeHash,
    is_string: bool,
    alg: &dyn HasherAlg,
    store: &S,
    opts: &DecodeOptions,
    chunk_config: &ChunkTreeConfig,
    ranges: &[ByteRange],
) -> Result<Vec<(usize, Vec<u8>)>, ArcError> {
    chunk_config.validate()?;
    let (total_len, inner_root) = read_cold_chunk_root_header(target, is_string, alg, store, opts)?;

    let resolved: Vec<Range<usize>> = ranges
        .iter()
        .map(|br| br.resolve(total_len))
        .filter(|r| !r.is_empty())
        .collect();
    if resolved.is_empty() {
        return Ok(Vec::new());
    }

    let num_chunks = total_len.div_ceil(chunk_config.chunk_size);
    let mut height = 0usize;
    let mut capacity = 1usize;
    while capacity < num_chunks {
        capacity = capacity.saturating_mul(chunk_config.arity);
        height += 1;
    }

    let mut out_slices: Vec<(usize, Vec<u8>)> = resolved
        .iter()
        .map(|r| (r.start, vec![0u8; r.len()]))
        .collect();

    read_chunk_subtree_ranges(
        inner_root,
        is_string,
        alg,
        store,
        opts,
        chunk_config,
        total_len,
        height,
        0,
        0,
        &resolved,
        &mut out_slices,
    )?;

    Ok(out_slices)
}

#[allow(clippy::too_many_arguments)]
fn read_chunk_subtree_ranges<S: BlockStore + ?Sized>(
    hash: TreeHash,
    is_string: bool,
    alg: &dyn HasherAlg,
    store: &S,
    opts: &DecodeOptions,
    chunk_config: &ChunkTreeConfig,
    total_len: usize,
    level: usize,
    node_index: usize,
    depth: usize,
    resolved: &[Range<usize>],
    out_slices: &mut [(usize, Vec<u8>)],
) -> Result<(), ArcError> {
    if let Some(limit) = opts.max_depth
        && depth >= limit
    {
        return Err(ArcError::DecodeBlock(format!(
            "chunk tree depth exceeded limit ({limit})"
        )));
    }

    let chunks_per_node = (chunk_config.arity as u128).saturating_pow(level as u32);
    let span = chunks_per_node.saturating_mul(chunk_config.chunk_size as u128);
    let byte_start_u128 = (node_index as u128).saturating_mul(span);
    if byte_start_u128 >= total_len as u128 {
        return Ok(());
    }
    let byte_start = byte_start_u128 as usize;
    let byte_end = byte_start_u128.saturating_add(span).min(total_len as u128) as usize;

    let overlaps = resolved
        .iter()
        .any(|r| r.start < byte_end && byte_start < r.end);
    if !overlaps {
        return Ok(());
    }

    let bytes = store
        .get(&hash)
        .map_err(|e| ArcError::Store(e.to_string()))?
        .ok_or(ArcError::MissingBlock(hash))?;
    let (kind, mut cur) = BlockKind::split(&bytes).map_err(decode_error)?;

    match kind {
        BlockKind::ByteChunkLeaf => {
            if level != 0 {
                return Err(ArcError::DecodeBlock(
                    "unexpected chunk leaf at non-zero chunk-tree level".into(),
                ));
            }
            let len = protoarc_rule::varint::read_varint_usize(&mut cur)
                .map_err(|e| ArcError::DecodeBlock(e.to_string()))?;
            if cur.len() != len || len != byte_end - byte_start {
                return Err(ArcError::DecodeBlock("chunk leaf length mismatch".into()));
            }
            if opts.verify_hash {
                let actual = alg.hash_chunk_leaf(is_string, cur);
                if actual != hash {
                    return Err(ArcError::CorruptBlock {
                        expected: hash,
                        actual,
                    });
                }
            }
            for (i, r) in resolved.iter().enumerate() {
                let ov_start = r.start.max(byte_start);
                let ov_end = r.end.min(byte_end);
                if ov_start < ov_end {
                    let dst = &mut out_slices[i].1[(ov_start - r.start)..(ov_end - r.start)];
                    let src = &cur[(ov_start - byte_start)..(ov_end - byte_start)];
                    dst.copy_from_slice(src);
                }
            }
            Ok(())
        }
        BlockKind::ByteChunkNode => {
            if level == 0 {
                return Err(ArcError::DecodeBlock(
                    "unexpected internal chunk node at leaf level".into(),
                ));
            }
            let count = protoarc_rule::varint::read_varint_usize(&mut cur)
                .map_err(|e| ArcError::DecodeBlock(e.to_string()))?;
            let min_children = if depth == 0 { 2 } else { 1 };
            if cur.len() != count.saturating_mul(32)
                || count > chunk_config.arity
                || count < min_children
            {
                return Err(ArcError::DecodeBlock("chunk node length mismatch".into()));
            }
            let mut children = Vec::with_capacity(count);
            for &arr in cur.as_chunks::<32>().0 {
                children.push(TreeHash::with_algorithm_id(hash.algorithm_id(), arr));
            }
            if opts.verify_hash {
                let actual = alg.hash_chunk_node(is_string, &children);
                if actual != hash {
                    return Err(ArcError::CorruptBlock {
                        expected: hash,
                        actual,
                    });
                }
            }
            for (offset, child_hash) in children.into_iter().enumerate() {
                let child_index = node_index * chunk_config.arity + offset;
                read_chunk_subtree_ranges(
                    child_hash,
                    is_string,
                    alg,
                    store,
                    opts,
                    chunk_config,
                    total_len,
                    level - 1,
                    child_index,
                    depth + 1,
                    resolved,
                    out_slices,
                )?;
            }
            Ok(())
        }
        other => Err(ArcError::DecodeBlock(format!(
            "unexpected block kind {other:?} inside byte chunk tree"
        ))),
    }
}

#[inline]
fn push_varint(mut v: u64, buf: &mut Vec<u8>) {
    loop {
        let byte = (v & 0x7F) as u8;
        v >>= 7;
        if v == 0 {
            buf.push(byte);
            break;
        }
        buf.push(byte | 0x80);
    }
}

#[inline]
fn encode_map_key(key: &MapKey, buf: &mut Vec<u8>) {
    match key {
        MapKey::Bool(v) => {
            buf.push(MapKeyTag::Bool as u8);
            buf.push(u8::from(*v));
        }
        MapKey::Int(v) => {
            buf.push(MapKeyTag::Int as u8);
            buf.extend_from_slice(&v.to_le_bytes());
        }
        MapKey::Uint(v) => {
            buf.push(MapKeyTag::Uint as u8);
            buf.extend_from_slice(&v.to_le_bytes());
        }
        MapKey::String(s) => {
            buf.push(MapKeyTag::String as u8);
            push_varint(s.len() as u64, buf);
            buf.extend_from_slice(s.as_bytes());
        }
        other => unreachable!("unhandled MapKey variant in region_hash: {other:?}"),
    }
}
