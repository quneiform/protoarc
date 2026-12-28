// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! ProtoArc 0.6 demand-driven hydration, regional dehydration, and regional `Hold` closure
//! projection backed by [`MaskTree<i64>`] and [`RegionMask`].
//!
//! - [`HydrationDemand`] tracks reference-counted hydration demand across overlapping consumers
//!   using an abelian group (`MaskTree<i64>`). Registering a consumer returns strictly the
//!   newly demanded delta region (`req \ support(demand)`); releasing returns strictly the
//!   sub-region whose demand just dropped to zero (`prev_support \ next_support`).
//! - [`hydrate_region`] hydrates only cold subtrees intersecting a [`RegionMask`], performing
//!   zero block reads for untouched siblings.
//! - [`dehydrate_region`] replaces only subtrees wholly covered by a [`RegionMask`] with
//!   [`ColdRef`] stubs while keeping all hot subtrees outside the region intact.
//! - [`project_held_hashes`] computes the exact minimal set of content-addressed block
//!   [`TreeHash`]es pinned by a regional Hold `(Cut, RegionMask)`, skipping excluded subtrees
//!   without reading their blocks.

use std::collections::{BTreeSet, HashMap};
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use protoarc_rule::{
    AlgorithmId, ChunkTreeConfig, FieldPath, HasherAlg, MAP_COLLECTION_THRESHOLD, MapScheme,
    Sha256Alg, TreeHash,
};

use crate::mask_tree::{MaskTree, RegionMask, ZSet};
use crate::node::{ArcError, ColdRef, NodeRef, ProtoArc, ProtoNode};
use crate::provider::{BlockReader, compute_reachable_closure};
use crate::store::{BlockStore, DecodeOptions, StoreError, decode_node_block};
use crate::value::FieldValue;

/// Reference-counted hydration demand tracker backed by `MaskTree<i64>`.
///
/// Multiple consumers may independently register and release overlapping [`RegionMask`]s
/// (including exclusions such as `patient \ {patient.ssn}`).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct HydrationDemand {
    demand: MaskTree<i64>,
}

impl HydrationDemand {
    /// Create an empty demand tracker with zero active consumers.
    pub fn new() -> Self {
        Self {
            demand: MaskTree::new(),
        }
    }

    /// Borrow the underlying signed demand count tree.
    pub fn as_mask_tree(&self) -> &MaskTree<i64> {
        &self.demand
    }

    /// Current effective demand count at `path`.
    pub fn count_at(&self, path: &FieldPath) -> i64 {
        self.demand.effective_at(path)
    }

    /// Exact canonical [`RegionMask`] of every path with positive demand (`count > 0`).
    pub fn active_region(&self) -> RegionMask {
        self.demand.support_region(|&c| c > 0)
    }

    /// Returns `true` when no path currently has positive demand.
    pub fn is_empty(&self) -> bool {
        self.active_region().is_empty()
    }

    /// Register a consumer demanding `region` (`demand += region`).
    ///
    /// Returns strictly the newly demanded delta region `region \ prev_active` that must be
    /// hydrated from storage (empty if every part of `region` is already hot).
    pub fn register(&mut self, region: &RegionMask) -> RegionMask {
        let prev_active = self.active_region();
        let to_fetch = region.difference(&prev_active);
        self.demand.add_region(region, &1);
        to_fetch
    }

    /// Release a previously registered consumer's demand on `region` (`demand -= region`).
    ///
    /// Returns strictly the sub-region `prev_active \ next_active` whose demand just reached
    /// zero and may safely be dehydrated.
    pub fn release(&mut self, region: &RegionMask) -> RegionMask {
        let prev_active = self.active_region();
        self.demand.retract_region(region, &1);
        let next_active = self.active_region();
        prev_active.difference(&next_active)
    }

    /// Apply a batch of signed `(path, delta)` demand updates in-place in `O(|deltas| · depth)`
    /// time without recomputing [`Self::active_region`] on each path.
    ///
    /// Positive `delta` increments demand on `path`, negative `delta` decrements it, and `0` is a
    /// no-op. Call [`Self::active_region`] once after the batch to obtain the resulting active set.
    pub fn apply_path_deltas<'a>(
        &mut self,
        deltas: impl IntoIterator<Item = (&'a FieldPath, i64)>,
    ) {
        for (path, delta) in deltas {
            if delta != 0 {
                self.demand.insert(path, delta);
            }
        }
    }

    /// Apply a signed weighted [`RegionMask`] demand update in-place (`demand += weight · region`)
    /// without recomputing intermediate [`Self::active_region`] snapshots.
    pub fn apply_region_delta(&mut self, region: &RegionMask, weight: i64) {
        if weight != 0 && !region.is_empty() {
            self.demand.add_region(region, &weight);
        }
    }
}

/// Reference-counted per-region hash-algorithm demand tracker backed by
/// `MaskTree<ZSet<AlgorithmId>>`.
///
/// Consumers can dynamically attach and detach any combination of hashing algorithms
/// (`SHA-256`, `SHA-384`, `BLAKE3`, `Keccak-256`, custom `HasherAlg`) over arbitrary
/// [`RegionMask`]s — including exclusions such as `patient \ {patient.ssn}` — so each
/// region only computes and retains the algorithms currently demanded by its consumers.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct HashDemand {
    demand: MaskTree<ZSet<AlgorithmId>>,
    known_algs: BTreeSet<AlgorithmId>,
}

impl HashDemand {
    /// Create an empty hash-demand tracker with zero active algorithms.
    pub fn new() -> Self {
        Self {
            demand: MaskTree::new(),
            known_algs: BTreeSet::new(),
        }
    }

    /// Borrow the underlying signed multi-set demand tree.
    pub fn as_mask_tree(&self) -> &MaskTree<ZSet<AlgorithmId>> {
        &self.demand
    }

    /// Exact set of [`AlgorithmId`]s with positive demand at `path`.
    pub fn active_algs_at(&self, path: &FieldPath) -> BTreeSet<AlgorithmId> {
        self.demand.effective_at(path).support().copied().collect()
    }

    /// Exact canonical [`RegionMask`] of every path demanding `alg` (`weight > 0`).
    pub fn region_for_alg(&self, alg: AlgorithmId) -> RegionMask {
        self.demand.support_region(|z| z.weight(&alg) > 0)
    }

    /// Return every [`AlgorithmId`] that currently has positive demand anywhere in the tree.
    pub fn active_algs(&self) -> BTreeSet<AlgorithmId> {
        self.known_algs
            .iter()
            .copied()
            .filter(|&alg| !self.region_for_alg(alg).is_empty())
            .collect()
    }

    /// Returns `true` when no algorithm has positive demand anywhere.
    pub fn is_empty(&self) -> bool {
        self.active_algs().is_empty()
    }

    /// Register a consumer demanding `alg` over `region`.
    ///
    /// Returns strictly the delta [`RegionMask`] where `alg`'s demand transitioned `0 -> 1`
    /// and therefore needs materialization.
    pub fn register(&mut self, region: &RegionMask, alg: AlgorithmId) -> RegionMask {
        let prev = self.region_for_alg(alg);
        let to_materialize = region.difference(&prev);
        let delta = ZSet::singleton(alg, 1);
        self.demand.add_region(region, &delta);
        if !region.is_empty() {
            self.known_algs.insert(alg);
        }
        to_materialize
    }

    /// Release a previously registered consumer's demand for `alg` over `region`.
    ///
    /// Returns strictly the sub-region where `alg`'s demand dropped `1 -> 0` and may be
    /// evicted from cached digests.
    pub fn release(&mut self, region: &RegionMask, alg: AlgorithmId) -> RegionMask {
        let prev = self.region_for_alg(alg);
        let delta = ZSet::singleton(alg, 1);
        self.demand.retract_region(region, &delta);
        let next = self.region_for_alg(alg);
        if next.is_empty() {
            self.known_algs.remove(&alg);
        }
        prev.difference(&next)
    }
}

/// Materialize and cache digests under `alg` strictly for hot subtrees inside `region`,
/// leaving siblings outside `region` untouched.
///
/// Returns the number of matching message subtrees whose `alg` digest was materialized.
pub fn materialize_alg_region(
    arc: &ProtoArc,
    region: &RegionMask,
    alg: &dyn HasherAlg,
) -> Result<usize, ArcError> {
    if region.is_empty() {
        return Ok(0);
    }
    if region.is_all() {
        let _ = arc.root_hash(alg)?;
        return Ok(1);
    }
    materialize_node_alg_region(arc.root(), region, alg)
}

fn materialize_node_alg_region(
    node: &Arc<ProtoNode>,
    region: &RegionMask,
    alg: &dyn HasherAlg,
) -> Result<usize, ArcError> {
    if region.is_empty() {
        return Ok(0);
    }
    if region.is_all() {
        let _ = node.hash_for(alg)?;
        return Ok(1);
    }
    let mut count = 0usize;
    for (&field_num, fv) in node.fields() {
        if !region.intersects_field(field_num) {
            continue;
        }
        match fv {
            FieldValue::Message(NodeRef::Hot(child)) => {
                let sub = region.project_field_whole(field_num);
                count += materialize_node_alg_region(child, &sub, alg)?;
            }
            FieldValue::Repeated(list) => {
                if let Some(indices) = region.explicit_indices(field_num) {
                    for idx in indices {
                        if let Some(FieldValue::Message(NodeRef::Hot(child))) = list.get(idx) {
                            let sub = region.project_index(field_num, idx);
                            count += materialize_node_alg_region(child, &sub, alg)?;
                        }
                    }
                } else {
                    for (idx, item) in list.iter().enumerate() {
                        if let FieldValue::Message(NodeRef::Hot(child)) = item {
                            let sub = region.project_index(field_num, idx);
                            count += materialize_node_alg_region(child, &sub, alg)?;
                        }
                    }
                }
            }
            FieldValue::Map(map) => {
                if let Some(keys) = region.explicit_map_keys(field_num) {
                    for k in keys {
                        if let Some(FieldValue::Message(NodeRef::Hot(child))) = map.get(&k) {
                            let sub = region.project_key(field_num, &k);
                            count += materialize_node_alg_region(child, &sub, alg)?;
                        }
                    }
                } else {
                    for (k, mv) in map.iter() {
                        if let FieldValue::Message(NodeRef::Hot(child)) = mv {
                            let sub = region.project_key(field_num, k);
                            count += materialize_node_alg_region(child, &sub, alg)?;
                        }
                    }
                }
            }
            FieldValue::MerkleMap(mm) => {
                if let Some(keys) = region.explicit_map_keys(field_num) {
                    for k in keys {
                        if let Some(FieldValue::Message(NodeRef::Hot(child))) = mm.get(&k) {
                            let sub = region.project_key(field_num, &k);
                            count += materialize_node_alg_region(child, &sub, alg)?;
                        }
                    }
                }
            }
            _ => {}
        }
    }
    Ok(count)
}

/// Evict cached digests for `alg_id` strictly inside `region`, leaving all other cached
/// algorithms and all siblings outside `region` intact.
pub fn evict_alg_region(arc: &ProtoArc, region: &RegionMask, alg_id: AlgorithmId) -> ProtoArc {
    if region.is_empty() {
        return arc.clone();
    }
    let next_root = evict_node_alg_region(arc.root(), region, alg_id);
    ProtoArc::from_node(next_root)
}

fn evict_node_alg_region(
    node: &Arc<ProtoNode>,
    region: &RegionMask,
    alg_id: AlgorithmId,
) -> Arc<ProtoNode> {
    if region.is_empty() {
        return Arc::clone(node);
    }
    let evict_here = region.is_all();
    let mut changed = false;
    let mut new_fields = node.fields().clone();

    for (&field_num, fv) in node.fields() {
        if !evict_here && !region.intersects_field(field_num) {
            continue;
        }
        let updated = match fv {
            FieldValue::Message(NodeRef::Hot(child)) => {
                let sub = if evict_here {
                    RegionMask::all()
                } else {
                    region.project_field_whole(field_num)
                };
                if sub.is_empty() {
                    continue;
                }
                let next = evict_node_alg_region(child, &sub, alg_id);
                if Arc::ptr_eq(&next, child) {
                    continue;
                }
                changed = true;
                FieldValue::Message(NodeRef::Hot(next))
            }
            FieldValue::Repeated(list) => {
                let mut list_changed = false;
                let mut next_list = Vec::with_capacity(list.len());
                for (idx, item) in list.iter().enumerate() {
                    let sub = if evict_here {
                        RegionMask::all()
                    } else {
                        region.project_index(field_num, idx)
                    };
                    if sub.is_empty() {
                        next_list.push(item.clone());
                        continue;
                    }
                    if let FieldValue::Message(NodeRef::Hot(child)) = item {
                        let next = evict_node_alg_region(child, &sub, alg_id);
                        if !Arc::ptr_eq(&next, child) {
                            list_changed = true;
                        }
                        next_list.push(FieldValue::Message(NodeRef::Hot(next)));
                    } else {
                        next_list.push(item.clone());
                    }
                }
                if !list_changed {
                    continue;
                }
                changed = true;
                FieldValue::Repeated(Arc::from(next_list))
            }
            FieldValue::Map(map) => {
                let mut next_map: Option<std::collections::BTreeMap<_, _>> = None;
                for (k, mv) in map.iter() {
                    let sub = if evict_here {
                        RegionMask::all()
                    } else {
                        region.project_key(field_num, k)
                    };
                    if sub.is_empty() {
                        continue;
                    }
                    if let FieldValue::Message(NodeRef::Hot(child)) = mv {
                        let next = evict_node_alg_region(child, &sub, alg_id);
                        if !Arc::ptr_eq(&next, child) {
                            let m = next_map.get_or_insert_with(|| (**map).clone());
                            m.insert(k.clone(), FieldValue::Message(NodeRef::Hot(next)));
                        }
                    }
                }
                let Some(updated_map) = next_map else {
                    continue;
                };
                changed = true;
                FieldValue::Map(Arc::new(updated_map))
            }
            FieldValue::MerkleMap(mm) => {
                let keys_to_visit: Vec<_> = if evict_here {
                    mm.collect_entries_checked()
                        .unwrap_or_default()
                        .into_keys()
                        .collect()
                } else {
                    region.explicit_map_keys(field_num).unwrap_or_default()
                };
                let mut edits = Vec::new();
                for k in keys_to_visit {
                    let sub = if evict_here {
                        RegionMask::all()
                    } else {
                        region.project_key(field_num, &k)
                    };
                    if sub.is_empty() {
                        continue;
                    }
                    if let Some(FieldValue::Message(NodeRef::Hot(child))) = mm.get(&k) {
                        let next = evict_node_alg_region(child, &sub, alg_id);
                        if !Arc::ptr_eq(&next, child) {
                            edits.push((k, Some(FieldValue::Message(NodeRef::Hot(next)))));
                        }
                    }
                }
                if edits.is_empty() {
                    continue;
                }
                if let Ok(updated_mm) = mm.fork_batch(&edits) {
                    changed = true;
                    FieldValue::MerkleMap(Arc::new(updated_mm))
                } else {
                    continue;
                }
            }
            _ => continue,
        };
        new_fields.insert(field_num, updated);
    }

    if !changed {
        if evict_here {
            if alg_id != AlgorithmId::SHA256 {
                let _ = node.evict_cached_algorithm(alg_id);
                return Arc::clone(node);
            }
            if let Some(stripped) = node.without_cached_algorithm(alg_id) {
                return Arc::new(stripped);
            }
        }
        return Arc::clone(node);
    }

    let rebuilt = ProtoNode::with_config_and_scheme(
        node.kind(),
        node.mode(),
        node.map_scheme(),
        new_fields,
        node.unknown().to_vec(),
        *node.chunk_config(),
    )
    .expect("existing node already holds valid chunk_config");
    Arc::new(rebuilt)
}

/// Hydrate all cold message subtrees of `arc` intersecting `region` from `store`, without
/// reading any block outside `region` (defaults to `Sha256Alg` for `Radix16V1` key routing;
/// use [`hydrate_region_with`] for any custom or non-SHA256 [`HasherAlg`]).
pub fn hydrate_region(
    arc: &ProtoArc,
    region: &RegionMask,
    store: &(impl BlockStore + ?Sized),
) -> Result<ProtoArc, ArcError> {
    hydrate_region_with(arc, region, store, &Sha256Alg::new())
}

/// Algorithm-generic version of [`hydrate_region`] parameterized by any [`HasherAlg`].
pub fn hydrate_region_with(
    arc: &ProtoArc,
    region: &RegionMask,
    store: &(impl BlockStore + ?Sized),
    alg: &dyn HasherAlg,
) -> Result<ProtoArc, ArcError> {
    if region.is_empty() {
        return Ok(arc.clone());
    }
    let new_root = hydrate_node_region(arc.root(), region, store, alg)?;
    Ok(ProtoArc::from_node(new_root))
}

fn decode_cold_child(
    cref: &ColdRef,
    alg: &dyn HasherAlg,
    store: &(impl BlockStore + ?Sized),
    mode: protoarc_rule::RedactionMode,
    preferred_scheme: MapScheme,
    chunk_config: ChunkTreeConfig,
) -> Result<Arc<ProtoNode>, ArcError> {
    let hash = cref
        .get(alg.algorithm_id())
        .unwrap_or_else(|| cref.primary());
    let raw = store
        .get(&hash)
        .map_err(|e| ArcError::Store(e.to_string()))?
        .ok_or(ArcError::MissingBlock(hash))?;
    let single = SingleBlockStore {
        hash,
        raw: raw.clone(),
    };
    let candidate_schemes = [
        preferred_scheme,
        MapScheme::Radix16V1 {
            threshold: MAP_COLLECTION_THRESHOLD,
        },
        MapScheme::Radix16V1 { threshold: 0 },
    ];
    for scheme in candidate_schemes {
        let opts = DecodeOptions::default().with_map_scheme(scheme);
        if let Ok(arc) =
            ProtoArc::from_cold_with_alg_and_config(hash, alg, &single, &opts, chunk_config, mode)
        {
            return Ok(Arc::clone(arc.root()));
        }
    }
    Ok(Arc::new(crate::store::decode_node_block_with_config(
        &raw,
        &DecodeOptions::default(),
        chunk_config,
    )?))
}

#[allow(clippy::too_many_arguments)]
fn hydrate_leaf_or_message(
    fv: &FieldValue,
    sub: &RegionMask,
    store: &(impl BlockStore + ?Sized),
    alg: &dyn HasherAlg,
    mode: protoarc_rule::RedactionMode,
    parent_scheme: MapScheme,
    chunk_config: ChunkTreeConfig,
    opts: &DecodeOptions,
) -> Result<Option<FieldValue>, ArcError> {
    if sub.is_empty() {
        return Ok(None);
    }
    let alg_id = alg.algorithm_id();
    match fv {
        FieldValue::Message(nr) => {
            let (hot_child, decoded_cold) = match nr {
                NodeRef::Hot(c) => (Arc::clone(c), false),
                NodeRef::Cold(cref) => (
                    decode_cold_child(cref, alg, store, mode, parent_scheme, chunk_config)?,
                    true,
                ),
            };
            let hydrated = hydrate_node_region(&hot_child, sub, store, alg)?;
            if decoded_cold || !Arc::ptr_eq(&hydrated, &hot_child) {
                Ok(Some(FieldValue::Message(NodeRef::Hot(hydrated))))
            } else {
                Ok(None)
            }
        }
        FieldValue::ColdBytes(cref) => {
            let target = cref
                .get(alg_id)
                .ok_or(ArcError::MissingAlgorithmHash { algorithm: alg_id })?;
            let bytes = crate::store::hydrate_bytes_from_store(target, alg, store, opts)?;
            Ok(Some(FieldValue::Bytes(bytes)))
        }
        FieldValue::ColdString(cref) => {
            let target = cref
                .get(alg_id)
                .ok_or(ArcError::MissingAlgorithmHash { algorithm: alg_id })?;
            let s = crate::store::hydrate_string_from_store(target, alg, store, opts)?;
            Ok(Some(FieldValue::String(s)))
        }
        _ => Ok(None),
    }
}

fn hydrate_node_region(
    node: &Arc<ProtoNode>,
    region: &RegionMask,
    store: &(impl BlockStore + ?Sized),
    alg: &dyn HasherAlg,
) -> Result<Arc<ProtoNode>, ArcError> {
    if region.is_empty() {
        return Ok(Arc::clone(node));
    }
    let parent_scheme = node.map_scheme();
    let chunk_config = *node.chunk_config();
    let effective_scheme = match parent_scheme {
        MapScheme::Inline => MapScheme::Radix16V1 {
            threshold: MAP_COLLECTION_THRESHOLD,
        },
        other => other,
    };
    let opts = DecodeOptions::default().with_map_scheme(effective_scheme);
    let mut changed = false;
    let mut new_fields = node.fields().clone();

    for (&field_num, fv) in node.fields() {
        if !region.intersects_field(field_num) {
            continue;
        }
        let updated = match fv {
            FieldValue::Message(_) | FieldValue::ColdBytes(_) | FieldValue::ColdString(_) => {
                let sub = region.project_field_whole(field_num);
                let Some(next_val) = hydrate_leaf_or_message(
                    fv,
                    &sub,
                    store,
                    alg,
                    node.mode(),
                    parent_scheme,
                    chunk_config,
                    &opts,
                )?
                else {
                    continue;
                };
                changed = true;
                next_val
            }
            FieldValue::Repeated(list) => {
                if let Some(indices) = region.explicit_indices(field_num) {
                    let mut next_list: Option<Vec<FieldValue>> = None;
                    for idx in indices {
                        let Some(item) = list.get(idx) else {
                            continue;
                        };
                        let sub = region.project_index(field_num, idx);
                        if let Some(next_item) = hydrate_leaf_or_message(
                            item,
                            &sub,
                            store,
                            alg,
                            node.mode(),
                            parent_scheme,
                            chunk_config,
                            &opts,
                        )? {
                            let buf = next_list.get_or_insert_with(|| list.to_vec());
                            buf[idx] = next_item;
                        }
                    }
                    let Some(updated_list) = next_list else {
                        continue;
                    };
                    changed = true;
                    FieldValue::Repeated(Arc::from(updated_list))
                } else {
                    let mut list_changed = false;
                    let mut next_list = Vec::with_capacity(list.len());
                    for (idx, item) in list.iter().enumerate() {
                        let sub = region.project_index(field_num, idx);
                        if let Some(next_item) = hydrate_leaf_or_message(
                            item,
                            &sub,
                            store,
                            alg,
                            node.mode(),
                            parent_scheme,
                            chunk_config,
                            &opts,
                        )? {
                            list_changed = true;
                            next_list.push(next_item);
                        } else {
                            next_list.push(item.clone());
                        }
                    }
                    if !list_changed {
                        continue;
                    }
                    changed = true;
                    FieldValue::Repeated(Arc::from(next_list))
                }
            }
            FieldValue::Map(map) => {
                if let Some(keys) = region.explicit_map_keys(field_num) {
                    // O(k log N) fast path: probe ONLY explicit keys in `region`, lazily cloning
                    // `map` only when at least one child actually hydrates.
                    let mut next_map: Option<std::collections::BTreeMap<_, _>> = None;
                    for k in keys {
                        let Some(mv) = map.get(&k) else {
                            continue;
                        };
                        let sub = region.project_key(field_num, &k);
                        if let Some(next_val) = hydrate_leaf_or_message(
                            mv,
                            &sub,
                            store,
                            alg,
                            node.mode(),
                            parent_scheme,
                            chunk_config,
                            &opts,
                        )? {
                            let m = next_map.get_or_insert_with(|| (**map).clone());
                            m.insert(k, next_val);
                        }
                    }
                    let Some(updated_map) = next_map else {
                        continue;
                    };
                    changed = true;
                    FieldValue::Map(Arc::new(updated_map))
                } else {
                    let mut map_changed = false;
                    let mut next_map = (**map).clone();
                    for (k, mv) in map.iter() {
                        let sub = region.project_key(field_num, k);
                        if let Some(next_val) = hydrate_leaf_or_message(
                            mv,
                            &sub,
                            store,
                            alg,
                            node.mode(),
                            parent_scheme,
                            chunk_config,
                            &opts,
                        )? {
                            map_changed = true;
                            next_map.insert(k.clone(), next_val);
                        }
                    }
                    if !map_changed {
                        continue;
                    }
                    changed = true;
                    FieldValue::Map(Arc::new(next_map))
                }
            }
            FieldValue::MerkleMap(mm) => {
                // True O(k log_16 N) structural hydration on Radix16V1 MerkleMap with ZERO O(N)
                // full-map clone!
                let mut cur_mm = (**mm).clone();
                let mut mm_changed = false;
                if let Some(keys) = region.explicit_map_keys(field_num) {
                    for k in keys {
                        let sub = region.project_key(field_num, &k);
                        if sub.is_empty() {
                            continue;
                        }
                        let next_mm = cur_mm.hydrate_key_path(&k, alg, store, &opts)?;
                        if !next_mm.ptr_eq(&cur_mm) {
                            mm_changed = true;
                        }
                        cur_mm = next_mm;
                        if let Some(mv) = cur_mm.get(&k).cloned()
                            && let Some(next_val) = hydrate_leaf_or_message(
                                &mv,
                                &sub,
                                store,
                                alg,
                                node.mode(),
                                parent_scheme,
                                chunk_config,
                                &opts,
                            )?
                        {
                            cur_mm = cur_mm.insert(k, next_val)?;
                            mm_changed = true;
                        }
                    }
                } else {
                    let all_mm = cur_mm.hydrate_all(alg, store, &opts)?;
                    let entries = all_mm.collect_entries_checked()?;
                    cur_mm = all_mm;
                    mm_changed = true;
                    for (k, mv) in entries {
                        let sub = region.project_key(field_num, &k);
                        if let Some(next_val) = hydrate_leaf_or_message(
                            &mv,
                            &sub,
                            store,
                            alg,
                            node.mode(),
                            parent_scheme,
                            chunk_config,
                            &opts,
                        )? {
                            cur_mm = cur_mm.insert(k, next_val)?;
                        }
                    }
                }
                if !mm_changed {
                    continue;
                }
                changed = true;
                FieldValue::MerkleMap(Arc::new(cur_mm))
            }
            _ => continue,
        };
        new_fields.insert(field_num, updated);
    }

    if !changed {
        return Ok(Arc::clone(node));
    }
    let next = ProtoNode::with_config_and_scheme(
        node.kind(),
        node.mode(),
        node.map_scheme(),
        new_fields,
        node.unknown().to_vec(),
        *node.chunk_config(),
    )?;
    Ok(Arc::new(next))
}

/// Dehydrate hot message subtrees wholly covered by `region` into [`ColdRef`] stubs using `alg`,
/// preserving all hot subtrees outside `region` untouched.
pub fn dehydrate_region(
    arc: &ProtoArc,
    region: &RegionMask,
    alg: &dyn HasherAlg,
) -> Result<ProtoArc, ArcError> {
    if region.is_empty() {
        return Ok(arc.clone());
    }
    let new_root = dehydrate_node_region(arc.root(), region, alg)?;
    Ok(ProtoArc::from_node(new_root))
}

fn dehydrate_node_region(
    node: &Arc<ProtoNode>,
    region: &RegionMask,
    alg: &dyn HasherAlg,
) -> Result<Arc<ProtoNode>, ArcError> {
    if region.is_empty() {
        return Ok(Arc::clone(node));
    }
    let mut changed = false;
    let mut new_fields = node.fields().clone();

    for (&field_num, fv) in node.fields() {
        if !region.intersects_field(field_num) {
            continue;
        }
        let updated = match fv {
            FieldValue::Message(NodeRef::Hot(child)) => {
                let sub = region.project_field_whole(field_num);
                if sub.is_empty() {
                    continue;
                }
                if sub.is_all() {
                    let h = child.hash_for(alg)?;
                    changed = true;
                    FieldValue::Message(NodeRef::Cold(ColdRef::single(h)))
                } else {
                    let next_child = dehydrate_node_region(child, &sub, alg)?;
                    if !Arc::ptr_eq(&next_child, child) {
                        changed = true;
                    }
                    FieldValue::Message(NodeRef::Hot(next_child))
                }
            }
            FieldValue::Repeated(list) => {
                let mut list_changed = false;
                let mut next_list = Vec::with_capacity(list.len());
                for (idx, item) in list.iter().enumerate() {
                    let sub = region.project_index(field_num, idx);
                    if sub.is_empty() {
                        next_list.push(item.clone());
                        continue;
                    }
                    match item {
                        FieldValue::Message(NodeRef::Hot(child)) => {
                            if sub.is_all() {
                                let h = child.hash_for(alg)?;
                                list_changed = true;
                                next_list
                                    .push(FieldValue::Message(NodeRef::Cold(ColdRef::single(h))));
                            } else {
                                let next_child = dehydrate_node_region(child, &sub, alg)?;
                                if !Arc::ptr_eq(&next_child, child) {
                                    list_changed = true;
                                }
                                next_list.push(FieldValue::Message(NodeRef::Hot(next_child)));
                            }
                        }
                        other => next_list.push(other.clone()),
                    }
                }
                if !list_changed {
                    continue;
                }
                changed = true;
                FieldValue::Repeated(Arc::from(next_list))
            }
            FieldValue::Map(map) => {
                let mut map_changed = false;
                let mut next_map = (**map).clone();
                for (k, mv) in map.iter() {
                    let sub = region.project_key(field_num, k);
                    if sub.is_empty() {
                        continue;
                    }
                    if let FieldValue::Message(NodeRef::Hot(child)) = mv {
                        if sub.is_all() {
                            let h = child.hash_for(alg)?;
                            map_changed = true;
                            next_map.insert(
                                k.clone(),
                                FieldValue::Message(NodeRef::Cold(ColdRef::single(h))),
                            );
                        } else {
                            let next_child = dehydrate_node_region(child, &sub, alg)?;
                            if !Arc::ptr_eq(&next_child, child) {
                                map_changed = true;
                            }
                            next_map
                                .insert(k.clone(), FieldValue::Message(NodeRef::Hot(next_child)));
                        }
                    }
                }
                if !map_changed {
                    continue;
                }
                changed = true;
                FieldValue::Map(Arc::new(next_map))
            }
            _ => continue,
        };
        new_fields.insert(field_num, updated);
    }

    if !changed {
        return Ok(Arc::clone(node));
    }
    let next = ProtoNode::with_config_and_scheme(
        node.kind(),
        node.mode(),
        node.map_scheme(),
        new_fields,
        node.unknown().to_vec(),
        *node.chunk_config(),
    )?;
    Ok(Arc::new(next))
}

/// Result of projecting a regional Hold `(root, region)` over a content-addressed store.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct RegionalHoldProjection {
    /// Partial ancestor spine blocks traversed to reach `region` (needed for Merkle path proofs
    /// back to `root`, but whose excluded sibling fields are NOT held).
    pub spine_hashes: BTreeSet<TreeHash>,
    /// Maximal subtree root hashes wholly covered by `region` (safe to pass directly to
    /// `ReclaimOptions::extra_retained_roots` so excluded siblings can be reclaimed by GC).
    pub held_subtree_roots: BTreeSet<TreeHash>,
    /// Complete minimal set of block hashes touched by `(root, region)` (`spine_hashes` plus all
    /// blocks reachable from `held_subtree_roots`).
    pub all_hashes: BTreeSet<TreeHash>,
}

/// Compute the minimal set of block [`TreeHash`]es pinned by a regional Hold `(root, region)`
/// over `reader`.
///
/// Excluded subtrees are skipped completely without reading their blocks from `reader`, while
/// every ancestor spine block and every block reachable under `region` (including chunk-tree
/// leaves and collections) is included.
pub fn project_held_hashes(
    root: TreeHash,
    region: &RegionMask,
    reader: &(impl BlockReader + ?Sized),
) -> Result<BTreeSet<TreeHash>, StoreError> {
    Ok(project_regional_hold(root, region, reader)?.all_hashes)
}

/// Project a regional Hold `(root, region)` into ancestor `spine_hashes`, GC-safe
/// `held_subtree_roots`, and the complete minimal `all_hashes` set without reading excluded
/// sibling blocks from `reader`.
pub fn project_regional_hold(
    root: TreeHash,
    region: &RegionMask,
    reader: &(impl BlockReader + ?Sized),
) -> Result<RegionalHoldProjection, StoreError> {
    project_regional_hold_with(root, region, reader, &Sha256Alg::new())
}

/// Algorithm-generic version of [`project_regional_hold`] parameterized by any [`HasherAlg`].
pub fn project_regional_hold_with(
    root: TreeHash,
    region: &RegionMask,
    reader: &(impl BlockReader + ?Sized),
    alg: &dyn HasherAlg,
) -> Result<RegionalHoldProjection, StoreError> {
    let mut out = RegionalHoldProjection::default();
    if region.is_empty() {
        return Ok(out);
    }
    project_held_rec(root, region, reader, alg, &mut out)?;
    Ok(out)
}

fn project_held_rec(
    hash: TreeHash,
    region: &RegionMask,
    reader: &(impl BlockReader + ?Sized),
    alg: &dyn HasherAlg,
    out: &mut RegionalHoldProjection,
) -> Result<(), StoreError> {
    if region.is_empty() {
        return Ok(());
    }
    if region.is_all() {
        // Whole subtree is held: record as a GC-safe subtree root and collect its full closure.
        out.held_subtree_roots.insert(hash);
        let empty_edges: HashMap<TreeHash, Vec<TreeHash>> = HashMap::new();
        let closure = compute_reachable_closure([hash], &empty_edges, |h| reader.get(h))?;
        out.all_hashes.extend(closure);
        return Ok(());
    }

    out.spine_hashes.insert(hash);
    out.all_hashes.insert(hash);
    let Some(raw) = reader.get(&hash)? else {
        return Ok(());
    };
    let single = SingleBlockStore {
        hash,
        raw: raw.clone(),
    };
    let mut decoded_node: Option<Arc<ProtoNode>> = None;
    'decode: for scheme in [
        MapScheme::Radix16V1 {
            threshold: MAP_COLLECTION_THRESHOLD,
        },
        MapScheme::Radix16V1 { threshold: 0 },
    ] {
        let candidate_opts = DecodeOptions::default().with_map_scheme(scheme);
        for mode in [
            protoarc_rule::RedactionMode::None,
            protoarc_rule::RedactionMode::PlainHash,
        ] {
            if let Ok(arc) = ProtoArc::from_cold_with_alg(hash, alg, &single, &candidate_opts, mode)
            {
                decoded_node = Some(Arc::clone(arc.root()));
                break 'decode;
            }
        }
    }
    let node_arc = if let Some(n) = decoded_node {
        n
    } else if let Ok(n) = decode_node_block(&raw) {
        Arc::new(n)
    } else {
        // Opaque or leaf block: already pinned.
        out.held_subtree_roots.insert(hash);
        return Ok(());
    };
    let node = node_arc.as_ref();

    for (&field_num, fv) in node.fields() {
        if !region.intersects_field(field_num) {
            continue;
        }
        match fv {
            FieldValue::Message(NodeRef::Cold(cref)) => {
                let sub = region.project_field_whole(field_num);
                if !sub.is_empty() {
                    project_held_rec(cref.primary(), &sub, reader, alg, out)?;
                }
            }
            FieldValue::ColdBytes(cref) | FieldValue::ColdString(cref) => {
                let sub = region.project_field_whole(field_num);
                if !sub.is_empty() {
                    project_held_rec(cref.primary(), &RegionMask::all(), reader, alg, out)?;
                }
            }
            FieldValue::ColdRepeated(cc) => {
                let sub = region.project_field_whole(field_num);
                if !sub.is_empty() || region.field_has_subscripts(field_num) {
                    project_held_rec(cc.root().primary(), &RegionMask::all(), reader, alg, out)?;
                }
            }
            FieldValue::Repeated(list) => {
                for (idx, item) in list.iter().enumerate() {
                    let sub = region.project_index(field_num, idx);
                    if sub.is_empty() {
                        continue;
                    }
                    collect_value_held(item, &sub, reader, alg, out)?;
                }
            }
            FieldValue::Map(map) => {
                if let Some(keys) = region.explicit_map_keys(field_num) {
                    for k in keys {
                        let Some(mv) = map.get(&k) else { continue };
                        let sub = region.project_key(field_num, &k);
                        if !sub.is_empty() {
                            collect_value_held(mv, &sub, reader, alg, out)?;
                        }
                    }
                } else {
                    for (k, mv) in map.iter() {
                        let sub = region.project_key(field_num, k);
                        if sub.is_empty() {
                            continue;
                        }
                        collect_value_held(mv, &sub, reader, alg, out)?;
                    }
                }
            }
            FieldValue::MerkleMap(mm) => {
                if let Some(keys) = region.explicit_map_keys(field_num) {
                    let opts = DecodeOptions::default().with_map_scheme(node.map_scheme());
                    let recorder = RecordingBlockReader::new(reader);
                    let mut cur_mm = (**mm).clone();
                    for k in keys {
                        let sub = region.project_key(field_num, &k);
                        if sub.is_empty() {
                            continue;
                        }
                        if let Ok(next_mm) = cur_mm.hydrate_key_path(&k, alg, &recorder, &opts) {
                            cur_mm = next_mm;
                            if let Some(mv) = cur_mm.get(&k) {
                                collect_value_held(mv, &sub, reader, alg, out)?;
                            }
                        }
                    }
                    for h in recorder.into_hashes() {
                        out.spine_hashes.insert(h);
                        out.all_hashes.insert(h);
                    }
                } else if let Some(root_h) = mm.cold_root_hash() {
                    project_held_rec(root_h, &RegionMask::all(), reader, alg, out)?;
                }
            }
            _ => {}
        }
    }
    Ok(())
}

fn collect_value_held(
    fv: &FieldValue,
    sub: &RegionMask,
    reader: &(impl BlockReader + ?Sized),
    alg: &dyn HasherAlg,
    out: &mut RegionalHoldProjection,
) -> Result<(), StoreError> {
    match fv {
        FieldValue::Message(NodeRef::Cold(cref)) => {
            project_held_rec(cref.primary(), sub, reader, alg, out)?;
        }
        FieldValue::ColdBytes(cref) | FieldValue::ColdString(cref) => {
            project_held_rec(cref.primary(), &RegionMask::all(), reader, alg, out)?;
        }
        FieldValue::ColdRepeated(cc) => {
            project_held_rec(cc.root().primary(), &RegionMask::all(), reader, alg, out)?;
        }
        _ => {}
    }
    Ok(())
}

struct RecordingBlockReader<'a, R: BlockReader + ?Sized> {
    inner: &'a R,
    seen: Mutex<BTreeSet<TreeHash>>,
}

impl<'a, R: BlockReader + ?Sized> RecordingBlockReader<'a, R> {
    fn new(inner: &'a R) -> Self {
        Self {
            inner,
            seen: Mutex::new(BTreeSet::new()),
        }
    }

    fn into_hashes(self) -> BTreeSet<TreeHash> {
        self.seen.into_inner().unwrap_or_default()
    }
}

impl<R: BlockReader + ?Sized> BlockStore for RecordingBlockReader<'_, R> {
    fn put(&self, _hash: TreeHash, _bytes: Bytes) -> Result<(), StoreError> {
        Ok(())
    }

    fn get(&self, hash: &TreeHash) -> Result<Option<Bytes>, StoreError> {
        if let Ok(mut g) = self.seen.lock() {
            g.insert(*hash);
        }
        self.inner.get(hash)
    }

    fn contains(&self, hash: &TreeHash) -> Result<bool, StoreError> {
        self.inner.contains(hash)
    }
}

struct SingleBlockStore {
    hash: TreeHash,
    raw: Bytes,
}

impl BlockStore for SingleBlockStore {
    fn put(&self, _hash: TreeHash, _bytes: Bytes) -> Result<(), StoreError> {
        Ok(())
    }

    fn get(&self, hash: &TreeHash) -> Result<Option<Bytes>, StoreError> {
        Ok((*hash == self.hash).then(|| self.raw.clone()))
    }

    fn contains(&self, hash: &TreeHash) -> Result<bool, StoreError> {
        Ok(*hash == self.hash)
    }
}
