// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! ProtoArc 0.6 Three-Level Disclosure & Exposure Accounting Helpers.
//!
//! Indexes both the state of information and the history of its exposure using the same
//! `MaskTree` / `RegionMask` structural machinery across three progressively finer levels:
//!
//! 1. **Level 1 — Path Exposure (`MaskTree<DisclosureStats>`):** Monotonic per-plane release
//!    counts, delivery counts, first/last epoch bounds, cumulative privacy/accounting cost,
//!    per-path release caps, and quasi-identifier combination suppression.
//! 2. **Level 2 — Value-Digest Novelty Pruning ([`novel_region_for_value`]):** Prunes any
//!    sub-region whose current content-addressed [`TreeHash`] has already been disclosed to the
//!    target plane, charging or releasing only genuinely novel values.
//! 3. **Level 3 — Cross-Cut Version Differencing ([`diff_region_between_cuts`],
//!    [`check_cross_cut_differencing`]):** Computes the exact [`RegionMask`] of paths whose
//!    content-addressed [`TreeHash`] changed between `Cut₁` and `Cut₂` and intersects it with a
//!    query's `input_mask` to detect cross-cut differencing attacks (e.g. OpenSAFELY cohorts
//!    differing by a single patient).

use std::collections::{BTreeMap, BTreeSet};

use protoarc_rule::{FieldPath, HasherAlg, PathStep, TreeHash};

use crate::mask_tree::{MaskAnnotation, MaskTree, RegionMask};
use crate::node::{ArcError, NodeRef, ProtoArc, ProtoNode};
use crate::value::FieldValue;

/// Monotonic per-region disclosure accounting statistics (`MaskAnnotation` commutative monoid).
///
/// Composes cleanly across overlapping regions via:
/// - `release_count`: saturating addition
/// - `delivery_count`: saturating addition
/// - `first_disclosed_epoch`: `MIN_U64` (`None` = `+∞`)
/// - `last_disclosed_epoch`: `MAX_U64` (`None` = `0`)
/// - `cumulative_cost`: saturating addition
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct DisclosureStats {
    pub release_count: u64,
    pub delivery_count: u64,
    pub first_disclosed_epoch: Option<u64>,
    pub last_disclosed_epoch: Option<u64>,
    pub cumulative_cost: u64,
}

impl DisclosureStats {
    /// Construct a single-release accounting delta at `epoch` with `cost`.
    pub const fn single_release(epoch: u64, cost: u64) -> Self {
        Self {
            release_count: 1,
            delivery_count: 1,
            first_disclosed_epoch: Some(epoch),
            last_disclosed_epoch: Some(epoch),
            cumulative_cost: cost,
        }
    }
}

impl MaskAnnotation for DisclosureStats {
    fn zero() -> Self {
        Self::default()
    }

    fn is_zero(&self) -> bool {
        self.release_count == 0
            && self.delivery_count == 0
            && self.first_disclosed_epoch.is_none()
            && self.last_disclosed_epoch.is_none()
            && self.cumulative_cost == 0
    }

    fn combine(&self, other: &Self) -> Self {
        let first = match (self.first_disclosed_epoch, other.first_disclosed_epoch) {
            (None, b) => b,
            (a, None) => a,
            (Some(a), Some(b)) => Some(a.min(b)),
        };
        let last = match (self.last_disclosed_epoch, other.last_disclosed_epoch) {
            (None, b) => b,
            (a, None) => a,
            (Some(a), Some(b)) => Some(a.max(b)),
        };
        Self {
            release_count: self.release_count.saturating_add(other.release_count),
            delivery_count: self.delivery_count.saturating_add(other.delivery_count),
            first_disclosed_epoch: first,
            last_disclosed_epoch: last,
            cumulative_cost: self.cumulative_cost.saturating_add(other.cumulative_cost),
        }
    }
}

/// Multi-plane Level 1 + Level 2 disclosure exposure tracker.
#[derive(Debug, Default, Clone)]
pub struct ExposureTracker {
    /// Level 1: per-plane monotonic path exposure history.
    by_plane: BTreeMap<String, MaskTree<DisclosureStats>>,
    /// Level 2: per-plane set of already-disclosed value/subtree digests.
    disclosed_digests: BTreeMap<String, BTreeSet<TreeHash>>,
}

impl ExposureTracker {
    pub fn new() -> Self {
        Self::default()
    }

    /// Borrow a plane's Level 1 path exposure [`MaskTree<DisclosureStats>`].
    pub fn plane_history(&self, plane: &str) -> Option<&MaskTree<DisclosureStats>> {
        self.by_plane.get(plane)
    }

    /// Query accumulated [`DisclosureStats`] at `path` for `plane`.
    pub fn stats_at(&self, plane: &str, path: &FieldPath) -> DisclosureStats {
        self.by_plane
            .get(plane)
            .map_or_else(DisclosureStats::zero, |t| t.effective_at(path))
    }

    /// Record a release of positive `paths` to `plane` at `epoch` with `cost`.
    pub fn record_paths_release(
        &mut self,
        plane: &str,
        paths: &[FieldPath],
        epoch: u64,
        cost: u64,
    ) {
        let tree = self.by_plane.entry(plane.to_owned()).or_default();
        let delta = DisclosureStats::single_release(epoch, cost);
        for p in paths {
            tree.insert(p, delta);
        }
    }

    /// Record a release of a positive [`RegionMask`] (no negative weights) to `plane`.
    ///
    /// Returns `false` if `region` contains unexpanded exclusions (use
    /// `expand_positive_region` first for schema-defined exclusions).
    pub fn record_positive_region_release(
        &mut self,
        plane: &str,
        region: &RegionMask,
        epoch: u64,
        cost: u64,
    ) -> bool {
        let Some(paths) = region.positive_paths() else {
            return false;
        };
        self.record_paths_release(plane, &paths, epoch, cost);
        true
    }

    /// Level 1 policy check: returns the sub-region of `candidate` that has already reached or
    /// exceeded `max_releases` on `plane` (empty iff the release is permitted under the cap).
    pub fn region_at_or_above_cap(
        &self,
        plane: &str,
        candidate: &RegionMask,
        max_releases: u64,
    ) -> RegionMask {
        let Some(tree) = self.by_plane.get(plane) else {
            return RegionMask::empty();
        };
        let capped = tree.support_region(|s| s.release_count >= max_releases);
        candidate.intersect(&capped)
    }

    /// Level 1 quasi-identifier combination suppression: returns `true` if releasing `candidate`
    /// to `plane` (combined with everything previously disclosed to `plane`) would expose EVERY
    /// path in `forbidden_combination` simultaneously.
    pub fn would_complete_combination(
        &self,
        plane: &str,
        candidate: &RegionMask,
        forbidden_combination: &[FieldPath],
    ) -> bool {
        if forbidden_combination.is_empty() {
            return false;
        }
        let prior = self
            .by_plane
            .get(plane)
            .map_or_else(RegionMask::empty, |t| {
                t.support_region(|s| s.release_count > 0)
            });
        let combined = prior.union(candidate);
        forbidden_combination.iter().all(|p| combined.contains(p))
    }

    /// Record that `digests` (Level 2 content-addressed value hashes) have been disclosed to `plane`.
    pub fn record_disclosed_digests(
        &mut self,
        plane: &str,
        digests: impl IntoIterator<Item = TreeHash>,
    ) {
        self.disclosed_digests
            .entry(plane.to_owned())
            .or_default()
            .extend(digests);
    }

    /// Borrow already-disclosed value digests for `plane`.
    pub fn disclosed_digests(&self, plane: &str) -> Option<&BTreeSet<TreeHash>> {
        self.disclosed_digests.get(plane)
    }

    /// Level 2 novelty check for `plane`: prune any sub-region of `requested` whose current
    /// content-addressed [`TreeHash`] in `arc` was already disclosed to `plane`.
    pub fn novel_region_for_plane(
        &self,
        plane: &str,
        arc: &ProtoArc,
        requested: &RegionMask,
        alg: &dyn HasherAlg,
    ) -> Result<NovelExposureReport, ArcError> {
        let empty = BTreeSet::new();
        let known = self.disclosed_digests.get(plane).unwrap_or(&empty);
        novel_region_for_value(arc, requested, known, alg)
    }
}

/// Level 2 novelty report separating previously seen digests from newly disclosed regions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NovelExposureReport {
    /// Sub-region of the requested mask whose current values have NOT yet been disclosed.
    pub novel_region: RegionMask,
    /// Novel content-addressed [`TreeHash`]es that would be newly disclosed.
    pub novel_digests: BTreeSet<TreeHash>,
    /// Number of subtrees pruned because their exact [`TreeHash`] was already disclosed.
    pub pruned_unchanged_subtrees: usize,
}

/// Level 2 Value-Digest Novelty Pruning: walk `arc` under `requested`, pruning any message
/// subtree whose content-addressed [`TreeHash`] is already present in `already_disclosed`.
pub fn novel_region_for_value(
    arc: &ProtoArc,
    requested: &RegionMask,
    already_disclosed: &BTreeSet<TreeHash>,
    alg: &dyn HasherAlg,
) -> Result<NovelExposureReport, ArcError> {
    let mut novel_digests = BTreeSet::new();
    let mut pruned_unchanged_subtrees = 0usize;
    let novel_region = novel_node_rec(
        arc.root(),
        requested,
        already_disclosed,
        alg,
        &mut novel_digests,
        &mut pruned_unchanged_subtrees,
    )?;
    Ok(NovelExposureReport {
        novel_region,
        novel_digests,
        pruned_unchanged_subtrees,
    })
}

fn novel_node_rec(
    node: &ProtoNode,
    requested: &RegionMask,
    already_disclosed: &BTreeSet<TreeHash>,
    alg: &dyn HasherAlg,
    novel_digests: &mut BTreeSet<TreeHash>,
    pruned: &mut usize,
) -> Result<RegionMask, ArcError> {
    if requested.is_empty() {
        return Ok(RegionMask::empty());
    }
    let node_hash = node.hash_for(alg)?;
    if already_disclosed.contains(&node_hash) {
        *pruned += 1;
        return Ok(RegionMask::empty());
    }
    if requested.is_all() {
        novel_digests.insert(node_hash);
        return Ok(RegionMask::all());
    }

    let mut out = RegionMask::empty();
    for (&field_num, fv) in node.fields() {
        if !requested.intersects_field(field_num) {
            continue;
        }
        match fv {
            FieldValue::Message(NodeRef::Hot(child)) => {
                let sub = requested.project_field_whole(field_num);
                if sub.is_empty() {
                    continue;
                }
                let child_novel =
                    novel_node_rec(child, &sub, already_disclosed, alg, novel_digests, pruned)?;
                out = out.union(&child_novel.wrap_under_field(field_num));
            }
            FieldValue::Message(NodeRef::Cold(cref)) => {
                let sub = requested.project_field_whole(field_num);
                if sub.is_empty() {
                    continue;
                }
                let h = cref.primary();
                if already_disclosed.contains(&h) {
                    *pruned += 1;
                } else {
                    novel_digests.insert(h);
                    out = out.union(&sub.wrap_under_field(field_num));
                }
            }
            FieldValue::Map(map) => {
                for (k, mv) in map.iter() {
                    let sub = requested.project_key(field_num, k);
                    if sub.is_empty() {
                        continue;
                    }
                    let entry_novel =
                        novel_value_rec(mv, &sub, already_disclosed, alg, novel_digests, pruned)?;
                    out = out.union(&entry_novel.wrap_under_key(field_num, k.clone()));
                }
            }
            FieldValue::Repeated(list) => {
                for (idx, item) in list.iter().enumerate() {
                    let sub = requested.project_index(field_num, idx);
                    if sub.is_empty() {
                        continue;
                    }
                    let item_novel =
                        novel_value_rec(item, &sub, already_disclosed, alg, novel_digests, pruned)?;
                    out = out.union(&item_novel.wrap_under_index(field_num, idx));
                }
            }
            _ => {
                let sub = requested.project_field_whole(field_num);
                if !sub.is_empty() {
                    let scalar_h = hash_field_leaf(field_num, fv, alg);
                    if already_disclosed.contains(&scalar_h) {
                        *pruned += 1;
                    } else {
                        novel_digests.insert(scalar_h);
                        out = out.union(&sub.wrap_under_field(field_num));
                    }
                }
            }
        }
    }
    Ok(out)
}

fn novel_value_rec(
    fv: &FieldValue,
    sub: &RegionMask,
    already_disclosed: &BTreeSet<TreeHash>,
    alg: &dyn HasherAlg,
    novel_digests: &mut BTreeSet<TreeHash>,
    pruned: &mut usize,
) -> Result<RegionMask, ArcError> {
    match fv {
        FieldValue::Message(NodeRef::Hot(child)) => {
            novel_node_rec(child, sub, already_disclosed, alg, novel_digests, pruned)
        }
        FieldValue::Message(NodeRef::Cold(cref)) => {
            let h = cref.primary();
            if already_disclosed.contains(&h) {
                *pruned += 1;
                Ok(RegionMask::empty())
            } else {
                novel_digests.insert(h);
                Ok(sub.clone())
            }
        }
        _ => {
            let h = hash_field_leaf(0, fv, alg);
            if already_disclosed.contains(&h) {
                *pruned += 1;
                Ok(RegionMask::empty())
            } else {
                novel_digests.insert(h);
                Ok(sub.clone())
            }
        }
    }
}

fn hash_field_leaf(field_num: u32, fv: &FieldValue, alg: &dyn HasherAlg) -> TreeHash {
    let fbytes = field_num.to_le_bytes();
    let repr = format!("{fv:?}");
    alg.hash_parts(&[b"protoarc.exposure.leaf.v1", &fbytes, repr.as_bytes()])
}

/// Level 3 Cross-Cut Differencing Report comparing `Cut₁` and `Cut₂` under a query's `input_mask`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CrossCutDiffReport {
    /// Exact [`RegionMask`] of all paths whose value changed between `cut1` and `cut2`.
    pub total_changed_region: RegionMask,
    /// Intersection `total_changed_region ∩ input_mask` visible to the candidate query.
    pub exposed_delta_region: RegionMask,
    /// Explicit changed leaf paths inside `input_mask`.
    pub exposed_delta_paths: Vec<FieldPath>,
    /// `true` when `0 < exposed_delta_paths.len() < min_cohort_delta` (classic differencing risk:
    /// two queries over nearly identical cuts isolate fewer than `min_cohort_delta` records).
    pub differencing_risk: bool,
}

/// Level 3 Version Diff Mask: compute the exact [`RegionMask`] of every field, list element,
/// and map entry whose content-addressed [`TreeHash`] changed between `cut1` and `cut2`,
/// skipping identical subtrees in `O(1)` by comparing their `TreeHash`.
pub fn diff_region_between_cuts(
    cut1: &ProtoArc,
    cut2: &ProtoArc,
    alg: &dyn HasherAlg,
) -> Result<RegionMask, ArcError> {
    diff_nodes_rec(cut1.root(), cut2.root(), alg)
}

/// Level 3 Cross-Cut Differencing Guard (e.g. OpenSAFELY): intersects `diff_region_between_cuts`
/// with `input_mask` and flags `differencing_risk = true` whenever the query's view changes on a
/// non-empty set smaller than `min_cohort_delta` entries.
pub fn check_cross_cut_differencing(
    cut1: &ProtoArc,
    cut2: &ProtoArc,
    input_mask: &RegionMask,
    min_cohort_delta: usize,
    alg: &dyn HasherAlg,
) -> Result<CrossCutDiffReport, ArcError> {
    let total_changed_region = diff_region_between_cuts(cut1, cut2, alg)?;
    let exposed_delta_region = total_changed_region.intersect(input_mask);
    let exposed_delta_paths = exposed_delta_region.positive_paths().unwrap_or_default();
    let count = exposed_delta_paths.len();
    let differencing_risk = count > 0 && count < min_cohort_delta;
    Ok(CrossCutDiffReport {
        total_changed_region,
        exposed_delta_region,
        exposed_delta_paths,
        differencing_risk,
    })
}

fn diff_nodes_rec(
    n1: &ProtoNode,
    n2: &ProtoNode,
    alg: &dyn HasherAlg,
) -> Result<RegionMask, ArcError> {
    if n1.hash_for(alg)? == n2.hash_for(alg)? {
        return Ok(RegionMask::empty());
    }
    let mut all_fields: BTreeSet<u32> = n1.fields().keys().copied().collect();
    all_fields.extend(n2.fields().keys().copied());

    let mut out = RegionMask::empty();
    for fnum in all_fields {
        match (n1.get_field(fnum), n2.get_field(fnum)) {
            (None, None) => {}
            (Some(_), None) | (None, Some(_)) => {
                out = out.union(&RegionMask::from_path(&FieldPath::new(vec![
                    PathStep::field(fnum),
                ])));
            }
            (Some(v1), Some(v2)) => {
                let field_diff = diff_values_rec(fnum, v1, v2, alg)?;
                out = out.union(&field_diff);
            }
        }
    }
    Ok(out)
}

fn diff_values_rec(
    fnum: u32,
    v1: &FieldValue,
    v2: &FieldValue,
    alg: &dyn HasherAlg,
) -> Result<RegionMask, ArcError> {
    match (v1, v2) {
        (FieldValue::Message(NodeRef::Hot(c1)), FieldValue::Message(NodeRef::Hot(c2))) => {
            let sub = diff_nodes_rec(c1, c2, alg)?;
            Ok(sub.wrap_under_field(fnum))
        }
        (FieldValue::Message(NodeRef::Cold(r1)), FieldValue::Message(NodeRef::Cold(r2))) => {
            if r1.primary() == r2.primary() {
                Ok(RegionMask::empty())
            } else {
                Ok(RegionMask::from_path(&FieldPath::new(vec![
                    PathStep::field(fnum),
                ])))
            }
        }
        (FieldValue::Map(m1), FieldValue::Map(m2)) => {
            let mut keys: BTreeSet<_> = m1.keys().cloned().collect();
            keys.extend(m2.keys().cloned());
            let mut out = RegionMask::empty();
            for k in keys {
                match (m1.get(&k), m2.get(&k)) {
                    (Some(a), Some(b)) => {
                        let sub = diff_single_entry(a, b, alg)?;
                        out = out.union(&sub.wrap_under_key(fnum, k));
                    }
                    _ => {
                        out = out.union(&RegionMask::from_path(&FieldPath::new(vec![
                            PathStep::key(fnum, k),
                        ])));
                    }
                }
            }
            Ok(out)
        }
        (FieldValue::Repeated(l1), FieldValue::Repeated(l2)) => {
            let max_len = l1.len().max(l2.len());
            let mut out = RegionMask::empty();
            for idx in 0..max_len {
                match (l1.get(idx), l2.get(idx)) {
                    (Some(a), Some(b)) => {
                        let sub = diff_single_entry(a, b, alg)?;
                        out = out.union(&sub.wrap_under_index(fnum, idx));
                    }
                    _ => {
                        out = out.union(&RegionMask::from_path(&FieldPath::new(vec![
                            PathStep::index(fnum, idx),
                        ])));
                    }
                }
            }
            Ok(out)
        }
        _ => {
            if v1 == v2 {
                Ok(RegionMask::empty())
            } else {
                Ok(RegionMask::from_path(&FieldPath::new(vec![
                    PathStep::field(fnum),
                ])))
            }
        }
    }
}

fn diff_single_entry(
    a: &FieldValue,
    b: &FieldValue,
    alg: &dyn HasherAlg,
) -> Result<RegionMask, ArcError> {
    match (a, b) {
        (FieldValue::Message(NodeRef::Hot(c1)), FieldValue::Message(NodeRef::Hot(c2))) => {
            diff_nodes_rec(c1, c2, alg)
        }
        (FieldValue::Message(NodeRef::Cold(r1)), FieldValue::Message(NodeRef::Cold(r2))) => {
            if r1.primary() == r2.primary() {
                Ok(RegionMask::empty())
            } else {
                Ok(RegionMask::all())
            }
        }
        _ => {
            if a == b {
                Ok(RegionMask::empty())
            } else {
                Ok(RegionMask::all())
            }
        }
    }
}
