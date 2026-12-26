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

use protoarc_rule::{ByteRange, FieldByteRangeProof, FieldPath, HasherAlg, PathStep, TreeHash};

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

/// Multi-plane Level 1 + Level 2 + Quantitative Three-Region Byte-Level disclosure tracker.
#[derive(Debug, Default, Clone)]
pub struct ExposureTracker {
    /// Level 1: per-plane monotonic path exposure history.
    by_plane: BTreeMap<String, MaskTree<DisclosureStats>>,
    /// Level 2: per-plane set of already-disclosed value/subtree digests.
    disclosed_digests: BTreeMap<String, BTreeSet<TreeHash>>,
    /// Byte-granular cumulative opened region already disclosed to each plane (exact union of
    /// `opened_region`s from all recorded proofs/releases).
    disclosed_regions: BTreeMap<String, RegionMask>,
    /// Cumulative quantitative disclosure metrics per plane.
    quant_totals: BTreeMap<String, DisclosureQuant>,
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

/// Cumulative quantitative three-region disclosure metrics for a plane.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct DisclosureQuant {
    /// Total proofs audited and recorded on this plane.
    pub proof_count: u64,
    /// Cumulative carrier bytes (exact value bytes requested).
    pub carrier_bytes: u64,
    /// Cumulative framing bytes (`read \ carrier`).
    pub framing_bytes: u64,
    /// Cumulative collateral bytes (`opened \ read`) leaked purely by chunk rounding.
    pub collateral_bytes: u64,
    /// Cumulative collateral bytes intersecting a declared sensitive region (must be 0 under
    /// strict non-leakage policies).
    pub collateral_sensitive_bytes: u64,
    /// Cumulative novel bytes (never previously disclosed to this plane, or mutated since the
    /// prior cut) — an exact upper bound (`novel_bytes * 8`) on newly disclosed information bits.
    pub novel_bytes: u64,
}

/// Quantitative three-region disclosure audit for one or more [`FieldByteRangeProof`]s.
///
/// Explicitly distinguishes the three concentric regions:
/// - **Carrier** (`carrier_region`): bytes that encode the logical value.
/// - **Read** (`read_region`): bytes that determine the value's interpretation (carrier + framing).
/// - **Disclosure / Opened** (`opened_region`): every chunk-aligned byte the recipient actually
///   receives inside the cryptographic proof.
#[derive(Debug, Clone, PartialEq)]
pub struct ProofDisclosureAudit {
    pub carrier_region: RegionMask,
    pub read_region: RegionMask,
    pub opened_region: RegionMask,
    pub framing_region: RegionMask,
    pub collateral_region: RegionMask,
    pub opened_sensitive_region: RegionMask,
    pub collateral_sensitive_region: RegionMask,
    pub requested_sensitive_region: RegionMask,
    pub novel_region: RegionMask,
    pub carrier_bytes: u64,
    pub framing_bytes: u64,
    pub read_bytes: u64,
    pub opened_bytes: u64,
    pub collateral_bytes: u64,
    pub opened_sensitive_bytes: u64,
    pub collateral_sensitive_bytes: u64,
    pub requested_sensitive_bytes: u64,
    pub novel_bytes: u64,
    /// Ratio `opened_bytes / carrier_bytes.max(1)` measuring chunk-rounding amplification.
    pub overhead_ratio: f64,
}

impl ProofDisclosureAudit {
    /// Returns `true` when the proof opens at least 1 byte of a declared sensitive region
    /// outside the requested `carrier_region` (collateral disclosure in transmitted chunks).
    pub fn has_collateral_sensitive_leak(&self) -> bool {
        self.collateral_sensitive_bytes > 0
    }

    /// Returns `true` when ANY byte of `sensitive_region` is opened in plaintext inside the
    /// transmitted proof chunks (`opened_sensitive_bytes > 0`).
    pub fn has_opened_sensitive_exposure(&self) -> bool {
        self.opened_sensitive_bytes > 0
    }

    /// Exact information-theoretic upper bound (in bits) on newly disclosed information
    /// (`novel_bytes * 8`).
    pub fn max_novel_entropy_bits(&self) -> u64 {
        self.novel_bytes.saturating_mul(8)
    }
}

/// Build the exact chunk-aligned opened [`RegionMask`] and leaf byte-length map from a slice of
/// [`FieldByteRangeProof`]s.
pub fn opened_region_from_proofs(
    proofs: &[FieldByteRangeProof<TreeHash>],
) -> (RegionMask, BTreeMap<FieldPath, u64>) {
    let mut opened = RegionMask::empty();
    let mut lengths = BTreeMap::new();
    for p in proofs {
        let base_path = p.field_proof.path.clone();
        let total = p.range_proof.total_len;
        lengths.insert(base_path.clone(), total);
        let br = p.range_proof.opened;
        let end = br.end.unwrap_or(total).min(total);
        if br.start < end {
            let mut steps = base_path.steps().to_vec();
            if let Some(last) = steps.last_mut() {
                last.byte_range = Some(ByteRange::bounded(br.start, end));
            }
            opened = opened.union(&RegionMask::from_path(&FieldPath::new(steps)));
        }
    }
    (opened, lengths)
}

/// Compute the exact number of bytes covered by `region` across the given concrete leaf
/// `(FieldPath -> total_byte_len)` map (evaluating exact Möbius byte intervals, including
/// exclusions and whole-leaf coverage).
pub fn region_byte_count(region: &RegionMask, leaf_lengths: &BTreeMap<FieldPath, u64>) -> u64 {
    let mut total = 0u64;
    for (path, &leaf_len) in leaf_lengths {
        if leaf_len == 0 {
            continue;
        }
        let ranges = region.byte_ranges_for(path);
        for r in ranges {
            let start = r.start.min(leaf_len);
            let end = r.end.unwrap_or(leaf_len).min(leaf_len);
            if start < end {
                total = total.saturating_add(end - start);
            }
        }
    }
    total
}

impl ExposureTracker {
    /// Cumulative quantitative disclosure metrics recorded on `plane`.
    pub fn quant_totals(&self, plane: &str) -> DisclosureQuant {
        self.quant_totals.get(plane).copied().unwrap_or_default()
    }

    /// Cumulative byte-granular opened [`RegionMask`] already disclosed to `plane`.
    pub fn disclosed_region(&self, plane: &str) -> RegionMask {
        self.disclosed_regions
            .get(plane)
            .cloned()
            .unwrap_or_else(RegionMask::empty)
    }

    /// Audit one or more [`FieldByteRangeProof`]s BEFORE releasing them to `plane`, quantifying
    /// exact **Carrier**, **Read**, **Opened (Disclosure)**, **Collateral**,
    /// **Collateral-Sensitive**, and **Novel** byte counts (and upper-bound novel entropy bits).
    ///
    /// Pass `changed_since_prior_cut` (for example [`crate::PatchTree::write_mask`]) when
    /// auditing across cuts so bytes that changed since `plane`'s last release are counted as
    /// novel even if those byte offsets were previously opened at an earlier cut.
    pub fn audit_byte_range_proofs(
        &self,
        plane: &str,
        carrier_region: &RegionMask,
        read_region: &RegionMask,
        proofs: &[FieldByteRangeProof<TreeHash>],
        sensitive_region: &RegionMask,
        changed_since_prior_cut: Option<&RegionMask>,
    ) -> ProofDisclosureAudit {
        let (opened_region, leaf_lengths) = opened_region_from_proofs(proofs);
        let framing_region = read_region.difference(carrier_region);
        let collateral_region = opened_region.difference(read_region);
        let opened_sensitive_region = opened_region.intersect(sensitive_region);
        let collateral_sensitive_region = opened_region
            .difference(carrier_region)
            .intersect(sensitive_region);
        let requested_sensitive_region = carrier_region.intersect(sensitive_region);

        let prior = self.disclosed_region(plane);
        let unseen = opened_region.difference(&prior);
        let novel_region = match changed_since_prior_cut {
            Some(changed) => unseen.union(&opened_region.intersect(changed)),
            None => unseen,
        };

        let carrier_bytes = region_byte_count(carrier_region, &leaf_lengths);
        let framing_bytes = region_byte_count(&framing_region, &leaf_lengths);
        let read_bytes = region_byte_count(read_region, &leaf_lengths);
        let opened_bytes = region_byte_count(&opened_region, &leaf_lengths);
        let collateral_bytes = region_byte_count(&collateral_region, &leaf_lengths);
        let opened_sensitive_bytes = region_byte_count(&opened_sensitive_region, &leaf_lengths);
        let collateral_sensitive_bytes =
            region_byte_count(&collateral_sensitive_region, &leaf_lengths);
        let requested_sensitive_bytes =
            region_byte_count(&requested_sensitive_region, &leaf_lengths);
        let novel_bytes = region_byte_count(&novel_region, &leaf_lengths);
        let overhead_ratio = opened_bytes as f64 / carrier_bytes.max(1) as f64;

        ProofDisclosureAudit {
            carrier_region: carrier_region.clone(),
            read_region: read_region.clone(),
            opened_region,
            framing_region,
            collateral_region,
            opened_sensitive_region,
            collateral_sensitive_region,
            requested_sensitive_region,
            novel_region,
            carrier_bytes,
            framing_bytes,
            read_bytes,
            opened_bytes,
            collateral_bytes,
            opened_sensitive_bytes,
            collateral_sensitive_bytes,
            requested_sensitive_bytes,
            novel_bytes,
            overhead_ratio,
        }
    }

    /// Record an audited proof release on `plane`, updating both cumulative byte-level
    /// `disclosed_regions` (charging the FULL `opened_region`, not merely `carrier_region`) and
    /// `quant_totals` + Level 1 path exposure stats.
    pub fn record_byte_range_proof_audit(
        &mut self,
        plane: &str,
        audit: &ProofDisclosureAudit,
        epoch: u64,
        cost: u64,
    ) {
        let _ = self.record_positive_region_release(plane, &audit.opened_region, epoch, cost);
        let entry = self
            .disclosed_regions
            .entry(plane.to_owned())
            .or_insert_with(RegionMask::empty);
        *entry = entry.union(&audit.opened_region);

        let q = self.quant_totals.entry(plane.to_owned()).or_default();
        q.proof_count = q.proof_count.saturating_add(1);
        q.carrier_bytes = q.carrier_bytes.saturating_add(audit.carrier_bytes);
        q.framing_bytes = q.framing_bytes.saturating_add(audit.framing_bytes);
        q.collateral_bytes = q.collateral_bytes.saturating_add(audit.collateral_bytes);
        q.collateral_sensitive_bytes = q
            .collateral_sensitive_bytes
            .saturating_add(audit.collateral_sensitive_bytes);
        q.novel_bytes = q.novel_bytes.saturating_add(audit.novel_bytes);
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
    let (exposed_delta_paths, differencing_risk) = if exposed_delta_region.is_empty() {
        (Vec::new(), false)
    } else if let Some(paths) = exposed_delta_region.positive_paths() {
        let count = paths.len();
        (paths, count > 0 && count < min_cohort_delta)
    } else {
        // `exposed_delta_region` is non-empty and carries Möbius exclusions (e.g., byte-range or
        // sub-field exclusions inside a changed leaf/message). Filter `total_changed_region`'s
        // concrete changed paths by non-disjointness with `input_mask`, and fail closed if the
        // non-empty intersection still cannot be enumerated into >= min_cohort_delta paths.
        let mut paths = Vec::new();
        if let Some(changed_paths) = total_changed_region.positive_paths() {
            for p in changed_paths {
                if !RegionMask::from_path(&p).is_disjoint(input_mask) {
                    paths.push(p);
                }
            }
        }
        let risk = if paths.is_empty() {
            min_cohort_delta > 0
        } else {
            paths.len() < min_cohort_delta
        };
        (paths, risk)
    };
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
        (FieldValue::MerkleMap(mm1), FieldValue::MerkleMap(mm2)) => {
            if mm1.promoted_root_hash(alg)? == mm2.promoted_root_hash(alg)? {
                return Ok(RegionMask::empty());
            }
            let mut entries1 = BTreeMap::new();
            mm1.try_for_each_entry(|k, v| {
                entries1.insert(k.clone(), v);
                Ok(())
            })?;
            let mut entries2 = BTreeMap::new();
            mm2.try_for_each_entry(|k, v| {
                entries2.insert(k.clone(), v);
                Ok(())
            })?;
            let mut keys: BTreeSet<_> = entries1.keys().cloned().collect();
            keys.extend(entries2.keys().cloned());
            let mut out = RegionMask::empty();
            for k in keys {
                match (entries1.get(&k), entries2.get(&k)) {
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
        (FieldValue::Map(m1), FieldValue::MerkleMap(mm2)) => {
            let mut entries2 = BTreeMap::new();
            mm2.try_for_each_entry(|k, v| {
                entries2.insert(k.clone(), v);
                Ok(())
            })?;
            let mut keys: BTreeSet<_> = m1.keys().cloned().collect();
            keys.extend(entries2.keys().cloned());
            let mut out = RegionMask::empty();
            for k in keys {
                match (m1.get(&k), entries2.get(&k)) {
                    (Some(a), Some(&b)) => {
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
        (FieldValue::MerkleMap(mm1), FieldValue::Map(m2)) => {
            let mut entries1 = BTreeMap::new();
            mm1.try_for_each_entry(|k, v| {
                entries1.insert(k.clone(), v);
                Ok(())
            })?;
            let mut keys: BTreeSet<_> = entries1.keys().cloned().collect();
            keys.extend(m2.keys().cloned());
            let mut out = RegionMask::empty();
            for k in keys {
                match (entries1.get(&k), m2.get(&k)) {
                    (Some(&a), Some(b)) => {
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
