// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Generic `MaskTree<A>` region algebra over protobuf [`FieldPath`] hierarchies.
//!
//! A [`MaskTree`] stores commutative-monoid annotations (`A: MaskAnnotation`) across a
//! tree of field numbers, concrete list indices, half-open / open-ended list index ranges,
//! map keys, and whole-field / wildcard slots. When `A` also implements [`MaskGroup`],
//! the tree forms an abelian group supporting exact retractions, incremental subtraction,
//! and canonical pruning of zero subtrees.
//!
//! Logical parent propagation is evaluated on demand during queries
//! ([`MaskTree::effective_at`], [`MaskTree::collect_intersecting`],
//! [`MaskTree::query_overlap`]) rather than eagerly enumerating descendants.

use std::collections::{BTreeMap, BTreeSet};

use protoarc_rule::{FieldPath, MapKey, PathStep, Subscript};

/// Commutative monoid annotation carried at nodes of a [`MaskTree`].
///
/// Implementations must satisfy identity (`combine(a, zero()) == a`),
/// associativity, and commutativity.
pub trait MaskAnnotation: Clone + PartialEq + Eq {
    /// Additive identity (empty / absent annotation).
    fn zero() -> Self;

    /// Returns `true` when this annotation equals [`Self::zero`].
    fn is_zero(&self) -> bool;

    /// Monoid combination of `self` and `other`.
    fn combine(&self, other: &Self) -> Self;

    /// In-place monoid combination (`self = self.combine(other)`).
    fn combine_assign(&mut self, other: &Self) {
        *self = self.combine(other);
    }
}

/// Abelian group annotation supporting additive inversion and retraction.
///
/// Implementations must satisfy `combine(a, negate(a)).is_zero() == true`.
pub trait MaskGroup: MaskAnnotation {
    /// Additive inverse of `self`.
    fn negate(&self) -> Self;

    /// In-place subtraction (`self -= other`).
    fn sub_assign(&mut self, other: &Self) {
        self.combine_assign(&other.negate());
    }
}

/// Boolean presence annotation (`OR` monoid).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Presence(pub bool);

impl Presence {
    /// Constant representing a present region.
    pub const PRESENT: Self = Self(true);

    /// Constant representing an absent region.
    pub const ABSENT: Self = Self(false);

    /// Returns `true` when the region is present.
    pub const fn is_present(self) -> bool {
        self.0
    }
}

impl MaskAnnotation for Presence {
    fn zero() -> Self {
        Self(false)
    }

    fn is_zero(&self) -> bool {
        !self.0
    }

    fn combine(&self, other: &Self) -> Self {
        Self(self.0 || other.0)
    }

    fn combine_assign(&mut self, other: &Self) {
        self.0 |= other.0;
    }
}

impl MaskAnnotation for i8 {
    fn zero() -> Self {
        0
    }

    fn is_zero(&self) -> bool {
        *self == 0
    }

    fn combine(&self, other: &Self) -> Self {
        self.wrapping_add(*other)
    }

    fn combine_assign(&mut self, other: &Self) {
        *self = self.wrapping_add(*other);
    }
}

impl MaskGroup for i8 {
    fn negate(&self) -> Self {
        self.wrapping_neg()
    }
}

impl MaskAnnotation for u32 {
    fn zero() -> Self {
        0
    }

    fn is_zero(&self) -> bool {
        *self == 0
    }

    fn combine(&self, other: &Self) -> Self {
        self.saturating_add(*other)
    }

    fn combine_assign(&mut self, other: &Self) {
        *self = self.saturating_add(*other);
    }
}

impl MaskAnnotation for u64 {
    fn zero() -> Self {
        0
    }

    fn is_zero(&self) -> bool {
        *self == 0
    }

    fn combine(&self, other: &Self) -> Self {
        self.saturating_add(*other)
    }

    fn combine_assign(&mut self, other: &Self) {
        *self = self.saturating_add(*other);
    }
}

impl MaskAnnotation for i64 {
    fn zero() -> Self {
        0
    }

    fn is_zero(&self) -> bool {
        *self == 0
    }

    fn combine(&self, other: &Self) -> Self {
        self.wrapping_add(*other)
    }

    fn combine_assign(&mut self, other: &Self) {
        *self = self.wrapping_add(*other);
    }
}

impl MaskGroup for i64 {
    fn negate(&self) -> Self {
        self.wrapping_neg()
    }

    fn sub_assign(&mut self, other: &Self) {
        *self = self.wrapping_sub(*other);
    }
}

impl MaskAnnotation for isize {
    fn zero() -> Self {
        0
    }

    fn is_zero(&self) -> bool {
        *self == 0
    }

    fn combine(&self, other: &Self) -> Self {
        self.wrapping_add(*other)
    }

    fn combine_assign(&mut self, other: &Self) {
        *self = self.wrapping_add(*other);
    }
}

impl MaskGroup for isize {
    fn negate(&self) -> Self {
        self.wrapping_neg()
    }

    fn sub_assign(&mut self, other: &Self) {
        *self = self.wrapping_sub(*other);
    }
}

impl<T: Ord + Clone> MaskAnnotation for BTreeSet<T> {
    fn zero() -> Self {
        Self::new()
    }

    fn is_zero(&self) -> bool {
        self.is_empty()
    }

    fn combine(&self, other: &Self) -> Self {
        self.union(other).cloned().collect()
    }

    fn combine_assign(&mut self, other: &Self) {
        self.extend(other.iter().cloned());
    }
}

/// Signed multiset (`Z`-set) over ordered elements `T`, normalized to omit zero-weight keys.
///
/// Forms an exact abelian group under pointwise addition and negation, supporting
/// Differential Dataflow-style insertions and retractions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZSet<T: Ord + Clone>(BTreeMap<T, isize>);

impl<T: Ord + Clone> Default for ZSet<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T: Ord + Clone> ZSet<T> {
    /// Create an empty `ZSet`.
    pub fn new() -> Self {
        Self(BTreeMap::new())
    }

    /// Create a `ZSet` with a single `(value, weight)` entry (empty if `weight == 0`).
    pub fn singleton(value: T, weight: isize) -> Self {
        let mut z = Self::new();
        z.insert(value, weight);
        z
    }

    /// Add `weight` to `value`, removing `value` if its resulting weight reaches zero.
    pub fn insert(&mut self, value: T, weight: isize) {
        if weight == 0 {
            return;
        }
        use std::collections::btree_map::Entry;
        match self.0.entry(value) {
            Entry::Vacant(v) => {
                v.insert(weight);
            }
            Entry::Occupied(mut o) => {
                let next = o.get().wrapping_add(weight);
                if next == 0 {
                    o.remove();
                } else {
                    *o.get_mut() = next;
                }
            }
        }
    }

    /// Current signed weight of `value` (`0` if absent).
    pub fn weight(&self, value: &T) -> isize {
        self.0.get(value).copied().unwrap_or(0)
    }

    /// Iterator over elements with strictly positive weight (`w > 0`), in sorted order.
    pub fn support(&self) -> impl Iterator<Item = &T> {
        self.0.iter().filter_map(|(k, &w)| (w > 0).then_some(k))
    }

    /// Number of distinct elements with strictly positive weight (`w > 0`).
    pub fn positive_len(&self) -> usize {
        self.0.values().filter(|&&w| w > 0).count()
    }

    /// Returns `true` if no non-zero weights are stored.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Number of non-zero weighted entries (positive or negative).
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Iterator over all `(element, weight)` pairs with non-zero weight, in sorted order.
    pub fn iter(&self) -> impl Iterator<Item = (&T, isize)> {
        self.0.iter().map(|(k, &w)| (k, w))
    }
}

impl<T: Ord + Clone> MaskAnnotation for ZSet<T> {
    fn zero() -> Self {
        Self::new()
    }

    fn is_zero(&self) -> bool {
        self.0.is_empty()
    }

    fn combine(&self, other: &Self) -> Self {
        if self.0.len() >= other.0.len() {
            let mut out = self.clone();
            out.combine_assign(other);
            out
        } else {
            let mut out = other.clone();
            out.combine_assign(self);
            out
        }
    }

    fn combine_assign(&mut self, other: &Self) {
        for (k, &w) in &other.0 {
            self.insert(k.clone(), w);
        }
    }
}

impl<T: Ord + Clone> MaskGroup for ZSet<T> {
    fn negate(&self) -> Self {
        let map = self
            .0
            .iter()
            .filter_map(|(k, &w)| {
                let neg = w.wrapping_neg();
                (neg != 0).then(|| (k.clone(), neg))
            })
            .collect();
        Self(map)
    }

    fn sub_assign(&mut self, other: &Self) {
        for (k, &w) in &other.0 {
            self.insert(k.clone(), w.wrapping_neg());
        }
    }
}

/// Half-open list index range `[start, end)`, or open-ended `[start, ∞)` when `end == None`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IndexRange {
    pub start: usize,
    pub end: Option<usize>,
}

impl IndexRange {
    /// Create a range `[start, end)` (or `[start, ∞)` when `end` is `None`).
    pub const fn new(start: usize, end: Option<usize>) -> Self {
        Self { start, end }
    }

    /// Create an open-ended range `[start, ∞)`.
    pub const fn from(start: usize) -> Self {
        Self { start, end: None }
    }

    /// Create a bounded half-open range `[start, end)`.
    pub const fn half_open(start: usize, end: usize) -> Self {
        Self {
            start,
            end: Some(end),
        }
    }

    /// Returns `true` when the range contains no indices (`end <= Some(start)`).
    pub const fn is_empty(&self) -> bool {
        match self.end {
            Some(e) => e <= self.start,
            None => false,
        }
    }

    /// Returns `true` if `idx` lies within this range.
    pub const fn contains(&self, idx: usize) -> bool {
        if idx < self.start {
            return false;
        }
        match self.end {
            Some(e) => idx < e,
            None => true,
        }
    }

    /// Returns `true` if `self` and `other` share at least one index.
    pub const fn overlaps(&self, other: IndexRange) -> bool {
        if self.is_empty() || other.is_empty() {
            return false;
        }
        let left_before_right_end = match other.end {
            Some(e2) => self.start < e2,
            None => true,
        };
        let right_before_left_end = match self.end {
            Some(e1) => other.start < e1,
            None => true,
        };
        left_before_right_end && right_before_left_end
    }

    /// Returns `true` if every index in `other` is contained in `self` (`other ⊆ self`).
    pub const fn covers(&self, other: IndexRange) -> bool {
        if other.is_empty() {
            return true;
        }
        if self.is_empty() {
            return false;
        }
        if self.start > other.start {
            return false;
        }
        match (self.end, other.end) {
            (None, _) => true,
            (Some(_), None) => false,
            (Some(e1), Some(e2)) => e2 <= e1,
        }
    }

    /// Intersection `self ∩ other`, or `None` when disjoint.
    pub fn intersect(&self, other: IndexRange) -> Option<IndexRange> {
        if !self.overlaps(other) {
            return None;
        }
        let start = self.start.max(other.start);
        let end = match (self.end, other.end) {
            (None, b) => b,
            (a, None) => a,
            (Some(a), Some(b)) => Some(a.min(b)),
        };
        Some(Self { start, end })
    }

    /// Convert a length-independent [`protoarc_rule::IndexRange`] into a half-open
    /// [`IndexRange`].
    ///
    /// Returns `None` if `start` or `end` is negative (length-dependent offset from the end)
    /// or cannot be represented in `usize`.
    pub fn from_subscript_range(range: protoarc_rule::IndexRange) -> Option<Self> {
        let start = match range.start {
            None => 0usize,
            Some(s) if s >= 0 => usize::try_from(s).ok()?,
            Some(_) => return None,
        };
        let end = match range.end {
            None => None,
            Some(e) if e >= 0 => {
                let e_usize = usize::try_from(e).ok()?;
                if range.inclusive {
                    e_usize.checked_add(1)
                } else {
                    Some(e_usize)
                }
            }
            Some(_) => return None,
        };
        Some(Self { start, end })
    }

    fn as_single_index(&self) -> Option<usize> {
        match self.end {
            Some(e) if Some(e) == self.start.checked_add(1) => Some(self.start),
            None if self.start == usize::MAX => Some(usize::MAX),
            _ => None,
        }
    }
}

/// Partition of annotations intersecting a queried [`FieldPath`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MaskOverlap<A> {
    /// Annotations on strict covering ancestor regions of the queried path.
    pub ancestors: A,
    /// Annotations attached directly to the exact queried path.
    pub exact: A,
    /// Annotations on strict descendant or strictly narrower / partially overlapping
    /// sub-regions of the queried path.
    pub descendants: A,
}

impl<A: MaskAnnotation> MaskOverlap<A> {
    /// Empty overlap with zero in all three partitions.
    pub fn zero() -> Self {
        Self {
            ancestors: A::zero(),
            exact: A::zero(),
            descendants: A::zero(),
        }
    }

    /// Combined annotation across `ancestors`, `exact`, and `descendants`.
    pub fn total(&self) -> A {
        let mut out = self.ancestors.combine(&self.exact);
        out.combine_assign(&self.descendants);
        out
    }

    /// Returns `true` if all three partitions are zero.
    pub fn is_empty(&self) -> bool {
        self.ancestors.is_zero() && self.exact.is_zero() && self.descendants.is_zero()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct FieldSlot<A> {
    /// Covers unsubscripted / `*` / whole field (and length-dependent negative ranges).
    whole: Option<Box<MaskNode<A>>>,
    /// Concrete list indices `field[i]`.
    indices: BTreeMap<usize, MaskNode<A>>,
    /// Half-open or open-ended index ranges, coalesced and sorted by `IndexRange`.
    index_ranges: Vec<(IndexRange, MaskNode<A>)>,
    /// Concrete map keys `field[key]`.
    keys: BTreeMap<MapKey, MaskNode<A>>,
}

impl<A> Default for FieldSlot<A> {
    fn default() -> Self {
        Self {
            whole: None,
            indices: BTreeMap::new(),
            index_ranges: Vec::new(),
            keys: BTreeMap::new(),
        }
    }
}

impl<A: MaskAnnotation> FieldSlot<A> {
    fn is_empty(&self) -> bool {
        self.whole.is_none()
            && self.indices.is_empty()
            && self.index_ranges.is_empty()
            && self.keys.is_empty()
    }

    fn collect_all(&self, acc: &mut A) {
        if let Some(w) = &self.whole {
            w.collect_all(acc);
        }
        for child in self.indices.values() {
            child.collect_all(acc);
        }
        for (_, child) in &self.index_ranges {
            child.collect_all(acc);
        }
        for child in self.keys.values() {
            child.collect_all(acc);
        }
    }

    fn insert_range_node(&mut self, range: IndexRange, steps: &[PathStep], ann: A) {
        if range.is_empty() || ann.is_zero() {
            return;
        }
        if let Some(idx) = range.as_single_index() {
            let child = self.indices.entry(idx).or_insert_with(MaskNode::new);
            child.insert(steps, ann);
            if child.is_empty() {
                self.indices.remove(&idx);
            }
            return;
        }
        match self.index_ranges.binary_search_by_key(&range, |(r, _)| *r) {
            Ok(pos) => {
                let child = &mut self.index_ranges[pos].1;
                child.insert(steps, ann);
                if child.is_empty() {
                    self.index_ranges.remove(pos);
                }
            }
            Err(pos) => {
                let mut child = MaskNode::new();
                child.insert(steps, ann);
                if !child.is_empty() {
                    self.index_ranges.insert(pos, (range, child));
                }
            }
        }
    }

    fn add_range_node(&mut self, range: IndexRange, other: &MaskNode<A>) {
        if range.is_empty() || other.is_empty() {
            return;
        }
        if let Some(idx) = range.as_single_index() {
            self.add_index_node(idx, other);
            return;
        }
        match self.index_ranges.binary_search_by_key(&range, |(r, _)| *r) {
            Ok(pos) => {
                let child = &mut self.index_ranges[pos].1;
                child.add_assign(other);
                if child.is_empty() {
                    self.index_ranges.remove(pos);
                }
            }
            Err(pos) => {
                self.index_ranges.insert(pos, (range, other.clone()));
            }
        }
    }

    fn add_index_node(&mut self, idx: usize, other: &MaskNode<A>) {
        if other.is_empty() {
            return;
        }
        let child = self.indices.entry(idx).or_insert_with(MaskNode::new);
        child.add_assign(other);
        if child.is_empty() {
            self.indices.remove(&idx);
        }
    }

    fn add_key_node(&mut self, key: &MapKey, other: &MaskNode<A>) {
        if other.is_empty() {
            return;
        }
        let child = self.keys.entry(key.clone()).or_insert_with(MaskNode::new);
        child.add_assign(other);
        if child.is_empty() {
            self.keys.remove(key);
        }
    }

    fn add_assign(&mut self, other: &Self) {
        if let Some(ow) = &other.whole {
            let w = self.whole.get_or_insert_with(|| Box::new(MaskNode::new()));
            w.add_assign(ow);
            if w.is_empty() {
                self.whole = None;
            }
        }
        for (&idx, onode) in &other.indices {
            self.add_index_node(idx, onode);
        }
        for (range, onode) in &other.index_ranges {
            self.add_range_node(*range, onode);
        }
        for (key, onode) in &other.keys {
            self.add_key_node(key, onode);
        }
    }
}

impl<A: MaskGroup> FieldSlot<A> {
    fn negate(&self) -> Self {
        let whole = self.whole.as_deref().map(|w| Box::new(w.negate()));
        let indices = self
            .indices
            .iter()
            .filter_map(|(&i, n)| {
                let neg = n.negate();
                (!neg.is_empty()).then_some((i, neg))
            })
            .collect();
        let index_ranges = self
            .index_ranges
            .iter()
            .filter_map(|(r, n)| {
                let neg = n.negate();
                (!neg.is_empty()).then_some((*r, neg))
            })
            .collect();
        let keys = self
            .keys
            .iter()
            .filter_map(|(k, n)| {
                let neg = n.negate();
                (!neg.is_empty()).then(|| (k.clone(), neg))
            })
            .collect();
        Self {
            whole: whole.filter(|w| !w.is_empty()),
            indices,
            index_ranges,
            keys,
        }
    }

    fn sub_assign(&mut self, other: &Self) {
        if let Some(ow) = &other.whole {
            let w = self.whole.get_or_insert_with(|| Box::new(MaskNode::new()));
            w.sub_assign(ow);
            if w.is_empty() {
                self.whole = None;
            }
        }
        for (&idx, onode) in &other.indices {
            let child = self.indices.entry(idx).or_insert_with(MaskNode::new);
            child.sub_assign(onode);
            if child.is_empty() {
                self.indices.remove(&idx);
            }
        }
        for (range, onode) in &other.index_ranges {
            if let Some(idx) = range.as_single_index() {
                let child = self.indices.entry(idx).or_insert_with(MaskNode::new);
                child.sub_assign(onode);
                if child.is_empty() {
                    self.indices.remove(&idx);
                }
                continue;
            }
            match self.index_ranges.binary_search_by_key(range, |(r, _)| *r) {
                Ok(pos) => {
                    let child = &mut self.index_ranges[pos].1;
                    child.sub_assign(onode);
                    if child.is_empty() {
                        self.index_ranges.remove(pos);
                    }
                }
                Err(pos) => {
                    let neg = onode.negate();
                    if !neg.is_empty() {
                        self.index_ranges.insert(pos, (*range, neg));
                    }
                }
            }
        }
        for (key, onode) in &other.keys {
            let child = self.keys.entry(key.clone()).or_insert_with(MaskNode::new);
            child.sub_assign(onode);
            if child.is_empty() {
                self.keys.remove(key);
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct MaskNode<A> {
    local: A,
    fields: BTreeMap<u32, FieldSlot<A>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OverlapRelation {
    Exact,
    StrictAncestor,
    SubRegion,
}

impl OverlapRelation {
    fn broaden(self) -> Self {
        match self {
            Self::Exact | Self::StrictAncestor => Self::StrictAncestor,
            Self::SubRegion => Self::SubRegion,
        }
    }
}

impl<A: MaskAnnotation> MaskNode<A> {
    fn new() -> Self {
        Self {
            local: A::zero(),
            fields: BTreeMap::new(),
        }
    }

    fn with_local(local: A) -> Self {
        Self {
            local,
            fields: BTreeMap::new(),
        }
    }

    fn is_empty(&self) -> bool {
        self.local.is_zero() && self.fields.is_empty()
    }

    fn insert(&mut self, steps: &[PathStep], ann: A) {
        if ann.is_zero() {
            return;
        }
        let Some((first, rest)) = steps.split_first() else {
            self.local.combine_assign(&ann);
            return;
        };
        let slot = self.fields.entry(first.field_number).or_default();
        match &first.subscript {
            None | Some(Subscript::Wildcard) => {
                let w = slot.whole.get_or_insert_with(|| Box::new(MaskNode::new()));
                w.insert(rest, ann);
                if w.is_empty() {
                    slot.whole = None;
                }
            }
            Some(Subscript::Index(i)) => {
                let child = slot.indices.entry(*i).or_insert_with(MaskNode::new);
                child.insert(rest, ann);
                if child.is_empty() {
                    slot.indices.remove(i);
                }
            }
            Some(Subscript::Key(k)) => {
                let child = slot.keys.entry(k.clone()).or_insert_with(MaskNode::new);
                child.insert(rest, ann);
                if child.is_empty() {
                    slot.keys.remove(k);
                }
            }
            Some(Subscript::Range(r)) => match IndexRange::from_subscript_range(*r) {
                Some(ir) => {
                    slot.insert_range_node(ir, rest, ann);
                }
                None => {
                    // Length-dependent negative range conservatively maps to whole field.
                    let w = slot.whole.get_or_insert_with(|| Box::new(MaskNode::new()));
                    w.insert(rest, ann);
                    if w.is_empty() {
                        slot.whole = None;
                    }
                }
            },
        }
        if slot.is_empty() {
            self.fields.remove(&first.field_number);
        }
    }

    fn insert_index_range(
        &mut self,
        parent_steps: &[PathStep],
        field_number: u32,
        range: IndexRange,
        ann: A,
    ) {
        if range.is_empty() || ann.is_zero() {
            return;
        }
        let Some((first, rest)) = parent_steps.split_first() else {
            let slot = self.fields.entry(field_number).or_default();
            slot.insert_range_node(range, &[], ann);
            if slot.is_empty() {
                self.fields.remove(&field_number);
            }
            return;
        };
        let slot = self.fields.entry(first.field_number).or_default();
        match &first.subscript {
            None | Some(Subscript::Wildcard) => {
                let w = slot.whole.get_or_insert_with(|| Box::new(MaskNode::new()));
                w.insert_index_range(rest, field_number, range, ann);
                if w.is_empty() {
                    slot.whole = None;
                }
            }
            Some(Subscript::Index(i)) => {
                let child = slot.indices.entry(*i).or_insert_with(MaskNode::new);
                child.insert_index_range(rest, field_number, range, ann);
                if child.is_empty() {
                    slot.indices.remove(i);
                }
            }
            Some(Subscript::Key(k)) => {
                let child = slot.keys.entry(k.clone()).or_insert_with(MaskNode::new);
                child.insert_index_range(rest, field_number, range, ann);
                if child.is_empty() {
                    slot.keys.remove(k);
                }
            }
            Some(Subscript::Range(r)) => match IndexRange::from_subscript_range(*r) {
                Some(ir) => {
                    if let Some(idx) = ir.as_single_index() {
                        let child = slot.indices.entry(idx).or_insert_with(MaskNode::new);
                        child.insert_index_range(rest, field_number, range, ann);
                        if child.is_empty() {
                            slot.indices.remove(&idx);
                        }
                    } else if !ir.is_empty() {
                        match slot.index_ranges.binary_search_by_key(&ir, |(x, _)| *x) {
                            Ok(pos) => {
                                let child = &mut slot.index_ranges[pos].1;
                                child.insert_index_range(rest, field_number, range, ann);
                                if child.is_empty() {
                                    slot.index_ranges.remove(pos);
                                }
                            }
                            Err(pos) => {
                                let mut child = MaskNode::new();
                                child.insert_index_range(rest, field_number, range, ann);
                                if !child.is_empty() {
                                    slot.index_ranges.insert(pos, (ir, child));
                                }
                            }
                        }
                    }
                }
                None => {
                    let w = slot.whole.get_or_insert_with(|| Box::new(MaskNode::new()));
                    w.insert_index_range(rest, field_number, range, ann);
                    if w.is_empty() {
                        slot.whole = None;
                    }
                }
            },
        }
        if slot.is_empty() {
            self.fields.remove(&first.field_number);
        }
    }

    fn add_assign(&mut self, other: &Self) {
        self.local.combine_assign(&other.local);
        for (&field_num, other_slot) in &other.fields {
            let slot = self.fields.entry(field_num).or_default();
            slot.add_assign(other_slot);
            if slot.is_empty() {
                self.fields.remove(&field_num);
            }
        }
    }

    fn collect_all(&self, acc: &mut A) {
        acc.combine_assign(&self.local);
        for slot in self.fields.values() {
            slot.collect_all(acc);
        }
    }

    fn effective_at(&self, steps: &[PathStep], acc: &mut A) {
        acc.combine_assign(&self.local);
        let Some((first, rest)) = steps.split_first() else {
            return;
        };
        let Some(slot) = self.fields.get(&first.field_number) else {
            return;
        };
        match &first.subscript {
            None | Some(Subscript::Wildcard) => {
                if let Some(w) = &slot.whole {
                    w.effective_at(rest, acc);
                }
            }
            Some(Subscript::Index(i)) => {
                if let Some(w) = &slot.whole {
                    w.effective_at(rest, acc);
                }
                if let Some(child) = slot.indices.get(i) {
                    child.effective_at(rest, acc);
                }
                for (r, child) in &slot.index_ranges {
                    if r.contains(*i) {
                        child.effective_at(rest, acc);
                    }
                }
            }
            Some(Subscript::Key(k)) => {
                if let Some(w) = &slot.whole {
                    w.effective_at(rest, acc);
                }
                if let Some(child) = slot.keys.get(k) {
                    child.effective_at(rest, acc);
                }
            }
            Some(Subscript::Range(r)) => {
                if let Some(w) = &slot.whole {
                    w.effective_at(rest, acc);
                }
                if let Some(ir) = IndexRange::from_subscript_range(*r) {
                    for (cr, child) in &slot.index_ranges {
                        if cr.covers(ir) {
                            child.effective_at(rest, acc);
                        }
                    }
                    if let Some(idx) = ir.as_single_index()
                        && let Some(child) = slot.indices.get(&idx)
                    {
                        child.effective_at(rest, acc);
                    }
                }
            }
        }
    }

    fn collect_intersecting(&self, steps: &[PathStep], acc: &mut A) {
        acc.combine_assign(&self.local);
        let Some((first, rest)) = steps.split_first() else {
            for slot in self.fields.values() {
                slot.collect_all(acc);
            }
            return;
        };
        let Some(slot) = self.fields.get(&first.field_number) else {
            return;
        };
        match &first.subscript {
            None | Some(Subscript::Wildcard) => {
                if let Some(w) = &slot.whole {
                    w.collect_intersecting(rest, acc);
                }
                for child in slot.indices.values() {
                    child.collect_intersecting(rest, acc);
                }
                for (_, child) in &slot.index_ranges {
                    child.collect_intersecting(rest, acc);
                }
                for child in slot.keys.values() {
                    child.collect_intersecting(rest, acc);
                }
            }
            Some(Subscript::Index(i)) => {
                if let Some(w) = &slot.whole {
                    w.collect_intersecting(rest, acc);
                }
                if let Some(child) = slot.indices.get(i) {
                    child.collect_intersecting(rest, acc);
                }
                for (r, child) in &slot.index_ranges {
                    if r.contains(*i) {
                        child.collect_intersecting(rest, acc);
                    }
                }
            }
            Some(Subscript::Key(k)) => {
                if let Some(w) = &slot.whole {
                    w.collect_intersecting(rest, acc);
                }
                if let Some(child) = slot.keys.get(k) {
                    child.collect_intersecting(rest, acc);
                }
            }
            Some(Subscript::Range(r)) => match IndexRange::from_subscript_range(*r) {
                Some(ir) => {
                    if let Some(w) = &slot.whole {
                        w.collect_intersecting(rest, acc);
                    }
                    match ir.end {
                        Some(end) => {
                            for (_, child) in slot.indices.range(ir.start..end) {
                                child.collect_intersecting(rest, acc);
                            }
                        }
                        None => {
                            for (_, child) in slot.indices.range(ir.start..) {
                                child.collect_intersecting(rest, acc);
                            }
                        }
                    }
                    for (cr, child) in &slot.index_ranges {
                        if cr.overlaps(ir) {
                            child.collect_intersecting(rest, acc);
                        }
                    }
                }
                None => {
                    if let Some(w) = &slot.whole {
                        w.collect_intersecting(rest, acc);
                    }
                    for child in slot.indices.values() {
                        child.collect_intersecting(rest, acc);
                    }
                    for (_, child) in &slot.index_ranges {
                        child.collect_intersecting(rest, acc);
                    }
                }
            },
        }
    }

    fn query_overlap(&self, steps: &[PathStep], rel: OverlapRelation, out: &mut MaskOverlap<A>) {
        let Some((first, rest)) = steps.split_first() else {
            match rel {
                OverlapRelation::Exact => out.exact.combine_assign(&self.local),
                OverlapRelation::StrictAncestor => out.ancestors.combine_assign(&self.local),
                OverlapRelation::SubRegion => out.descendants.combine_assign(&self.local),
            }
            for slot in self.fields.values() {
                slot.collect_all(&mut out.descendants);
            }
            return;
        };

        // `steps` is non-empty, so `self.local` terminates at a strict prefix of the query.
        match rel {
            OverlapRelation::Exact | OverlapRelation::StrictAncestor => {
                out.ancestors.combine_assign(&self.local);
            }
            OverlapRelation::SubRegion => {
                out.descendants.combine_assign(&self.local);
            }
        }

        let Some(slot) = self.fields.get(&first.field_number) else {
            return;
        };
        match &first.subscript {
            None | Some(Subscript::Wildcard) => {
                if let Some(w) = &slot.whole {
                    w.query_overlap(rest, rel, out);
                }
                for child in slot.indices.values() {
                    child.query_overlap(rest, OverlapRelation::SubRegion, out);
                }
                for (_, child) in &slot.index_ranges {
                    child.query_overlap(rest, OverlapRelation::SubRegion, out);
                }
                for child in slot.keys.values() {
                    child.query_overlap(rest, OverlapRelation::SubRegion, out);
                }
            }
            Some(Subscript::Index(i)) => {
                if let Some(w) = &slot.whole {
                    w.query_overlap(rest, rel.broaden(), out);
                }
                if let Some(child) = slot.indices.get(i) {
                    child.query_overlap(rest, rel, out);
                }
                for (r, child) in &slot.index_ranges {
                    if r.contains(*i) {
                        let next_rel = if r.as_single_index() == Some(*i) {
                            rel
                        } else {
                            rel.broaden()
                        };
                        child.query_overlap(rest, next_rel, out);
                    }
                }
            }
            Some(Subscript::Key(k)) => {
                if let Some(w) = &slot.whole {
                    w.query_overlap(rest, rel.broaden(), out);
                }
                if let Some(child) = slot.keys.get(k) {
                    child.query_overlap(rest, rel, out);
                }
            }
            Some(Subscript::Range(r)) => match IndexRange::from_subscript_range(*r) {
                Some(ir) => {
                    if let Some(w) = &slot.whole {
                        w.query_overlap(rest, rel.broaden(), out);
                    }
                    match ir.end {
                        Some(end) => {
                            for (&idx, child) in slot.indices.range(ir.start..end) {
                                let next_rel = if ir.as_single_index() == Some(idx) {
                                    rel
                                } else {
                                    OverlapRelation::SubRegion
                                };
                                child.query_overlap(rest, next_rel, out);
                            }
                        }
                        None => {
                            for (&idx, child) in slot.indices.range(ir.start..) {
                                let next_rel = if ir.as_single_index() == Some(idx) {
                                    rel
                                } else {
                                    OverlapRelation::SubRegion
                                };
                                child.query_overlap(rest, next_rel, out);
                            }
                        }
                    }
                    for (cr, child) in &slot.index_ranges {
                        if *cr == ir {
                            child.query_overlap(rest, rel, out);
                        } else if cr.covers(ir) {
                            child.query_overlap(rest, rel.broaden(), out);
                        } else if cr.overlaps(ir) {
                            child.query_overlap(rest, OverlapRelation::SubRegion, out);
                        }
                    }
                }
                None => {
                    if let Some(w) = &slot.whole {
                        w.query_overlap(rest, rel, out);
                    }
                    for child in slot.indices.values() {
                        child.query_overlap(rest, OverlapRelation::SubRegion, out);
                    }
                    for (_, child) in &slot.index_ranges {
                        child.query_overlap(rest, OverlapRelation::SubRegion, out);
                    }
                }
            },
        }
    }
}

impl<A: MaskGroup> MaskNode<A> {
    fn negate(&self) -> Self {
        let local = self.local.negate();
        let fields = self
            .fields
            .iter()
            .filter_map(|(&f, slot)| {
                let neg = slot.negate();
                (!neg.is_empty()).then_some((f, neg))
            })
            .collect();
        Self { local, fields }
    }

    fn sub_assign(&mut self, other: &Self) {
        self.local.sub_assign(&other.local);
        for (&field_num, other_slot) in &other.fields {
            let slot = self.fields.entry(field_num).or_default();
            slot.sub_assign(other_slot);
            if slot.is_empty() {
                self.fields.remove(&field_num);
            }
        }
    }
}

fn path_has_empty_range(path: &FieldPath) -> bool {
    path.steps().iter().any(|step| {
        matches!(
            &step.subscript,
            Some(Subscript::Range(r))
                if IndexRange::from_subscript_range(*r).is_some_and(|ir| ir.is_empty())
        )
    })
}

fn node_covered_by<A: MaskAnnotation>(
    node: &MaskNode<A>,
    ceilings: &[&MaskNode<Presence>],
) -> bool {
    if node.is_empty() {
        return true;
    }
    if ceilings.iter().any(|c| c.local.0) {
        return true;
    }
    if !node.local.is_zero() {
        return false;
    }
    for (&field_num, slot) in &node.fields {
        let c_slots: Vec<&FieldSlot<Presence>> = ceilings
            .iter()
            .filter_map(|c| c.fields.get(&field_num))
            .collect();
        if c_slots.is_empty() {
            return false;
        }
        if !slot_covered_by(slot, &c_slots) {
            return false;
        }
    }
    true
}

fn slot_covered_by<A: MaskAnnotation>(
    slot: &FieldSlot<A>,
    c_slots: &[&FieldSlot<Presence>],
) -> bool {
    let whole_ceilings: Vec<&MaskNode<Presence>> = c_slots
        .iter()
        .filter_map(|cs| cs.whole.as_deref())
        .collect();

    if let Some(w) = &slot.whole
        && !node_covered_by(w, &whole_ceilings)
    {
        return false;
    }

    for (&idx, child) in &slot.indices {
        let mut idx_ceilings = whole_ceilings.clone();
        for cs in c_slots {
            if let Some(cn) = cs.indices.get(&idx) {
                idx_ceilings.push(cn);
            }
            for (cr, cn) in &cs.index_ranges {
                if cr.contains(idx) {
                    idx_ceilings.push(cn);
                }
            }
        }
        if !node_covered_by(child, &idx_ceilings) {
            return false;
        }
    }

    for (key, child) in &slot.keys {
        let mut key_ceilings = whole_ceilings.clone();
        for cs in c_slots {
            if let Some(cn) = cs.keys.get(key) {
                key_ceilings.push(cn);
            }
        }
        if !node_covered_by(child, &key_ceilings) {
            return false;
        }
    }

    for &(range, ref child) in &slot.index_ranges {
        if range.is_empty() {
            continue;
        }
        // Fast path: whole-field ceilings + single ceiling ranges covering `range`.
        let mut direct_ceilings = whole_ceilings.clone();
        for cs in c_slots {
            for (cr, cn) in &cs.index_ranges {
                if cr.covers(range) {
                    direct_ceilings.push(cn);
                }
            }
            if let Some(idx) = range.as_single_index()
                && let Some(cn) = cs.indices.get(&idx)
            {
                direct_ceilings.push(cn);
            }
        }
        if node_covered_by(child, &direct_ceilings) {
            continue;
        }

        // Exact path: partition `range` at overlapping ceiling range / index boundaries.
        let pieces = partition_range_by_slots(range, c_slots);
        for piece in pieces {
            let mut piece_ceilings = whole_ceilings.clone();
            for cs in c_slots {
                for (cr, cn) in &cs.index_ranges {
                    if cr.covers(piece) {
                        piece_ceilings.push(cn);
                    }
                }
                if let Some(idx) = piece.as_single_index()
                    && let Some(cn) = cs.indices.get(&idx)
                {
                    piece_ceilings.push(cn);
                }
            }
            if !node_covered_by(child, &piece_ceilings) {
                return false;
            }
        }
    }

    true
}

/// Split `range` into contiguous elementary half-open pieces induced by overlapping
/// ranges and concrete indices in `c_slots`.
fn partition_range_by_slots(
    range: IndexRange,
    c_slots: &[&FieldSlot<Presence>],
) -> Vec<IndexRange> {
    let mut splits = Vec::new();
    splits.push(range.start);
    let in_interior = |pt: usize| pt > range.start && range.end.is_none_or(|e| pt < e);

    for cs in c_slots {
        for (cr, _) in &cs.index_ranges {
            if !cr.overlaps(range) {
                continue;
            }
            if in_interior(cr.start) {
                splits.push(cr.start);
            }
            if let Some(ce) = cr.end
                && in_interior(ce)
            {
                splits.push(ce);
            }
        }
        match range.end {
            Some(end) => {
                for &idx in cs.indices.range(range.start..end).map(|(i, _)| i) {
                    if in_interior(idx) {
                        splits.push(idx);
                    }
                    if let Some(next) = idx.checked_add(1)
                        && in_interior(next)
                    {
                        splits.push(next);
                    }
                }
            }
            None => {
                for &idx in cs.indices.range(range.start..).map(|(i, _)| i) {
                    if in_interior(idx) {
                        splits.push(idx);
                    }
                    if let Some(next) = idx.checked_add(1)
                        && in_interior(next)
                    {
                        splits.push(next);
                    }
                }
            }
        }
    }

    splits.sort_unstable();
    splits.dedup();

    let mut pieces = Vec::with_capacity(splits.len());
    for pair in splits.windows(2) {
        pieces.push(IndexRange::half_open(pair[0], pair[1]));
    }
    if let Some(&last) = splits.last() {
        pieces.push(IndexRange::new(last, range.end));
    }
    pieces
}

/// Remove sub-regions of `node` that are already wholly covered by `covered`.
fn subtract_presence(
    node: &MaskNode<Presence>,
    covered: &[&MaskNode<Presence>],
) -> MaskNode<Presence> {
    if node.is_empty() || covered.iter().any(|c| c.local.0) {
        return MaskNode::new();
    }
    if node.local.0 {
        return node.clone();
    }
    let mut out = MaskNode::new();
    for (&field_num, slot) in &node.fields {
        let cov_slots: Vec<&FieldSlot<Presence>> = covered
            .iter()
            .filter_map(|c| c.fields.get(&field_num))
            .collect();
        if cov_slots.is_empty() {
            out.fields.insert(field_num, slot.clone());
            continue;
        }
        let cov_wholes: Vec<&MaskNode<Presence>> = cov_slots
            .iter()
            .filter_map(|cs| cs.whole.as_deref())
            .collect();
        if cov_wholes.iter().any(|w| w.local.0) {
            continue;
        }
        let mut out_slot = FieldSlot::default();
        if let Some(w) = &slot.whole {
            let sub = subtract_presence(w, &cov_wholes);
            if !sub.is_empty() {
                out_slot.whole = Some(Box::new(sub));
            }
        }
        for (&idx, child) in &slot.indices {
            let mut cov_idx = cov_wholes.clone();
            for cs in &cov_slots {
                if let Some(cn) = cs.indices.get(&idx) {
                    cov_idx.push(cn);
                }
                for (cr, cn) in &cs.index_ranges {
                    if cr.contains(idx) {
                        cov_idx.push(cn);
                    }
                }
            }
            let sub = subtract_presence(child, &cov_idx);
            if !sub.is_empty() {
                out_slot.indices.insert(idx, sub);
            }
        }
        for (key, child) in &slot.keys {
            let mut cov_key = cov_wholes.clone();
            for cs in &cov_slots {
                if let Some(cn) = cs.keys.get(key) {
                    cov_key.push(cn);
                }
            }
            let sub = subtract_presence(child, &cov_key);
            if !sub.is_empty() {
                out_slot.keys.insert(key.clone(), sub);
            }
        }
        for &(r, ref child) in &slot.index_ranges {
            let mut cov_r = cov_wholes.clone();
            for cs in &cov_slots {
                for (cr, cn) in &cs.index_ranges {
                    if cr.covers(r) {
                        cov_r.push(cn);
                    }
                }
            }
            let sub = subtract_presence(child, &cov_r);
            if !sub.is_empty() {
                out_slot.add_range_node(r, &sub);
            }
        }
        if !out_slot.is_empty() {
            out.fields.insert(field_num, out_slot);
        }
    }
    out
}

/// Partition the union of `b_slots`'s `indices` and `index_ranges` into sorted, disjoint,
/// non-empty [`IndexRange`] pieces.
fn partition_slot_list_regions(b_slots: &[&FieldSlot<Presence>]) -> Vec<IndexRange> {
    let mut pts = Vec::new();
    let mut has_unbounded = false;

    for bs in b_slots {
        for (rb, _) in &bs.index_ranges {
            if rb.is_empty() {
                continue;
            }
            pts.push(rb.start);
            match rb.end {
                Some(e) => pts.push(e),
                None => has_unbounded = true,
            }
        }
        for &i in bs.indices.keys() {
            pts.push(i);
            match i.checked_add(1) {
                Some(next) => pts.push(next),
                None => has_unbounded = true,
            }
        }
    }

    if pts.is_empty() {
        return Vec::new();
    }
    pts.sort_unstable();
    pts.dedup();

    let covered_by_any = |piece: IndexRange| {
        b_slots.iter().any(|bs| {
            bs.index_ranges.iter().any(|(rb, _)| rb.covers(piece))
                || piece
                    .as_single_index()
                    .is_some_and(|i| bs.indices.contains_key(&i))
        })
    };

    let mut out = Vec::new();
    for pair in pts.windows(2) {
        let piece = IndexRange::half_open(pair[0], pair[1]);
        if covered_by_any(piece) {
            out.push(piece);
        }
    }
    if has_unbounded && let Some(&last) = pts.last() {
        let piece = IndexRange::from(last);
        if covered_by_any(piece) {
            out.push(piece);
        }
    }
    out
}

/// Return the parts of `range` not covered by the sorted disjoint intervals `covered`.
fn subtract_intervals(range: IndexRange, covered: &[IndexRange]) -> Vec<IndexRange> {
    if range.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut cur_start = range.start;

    for &c in covered {
        if !c.overlaps(range) {
            continue;
        }
        if c.start > cur_start {
            out.push(IndexRange::half_open(cur_start, c.start));
        }
        match c.end {
            None => return out,
            Some(ce) => {
                if range.end.is_some_and(|re| ce >= re) {
                    return out;
                }
                if ce > cur_start {
                    cur_start = ce;
                }
            }
        }
    }

    if range.end.is_none_or(|re| cur_start < re) {
        out.push(IndexRange::new(cur_start, range.end));
    }
    out
}

fn intersect_nodes<A: MaskAnnotation>(
    a_nodes: &[&MaskNode<A>],
    inherited_a: &A,
    b_nodes: &[&MaskNode<Presence>],
) -> MaskNode<A> {
    if b_nodes.is_empty() {
        return MaskNode::new();
    }
    let mut current_a = inherited_a.clone();
    for an in a_nodes {
        current_a.combine_assign(&an.local);
    }

    if b_nodes.iter().any(|b| b.local.0) {
        let mut res = MaskNode::with_local(current_a);
        for an in a_nodes {
            for (&field_num, a_slot) in &an.fields {
                let slot = res.fields.entry(field_num).or_default();
                slot.add_assign(a_slot);
                if slot.is_empty() {
                    res.fields.remove(&field_num);
                }
            }
        }
        return res;
    }

    if current_a.is_zero() && a_nodes.iter().all(|an| an.fields.is_empty()) {
        return MaskNode::new();
    }

    let mut b_field_nums = BTreeSet::new();
    for bn in b_nodes {
        b_field_nums.extend(bn.fields.keys().copied());
    }

    let mut res = MaskNode::new();
    for field_num in b_field_nums {
        let b_slots: Vec<&FieldSlot<Presence>> = b_nodes
            .iter()
            .filter_map(|b| b.fields.get(&field_num))
            .collect();
        let a_slots: Vec<&FieldSlot<A>> = a_nodes
            .iter()
            .filter_map(|a| a.fields.get(&field_num))
            .collect();
        if current_a.is_zero() && a_slots.is_empty() {
            continue;
        }
        let res_slot = intersect_field_slots(&a_slots, &current_a, &b_slots);
        if !res_slot.is_empty() {
            res.fields.insert(field_num, res_slot);
        }
    }
    res
}

fn intersect_field_slots<A: MaskAnnotation>(
    a_slots: &[&FieldSlot<A>],
    inherited_a: &A,
    b_slots: &[&FieldSlot<Presence>],
) -> FieldSlot<A> {
    let b_wholes: Vec<&MaskNode<Presence>> = b_slots
        .iter()
        .filter_map(|bs| bs.whole.as_deref())
        .collect();
    let a_wholes: Vec<&MaskNode<A>> = a_slots
        .iter()
        .filter_map(|aslot| aslot.whole.as_deref())
        .collect();

    // Fast path: `B` covers the entire field.
    if b_wholes.iter().any(|w| w.local.0) {
        let mut res_slot = FieldSlot::default();
        if !inherited_a.is_zero() || !a_wholes.is_empty() {
            let mut w = MaskNode::with_local(inherited_a.clone());
            for aw in &a_wholes {
                w.add_assign(aw);
            }
            if !w.is_empty() {
                res_slot.whole = Some(Box::new(w));
            }
        }
        for aslot in a_slots {
            for (&idx, anode) in &aslot.indices {
                res_slot.add_index_node(idx, anode);
            }
            for &(r, ref anode) in &aslot.index_ranges {
                res_slot.add_range_node(r, anode);
            }
            for (k, anode) in &aslot.keys {
                res_slot.add_key_node(k, anode);
            }
        }
        return res_slot;
    }

    let mut res_slot = FieldSlot::default();
    let zero = A::zero();

    // 1. Whole-field intersection (propagated sub-fields of `b_wholes`).
    if !b_wholes.is_empty() && (!inherited_a.is_zero() || !a_wholes.is_empty()) {
        let w = intersect_nodes(&a_wholes, inherited_a, &b_wholes);
        if !w.is_empty() {
            res_slot.whole = Some(Box::new(w));
        }
    }

    // 2. Map keys.
    let mut all_keys = BTreeSet::new();
    for bs in b_slots {
        all_keys.extend(bs.keys.keys().cloned());
    }
    if !b_wholes.is_empty() {
        for aslot in a_slots {
            all_keys.extend(aslot.keys.keys().cloned());
        }
    }
    for key in all_keys {
        let b_k: Vec<&MaskNode<Presence>> =
            b_slots.iter().filter_map(|bs| bs.keys.get(&key)).collect();
        let a_k: Vec<&MaskNode<A>> = a_slots
            .iter()
            .filter_map(|aslot| aslot.keys.get(&key))
            .collect();

        let child = if b_k.is_empty() {
            if !b_wholes.is_empty() && !a_k.is_empty() {
                intersect_nodes(&a_k, &zero, &b_wholes)
            } else {
                MaskNode::new()
            }
        } else if b_wholes.is_empty() {
            let mut combined_a = a_wholes.clone();
            combined_a.extend(a_k);
            intersect_nodes(&combined_a, inherited_a, &b_k)
        } else {
            let mut b_union = b_wholes.clone();
            b_union.extend(&b_k);
            let mut out = if !a_k.is_empty() {
                intersect_nodes(&a_k, &zero, &b_union)
            } else {
                MaskNode::new()
            };
            let b_k_diff: Vec<MaskNode<Presence>> = b_k
                .iter()
                .map(|bn| subtract_presence(bn, &b_wholes))
                .filter(|n| !n.is_empty())
                .collect();
            if !b_k_diff.is_empty() && (!inherited_a.is_zero() || !a_wholes.is_empty()) {
                let refs: Vec<&MaskNode<Presence>> = b_k_diff.iter().collect();
                let extra = intersect_nodes(&a_wholes, inherited_a, &refs);
                out.add_assign(&extra);
            }
            out
        };
        if !child.is_empty() {
            res_slot.add_key_node(&key, &child);
        }
    }

    // 3. List indices and index ranges.
    let b_pieces = partition_slot_list_regions(b_slots);
    if b_pieces.is_empty() {
        if !b_wholes.is_empty() {
            for aslot in a_slots {
                for (&idx, anode) in &aslot.indices {
                    let child = intersect_nodes(&[anode], &zero, &b_wholes);
                    res_slot.add_index_node(idx, &child);
                }
                for &(ra, ref anode) in &aslot.index_ranges {
                    let child = intersect_nodes(&[anode], &zero, &b_wholes);
                    res_slot.add_range_node(ra, &child);
                }
            }
        }
        return res_slot;
    }

    for &piece in &b_pieces {
        let single_idx = piece.as_single_index();
        let mut b_specific: Vec<&MaskNode<Presence>> = Vec::new();
        for bs in b_slots {
            for (rb, bn) in &bs.index_ranges {
                if rb.covers(piece) {
                    b_specific.push(bn);
                }
            }
            if let Some(i) = single_idx
                && let Some(bn) = bs.indices.get(&i)
            {
                b_specific.push(bn);
            }
        }
        let mut b_union = b_wholes.clone();
        b_union.extend(&b_specific);

        // A-nodes that cover all of `piece` (excluding `a_wholes`, handled separately below).
        let mut a_specific_covering: Vec<&MaskNode<A>> = Vec::new();
        for aslot in a_slots {
            for (ra, an) in &aslot.index_ranges {
                if ra.covers(piece) {
                    a_specific_covering.push(an);
                }
            }
            if let Some(i) = single_idx
                && let Some(an) = aslot.indices.get(&i)
            {
                a_specific_covering.push(an);
            }
        }

        let piece_node = if b_wholes.is_empty() {
            let mut combined_a = a_wholes.clone();
            combined_a.extend(a_specific_covering);
            intersect_nodes(&combined_a, inherited_a, &b_specific)
        } else {
            let mut out = if !a_specific_covering.is_empty() {
                intersect_nodes(&a_specific_covering, &zero, &b_union)
            } else {
                MaskNode::new()
            };
            let b_spec_diff: Vec<MaskNode<Presence>> = b_specific
                .iter()
                .map(|bn| subtract_presence(bn, &b_wholes))
                .filter(|n| !n.is_empty())
                .collect();
            if !b_spec_diff.is_empty() && (!inherited_a.is_zero() || !a_wholes.is_empty()) {
                let refs: Vec<&MaskNode<Presence>> = b_spec_diff.iter().collect();
                let extra = intersect_nodes(&a_wholes, inherited_a, &refs);
                out.add_assign(&extra);
            }
            out
        };

        if !piece_node.is_empty() {
            if let Some(i) = single_idx {
                res_slot.add_index_node(i, &piece_node);
            } else {
                res_slot.add_range_node(piece, &piece_node);
            }
        }

        // A-nodes strictly inside or partially overlapping `piece`.
        for aslot in a_slots {
            if single_idx.is_none() {
                match piece.end {
                    Some(end) => {
                        for (&idx, anode) in aslot.indices.range(piece.start..end) {
                            let child = intersect_nodes(&[anode], &zero, &b_union);
                            res_slot.add_index_node(idx, &child);
                        }
                    }
                    None => {
                        for (&idx, anode) in aslot.indices.range(piece.start..) {
                            let child = intersect_nodes(&[anode], &zero, &b_union);
                            res_slot.add_index_node(idx, &child);
                        }
                    }
                }
            }
            for &(ra, ref anode) in &aslot.index_ranges {
                if !ra.covers(piece)
                    && let Some(sub_r) = ra.intersect(piece)
                {
                    let child = intersect_nodes(&[anode], &zero, &b_union);
                    res_slot.add_range_node(sub_r, &child);
                }
            }
        }
    }

    // Parts of `a_indices` and `a_index_ranges` outside `b_pieces` still intersect `b_wholes`.
    if !b_wholes.is_empty() {
        for aslot in a_slots {
            for (&idx, anode) in &aslot.indices {
                if !b_pieces.iter().any(|p| p.contains(idx)) {
                    let child = intersect_nodes(&[anode], &zero, &b_wholes);
                    res_slot.add_index_node(idx, &child);
                }
            }
            for &(ra, ref anode) in &aslot.index_ranges {
                for rem in subtract_intervals(ra, &b_pieces) {
                    let child = intersect_nodes(&[anode], &zero, &b_wholes);
                    res_slot.add_range_node(rem, &child);
                }
            }
        }
    }

    res_slot
}

/// Generic hierarchical region mask over protobuf [`FieldPath`]s with commutative-monoid
/// (or abelian-group) annotations `A`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MaskTree<A> {
    root: MaskNode<A>,
}

impl<A: MaskAnnotation> Default for MaskTree<A> {
    fn default() -> Self {
        Self::new()
    }
}

impl<A: MaskAnnotation> MaskTree<A> {
    /// Create an empty `MaskTree`.
    pub fn new() -> Self {
        Self {
            root: MaskNode::new(),
        }
    }

    /// Returns `true` when every node in the tree has a zero annotation.
    pub fn is_empty(&self) -> bool {
        self.root.is_empty()
    }

    /// Create a `MaskTree` containing a single `(path, ann)` entry.
    pub fn singleton(path: &FieldPath, ann: A) -> Self {
        let mut tree = Self::new();
        tree.insert(path, ann);
        tree
    }

    /// Combine `ann` into the region identified by `path`.
    ///
    /// - Unsubscripted and `Wildcard` steps target the field's whole slot.
    /// - `Index(i)` targets concrete list index `i`.
    /// - `Key(k)` targets concrete map key `k`.
    /// - `Range(r)` targets the field's `index_ranges` slot (or falls back conservatively to
    ///   `whole` for length-dependent negative ranges; empty ranges are no-ops).
    pub fn insert(&mut self, path: &FieldPath, ann: A) {
        if ann.is_zero() || path_has_empty_range(path) {
            return;
        }
        self.root.insert(path.steps(), ann);
    }

    /// Combine `ann` into a half-open or open-ended list [`IndexRange`] on `field_number`
    /// under `parent` (e.g., `list[i..]` list-shift effect masks).
    pub fn insert_index_range(
        &mut self,
        parent: &FieldPath,
        field_number: u32,
        range: IndexRange,
        ann: A,
    ) {
        if ann.is_zero() || range.is_empty() || path_has_empty_range(parent) {
            return;
        }
        self.root
            .insert_index_range(parent.steps(), field_number, range, ann);
    }

    /// Pointwise monoid sum `self + other`.
    pub fn add(&self, other: &Self) -> Self {
        let mut out = self.clone();
        out.add_assign(other);
        out
    }

    /// In-place pointwise monoid sum `self += other`, pruning zero subtrees.
    pub fn add_assign(&mut self, other: &Self) {
        self.root.add_assign(&other.root);
    }

    /// Accumulate `combine` across all covering ancestors down to `path` (logical parent
    /// propagation without enumerating descendants).
    ///
    /// For `Index(i)`, accumulates `whole`, `indices[i]`, and any `index_ranges` containing
    /// `i`. For `Key(k)`, accumulates `whole` and `keys[k]`.
    pub fn effective_at(&self, path: &FieldPath) -> A {
        if path_has_empty_range(path) {
            return A::zero();
        }
        let mut acc = A::zero();
        self.root.effective_at(path.steps(), &mut acc);
        acc
    }

    /// Accumulate all annotations whose region intersects `path`: covering ancestors, exact
    /// matches, and all intersecting descendants (including whole-field replacement over
    /// `indices`/`index_ranges`/`keys` and wildcard/range continuations).
    pub fn collect_intersecting(&self, path: &FieldPath) -> A {
        if path_has_empty_range(path) {
            return A::zero();
        }
        let mut acc = A::zero();
        self.root.collect_intersecting(path.steps(), &mut acc);
        acc
    }

    /// Partition all annotations intersecting `path` into strict covering `ancestors`,
    /// `exact` matches, and strict `descendants` / narrower sub-regions.
    pub fn query_overlap(&self, path: &FieldPath) -> MaskOverlap<A> {
        if path_has_empty_range(path) {
            return MaskOverlap::zero();
        }
        let mut out = MaskOverlap::zero();
        self.root
            .query_overlap(path.steps(), OverlapRelation::Exact, &mut out);
        out
    }

    /// Returns `true` when every non-zero region in `self` is covered by `ceiling`
    /// (`self ⊆ ceiling`), accounting for whole-field coverage over subscripts and
    /// `IndexRange::covers` (including multi-range partitions).
    pub fn is_covered_by(&self, ceiling: &MaskTree<Presence>) -> bool {
        node_covered_by(&self.root, &[&ceiling.root])
    }

    /// Region intersection `self ∩ region`, retaining only sub-regions covered by `region`
    /// and propagating ancestor annotations down where `region` narrows them.
    pub fn intersect_presence(&self, region: &MaskTree<Presence>) -> Self {
        let zero = A::zero();
        let root = intersect_nodes(&[&self.root], &zero, &[&region.root]);
        Self { root }
    }
}

impl MaskTree<Presence> {
    /// Build a [`MaskTree<Presence>`] from the `select` side of a [`crate::Mask`].
    ///
    /// Matches [`crate::Mask`] semantics: an empty `mask.select` selects the entire root
    /// message (`FieldPath::new(vec![])`).
    pub fn from_mask_select(mask: &crate::Mask) -> Self {
        let mut tree = Self::new();
        if mask.select.is_empty() {
            tree.insert(&FieldPath::new(Vec::new()), Presence::PRESENT);
        } else {
            for path in &mask.select {
                tree.insert(path, Presence::PRESENT);
            }
        }
        tree
    }
}

impl<A: MaskGroup> MaskTree<A> {
    /// Retract `ann` from `path`, pruning any nodes whose annotation becomes zero.
    pub fn retract(&mut self, path: &FieldPath, ann: &A) {
        self.insert(path, ann.negate());
    }

    /// Retract `ann` from an [`IndexRange`] on `field_number` under `parent`, pruning
    /// empty nodes.
    pub fn retract_index_range(
        &mut self,
        parent: &FieldPath,
        field_number: u32,
        range: IndexRange,
        ann: &A,
    ) {
        self.insert_index_range(parent, field_number, range, ann.negate());
    }

    /// Pointwise additive inverse `-self`.
    pub fn negate(&self) -> Self {
        Self {
            root: self.root.negate(),
        }
    }

    /// Pointwise abelian group difference `self - other`, pruning zero subtrees.
    pub fn subtract(&self, other: &Self) -> Self {
        let mut out = self.clone();
        out.subtract_assign(other);
        out
    }

    /// In-place abelian group difference `self -= other`, pruning zero subtrees.
    pub fn subtract_assign(&mut self, other: &Self) {
        self.root.sub_assign(&other.root);
    }

    /// Alias for [`Self::subtract`].
    pub fn sub(&self, other: &Self) -> Self {
        self.subtract(other)
    }

    /// Alias for [`Self::subtract_assign`].
    pub fn sub_assign(&mut self, other: &Self) {
        self.subtract_assign(other);
    }

    /// Exact region restriction `self ∩ region` via top-down Möbius inversion over the
    /// product poset `(field_path × subscript)`.
    ///
    /// For every path `p`, the returned canonical `MaskTree<A>` satisfies:
    /// `out.effective_at(p) == if region.contains(p) { self.effective_at(p) } else { A::zero() }`.
    pub fn intersect(&self, region: &RegionMask) -> Self {
        let zero = A::zero();
        let root = mobius_restrict(&[&self.root], &[&region.tree.root], &[], &zero, 0, &zero);
        Self { root }
    }

    /// Exact region difference `self \ region` (`self ∩ region.complement()`).
    ///
    /// For every path `p`, the returned canonical `MaskTree<A>` satisfies:
    /// `out.effective_at(p) == if !region.contains(p) { self.effective_at(p) } else { A::zero() }`.
    pub fn difference(&self, region: &RegionMask) -> Self {
        self.intersect(&region.complement())
    }

    /// Returns `true` when the effective support of `self` is contained in `region`
    /// (`self.difference(region).is_empty()`).
    pub fn is_subset(&self, region: &RegionMask) -> bool {
        self.difference(region).is_empty()
    }

    /// Returns `true` when `self` has zero effective value everywhere in `region`
    /// (`self.intersect(region).is_empty()`).
    pub fn is_disjoint(&self, region: &RegionMask) -> bool {
        self.intersect(region).is_empty()
    }
}

// ── Canonical Boolean Region Algebra via Möbius Inversion (`RegionMask`) ────

/// Canonical boolean region over the protobuf [`FieldPath`] poset backed by signed
/// Möbius-inversion indicator weights (`MaskTree<i8>`).
///
/// For every path `p`, the effective indicator is the sum of weights along all covering
/// ancestors: `f(p) = Σ_{q ⪯ p} w(q) ∈ {0, 1}`. Because every boolean operation computes
/// the unique Möbius delta `w_out(p) = f_out(p) - Σ_{q ≺ p} w_out(q)` in a single top-down
/// pass over only the keys present in the inputs, [`RegionMask`] is closed under
/// [`union`](Self::union), [`intersect`](Self::intersect), [`difference`](Self::difference),
/// [`symmetric_difference`](Self::symmetric_difference), [`complement`](Self::complement),
/// and [`is_subset`](Self::is_subset) with **zero schema enumeration**, and structurally
/// equal regions always compare equal via `==`.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct RegionMask {
    tree: MaskTree<i8>,
}

impl RegionMask {
    /// The empty region (`∅`).
    pub fn empty() -> Self {
        Self {
            tree: MaskTree::new(),
        }
    }

    /// The universal region covering the entire root message (`⊤`).
    pub fn all() -> Self {
        Self {
            tree: MaskTree::singleton(&FieldPath::new(Vec::new()), 1),
        }
    }

    /// Returns `true` when this region is empty (`∅`).
    pub fn is_empty(&self) -> bool {
        self.tree.is_empty()
    }

    /// Construct a region covering `path` and all of its descendants.
    pub fn from_path(path: &FieldPath) -> Self {
        Self {
            tree: MaskTree::singleton(path, 1),
        }
    }

    /// Construct a region covering an [`IndexRange`] on `field_number` under `parent`.
    pub fn from_index_range(parent: &FieldPath, field_number: u32, range: IndexRange) -> Self {
        let mut tree = MaskTree::new();
        tree.insert_index_range(parent, field_number, range, 1);
        Self { tree }
    }

    /// Construct a canonical [`RegionMask`] from a [`crate::Mask`] (`select \ drop`).
    ///
    /// Matches [`crate::Mask`] semantics: an empty `select` selects the entire root message,
    /// and every path in `drop` is subtracted from the selected region.
    pub fn from_mask(mask: &crate::Mask) -> Self {
        let mut selected = if mask.select.is_empty() {
            Self::all()
        } else {
            let mut acc = Self::empty();
            for p in &mask.select {
                acc = acc.union(&Self::from_path(p));
            }
            acc
        };
        for p in &mask.drop {
            selected = selected.difference(&Self::from_path(p));
        }
        selected
    }

    /// Borrow the underlying canonical Möbius-weight [`MaskTree<i8>`].
    pub fn as_mask_tree(&self) -> &MaskTree<i8> {
        &self.tree
    }

    /// Returns `true` when `path` is included in this region (`f(path) == 1`).
    pub fn contains(&self, path: &FieldPath) -> bool {
        self.tree.effective_at(path) != 0
    }

    /// Boolean union `self ∪ other`.
    pub fn union(&self, other: &Self) -> Self {
        self.pointwise(other, |a, b| a | b)
    }

    /// Boolean intersection `self ∩ other`.
    pub fn intersect(&self, other: &Self) -> Self {
        self.pointwise(other, |a, b| a & b)
    }

    /// Geometric region difference `self \ other` (everything in `self` not in `other`).
    pub fn difference(&self, other: &Self) -> Self {
        self.pointwise(other, |a, b| a & !b)
    }

    /// Symmetric difference `self △ other`.
    pub fn symmetric_difference(&self, other: &Self) -> Self {
        self.pointwise(other, |a, b| a ^ b)
    }

    /// Complement `⊤ \ self` relative to the root message.
    pub fn complement(&self) -> Self {
        Self::all().difference(self)
    }

    /// Returns `true` when `self ⊆ other` (`(self \ other).is_empty()`).
    pub fn is_subset(&self, other: &Self) -> bool {
        self.difference(other).is_empty()
    }

    /// Returns `true` when `self ∩ other == ∅`.
    pub fn is_disjoint(&self, other: &Self) -> bool {
        self.intersect(other).is_empty()
    }

    fn pointwise(&self, other: &Self, op: impl Fn(bool, bool) -> bool + Copy) -> Self {
        let root = mobius_pointwise(&[&self.tree.root], &[&other.tree.root], &[], 0, 0, 0, op);
        Self {
            tree: MaskTree { root },
        }
    }
}

fn sum_local_i8(nodes: &[&MaskNode<i8>]) -> i8 {
    nodes.iter().fold(0i8, |acc, n| acc.wrapping_add(n.local))
}

fn sum_local<A: MaskAnnotation>(nodes: &[&MaskNode<A>]) -> A {
    let mut acc = A::zero();
    for n in nodes {
        acc.combine_assign(&n.local);
    }
    acc
}

fn collect_field_numbers<A>(nodes: &[&MaskNode<A>], out: &mut BTreeSet<u32>) {
    for n in nodes {
        out.extend(n.fields.keys().copied());
    }
}

fn collect_whole<'a, A>(nodes: &[&'a MaskNode<A>], field_num: u32) -> Vec<&'a MaskNode<A>> {
    let mut out = Vec::new();
    for n in nodes {
        if let Some(slot) = n.fields.get(&field_num)
            && let Some(w) = &slot.whole
        {
            out.push(w.as_ref());
        }
    }
    out
}

fn collect_map_keys<A>(nodes: &[&MaskNode<A>], field_num: u32, out: &mut BTreeSet<MapKey>) {
    for n in nodes {
        if let Some(slot) = n.fields.get(&field_num) {
            for k in slot.keys.keys() {
                out.insert(k.clone());
            }
        }
    }
}

fn collect_key_nodes<'a, A>(
    nodes: &[&'a MaskNode<A>],
    field_num: u32,
    key: &MapKey,
) -> Vec<&'a MaskNode<A>> {
    let mut out = Vec::new();
    for n in nodes {
        if let Some(slot) = n.fields.get(&field_num) {
            if let Some(w) = &slot.whole {
                out.push(w.as_ref());
            }
            if let Some(knode) = slot.keys.get(key) {
                out.push(knode);
            }
        }
    }
    out
}

fn collect_index_breakpoints<A>(
    nodes: &[&MaskNode<A>],
    field_num: u32,
    finite_pts: &mut BTreeSet<usize>,
    has_unbounded: &mut bool,
) {
    for n in nodes {
        if let Some(slot) = n.fields.get(&field_num) {
            for &idx in slot.indices.keys() {
                finite_pts.insert(idx);
                if let Some(next) = idx.checked_add(1) {
                    finite_pts.insert(next);
                } else {
                    *has_unbounded = true;
                }
            }
            for (r, _) in &slot.index_ranges {
                if r.is_empty() {
                    continue;
                }
                finite_pts.insert(r.start);
                match r.end {
                    Some(e) => {
                        finite_pts.insert(e);
                    }
                    None => *has_unbounded = true,
                }
            }
        }
    }
}

fn collect_interval_nodes<'a, A>(
    nodes: &[&'a MaskNode<A>],
    field_num: u32,
    elem: IndexRange,
) -> Vec<&'a MaskNode<A>> {
    let mut out = Vec::new();
    for n in nodes {
        if let Some(slot) = n.fields.get(&field_num) {
            if let Some(w) = &slot.whole {
                out.push(w.as_ref());
            }
            if let Some(idx) = elem.as_single_index()
                && let Some(inode) = slot.indices.get(&idx)
            {
                out.push(inode);
            }
            for (r, rnode) in &slot.index_ranges {
                if r.covers(elem) {
                    out.push(rnode);
                }
            }
        }
    }
    out
}

/// Top-down Möbius inversion over the product poset `(field_path × subscript)`.
///
/// `out_ancestors` carries the already-emitted `whole`-slot output nodes along strict
/// subscript ancestors (e.g. `field[*]` when evaluating `field["alice"]` or `field[i]`),
/// so the emitted delta `w_out = fout - acc_out` cancels any inherited `whole` weight
/// automatically and keeps the resulting `MaskTree<i8>` exact and canonical.
fn mobius_pointwise(
    a_nodes: &[&MaskNode<i8>],
    b_nodes: &[&MaskNode<i8>],
    out_ancestors: &[&MaskNode<i8>],
    acc_a: i8,
    acc_b: i8,
    acc_out: i8,
    op: impl Fn(bool, bool) -> bool + Copy,
) -> MaskNode<i8> {
    let fa_sum = acc_a.wrapping_add(sum_local_i8(a_nodes));
    let fb_sum = acc_b.wrapping_add(sum_local_i8(b_nodes));
    let inherited_out = acc_out.wrapping_add(sum_local_i8(out_ancestors));
    let fout = op(fa_sum != 0, fb_sum != 0);
    let local = i8::from(fout).wrapping_sub(inherited_out);
    let next_out = inherited_out.wrapping_add(local); // == i8::from(fout)

    let mut all_fields = BTreeSet::new();
    collect_field_numbers(a_nodes, &mut all_fields);
    collect_field_numbers(b_nodes, &mut all_fields);
    collect_field_numbers(out_ancestors, &mut all_fields);

    let mut fields: BTreeMap<u32, FieldSlot<i8>> = BTreeMap::new();
    for field_num in all_fields {
        let a_whole = collect_whole(a_nodes, field_num);
        let b_whole = collect_whole(b_nodes, field_num);
        let anc_whole = collect_whole(out_ancestors, field_num);

        let whole_node =
            mobius_pointwise(&a_whole, &b_whole, &anc_whole, fa_sum, fb_sum, next_out, op);

        let mut slot = FieldSlot::default();
        if !whole_node.is_empty() {
            slot.whole = Some(Box::new(whole_node));
        }

        // Strict subscript ancestors for keys/indices/ranges under `field_num`:
        // any `out_ancestors` whole slot plus our own newly-emitted `slot.whole`.
        let mut sub_out_anc = anc_whole;
        if let Some(w) = &slot.whole {
            sub_out_anc.push(w.as_ref());
        }

        // Map keys.
        let mut keys = BTreeSet::new();
        collect_map_keys(a_nodes, field_num, &mut keys);
        collect_map_keys(b_nodes, field_num, &mut keys);
        collect_map_keys(out_ancestors, field_num, &mut keys);
        for key in keys {
            let ak = collect_key_nodes(a_nodes, field_num, &key);
            let bk = collect_key_nodes(b_nodes, field_num, &key);
            let mut ok = sub_out_anc.clone();
            for n in out_ancestors {
                if let Some(s) = n.fields.get(&field_num)
                    && let Some(kn) = s.keys.get(&key)
                {
                    ok.push(kn);
                }
            }
            let knode = mobius_pointwise(&ak, &bk, &ok, fa_sum, fb_sum, next_out, op);
            if !knode.is_empty() {
                slot.keys.insert(key, knode);
            }
        }

        // List indices & ranges: partition all finite endpoints into disjoint elementary intervals.
        let mut pts = BTreeSet::new();
        let mut has_unbounded = false;
        collect_index_breakpoints(a_nodes, field_num, &mut pts, &mut has_unbounded);
        collect_index_breakpoints(b_nodes, field_num, &mut pts, &mut has_unbounded);
        collect_index_breakpoints(out_ancestors, field_num, &mut pts, &mut has_unbounded);

        if !pts.is_empty() {
            let pt_vec: Vec<usize> = pts.into_iter().collect();
            let mut elementary: Vec<IndexRange> = Vec::with_capacity(pt_vec.len());
            for pair in pt_vec.windows(2) {
                if pair[0] < pair[1] {
                    elementary.push(IndexRange::new(pair[0], Some(pair[1])));
                }
            }
            if has_unbounded && let Some(&last) = pt_vec.last() {
                elementary.push(IndexRange::from(last));
            }

            let mut coalesced: Vec<(IndexRange, MaskNode<i8>)> = Vec::new();
            for elem in elementary {
                let ai = collect_interval_nodes(a_nodes, field_num, elem);
                let bi = collect_interval_nodes(b_nodes, field_num, elem);
                let mut oi = sub_out_anc.clone();
                for n in out_ancestors {
                    if let Some(s) = n.fields.get(&field_num) {
                        if let Some(idx) = elem.as_single_index()
                            && let Some(inode) = s.indices.get(&idx)
                        {
                            oi.push(inode);
                        }
                        for (r, rnode) in &s.index_ranges {
                            if r.covers(elem) {
                                oi.push(rnode);
                            }
                        }
                    }
                }
                let rnode = mobius_pointwise(&ai, &bi, &oi, fa_sum, fb_sum, next_out, op);
                if rnode.is_empty() {
                    continue;
                }
                if let Some((prev_r, prev_n)) = coalesced.last_mut()
                    && prev_r.end == Some(elem.start)
                    && *prev_n == rnode
                {
                    prev_r.end = elem.end;
                } else {
                    coalesced.push((elem, rnode));
                }
            }
            for (r, node) in coalesced {
                if let Some(idx) = r.as_single_index() {
                    slot.indices.insert(idx, node);
                } else {
                    slot.index_ranges.push((r, node));
                }
            }
        }

        if !slot.is_empty() {
            fields.insert(field_num, slot);
        }
    }

    MaskNode { local, fields }
}

/// Top-down Möbius inversion restricting a [`MaskTree<A>`] (`A: MaskGroup`) to a
/// [`RegionMask`] over the product poset `(field_path × subscript)`.
///
/// Computes the unique canonical delta `w_out(p) = target(p) - Σ_{q ≺ p} w_out(q)` where
/// `target(p) = if region(p) != 0 { value(p) } else { A::zero() }`.
fn mobius_restrict<A: MaskGroup>(
    a_nodes: &[&MaskNode<A>],
    r_nodes: &[&MaskNode<i8>],
    out_ancestors: &[&MaskNode<A>],
    acc_a: &A,
    acc_r: i8,
    acc_out: &A,
) -> MaskNode<A> {
    let fa_sum = acc_a.combine(&sum_local(a_nodes));
    let fr_sum = acc_r.wrapping_add(sum_local_i8(r_nodes));
    let inherited_out = acc_out.combine(&sum_local(out_ancestors));
    let target = if fr_sum != 0 {
        fa_sum.clone()
    } else {
        A::zero()
    };
    let mut local = target.clone();
    local.sub_assign(&inherited_out);
    let next_out = target;

    let mut all_fields = BTreeSet::new();
    collect_field_numbers(a_nodes, &mut all_fields);
    collect_field_numbers(r_nodes, &mut all_fields);
    collect_field_numbers(out_ancestors, &mut all_fields);

    let mut fields: BTreeMap<u32, FieldSlot<A>> = BTreeMap::new();
    for field_num in all_fields {
        let a_whole = collect_whole(a_nodes, field_num);
        let r_whole = collect_whole(r_nodes, field_num);
        let anc_whole = collect_whole(out_ancestors, field_num);

        let whole_node =
            mobius_restrict(&a_whole, &r_whole, &anc_whole, &fa_sum, fr_sum, &next_out);

        let mut slot = FieldSlot::default();
        if !whole_node.is_empty() {
            slot.whole = Some(Box::new(whole_node));
        }

        let mut sub_out_anc = anc_whole;
        if let Some(w) = &slot.whole {
            sub_out_anc.push(w.as_ref());
        }

        // Map keys.
        let mut keys = BTreeSet::new();
        collect_map_keys(a_nodes, field_num, &mut keys);
        collect_map_keys(r_nodes, field_num, &mut keys);
        collect_map_keys(out_ancestors, field_num, &mut keys);
        for key in keys {
            let ak = collect_key_nodes(a_nodes, field_num, &key);
            let rk = collect_key_nodes(r_nodes, field_num, &key);
            let mut ok = sub_out_anc.clone();
            for n in out_ancestors {
                if let Some(s) = n.fields.get(&field_num)
                    && let Some(kn) = s.keys.get(&key)
                {
                    ok.push(kn);
                }
            }
            let knode = mobius_restrict(&ak, &rk, &ok, &fa_sum, fr_sum, &next_out);
            if !knode.is_empty() {
                slot.keys.insert(key, knode);
            }
        }

        // List indices & ranges: partition all finite endpoints into disjoint elementary intervals.
        let mut pts = BTreeSet::new();
        let mut has_unbounded = false;
        collect_index_breakpoints(a_nodes, field_num, &mut pts, &mut has_unbounded);
        collect_index_breakpoints(r_nodes, field_num, &mut pts, &mut has_unbounded);
        collect_index_breakpoints(out_ancestors, field_num, &mut pts, &mut has_unbounded);

        if !pts.is_empty() {
            let pt_vec: Vec<usize> = pts.into_iter().collect();
            let mut elementary: Vec<IndexRange> = Vec::with_capacity(pt_vec.len());
            for pair in pt_vec.windows(2) {
                if pair[0] < pair[1] {
                    elementary.push(IndexRange::new(pair[0], Some(pair[1])));
                }
            }
            if has_unbounded && let Some(&last) = pt_vec.last() {
                elementary.push(IndexRange::from(last));
            }

            let mut coalesced: Vec<(IndexRange, MaskNode<A>)> = Vec::new();
            for elem in elementary {
                let ai = collect_interval_nodes(a_nodes, field_num, elem);
                let ri = collect_interval_nodes(r_nodes, field_num, elem);
                let mut oi = sub_out_anc.clone();
                for n in out_ancestors {
                    if let Some(s) = n.fields.get(&field_num) {
                        if let Some(idx) = elem.as_single_index()
                            && let Some(inode) = s.indices.get(&idx)
                        {
                            oi.push(inode);
                        }
                        for (r, rnode) in &s.index_ranges {
                            if r.covers(elem) {
                                oi.push(rnode);
                            }
                        }
                    }
                }
                let rnode = mobius_restrict(&ai, &ri, &oi, &fa_sum, fr_sum, &next_out);
                if rnode.is_empty() {
                    continue;
                }
                if let Some((prev_r, prev_n)) = coalesced.last_mut()
                    && prev_r.end == Some(elem.start)
                    && *prev_n == rnode
                {
                    prev_r.end = elem.end;
                } else {
                    coalesced.push((elem, rnode));
                }
            }
            for (r, node) in coalesced {
                if let Some(idx) = r.as_single_index() {
                    slot.indices.insert(idx, node);
                } else {
                    slot.index_ranges.push((r, node));
                }
            }
        }

        if !slot.is_empty() {
            fields.insert(field_num, slot);
        }
    }

    MaskNode { local, fields }
}
