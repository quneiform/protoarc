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

use protoarc_rule::{ByteRange, FieldPath, MapKey, PathStep, Subscript};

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

/// Join-semilattice annotation (`MaskAnnotation` + idempotence: `a.join(a) == a`).
///
/// Induces the canonical partial order `a <= b` iff `a.join(b) == b`.
pub trait JoinSemilattice: MaskAnnotation {
    /// Least upper bound (`a ∨ b`). Defaults to [`MaskAnnotation::combine`].
    fn join(&self, other: &Self) -> Self {
        self.combine(other)
    }

    /// Partial-order check (`self <= other` iff `self.join(other) == *other`).
    fn leq(&self, other: &Self) -> bool {
        self.join(other) == *other
    }
}

/// Bounded lattice annotation supporting both least upper bound (`join`) and greatest lower
/// bound (`meet`), satisfying absorption (`a ∨ (a ∧ b) == a` and `a ∧ (a ∨ b) == a`).
pub trait Lattice: JoinSemilattice {
    /// Greatest lower bound (`a ∧ b`).
    fn meet(&self, other: &Self) -> Self;
}

impl JoinSemilattice for Presence {}

impl Lattice for Presence {
    fn meet(&self, other: &Self) -> Self {
        Self(self.0 && other.0)
    }
}

impl<T: Ord + Clone> JoinSemilattice for BTreeSet<T> {}

impl<T: Ord + Clone> Lattice for BTreeSet<T> {
    fn meet(&self, other: &Self) -> Self {
        self.intersection(other).cloned().collect()
    }
}

/// Tier 1 `MIN_U64` lattice (`None` = `+∞` bottom/identity; `join = min`; `meet = max`).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MinU64(pub Option<u64>);

impl MaskAnnotation for MinU64 {
    fn zero() -> Self {
        Self(None)
    }

    fn is_zero(&self) -> bool {
        self.0.is_none()
    }

    fn combine(&self, other: &Self) -> Self {
        match (self.0, other.0) {
            (None, b) => Self(b),
            (a, None) => Self(a),
            (Some(a), Some(b)) => Self(Some(a.min(b))),
        }
    }
}

impl JoinSemilattice for MinU64 {}

impl Lattice for MinU64 {
    fn meet(&self, other: &Self) -> Self {
        match (self.0, other.0) {
            (Some(a), Some(b)) => Self(Some(a.max(b))),
            _ => Self(None),
        }
    }
}

/// Tier 1 `MAX_U64` lattice (`0` = bottom/identity; `join = max`; `meet = min`).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MaxU64(pub u64);

impl MaskAnnotation for MaxU64 {
    fn zero() -> Self {
        Self(0)
    }

    fn is_zero(&self) -> bool {
        self.0 == 0
    }

    fn combine(&self, other: &Self) -> Self {
        Self(self.0.max(other.0))
    }
}

impl JoinSemilattice for MaxU64 {}

impl Lattice for MaxU64 {
    fn meet(&self, other: &Self) -> Self {
        Self(self.0.min(other.0))
    }
}

/// Tier 1 `BITSET_OR` lattice over canonically trailing-zero-trimmed byte vectors.
#[derive(Debug, Default, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BitsetOr(Vec<u8>);

impl BitsetOr {
    /// Create a canonically trimmed bitset from raw bytes.
    pub fn from_bytes(mut bytes: Vec<u8>) -> Self {
        while bytes.last() == Some(&0) {
            bytes.pop();
        }
        Self(bytes)
    }

    /// Borrow the canonical byte representation.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl MaskAnnotation for BitsetOr {
    fn zero() -> Self {
        Self(Vec::new())
    }

    fn is_zero(&self) -> bool {
        self.0.is_empty()
    }

    fn combine(&self, other: &Self) -> Self {
        let len = self.0.len().max(other.0.len());
        let mut out = vec![0u8; len];
        for (i, &b) in self.0.iter().enumerate() {
            out[i] |= b;
        }
        for (i, &b) in other.0.iter().enumerate() {
            out[i] |= b;
        }
        Self::from_bytes(out)
    }
}

impl JoinSemilattice for BitsetOr {}

impl Lattice for BitsetOr {
    fn meet(&self, other: &Self) -> Self {
        let len = self.0.len().min(other.0.len());
        let mut out = Vec::with_capacity(len);
        for i in 0..len {
            out.push(self.0[i] & other.0[i]);
        }
        Self::from_bytes(out)
    }
}

/// Tier 1 `SATURATING_ADD_U64` commutative monoid with a compile-time saturation cap.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CappedAddU64<const CAP: u64>(pub u64);

impl<const CAP: u64> CappedAddU64<CAP> {
    pub const fn new(v: u64) -> Self {
        Self(if v > CAP { CAP } else { v })
    }
}

impl<const CAP: u64> MaskAnnotation for CappedAddU64<CAP> {
    fn zero() -> Self {
        Self(0)
    }

    fn is_zero(&self) -> bool {
        self.0 == 0
    }

    fn combine(&self, other: &Self) -> Self {
        Self(self.0.saturating_add(other.0).min(CAP))
    }
}

/// Tier 1 `ADD_I64_VEC` abelian group (element-wise signed integer vector addition, e.g. RDP
/// privacy moments), canonically trimmed of trailing zeros.
#[derive(Debug, Default, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AddI64Vec(Vec<i64>);

impl AddI64Vec {
    /// Construct a canonically trimmed signed integer vector.
    pub fn new(mut values: Vec<i64>) -> Self {
        while values.last() == Some(&0) {
            values.pop();
        }
        Self(values)
    }

    /// Borrow the canonical slice (no trailing zeros).
    pub fn as_slice(&self) -> &[i64] {
        &self.0
    }
}

impl MaskAnnotation for AddI64Vec {
    fn zero() -> Self {
        Self(Vec::new())
    }

    fn is_zero(&self) -> bool {
        self.0.is_empty()
    }

    fn combine(&self, other: &Self) -> Self {
        let len = self.0.len().max(other.0.len());
        let mut out = vec![0i64; len];
        for (i, &v) in self.0.iter().enumerate() {
            out[i] = out[i].wrapping_add(v);
        }
        for (i, &v) in other.0.iter().enumerate() {
            out[i] = out[i].wrapping_add(v);
        }
        Self::new(out)
    }
}

impl MaskGroup for AddI64Vec {
    fn negate(&self) -> Self {
        Self::new(self.0.iter().map(|&v| v.wrapping_neg()).collect())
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

impl MaskAnnotation for i32 {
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

impl MaskGroup for i32 {
    fn negate(&self) -> Self {
        self.wrapping_neg()
    }

    fn sub_assign(&mut self, other: &Self) {
        *self = self.wrapping_sub(*other);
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
    /// Sorted, disjoint, non-zero byte-range annotations when this node addresses a `bytes` or
    /// `string` value.
    byte_ranges: Vec<(ByteRange, A)>,
}

fn add_byte_range_entry<A: MaskAnnotation>(
    entries: &mut Vec<(ByteRange, A)>,
    range: ByteRange,
    ann: &A,
) {
    if range.is_empty() || ann.is_zero() {
        return;
    }
    let mut pts = BTreeSet::new();
    let mut has_unbounded = false;
    pts.insert(range.start);
    match range.end {
        Some(e) => {
            pts.insert(e);
        }
        None => has_unbounded = true,
    }
    for (r, _) in entries.iter() {
        if r.is_empty() {
            continue;
        }
        pts.insert(r.start);
        match r.end {
            Some(e) => {
                pts.insert(e);
            }
            None => has_unbounded = true,
        }
    }
    let elementary = elementary_byte_ranges(pts, has_unbounded);
    let mut out: Vec<(ByteRange, A)> = Vec::new();
    for elem in elementary {
        let mut acc = A::zero();
        for (r, a) in entries.iter() {
            if r.covers(elem) {
                acc.combine_assign(a);
            }
        }
        if range.covers(elem) {
            acc.combine_assign(ann);
        }
        if acc.is_zero() {
            continue;
        }
        if let Some((prev_r, prev_a)) = out.last_mut()
            && prev_r.end == Some(elem.start)
            && *prev_a == acc
        {
            prev_r.end = elem.end;
        } else {
            out.push((elem, acc));
        }
    }
    *entries = out;
}

fn collect_byte_breakpoints<A>(
    nodes: &[&MaskNode<A>],
    pts: &mut BTreeSet<u64>,
    has_unbounded: &mut bool,
) {
    for n in nodes {
        for (r, _) in &n.byte_ranges {
            if r.is_empty() {
                continue;
            }
            pts.insert(r.start);
            match r.end {
                Some(e) => {
                    pts.insert(e);
                }
                None => *has_unbounded = true,
            }
        }
    }
}

fn elementary_byte_ranges(pts: BTreeSet<u64>, has_unbounded: bool) -> Vec<ByteRange> {
    if pts.is_empty() {
        return Vec::new();
    }
    let pt_vec: Vec<u64> = pts.into_iter().collect();
    let mut out = Vec::with_capacity(pt_vec.len());
    for pair in pt_vec.windows(2) {
        if pair[0] < pair[1] {
            out.push(ByteRange::bounded(pair[0], pair[1]));
        }
    }
    if has_unbounded && let Some(&last) = pt_vec.last() {
        out.push(ByteRange::from(last));
    }
    out
}

fn sum_byte_range<A: MaskAnnotation>(nodes: &[&MaskNode<A>], elem: ByteRange) -> A {
    let mut acc = A::zero();
    for n in nodes {
        for (r, a) in &n.byte_ranges {
            if r.covers(elem) {
                acc.combine_assign(a);
            }
        }
    }
    acc
}

fn sum_byte_range_i32(nodes: &[&MaskNode<i32>], elem: ByteRange) -> i32 {
    let mut acc = 0i32;
    for n in nodes {
        for (r, a) in &n.byte_ranges {
            if r.covers(elem) {
                acc = acc.wrapping_add(*a);
            }
        }
    }
    acc
}

fn push_coalesced_byte_range<A: MaskAnnotation>(
    out: &mut Vec<(ByteRange, A)>,
    elem: ByteRange,
    val: A,
) {
    if elem.is_empty() || val.is_zero() {
        return;
    }
    if let Some((prev_r, prev_a)) = out.last_mut()
        && prev_r.end == Some(elem.start)
        && *prev_a == val
    {
        prev_r.end = elem.end;
    } else {
        out.push((elem, val));
    }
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
            byte_ranges: Vec::new(),
        }
    }

    fn with_local(local: A) -> Self {
        Self {
            local,
            fields: BTreeMap::new(),
            byte_ranges: Vec::new(),
        }
    }

    fn is_empty(&self) -> bool {
        self.local.is_zero() && self.fields.is_empty() && self.byte_ranges.is_empty()
    }

    fn insert(&mut self, steps: &[PathStep], ann: A) {
        if ann.is_zero() {
            return;
        }
        let Some((first, rest)) = steps.split_first() else {
            self.local.combine_assign(&ann);
            return;
        };
        if let Some(br) = first.byte_range {
            if br.is_empty() {
                return;
            }
            if rest.is_empty() {
                let slot = self.fields.entry(first.field_number).or_default();
                let apply_br = |node: &mut MaskNode<A>| {
                    add_byte_range_entry(&mut node.byte_ranges, br, &ann);
                };
                match &first.subscript {
                    None | Some(Subscript::Wildcard) => {
                        let w = slot.whole.get_or_insert_with(|| Box::new(MaskNode::new()));
                        apply_br(w);
                        if w.is_empty() {
                            slot.whole = None;
                        }
                    }
                    Some(Subscript::Index(i)) => {
                        let child = slot.indices.entry(*i).or_insert_with(MaskNode::new);
                        apply_br(child);
                        if child.is_empty() {
                            slot.indices.remove(i);
                        }
                    }
                    Some(Subscript::Key(k)) => {
                        let child = slot.keys.entry(k.clone()).or_insert_with(MaskNode::new);
                        apply_br(child);
                        if child.is_empty() {
                            slot.keys.remove(k);
                        }
                    }
                    Some(Subscript::Range(r)) => match IndexRange::from_subscript_range(*r) {
                        Some(ir) => {
                            let mut leaf = MaskNode::new();
                            apply_br(&mut leaf);
                            slot.add_range_node(ir, &leaf);
                        }
                        None => {
                            let w = slot.whole.get_or_insert_with(|| Box::new(MaskNode::new()));
                            apply_br(w);
                            if w.is_empty() {
                                slot.whole = None;
                            }
                        }
                    },
                }
                if slot.is_empty() {
                    self.fields.remove(&first.field_number);
                }
                return;
            }
        }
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
        for (r, a) in &other.byte_ranges {
            add_byte_range_entry(&mut self.byte_ranges, *r, a);
        }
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
        for (_, a) in &self.byte_ranges {
            acc.combine_assign(a);
        }
        for slot in self.fields.values() {
            slot.collect_all(acc);
        }
    }

    fn effective_at_byte_range(&self, br: ByteRange, acc: &mut A) {
        acc.combine_assign(&self.local);
        if br.is_empty() {
            return;
        }
        for (r, a) in &self.byte_ranges {
            if r.covers(br) {
                acc.combine_assign(a);
            }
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
        let descend = |node: &MaskNode<A>, acc: &mut A| {
            if let Some(br) = first.byte_range
                && rest.is_empty()
            {
                node.effective_at_byte_range(br, acc);
            } else {
                node.effective_at(rest, acc);
            }
        };
        match &first.subscript {
            None | Some(Subscript::Wildcard) => {
                if let Some(w) = &slot.whole {
                    descend(w, acc);
                }
            }
            Some(Subscript::Index(i)) => {
                if let Some(w) = &slot.whole {
                    descend(w, acc);
                }
                if let Some(child) = slot.indices.get(i) {
                    descend(child, acc);
                }
                for (r, child) in &slot.index_ranges {
                    if r.contains(*i) {
                        descend(child, acc);
                    }
                }
            }
            Some(Subscript::Key(k)) => {
                if let Some(w) = &slot.whole {
                    descend(w, acc);
                }
                if let Some(child) = slot.keys.get(k) {
                    descend(child, acc);
                }
            }
            Some(Subscript::Range(r)) => {
                if let Some(w) = &slot.whole {
                    descend(w, acc);
                }
                if let Some(ir) = IndexRange::from_subscript_range(*r) {
                    for (cr, child) in &slot.index_ranges {
                        if cr.covers(ir) {
                            descend(child, acc);
                        }
                    }
                    if let Some(idx) = ir.as_single_index()
                        && let Some(child) = slot.indices.get(&idx)
                    {
                        descend(child, acc);
                    }
                }
            }
        }
    }

    fn collect_intersecting_byte_range(&self, br: ByteRange, acc: &mut A) {
        acc.combine_assign(&self.local);
        if br.is_empty() {
            return;
        }
        for (r, a) in &self.byte_ranges {
            if r.overlaps(br) {
                acc.combine_assign(a);
            }
        }
    }

    fn collect_intersecting(&self, steps: &[PathStep], acc: &mut A) {
        acc.combine_assign(&self.local);
        let Some((first, rest)) = steps.split_first() else {
            for (_, a) in &self.byte_ranges {
                acc.combine_assign(a);
            }
            for slot in self.fields.values() {
                slot.collect_all(acc);
            }
            return;
        };
        let Some(slot) = self.fields.get(&first.field_number) else {
            return;
        };
        let descend = |node: &MaskNode<A>, acc: &mut A| {
            if let Some(br) = first.byte_range
                && rest.is_empty()
            {
                node.collect_intersecting_byte_range(br, acc);
            } else {
                node.collect_intersecting(rest, acc);
            }
        };
        match &first.subscript {
            None | Some(Subscript::Wildcard) => {
                if let Some(w) = &slot.whole {
                    descend(w, acc);
                }
                for child in slot.indices.values() {
                    descend(child, acc);
                }
                for (_, child) in &slot.index_ranges {
                    descend(child, acc);
                }
                for child in slot.keys.values() {
                    descend(child, acc);
                }
            }
            Some(Subscript::Index(i)) => {
                if let Some(w) = &slot.whole {
                    descend(w, acc);
                }
                if let Some(child) = slot.indices.get(i) {
                    descend(child, acc);
                }
                for (r, child) in &slot.index_ranges {
                    if r.contains(*i) {
                        descend(child, acc);
                    }
                }
            }
            Some(Subscript::Key(k)) => {
                if let Some(w) = &slot.whole {
                    descend(w, acc);
                }
                if let Some(child) = slot.keys.get(k) {
                    descend(child, acc);
                }
            }
            Some(Subscript::Range(r)) => match IndexRange::from_subscript_range(*r) {
                Some(ir) => {
                    if let Some(w) = &slot.whole {
                        descend(w, acc);
                    }
                    match ir.end {
                        Some(end) => {
                            for (_, child) in slot.indices.range(ir.start..end) {
                                descend(child, acc);
                            }
                        }
                        None => {
                            for (_, child) in slot.indices.range(ir.start..) {
                                descend(child, acc);
                            }
                        }
                    }
                    for (cr, child) in &slot.index_ranges {
                        if cr.overlaps(ir) {
                            descend(child, acc);
                        }
                    }
                }
                None => {
                    if let Some(w) = &slot.whole {
                        descend(w, acc);
                    }
                    for child in slot.indices.values() {
                        descend(child, acc);
                    }
                    for (_, child) in &slot.index_ranges {
                        descend(child, acc);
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
        let byte_ranges = self
            .byte_ranges
            .iter()
            .filter_map(|(r, a)| {
                let neg = a.negate();
                (!neg.is_zero()).then_some((*r, neg))
            })
            .collect();
        Self {
            local,
            fields,
            byte_ranges,
        }
    }

    fn sub_assign(&mut self, other: &Self) {
        self.local.sub_assign(&other.local);
        for (r, a) in &other.byte_ranges {
            add_byte_range_entry(&mut self.byte_ranges, *r, &a.negate());
        }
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
        step.byte_range.is_some_and(|br| br.is_empty())
            || matches!(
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

fn coalesce_index_runs(ranges: impl IntoIterator<Item = IndexRange>) -> Vec<IndexRange> {
    let mut runs: Vec<_> = ranges.into_iter().filter(|r| !r.is_empty()).collect();
    runs.sort_unstable_by_key(|r| r.start);
    runs.dedup_by(|next, prev| {
        let Some(end) = prev.end else { return true };
        if next.start > end {
            return false;
        }
        prev.end = next.end.map(|e| end.max(e));
        true
    });
    runs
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
/// Möbius-inversion indicator weights (`MaskTree<i32>`), with a `u128` bitmask fast path for
/// shallow whole-field masks covering field numbers `1..=128`.
///
/// For every path `p`, the effective indicator is the sum of weights along all covering
/// ancestors: `f(p) = Σ_{q ⪯ p} w(q) ∈ {0, 1}`. Because every boolean operation computes
/// the unique Möbius delta `w_out(p) = f_out(p) - Σ_{q ≺ p} w_out(q)` in a single top-down
/// pass over only the keys present in the inputs, [`RegionMask`] is closed under
/// [`union`](Self::union), [`intersect`](Self::intersect), [`difference`](Self::difference),
/// [`symmetric_difference`](Self::symmetric_difference), [`complement`](Self::complement),
/// and [`is_subset`](Self::is_subset) with **zero schema enumeration**, and structurally
/// equal regions always compare equal via `==`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegionMask {
    tree: MaskTree<i32>,
    /// Derived fast-path bitmask: `Some(bits)` iff `tree` is purely top-level whole fields in
    /// `1..=128` with weight `1` (no root weight, no subscripts, no child fields).
    dense_bits: Option<u128>,
}

impl Default for RegionMask {
    fn default() -> Self {
        Self::empty()
    }
}

fn compute_dense_bits(root: &MaskNode<i32>) -> Option<u128> {
    if root.local != 0 || !root.byte_ranges.is_empty() {
        return None;
    }
    let mut bits = 0u128;
    for (&field_num, slot) in &root.fields {
        if !(1..=128).contains(&field_num) {
            return None;
        }
        if !slot.indices.is_empty() || !slot.index_ranges.is_empty() || !slot.keys.is_empty() {
            return None;
        }
        let w = slot.whole.as_deref()?;
        if w.local != 1 || !w.fields.is_empty() || !w.byte_ranges.is_empty() {
            return None;
        }
        bits |= 1u128 << (field_num - 1);
    }
    Some(bits)
}

fn region_from_dense_bits(bits: u128) -> RegionMask {
    let mut fields = BTreeMap::new();
    let mut rem = bits;
    while rem != 0 {
        let tz = rem.trailing_zeros();
        let field_num = tz + 1;
        fields.insert(
            field_num,
            FieldSlot {
                whole: Some(Box::new(MaskNode::with_local(1))),
                indices: BTreeMap::new(),
                index_ranges: Vec::new(),
                keys: BTreeMap::new(),
            },
        );
        rem &= rem - 1;
    }
    RegionMask {
        tree: MaskTree {
            root: MaskNode {
                local: 0,
                fields,
                byte_ranges: Vec::new(),
            },
        },
        dense_bits: Some(bits),
    }
}

impl RegionMask {
    fn from_root(root: MaskNode<i32>) -> Self {
        let dense_bits = compute_dense_bits(&root);
        Self {
            tree: MaskTree { root },
            dense_bits,
        }
    }

    /// The empty region (`∅`).
    pub fn empty() -> Self {
        Self {
            tree: MaskTree::new(),
            dense_bits: Some(0),
        }
    }

    /// The universal region covering the entire root message (`⊤`).
    pub fn all() -> Self {
        Self {
            tree: MaskTree::singleton(&FieldPath::new(Vec::new()), 1),
            dense_bits: None,
        }
    }

    /// Returns `true` when this region is empty (`∅`).
    pub fn is_empty(&self) -> bool {
        if let Some(bits) = self.dense_bits {
            return bits == 0;
        }
        self.tree.is_empty()
    }

    /// Returns `true` when this region is the universal root region (`⊤`).
    pub fn is_all(&self) -> bool {
        self.tree.root.local == 1
            && self.tree.root.fields.is_empty()
            && self.tree.root.byte_ranges.is_empty()
    }

    /// Returns `true` when the root message itself is included (`f([]) == 1`).
    pub fn covers_root(&self) -> bool {
        self.tree.root.local != 0
    }

    /// Returns the dense `u128` field bitmask when this region is purely shallow whole fields
    /// in `1..=128` (bit `f - 1` corresponds to field number `f`).
    pub fn dense_field_bits(&self) -> Option<u128> {
        self.dense_bits
    }

    /// Construct a region covering `path` and all of its descendants.
    pub fn from_path(path: &FieldPath) -> Self {
        let steps = path.steps();
        if steps.len() == 1
            && (1..=128).contains(&steps[0].field_number)
            && matches!(steps[0].subscript, None | Some(Subscript::Wildcard))
            && steps[0].byte_range.is_none()
        {
            return region_from_dense_bits(1u128 << (steps[0].field_number - 1));
        }
        let tree = MaskTree::singleton(path, 1);
        let dense_bits = compute_dense_bits(&tree.root);
        Self { tree, dense_bits }
    }

    /// Construct a region covering an [`IndexRange`] on `field_number` under `parent`.
    pub fn from_index_range(parent: &FieldPath, field_number: u32, range: IndexRange) -> Self {
        let mut tree = MaskTree::new();
        tree.insert_index_range(parent, field_number, range, 1);
        let dense_bits = compute_dense_bits(&tree.root);
        Self { tree, dense_bits }
    }

    /// Union whole elements of one repeated field in O(n log n) time for a
    /// fixed parent, independent of the number of elements in each interval.
    /// Coalesce before inserting weights so duplicate indices count once.
    pub fn from_index_ranges(
        parent: &FieldPath,
        field_number: u32,
        ranges: impl IntoIterator<Item = IndexRange>,
    ) -> Self {
        let mut tree = MaskTree::new();
        for run in coalesce_index_runs(ranges) {
            tree.insert_index_range(parent, field_number, run, 1);
        }
        Self::from_root(tree.root)
    }

    /// Return selected runs and the gaps in their shortest covering prefix
    /// for a top-level repeated field. Refuse wildcards or partial elements.
    /// Other fields are ignored. Neither side enumerates individual elements.
    pub fn index_partition(&self, field_number: u32) -> Option<(Vec<IndexRange>, Vec<IndexRange>)> {
        if self.covers_root() {
            return None;
        }
        let Some(slot) = self.tree.root.fields.get(&field_number) else {
            return Some((vec![], vec![]));
        };
        if slot.whole.is_some() || !slot.keys.is_empty() {
            return None;
        }
        let whole =
            |n: &MaskNode<i32>| n.local == 1 && n.fields.is_empty() && n.byte_ranges.is_empty();
        if !slot.indices.values().all(whole) || !slot.index_ranges.iter().all(|(_, n)| whole(n)) {
            return None;
        }
        let selected = coalesce_index_runs(
            slot.index_ranges.iter().map(|(r, _)| *r).chain(
                slot.indices
                    .keys()
                    .map(|&i| IndexRange::new(i, i.checked_add(1))),
            ),
        );
        let preceding = subtract_intervals(IndexRange::new(0, selected.last()?.end), &selected);
        Some((selected, preceding))
    }

    /// Construct a canonical region covering the union of all `paths` in `O(K log K)` time
    /// instead of repeated `O(K²)` binary unions.
    pub fn from_paths<'a>(paths: impl IntoIterator<Item = &'a FieldPath>) -> Self {
        let mut tree = MaskTree::<Presence>::new();
        for p in paths {
            tree.insert(p, Presence::PRESENT);
        }
        tree.support_region(|p| p.is_present())
    }

    /// Construct a canonical [`RegionMask`] from a [`crate::Mask`] (`select \ drop`).
    ///
    /// Matches [`crate::Mask`] semantics: an empty `select` selects the entire root message,
    /// and every path in `drop` is subtracted from the selected region.
    pub fn from_mask(mask: &crate::Mask) -> Self {
        let selected = if mask.select.is_empty() {
            Self::all()
        } else {
            Self::from_paths(&mask.select)
        };
        if mask.drop.is_empty() {
            selected
        } else {
            let dropped = Self::from_paths(&mask.drop);
            selected.difference(&dropped)
        }
    }

    /// Borrow the underlying canonical Möbius-weight [`MaskTree<i32>`].
    pub fn as_mask_tree(&self) -> &MaskTree<i32> {
        &self.tree
    }

    /// Returns `true` when `path` is included in this region (`f(path) == 1`).
    pub fn contains(&self, path: &FieldPath) -> bool {
        if let Some(bits) = self.dense_bits {
            if path_has_empty_range(path) {
                return false;
            }
            let Some(first) = path.steps().first() else {
                return false;
            };
            return (1..=128).contains(&first.field_number)
                && ((bits >> (first.field_number - 1)) & 1) != 0;
        }
        self.tree.effective_at(path) != 0
    }

    /// Boolean union `self ∪ other`.
    pub fn union(&self, other: &Self) -> Self {
        if let (Some(a), Some(b)) = (self.dense_bits, other.dense_bits) {
            return region_from_dense_bits(a | b);
        }
        self.pointwise(other, |a, b| a | b)
    }

    /// Boolean intersection `self ∩ other`.
    pub fn intersect(&self, other: &Self) -> Self {
        if let (Some(a), Some(b)) = (self.dense_bits, other.dense_bits) {
            return region_from_dense_bits(a & b);
        }
        self.pointwise(other, |a, b| a & b)
    }

    /// Geometric region difference `self \ other` (everything in `self` not in `other`).
    pub fn difference(&self, other: &Self) -> Self {
        if let (Some(a), Some(b)) = (self.dense_bits, other.dense_bits) {
            return region_from_dense_bits(a & !b);
        }
        self.pointwise(other, |a, b| a & !b)
    }

    /// Symmetric difference `self △ other`.
    pub fn symmetric_difference(&self, other: &Self) -> Self {
        if let (Some(a), Some(b)) = (self.dense_bits, other.dense_bits) {
            return region_from_dense_bits(a ^ b);
        }
        self.pointwise(other, |a, b| a ^ b)
    }

    /// Complement `⊤ \ self` relative to the root message.
    pub fn complement(&self) -> Self {
        Self::all().difference(self)
    }

    /// Returns `true` when `self ⊆ other` (`(self \ other).is_empty()`).
    pub fn is_subset(&self, other: &Self) -> bool {
        if let (Some(a), Some(b)) = (self.dense_bits, other.dense_bits) {
            return (a & !b) == 0;
        }
        self.difference(other).is_empty()
    }

    /// Returns `true` when `self ∩ other == ∅`.
    pub fn is_disjoint(&self, other: &Self) -> bool {
        if let (Some(a), Some(b)) = (self.dense_bits, other.dense_bits) {
            return (a & b) == 0;
        }
        self.intersect(other).is_empty()
    }

    fn pointwise(&self, other: &Self, op: impl Fn(bool, bool) -> bool + Copy) -> Self {
        let root = mobius_pointwise(&[&self.tree.root], &[&other.tree.root], &[], 0, 0, 0, op);
        Self::from_root(root)
    }
}

fn sum_local_i32(nodes: &[&MaskNode<i32>]) -> i32 {
    nodes.iter().fold(0i32, |acc, n| acc.wrapping_add(n.local))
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

fn collect_index_breakpoints_bounded<A>(
    nodes: &[&MaskNode<A>],
    field_num: u32,
    lo: usize,
    hi: Option<usize>,
    finite_pts: &mut BTreeSet<usize>,
    has_unbounded: &mut bool,
) {
    for n in nodes {
        if let Some(slot) = n.fields.get(&field_num) {
            match hi {
                Some(hi_bound) => {
                    for &idx in slot.indices.range(lo..hi_bound).map(|(k, _)| k) {
                        finite_pts.insert(idx);
                        if let Some(next) = idx.checked_add(1) {
                            finite_pts.insert(next.min(hi_bound));
                        }
                    }
                }
                None => {
                    for &idx in slot.indices.range(lo..).map(|(k, _)| k) {
                        finite_pts.insert(idx);
                        if let Some(next) = idx.checked_add(1) {
                            finite_pts.insert(next);
                        } else {
                            *has_unbounded = true;
                        }
                    }
                }
            }
            for (r, _) in &slot.index_ranges {
                if r.is_empty() {
                    continue;
                }
                if let Some(hi_bound) = hi
                    && r.start >= hi_bound
                {
                    continue;
                }
                if let Some(r_end) = r.end
                    && r_end <= lo
                {
                    continue;
                }
                finite_pts.insert(r.start.max(lo));
                match (r.end, hi) {
                    (Some(re), Some(hb)) => {
                        finite_pts.insert(re.min(hb));
                    }
                    (Some(re), None) => {
                        finite_pts.insert(re);
                    }
                    (None, Some(hb)) => {
                        finite_pts.insert(hb);
                    }
                    (None, None) => *has_unbounded = true,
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
/// automatically and keeps the resulting `MaskTree<i32>` exact and canonical.
fn mobius_pointwise(
    a_nodes: &[&MaskNode<i32>],
    b_nodes: &[&MaskNode<i32>],
    out_ancestors: &[&MaskNode<i32>],
    acc_a: i32,
    acc_b: i32,
    acc_out: i32,
    op: impl Fn(bool, bool) -> bool + Copy,
) -> MaskNode<i32> {
    let fa_sum = acc_a.wrapping_add(sum_local_i32(a_nodes));
    let fb_sum = acc_b.wrapping_add(sum_local_i32(b_nodes));
    let inherited_out = acc_out.wrapping_add(sum_local_i32(out_ancestors));
    let fout = op(fa_sum != 0, fb_sum != 0);
    let local = i32::from(fout).wrapping_sub(inherited_out);
    let next_out = inherited_out.wrapping_add(local); // == i32::from(fout)

    let mut all_fields = BTreeSet::new();
    collect_field_numbers(a_nodes, &mut all_fields);
    collect_field_numbers(b_nodes, &mut all_fields);
    collect_field_numbers(out_ancestors, &mut all_fields);

    let mut fields: BTreeMap<u32, FieldSlot<i32>> = BTreeMap::new();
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

            let mut coalesced: Vec<(IndexRange, MaskNode<i32>)> = Vec::new();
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

    let mut byte_pts = BTreeSet::new();
    let mut byte_unbounded = false;
    collect_byte_breakpoints(a_nodes, &mut byte_pts, &mut byte_unbounded);
    collect_byte_breakpoints(b_nodes, &mut byte_pts, &mut byte_unbounded);
    collect_byte_breakpoints(out_ancestors, &mut byte_pts, &mut byte_unbounded);
    let mut byte_ranges = Vec::new();
    if !byte_pts.is_empty() {
        for elem in elementary_byte_ranges(byte_pts, byte_unbounded) {
            let fa_b = fa_sum.wrapping_add(sum_byte_range_i32(a_nodes, elem));
            let fb_b = fb_sum.wrapping_add(sum_byte_range_i32(b_nodes, elem));
            let anc_b = next_out.wrapping_add(sum_byte_range_i32(out_ancestors, elem));
            let target_b = i32::from(op(fa_b != 0, fb_b != 0));
            let delta = target_b.wrapping_sub(anc_b);
            push_coalesced_byte_range(&mut byte_ranges, elem, delta);
        }
    }

    MaskNode {
        local,
        fields,
        byte_ranges,
    }
}

/// Top-down Möbius inversion restricting a [`MaskTree<A>`] (`A: MaskGroup`) to a
/// [`RegionMask`] over the product poset `(field_path × subscript)`.
///
/// Computes the unique canonical delta `w_out(p) = target(p) - Σ_{q ≺ p} w_out(q)` where
/// `target(p) = if region(p) != 0 { value(p) } else { A::zero() }`.
fn mobius_restrict<A: MaskGroup>(
    a_nodes: &[&MaskNode<A>],
    r_nodes: &[&MaskNode<i32>],
    out_ancestors: &[&MaskNode<A>],
    acc_a: &A,
    acc_r: i32,
    acc_out: &A,
) -> MaskNode<A> {
    let fa_sum = acc_a.combine(&sum_local(a_nodes));
    let fr_sum = acc_r.wrapping_add(sum_local_i32(r_nodes));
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
    if fr_sum != 0 {
        collect_field_numbers(a_nodes, &mut all_fields);
    }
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

        // Map keys: when `write_mask` does not cover the whole field (`fr_sum == 0` and
        // `r_whole` is empty), skip untouched keys in `a_nodes` in O(1)!
        let mut keys = BTreeSet::new();
        if fr_sum != 0 || !r_whole.is_empty() {
            collect_map_keys(a_nodes, field_num, &mut keys);
        }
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

        // List indices & ranges: partition active endpoints into disjoint elementary intervals.
        // When `fr_sum == 0 && r_whole.is_empty()`, only indices overlapping `r_nodes` or
        // `out_ancestors` can contribute, so we query `a_nodes` via `BTreeMap::range(lo..hi)`
        // in `O(log N + k)` instead of scanning all `N` indices.
        let mut pts = BTreeSet::new();
        let mut has_unbounded = false;
        collect_index_breakpoints(r_nodes, field_num, &mut pts, &mut has_unbounded);
        collect_index_breakpoints(out_ancestors, field_num, &mut pts, &mut has_unbounded);
        if fr_sum != 0 || !r_whole.is_empty() {
            collect_index_breakpoints(a_nodes, field_num, &mut pts, &mut has_unbounded);
        } else if let Some(&lo) = pts.first() {
            let hi = if has_unbounded {
                None
            } else {
                pts.last().copied()
            };
            collect_index_breakpoints_bounded(
                a_nodes,
                field_num,
                lo,
                hi,
                &mut pts,
                &mut has_unbounded,
            );
        }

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
                if fr_sum == 0 && r_whole.is_empty() && ri.is_empty() && oi.is_empty() {
                    continue;
                }
                let ai = collect_interval_nodes(a_nodes, field_num, elem);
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

    let mut byte_pts = BTreeSet::new();
    let mut byte_unbounded = false;
    collect_byte_breakpoints(a_nodes, &mut byte_pts, &mut byte_unbounded);
    collect_byte_breakpoints(r_nodes, &mut byte_pts, &mut byte_unbounded);
    collect_byte_breakpoints(out_ancestors, &mut byte_pts, &mut byte_unbounded);
    let mut byte_ranges = Vec::new();
    if !byte_pts.is_empty() {
        for elem in elementary_byte_ranges(byte_pts, byte_unbounded) {
            let fa_b = fa_sum.combine(&sum_byte_range(a_nodes, elem));
            let fr_b = fr_sum.wrapping_add(sum_byte_range_i32(r_nodes, elem));
            let anc_b = next_out.combine(&sum_byte_range(out_ancestors, elem));
            let target_b = if fr_b != 0 { fa_b } else { A::zero() };
            let mut delta = target_b;
            delta.sub_assign(&anc_b);
            push_coalesced_byte_range(&mut byte_ranges, elem, delta);
        }
    }

    MaskNode {
        local,
        fields,
        byte_ranges,
    }
}

// ── ProtoArc 0.6: Support Regions, Lattices, Top-Down Projection & CommittedMaskTree ──

impl<K: Clone + Ord> MaskTree<ZSet<K>> {
    /// Extract the exact positive support [`RegionMask`] for every key `K` with strictly
    /// positive effective weight anywhere in `self`.
    ///
    /// Runs in a single linear pass over non-overlapping top-level map keys and concrete list
    /// indices (avoiding `O(M^2)` rescans when a broad write touches `M` per-key or per-index
    /// consumers simultaneously), while running exact top-down `support_region` for any key
    /// present in root/whole/index-range ancestor slots.
    pub fn split_positive_supports_into(&self, out: &mut BTreeMap<K, RegionMask>) {
        let mut shared_ids = BTreeSet::new();
        let collect_z = |z: &ZSet<K>, set: &mut BTreeSet<K>| {
            for (k, w) in z.iter() {
                if w != 0 {
                    set.insert(k.clone());
                }
            }
        };
        let collect_subtree_ids = |node: &MaskNode<ZSet<K>>, set: &mut BTreeSet<K>| {
            fn rec<K: Clone + Ord>(n: &MaskNode<ZSet<K>>, set: &mut BTreeSet<K>) {
                for (k, w) in n.local.iter() {
                    if w != 0 {
                        set.insert(k.clone());
                    }
                }
                for (_, z) in &n.byte_ranges {
                    for (k, w) in z.iter() {
                        if w != 0 {
                            set.insert(k.clone());
                        }
                    }
                }
                for s in n.fields.values() {
                    if let Some(w) = &s.whole {
                        rec(w, set);
                    }
                    for c in s.indices.values() {
                        rec(c, set);
                    }
                    for (_, c) in &s.index_ranges {
                        rec(c, set);
                    }
                    for c in s.keys.values() {
                        rec(c, set);
                    }
                }
            }
            rec(node, set);
        };

        // Any id appearing at root or inside any top-level `whole` or `index_ranges` slot may
        // overlap child keys/indices, so extract it with full-tree `support_region`.
        collect_z(&self.root.local, &mut shared_ids);
        for (_, z) in &self.root.byte_ranges {
            collect_z(z, &mut shared_ids);
        }
        for slot in self.root.fields.values() {
            if let Some(w) = &slot.whole {
                collect_subtree_ids(w, &mut shared_ids);
            }
            for (_, rnode) in &slot.index_ranges {
                collect_subtree_ids(rnode, &mut shared_ids);
            }
        }

        // 1. Exact full-tree pass for shared/ancestor ids (typically 0 or a handful).
        for id in &shared_ids {
            let dirty = self.support_region(|z| z.weight(id) > 0);
            if !dirty.is_empty() {
                out.insert(id.clone(), dirty);
            }
        }

        // 2. Single linear pass over disjoint top-level map keys and concrete list indices for
        //    all remaining ids (each child node is tiny, so work is O(|tree|) instead of O(M^2)).
        let mut child_ids = BTreeSet::new();
        for (&field_num, slot) in &self.root.fields {
            for (k, child) in &slot.keys {
                child_ids.clear();
                collect_subtree_ids(child, &mut child_ids);
                let child_tree = MaskTree {
                    root: child.clone(),
                };
                for id in &child_ids {
                    if shared_ids.contains(id) {
                        continue;
                    }
                    let sub_region = child_tree.support_region(|z| z.weight(id) > 0);
                    if sub_region.is_empty() {
                        continue;
                    }
                    let entry = out.entry(id.clone()).or_insert_with(RegionMask::empty);
                    let fslot = entry.tree.root.fields.entry(field_num).or_default();
                    fslot.keys.insert(k.clone(), sub_region.tree.root);
                    entry.dense_bits = None;
                }
            }
            for (&idx, child) in &slot.indices {
                child_ids.clear();
                collect_subtree_ids(child, &mut child_ids);
                let child_tree = MaskTree {
                    root: child.clone(),
                };
                for id in &child_ids {
                    if shared_ids.contains(id) {
                        continue;
                    }
                    let sub_region = child_tree.support_region(|z| z.weight(id) > 0);
                    if sub_region.is_empty() {
                        continue;
                    }
                    let entry = out.entry(id.clone()).or_insert_with(RegionMask::empty);
                    let fslot = entry.tree.root.fields.entry(field_num).or_default();
                    fslot.indices.insert(idx, sub_region.tree.root);
                    entry.dense_bits = None;
                }
            }
        }
    }
}

impl<A: MaskAnnotation> MaskTree<A> {
    /// Visit every non-zero local and byte-range annotation stored in this trie.
    pub fn visit_annotations(&self, mut f: impl FnMut(&A)) {
        fn walk<A: MaskAnnotation>(node: &MaskNode<A>, f: &mut impl FnMut(&A)) {
            if !node.local.is_zero() {
                f(&node.local);
            }
            for (_, a) in &node.byte_ranges {
                if !a.is_zero() {
                    f(a);
                }
            }
            for slot in node.fields.values() {
                if let Some(w) = &slot.whole {
                    walk(w, f);
                }
                for child in slot.indices.values() {
                    walk(child, f);
                }
                for (_, child) in &slot.index_ranges {
                    walk(child, f);
                }
                for child in slot.keys.values() {
                    walk(child, f);
                }
            }
        }
        walk(&self.root, &mut f);
    }

    /// Extract the exact canonical [`RegionMask`] of all paths `p` where `pred(&self.effective_at(p))`
    /// holds, computed in a single top-down Möbius pass with zero schema enumeration.
    pub fn support_region(&self, pred: impl Fn(&A) -> bool + Copy) -> RegionMask {
        let zero = A::zero();
        let root = support_region_node(&[&self.root], &[], &zero, 0, pred);
        RegionMask::from_root(root)
    }
}

fn support_region_node<A: MaskAnnotation>(
    a_nodes: &[&MaskNode<A>],
    out_ancestors: &[&MaskNode<i32>],
    fa_inherited: &A,
    out_inherited: i32,
    pred: impl Fn(&A) -> bool + Copy,
) -> MaskNode<i32> {
    let mut fa_sum = fa_inherited.clone();
    fa_sum.combine_assign(&sum_local(a_nodes));

    let inherited_out = out_inherited.wrapping_add(sum_local_i32(out_ancestors));
    let target = i32::from(pred(&fa_sum));
    let local = target.wrapping_sub(inherited_out);
    let next_out = target;

    let mut all_fields = BTreeSet::new();
    collect_field_numbers(a_nodes, &mut all_fields);
    collect_field_numbers(out_ancestors, &mut all_fields);

    let mut fields: BTreeMap<u32, FieldSlot<i32>> = BTreeMap::new();
    for field_num in all_fields {
        let a_whole = collect_whole(a_nodes, field_num);
        let anc_whole = collect_whole(out_ancestors, field_num);

        let whole_node = support_region_node(&a_whole, &anc_whole, &fa_sum, next_out, pred);
        let mut slot = FieldSlot::default();
        if !whole_node.is_empty() {
            slot.whole = Some(Box::new(whole_node));
        }

        let mut sub_out_anc = anc_whole;
        if let Some(w) = &slot.whole {
            sub_out_anc.push(w.as_ref());
        }

        let mut keys = BTreeSet::new();
        collect_map_keys(a_nodes, field_num, &mut keys);
        collect_map_keys(out_ancestors, field_num, &mut keys);
        for key in keys {
            let ak = collect_key_nodes(a_nodes, field_num, &key);
            let mut ok = sub_out_anc.clone();
            for n in out_ancestors {
                if let Some(s) = n.fields.get(&field_num)
                    && let Some(kn) = s.keys.get(&key)
                {
                    ok.push(kn);
                }
            }
            let knode = support_region_node(&ak, &ok, &fa_sum, next_out, pred);
            if !knode.is_empty() {
                slot.keys.insert(key, knode);
            }
        }

        let mut pts = BTreeSet::new();
        let mut has_unbounded = false;
        collect_index_breakpoints(a_nodes, field_num, &mut pts, &mut has_unbounded);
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
            let mut coalesced: Vec<(IndexRange, MaskNode<i32>)> = Vec::new();
            for elem in elementary {
                let ai = collect_interval_nodes(a_nodes, field_num, elem);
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
                let rnode = support_region_node(&ai, &oi, &fa_sum, next_out, pred);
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

    let mut byte_pts = BTreeSet::new();
    let mut byte_unbounded = false;
    collect_byte_breakpoints(a_nodes, &mut byte_pts, &mut byte_unbounded);
    collect_byte_breakpoints(out_ancestors, &mut byte_pts, &mut byte_unbounded);
    let mut byte_ranges = Vec::new();
    if !byte_pts.is_empty() {
        for elem in elementary_byte_ranges(byte_pts, byte_unbounded) {
            let fa_b = fa_sum.combine(&sum_byte_range(a_nodes, elem));
            let anc_b = next_out.wrapping_add(sum_byte_range_i32(out_ancestors, elem));
            let target_b = i32::from(pred(&fa_b));
            let delta = target_b.wrapping_sub(anc_b);
            push_coalesced_byte_range(&mut byte_ranges, elem, delta);
        }
    }

    MaskNode {
        local,
        fields,
        byte_ranges,
    }
}

/// Verify empirically on `samples` that `f: A -> B` is a commutative-monoid homomorphism:
/// `f(0) == 0` and `∀a, b ∈ samples, f(a + b) == f(a) + f(b)`.
///
/// Only homomorphisms may safely be applied via [`MaskTree::map_homomorphic`]; arbitrary
/// non-homomorphic functions (such as thresholds, saturating clamps, or nonlinear costs)
/// MUST use [`MaskTree::map_effective`].
pub fn verify_homomorphism<A: MaskAnnotation, B: MaskAnnotation>(
    samples: &[A],
    f: impl Fn(&A) -> B,
) -> bool {
    if !f(&A::zero()).is_zero() {
        return false;
    }
    for a in samples {
        let fa = f(a);
        for b in samples {
            let fb = f(b);
            if f(&a.combine(b)) != fa.combine(&fb) {
                return false;
            }
        }
    }
    true
}

impl<A: MaskAnnotation> MaskTree<A> {
    /// Map node-local annotations directly via a monoid homomorphism `f: A -> B` in `O(|tree|)`.
    ///
    /// **Precondition:** `f` must preserve identity (`f(0) == 0`) and combination
    /// (`f(a + b) == f(a) + f(b)`). Because a path's effective annotation is the sum of its
    /// ancestors' local annotations, applying a non-homomorphic function node-by-node is
    /// mathematically unsound; use [`Self::map_effective`] for non-homomorphic functions.
    pub fn map_homomorphic<B: MaskAnnotation>(&self, f: impl Fn(&A) -> B + Copy) -> MaskTree<B> {
        MaskTree {
            root: map_node_homomorphic(&self.root, f),
        }
    }

    /// Map effective annotations pointwise via an arbitrary pure function `f: A -> B`
    /// (`B: MaskGroup`), using a single top-down Möbius inversion pass so that for EVERY path
    /// `p` (including fields, map keys, index ranges, and byte ranges):
    ///
    /// `out.effective_at(p) == f(&self.effective_at(p))`
    ///
    /// even when `f(a + b) != f(a) + f(b)` (for example thresholds, saturating caps, or
    /// nonlinear cost functions).
    pub fn map_effective<B: MaskGroup>(&self, f: impl Fn(&A) -> B + Copy) -> MaskTree<B> {
        let zero_a = A::zero();
        let zero_b = B::zero();
        let root = map_effective_node(&[&self.root], &[], &zero_a, &zero_b, f);
        MaskTree { root }
    }
}

fn map_node_homomorphic<A: MaskAnnotation, B: MaskAnnotation>(
    node: &MaskNode<A>,
    f: impl Fn(&A) -> B + Copy,
) -> MaskNode<B> {
    let local = f(&node.local);
    let mut byte_ranges = Vec::new();
    for (r, a) in &node.byte_ranges {
        let mapped = f(a);
        push_coalesced_byte_range(&mut byte_ranges, *r, mapped);
    }
    let mut fields = BTreeMap::new();
    for (&field_num, slot) in &node.fields {
        let mut out_slot = FieldSlot::default();
        if let Some(w) = &slot.whole {
            let mw = map_node_homomorphic(w, f);
            if !mw.is_empty() {
                out_slot.whole = Some(Box::new(mw));
            }
        }
        for (&idx, child) in &slot.indices {
            let mc = map_node_homomorphic(child, f);
            if !mc.is_empty() {
                out_slot.indices.insert(idx, mc);
            }
        }
        for (r, child) in &slot.index_ranges {
            let mc = map_node_homomorphic(child, f);
            if !mc.is_empty() {
                out_slot.index_ranges.push((*r, mc));
            }
        }
        for (k, child) in &slot.keys {
            let mc = map_node_homomorphic(child, f);
            if !mc.is_empty() {
                out_slot.keys.insert(k.clone(), mc);
            }
        }
        if !out_slot.is_empty() {
            fields.insert(field_num, out_slot);
        }
    }
    MaskNode {
        local,
        fields,
        byte_ranges,
    }
}

fn map_effective_node<A: MaskAnnotation, B: MaskGroup>(
    a_nodes: &[&MaskNode<A>],
    out_ancestors: &[&MaskNode<B>],
    fa_inherited: &A,
    out_inherited: &B,
    f: impl Fn(&A) -> B + Copy,
) -> MaskNode<B> {
    let mut fa_sum = fa_inherited.clone();
    fa_sum.combine_assign(&sum_local(a_nodes));

    let inherited_out = out_inherited.combine(&sum_local(out_ancestors));
    let target = f(&fa_sum);
    let mut local = target.clone();
    local.sub_assign(&inherited_out);
    let next_out = target;

    let mut all_fields = BTreeSet::new();
    collect_field_numbers(a_nodes, &mut all_fields);
    collect_field_numbers(out_ancestors, &mut all_fields);

    let mut fields: BTreeMap<u32, FieldSlot<B>> = BTreeMap::new();
    for field_num in all_fields {
        let a_whole = collect_whole(a_nodes, field_num);
        let anc_whole = collect_whole(out_ancestors, field_num);

        let whole_node = map_effective_node(&a_whole, &anc_whole, &fa_sum, &next_out, f);
        let mut slot = FieldSlot::default();
        if !whole_node.is_empty() {
            slot.whole = Some(Box::new(whole_node));
        }

        let mut sub_out_anc = anc_whole;
        if let Some(w) = &slot.whole {
            sub_out_anc.push(w.as_ref());
        }

        let mut keys = BTreeSet::new();
        collect_map_keys(a_nodes, field_num, &mut keys);
        collect_map_keys(out_ancestors, field_num, &mut keys);
        for key in keys {
            let ak = collect_key_nodes(a_nodes, field_num, &key);
            let mut ok = sub_out_anc.clone();
            for n in out_ancestors {
                if let Some(s) = n.fields.get(&field_num)
                    && let Some(kn) = s.keys.get(&key)
                {
                    ok.push(kn);
                }
            }
            let knode = map_effective_node(&ak, &ok, &fa_sum, &next_out, f);
            if !knode.is_empty() {
                slot.keys.insert(key, knode);
            }
        }

        let mut pts = BTreeSet::new();
        let mut has_unbounded = false;
        collect_index_breakpoints(a_nodes, field_num, &mut pts, &mut has_unbounded);
        collect_index_breakpoints(out_ancestors, field_num, &mut pts, &mut has_unbounded);
        if !pts.is_empty() {
            let pt_vec: Vec<usize> = pts.into_iter().collect();
            let mut elementary = Vec::with_capacity(pt_vec.len());
            for pair in pt_vec.windows(2) {
                if pair[0] < pair[1] {
                    elementary.push(IndexRange::new(pair[0], Some(pair[1])));
                }
            }
            if has_unbounded && let Some(&last) = pt_vec.last() {
                elementary.push(IndexRange::from(last));
            }
            let mut coalesced: Vec<(IndexRange, MaskNode<B>)> = Vec::new();
            for elem in elementary {
                let ai = collect_interval_nodes(a_nodes, field_num, elem);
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
                let rnode = map_effective_node(&ai, &oi, &fa_sum, &next_out, f);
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

    let mut byte_pts = BTreeSet::new();
    let mut byte_unbounded = false;
    collect_byte_breakpoints(a_nodes, &mut byte_pts, &mut byte_unbounded);
    collect_byte_breakpoints(out_ancestors, &mut byte_pts, &mut byte_unbounded);
    let mut byte_ranges = Vec::new();
    if !byte_pts.is_empty() {
        for elem in elementary_byte_ranges(byte_pts, byte_unbounded) {
            let fa_b = fa_sum.combine(&sum_byte_range(a_nodes, elem));
            let anc_b = next_out.combine(&sum_byte_range(out_ancestors, elem));
            let mut delta = f(&fa_b);
            delta.sub_assign(&anc_b);
            push_coalesced_byte_range(&mut byte_ranges, elem, delta);
        }
    }

    MaskNode {
        local,
        fields,
        byte_ranges,
    }
}

impl<A: MaskGroup> MaskTree<A> {
    /// Add `ann` across every path included in `region` (supporting arbitrary exclusions,
    /// index ranges, and map keys via `region`'s Möbius weights with zero schema enumeration).
    pub fn add_region(&mut self, region: &RegionMask, ann: &A) {
        if ann.is_zero() || region.is_empty() {
            return;
        }
        let scaled = scale_node_by_i32(&region.tree.root, ann);
        self.root.add_assign(&scaled);
    }

    /// Retract `ann` across every path included in `region`.
    pub fn retract_region(&mut self, region: &RegionMask, ann: &A) {
        self.add_region(region, &ann.negate());
    }
}

fn scale_group_by_i32<A: MaskGroup>(ann: &A, weight: i32) -> A {
    if weight == 0 || ann.is_zero() {
        return A::zero();
    }
    if weight == 1 {
        return ann.clone();
    }
    if weight == -1 {
        return ann.negate();
    }
    let neg = weight < 0;
    let base = if neg { ann.negate() } else { ann.clone() };
    let mut rem = weight.unsigned_abs();
    let mut power = base;
    let mut acc = A::zero();
    while rem > 0 {
        if (rem & 1) != 0 {
            acc.combine_assign(&power);
        }
        rem >>= 1;
        if rem > 0 {
            power = power.combine(&power);
        }
    }
    acc
}

fn scale_node_by_i32<A: MaskGroup>(node: &MaskNode<i32>, ann: &A) -> MaskNode<A> {
    let local = scale_group_by_i32(ann, node.local);
    let mut fields = BTreeMap::new();
    for (&field_num, slot) in &node.fields {
        let mut out_slot = FieldSlot::default();
        if let Some(w) = &slot.whole {
            let sw = scale_node_by_i32(w, ann);
            if !sw.is_empty() {
                out_slot.whole = Some(Box::new(sw));
            }
        }
        for (&idx, child) in &slot.indices {
            let sc = scale_node_by_i32(child, ann);
            if !sc.is_empty() {
                out_slot.indices.insert(idx, sc);
            }
        }
        for (r, child) in &slot.index_ranges {
            let sc = scale_node_by_i32(child, ann);
            if !sc.is_empty() {
                out_slot.index_ranges.push((*r, sc));
            }
        }
        for (k, child) in &slot.keys {
            let sc = scale_node_by_i32(child, ann);
            if !sc.is_empty() {
                out_slot.keys.insert(k.clone(), sc);
            }
        }
        if !out_slot.is_empty() {
            fields.insert(field_num, out_slot);
        }
    }
    let mut byte_ranges = Vec::new();
    for (r, w) in &node.byte_ranges {
        let scaled = scale_group_by_i32(ann, *w);
        push_coalesced_byte_range(&mut byte_ranges, *r, scaled);
    }
    MaskNode {
        local,
        fields,
        byte_ranges,
    }
}

impl<A: JoinSemilattice> MaskTree<A> {
    /// Pointwise least upper bound (`self ∨ other`).
    pub fn join(&self, other: &Self) -> Self {
        self.add(other)
    }

    /// Pointwise partial-order check (`∀p, self.effective_at(p) <= other.effective_at(p)`).
    pub fn leq(&self, other: &Self) -> bool {
        let zero = A::zero();
        lattice_leq_nodes(&[&self.root], &[&other.root], &zero, &zero)
    }
}

fn lattice_leq_nodes<A: JoinSemilattice>(
    a_nodes: &[&MaskNode<A>],
    b_nodes: &[&MaskNode<A>],
    fa_inherited: &A,
    fb_inherited: &A,
) -> bool {
    let mut fa = fa_inherited.clone();
    fa.combine_assign(&sum_local(a_nodes));
    let mut fb = fb_inherited.clone();
    fb.combine_assign(&sum_local(b_nodes));
    if !fa.leq(&fb) {
        return false;
    }

    let mut byte_pts = BTreeSet::new();
    let mut byte_unbounded = false;
    collect_byte_breakpoints(a_nodes, &mut byte_pts, &mut byte_unbounded);
    collect_byte_breakpoints(b_nodes, &mut byte_pts, &mut byte_unbounded);
    if !byte_pts.is_empty() {
        for elem in elementary_byte_ranges(byte_pts, byte_unbounded) {
            let fa_b = fa.combine(&sum_byte_range(a_nodes, elem));
            let fb_b = fb.combine(&sum_byte_range(b_nodes, elem));
            if !fa_b.leq(&fb_b) {
                return false;
            }
        }
    }

    let mut all_fields = BTreeSet::new();
    collect_field_numbers(a_nodes, &mut all_fields);
    collect_field_numbers(b_nodes, &mut all_fields);

    for field_num in all_fields {
        let aw = collect_whole(a_nodes, field_num);
        let bw = collect_whole(b_nodes, field_num);
        if !lattice_leq_nodes(&aw, &bw, &fa, &fb) {
            return false;
        }
        let mut keys = BTreeSet::new();
        collect_map_keys(a_nodes, field_num, &mut keys);
        collect_map_keys(b_nodes, field_num, &mut keys);
        for key in keys {
            let ak = collect_key_nodes(a_nodes, field_num, &key);
            let bk = collect_key_nodes(b_nodes, field_num, &key);
            if !lattice_leq_nodes(&ak, &bk, &fa, &fb) {
                return false;
            }
        }
        let mut pts = BTreeSet::new();
        let mut has_unbounded = false;
        collect_index_breakpoints(a_nodes, field_num, &mut pts, &mut has_unbounded);
        collect_index_breakpoints(b_nodes, field_num, &mut pts, &mut has_unbounded);
        if !pts.is_empty() {
            let pt_vec: Vec<usize> = pts.into_iter().collect();
            for pair in pt_vec.windows(2) {
                if pair[0] < pair[1] {
                    let elem = IndexRange::new(pair[0], Some(pair[1]));
                    let ai = collect_interval_nodes(a_nodes, field_num, elem);
                    let bi = collect_interval_nodes(b_nodes, field_num, elem);
                    if !lattice_leq_nodes(&ai, &bi, &fa, &fb) {
                        return false;
                    }
                }
            }
            if has_unbounded && let Some(&last) = pt_vec.last() {
                let elem = IndexRange::from(last);
                let ai = collect_interval_nodes(a_nodes, field_num, elem);
                let bi = collect_interval_nodes(b_nodes, field_num, elem);
                if !lattice_leq_nodes(&ai, &bi, &fa, &fb) {
                    return false;
                }
            }
        }
    }
    true
}

impl<A: Lattice> MaskTree<A> {
    /// Pointwise greatest lower bound (`self ∧ other`) without requiring additive inversion.
    ///
    /// For every path `p`, `out.effective_at(p) == self.effective_at(p).meet(&other.effective_at(p))`.
    pub fn meet(&self, other: &Self) -> Self {
        let zero = A::zero();
        let root = lattice_meet_nodes(&[&self.root], &[&other.root], &[], &zero, &zero, &zero);
        Self { root }
    }
}

fn lattice_meet_nodes<A: Lattice>(
    a_nodes: &[&MaskNode<A>],
    b_nodes: &[&MaskNode<A>],
    out_ancestors: &[&MaskNode<A>],
    fa_inherited: &A,
    fb_inherited: &A,
    out_inherited: &A,
) -> MaskNode<A> {
    let mut fa = fa_inherited.clone();
    fa.combine_assign(&sum_local(a_nodes));
    let mut fb = fb_inherited.clone();
    fb.combine_assign(&sum_local(b_nodes));

    let mut inherited_out = out_inherited.clone();
    inherited_out.combine_assign(&sum_local(out_ancestors));

    let target = fa.meet(&fb);
    let local = if target == inherited_out {
        A::zero()
    } else {
        target.clone()
    };
    let next_out = target;

    let mut all_fields = BTreeSet::new();
    collect_field_numbers(a_nodes, &mut all_fields);
    collect_field_numbers(b_nodes, &mut all_fields);
    collect_field_numbers(out_ancestors, &mut all_fields);

    let mut fields: BTreeMap<u32, FieldSlot<A>> = BTreeMap::new();
    for field_num in all_fields {
        let aw = collect_whole(a_nodes, field_num);
        let bw = collect_whole(b_nodes, field_num);
        let ow = collect_whole(out_ancestors, field_num);

        let whole_node = lattice_meet_nodes(&aw, &bw, &ow, &fa, &fb, &next_out);
        let mut slot = FieldSlot::default();
        if !whole_node.is_empty() {
            slot.whole = Some(Box::new(whole_node));
        }

        let mut sub_out_anc = ow;
        if let Some(w) = &slot.whole {
            sub_out_anc.push(w.as_ref());
        }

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
            let knode = lattice_meet_nodes(&ak, &bk, &ok, &fa, &fb, &next_out);
            if !knode.is_empty() {
                slot.keys.insert(key, knode);
            }
        }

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
            let mut coalesced: Vec<(IndexRange, MaskNode<A>)> = Vec::new();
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
                let rnode = lattice_meet_nodes(&ai, &bi, &oi, &fa, &fb, &next_out);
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

    let mut byte_pts = BTreeSet::new();
    let mut byte_unbounded = false;
    collect_byte_breakpoints(a_nodes, &mut byte_pts, &mut byte_unbounded);
    collect_byte_breakpoints(b_nodes, &mut byte_pts, &mut byte_unbounded);
    collect_byte_breakpoints(out_ancestors, &mut byte_pts, &mut byte_unbounded);
    let mut byte_ranges = Vec::new();
    if !byte_pts.is_empty() {
        for elem in elementary_byte_ranges(byte_pts, byte_unbounded) {
            let fa_b = fa.combine(&sum_byte_range(a_nodes, elem));
            let fb_b = fb.combine(&sum_byte_range(b_nodes, elem));
            let anc_b = next_out.combine(&sum_byte_range(out_ancestors, elem));
            let target_b = fa_b.meet(&fb_b);
            if target_b != anc_b {
                push_coalesced_byte_range(&mut byte_ranges, elem, target_b);
            }
        }
    }

    MaskNode {
        local,
        fields,
        byte_ranges,
    }
}

/// Non-group [`MaskTree`] extended with exclusion-guarded [`RegionMask`] entries for open
/// collections (maps/lists) whose complement cannot be finitely enumerated.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuardedMaskTree<A> {
    pub base: MaskTree<A>,
    pub guarded: Vec<(RegionMask, A)>,
}

impl<A: MaskAnnotation> Default for GuardedMaskTree<A> {
    fn default() -> Self {
        Self::new()
    }
}

impl<A: MaskAnnotation> GuardedMaskTree<A> {
    pub fn new() -> Self {
        Self {
            base: MaskTree::new(),
            guarded: Vec::new(),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.base.is_empty() && self.guarded.is_empty()
    }

    /// Insert an annotation over a positive path directly into the trie.
    pub fn insert_path(&mut self, path: &FieldPath, ann: A) {
        self.base.insert(path, ann);
    }

    /// Insert an annotation over an arbitrary [`RegionMask`] (including open-collection
    /// exclusions such as `accounts \ {accounts["alice"]}`).
    pub fn insert_region(&mut self, region: RegionMask, ann: A) {
        if region.is_empty() || ann.is_zero() {
            return;
        }
        if let Some((_, existing)) = self.guarded.iter_mut().find(|(r, _)| *r == region) {
            existing.combine_assign(&ann);
        } else {
            self.guarded.push((region, ann));
        }
    }

    /// Evaluate the exact combined annotation at `path` across both the base trie and all
    /// guarded entries whose [`RegionMask`] contains `path`.
    pub fn effective_at(&self, path: &FieldPath) -> A {
        let mut acc = self.base.effective_at(path);
        for (region, ann) in &self.guarded {
            if region.contains(path) {
                acc.combine_assign(ann);
            }
        }
        acc
    }

    /// Combine two guarded trees.
    pub fn add(&self, other: &Self) -> Self {
        let mut out = self.clone();
        out.add_assign(other);
        out
    }

    /// In-place combination of two guarded trees.
    pub fn add_assign(&mut self, other: &Self) {
        self.base.add_assign(&other.base);
        for (r, a) in &other.guarded {
            self.insert_region(r.clone(), a.clone());
        }
    }
}

// ── RegionMask Top-Down Projection & Wrapping Helpers ───────────────────────

impl RegionMask {
    /// Returns `true` if any node in the underlying Möbius trie carries a negative weight.
    pub fn has_exclusions(&self) -> bool {
        node_has_negative_weight(&self.tree.root)
    }

    /// Top-level field numbers explicitly mentioned in the root node of this region.
    pub fn referenced_fields(&self) -> BTreeSet<u32> {
        self.tree.root.fields.keys().copied().collect()
    }

    /// Returns `true` if the root slot for `field_number` carries any concrete indices,
    /// index ranges, or map keys.
    pub fn field_has_subscripts(&self, field_number: u32) -> bool {
        self.tree.root.fields.get(&field_number).is_some_and(|s| {
            !s.indices.is_empty() || !s.index_ranges.is_empty() || !s.keys.is_empty()
        })
    }

    /// When this region targets ONLY an explicit finite set of map keys under `field_number`
    /// (no root coverage and no whole-field wildcard coverage on `field_number`), returns those
    /// exact keys so callers can do $O(k \log N)$ lookups instead of scanning all $N$ entries.
    pub fn explicit_map_keys(&self, field_number: u32) -> Option<Vec<MapKey>> {
        if self.tree.root.local != 0 {
            return None;
        }
        let Some(slot) = self.tree.root.fields.get(&field_number) else {
            return Some(Vec::new());
        };
        if slot.whole.is_some() {
            return None;
        }
        Some(slot.keys.keys().cloned().collect())
    }

    /// When this region targets ONLY an explicit finite set of repeated indices under
    /// `field_number` (no root coverage, no whole-field wildcard, and no index ranges), returns
    /// those exact indices for $O(k)$ direct indexing.
    pub fn explicit_indices(&self, field_number: u32) -> Option<Vec<usize>> {
        if self.tree.root.local != 0 {
            return None;
        }
        let Some(slot) = self.tree.root.fields.get(&field_number) else {
            return Some(Vec::new());
        };
        if slot.whole.is_some() || !slot.index_ranges.is_empty() {
            return None;
        }
        Some(slot.indices.keys().copied().collect())
    }

    /// Returns `true` when ANY path under `field_number` belongs to this region.
    pub fn intersects_field(&self, field_number: u32) -> bool {
        if let Some(bits) = self.dense_bits {
            return (1..=128).contains(&field_number) && ((bits >> (field_number - 1)) & 1) != 0;
        }
        if self.tree.root.local != 0 {
            // Root is included; only disjoint from `field_number` if `field_number` is
            // explicitly cancelled in full with zero re-inclusions below.
            return !self.project_field_whole(field_number).is_empty()
                || self.field_has_subscripts(field_number);
        }
        self.tree.root.fields.contains_key(&field_number)
    }

    /// Project this region down to the child message / value at singular or whole field
    /// `field_number` (re-rooted at `field_number`), ignoring collection subscripts.
    pub fn project_field_whole(&self, field_number: u32) -> RegionMask {
        let base_local = self.tree.root.local;
        let whole_node = self
            .tree
            .root
            .fields
            .get(&field_number)
            .and_then(|s| s.whole.as_deref());
        let nodes: Vec<&MaskNode<i32>> = whole_node.into_iter().collect();
        let root = project_mobius_reroot(&nodes, base_local, 0);
        RegionMask::from_root(root)
    }

    /// Project this region down to list element `field_number[index]` (re-rooted at that element),
    /// combining root weight, `whole`, `indices[index]`, and any covering `index_ranges`.
    pub fn project_index(&self, field_number: u32, index: usize) -> RegionMask {
        let base_local = self.tree.root.local;
        let mut nodes: Vec<&MaskNode<i32>> = Vec::new();
        if let Some(slot) = self.tree.root.fields.get(&field_number) {
            if let Some(w) = &slot.whole {
                nodes.push(w.as_ref());
            }
            if let Some(in_node) = slot.indices.get(&index) {
                nodes.push(in_node);
            }
            for (r, rn) in &slot.index_ranges {
                if r.contains(index) {
                    nodes.push(rn);
                }
            }
        }
        let root = project_mobius_reroot(&nodes, base_local, 0);
        RegionMask::from_root(root)
    }

    /// Project this region down to map entry `field_number[key]` (re-rooted at that map value),
    /// combining root weight, `whole`, and `keys[key]`.
    pub fn project_key(&self, field_number: u32, key: &MapKey) -> RegionMask {
        let base_local = self.tree.root.local;
        let mut nodes: Vec<&MaskNode<i32>> = Vec::new();
        if let Some(slot) = self.tree.root.fields.get(&field_number) {
            if let Some(w) = &slot.whole {
                nodes.push(w.as_ref());
            }
            if let Some(kn) = slot.keys.get(key) {
                nodes.push(kn);
            }
        }
        let root = project_mobius_reroot(&nodes, base_local, 0);
        RegionMask::from_root(root)
    }

    /// Wrap this child region under whole field `field_number` in a parent message.
    pub fn wrap_under_field(&self, field_number: u32) -> RegionMask {
        if self.is_empty() {
            return RegionMask::empty();
        }
        let mut fields = BTreeMap::new();
        fields.insert(
            field_number,
            FieldSlot {
                whole: Some(Box::new(self.tree.root.clone())),
                indices: BTreeMap::new(),
                index_ranges: Vec::new(),
                keys: BTreeMap::new(),
            },
        );
        RegionMask::from_root(MaskNode {
            local: 0,
            fields,
            byte_ranges: Vec::new(),
        })
    }

    /// Wrap this child region under repeated index `field_number[index]` in a parent message.
    pub fn wrap_under_index(&self, field_number: u32, index: usize) -> RegionMask {
        if self.is_empty() {
            return RegionMask::empty();
        }
        let mut indices = BTreeMap::new();
        indices.insert(index, self.tree.root.clone());
        let mut fields = BTreeMap::new();
        fields.insert(
            field_number,
            FieldSlot {
                whole: None,
                indices,
                index_ranges: Vec::new(),
                keys: BTreeMap::new(),
            },
        );
        RegionMask::from_root(MaskNode {
            local: 0,
            fields,
            byte_ranges: Vec::new(),
        })
    }

    /// Wrap this child region under map key `field_number[key]` in a parent message.
    pub fn wrap_under_key(&self, field_number: u32, key: MapKey) -> RegionMask {
        if self.is_empty() {
            return RegionMask::empty();
        }
        let mut keys = BTreeMap::new();
        keys.insert(key, self.tree.root.clone());
        let mut fields = BTreeMap::new();
        fields.insert(
            field_number,
            FieldSlot {
                whole: None,
                indices: BTreeMap::new(),
                index_ranges: Vec::new(),
                keys,
            },
        );
        RegionMask::from_root(MaskNode {
            local: 0,
            fields,
            byte_ranges: Vec::new(),
        })
    }

    /// Exact sorted disjoint [`ByteRange`] intervals selected at the root of this (projected)
    /// region.
    ///
    /// - Returns `[ByteRange::all()]` when the entire value `[0, ∞)` is selected.
    /// - Returns `[]` when no bytes are selected.
    /// - Evaluates Möbius `-1` exclusions cleanly (e.g., `[0, ∞) \ [64, 128)` yields
    ///   `[0..64, 128..∞)`).
    pub fn root_byte_ranges(&self) -> Vec<ByteRange> {
        let base = self.tree.root.local;
        if self.tree.root.byte_ranges.is_empty() {
            return if base != 0 {
                vec![ByteRange::all()]
            } else {
                Vec::new()
            };
        }
        let mut pts = BTreeSet::new();
        let mut has_unbounded = base != 0;
        pts.insert(0u64);
        collect_byte_breakpoints(&[&self.tree.root], &mut pts, &mut has_unbounded);
        let mut out: Vec<ByteRange> = Vec::new();
        for elem in elementary_byte_ranges(pts, has_unbounded) {
            let eff = base.wrapping_add(sum_byte_range_i32(&[&self.tree.root], elem));
            if eff != 0 {
                if let Some(prev) = out.last_mut()
                    && prev.end == Some(elem.start)
                {
                    prev.end = elem.end;
                } else {
                    out.push(elem);
                }
            }
        }
        out
    }

    /// Project this region down to the exact value at `value_path` (fields, concrete indices,
    /// and concrete map keys) and return the sorted disjoint [`ByteRange`] intervals selected
    /// inside that `bytes` or `string` value.
    pub fn byte_ranges_for(&self, value_path: &FieldPath) -> Vec<ByteRange> {
        let mut cur = self.clone();
        for step in value_path.steps() {
            cur = match &step.subscript {
                None | Some(Subscript::Wildcard) => cur.project_field_whole(step.field_number),
                Some(Subscript::Index(i)) => cur.project_index(step.field_number, *i),
                Some(Subscript::Key(k)) => cur.project_key(step.field_number, k),
                Some(Subscript::Range(_)) => cur.project_field_whole(step.field_number),
            };
            if cur.is_empty() {
                return Vec::new();
            }
        }
        cur.root_byte_ranges()
    }

    /// Returns `true` if any node in this region carries a sub-value byte-range annotation.
    pub fn has_byte_ranges(&self) -> bool {
        node_has_byte_ranges(&self.tree.root)
    }

    /// Collect all explicit positive paths in a purely positive region (one with no negative
    /// Möbius weights). Returns `None` if `self` contains exclusions (`has_exclusions()`).
    pub fn positive_paths(&self) -> Option<Vec<FieldPath>> {
        if self.has_exclusions() {
            return None;
        }
        let mut out = Vec::new();
        let mut prefix = Vec::new();
        collect_positive_paths(&self.tree.root, &mut prefix, &mut out);
        Some(out)
    }
}

fn node_has_byte_ranges<A>(node: &MaskNode<A>) -> bool {
    if !node.byte_ranges.is_empty() {
        return true;
    }
    for slot in node.fields.values() {
        if let Some(w) = &slot.whole
            && node_has_byte_ranges(w)
        {
            return true;
        }
        if slot.indices.values().any(node_has_byte_ranges)
            || slot
                .index_ranges
                .iter()
                .any(|(_, n)| node_has_byte_ranges(n))
            || slot.keys.values().any(node_has_byte_ranges)
        {
            return true;
        }
    }
    false
}

fn node_has_negative_weight(node: &MaskNode<i32>) -> bool {
    if node.local < 0 || node.byte_ranges.iter().any(|(_, w)| *w < 0) {
        return true;
    }
    for slot in node.fields.values() {
        if let Some(w) = &slot.whole
            && node_has_negative_weight(w)
        {
            return true;
        }
        if slot.indices.values().any(node_has_negative_weight)
            || slot
                .index_ranges
                .iter()
                .any(|(_, n)| node_has_negative_weight(n))
            || slot.keys.values().any(node_has_negative_weight)
        {
            return true;
        }
    }
    false
}

fn project_mobius_reroot(
    nodes: &[&MaskNode<i32>],
    inherited_in: i32,
    inherited_out: i32,
) -> MaskNode<i32> {
    let f_in = inherited_in.wrapping_add(sum_local_i32(nodes));
    let target = i32::from(f_in != 0);
    let local = target.wrapping_sub(inherited_out);
    let next_out = target;

    let mut all_fields = BTreeSet::new();
    collect_field_numbers(nodes, &mut all_fields);

    let mut fields = BTreeMap::new();
    for field_num in all_fields {
        let w_nodes = collect_whole(nodes, field_num);
        let whole_node = project_mobius_reroot(&w_nodes, f_in, next_out);
        let mut slot = FieldSlot::default();
        if !whole_node.is_empty() {
            slot.whole = Some(Box::new(whole_node));
        }
        let sub_out = next_out.wrapping_add(slot.whole.as_ref().map_or(0, |w| w.local));

        let mut keys = BTreeSet::new();
        collect_map_keys(nodes, field_num, &mut keys);
        for key in keys {
            let knodes = collect_key_nodes(nodes, field_num, &key);
            let kn = project_mobius_reroot(&knodes, f_in, sub_out);
            if !kn.is_empty() {
                slot.keys.insert(key, kn);
            }
        }

        let mut pts = BTreeSet::new();
        let mut has_unbounded = false;
        collect_index_breakpoints(nodes, field_num, &mut pts, &mut has_unbounded);
        if !pts.is_empty() {
            let pt_vec: Vec<usize> = pts.into_iter().collect();
            let mut elementary = Vec::with_capacity(pt_vec.len());
            for pair in pt_vec.windows(2) {
                if pair[0] < pair[1] {
                    elementary.push(IndexRange::new(pair[0], Some(pair[1])));
                }
            }
            if has_unbounded && let Some(&last) = pt_vec.last() {
                elementary.push(IndexRange::from(last));
            }
            let mut coalesced: Vec<(IndexRange, MaskNode<i32>)> = Vec::new();
            for elem in elementary {
                let inodes = collect_interval_nodes(nodes, field_num, elem);
                let rn = project_mobius_reroot(&inodes, f_in, sub_out);
                if rn.is_empty() {
                    continue;
                }
                if let Some((prev_r, prev_n)) = coalesced.last_mut()
                    && prev_r.end == Some(elem.start)
                    && *prev_n == rn
                {
                    prev_r.end = elem.end;
                } else {
                    coalesced.push((elem, rn));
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

    let mut byte_pts = BTreeSet::new();
    let mut byte_unbounded = false;
    collect_byte_breakpoints(nodes, &mut byte_pts, &mut byte_unbounded);
    let mut byte_ranges = Vec::new();
    if !byte_pts.is_empty() {
        for elem in elementary_byte_ranges(byte_pts, byte_unbounded) {
            let f_in_b = f_in.wrapping_add(sum_byte_range_i32(nodes, elem));
            let target_b = i32::from(f_in_b != 0);
            let delta = target_b.wrapping_sub(next_out);
            push_coalesced_byte_range(&mut byte_ranges, elem, delta);
        }
    }

    MaskNode {
        local,
        fields,
        byte_ranges,
    }
}

fn collect_positive_paths(
    node: &MaskNode<i32>,
    prefix: &mut Vec<PathStep>,
    out: &mut Vec<FieldPath>,
) {
    if node.local > 0 {
        out.push(FieldPath::new(prefix.clone()));
    }
    if !prefix.is_empty() {
        for (br, w) in &node.byte_ranges {
            if *w > 0 {
                let mut path_steps = prefix.clone();
                if let Some(last) = path_steps.last_mut() {
                    last.byte_range = Some(*br);
                }
                out.push(FieldPath::new(path_steps));
            }
        }
    }
    for (&field_num, slot) in &node.fields {
        if let Some(w) = &slot.whole {
            prefix.push(PathStep::field(field_num));
            collect_positive_paths(w, prefix, out);
            prefix.pop();
        }
        for (&idx, child) in &slot.indices {
            prefix.push(PathStep::index(field_num, idx));
            collect_positive_paths(child, prefix, out);
            prefix.pop();
        }
        for (r, child) in &slot.index_ranges {
            let sub = protoarc_rule::IndexRange {
                start: Some(r.start as i64),
                end: r.end.map(|e| e as i64),
                inclusive: false,
            };
            prefix.push(PathStep::range(field_num, sub));
            collect_positive_paths(child, prefix, out);
            prefix.pop();
        }
        for (k, child) in &slot.keys {
            prefix.push(PathStep::key(field_num, k.clone()));
            collect_positive_paths(child, prefix, out);
            prefix.pop();
        }
    }
}

// ── CommittedMaskTree: MaskTree<A> <-> ProtoArc Round-Trip & TreeHash ───────

/// Metadata header matching fields `1..=3` of `protoarc.CommittedMaskTree`
/// (`proto/protoarc/mask_algebra.proto`).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct CommittedMaskTreeMeta {
    /// Full Protobuf message name of the addressed value schema (optional for schema-free groups).
    pub target_schema: String,
    /// Full Protobuf message name of the annotation message `A`.
    pub annotation_schema: String,
    /// Digest of the pinned `FileDescriptorSet` / `AlgebraSpec` covering `annotation_schema`.
    pub algebra_descriptor_digest: Vec<u8>,
}

/// Errors decoding a [`MaskTree`] or [`RegionMask`] from a committed [`crate::ProtoArc`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum MaskCodecError {
    #[error("committed MaskTree node is cold; hydrate before decoding")]
    ColdNode,
    #[error("unexpected field value type for field {field_number} in {message}")]
    UnexpectedFieldType {
        message: &'static str,
        field_number: u32,
    },
    #[error("invalid index range: start={start}, end={end:?}")]
    InvalidRange { start: u64, end: Option<u64> },
    #[error("annotation decode error: {0}")]
    AnnotationDecode(String),
}

// Field numbers matching `proto/protoarc/mask_algebra.proto`:
// CommittedMaskTree: 1=target_schema, 2=annotation_schema, 3=algebra_descriptor_digest, 4=root
// MaskTreeNode:      1=whole_annotation, 2=fields
// MaskFieldSlot:     1=whole, 2=indices, 3=index_ranges, 4=string_keys, 5=int_keys, 6=uint_keys, 7=guarded, 8=bool_keys
// MaskRangeEntry:    1=start, 2=end_exclusive, 3=node

impl<A: MaskAnnotation> MaskTree<A> {
    /// Commit this `MaskTree<A>` into a content-addressed [`crate::ProtoArc`] matching the
    /// `protoarc.CommittedMaskTree` schema (`proto/protoarc/mask_algebra.proto`).
    ///
    /// Identical trees with identical metadata and canonical annotation encoding always yield
    /// the exact same [`crate::TreeHash`] regardless of insertion history.
    pub fn to_proto_arc(
        &self,
        meta: &CommittedMaskTreeMeta,
        encode_ann: &impl Fn(&A) -> Vec<u8>,
    ) -> crate::ProtoArc {
        let mut fields = BTreeMap::new();
        if !meta.target_schema.is_empty() {
            fields.insert(
                1,
                crate::FieldValue::String(std::sync::Arc::from(meta.target_schema.as_str())),
            );
        }
        if !meta.annotation_schema.is_empty() {
            fields.insert(
                2,
                crate::FieldValue::String(std::sync::Arc::from(meta.annotation_schema.as_str())),
            );
        }
        if !meta.algebra_descriptor_digest.is_empty() {
            fields.insert(
                3,
                crate::FieldValue::Bytes(bytes::Bytes::copy_from_slice(
                    &meta.algebra_descriptor_digest,
                )),
            );
        }
        if !self.is_empty() {
            let root_node = encode_mask_node_to_proto(&self.root, encode_ann);
            fields.insert(
                4,
                crate::FieldValue::Message(crate::NodeRef::Hot(std::sync::Arc::new(root_node))),
            );
        }
        let node =
            crate::ProtoNode::new(protoarc_rule::RedactionMode::PlainHash, fields, Vec::new());
        crate::ProtoArc::from_node(std::sync::Arc::new(node))
    }

    /// Compute the deterministic content-addressed [`crate::TreeHash`] of this `MaskTree<A>`
    /// committed under `meta` and `alg`.
    pub fn root_hash(
        &self,
        meta: &CommittedMaskTreeMeta,
        encode_ann: &impl Fn(&A) -> Vec<u8>,
        alg: &dyn crate::HasherAlg,
    ) -> Result<crate::TreeHash, crate::ArcError> {
        self.to_proto_arc(meta, encode_ann).root_hash(alg)
    }

    /// Reconstruct a [`MaskTree<A>`] and its [`CommittedMaskTreeMeta`] from a hot
    /// [`crate::ProtoArc`] previously encoded via [`Self::to_proto_arc`].
    pub fn from_proto_arc(
        arc: &crate::ProtoArc,
        decode_ann: &impl Fn(&[u8]) -> Result<A, MaskCodecError>,
    ) -> Result<(Self, CommittedMaskTreeMeta), MaskCodecError> {
        let node = arc.root();
        let mut meta = CommittedMaskTreeMeta::default();
        if let Some(v) = node.get_field(1) {
            match v {
                crate::FieldValue::String(s) => {
                    meta.target_schema = s.to_string();
                }
                _ => {
                    return Err(MaskCodecError::UnexpectedFieldType {
                        message: "CommittedMaskTree",
                        field_number: 1,
                    });
                }
            }
        }
        if let Some(v) = node.get_field(2) {
            match v {
                crate::FieldValue::String(s) => {
                    meta.annotation_schema = s.to_string();
                }
                _ => {
                    return Err(MaskCodecError::UnexpectedFieldType {
                        message: "CommittedMaskTree",
                        field_number: 2,
                    });
                }
            }
        }
        if let Some(v) = node.get_field(3) {
            match v {
                crate::FieldValue::Bytes(b) => {
                    meta.algebra_descriptor_digest = b.to_vec();
                }
                _ => {
                    return Err(MaskCodecError::UnexpectedFieldType {
                        message: "CommittedMaskTree",
                        field_number: 3,
                    });
                }
            }
        }
        let root = match node.get_field(4) {
            None => MaskNode::new(),
            Some(crate::FieldValue::Message(crate::NodeRef::Hot(n))) => {
                decode_mask_node_from_proto(n, decode_ann)?
            }
            Some(crate::FieldValue::Message(crate::NodeRef::Cold(_))) => {
                return Err(MaskCodecError::ColdNode);
            }
            Some(_) => {
                return Err(MaskCodecError::UnexpectedFieldType {
                    message: "CommittedMaskTree",
                    field_number: 4,
                });
            }
        };
        Ok((Self { root }, meta))
    }
}

impl RegionMask {
    /// Commit this canonical [`RegionMask`] into a content-addressed [`crate::ProtoArc`]
    /// (`protoarc.CommittedMaskTree`), encoding weights in `[-128, 127]` as 1-byte `i8` (for
    /// bit-identical v0.6/v0.7 `TreeHash` compatibility) and larger deep-poset weights as 4-byte
    /// little-endian `i32`.
    pub fn to_proto_arc(&self, meta: &CommittedMaskTreeMeta) -> crate::ProtoArc {
        self.tree
            .to_proto_arc(meta, &|w: &i32| match i8::try_from(*w) {
                Ok(b) => vec![b as u8],
                Err(_) => w.to_le_bytes().to_vec(),
            })
    }

    /// Compute the deterministic [`crate::TreeHash`] of this canonical [`RegionMask`].
    pub fn root_hash(
        &self,
        meta: &CommittedMaskTreeMeta,
        alg: &dyn crate::HasherAlg,
    ) -> Result<crate::TreeHash, crate::ArcError> {
        self.to_proto_arc(meta).root_hash(alg)
    }

    /// Reconstruct a [`RegionMask`] from a hot [`crate::ProtoArc`] produced by
    /// [`Self::to_proto_arc`].
    pub fn from_proto_arc(
        arc: &crate::ProtoArc,
    ) -> Result<(Self, CommittedMaskTreeMeta), MaskCodecError> {
        let (tree, meta) = MaskTree::<i32>::from_proto_arc(arc, &|bytes| match bytes {
            [] => Ok(0),
            [b] => Ok(i32::from(*b as i8)),
            [b0, b1, b2, b3] => {
                let v = i32::from_le_bytes([*b0, *b1, *b2, *b3]);
                if i8::try_from(v).is_ok() {
                    return Err(MaskCodecError::AnnotationDecode(
                        "non-canonical 4-byte i32 weight fits in 1-byte i8".into(),
                    ));
                }
                Ok(v)
            }
            other => Err(MaskCodecError::AnnotationDecode(format!(
                "expected 1-byte i8 or 4-byte i32 weight, got {} bytes",
                other.len()
            ))),
        })?;
        Ok((Self::from_root(tree.root), meta))
    }
}

fn encode_mask_node_to_proto<A: MaskAnnotation>(
    node: &MaskNode<A>,
    encode_ann: &impl Fn(&A) -> Vec<u8>,
) -> crate::ProtoNode {
    let mut fields = BTreeMap::new();
    if !node.local.is_zero() {
        let bytes = encode_ann(&node.local);
        if !bytes.is_empty() {
            fields.insert(1, crate::FieldValue::Bytes(bytes::Bytes::from(bytes)));
        }
    }
    if !node.fields.is_empty() {
        let mut map = BTreeMap::new();
        for (&field_num, slot) in &node.fields {
            let slot_node = encode_slot_to_proto(slot, encode_ann);
            map.insert(
                MapKey::Uint(field_num as u64),
                crate::FieldValue::Message(crate::NodeRef::Hot(std::sync::Arc::new(slot_node))),
            );
        }
        fields.insert(2, crate::FieldValue::Map(std::sync::Arc::new(map)));
    }
    if !node.byte_ranges.is_empty() {
        let mut list = Vec::with_capacity(node.byte_ranges.len());
        for (r, a) in &node.byte_ranges {
            let mut rf = BTreeMap::new();
            if r.start != 0 {
                rf.insert(1, crate::FieldValue::Scalar(crate::Scalar::Uint64(r.start)));
            }
            if let Some(end) = r.end {
                rf.insert(2, crate::FieldValue::Scalar(crate::Scalar::Uint64(end)));
            }
            let bytes = encode_ann(a);
            if !bytes.is_empty() {
                rf.insert(3, crate::FieldValue::Bytes(bytes::Bytes::from(bytes)));
            }
            let rnode =
                crate::ProtoNode::new(protoarc_rule::RedactionMode::PlainHash, rf, Vec::new());
            list.push(crate::FieldValue::Message(crate::NodeRef::Hot(
                std::sync::Arc::new(rnode),
            )));
        }
        fields.insert(3, crate::FieldValue::Repeated(std::sync::Arc::from(list)));
    }
    crate::ProtoNode::new(protoarc_rule::RedactionMode::PlainHash, fields, Vec::new())
}

fn encode_slot_to_proto<A: MaskAnnotation>(
    slot: &FieldSlot<A>,
    encode_ann: &impl Fn(&A) -> Vec<u8>,
) -> crate::ProtoNode {
    let mut fields = BTreeMap::new();
    if let Some(w) = &slot.whole {
        let wn = encode_mask_node_to_proto(w, encode_ann);
        fields.insert(
            1,
            crate::FieldValue::Message(crate::NodeRef::Hot(std::sync::Arc::new(wn))),
        );
    }
    if !slot.indices.is_empty() {
        let mut imap = BTreeMap::new();
        for (&idx, child) in &slot.indices {
            let cn = encode_mask_node_to_proto(child, encode_ann);
            imap.insert(
                MapKey::Uint(idx as u64),
                crate::FieldValue::Message(crate::NodeRef::Hot(std::sync::Arc::new(cn))),
            );
        }
        fields.insert(2, crate::FieldValue::Map(std::sync::Arc::new(imap)));
    }
    if !slot.index_ranges.is_empty() {
        let mut list = Vec::with_capacity(slot.index_ranges.len());
        for (r, child) in &slot.index_ranges {
            let mut rf = BTreeMap::new();
            rf.insert(
                1,
                crate::FieldValue::Scalar(crate::Scalar::Uint64(r.start as u64)),
            );
            if let Some(end) = r.end {
                rf.insert(
                    2,
                    crate::FieldValue::Scalar(crate::Scalar::Uint64(end as u64)),
                );
            }
            let cn = encode_mask_node_to_proto(child, encode_ann);
            rf.insert(
                3,
                crate::FieldValue::Message(crate::NodeRef::Hot(std::sync::Arc::new(cn))),
            );
            let rnode =
                crate::ProtoNode::new(protoarc_rule::RedactionMode::PlainHash, rf, Vec::new());
            list.push(crate::FieldValue::Message(crate::NodeRef::Hot(
                std::sync::Arc::new(rnode),
            )));
        }
        fields.insert(3, crate::FieldValue::Repeated(std::sync::Arc::from(list)));
    }
    let mut str_keys = BTreeMap::new();
    let mut int_keys = BTreeMap::new();
    let mut uint_keys = BTreeMap::new();
    let mut bool_keys = BTreeMap::new();
    for (k, child) in &slot.keys {
        let cn = crate::FieldValue::Message(crate::NodeRef::Hot(std::sync::Arc::new(
            encode_mask_node_to_proto(child, encode_ann),
        )));
        match k {
            MapKey::String(_) => {
                str_keys.insert(k.clone(), cn);
            }
            MapKey::Int(_) => {
                int_keys.insert(k.clone(), cn);
            }
            MapKey::Uint(_) => {
                uint_keys.insert(k.clone(), cn);
            }
            MapKey::Bool(_) => {
                bool_keys.insert(k.clone(), cn);
            }
            _ => {}
        }
    }
    if !str_keys.is_empty() {
        fields.insert(4, crate::FieldValue::Map(std::sync::Arc::new(str_keys)));
    }
    if !int_keys.is_empty() {
        fields.insert(5, crate::FieldValue::Map(std::sync::Arc::new(int_keys)));
    }
    if !uint_keys.is_empty() {
        fields.insert(6, crate::FieldValue::Map(std::sync::Arc::new(uint_keys)));
    }
    if !bool_keys.is_empty() {
        fields.insert(8, crate::FieldValue::Map(std::sync::Arc::new(bool_keys)));
    }
    crate::ProtoNode::new(protoarc_rule::RedactionMode::PlainHash, fields, Vec::new())
}

fn decode_mask_node_from_proto<A: MaskAnnotation>(
    node: &crate::ProtoNode,
    decode_ann: &impl Fn(&[u8]) -> Result<A, MaskCodecError>,
) -> Result<MaskNode<A>, MaskCodecError> {
    let local = match node.get_field(1) {
        None => A::zero(),
        Some(crate::FieldValue::Bytes(b)) => decode_ann(b)?,
        Some(_) => {
            return Err(MaskCodecError::UnexpectedFieldType {
                message: "MaskTreeNode",
                field_number: 1,
            });
        }
    };
    let mut fields = BTreeMap::new();
    if let Some(fv) = node.get_field(2) {
        let entries: Vec<(MapKey, &crate::FieldValue)> = match fv {
            crate::FieldValue::Map(m) => m.iter().map(|(k, v)| (k.clone(), v)).collect(),
            _ => {
                return Err(MaskCodecError::UnexpectedFieldType {
                    message: "MaskTreeNode",
                    field_number: 2,
                });
            }
        };
        for (k, v) in entries {
            let MapKey::Uint(fnum) = k else {
                return Err(MaskCodecError::UnexpectedFieldType {
                    message: "MaskTreeNode",
                    field_number: 2,
                });
            };
            let fnum_u32 =
                u32::try_from(fnum).map_err(|_| MaskCodecError::UnexpectedFieldType {
                    message: "MaskTreeNode",
                    field_number: 2,
                })?;
            let slot_proto = match v {
                crate::FieldValue::Message(crate::NodeRef::Hot(n)) => n,
                crate::FieldValue::Message(crate::NodeRef::Cold(_)) => {
                    return Err(MaskCodecError::ColdNode);
                }
                _ => {
                    return Err(MaskCodecError::UnexpectedFieldType {
                        message: "MaskTreeNode",
                        field_number: 2,
                    });
                }
            };
            let slot = decode_slot_from_proto(slot_proto, decode_ann)?;
            if !slot.is_empty() {
                fields.insert(fnum_u32, slot);
            }
        }
    }
    let mut byte_ranges = Vec::new();
    if let Some(fv) = node.get_field(3) {
        let crate::FieldValue::Repeated(items) = fv else {
            return Err(MaskCodecError::UnexpectedFieldType {
                message: "MaskTreeNode",
                field_number: 3,
            });
        };
        for item in items.iter() {
            let crate::FieldValue::Message(crate::NodeRef::Hot(rn)) = item else {
                return Err(MaskCodecError::UnexpectedFieldType {
                    message: "MaskTreeNode",
                    field_number: 3,
                });
            };
            let start = match rn.get_field(1) {
                None => 0u64,
                Some(crate::FieldValue::Scalar(crate::Scalar::Uint64(v))) => *v,
                Some(_) => {
                    return Err(MaskCodecError::UnexpectedFieldType {
                        message: "MaskByteRangeEntry",
                        field_number: 1,
                    });
                }
            };
            let end = match rn.get_field(2) {
                None => None,
                Some(crate::FieldValue::Scalar(crate::Scalar::Uint64(v))) => Some(*v),
                Some(_) => {
                    return Err(MaskCodecError::UnexpectedFieldType {
                        message: "MaskByteRangeEntry",
                        field_number: 2,
                    });
                }
            };
            let ann = match rn.get_field(3) {
                None => A::zero(),
                Some(crate::FieldValue::Bytes(b)) => decode_ann(b)?,
                Some(_) => {
                    return Err(MaskCodecError::UnexpectedFieldType {
                        message: "MaskByteRangeEntry",
                        field_number: 3,
                    });
                }
            };
            let br = ByteRange::new(start, end);
            if br.is_empty() {
                return Err(MaskCodecError::InvalidRange { start, end });
            }
            add_byte_range_entry(&mut byte_ranges, br, &ann);
        }
    }
    Ok(MaskNode {
        local,
        fields,
        byte_ranges,
    })
}

fn decode_slot_from_proto<A: MaskAnnotation>(
    node: &crate::ProtoNode,
    decode_ann: &impl Fn(&[u8]) -> Result<A, MaskCodecError>,
) -> Result<FieldSlot<A>, MaskCodecError> {
    let mut slot = FieldSlot::default();
    if let Some(v) = node.get_field(1) {
        match v {
            crate::FieldValue::Message(crate::NodeRef::Hot(n)) => {
                let wn = decode_mask_node_from_proto(n, decode_ann)?;
                if !wn.is_empty() {
                    slot.whole = Some(Box::new(wn));
                }
            }
            crate::FieldValue::Message(crate::NodeRef::Cold(_)) => {
                return Err(MaskCodecError::ColdNode);
            }
            _ => {
                return Err(MaskCodecError::UnexpectedFieldType {
                    message: "MaskFieldSlot",
                    field_number: 1,
                });
            }
        }
    }
    if let Some(v) = node.get_field(2) {
        let crate::FieldValue::Map(m) = v else {
            return Err(MaskCodecError::UnexpectedFieldType {
                message: "MaskFieldSlot",
                field_number: 2,
            });
        };
        for (k, mv) in m.iter() {
            let MapKey::Uint(idx) = k else {
                return Err(MaskCodecError::UnexpectedFieldType {
                    message: "MaskFieldSlot",
                    field_number: 2,
                });
            };
            let idx_usize =
                usize::try_from(*idx).map_err(|_| MaskCodecError::UnexpectedFieldType {
                    message: "MaskFieldSlot",
                    field_number: 2,
                })?;
            let child_node = match mv {
                crate::FieldValue::Message(crate::NodeRef::Hot(n)) => {
                    decode_mask_node_from_proto(n, decode_ann)?
                }
                crate::FieldValue::Message(crate::NodeRef::Cold(_)) => {
                    return Err(MaskCodecError::ColdNode);
                }
                _ => {
                    return Err(MaskCodecError::UnexpectedFieldType {
                        message: "MaskFieldSlot",
                        field_number: 2,
                    });
                }
            };
            if !child_node.is_empty() {
                slot.indices.insert(idx_usize, child_node);
            }
        }
    }
    if let Some(v) = node.get_field(3) {
        let crate::FieldValue::Repeated(list) = v else {
            return Err(MaskCodecError::UnexpectedFieldType {
                message: "MaskFieldSlot",
                field_number: 3,
            });
        };
        for item in list.iter() {
            let entry = match item {
                crate::FieldValue::Message(crate::NodeRef::Hot(n)) => n,
                crate::FieldValue::Message(crate::NodeRef::Cold(_)) => {
                    return Err(MaskCodecError::ColdNode);
                }
                _ => {
                    return Err(MaskCodecError::UnexpectedFieldType {
                        message: "MaskFieldSlot",
                        field_number: 3,
                    });
                }
            };
            let start = match entry.get_field(1) {
                Some(crate::FieldValue::Scalar(crate::Scalar::Uint64(s))) => *s,
                None => 0,
                _ => {
                    return Err(MaskCodecError::UnexpectedFieldType {
                        message: "MaskRangeEntry",
                        field_number: 1,
                    });
                }
            };
            let end_opt = match entry.get_field(2) {
                None => None,
                Some(crate::FieldValue::Scalar(crate::Scalar::Uint64(e))) => Some(*e),
                _ => {
                    return Err(MaskCodecError::UnexpectedFieldType {
                        message: "MaskRangeEntry",
                        field_number: 2,
                    });
                }
            };
            if let Some(e) = end_opt
                && e <= start
            {
                return Err(MaskCodecError::InvalidRange {
                    start,
                    end: end_opt,
                });
            }
            let start_usize = usize::try_from(start).map_err(|_| MaskCodecError::InvalidRange {
                start,
                end: end_opt,
            })?;
            let end_usize = match end_opt {
                None => None,
                Some(e) => Some(
                    usize::try_from(e).map_err(|_| MaskCodecError::InvalidRange {
                        start,
                        end: end_opt,
                    })?,
                ),
            };
            let child_node = match entry.get_field(3) {
                Some(crate::FieldValue::Message(crate::NodeRef::Hot(n))) => {
                    decode_mask_node_from_proto(n, decode_ann)?
                }
                Some(crate::FieldValue::Message(crate::NodeRef::Cold(_))) => {
                    return Err(MaskCodecError::ColdNode);
                }
                _ => {
                    return Err(MaskCodecError::UnexpectedFieldType {
                        message: "MaskRangeEntry",
                        field_number: 3,
                    });
                }
            };
            if !child_node.is_empty() {
                slot.index_ranges
                    .push((IndexRange::new(start_usize, end_usize), child_node));
            }
        }
        slot.index_ranges.sort_by_key(|(r, _)| *r);
    }
    for key_field in [4u32, 5, 6, 8] {
        if let Some(v) = node.get_field(key_field) {
            let crate::FieldValue::Map(m) = v else {
                return Err(MaskCodecError::UnexpectedFieldType {
                    message: "MaskFieldSlot",
                    field_number: key_field,
                });
            };
            for (k, mv) in m.iter() {
                let child_node = match mv {
                    crate::FieldValue::Message(crate::NodeRef::Hot(n)) => {
                        decode_mask_node_from_proto(n, decode_ann)?
                    }
                    crate::FieldValue::Message(crate::NodeRef::Cold(_)) => {
                        return Err(MaskCodecError::ColdNode);
                    }
                    _ => {
                        return Err(MaskCodecError::UnexpectedFieldType {
                            message: "MaskFieldSlot",
                            field_number: key_field,
                        });
                    }
                };
                if !child_node.is_empty() {
                    slot.keys.insert(k.clone(), child_node);
                }
            }
        }
    }
    Ok(slot)
}

// ── Hybrid O(1) / O(E) Admission Path Overlap Check ─────────────────────────

/// Hybrid conflict detector for a Diff's write paths (including `[i..∞)` list-shift ranges):
/// - **Shallow whole-field fast path:** single `u128` bitmask (`1..=128`) with zero allocations.
/// - **Small Diff (`E <= 48`):** stack-only pairwise comparison with zero heap allocation.
/// - **Large Diff (`E > 48`):** $O(E)$ incremental [`MaskTree<Presence>`] check eliminating the
///   $O(E^2)$ quadratic cliff.
pub fn has_path_overlap(paths: &[FieldPath]) -> bool {
    if paths.len() <= 1 {
        return false;
    }

    // Fast path 1: all single-step whole fields in 1..=128 -> single u128 bitmask!
    let mut seen_bits = 0u128;
    let mut all_shallow_whole = true;
    for path in paths {
        let steps = path.steps();
        if steps.len() == 1
            && (1..=128).contains(&steps[0].field_number)
            && matches!(steps[0].subscript, None | Some(Subscript::Wildcard))
        {
            let bit = 1u128 << (steps[0].field_number - 1);
            if (seen_bits & bit) != 0 {
                return true;
            }
            seen_bits |= bit;
        } else {
            all_shallow_whole = false;
            break;
        }
    }
    if all_shallow_whole {
        return false;
    }

    // Fast path 2: small Diff (E <= 48) -> zero-allocation pairwise scan.
    const SMALL_DIFF_THRESHOLD: usize = 48;
    if paths.len() <= SMALL_DIFF_THRESHOLD {
        for i in 1..paths.len() {
            for j in 0..i {
                if paths_overlap_pair(&paths[i], &paths[j]) {
                    return true;
                }
            }
        }
        return false;
    }

    // General path (E > 48): O(E) incremental MaskTree<Presence>.
    let mut seen: MaskTree<Presence> = MaskTree::new();
    for path in paths {
        if seen.collect_intersecting(path).is_present() {
            return true;
        }
        seen.insert(path, Presence::PRESENT);
    }
    false
}

fn paths_overlap_pair(a: &FieldPath, b: &FieldPath) -> bool {
    if path_has_empty_range(a) || path_has_empty_range(b) {
        return false;
    }
    for (x, y) in a.steps().iter().zip(b.steps().iter()) {
        if x.field_number != y.field_number {
            return false;
        }
        match (&x.subscript, &y.subscript) {
            (None, _)
            | (_, None)
            | (Some(Subscript::Wildcard), _)
            | (_, Some(Subscript::Wildcard)) => {}
            (Some(Subscript::Index(i)), Some(Subscript::Index(j))) => {
                if i != j {
                    return false;
                }
            }
            (Some(Subscript::Key(k1)), Some(Subscript::Key(k2))) => {
                if k1 != k2 {
                    return false;
                }
            }
            (Some(Subscript::Range(r)), Some(Subscript::Index(i)))
            | (Some(Subscript::Index(i)), Some(Subscript::Range(r))) => {
                if let Some(ir) = IndexRange::from_subscript_range(*r)
                    && !ir.contains(*i)
                {
                    return false;
                }
            }
            (Some(Subscript::Range(r1)), Some(Subscript::Range(r2))) => {
                if let (Some(ir1), Some(ir2)) = (
                    IndexRange::from_subscript_range(*r1),
                    IndexRange::from_subscript_range(*r2),
                ) && !ir1.overlaps(ir2)
                {
                    return false;
                }
            }
            _ => return false,
        }
    }
    true
}
