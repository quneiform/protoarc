// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Multidimensional Morton (Z-order) encoding, exact gap-prioritized box-to-range decomposition,
//! `OrderedMapView` query execution with scan diagnostics, and verifiable `MortonBoxProof`
//! construction/verification (`0.5.6`).
//!
//! Built directly on top of [`OrderedKey`], [`OrderedMapView`], [`OrderedProtoMap`], and
//! [`OrderedRangeProof`] with zero wire-format or `StorageProvider` changes.
//!
//! ## Workload Guidance
//! - **Best for (Morton sweet spot):** 2D–4D roughly balanced bounding-box queries where multiple
//!   axes are simultaneously selective (e.g., `(timestamp, price_tick)` market windows or
//!   `(venue, timestamp, price)` orderbook slices).
//! - **Avoid / use 1D [`OrderedKey`] instead:** pure 1D temporal queries (`timestamp in [t0, t1]`
//!   with all prices), `predecessor`/`lower_bound` lookups, or extreme elongated strips where one
//!   axis dominates (a 1D composite key answers those in 1 contiguous range with 0 false-positive
//!   scans).

use std::cmp::Ordering;
use std::collections::BinaryHeap;
use std::ops::Bound;

use bytes::Bytes;
use protoarc_rule::{HasherAlg, TreeHash};

use crate::node::ArcError;
use crate::ordered::{
    OrderedKey, OrderedMapView, OrderedProtoMap, OrderedRangeProof, next_prefix_bound,
    verify_ordered_range_proof,
};

/// Convert a signed `i64` coordinate into an order-preserving `u64` (`i64::MIN -> 0`).
#[inline]
pub const fn morton_signed_coord(v: i64) -> u64 {
    (v as u64) ^ (1u64 << 63)
}

/// Inverse of [`morton_signed_coord`].
#[inline]
pub const fn morton_unsign_coord(v: u64) -> i64 {
    (v ^ (1u64 << 63)) as i64
}

// ---------------------------------------------------------------------------
// Exact 256-Bit Unsigned Arithmetic (Supports Exact 2D, 3D, and 4D u64 Keys)
// ---------------------------------------------------------------------------

/// Big-endian 256-bit unsigned integer (`limbs[0]` is most significant).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
struct U256([u64; 4]);

impl U256 {
    const ZERO: Self = Self([0, 0, 0, 0]);
    const ONE: Self = Self([0, 0, 0, 1]);

    fn from_be_bytes(bytes: &[u8]) -> Self {
        debug_assert!(bytes.len() <= 32);
        let mut buf = [0u8; 32];
        let start = 32 - bytes.len();
        buf[start..].copy_from_slice(bytes);
        Self([
            u64::from_be_bytes(buf[0..8].try_into().unwrap()),
            u64::from_be_bytes(buf[8..16].try_into().unwrap()),
            u64::from_be_bytes(buf[16..24].try_into().unwrap()),
            u64::from_be_bytes(buf[24..32].try_into().unwrap()),
        ])
    }

    fn checked_add_one(self) -> Option<Self> {
        let mut out = self.0;
        for limb in out.iter_mut().rev() {
            let (next, overflow) = limb.overflowing_add(1);
            *limb = next;
            if !overflow {
                return Some(Self(out));
            }
        }
        None
    }

    fn sub(self, rhs: Self) -> Self {
        let mut out = [0u64; 4];
        let mut borrow = 0u64;
        for i in (0..4).rev() {
            let (d1, b1) = self.0[i].overflowing_sub(rhs.0[i]);
            let (d2, b2) = d1.overflowing_sub(borrow);
            out[i] = d2;
            borrow = u64::from(b1 || b2);
        }
        debug_assert_eq!(borrow, 0, "U256::sub underflow");
        Self(out)
    }

    fn sub_one(self) -> Self {
        self.sub(Self::ONE)
    }

    fn mul_u64(self, rhs: u64) -> Self {
        let mut out = [0u64; 4];
        let mut carry = 0u128;
        let rhs128 = rhs as u128;
        for i in (0..4).rev() {
            let prod = (self.0[i] as u128) * rhs128 + carry;
            out[i] = prod as u64;
            carry = prod >> 64;
        }
        debug_assert_eq!(carry, 0, "U256::mul_u64 overflow");
        Self(out)
    }

    /// Multiply by `2^64` (shift left by one limb).
    fn shl_64(self) -> Self {
        debug_assert_eq!(self.0[0], 0, "U256::shl_64 overflow");
        Self([self.0[1], self.0[2], self.0[3], 0])
    }
}

// ---------------------------------------------------------------------------
// Bit-Interleaved Morton Key Codecs (`D` in 1..=4, 64 bits per coordinate)
// ---------------------------------------------------------------------------

/// Encode `D` unsigned 64-bit coordinates (`1 <= D <= 4`) into an MSB-first big-endian
/// bit-interleaved Morton (Z-order) byte key of length `8 * D`.
///
/// Bit layout (MSB to LSB): for coordinate bit `b` from `63` down to `0`, for dimension `d` from
/// `0` to `D - 1`, emit bit `(coords[d] >> b) & 1`.
///
/// Monotonicity invariant: if `a[d] <= b[d]` for every `d`, then
/// `morton_encode(a) <= morton_encode(b)`.
pub fn morton_encode<const D: usize>(coords: [u64; D]) -> Vec<u8> {
    assert!((1..=4).contains(&D), "Morton dimension D must be in 1..=4");
    let mut out = vec![0u8; D * 8];
    let mut z_bit = 0usize;
    for b in (0..64).rev() {
        for &coord in &coords {
            if ((coord >> b) & 1) != 0 {
                let byte_idx = z_bit / 8;
                let bit_in_byte = 7 - (z_bit % 8);
                out[byte_idx] |= 1u8 << bit_in_byte;
            }
            z_bit += 1;
        }
    }
    out
}

/// Decode the leading `8 * D` bytes of a Morton key (or suffixed Morton key) back into
/// `D` unsigned 64-bit coordinates. Returns `None` if `bytes.len() < 8 * D`.
pub fn morton_decode<const D: usize>(bytes: &[u8]) -> Option<[u64; D]> {
    assert!((1..=4).contains(&D), "Morton dimension D must be in 1..=4");
    if bytes.len() < D * 8 {
        return None;
    }
    let mut coords = [0u64; D];
    let mut z_bit = 0usize;
    for b in (0..64).rev() {
        for coord in &mut coords {
            let byte_idx = z_bit / 8;
            let bit_in_byte = 7 - (z_bit % 8);
            if ((bytes[byte_idx] >> bit_in_byte) & 1) != 0 {
                *coord |= 1u64 << b;
            }
            z_bit += 1;
        }
    }
    Some(coords)
}

/// Encode `D` coordinates plus a big-endian `u64` tie-breaker suffix (length `8 * D + 8`),
/// allowing multiple records at the exact same multidimensional coordinate without key collision.
pub fn morton_encode_with_tie<const D: usize>(coords: [u64; D], tie: u64) -> Vec<u8> {
    let mut out = morton_encode(coords);
    out.extend_from_slice(&tie.to_be_bytes());
    out
}

/// Decode a suffixed Morton key of length `8 * D + 8` into `(coords, tie)`.
pub fn morton_decode_with_tie<const D: usize>(bytes: &[u8]) -> Option<([u64; D], u64)> {
    let prefix_len = D * 8;
    if bytes.len() != prefix_len + 8 {
        return None;
    }
    let coords = morton_decode::<D>(&bytes[..prefix_len])?;
    let tie = u64::from_be_bytes(bytes[prefix_len..prefix_len + 8].try_into().ok()?);
    Some((coords, tie))
}

/// Convenience constructors on [`OrderedKey`] for 2D/3D/4D Morton keys.
impl OrderedKey {
    /// Encode `D` unsigned 64-bit coordinates (`1 <= D <= 4`) as a Morton Z-order [`OrderedKey`].
    pub fn from_morton<const D: usize>(coords: [u64; D]) -> Self {
        Self::from_bytes(morton_encode(coords))
    }

    /// Encode `D` signed 64-bit coordinates as a Morton Z-order [`OrderedKey`].
    pub fn from_morton_signed<const D: usize>(coords: [i64; D]) -> Self {
        let unsigned = coords.map(morton_signed_coord);
        Self::from_bytes(morton_encode(unsigned))
    }

    /// Encode `D` unsigned 64-bit coordinates plus a `u64` tie-breaker suffix.
    pub fn from_morton_with_tie<const D: usize>(coords: [u64; D], tie: u64) -> Self {
        Self::from_bytes(morton_encode_with_tie(coords, tie))
    }

    /// Encode `D` signed 64-bit coordinates plus a `u64` tie-breaker suffix.
    pub fn from_morton_signed_with_tie<const D: usize>(coords: [i64; D], tie: u64) -> Self {
        let unsigned = coords.map(morton_signed_coord);
        Self::from_bytes(morton_encode_with_tie(unsigned, tie))
    }

    /// Decode the leading `8 * D` Morton coordinates from raw key bytes.
    pub fn decode_morton<const D: usize>(bytes: &[u8]) -> Option<[u64; D]> {
        morton_decode::<D>(bytes)
    }
}

// ---------------------------------------------------------------------------
// Axis-Aligned Bounding Box & Exact Gap-Prioritized Z-Range Decomposition
// ---------------------------------------------------------------------------

/// Inclusive axis-aligned `D`-dimensional query box (`min[d] <= p[d] <= max[d]` for all `d`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MortonBox<const D: usize> {
    pub min: [u64; D],
    pub max: [u64; D],
}

impl<const D: usize> MortonBox<D> {
    /// Construct an inclusive `D`-dimensional query box (`1 <= D <= 4`).
    /// Returns `None` if `min[d] > max[d]` for any dimension `d`.
    pub fn new(min: [u64; D], max: [u64; D]) -> Option<Self> {
        assert!((1..=4).contains(&D), "Morton dimension D must be in 1..=4");
        for d in 0..D {
            if min[d] > max[d] {
                return None;
            }
        }
        Some(Self { min, max })
    }

    /// Construct an inclusive query box over signed `i64` coordinates.
    pub fn new_signed(min: [i64; D], max: [i64; D]) -> Option<Self> {
        Self::new(min.map(morton_signed_coord), max.map(morton_signed_coord))
    }

    /// Returns `true` iff `coords` lies inside this inclusive box.
    #[inline]
    pub fn contains(&self, coords: [u64; D]) -> bool {
        for (d, &c) in coords.iter().enumerate() {
            if c < self.min[d] || c > self.max[d] {
                return false;
            }
        }
        true
    }

    /// Decompose this `D`-dimensional query box into at most `max_ranges.max(1)` disjoint,
    /// coalesced, ascending Z-order byte ranges covering **100% of points in the box**.
    ///
    /// Uses exact gap-prioritized binary partitioning along the most significant differing Z-bit
    /// of the sub-box with the largest number of wasted (out-of-box) Z-codes. Touching Z-ranges
    /// (`prev.end + 1 == next.start`) are coalesced to minimize seeks.
    ///
    /// Deterministic across platforms: ties in wasted Z-codes break by `z_lo`.
    pub fn decompose_ranges(&self, max_ranges: usize) -> Vec<MortonZRange> {
        let budget = max_ranges.max(1);
        let root = SubBox::new(self.min, self.max);
        let mut exact_boxes = Vec::new();
        let mut heap = BinaryHeap::new();

        if root.wasted == U256::ZERO {
            exact_boxes.push(root);
        } else {
            heap.push(root);
        }

        while heap.len() + exact_boxes.len() < budget {
            let Some(cur) = heap.pop() else {
                break;
            };
            if cur.wasted == U256::ZERO {
                exact_boxes.push(cur);
                break;
            }
            let (left, right) = cur.split_highest_z_bit();
            for child in [left, right] {
                if child.wasted == U256::ZERO {
                    exact_boxes.push(child);
                } else {
                    heap.push(child);
                }
            }
        }

        let mut all = exact_boxes;
        all.extend(heap);
        all.sort_unstable_by_key(|b| b.z_lo);

        let mut ranges: Vec<MortonZRange> = Vec::with_capacity(all.len());
        let mut prev_hi: Option<U256> = None;

        for b in all {
            if let (Some(p_hi), Some(last)) = (prev_hi, ranges.last_mut())
                && p_hi.checked_add_one() == Some(b.z_lo)
            {
                last.end = b.end_bytes;
                prev_hi = Some(b.z_hi);
                continue;
            }
            prev_hi = Some(b.z_hi);
            ranges.push(MortonZRange {
                start: b.start_bytes,
                end: b.end_bytes,
            });
        }

        ranges
    }
}

/// One inclusive Z-order prefix range `[start, end]` emitted by [`MortonBox::decompose_ranges`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MortonZRange {
    pub start: Vec<u8>,
    pub end: Vec<u8>,
}

impl MortonZRange {
    /// Convert this inclusive Z-prefix range into `(start, exclusive_end)` bounds suitable for
    /// [`OrderedMapView::range`], covering BOTH bare Morton keys (`8 * D` bytes) AND suffixed
    /// Morton keys (`8 * D + suffix` bytes).
    pub fn range_bounds(&self) -> (Vec<u8>, Option<Vec<u8>>) {
        (self.start.clone(), next_prefix_bound(&self.end))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct SubBox<const D: usize> {
    lo: [u64; D],
    hi: [u64; D],
    start_bytes: Vec<u8>,
    end_bytes: Vec<u8>,
    z_lo: U256,
    z_hi: U256,
    wasted: U256,
}

impl<const D: usize> SubBox<D> {
    fn new(lo: [u64; D], hi: [u64; D]) -> Self {
        let start_bytes = morton_encode(lo);
        let end_bytes = morton_encode(hi);
        let z_lo = U256::from_be_bytes(&start_bytes);
        let z_hi = U256::from_be_bytes(&end_bytes);
        let wasted = compute_wasted(&lo, &hi, z_lo, z_hi);
        Self {
            lo,
            hi,
            start_bytes,
            end_bytes,
            z_lo,
            z_hi,
            wasted,
        }
    }

    /// Split on the most significant Z-bit where `lo` and `hi` differ.
    fn split_highest_z_bit(&self) -> (Self, Self) {
        let mut best_dim = 0usize;
        let mut best_bit: Option<u32> = None;
        for d in 0..D {
            let diff = self.lo[d] ^ self.hi[d];
            if diff != 0 {
                let bit = 63 - diff.leading_zeros();
                if best_bit.is_none_or(|b| bit > b) {
                    best_bit = Some(bit);
                    best_dim = d;
                }
            }
        }
        let bit = best_bit.expect("SubBox with wasted > 0 must differ in at least one coordinate");
        let low_mask = (1u64 << bit) - 1;
        let mid = self.hi[best_dim] & !low_mask;
        debug_assert!(self.lo[best_dim] < mid && mid <= self.hi[best_dim]);

        let mut left_hi = self.hi;
        left_hi[best_dim] = mid - 1;
        let mut right_lo = self.lo;
        right_lo[best_dim] = mid;

        (Self::new(self.lo, left_hi), Self::new(right_lo, self.hi))
    }
}

impl<const D: usize> Ord for SubBox<D> {
    fn cmp(&self, other: &Self) -> Ordering {
        self.wasted
            .cmp(&other.wasted)
            // Deterministic tie-breaker on disjoint sub-boxes (lower `z_lo` first on max-heap).
            .then_with(|| other.z_lo.cmp(&self.z_lo))
    }
}

impl<const D: usize> PartialOrd for SubBox<D> {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

fn compute_wasted<const D: usize>(lo: &[u64; D], hi: &[u64; D], z_lo: U256, z_hi: U256) -> U256 {
    // Full space `[0, u64::MAX]^D` covers every possible Z-code with zero waste.
    if (0..D).all(|d| lo[d] == 0 && hi[d] == u64::MAX) {
        return U256::ZERO;
    }
    let span_minus_1 = z_hi.sub(z_lo);
    let mut vol = U256::ONE;
    for d in 0..D {
        let diff = hi[d] - lo[d];
        if diff == u64::MAX {
            vol = vol.shl_64();
        } else {
            vol = vol.mul_u64(diff + 1);
        }
    }
    let vol_minus_1 = vol.sub_one();
    span_minus_1.sub(vol_minus_1)
}

// ---------------------------------------------------------------------------
// Query Execution & Diagnostics Over Any `OrderedMapView` (`OrderedProtoMap` or `OrderedReader`)
// ---------------------------------------------------------------------------

/// Scan efficiency diagnostics returned by Morton box queries and verified box proofs.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MortonQueryStats {
    /// Number of coalesced Z-order byte ranges issued against the underlying `OrderedMapView`.
    pub z_ranges_scanned: usize,
    /// Total key-value entries scanned across all Z-ranges before exact box post-filtering.
    pub candidates_scanned: usize,
    /// Exact entries lying inside the queried `MortonBox`.
    pub exact_matches: usize,
    /// Entries scanned inside Z-ranges that fell outside the `MortonBox` and were filtered out.
    pub false_positive_scans: usize,
}

/// Multidimensional spatial range query interface (`1 <= D <= 4`).
///
/// Blanket-implemented for every [`OrderedMapView`] via Morton (Z-order) box decomposition, so
/// [`OrderedProtoMap`], native [`OrderedIndexView`](crate::ordered::OrderedIndexView), lazy
/// [`ColdOrderedView`](crate::ordered::ColdOrderedView), auto-dispatching
/// [`SnapshotOrderedView`](crate::ordered::SnapshotOrderedView), and stacked
/// [`LayeredOrderedView`](crate::ordered::LayeredOrderedView) all provide spatial queries
/// automatically.
pub trait SpatialIndexView<const D: usize> {
    type Error;

    fn query_box(
        &self,
        query: &MortonBox<D>,
        max_ranges: usize,
    ) -> Result<MortonQueryResult, Self::Error>;
}

impl<const D: usize, V: OrderedMapView + ?Sized> SpatialIndexView<D> for V {
    type Error = V::Error;

    fn query_box(
        &self,
        query: &MortonBox<D>,
        max_ranges: usize,
    ) -> Result<MortonQueryResult, Self::Error> {
        query_morton_box(self, query, max_ranges)
    }
}

/// Output of a multidimensional Morton box query.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MortonQueryResult {
    pub entries: Vec<(Vec<u8>, Bytes)>,
    pub stats: MortonQueryStats,
}

/// Execute an exact `D`-dimensional [`MortonBox`] query over any [`OrderedMapView`]
/// (`OrderedProtoMap` OR provider-native `OrderedIndexView<RedbSnapshot>`).
///
/// Guarantees 100% recall and 100% precision regardless of `max_ranges`: `max_ranges` trades off
/// seek count (`z_ranges_scanned`) against post-filtered candidate reads (`false_positive_scans`).
pub fn query_morton_box<const D: usize, V: OrderedMapView + ?Sized>(
    view: &V,
    query: &MortonBox<D>,
    max_ranges: usize,
) -> Result<MortonQueryResult, V::Error> {
    let ranges = query.decompose_ranges(max_ranges);
    let mut entries = Vec::new();
    let mut stats = MortonQueryStats {
        z_ranges_scanned: ranges.len(),
        ..Default::default()
    };

    for r in &ranges {
        let (start, end_opt) = r.range_bounds();
        let end_bound = match end_opt.as_deref() {
            Some(upper) => Bound::Excluded(upper),
            None => Bound::Unbounded,
        };
        let chunk = view.range(Bound::Included(&start), end_bound)?;
        for (k, v) in chunk {
            stats.candidates_scanned += 1;
            if morton_decode::<D>(&k).is_some_and(|coords| query.contains(coords)) {
                stats.exact_matches += 1;
                entries.push((k, v));
            } else {
                stats.false_positive_scans += 1;
            }
        }
    }

    Ok(MortonQueryResult { entries, stats })
}

// ---------------------------------------------------------------------------
// Verifiable Multidimensional Range Proofs (`MortonBoxProof`)
// ---------------------------------------------------------------------------

/// Self-contained cryptographic inclusion + completeness proof for a `D`-dimensional
/// [`MortonBox`] query against a single 32-byte [`OrderedProtoMap`] root `TreeHash`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MortonBoxProof<const D: usize> {
    pub max_ranges: usize,
    pub range_proofs: Vec<OrderedRangeProof>,
}

impl OrderedProtoMap {
    /// Construct a cryptographic inclusion + completeness proof for all points in `query`
    /// using at most `max_ranges.max(1)` decomposed Z-ranges.
    pub fn prove_morton_box<const D: usize>(
        &self,
        query: &MortonBox<D>,
        max_ranges: usize,
        alg: &dyn HasherAlg,
    ) -> Result<MortonBoxProof<D>, ArcError> {
        let budget = max_ranges.max(1);
        let ranges = query.decompose_ranges(budget);
        let mut range_proofs = Vec::with_capacity(ranges.len());
        for r in &ranges {
            let (start, end_opt) = r.range_bounds();
            let end_bound = match end_opt.as_deref() {
                Some(upper) => Bound::Excluded(upper),
                None => Bound::Unbounded,
            };
            range_proofs.push(self.prove_range(Bound::Included(&start), end_bound, alg)?);
        }
        Ok(MortonBoxProof {
            max_ranges: budget,
            range_proofs,
        })
    }
}

impl<R: crate::provider::BlockReader + ?Sized> crate::ordered::ColdOrderedView<'_, R> {
    /// Construct a cryptographic inclusion + completeness proof for all points in `query` directly
    /// from cold `PA3B` blocks (or a [`crate::ordered::FoldedBlockReader`] across splits) without
    /// hydrating untouched subtrees.
    pub fn prove_morton_box<const D: usize>(
        &self,
        query: &MortonBox<D>,
        max_ranges: usize,
    ) -> Result<MortonBoxProof<D>, ArcError> {
        let budget = max_ranges.max(1);
        let ranges = query.decompose_ranges(budget);
        let mut range_proofs = Vec::with_capacity(ranges.len());
        for r in &ranges {
            let (start, end_opt) = r.range_bounds();
            let end_bound = match end_opt.as_deref() {
                Some(upper) => Bound::Excluded(upper),
                None => Bound::Unbounded,
            };
            range_proofs.push(self.prove_range(Bound::Included(&start), end_bound)?);
        }
        Ok(MortonBoxProof {
            max_ranges: budget,
            range_proofs,
        })
    }
}

/// Construct a cryptographic `D`-dimensional [`MortonBoxProof`] directly from a cold (or folded
/// multi-split) `PA3B` root over any [`crate::provider::BlockReader`], verifiable offline via
/// [`verify_morton_box_proof`].
pub fn prove_cold_morton_box<const D: usize, R: crate::provider::BlockReader + ?Sized>(
    root: TreeHash,
    query: &MortonBox<D>,
    max_ranges: usize,
    reader: &R,
    alg: &dyn HasherAlg,
    opts: &crate::store::DecodeOptions,
) -> Result<MortonBoxProof<D>, ArcError> {
    let view = crate::ordered::ColdOrderedView::new(root, alg, reader, *opts);
    view.prove_morton_box(query, max_ranges)
}

/// Verify a [`MortonBoxProof`] against `expected_root` for `query` under `alg`.
///
/// Re-derives the canonical Z-ranges deterministically from `(query, proof.max_ranges)`, checks
/// Merkle root equality and completeness of every constituent [`OrderedRangeProof`], and
/// post-filters to the exact entries lying inside `query`.
pub fn verify_morton_box_proof<const D: usize>(
    expected_root: TreeHash,
    query: &MortonBox<D>,
    proof: &MortonBoxProof<D>,
    alg: &dyn HasherAlg,
) -> Result<MortonQueryResult, ArcError> {
    if proof.max_ranges == 0 {
        return Err(ArcError::DecodeBlock(
            "MortonBoxProof max_ranges must be >= 1".into(),
        ));
    }
    let ranges = query.decompose_ranges(proof.max_ranges);
    if proof.range_proofs.len() != ranges.len() {
        return Err(ArcError::DecodeBlock(format!(
            "MortonBoxProof range count mismatch: expected {}, got {}",
            ranges.len(),
            proof.range_proofs.len()
        )));
    }

    let mut entries = Vec::new();
    let mut stats = MortonQueryStats {
        z_ranges_scanned: ranges.len(),
        ..Default::default()
    };

    for (r, rp) in ranges.iter().zip(&proof.range_proofs) {
        let (start, end_opt) = r.range_bounds();
        let end_bound = match end_opt.as_deref() {
            Some(upper) => Bound::Excluded(upper),
            None => Bound::Unbounded,
        };
        let verified =
            verify_ordered_range_proof(expected_root, Bound::Included(&start), end_bound, rp, alg)?;
        for (k, v) in verified {
            stats.candidates_scanned += 1;
            if morton_decode::<D>(&k).is_some_and(|coords| query.contains(coords)) {
                stats.exact_matches += 1;
                entries.push((k, v));
            } else {
                stats.false_positive_scans += 1;
            }
        }
    }

    Ok(MortonQueryResult { entries, stats })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn morton_roundtrip_and_monotonicity_2d_3d_4d() {
        let pts_2d = [
            [0u64, 0],
            [0, 1],
            [1, 0],
            [1, 1],
            [42, 99],
            [u64::MAX / 2, u64::MAX / 3],
            [u64::MAX, u64::MAX],
        ];
        for p in pts_2d {
            let enc = morton_encode(p);
            assert_eq!(enc.len(), 16);
            assert_eq!(morton_decode::<2>(&enc), Some(p));
            let with_tie = morton_encode_with_tie(p, 0xDEAD_BEEF);
            assert_eq!(
                morton_decode_with_tie::<2>(&with_tie),
                Some((p, 0xDEAD_BEEF))
            );
        }

        // Component-wise monotonicity: a <= b => z(a) <= z(b).
        for x1 in 0u64..8 {
            for y1 in 0u64..8 {
                let z1 = morton_encode([x1, y1]);
                for x2 in x1..8 {
                    for y2 in y1..8 {
                        let z2 = morton_encode([x2, y2]);
                        assert!(z1 <= z2);
                    }
                }
            }
        }

        // 3D and 4D round-trips including boundary values.
        let p3 = [123_456_789u64, u64::MAX, 0];
        assert_eq!(morton_decode::<3>(&morton_encode(p3)), Some(p3));
        let p4 = [u64::MAX, 0, 1u64 << 63, 42];
        assert_eq!(morton_decode::<4>(&morton_encode(p4)), Some(p4));

        // Signed coordinate ordering: MIN < -1 < 0 < 1 < MAX.
        let s = [i64::MIN, -100, -1, 0, 1, 100, i64::MAX];
        for pair in s.windows(2) {
            assert!(morton_signed_coord(pair[0]) < morton_signed_coord(pair[1]));
            assert_eq!(morton_unsign_coord(morton_signed_coord(pair[0])), pair[0]);
        }
    }

    #[test]
    fn decompose_covers_full_space_and_exact_small_boxes() {
        // Full 4D space edge case (2^256 points -> 1 exact range, zero overflow).
        let full4 = MortonBox::new([0; 4], [u64::MAX; 4]).unwrap();
        let r4 = full4.decompose_ranges(16);
        assert_eq!(r4.len(), 1);
        assert_eq!(r4[0].start, vec![0u8; 32]);
        assert_eq!(r4[0].end, vec![0xFFu8; 32]);

        // Coalescing example: [0..=1] x [0..=2] has 6 points (z in {0,1,2,3,4,6}).
        // Exact decomposition coalesces [0..3] + [4..4] -> {[0..4], [6..6]} (2 ranges).
        let b = MortonBox::new([0, 0], [1, 2]).unwrap();
        let r = b.decompose_ranges(8);
        assert_eq!(r.len(), 2);
        assert_eq!(morton_decode::<2>(&r[0].start), Some([0, 0]));
        assert_eq!(morton_decode::<2>(&r[0].end), Some([0, 2])); // z = 4
        assert_eq!(morton_decode::<2>(&r[1].start), Some([1, 2])); // z = 6
        assert_eq!(morton_decode::<2>(&r[1].end), Some([1, 2])); // z = 6
    }
}
