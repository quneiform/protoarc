// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::collections::BTreeMap;
use std::ops::Range;

use protoarc_tree::{
    ArcError, ByteRange, CommittedMaskTreeMeta, FieldByteRangeProof, FieldPath, HasherAlg,
    ProtoArc, RegionMask, TreeHash,
};

/// Bits of the `bytes` values of one tree.
///
/// A value's bits are numbered from its first byte on. What comes after the last byte is part of the
/// numbering too: a decoder that looks whether a value ends has read the bit there, and an edit that
/// changes a value's length writes everything from the shorter length on.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ByteRegion {
    /// For each value ascending ranges, with a gap between any two.
    ranges: BTreeMap<FieldPath, Vec<Range<u64>>>,
}

impl ByteRegion {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn of(value: &FieldPath, bits: Range<u64>) -> Self {
        let mut out = Self::new();
        out.add(value, bits);
        out
    }

    pub fn is_empty(&self) -> bool {
        self.ranges.is_empty()
    }

    pub fn add(&mut self, value: &FieldPath, bits: Range<u64>) {
        if bits.is_empty() {
            return;
        }
        let ranges = self.ranges.entry(value.clone()).or_default();
        // The ranges that touch the new one become one with it.
        let first = ranges.partition_point(|range| range.end < bits.start);
        let after = ranges.partition_point(|range| range.start <= bits.end);
        let joined = match ranges.get(first..after) {
            Some([one, ..]) => one.start.min(bits.start)..ranges[after - 1].end.max(bits.end),
            _ => bits,
        };
        ranges.splice(first..after, [joined]);
    }

    pub fn add_all(&mut self, other: &Self) {
        for (value, bits) in other.iter() {
            self.add(value, bits);
        }
    }

    pub fn union(&self, other: &Self) -> Self {
        let mut out = self.clone();
        out.add_all(other);
        out
    }

    pub fn intersect(&self, other: &Self) -> Self {
        let mut out = Self::new();
        for (value, ranges) in &self.ranges {
            let Some(others) = other.ranges.get(value) else {
                continue;
            };
            let (mut a, mut b) = (0, 0);
            while let (Some(x), Some(y)) = (ranges.get(a), others.get(b)) {
                out.add(value, x.start.max(y.start)..x.end.min(y.end));
                match x.end <= y.end {
                    true => a += 1,
                    false => b += 1,
                }
            }
        }
        out
    }

    /// Not for finding what a part of [`Derived`](crate::Derived) bytes does not depend on: the regions of
    /// two parts can have a bit in common. Take the difference of the parts first.
    pub fn difference(&self, other: &Self) -> Self {
        let mut out = Self::new();
        for (value, bits) in self.iter() {
            let mut from = bits.start;
            for hole in other.ranges.get(value).into_iter().flatten() {
                if hole.start >= bits.end {
                    break;
                }
                if hole.end > from {
                    out.add(value, from..hole.start.max(from));
                    from = hole.end;
                }
            }
            out.add(value, from..bits.end.max(from));
        }
        out
    }

    pub fn is_disjoint(&self, other: &Self) -> bool {
        self.intersect(other).is_empty()
    }

    pub fn contains(&self, other: &Self) -> bool {
        other.difference(self).is_empty()
    }

    pub fn iter(&self) -> impl Iterator<Item = (&FieldPath, Range<u64>)> {
        let each = |(value, ranges)| -> Vec<_> {
            let ranges: &Vec<Range<u64>> = ranges;
            ranges.iter().map(|range| (value, range.clone())).collect()
        };
        self.ranges.iter().flat_map(each)
    }

    /// How many bits.
    pub fn bits(&self) -> u64 {
        self.iter().map(|(_, bits)| bits.end - bits.start).sum()
    }

    /// The values that it has bits of, whole.
    pub fn values(&self) -> RegionMask {
        self.ranges.keys().fold(RegionMask::empty(), |all, value| {
            all.union(&RegionMask::from_path(value))
        })
    }

    /// Convert this bit-granular `ByteRegion` into a byte-granular ProtoArc 0.7 [`RegionMask`]
    /// covering `[bits.start / 8 .. bits.end.div_ceil(8))` on each addressed value path.
    ///
    /// Preserves sub-byte boundaries conservatively at byte granularity so the resulting
    /// `RegionMask` plugs directly into `MaskTree`, `FunctorDemand`, `HydrationDemand`, and
    /// `CommittedMaskTree`.
    pub fn to_region_mask(&self) -> RegionMask {
        let mut mask = RegionMask::empty();
        for (value, bits) in self.iter() {
            if bits.is_empty() {
                continue;
            }
            let byte_start = bits.start / 8;
            let byte_end = bits.end.div_ceil(8);
            let mut steps = value.steps().to_vec();
            if let Some(last) = steps.last_mut() {
                last.byte_range = Some(ByteRange::bounded(byte_start, byte_end));
                mask = mask.union(&RegionMask::from_path(&FieldPath::new(steps)));
            } else {
                mask = mask.union(&RegionMask::from_path(value));
            }
        }
        mask
    }

    /// Commit this bit-granular `ByteRegion` (projected to byte granularity via
    /// [`Self::to_region_mask`]) as a content-addressed `protoarc.CommittedMaskTree` [`ProtoArc`].
    pub fn to_committed_mask_tree(&self, meta: &CommittedMaskTreeMeta) -> ProtoArc {
        self.to_region_mask().to_proto_arc(meta)
    }

    /// Construct composed [`FieldByteRangeProof`]s against `arc` for every byte interval
    /// touched by this `ByteRegion` (supporting direct fields, lists, and promoted `Radix16V1`
    /// `MerkleMap` pages).
    pub fn prove_in(
        &self,
        arc: &ProtoArc,
        alg: &dyn HasherAlg,
    ) -> Result<Vec<FieldByteRangeProof<TreeHash>>, ArcError> {
        let mut proofs = Vec::new();
        for (value, bits) in self.iter() {
            if bits.is_empty() {
                continue;
            }
            let range = ByteRange::bounded(bits.start / 8, bits.end.div_ceil(8));
            proofs.push(arc.prove_byte_range_with(value, range, alg)?);
        }
        Ok(proofs)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::Arc;

    use protoarc_tree::{
        Bytes, FieldValue, MAP_COLLECTION_THRESHOLD, MapKey, MapScheme, MerkleMap, PathStep,
        ProtoArc, ProtoNode, RedactionMode, Sha256Alg, verify_field_byte_range_proof,
    };

    use super::*;
    use crate::{Pages, http};

    #[test]
    fn http_view_read_region_converts_to_region_mask_and_proves_over_radix16_pages() {
        let req =
            b"GET /items?a=1 HTTP/1.1\r\nHost: example.com\r\nX-Secret: top-secret-token\r\n\r\n";
        let page_size = 4096usize;
        let entries: Vec<(MapKey, FieldValue)> = (0..64u64)
            .map(|pid| {
                let mut page = vec![0u8; page_size];
                if pid == 0 {
                    page[..req.len()].copy_from_slice(req);
                }
                (MapKey::Uint(pid), FieldValue::Bytes(Bytes::from(page)))
            })
            .collect();
        let mm = MerkleMap::from_entries(entries).unwrap();
        let arc = ProtoArc::from_node(Arc::new(ProtoNode::new_with_map_scheme(
            RedactionMode::None,
            MapScheme::Radix16V1 {
                threshold: MAP_COLLECTION_THRESHOLD,
            },
            BTreeMap::from([(1u32, FieldValue::MerkleMap(Arc::new(mm)))]),
            Vec::new(),
        )));

        let pages = Pages::new(&arc, 1, page_size as u64, req.len() as u64);
        let parsed = http::request(&pages);
        let view = parsed.outcome.expect("parse http request");

        // Convert the Host header's carrier region to a ProtoArc 0.7 RegionMask and prove it!
        let host_path = http::header(0, http::VALUE);
        let host_part = view.parts.get(&host_path).expect("host header part");
        let mask = host_part.carrier.to_region_mask();
        assert!(mask.has_byte_ranges());

        let page0 = FieldPath::new(vec![PathStep::key(1, 0u64)]);
        let host_ranges = mask.byte_ranges_for(&page0);
        assert_eq!(host_ranges.len(), 1);

        let sha = Sha256Alg::new();
        let root = arc.root_hash(&sha).unwrap();
        let proofs = host_part.carrier.prove_in(&arc, &sha).unwrap();
        assert_eq!(proofs.len(), 1);
        assert!(verify_field_byte_range_proof(
            root,
            &proofs[0],
            RedactionMode::None
        ));
        assert_eq!(
            proofs[0].range_proof.extract_bytes().unwrap(),
            b"example.com"
        );
    }
}
