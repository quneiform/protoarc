// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Exhaustive and randomized brute-force path-oracle proof suite for `MaskTree<A>`,
//! `RegionMask`, and `WatchSet`.
//!
//! Every algebraic operation is cross-checked against an independent brute-force truth-vector
//! oracle evaluated across a complete separating universe `U` of 161 concrete paths spanning
//! root, singular nested fields, map wildcards/keys, list wildcards/indices/ranges/tails, and
//! two-level mixed map-in-list / list-in-map hierarchies.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Instant;

use protoarc_rule::{IndexRange as SubscriptIndexRange, MapKey, PathStep};
use protoarc_tree::mask_tree::{IndexRange, MaskGroup, MaskTree, RegionMask, ZSet};
use protoarc_tree::{FieldDiff, FieldEdit, FieldPath, FieldValue, Mask, Scalar, WatchId, WatchSet};

/// Deterministic xorshift64* PRNG so every failure is 100% reproducible.
#[derive(Clone)]
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        assert_ne!(seed, 0);
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn usize(&mut self, upper: usize) -> usize {
        (self.next_u64() as usize) % upper
    }

    fn bool(&mut self) -> bool {
        (self.next_u64() & 1) == 1
    }

    fn i64_nonzero(&mut self) -> i64 {
        const VALS: [i64; 10] = [-7, -3, -2, -1, 1, 1, 2, 3, 5, 11];
        VALS[self.usize(VALS.len())]
    }

    fn zset(&mut self) -> ZSet<u8> {
        let mut z = ZSet::new();
        let count = 1 + self.usize(3);
        for _ in 0..count {
            let elem = self.usize(4) as u8;
            let weight = match self.usize(6) {
                0 => -2,
                1 => -1,
                2 => 1,
                3 => 1,
                4 => 2,
                _ => 3,
            };
            z.insert(elem, weight);
        }
        if z.is_empty() {
            z.insert(0, 1);
        }
        z
    }
}

fn fp(steps: Vec<PathStep>) -> FieldPath {
    FieldPath::new(steps)
}

fn key_step(field: u32, key: &str) -> PathStep {
    PathStep::key(field, MapKey::String(key.to_string()))
}

fn range_step(field: u32, start: Option<i64>, end: Option<i64>, inclusive: bool) -> PathStep {
    PathStep::range(
        field,
        SubscriptIndexRange {
            start,
            end,
            inclusive,
        },
    )
}

/// Complete separating path universe `U` (161 paths) for the generator domain:
/// - Root `[]`
/// - Singular & deep nested fields `#1`, `#2`, sentinel `#5`, `#1.#1`, `#1.#2`, sentinel `#1.#3`,
///   `#1.#1.#1`, `#1.#1.#2`, `#1.#2.#1`, `#1.#2.#2`, `#1.#3.#1`, `#2.#1`, `#2.#2`, `#2.#1.#1`
/// - Map field `#3`: `#3`, `#3[*]`, `#3[*].{#1,#2,#3,#4,#4[*],#4[0..=6,99]}` and
///   `#3["a"|"b"|"c"]` (with `"c"` unmentioned sentinel) with subfields `#1,#2,#3` and nested
///   list `#4`, `#4[*]`, `#4[0..=6, 99]`
/// - List field `#4`: `#4`, `#4[*]`, `#4[*].{#1,#2,#3,#3[*],#3["a"|"b"|"c"]}` and
///   `#4[0..=8, 99]` (`99` = unbounded tail sentinel) with subfields `#1,#2,#3` and nested map
///   `#3[*]`, `#3["a"|"b"|"c"]`
fn build_universe() -> Vec<FieldPath> {
    let mut u = Vec::with_capacity(170);

    // Root and singular / deep nested fields.
    u.push(fp(vec![]));
    for p in [
        &[1][..],
        &[2],
        &[5], // unmentioned sentinel top-level field
        &[1, 1],
        &[1, 2],
        &[1, 3], // unmentioned sentinel child
        &[1, 1, 1],
        &[1, 1, 2],
        &[1, 2, 1],
        &[1, 2, 2],
        &[1, 3, 1],
        &[2, 1],
        &[2, 2],
        &[2, 1, 1],
    ] {
        u.push(FieldPath::fields(p));
    }

    // Map field #3: unsubscripted, wildcard, and concrete keys ("c" is unmentioned sentinel).
    u.push(fp(vec![PathStep::field(3)]));
    u.push(fp(vec![PathStep::wildcard(3)]));
    for sub in [1, 2, 3] {
        u.push(fp(vec![PathStep::wildcard(3), PathStep::field(sub)]));
    }
    u.push(fp(vec![PathStep::wildcard(3), PathStep::field(4)]));
    u.push(fp(vec![PathStep::wildcard(3), PathStep::wildcard(4)]));
    for idx in [0usize, 1, 2, 3, 4, 5, 6, 99] {
        u.push(fp(vec![PathStep::wildcard(3), PathStep::index(4, idx)]));
    }

    for k in ["a", "b", "c"] {
        u.push(fp(vec![key_step(3, k)]));
        for sub in [1, 2, 3] {
            u.push(fp(vec![key_step(3, k), PathStep::field(sub)]));
        }
        u.push(fp(vec![key_step(3, k), PathStep::field(4)]));
        u.push(fp(vec![key_step(3, k), PathStep::wildcard(4)]));
        for idx in [0usize, 1, 2, 3, 4, 5, 6, 99] {
            u.push(fp(vec![key_step(3, k), PathStep::index(4, idx)]));
        }
    }

    // List field #4: unsubscripted, wildcard, concrete indices 0..=8 + unbounded tail 99.
    u.push(fp(vec![PathStep::field(4)]));
    u.push(fp(vec![PathStep::wildcard(4)]));
    for sub in [1, 2, 3] {
        u.push(fp(vec![PathStep::wildcard(4), PathStep::field(sub)]));
    }
    u.push(fp(vec![PathStep::wildcard(4), PathStep::wildcard(3)]));
    for k in ["a", "b", "c"] {
        u.push(fp(vec![PathStep::wildcard(4), key_step(3, k)]));
    }

    for idx in [0usize, 1, 2, 3, 4, 5, 6, 7, 8, 99] {
        u.push(fp(vec![PathStep::index(4, idx)]));
        for sub in [1, 2, 3] {
            u.push(fp(vec![PathStep::index(4, idx), PathStep::field(sub)]));
        }
        u.push(fp(vec![PathStep::index(4, idx), PathStep::wildcard(3)]));
        for k in ["a", "b", "c"] {
            u.push(fp(vec![PathStep::index(4, idx), key_step(3, k)]));
        }
    }

    u
}

fn truth_vec(r: &RegionMask, u: &[FieldPath]) -> Vec<bool> {
    let mut out = Vec::with_capacity(u.len());
    for p in u {
        let eff = r.as_mask_tree().effective_at(p);
        assert!(
            eff == 0 || eff == 1,
            "Mobius invariant violated: effective_at({p:?}) == {eff} (expected 0 or 1), region={r:?}"
        );
        out.push(eff == 1);
    }
    out
}

fn random_index_range(rng: &mut Rng, max_bound: usize) -> IndexRange {
    match rng.usize(4) {
        0 => {
            // Half-open [a, b) with a < b (sometimes single-index [a, a+1)).
            let a = rng.usize(max_bound);
            let b = a + 1 + rng.usize(max_bound - a);
            IndexRange::half_open(a, b)
        }
        1 => {
            // Single-index range [a, a+1).
            let a = rng.usize(max_bound);
            IndexRange::half_open(a, a + 1)
        }
        2 => {
            // Open-ended [a, ∞).
            let a = rng.usize(max_bound);
            IndexRange::from(a)
        }
        _ => {
            // Potentially empty or wide half-open range.
            let a = rng.usize(max_bound + 1);
            let b = rng.usize(max_bound + 1);
            IndexRange::half_open(a, b)
        }
    }
}

fn random_subscript_range(rng: &mut Rng, max_bound: usize) -> SubscriptIndexRange {
    match rng.usize(5) {
        0 => {
            let a = rng.usize(max_bound) as i64;
            let b = a + 1 + rng.usize(max_bound - a as usize) as i64;
            SubscriptIndexRange {
                start: Some(a),
                end: Some(b),
                inclusive: false,
            }
        }
        1 => {
            let a = rng.usize(max_bound) as i64;
            let b = a + rng.usize(max_bound - a as usize) as i64;
            SubscriptIndexRange {
                start: Some(a),
                end: Some(b),
                inclusive: true,
            }
        }
        2 => {
            let a = rng.usize(max_bound) as i64;
            SubscriptIndexRange {
                start: Some(a),
                end: None,
                inclusive: false,
            }
        }
        3 => {
            let b = (1 + rng.usize(max_bound)) as i64;
            SubscriptIndexRange {
                start: None,
                end: Some(b),
                inclusive: false,
            }
        }
        _ => {
            // Empty range [a, a) to exercise empty-range no-op normalization.
            let a = rng.usize(max_bound) as i64;
            SubscriptIndexRange {
                start: Some(a),
                end: Some(a),
                inclusive: false,
            }
        }
    }
}

/// Generate a random path strictly inside the separating domain of `U`.
fn random_path(rng: &mut Rng, allow_list: bool) -> FieldPath {
    let pick = if allow_list {
        rng.usize(24)
    } else {
        rng.usize(13)
    };
    match pick {
        0 => fp(vec![]),
        1 => FieldPath::fields(&[1]),
        2 => FieldPath::fields(&[2]),
        3 => FieldPath::fields(&[1, 1]),
        4 => FieldPath::fields(&[1, 2]),
        5 => FieldPath::fields(&[1, 1, 1]),
        6 => FieldPath::fields(&[1, 2, 1]),
        7 => FieldPath::fields(&[2, 1]),
        8 => fp(vec![if rng.bool() {
            PathStep::field(3)
        } else {
            PathStep::wildcard(3)
        }]),
        9 => fp(vec![
            PathStep::wildcard(3),
            PathStep::field(if rng.bool() { 1 } else { 2 }),
        ]),
        10 => fp(vec![key_step(3, if rng.bool() { "a" } else { "b" })]),
        11 => fp(vec![
            key_step(3, if rng.bool() { "a" } else { "b" }),
            PathStep::field(if rng.bool() { 1 } else { 2 }),
        ]),
        12 => {
            if !allow_list {
                FieldPath::fields(&[1, 1])
            } else {
                // Nested list-in-map: #3[k|*].#4[idx|range|*]
                let s3 = match rng.usize(3) {
                    0 => PathStep::wildcard(3),
                    1 => key_step(3, "a"),
                    _ => key_step(3, "b"),
                };
                let s4 = match rng.usize(4) {
                    0 => PathStep::wildcard(4),
                    1 => PathStep::index(4, rng.usize(6)),
                    2 => PathStep::range(4, random_subscript_range(rng, 6)),
                    _ => PathStep::field(4),
                };
                fp(vec![s3, s4])
            }
        }
        13 => fp(vec![if rng.bool() {
            PathStep::field(4)
        } else {
            PathStep::wildcard(4)
        }]),
        14 => fp(vec![
            PathStep::wildcard(4),
            PathStep::field(if rng.bool() { 1 } else { 2 }),
        ]),
        15 => fp(vec![PathStep::index(4, rng.usize(8))]),
        16 => fp(vec![
            PathStep::index(4, rng.usize(8)),
            PathStep::field(if rng.bool() { 1 } else { 2 }),
        ]),
        17 => fp(vec![PathStep::range(4, random_subscript_range(rng, 8))]),
        18 => fp(vec![
            PathStep::range(4, random_subscript_range(rng, 8)),
            PathStep::field(if rng.bool() { 1 } else { 2 }),
        ]),
        19 => {
            // Nested map-in-list under wildcard: #4[*].#3["a"|"b"|*]
            let s3 = match rng.usize(3) {
                0 => PathStep::wildcard(3),
                1 => key_step(3, "a"),
                _ => key_step(3, "b"),
            };
            fp(vec![PathStep::wildcard(4), s3])
        }
        20 => {
            // Nested map-in-list under point index: #4[i].#3["a"|"b"|*]
            let s3 = match rng.usize(3) {
                0 => PathStep::wildcard(3),
                1 => key_step(3, "a"),
                _ => key_step(3, "b"),
            };
            fp(vec![PathStep::index(4, rng.usize(8)), s3])
        }
        21 => {
            // Nested map-in-list under range: #4[a..b).#3["a"|"b"|*]
            let s3 = match rng.usize(3) {
                0 => PathStep::wildcard(3),
                1 => key_step(3, "a"),
                _ => key_step(3, "b"),
            };
            fp(vec![PathStep::range(4, random_subscript_range(rng, 8)), s3])
        }
        22 => {
            // Open-ended list range: #4[k..∞)
            fp(vec![range_step(4, Some(rng.usize(8) as i64), None, false)])
        }
        _ => {
            // Open-ended list range with subfield: #4[k..∞).#1
            fp(vec![
                range_step(4, Some(rng.usize(8) as i64), None, false),
                PathStep::field(if rng.bool() { 1 } else { 2 }),
            ])
        }
    }
}

fn random_region_atom(rng: &mut Rng, allow_list: bool) -> RegionMask {
    if allow_list && rng.usize(5) == 0 {
        let ir = random_index_range(rng, 8);
        return RegionMask::from_index_range(&fp(vec![]), 4, ir);
    }
    if allow_list && rng.usize(6) == 0 {
        let parent = match rng.usize(3) {
            0 => fp(vec![PathStep::wildcard(3)]),
            1 => fp(vec![key_step(3, "a")]),
            _ => fp(vec![key_step(3, "b")]),
        };
        let ir = random_index_range(rng, 6);
        return RegionMask::from_index_range(&parent, 4, ir);
    }
    if rng.usize(8) == 0 {
        let sel_count = rng.usize(3);
        let drop_count = rng.usize(3);
        let select = (0..sel_count)
            .map(|_| random_path(rng, allow_list))
            .collect();
        let drop = (0..drop_count)
            .map(|_| random_path(rng, allow_list))
            .collect();
        return RegionMask::from_mask(&Mask::new(select, drop));
    }
    RegionMask::from_path(&random_path(rng, allow_list))
}

fn random_region(rng: &mut Rng, allow_list: bool) -> RegionMask {
    let mut r = match rng.usize(10) {
        0 => RegionMask::empty(),
        1 => RegionMask::all(),
        _ => random_region_atom(rng, allow_list),
    };
    let ops = 1 + rng.usize(5);
    for _ in 0..ops {
        let atom = random_region_atom(rng, allow_list);
        r = match rng.usize(5) {
            0 => r.union(&atom),
            1 => r.difference(&atom),
            2 => r.intersect(&atom),
            3 => r.symmetric_difference(&atom),
            _ => r.complement().union(&atom),
        };
    }
    r
}

fn random_mask_tree_i64(rng: &mut Rng, allow_list: bool) -> MaskTree<i64> {
    let mut t = MaskTree::new();
    let count = rng.usize(7);
    for _ in 0..count {
        let v = rng.i64_nonzero();
        if allow_list && rng.usize(4) == 0 {
            let ir = random_index_range(rng, 8);
            t.insert_index_range(&fp(vec![]), 4, ir, v);
        } else {
            let p = random_path(rng, allow_list);
            t.insert(&p, v);
        }
    }
    t
}

fn random_mask_tree_zset(rng: &mut Rng, allow_list: bool) -> MaskTree<ZSet<u8>> {
    let mut t = MaskTree::new();
    let count = rng.usize(7);
    for _ in 0..count {
        let v = rng.zset();
        if allow_list && rng.usize(4) == 0 {
            let ir = random_index_range(rng, 8);
            t.insert_index_range(&fp(vec![]), 4, ir, v);
        } else {
            let p = random_path(rng, allow_list);
            t.insert(&p, v);
        }
    }
    t
}

// ── Test 1: Exhaustive 2^8 = 256 Product-Poset Boolean Lattice ───────────────

#[test]
fn exhaustive_small_product_poset_boolean_lattice() {
    let start = Instant::now();
    let u = build_universe();

    // 8 linearly-independent atoms over the product poset:
    // (#1, #1.#1, #3[*], #3["a"], #3["a"].#1, #4[0], #4[1..3), #4[2..5))
    let atoms = [
        RegionMask::from_path(&FieldPath::fields(&[1])),
        RegionMask::from_path(&FieldPath::fields(&[1, 1])),
        RegionMask::from_path(&fp(vec![PathStep::wildcard(3)])),
        RegionMask::from_path(&fp(vec![key_step(3, "a")])),
        RegionMask::from_path(&fp(vec![key_step(3, "a"), PathStep::field(1)])),
        RegionMask::from_path(&fp(vec![PathStep::index(4, 0)])),
        RegionMask::from_index_range(&fp(vec![]), 4, IndexRange::half_open(1, 3)),
        RegionMask::from_index_range(&fp(vec![]), 4, IndexRange::half_open(2, 5)),
    ];

    // Minimal 16-path separating set for these 8 atoms (used for all 256 x 256 = 65,536 pairs).
    let mini_u = vec![
        fp(vec![]),
        FieldPath::fields(&[1]),
        FieldPath::fields(&[1, 1]),
        FieldPath::fields(&[1, 2]),
        FieldPath::fields(&[2]),
        fp(vec![PathStep::wildcard(3)]),
        fp(vec![key_step(3, "a")]),
        fp(vec![key_step(3, "b")]),
        fp(vec![key_step(3, "a"), PathStep::field(1)]),
        fp(vec![key_step(3, "a"), PathStep::field(2)]),
        fp(vec![PathStep::wildcard(4)]),
        fp(vec![PathStep::index(4, 0)]),
        fp(vec![PathStep::index(4, 1)]),
        fp(vec![PathStep::index(4, 2)]),
        fp(vec![PathStep::index(4, 3)]),
        fp(vec![PathStep::index(4, 4)]),
        fp(vec![PathStep::index(4, 5)]),
    ];

    // Build all 256 regions via symmetric_difference (producing all 256 distinct boolean
    // combinations including holes, nested include/exclude/re-include, and range overlaps)
    // AND verify reverse-order construction yields structurally identical RegionMasks.
    let mut regions: Vec<RegionMask> = Vec::with_capacity(256);
    let mut truth_full: Vec<Vec<bool>> = Vec::with_capacity(256);
    let mut truth_mini: Vec<Vec<bool>> = Vec::with_capacity(256);
    let mut canonical_by_truth: BTreeMap<Vec<bool>, RegionMask> = BTreeMap::new();

    for bits in 0u16..256 {
        let mut fwd = RegionMask::empty();
        for (i, atom) in atoms.iter().enumerate() {
            if (bits & (1 << i)) != 0 {
                fwd = fwd.symmetric_difference(atom);
            }
        }
        let mut rev = RegionMask::empty();
        for (i, atom) in atoms.iter().enumerate().rev() {
            if (bits & (1 << i)) != 0 {
                rev = rev.symmetric_difference(atom);
            }
        }
        assert_eq!(
            fwd, rev,
            "symmetric_difference order broke canonicality for bits={bits:#010b}"
        );

        let tv_full = truth_vec(&fwd, &u);
        let tv_mini = truth_vec(&fwd, &mini_u);
        assert!(
            canonical_by_truth
                .insert(tv_full.clone(), fwd.clone())
                .is_none(),
            "expected 256 distinct truth vectors for 8 independent atoms"
        );

        // Verify complement against truth vector on full U.
        let comp = fwd.complement();
        let tv_comp = truth_vec(&comp, &u);
        for (idx, (&a, &c)) in tv_full.iter().zip(tv_comp.iter()).enumerate() {
            assert_eq!(c, !a, "complement mismatch at U[{idx}]={:?}", u[idx]);
        }
        assert_eq!(comp.complement(), fwd, "double complement failed");

        regions.push(fwd);
        truth_full.push(tv_full);
        truth_mini.push(tv_mini);
    }
    assert_eq!(canonical_by_truth.len(), 256);

    // Also build all 256 union-subsets of the 8 atoms and verify every region whose truth vector
    // matches one of the 256 lattice regions is structurally `==` (canonical uniqueness!).
    let mut union_map: BTreeMap<Vec<bool>, RegionMask> = BTreeMap::new();
    for bits in 0u16..256 {
        let mut u_fwd = RegionMask::empty();
        for (i, atom) in atoms.iter().enumerate() {
            if (bits & (1 << i)) != 0 {
                u_fwd = u_fwd.union(atom);
            }
        }
        let mut u_rev = RegionMask::empty();
        for (i, atom) in atoms.iter().enumerate().rev() {
            if (bits & (1 << i)) != 0 {
                u_rev = u_rev.union(atom);
            }
        }
        assert_eq!(
            u_fwd, u_rev,
            "union order broke canonicality for bits={bits}"
        );
        let tv = truth_vec(&u_fwd, &u);
        if let Some(prev) = union_map.get(&tv) {
            assert_eq!(
                prev, &u_fwd,
                "two union subsets with identical truth vectors differed structurally!"
            );
        } else {
            union_map.insert(tv.clone(), u_fwd.clone());
        }
        if let Some(lat) = canonical_by_truth.get(&tv) {
            assert_eq!(
                lat, &u_fwd,
                "union region and XOR region with identical truth vectors differed structurally!"
            );
        }
    }

    // Exhaustively check ALL 256 x 256 = 65,536 pairs!
    // Every pair is checked for union, intersect, difference, symmetric_difference,
    // is_subset, is_disjoint, plus canonical closure (every result must match the unique
    // lattice element with that truth vector!).
    let mut mini_lookup: BTreeMap<Vec<bool>, &RegionMask> = BTreeMap::new();
    for (r, tv) in regions.iter().zip(truth_mini.iter()) {
        assert!(mini_lookup.insert(tv.clone(), r).is_none());
    }

    let mut pair_count = 0usize;
    for i in 0..256 {
        for j in 0..256 {
            pair_count += 1;
            let a = &regions[i];
            let b = &regions[j];
            let ta = &truth_mini[i];
            let tb = &truth_mini[j];

            let u_ab = a.union(b);
            let i_ab = a.intersect(b);
            let d_ab = a.difference(b);
            let x_ab = a.symmetric_difference(b);

            let exp_u: Vec<bool> = ta.iter().zip(tb).map(|(&x, &y)| x | y).collect();
            let exp_i: Vec<bool> = ta.iter().zip(tb).map(|(&x, &y)| x & y).collect();
            let exp_d: Vec<bool> = ta.iter().zip(tb).map(|(&x, &y)| x & !y).collect();
            let exp_x: Vec<bool> = ta.iter().zip(tb).map(|(&x, &y)| x ^ y).collect();

            assert_eq!(truth_vec(&u_ab, &mini_u), exp_u);
            assert_eq!(truth_vec(&i_ab, &mini_u), exp_i);
            assert_eq!(truth_vec(&d_ab, &mini_u), exp_d);
            assert_eq!(truth_vec(&x_ab, &mini_u), exp_x);

            // Canonical uniqueness against the 256-element lattice (whenever closed in the
            // 256-element subalgebra; XOR is always closed in the 256-element F_2-subspace).
            assert_eq!(&x_ab, *mini_lookup.get(&exp_x).unwrap());
            if let Some(canon) = mini_lookup.get(&exp_u) {
                assert_eq!(&u_ab, *canon);
            }
            if let Some(canon) = mini_lookup.get(&exp_i) {
                assert_eq!(&i_ab, *canon);
            }
            if let Some(canon) = mini_lookup.get(&exp_d) {
                assert_eq!(&d_ab, *canon);
            }

            let exp_sub = ta.iter().zip(tb).all(|(&x, &y)| !x || y);
            let exp_disj = ta.iter().zip(tb).all(|(&x, &y)| !(x && y));
            assert_eq!(a.is_subset(b), exp_sub);
            assert_eq!(a.is_disjoint(b), exp_disj);

            // Every 64th pair, also verify all 4 ops against the entire 161-path universe U.
            if (pair_count & 63) == 0 {
                let fa = &truth_full[i];
                let fb = &truth_full[j];
                let full_u: Vec<bool> = fa.iter().zip(fb).map(|(&x, &y)| x | y).collect();
                let full_i: Vec<bool> = fa.iter().zip(fb).map(|(&x, &y)| x & y).collect();
                let full_d: Vec<bool> = fa.iter().zip(fb).map(|(&x, &y)| x & !y).collect();
                let full_x: Vec<bool> = fa.iter().zip(fb).map(|(&x, &y)| x ^ y).collect();
                assert_eq!(truth_vec(&u_ab, &u), full_u);
                assert_eq!(truth_vec(&i_ab, &u), full_i);
                assert_eq!(truth_vec(&d_ab, &u), full_d);
                assert_eq!(truth_vec(&x_ab, &u), full_x);
            }
        }
    }

    println!(
        "[proof] exhaustive_small_product_poset_boolean_lattice: 256 regions, {pair_count} pairs, {} paths in U, elapsed={:?}",
        u.len(),
        start.elapsed()
    );
}

// ── Test 2: 10,000-Case Randomized RegionMask Boolean Algebra Oracle ───────

#[test]
fn randomized_10000_region_mask_boolean_algebra_oracle() {
    let start = Instant::now();
    let u = build_universe();
    let mut rng = Rng::new(0xA1B2_C3D4_E5F6_0718);
    let empty = RegionMask::empty();
    let all = RegionMask::all();

    const CASES: usize = 10_000;
    for case in 0..CASES {
        let a = random_region(&mut rng, true);
        let b = random_region(&mut rng, true);
        let c = random_region(&mut rng, true);

        let ta = truth_vec(&a, &u);
        let tb = truth_vec(&b, &u);

        let u_ab = a.union(&b);
        let i_ab = a.intersect(&b);
        let d_ab = a.difference(&b);
        let x_ab = a.symmetric_difference(&b);
        let not_a = a.complement();
        let not_b = b.complement();

        // 1. Pointwise brute-force oracle across all of U.
        let tv_u = truth_vec(&u_ab, &u);
        let tv_i = truth_vec(&i_ab, &u);
        let tv_d = truth_vec(&d_ab, &u);
        let tv_x = truth_vec(&x_ab, &u);
        let tv_na = truth_vec(&not_a, &u);

        for idx in 0..u.len() {
            assert_eq!(
                tv_u[idx],
                ta[idx] | tb[idx],
                "case {case}: union oracle mismatch at {:?}",
                u[idx]
            );
            assert_eq!(
                tv_i[idx],
                ta[idx] & tb[idx],
                "case {case}: intersect oracle mismatch at {:?}",
                u[idx]
            );
            assert_eq!(
                tv_d[idx],
                ta[idx] & !tb[idx],
                "case {case}: difference oracle mismatch at {:?}",
                u[idx]
            );
            assert_eq!(
                tv_x[idx],
                ta[idx] ^ tb[idx],
                "case {case}: symmetric_difference oracle mismatch at {:?}",
                u[idx]
            );
            assert_eq!(
                tv_na[idx], !ta[idx],
                "case {case}: complement oracle mismatch at {:?}",
                u[idx]
            );
        }

        let exp_sub_ab = ta.iter().zip(&tb).all(|(&x, &y)| !x || y);
        let exp_disj_ab = ta.iter().zip(&tb).all(|(&x, &y)| !(x && y));
        assert_eq!(
            a.is_subset(&b),
            exp_sub_ab,
            "case {case}: is_subset mismatch"
        );
        assert_eq!(
            a.is_disjoint(&b),
            exp_disj_ab,
            "case {case}: is_disjoint mismatch"
        );

        // 2. Structural `==` Boolean algebra axioms.
        // Commutativity.
        assert_eq!(u_ab, b.union(&a), "case {case}: union commutativity");
        assert_eq!(
            i_ab,
            b.intersect(&a),
            "case {case}: intersect commutativity"
        );
        assert_eq!(
            x_ab,
            b.symmetric_difference(&a),
            "case {case}: sym_diff commutativity"
        );

        // Associativity.
        assert_eq!(
            u_ab.union(&c),
            a.union(&b.union(&c)),
            "case {case}: union associativity"
        );
        assert_eq!(
            i_ab.intersect(&c),
            a.intersect(&b.intersect(&c)),
            "case {case}: intersect associativity"
        );
        assert_eq!(
            x_ab.symmetric_difference(&c),
            a.symmetric_difference(&b.symmetric_difference(&c)),
            "case {case}: sym_diff associativity"
        );

        // Distributivity.
        assert_eq!(
            a.intersect(&b.union(&c)),
            i_ab.union(&a.intersect(&c)),
            "case {case}: intersect distributes over union"
        );
        assert_eq!(
            a.union(&b.intersect(&c)),
            u_ab.intersect(&a.union(&c)),
            "case {case}: union distributes over intersect"
        );

        // Absorption.
        assert_eq!(a.union(&i_ab), a, "case {case}: union absorption");
        assert_eq!(a.intersect(&u_ab), a, "case {case}: intersect absorption");

        // Identity & Domination.
        assert_eq!(a.union(&empty), a, "case {case}: union identity");
        assert_eq!(a.intersect(&all), a, "case {case}: intersect identity");
        assert_eq!(
            a.symmetric_difference(&empty),
            a,
            "case {case}: sym_diff identity"
        );
        assert_eq!(a.union(&all), all, "case {case}: union domination");
        assert_eq!(a.intersect(&empty), empty, "case {case}: intersect dom");

        // Complement, Involution, De Morgan.
        assert_eq!(a.union(&not_a), all, "case {case}: excluded middle");
        assert_eq!(a.intersect(&not_a), empty, "case {case}: non-contradiction");
        assert_eq!(not_a.complement(), a, "case {case}: involution");
        assert_eq!(
            u_ab.complement(),
            not_a.intersect(&not_b),
            "case {case}: De Morgan 1"
        );
        assert_eq!(
            i_ab.complement(),
            not_a.union(&not_b),
            "case {case}: De Morgan 2"
        );

        // Difference & Symmetric difference identities.
        assert_eq!(d_ab.union(&i_ab), a, "case {case}: difference partition");
        assert_eq!(a.difference(&d_ab), i_ab, "case {case}: double difference");
        assert_eq!(
            x_ab,
            d_ab.union(&b.difference(&a)),
            "case {case}: sym_diff == (A\\B)∪(B\\A)"
        );
        assert!(a.symmetric_difference(&a).is_empty());

        // Subset partial order & transitivity.
        assert!(i_ab.is_subset(&a));
        assert!(a.is_subset(&u_ab));
        if a.is_subset(&b) && b.is_subset(&c) {
            assert!(a.is_subset(&c), "case {case}: subset transitivity");
        }
        assert_eq!(
            a.is_subset(&b) && b.is_subset(&a),
            a == b,
            "case {case}: antisymmetry"
        );

        // Insertion-order canonicality (every 10th case builds 6 random atoms in forward,
        // reverse, and shuffled orders and verifies identical structural `==`, and also checks
        // single-atom identity `atom ∪ ∅ == atom` to catch non-canonical constructors).
        if case % 10 == 0 {
            let atoms: Vec<RegionMask> =
                (0..6).map(|_| random_region_atom(&mut rng, true)).collect();
            for at in &atoms {
                assert_eq!(
                    at.union(&empty),
                    *at,
                    "case {case}: single-atom constructor produced non-canonical RegionMask: {at:?}"
                );
            }
            let mut fwd = RegionMask::empty();
            for at in &atoms {
                fwd = fwd.union(at);
            }
            let mut rev = RegionMask::empty();
            for at in atoms.iter().rev() {
                rev = rev.union(at);
            }
            let mut shuf = atoms.clone();
            for k in (1..shuf.len()).rev() {
                let j = rng.usize(k + 1);
                shuf.swap(k, j);
            }
            let mut mid = RegionMask::empty();
            for at in &shuf {
                mid = mid.union(at);
            }
            assert_eq!(
                fwd, rev,
                "case {case}: forward vs reverse union canonicality"
            );
            assert_eq!(
                fwd, mid,
                "case {case}: forward vs shuffled union canonicality"
            );
        }
    }

    println!(
        "[proof] randomized_10000_region_mask_boolean_algebra_oracle: {CASES} cases x {} paths, elapsed={:?}",
        u.len(),
        start.elapsed()
    );
}

// ── Test 3: 5,000-Case MaskGroup Module & Region Restriction Oracle ────────

fn check_mask_group_case<A: MaskGroup + std::fmt::Debug>(
    case: usize,
    label: &str,
    trees: (&MaskTree<A>, &MaskTree<A>, &MaskTree<A>),
    regions: (&RegionMask, &RegionMask),
    u: &[FieldPath],
    check_direct_linearity: bool,
) {
    let (t1, t2, t3) = trees;
    let (r1, r2) = regions;
    let all = RegionMask::all();

    // 1. Abelian group axioms.
    let s12 = t1.add(t2);
    assert_eq!(s12, t2.add(t1), "{label} case {case}: add commutativity");
    assert_eq!(
        s12.add(t3),
        t1.add(&t2.add(t3)),
        "{label} case {case}: add associativity"
    );
    assert_eq!(
        s12.subtract(t2),
        *t1,
        "{label} case {case}: (T1 + T2) - T2 == T1"
    );
    assert!(
        t1.subtract(t1).is_empty(),
        "{label} case {case}: T1 - T1 == 0"
    );
    assert!(
        t1.negate().add(t1).is_empty(),
        "{label} case {case}: (-T1) + T1 == 0"
    );

    // 2. Pointwise restriction & difference oracles across ALL of U.
    let t1_r1 = t1.intersect(r1);
    let t1_diff_r1 = t1.difference(r1);
    let t2_r1 = t2.intersect(r1);
    let sum_r1 = s12.intersect(r1);
    let r1_sum = t1_r1.add(&t2_r1);
    let part_sum = t1_r1.add(&t1_diff_r1);

    let mut oracle_subset = true;
    let mut oracle_disjoint = true;
    for p in u {
        let v1 = t1.effective_at(p);
        let in_r1 = r1.contains(p);
        if !v1.is_zero() {
            if !in_r1 {
                oracle_subset = false;
            }
            if in_r1 {
                oracle_disjoint = false;
            }
        }
        let exp_inter = if in_r1 { v1.clone() } else { A::zero() };
        let exp_diff = if !in_r1 { v1.clone() } else { A::zero() };

        assert_eq!(
            t1_r1.effective_at(p),
            exp_inter,
            "{label} case {case}: intersect oracle mismatch at {p:?}"
        );
        assert_eq!(
            t1_diff_r1.effective_at(p),
            exp_diff,
            "{label} case {case}: difference oracle mismatch at {p:?}"
        );
        // Module linearity (pointwise).
        assert_eq!(
            sum_r1.effective_at(p),
            r1_sum.effective_at(p),
            "{label} case {case}: module linearity pointwise mismatch at {p:?}"
        );
        // Partition of unity (pointwise).
        assert_eq!(
            part_sum.effective_at(p),
            v1,
            "{label} case {case}: partition of unity pointwise mismatch at {p:?}"
        );
    }

    // 3. Structural canonical equalities.
    // Module linearity: canonicalized RHS equals LHS structurally (and directly when no list
    // index/range coalescing can differ).
    assert_eq!(
        sum_r1,
        r1_sum.intersect(&all),
        "{label} case {case}: module linearity canonical structural equality"
    );
    if check_direct_linearity {
        assert_eq!(
            sum_r1, r1_sum,
            "{label} case {case}: module linearity direct structural equality (non-list)"
        );
    }

    // Partition of unity: canonicalized partition equals canonicalized T1.
    assert_eq!(
        part_sum.intersect(&all),
        t1.intersect(&all),
        "{label} case {case}: partition of unity canonical equality"
    );

    // Composition: (T ∩ R1) ∩ R2 == T ∩ (R1 ∩ R2) and (T \ R1) \ R2 == T \ (R1 ∪ R2).
    assert_eq!(
        t1_r1.intersect(r2),
        t1.intersect(&r1.intersect(r2)),
        "{label} case {case}: intersect composition"
    );
    assert_eq!(
        t1_diff_r1.difference(r2),
        t1.difference(&r1.union(r2)),
        "{label} case {case}: difference composition"
    );

    // 4. Exact is_subset & is_disjoint against brute-force path oracle.
    assert_eq!(
        t1.is_subset(r1),
        oracle_subset,
        "{label} case {case}: is_subset mismatch"
    );
    assert_eq!(
        t1.is_disjoint(r1),
        oracle_disjoint,
        "{label} case {case}: is_disjoint mismatch"
    );
}

#[test]
fn randomized_5000_mask_group_module_and_restriction_oracle() {
    let start = Instant::now();
    let u = build_universe();
    let mut rng = Rng::new(0xDEAD_BEEF_CAFE_BABE);

    const CASES: usize = 5_000;
    for case in 0..CASES {
        // Every 5th case restricts to field+map-only trees to also verify direct structural
        // module linearity `(T1 + T2).intersect(&R) == T1.intersect(&R) + T2.intersect(&R)`
        // without list interval re-coalescing.
        let allow_list = (case % 5) != 0;
        let r1 = random_region(&mut rng, allow_list);
        let r2 = random_region(&mut rng, allow_list);

        // MaskTree<i64>
        let i1 = random_mask_tree_i64(&mut rng, allow_list);
        let i2 = random_mask_tree_i64(&mut rng, allow_list);
        let i3 = random_mask_tree_i64(&mut rng, allow_list);
        check_mask_group_case(case, "i64", (&i1, &i2, &i3), (&r1, &r2), &u, !allow_list);

        // MaskTree<ZSet<u8>>
        let z1 = random_mask_tree_zset(&mut rng, allow_list);
        let z2 = random_mask_tree_zset(&mut rng, allow_list);
        let z3 = random_mask_tree_zset(&mut rng, allow_list);
        check_mask_group_case(
            case,
            "ZSet<u8>",
            (&z1, &z2, &z3),
            (&r1, &r2),
            &u,
            !allow_list,
        );
    }

    println!(
        "[proof] randomized_5000_mask_group_module_and_restriction_oracle: {CASES} cases x 2 groups (i64 + ZSet<u8>) x {} paths, elapsed={:?}",
        u.len(),
        start.elapsed()
    );
}

// ── Test 4: 2,000-Case WatchSet Exact Intersection Oracle ──────────────────

#[test]
fn randomized_2000_watch_set_oracle() {
    let start = Instant::now();
    let mut rng = Rng::new(0x1337_C0DE_9988_7766);

    const SEQUENCES: usize = 2_000;
    let mut total_diff_checks = 0usize;

    for seq in 0..SEQUENCES {
        let mut ws = WatchSet::new();
        let mut ground_truth: BTreeMap<WatchId, Vec<FieldPath>> = BTreeMap::new();

        let steps = 4 + rng.usize(8);
        for _ in 0..steps {
            match rng.usize(4) {
                0 | 1 => {
                    // Register or re-register a WatchId with 1..=3 random paths.
                    let id = WatchId(rng.usize(6) as u64);
                    let path_count = 1 + rng.usize(3);
                    let paths: Vec<FieldPath> = (0..path_count)
                        .map(|_| random_path(&mut rng, true))
                        .collect();
                    ws.watch(id, paths.clone());
                    ground_truth.insert(id, paths);
                }
                2 => {
                    // Unwatch a random WatchId.
                    let id = WatchId(rng.usize(6) as u64);
                    let existed = ground_truth.remove(&id).is_some();
                    assert_eq!(
                        ws.unwatch(id),
                        existed,
                        "seq {seq}: unwatch return mismatch"
                    );
                }
                _ => {
                    // Build a random FieldDiff with 1..=3 edits and cross-check match_diff
                    // against exact RegionMask intersection oracle.
                    let edit_count = 1 + rng.usize(3);
                    let mut edits = Vec::with_capacity(edit_count);
                    let mut edit_regions = Vec::with_capacity(edit_count);
                    for _ in 0..edit_count {
                        let ep = random_path(&mut rng, true);
                        edit_regions.push(RegionMask::from_path(&ep));
                        let edit = if rng.bool() {
                            FieldEdit::set(ep, FieldValue::Scalar(Scalar::Uint64(1)))
                        } else {
                            FieldEdit::remove(ep)
                        };
                        edits.push(edit);
                    }
                    let diff = FieldDiff::new(edits);
                    let actual = ws.match_diff(&diff);

                    let mut expected = BTreeSet::new();
                    for (&id, wpaths) in &ground_truth {
                        let hits = wpaths.iter().any(|wp| {
                            let wr = RegionMask::from_path(wp);
                            edit_regions.iter().any(|er| !wr.is_disjoint(er))
                        });
                        if hits {
                            expected.insert(id);
                        }
                    }
                    let expected_vec: Vec<WatchId> = expected.into_iter().collect();
                    assert_eq!(
                        actual, expected_vec,
                        "seq {seq}: WatchSet::match_diff mismatch!\ndiff={diff:?}\nground_truth={ground_truth:?}"
                    );
                    total_diff_checks += 1;
                }
            }
            assert_eq!(ws.len(), ground_truth.len());
            assert_eq!(ws.is_empty(), ground_truth.is_empty());
        }

        // Always perform a final check including a root replacement diff.
        let root_diff = FieldDiff::new(vec![FieldEdit::remove(fp(vec![]))]);
        let expected_root: Vec<WatchId> = ground_truth
            .iter()
            .filter_map(|(&id, wpaths)| {
                let any_non_empty = wpaths
                    .iter()
                    .any(|wp| !RegionMask::from_path(wp).is_empty());
                any_non_empty.then_some(id)
            })
            .collect();
        assert_eq!(
            ws.match_diff(&root_diff),
            expected_root,
            "seq {seq}: root replacement mismatch"
        );
        total_diff_checks += 1;

        // Clean unwatch of all remaining watches must leave WatchSet completely empty.
        let ids: Vec<WatchId> = ground_truth.keys().copied().collect();
        for id in ids {
            assert!(ws.unwatch(id));
        }
        assert!(ws.is_empty());
        assert!(ws.match_diff(&root_diff).is_empty());
    }

    println!(
        "[proof] randomized_2000_watch_set_oracle: {SEQUENCES} sequences, {total_diff_checks} match_diff oracle checks, elapsed={:?}",
        start.elapsed()
    );
}

// ── Test 5: Targeted Adversarial Product-Poset & Boundary Edge Cases ───────

#[test]
fn adversarial_single_index_overlap_out_ancestors_and_bounds() {
    let root = fp(vec![]);

    // 1. Single-index range canonicalization: [i..i+1), [i..=i], and [usize::MAX..∞)
    //    must be structurally identical to PathStep::index(field, i).
    for idx in [0usize, 1, 2, 7, usize::MAX] {
        let by_idx = RegionMask::from_path(&fp(vec![PathStep::index(4, idx)]));
        let ir = if idx == usize::MAX {
            IndexRange::from(usize::MAX)
        } else {
            IndexRange::half_open(idx, idx + 1)
        };
        let by_range = RegionMask::from_index_range(&root, 4, ir);
        assert_eq!(
            by_idx, by_range,
            "single-index canonical mismatch for {idx}"
        );
        assert_eq!(by_range.union(&RegionMask::empty()), by_range);
    }
    let by_inclusive = RegionMask::from_path(&fp(vec![range_step(4, Some(2), Some(2), true)]));
    assert_eq!(
        by_inclusive,
        RegionMask::from_path(&fp(vec![PathStep::index(4, 2)]))
    );

    // 2. elem = [0..1) while a_nodes has [0..5) and out_ancestors has `whole`:
    //    Build A with `whole = 10`, overlapping `[0..5) = 20`, `[3..7) = 40`, `[0] = 100`,
    //    nested `[0..5).#1 = 5`, `[3..7).#1 = 7`, `[*].#1 = 2`, and restrict by
    //    R = `#4[*] \ (#4[0] \ #4[0].#1) \ #4[2..4)`.
    let mut t: MaskTree<i64> = MaskTree::new();
    t.insert(&fp(vec![PathStep::wildcard(4)]), 10);
    t.insert(&fp(vec![PathStep::wildcard(4), PathStep::field(1)]), 2);
    t.insert_index_range(&root, 4, IndexRange::half_open(0, 5), 20);
    t.insert_index_range(&root, 4, IndexRange::half_open(3, 7), 40);
    t.insert(&fp(vec![PathStep::index(4, 0)]), 100);
    t.insert(
        &fp(vec![
            range_step(4, Some(0), Some(5), false),
            PathStep::field(1),
        ]),
        5,
    );
    t.insert(
        &fp(vec![
            range_step(4, Some(3), Some(7), false),
            PathStep::field(1),
        ]),
        7,
    );

    let r = RegionMask::from_path(&fp(vec![PathStep::wildcard(4)]))
        .difference(&RegionMask::from_path(&fp(vec![PathStep::index(4, 0)])))
        .union(&RegionMask::from_path(&fp(vec![
            PathStep::index(4, 0),
            PathStep::field(1),
        ])))
        .difference(&RegionMask::from_index_range(
            &root,
            4,
            IndexRange::half_open(2, 4),
        ));

    let restricted = t.intersect(&r);
    let subtracted = t.difference(&r);

    for idx in [0usize, 1, 2, 3, 4, 5, 6, 7, 100] {
        for path in [
            fp(vec![PathStep::index(4, idx)]),
            fp(vec![PathStep::index(4, idx), PathStep::field(1)]),
            fp(vec![PathStep::index(4, idx), PathStep::field(2)]),
        ] {
            let expected = if r.contains(&path) {
                t.effective_at(&path)
            } else {
                0
            };
            assert_eq!(
                restricted.effective_at(&path),
                expected,
                "restricted mismatch at {path:?}"
            );
            let expected_diff = if !r.contains(&path) {
                t.effective_at(&path)
            } else {
                0
            };
            assert_eq!(
                subtracted.effective_at(&path),
                expected_diff,
                "subtracted mismatch at {path:?}"
            );
        }
    }
    // Check unsubscripted / wildcard paths as well.
    for path in [
        fp(vec![PathStep::field(4)]),
        fp(vec![PathStep::wildcard(4)]),
        fp(vec![PathStep::wildcard(4), PathStep::field(1)]),
        fp(vec![PathStep::wildcard(4), PathStep::field(2)]),
    ] {
        let expected = if r.contains(&path) {
            t.effective_at(&path)
        } else {
            0
        };
        assert_eq!(restricted.effective_at(&path), expected);
    }

    // 3. Nested two-level out_ancestors (`#3[*].#4[0..5)` + `#3["a"]` + `#3["a"].#4[0]`):
    let r_a = RegionMask::from_index_range(
        &fp(vec![PathStep::wildcard(3)]),
        4,
        IndexRange::half_open(0, 5),
    );
    let r_b = RegionMask::from_path(&fp(vec![key_step(3, "a")]));
    let r_c = RegionMask::from_path(&fp(vec![key_step(3, "a"), PathStep::index(4, 0)]));
    let combined = r_a.union(&r_b).difference(&r_c);

    for k in ["a", "b"] {
        for idx in [0usize, 1, 2, 3, 4, 5, 100] {
            let p = fp(vec![key_step(3, k), PathStep::index(4, idx)]);
            let eff = combined.as_mask_tree().effective_at(&p);
            assert!(
                eff == 0 || eff == 1,
                "Mobius invariant failed at {p:?}: {eff}"
            );
            let expected = (idx < 5 || k == "a") && !(k == "a" && idx == 0);
            assert_eq!(combined.contains(&p), expected, "mismatch at {p:?}");
        }
    }
}

/// Complete separating 3-level `(FieldPath × Subscript × ByteInterval)` point universe:
/// - Direct bytes field `#1` at concrete byte offsets `0..8` and tail sentinel `100` (plus whole)
/// - Map field `#3` with keys `"a"`, `"b"`, unmentioned sentinel `"c"` at byte offsets `0..8, 100`
/// - List field `#4` with indices `0, 1, 2, 3` and tail sentinel `99` at byte offsets `0..8, 100`
fn build_byte_range_universe() -> Vec<FieldPath> {
    use protoarc_rule::ByteRange;
    let offsets = [0u64, 1, 2, 3, 4, 5, 6, 7, 100];
    let mut u = Vec::with_capacity(200);

    // Root and unmentioned sentinel field #5 (for `complement()` separation).
    u.push(fp(vec![]));
    u.push(fp(vec![PathStep::field(5)]));

    // Direct bytes field #1.
    u.push(fp(vec![PathStep::field(1)]));
    for &b in &offsets {
        u.push(fp(vec![PathStep::byte_range(
            1,
            ByteRange::bounded(b, b + 1),
        )]));
    }

    // Map field #3: unsubscripted, wildcard, keys "a", "b", unmentioned sentinel "c".
    u.push(fp(vec![PathStep::field(3)]));
    u.push(fp(vec![PathStep::wildcard(3)]));
    for &b in &offsets {
        u.push(fp(vec![
            PathStep::wildcard(3).with_byte_range(ByteRange::bounded(b, b + 1)),
        ]));
    }
    for k in ["a", "b", "c"] {
        u.push(fp(vec![key_step(3, k)]));
        for &b in &offsets {
            u.push(fp(vec![
                key_step(3, k).with_byte_range(ByteRange::bounded(b, b + 1)),
            ]));
        }
    }

    // List field #4: unsubscripted, wildcard, concrete indices 0..=6 and tail sentinel 99.
    u.push(fp(vec![PathStep::field(4)]));
    u.push(fp(vec![PathStep::wildcard(4)]));
    for &b in &offsets {
        u.push(fp(vec![
            PathStep::wildcard(4).with_byte_range(ByteRange::bounded(b, b + 1)),
        ]));
    }
    for idx in [0usize, 1, 2, 3, 4, 5, 6, 99] {
        u.push(fp(vec![PathStep::index(4, idx)]));
        for &b in &offsets {
            u.push(fp(vec![
                PathStep::index(4, idx).with_byte_range(ByteRange::bounded(b, b + 1)),
            ]));
        }
    }
    u
}

fn rand_byte_range(rng: &mut Rng) -> Option<protoarc_rule::ByteRange> {
    use protoarc_rule::ByteRange;
    match rng.usize(5) {
        0 => None, // whole value
        1 => {
            let start = rng.usize(8) as u64;
            Some(ByteRange::from(start))
        }
        _ => {
            let a = rng.usize(8) as u64;
            let b = rng.usize(8) as u64;
            let lo = a.min(b);
            let hi = a.max(b) + 1;
            Some(ByteRange::bounded(lo, hi))
        }
    }
}

fn rand_byte_range_atom(rng: &mut Rng) -> RegionMask {
    let br = rand_byte_range(rng);
    let mut step = match rng.usize(7) {
        0 => PathStep::field(1),
        1 => PathStep::wildcard(3),
        2 => key_step(3, "a"),
        3 => key_step(3, "b"),
        4 => PathStep::wildcard(4),
        5 => PathStep::index(4, rng.usize(4)),
        _ => {
            let lo = rng.usize(4) as i64;
            let end = if rng.bool() {
                None
            } else {
                Some(lo + 1 + rng.usize(3) as i64)
            };
            range_step(4, Some(lo), end, false)
        }
    };
    if let Some(r) = br {
        step = step.with_byte_range(r);
    }
    RegionMask::from_path(&fp(vec![step]))
}

fn rand_byte_range_region(rng: &mut Rng, terms: usize) -> RegionMask {
    let mut acc = RegionMask::empty();
    for _ in 0..terms {
        let atom = rand_byte_range_atom(rng);
        match rng.usize(4) {
            0 | 1 => acc = acc.union(&atom),
            2 => acc = acc.difference(&atom),
            _ => acc = acc.intersect(&atom),
        }
    }
    if rng.usize(10) == 0 {
        acc = acc.complement();
    }
    acc
}

#[test]
fn randomized_3000_byte_range_poset_and_functor_algebra_oracle() {
    use protoarc_tree::{DerivationId, FunctorDemand};

    let t0 = Instant::now();
    let universe = build_byte_range_universe();
    let mut rng = Rng::new(0x0707_B77E_FA11_C0DE);

    for trial in 0..3_000usize {
        let na = 1 + rng.usize(4);
        let a = rand_byte_range_region(&mut rng, na);
        let nb = 1 + rng.usize(4);
        let b = rand_byte_range_region(&mut rng, nb);
        let nc = 1 + rng.usize(3);
        let c = rand_byte_range_region(&mut rng, nc);

        // Ground-truth indicator vectors over the separating byte-point universe.
        let va: Vec<bool> = universe.iter().map(|p| a.contains(p)).collect();
        let vb: Vec<bool> = universe.iter().map(|p| b.contains(p)).collect();
        let vc: Vec<bool> = universe.iter().map(|p| c.contains(p)).collect();

        // 1. Möbius indicator invariant ∈ {0, 1} at every concrete byte point.
        for (idx, p) in universe.iter().enumerate() {
            let eff_a = a.as_mask_tree().effective_at(p);
            assert!(
                eff_a == 0 || eff_a == 1,
                "trial {trial}: Mobius invariant violated for A at {p:?}: {eff_a}"
            );
            assert_eq!(eff_a == 1, va[idx]);
        }

        // 2. Boolean algebra laws with ByteRange intervals + wildcards + exclusions.
        let u_ab = a.union(&b);
        let i_ab = a.intersect(&b);
        let d_ab = a.difference(&b);
        let neg_a = a.complement();
        let demorgan = a.complement().intersect(&b.complement());
        let u_ab_comp = u_ab.complement();

        for (idx, p) in universe.iter().enumerate() {
            assert_eq!(
                u_ab.contains(p),
                va[idx] || vb[idx],
                "trial {trial}: union mismatch at {p:?}"
            );
            assert_eq!(
                i_ab.contains(p),
                va[idx] && vb[idx],
                "trial {trial}: intersect mismatch at {p:?}"
            );
            assert_eq!(
                d_ab.contains(p),
                va[idx] && !vb[idx],
                "trial {trial}: difference mismatch at {p:?}"
            );
            assert_eq!(
                neg_a.contains(p),
                !va[idx],
                "trial {trial}: complement mismatch at {p:?}"
            );
            assert_eq!(
                demorgan.contains(p),
                u_ab_comp.contains(p),
                "trial {trial}: De Morgan mismatch at {p:?}"
            );
        }
        assert_eq!(
            a.is_subset(&b),
            va.iter().zip(&vb).all(|(&x, &y)| !x || y),
            "trial {trial}: is_subset mismatch"
        );
        assert_eq!(
            a.is_disjoint(&b),
            va.iter().zip(&vb).all(|(&x, &y)| !(x && y)),
            "trial {trial}: is_disjoint mismatch"
        );

        // 3. MaskTree<i64> module laws (add_region, intersect, difference, map_homomorphic,
        //    and non-homomorphic map_effective) over ByteRange regions.
        let w1 = rng.i64_nonzero();
        let w2 = rng.i64_nonzero();
        let mut tree: MaskTree<i64> = MaskTree::new();
        tree.add_region(&a, &w1);
        tree.add_region(&b, &w2);
        let restricted = tree.intersect(&c);
        let differed = tree.difference(&c);
        let mapped_hom = tree.map_homomorphic(|v| v * 3);
        let mapped_eff = tree.map_effective(|v| if *v > 0 { 1i64 } else { 0i64 });

        for (idx, p) in universe.iter().enumerate() {
            let expected = (if va[idx] { w1 } else { 0 }) + (if vb[idx] { w2 } else { 0 });
            assert_eq!(
                tree.effective_at(p),
                expected,
                "trial {trial}: MaskTree add_region mismatch at {p:?}"
            );
            assert_eq!(
                restricted.effective_at(p),
                if vc[idx] { expected } else { 0 },
                "trial {trial}: MaskTree intersect mismatch at {p:?}"
            );
            assert_eq!(
                differed.effective_at(p),
                if !vc[idx] { expected } else { 0 },
                "trial {trial}: MaskTree difference mismatch at {p:?}"
            );
            assert_eq!(
                mapped_hom.effective_at(p),
                expected * 3,
                "trial {trial}: map_homomorphic mismatch at {p:?}"
            );
            assert_eq!(
                mapped_eff.effective_at(p),
                if expected > 0 { 1 } else { 0 },
                "trial {trial}: map_effective mismatch at {p:?}"
            );
        }

        // 4. FunctorDemand sublinear affected_derivations soundness & completeness oracle.
        if trial % 5 == 0 {
            let mut demand = FunctorDemand::new();
            let mut expected_regions: Vec<(DerivationId, RegionMask)> = Vec::new();
            for d in 0..6u8 {
                let id = DerivationId::from_name(&format!("d_{d}"));
                let nr = 1 + rng.usize(3);
                let r = rand_byte_range_region(&mut rng, nr);
                demand.register(&r, id);
                expected_regions.push((id, r));
            }
            let fast = demand.affected_derivations(&c);
            let linear = demand.affected_derivations_linear_scan(&c);
            assert_eq!(
                fast.len(),
                linear.len(),
                "trial {trial}: FunctorDemand fast vs linear count mismatch"
            );
            for (id, r) in &expected_regions {
                let oracle_dirty = r.intersect(&c);
                assert_eq!(
                    fast.contains_key(id),
                    !oracle_dirty.is_empty(),
                    "trial {trial}: FunctorDemand membership mismatch for {id:?}"
                );
                if let Some(got) = fast.get(id) {
                    let lin = linear.get(id).expect("present in linear scan");
                    for p in &universe {
                        let exp = oracle_dirty.contains(p);
                        assert_eq!(
                            got.contains(p),
                            exp,
                            "trial {trial}: FunctorDemand dirty region mismatch at {p:?}"
                        );
                        assert_eq!(lin.contains(p), exp);
                    }
                }
            }
        }
    }

    eprintln!(
        "randomized_3000_byte_range_poset_and_functor_algebra_oracle: 3000 trials x {} byte-points passed in {:?}",
        universe.len(),
        t0.elapsed()
    );
}
