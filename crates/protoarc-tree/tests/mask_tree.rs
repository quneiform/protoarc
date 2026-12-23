// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Comprehensive tests for the generic `MaskTree<A>` region algebra.

use std::collections::BTreeSet;

use protoarc_rule::{IndexRange as SubscriptIndexRange, MapKey, PathStep};
use protoarc_tree::mask_tree::{
    IndexRange, MaskAnnotation, MaskGroup, MaskOverlap, MaskTree, Presence, RegionMask, ZSet,
};
use protoarc_tree::{FieldPath, Mask};

const PATIENT: u32 = 1;
const NAME: u32 = 1;
const AGE: u32 = 2;
const ADDRESS: u32 = 3;
const LIST: u32 = 4;
const SUB: u32 = 1;
const OTHER: u32 = 9;

fn path_patient() -> FieldPath {
    FieldPath::fields(&[PATIENT])
}

fn path_patient_name() -> FieldPath {
    FieldPath::fields(&[PATIENT, NAME])
}

fn path_patient_age() -> FieldPath {
    FieldPath::fields(&[PATIENT, AGE])
}

fn path_patient_address() -> FieldPath {
    FieldPath::fields(&[PATIENT, ADDRESS])
}

#[test]
fn coverage_multiplicity_propagates_from_ancestor_without_enumerating_descendants() {
    // patient.name + patient.age + patient
    let mut tree: MaskTree<u32> = MaskTree::new();
    tree.insert(&path_patient_name(), 1);
    tree.insert(&path_patient_age(), 1);
    tree.insert(&path_patient(), 1);

    assert_eq!(tree.effective_at(&path_patient_name()), 2);
    assert_eq!(tree.effective_at(&path_patient_age()), 2);
    assert_eq!(tree.effective_at(&path_patient_address()), 1);
    assert_eq!(tree.effective_at(&path_patient()), 1);
    assert_eq!(tree.effective_at(&FieldPath::fields(&[OTHER])), 0);
}

#[test]
fn same_source_deduplication_zset_vs_u32_multiplicity() {
    let mut counts: MaskTree<u32> = MaskTree::new();
    let mut sources: MaskTree<ZSet<usize>> = MaskTree::new();

    let source_a = ZSet::singleton(7, 1);
    let source_b = ZSet::singleton(11, 1);

    for p in [path_patient_name(), path_patient_age(), path_patient()] {
        counts.insert(&p, 1);
        sources.insert(&p, source_a.clone());
    }
    counts.insert(&path_patient_name(), 1);
    sources.insert(&path_patient_name(), source_b);

    // Raw multiplicity counts every overlapping entry (source_a twice + source_b once = 3).
    assert_eq!(counts.effective_at(&path_patient_name()), 3);
    assert_eq!(counts.effective_at(&path_patient_age()), 2);
    assert_eq!(counts.effective_at(&path_patient_address()), 1);

    // ZSet deduplicates distinct positive sources via `.support()` / `.positive_len()`,
    // while retaining exact signed weight per source for retraction.
    let eff_name = sources.effective_at(&path_patient_name());
    assert_eq!(eff_name.weight(&7), 2);
    assert_eq!(eff_name.weight(&11), 1);
    assert_eq!(eff_name.positive_len(), 2);
    assert_eq!(eff_name.support().copied().collect::<Vec<_>>(), vec![7, 11]);

    let eff_age = sources.effective_at(&path_patient_age());
    assert_eq!(eff_age.weight(&7), 2);
    assert_eq!(eff_age.positive_len(), 1);
    assert_eq!(eff_age.support().copied().collect::<Vec<_>>(), vec![7]);

    let eff_addr = sources.effective_at(&path_patient_address());
    assert_eq!(eff_addr.weight(&7), 1);
    assert_eq!(eff_addr.positive_len(), 1);
}

#[test]
fn abelian_group_dd_retractions_and_pruning_to_empty() {
    let mut a: MaskTree<ZSet<u32>> = MaskTree::new();
    a.insert(&path_patient_name(), ZSet::singleton(1, 1));
    a.insert(
        &FieldPath::new(vec![PathStep::key(2, MapKey::String("k0".into()))]),
        ZSet::singleton(2, 1),
    );
    a.insert_index_range(
        &FieldPath::new(Vec::new()),
        LIST,
        IndexRange::from(3),
        ZSet::singleton(3, 1),
    );

    let mut b: MaskTree<ZSet<u32>> = MaskTree::new();
    b.insert(&path_patient_name(), ZSet::singleton(1, 1));
    b.insert(&path_patient_age(), ZSet::singleton(4, 2));
    b.insert(
        &FieldPath::new(vec![PathStep::index(LIST, 4), PathStep::field(SUB)]),
        ZSet::singleton(5, 1),
    );
    b.insert_index_range(
        &FieldPath::new(Vec::new()),
        LIST,
        IndexRange::half_open(1, 5),
        ZSet::singleton(6, 1),
    );

    // Commutativity: A + B == B + A.
    let ab = a.add(&b);
    let ba = b.add(&a);
    assert_eq!(ab, ba);

    // Exact inverse: (A + B) - B == A, with all temporary nodes pruned.
    let restored = ab.subtract(&b);
    assert_eq!(restored, a);
    assert_eq!(ab.sub(&b), a);

    // Self-cancellation: A - A is structurally empty.
    let zero = a.subtract(&a);
    assert!(zero.is_empty());
    assert_eq!(zero, MaskTree::new());

    // Negative group elements cancel back to empty: (0 - B) + B == 0.
    let neg_b = MaskTree::<ZSet<u32>>::new().subtract(&b);
    assert!(!neg_b.is_empty());
    assert_eq!(neg_b, b.negate());
    let back_to_zero = neg_b.add(&b);
    assert!(back_to_zero.is_empty());

    // Direct MaskGroup trait axioms on ZSet, i64, and isize.
    let mut z = ZSet::singleton(1u32, 3);
    z.sub_assign(&ZSet::singleton(1u32, 3));
    assert!(z.is_zero());
    assert!(z.is_empty());
    assert_eq!(5i64.combine(&5i64.negate()), 0);
    assert_eq!(7isize.combine(&7isize.negate()), 0);

    // Path-level retract prunes cleanly for scalar MaskGroup types too (i64, isize).
    let mut signed: MaskTree<i64> = MaskTree::new();
    signed.insert(&path_patient_name(), 5);
    signed.insert(&path_patient_age(), -3);
    signed.retract(&path_patient_name(), &5);
    signed.retract(&path_patient_age(), &-3);
    assert!(signed.is_empty());

    let mut signed_isize: MaskTree<isize> = MaskTree::singleton(&path_patient(), 4);
    signed_isize.retract(&path_patient(), &4);
    assert!(signed_isize.is_empty());
}

#[test]
fn index_range_open_ended_list_shift_effect_masks() {
    // Model a list shift starting at index 2: `list[2..]`.
    let mut tree: MaskTree<u64> = MaskTree::new();
    tree.insert_index_range(&FieldPath::new(Vec::new()), LIST, IndexRange::from(2), 1);

    let p1 = FieldPath::new(vec![PathStep::index(LIST, 1)]);
    let p2 = FieldPath::new(vec![PathStep::index(LIST, 2)]);
    let p5_sub = FieldPath::new(vec![PathStep::index(LIST, 5), PathStep::field(SUB)]);
    let p_range_0_2 = FieldPath::new(vec![PathStep::range(
        LIST,
        SubscriptIndexRange {
            start: Some(0),
            end: Some(2),
            inclusive: false,
        },
    )]);
    let p_range_1_3 = FieldPath::new(vec![PathStep::range(
        LIST,
        SubscriptIndexRange {
            start: Some(1),
            end: Some(3),
            inclusive: false,
        },
    )]);
    let p_range_3_9 = FieldPath::new(vec![PathStep::range(
        LIST,
        SubscriptIndexRange {
            start: Some(3),
            end: Some(9),
            inclusive: false,
        },
    )]);

    assert_eq!(tree.effective_at(&p1), 0);
    assert_eq!(tree.collect_intersecting(&p1), 0);

    assert_eq!(tree.effective_at(&p2), 1);
    assert_eq!(tree.collect_intersecting(&p2), 1);

    assert_eq!(tree.effective_at(&p5_sub), 1);
    assert_eq!(tree.collect_intersecting(&p5_sub), 1);

    assert_eq!(tree.collect_intersecting(&p_range_0_2), 0);
    // [1, 3) overlaps [2, ∞) at index 2, but is not wholly covered by [2, ∞).
    assert_eq!(tree.effective_at(&p_range_1_3), 0);
    assert_eq!(tree.collect_intersecting(&p_range_1_3), 1);
    // [3, 9) is wholly covered by [2, ∞).
    assert_eq!(tree.effective_at(&p_range_3_9), 1);
    assert_eq!(tree.collect_intersecting(&p_range_3_9), 1);
}

#[test]
fn index_range_methods_and_subscript_conversion() {
    let r2_5 = IndexRange::half_open(2, 5);
    let r5_8 = IndexRange::half_open(5, 8);
    let r4_8 = IndexRange::half_open(4, 8);
    let r2_inf = IndexRange::from(2);
    let r0_inf = IndexRange::from(0);
    let empty = IndexRange::half_open(5, 5);

    assert!(!r2_5.contains(1));
    assert!(r2_5.contains(2));
    assert!(r2_5.contains(4));
    assert!(!r2_5.contains(5));
    assert!(!empty.contains(5));

    assert!(!r2_5.overlaps(r5_8));
    assert!(r2_5.overlaps(r4_8));
    assert!(r2_inf.overlaps(r4_8));
    assert!(!empty.overlaps(r0_inf));

    assert!(r2_inf.covers(r2_5));
    assert!(r2_inf.covers(r5_8));
    assert!(!r2_5.covers(r2_inf));
    assert!(r2_5.covers(empty));
    assert!(!empty.covers(r2_5));

    assert_eq!(
        IndexRange::from_subscript_range(SubscriptIndexRange {
            start: Some(2),
            end: Some(4),
            inclusive: true,
        }),
        Some(IndexRange::half_open(2, 5))
    );
    assert_eq!(
        IndexRange::from_subscript_range(SubscriptIndexRange {
            start: None,
            end: Some(3),
            inclusive: false,
        }),
        Some(IndexRange::half_open(0, 3))
    );
    assert_eq!(
        IndexRange::from_subscript_range(SubscriptIndexRange {
            start: Some(2),
            end: None,
            inclusive: false,
        }),
        Some(IndexRange::from(2))
    );
    assert_eq!(
        IndexRange::from_subscript_range(SubscriptIndexRange {
            start: Some(-2),
            end: None,
            inclusive: false,
        }),
        None
    );
}

#[test]
fn query_overlap_separates_ancestors_exact_and_descendants() {
    // Use bitmask-like distinct BTreeSet tags to verify exact attribution of every node.
    let tag = |s: &'static str| BTreeSet::from([s]);

    let mut tree: MaskTree<BTreeSet<&'static str>> = MaskTree::new();
    tree.insert(&FieldPath::new(Vec::new()), tag("root"));
    tree.insert(&path_patient(), tag("patient"));
    tree.insert(&path_patient_name(), tag("patient.name"));
    tree.insert(
        &FieldPath::fields(&[PATIENT, NAME, 1]),
        tag("patient.name.first"),
    );
    tree.insert(&path_patient_age(), tag("patient.age"));

    let ov = tree.query_overlap(&path_patient_name());
    assert_eq!(ov.ancestors, BTreeSet::from(["root", "patient"]));
    assert_eq!(ov.exact, BTreeSet::from(["patient.name"]));
    assert_eq!(ov.descendants, BTreeSet::from(["patient.name.first"]));
    assert_eq!(
        ov.ancestors.combine(&ov.exact),
        tree.effective_at(&path_patient_name())
    );
    assert_eq!(ov.total(), tree.collect_intersecting(&path_patient_name()));

    // Subscript overlap: whole list + list[2..] + list[3] + list[3].sub + list[*].sub.
    let mut list_tree: MaskTree<BTreeSet<&'static str>> = MaskTree::new();
    list_tree.insert(&FieldPath::fields(&[LIST]), tag("list"));
    list_tree.insert_index_range(
        &FieldPath::new(Vec::new()),
        LIST,
        IndexRange::from(2),
        tag("list[2..]"),
    );
    list_tree.insert(
        &FieldPath::new(vec![PathStep::index(LIST, 3)]),
        tag("list[3]"),
    );
    list_tree.insert(
        &FieldPath::new(vec![PathStep::index(LIST, 3), PathStep::field(SUB)]),
        tag("list[3].sub"),
    );
    list_tree.insert(
        &FieldPath::new(vec![PathStep::wildcard(LIST), PathStep::field(SUB)]),
        tag("list[*].sub"),
    );

    let q_idx3 = FieldPath::new(vec![PathStep::index(LIST, 3)]);
    let ov_idx3 = list_tree.query_overlap(&q_idx3);
    assert_eq!(ov_idx3.ancestors, BTreeSet::from(["list", "list[2..]"]));
    assert_eq!(ov_idx3.exact, BTreeSet::from(["list[3]"]));
    assert_eq!(
        ov_idx3.descendants,
        BTreeSet::from(["list[3].sub", "list[*].sub"])
    );
    assert_eq!(ov_idx3.total(), list_tree.collect_intersecting(&q_idx3));

    // Whole-field query treats subscripted children as strict descendants.
    let mut map_tree: MaskTree<u32> = MaskTree::new();
    map_tree.insert(
        &FieldPath::new(vec![
            PathStep::key(2, MapKey::String("a".into())),
            PathStep::field(1),
        ]),
        3,
    );
    map_tree.insert(
        &FieldPath::new(vec![PathStep::key(2, MapKey::String("b".into()))]),
        5,
    );
    assert_eq!(
        map_tree.query_overlap(&FieldPath::fields(&[2])),
        MaskOverlap {
            ancestors: 0,
            exact: 0,
            descendants: 8,
        }
    );
}

#[test]
fn is_covered_by_handles_whole_fields_subscripts_and_index_ranges() {
    let mut ceiling = MaskTree::<Presence>::new();
    ceiling.insert(&path_patient(), Presence::PRESENT);
    ceiling.insert_index_range(
        &FieldPath::new(Vec::new()),
        LIST,
        IndexRange::half_open(0, 5),
        Presence::PRESENT,
    );
    ceiling.insert_index_range(
        &FieldPath::new(Vec::new()),
        LIST,
        IndexRange::half_open(5, 10),
        Presence::PRESENT,
    );
    ceiling.insert(
        &FieldPath::new(vec![PathStep::wildcard(2), PathStep::field(1)]),
        Presence::PRESENT,
    );

    // Sub-fields, concrete indices, contiguous range union [2, 8) ⊆ [0, 5) ∪ [5, 10),
    // and map-key sub-field under wildcard ceiling are all covered.
    let mut covered: MaskTree<u32> = MaskTree::new();
    covered.insert(&path_patient_name(), 1);
    covered.insert(&FieldPath::new(vec![PathStep::index(LIST, 3)]), 2);
    covered.insert_index_range(
        &FieldPath::new(Vec::new()),
        LIST,
        IndexRange::half_open(2, 8),
        1,
    );
    covered.insert(
        &FieldPath::new(vec![
            PathStep::key(2, MapKey::String("sec_000".into())),
            PathStep::field(1),
        ]),
        1,
    );
    assert!(covered.is_covered_by(&ceiling));

    // Stepping outside the range ceiling (index 10) fails coverage.
    let mut out_of_range = covered.clone();
    out_of_range.insert(&FieldPath::new(vec![PathStep::index(LIST, 10)]), 1);
    assert!(!out_of_range.is_covered_by(&ceiling));

    // Range exceeding [0, 10) fails coverage.
    let mut wide_range = MaskTree::<u32>::new();
    wide_range.insert_index_range(
        &FieldPath::new(Vec::new()),
        LIST,
        IndexRange::half_open(2, 11),
        1,
    );
    assert!(!wide_range.is_covered_by(&ceiling));

    // Uncovered sibling subfield under map key fails coverage.
    let mut uncovered_key_field = MaskTree::<u32>::new();
    uncovered_key_field.insert(
        &FieldPath::new(vec![
            PathStep::key(2, MapKey::String("sec_000".into())),
            PathStep::field(2),
        ]),
        1,
    );
    assert!(!uncovered_key_field.is_covered_by(&ceiling));

    // Empty tree is always covered, even by an empty ceiling.
    assert!(MaskTree::<u32>::new().is_covered_by(&MaskTree::new()));
}

#[test]
fn intersect_presence_handles_ancestor_descendant_and_range_intersections() {
    // 1. Ancestor in A (`patient = 1`, `patient.name = 2`), descendant in B (`patient.name`).
    let mut a: MaskTree<u32> = MaskTree::new();
    a.insert(&path_patient(), 1);
    a.insert(&path_patient_name(), 2);
    a.insert(&FieldPath::fields(&[OTHER]), 9);

    let b = MaskTree::singleton(&path_patient_name(), Presence::PRESENT);
    let inter = a.intersect_presence(&b);
    assert!(inter.is_covered_by(&b));
    assert_eq!(inter.effective_at(&path_patient_name()), 3);
    assert_eq!(inter.effective_at(&path_patient_age()), 0);
    assert_eq!(inter.effective_at(&path_patient()), 0);
    assert_eq!(inter.effective_at(&FieldPath::fields(&[OTHER])), 0);

    // 2. Descendant in A (`patient.name = 2`, `patient.age = 4`), ancestor in B (`patient`).
    let mut a2: MaskTree<u32> = MaskTree::new();
    a2.insert(&path_patient_name(), 2);
    a2.insert(&path_patient_age(), 4);
    a2.insert(&FieldPath::fields(&[OTHER]), 9);
    let b2 = MaskTree::singleton(&path_patient(), Presence::PRESENT);
    let inter2 = a2.intersect_presence(&b2);
    assert!(inter2.is_covered_by(&b2));
    assert_eq!(inter2.effective_at(&path_patient_name()), 2);
    assert_eq!(inter2.effective_at(&path_patient_age()), 4);
    assert_eq!(inter2.effective_at(&FieldPath::fields(&[OTHER])), 0);

    // 3. Open-ended range in A (`list[2..] = 1`) intersected with bounded range in B (`list[0..5]`).
    let mut a3: MaskTree<u32> = MaskTree::new();
    a3.insert_index_range(&FieldPath::new(Vec::new()), LIST, IndexRange::from(2), 1);
    let mut b3: MaskTree<Presence> = MaskTree::new();
    b3.insert_index_range(
        &FieldPath::new(Vec::new()),
        LIST,
        IndexRange::half_open(0, 5),
        Presence::PRESENT,
    );
    let inter3 = a3.intersect_presence(&b3);
    assert!(inter3.is_covered_by(&b3));
    assert_eq!(
        inter3.effective_at(&FieldPath::new(vec![PathStep::index(LIST, 1)])),
        0
    );
    assert_eq!(
        inter3.effective_at(&FieldPath::new(vec![PathStep::index(LIST, 2)])),
        1
    );
    assert_eq!(
        inter3.effective_at(&FieldPath::new(vec![PathStep::index(LIST, 4)])),
        1
    );
    assert_eq!(
        inter3.effective_at(&FieldPath::new(vec![PathStep::index(LIST, 5)])),
        0
    );

    // 4. Overlapping presence regions in B (`list[0..5]` and `list[3]`) do not double-count A.
    let mut b4 = b3.clone();
    b4.insert(
        &FieldPath::new(vec![PathStep::index(LIST, 3)]),
        Presence::PRESENT,
    );
    let inter4 = a3.intersect_presence(&b4);
    assert!(inter4.is_covered_by(&b4));
    assert_eq!(
        inter4.effective_at(&FieldPath::new(vec![PathStep::index(LIST, 3)])),
        1
    );

    // 5. Index in A (`list[3] = 5`) intersected with wildcard subfield in B (`list[*].sub`).
    let a5 = MaskTree::<u32>::singleton(&FieldPath::new(vec![PathStep::index(LIST, 3)]), 5);
    let b5 = MaskTree::singleton(
        &FieldPath::new(vec![PathStep::wildcard(LIST), PathStep::field(SUB)]),
        Presence::PRESENT,
    );
    let inter5 = a5.intersect_presence(&b5);
    assert!(inter5.is_covered_by(&b5));
    assert_eq!(
        inter5.effective_at(&FieldPath::new(vec![
            PathStep::index(LIST, 3),
            PathStep::field(SUB)
        ])),
        5
    );
    assert_eq!(
        inter5.effective_at(&FieldPath::new(vec![
            PathStep::index(LIST, 3),
            PathStep::field(2)
        ])),
        0
    );
    assert_eq!(
        inter5.effective_at(&FieldPath::new(vec![
            PathStep::index(LIST, 4),
            PathStep::field(SUB)
        ])),
        0
    );

    // 6. Disjoint regions yield an empty tree.
    let disjoint = MaskTree::singleton(&path_patient_name(), 1u32)
        .intersect_presence(&MaskTree::singleton(&path_patient_age(), Presence::PRESENT));
    assert!(disjoint.is_empty());
}

#[test]
fn from_mask_select_matches_mask_semantics() {
    // Empty `select` selects the entire root message.
    let whole_tree = MaskTree::from_mask_select(&Mask::default());
    assert_eq!(
        whole_tree.effective_at(&path_patient_name()),
        Presence::PRESENT
    );
    assert_eq!(
        whole_tree.effective_at(&FieldPath::fields(&[OTHER])),
        Presence::PRESENT
    );

    // Explicit `select` selects only the listed paths.
    let selective = MaskTree::from_mask_select(&Mask::selecting(vec![
        path_patient_name(),
        FieldPath::new(vec![PathStep::index(LIST, 2)]),
    ]));
    assert_eq!(
        selective.effective_at(&path_patient_name()),
        Presence::PRESENT
    );
    assert_eq!(
        selective.effective_at(&path_patient_age()),
        Presence::ABSENT
    );
    assert_eq!(
        selective.effective_at(&FieldPath::new(vec![
            PathStep::index(LIST, 2),
            PathStep::field(SUB)
        ])),
        Presence::PRESENT
    );
    assert_eq!(
        selective.effective_at(&FieldPath::new(vec![PathStep::index(LIST, 3)])),
        Presence::ABSENT
    );
}

#[test]
fn region_mask_mobius_include_exclude_reinclude_and_algebra_laws() {
    let ssn = FieldPath::fields(&[PATIENT, 5]);
    let ssn_full = FieldPath::fields(&[PATIENT, 5, 1]);
    let ssn_last4 = FieldPath::fields(&[PATIENT, 5, 2]);
    let future_field = FieldPath::fields(&[PATIENT, 99]);

    let p = RegionMask::from_path(&path_patient());
    let no_ssn = p.difference(&RegionMask::from_path(&ssn));
    let with_last4 = no_ssn.union(&RegionMask::from_path(&ssn_last4));

    // Three-level alternating include / exclude / re-include without schema enumeration.
    assert!(with_last4.contains(&path_patient_name()));
    assert!(with_last4.contains(&future_field));
    assert!(!with_last4.contains(&ssn));
    assert!(!with_last4.contains(&ssn_full));
    assert!(with_last4.contains(&ssn_last4));

    // Exact worked intersection: (patient \ patient.ssn) ∩ (patient.name ∪ patient.ssn.last4) == patient.name
    let target =
        RegionMask::from_path(&path_patient_name()).union(&RegionMask::from_path(&ssn_last4));
    assert_eq!(
        no_ssn.intersect(&target),
        RegionMask::from_path(&path_patient_name())
    );

    // Canonical equality & absorption: patient ∪ patient.name == patient.
    assert_eq!(p.union(&RegionMask::from_path(&path_patient_name())), p);

    // Boolean algebra laws: partition, complement, De Morgan, subset.
    let a = with_last4;
    let b = RegionMask::from_path(&path_patient_age()).union(&RegionMask::from_path(&ssn));
    assert_eq!(a.difference(&b).union(&a.intersect(&b)), a);
    assert_eq!(
        a.union(&b).complement(),
        a.complement().intersect(&b.complement())
    );
    assert_eq!(
        a.intersect(&b).complement(),
        a.complement().union(&b.complement())
    );
    assert!(a.intersect(&b).is_subset(&a));
    assert!(a.is_subset(&a.union(&b)));
    assert!(a.difference(&b).is_disjoint(&b));
    assert_eq!(
        a.symmetric_difference(&b),
        a.difference(&b).union(&b.difference(&a))
    );
    assert!(a.symmetric_difference(&a).is_empty());

    // Mask { select, drop } exact conversion.
    let mask = Mask::new(vec![path_patient()], vec![ssn.clone()]);
    assert_eq!(RegionMask::from_mask(&mask), no_ssn);
    let drop_only = Mask::dropping(vec![ssn.clone()]);
    assert_eq!(
        RegionMask::from_mask(&drop_only),
        RegionMask::all().difference(&RegionMask::from_path(&ssn))
    );
}

#[test]
fn region_mask_product_poset_wildcard_and_map_keys() {
    let all_sub1 = RegionMask::from_path(&FieldPath::new(vec![
        PathStep::wildcard(2),
        PathStep::field(1),
    ]));
    let alice = RegionMask::from_path(&FieldPath::new(vec![PathStep::key(
        2,
        MapKey::String("alice".into()),
    )]));
    let combined = all_sub1.union(&alice);

    let bob_sub1 = FieldPath::new(vec![
        PathStep::key(2, MapKey::String("bob".into())),
        PathStep::field(1),
    ]);
    let bob_sub2 = FieldPath::new(vec![
        PathStep::key(2, MapKey::String("bob".into())),
        PathStep::field(2),
    ]);
    let alice_sub1 = FieldPath::new(vec![
        PathStep::key(2, MapKey::String("alice".into())),
        PathStep::field(1),
    ]);
    let alice_sub2 = FieldPath::new(vec![
        PathStep::key(2, MapKey::String("alice".into())),
        PathStep::field(2),
    ]);

    assert!(combined.contains(&bob_sub1));
    assert!(!combined.contains(&bob_sub2));
    assert!(combined.contains(&alice_sub1));
    assert!(combined.contains(&alice_sub2));
    // Verify exact Mobius invariant: effective_at == 1 (never 2!) at the overlap `alice.sub1`.
    assert_eq!(combined.as_mask_tree().effective_at(&alice_sub1), 1);

    // Subtracting `alice.sub1` from `combined` leaves `bob.sub1` and `alice.sub2` intact!
    let without_alice_sub1 = combined.difference(&RegionMask::from_path(&alice_sub1));
    assert!(without_alice_sub1.contains(&bob_sub1));
    assert!(without_alice_sub1.contains(&alice_sub2));
    assert!(!without_alice_sub1.contains(&alice_sub1));
    assert_eq!(
        without_alice_sub1.as_mask_tree().effective_at(&alice_sub1),
        0
    );
}

#[test]
fn region_mask_index_ranges_partition_subtract_and_coalesce() {
    let root = FieldPath::new(Vec::new());
    let r1_5 = RegionMask::from_index_range(&root, LIST, IndexRange::half_open(1, 5));
    let r3_7 = RegionMask::from_index_range(&root, LIST, IndexRange::half_open(3, 7));

    // [1..5) \ [3..7) == [1..3)
    let diff = r1_5.difference(&r3_7);
    assert_eq!(
        diff,
        RegionMask::from_index_range(&root, LIST, IndexRange::half_open(1, 3))
    );

    // [1..5) ∩ [3..7) == [3..5)
    assert_eq!(
        r1_5.intersect(&r3_7),
        RegionMask::from_index_range(&root, LIST, IndexRange::half_open(3, 5))
    );

    // [1..5) ∪ [3..7) == [1..7) (adjacent intervals coalesce canonically!)
    assert_eq!(
        r1_5.union(&r3_7),
        RegionMask::from_index_range(&root, LIST, IndexRange::half_open(1, 7))
    );

    // Punching a single-index hole [2] out of [1..5) leaves [1] ∪ [3..5).
    let hole = r1_5.difference(&RegionMask::from_path(&FieldPath::new(vec![
        PathStep::index(LIST, 2),
    ])));
    assert!(hole.contains(&FieldPath::new(vec![PathStep::index(LIST, 1)])));
    assert!(!hole.contains(&FieldPath::new(vec![PathStep::index(LIST, 2)])));
    assert!(hole.contains(&FieldPath::new(vec![PathStep::index(LIST, 3)])));
    assert!(hole.contains(&FieldPath::new(vec![PathStep::index(LIST, 4)])));
    assert!(!hole.contains(&FieldPath::new(vec![PathStep::index(LIST, 5)])));

    // Open-ended list-shift range [2..) \ [4..6) covers 2, 3, 6, 1000, not 1, 4, 5.
    let open = RegionMask::from_index_range(&root, LIST, IndexRange::from(2));
    let cut = open.difference(&RegionMask::from_index_range(
        &root,
        LIST,
        IndexRange::half_open(4, 6),
    ));
    assert!(!cut.contains(&FieldPath::new(vec![PathStep::index(LIST, 1)])));
    assert!(cut.contains(&FieldPath::new(vec![PathStep::index(LIST, 2)])));
    assert!(cut.contains(&FieldPath::new(vec![PathStep::index(LIST, 3)])));
    assert!(!cut.contains(&FieldPath::new(vec![PathStep::index(LIST, 4)])));
    assert!(!cut.contains(&FieldPath::new(vec![PathStep::index(LIST, 5)])));
    assert!(cut.contains(&FieldPath::new(vec![PathStep::index(LIST, 6)])));
    assert!(cut.contains(&FieldPath::new(vec![PathStep::index(LIST, 1000)])));
}

#[test]
fn mask_group_exact_region_restriction_and_predicates() {
    let ssn = FieldPath::fields(&[PATIENT, 5]);
    let ssn_last4 = FieldPath::fields(&[PATIENT, 5, 2]);
    let root = FieldPath::new(Vec::new());

    // Build a ZSet<u32> tree with whole-patient annotation, overlapping list ranges, and nested field.
    let mut tree: MaskTree<ZSet<u32>> = MaskTree::new();
    tree.insert(&path_patient(), ZSet::singleton(1, 1));
    tree.insert(&path_patient_name(), ZSet::singleton(2, 1));
    tree.insert_index_range(
        &root,
        LIST,
        IndexRange::half_open(1, 5),
        ZSet::singleton(3, 1),
    );
    tree.insert_index_range(
        &root,
        LIST,
        IndexRange::half_open(3, 7),
        ZSet::singleton(4, 1),
    );

    // Region covering `patient \ patient.ssn ∪ patient.ssn.last4 ∪ list[2..6)`.
    let region = RegionMask::from_path(&path_patient())
        .difference(&RegionMask::from_path(&ssn))
        .union(&RegionMask::from_path(&ssn_last4))
        .union(&RegionMask::from_index_range(
            &root,
            LIST,
            IndexRange::half_open(2, 6),
        ));

    let inter = tree.intersect(&region);
    let diff = tree.difference(&region);

    assert_eq!(inter.effective_at(&path_patient_name()).weight(&1), 1);
    assert_eq!(inter.effective_at(&path_patient_name()).weight(&2), 1);
    assert!(inter.effective_at(&ssn).is_empty());
    assert_eq!(inter.effective_at(&ssn_last4).weight(&1), 1);
    assert!(
        inter
            .effective_at(&FieldPath::new(vec![PathStep::index(LIST, 1)]))
            .is_empty()
    );
    assert_eq!(
        inter
            .effective_at(&FieldPath::new(vec![PathStep::index(LIST, 3)]))
            .support()
            .copied()
            .collect::<Vec<_>>(),
        vec![3, 4]
    );
    assert!(
        inter
            .effective_at(&FieldPath::new(vec![PathStep::index(LIST, 6)]))
            .is_empty()
    );

    assert_eq!(diff.effective_at(&ssn).weight(&1), 1);
    assert!(diff.effective_at(&ssn_last4).is_empty());
    assert_eq!(
        diff.effective_at(&FieldPath::new(vec![PathStep::index(LIST, 1)]))
            .weight(&3),
        1
    );
    assert_eq!(
        diff.effective_at(&FieldPath::new(vec![PathStep::index(LIST, 6)]))
            .weight(&4),
        1
    );

    assert!(inter.is_subset(&region));
    assert!(diff.is_disjoint(&region));
    assert!(!tree.is_subset(&region));
    assert!(!tree.is_disjoint(&region));
    assert_eq!(
        inter.add(&diff).intersect(&RegionMask::all()),
        tree.intersect(&RegionMask::all())
    );
}
