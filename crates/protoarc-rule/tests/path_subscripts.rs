// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

#![cfg(feature = "alloc")]
//! `IndexRange` resolution against a list length, and the subscript
//! kinds a path can carry.

use protoarc_rule::{FieldPath, IndexRange, MapKey, PathStep, Subscript, SubscriptKind};

fn r(start: Option<i64>, end: Option<i64>, inclusive: bool) -> IndexRange {
    IndexRange {
        start,
        end,
        inclusive,
    }
}

/// Each row: (description, range, expected positions for len 0, len 1, len 25).
#[test]
fn index_range_resolution_table() {
    type Row = (&'static str, IndexRange, [(usize, usize); 3]);
    let rows: &[Row] = &[
        (
            "start=-10: the last ten, fewer when len < 10",
            r(Some(-10), None, false),
            [(0, 0), (0, 1), (15, 25)],
        ),
        (
            "start=-1: the latest element",
            r(Some(-1), None, false),
            [(0, 0), (0, 1), (24, 25)],
        ),
        (
            "start=2, end=4: positions 2 and 3",
            r(Some(2), Some(4), false),
            [(0, 0), (1, 1), (2, 4)],
        ),
        (
            "start=2, end=4, inclusive: positions 2, 3 and 4",
            r(Some(2), Some(4), true),
            [(0, 0), (1, 1), (2, 5)],
        ),
        (
            "start > end: empty, not an error",
            r(Some(5), Some(3), false),
            [(0, 0), (1, 1), (5, 5)],
        ),
        (
            "start > end, inclusive: empty",
            r(Some(5), Some(3), true),
            [(0, 0), (1, 1), (5, 5)],
        ),
        (
            "offsets beyond both ends are clamped",
            r(Some(-100), Some(100), false),
            [(0, 0), (0, 1), (0, 25)],
        ),
        (
            "start beyond the end is clamped to an empty tail",
            r(Some(30), None, false),
            [(0, 0), (1, 1), (25, 25)],
        ),
        (
            "end before the start of the list is clamped to empty",
            r(None, Some(-30), false),
            [(0, 0), (0, 0), (0, 0)],
        ),
        (
            "inclusive end past the list is clamped",
            r(Some(0), Some(i64::MAX), true),
            [(0, 0), (0, 1), (0, 25)],
        ),
        (
            "negative end: all but the last two",
            r(None, Some(-2), false),
            [(0, 0), (0, 0), (0, 23)],
        ),
        (
            "negative inclusive end: through the last element",
            r(None, Some(-1), true),
            [(0, 0), (0, 1), (0, 25)],
        ),
        (
            "absent start and end: the whole list",
            r(None, None, false),
            [(0, 0), (0, 1), (0, 25)],
        ),
        (
            "absent start and end, inclusive: the whole list",
            r(None, None, true),
            [(0, 0), (0, 1), (0, 25)],
        ),
        (
            "extreme offsets do not overflow",
            r(Some(i64::MIN), Some(i64::MIN), true),
            [(0, 0), (0, 0), (0, 0)],
        ),
    ];
    for (what, range, expected) in rows {
        for (len, (lo, hi)) in [0usize, 1, 25].into_iter().zip(expected.iter().copied()) {
            assert_eq!(range.resolve(len), lo..hi, "{what}, len {len}");
        }
    }
}

#[test]
fn index_range_prints_its_text_form() {
    assert_eq!(r(Some(2), Some(5), false).to_string(), "2..5");
    assert_eq!(r(Some(2), Some(4), true).to_string(), "2..=4");
    assert_eq!(r(Some(-10), None, false).to_string(), "-10..");
    assert_eq!(r(None, Some(3), false).to_string(), "..3");
    assert_eq!(r(None, None, false).to_string(), "..");
}

#[test]
fn subscript_kinds_and_exactness() {
    let cases = [
        (Subscript::Index(3), SubscriptKind::Index, true),
        (
            Subscript::Key(MapKey::String("a".into())),
            SubscriptKind::Key,
            true,
        ),
        (Subscript::Wildcard, SubscriptKind::Wildcard, false),
        (
            Subscript::Range(r(Some(-10), None, false)),
            SubscriptKind::Range,
            false,
        ),
    ];
    for (sub, kind, exact) in cases {
        assert_eq!(sub.kind(), kind, "{sub:?}");
        assert_eq!(sub.is_exact(), exact, "{sub:?}");
    }
    assert_eq!(SubscriptKind::Wildcard.to_string(), "wildcard");
    assert_eq!(SubscriptKind::Range.to_string(), "range");
}

#[test]
fn first_inexact_step_names_its_field() {
    let exact = FieldPath::new(vec![PathStep::index(1, 0), PathStep::field(2)]);
    assert_eq!(exact.first_inexact(), None);

    let wild = FieldPath::new(vec![
        PathStep::field(1),
        PathStep::wildcard(4),
        PathStep::range(5, r(Some(1), None, false)),
    ]);
    assert_eq!(wild.first_inexact(), Some((4, SubscriptKind::Wildcard)));

    let range = FieldPath::new(vec![PathStep::range(7, r(None, Some(2), true))]);
    assert_eq!(range.first_inexact(), Some((7, SubscriptKind::Range)));
}

#[test]
fn overlap_with_a_wildcard_or_range_is_conservative() {
    let wild = FieldPath::new(vec![PathStep::wildcard(1)]);
    let range = FieldPath::new(vec![PathStep::range(1, r(Some(5), Some(6), false))]);
    let idx = FieldPath::new(vec![PathStep::index(1, 0)]);
    let other = FieldPath::new(vec![PathStep::index(2, 0)]);
    // Without a length a range cannot be resolved, so overlap is reported whenever the field
    // numbers agree.
    assert!(wild.overlaps(&idx));
    assert!(range.overlaps(&idx));
    assert!(idx.overlaps(&range));
    assert!(!wild.overlaps(&other));
}
