//! core/E5.0.1, E5.A2 (b): `ProstTree::get` and `fork` refuse a wildcard or range by name,
//! through the `ProtoTree` trait, as the other backends do.

// Only the snapshot descriptor is used here; the shared helpers serve backend_parity.
#[allow(dead_code)]
mod common;

use protoarc::{
    FieldDiff, FieldEdit, FieldPath, FieldValue, IndexRange, PathStep, ProtoTree, Subscript,
    SubscriptKind, TreeDesc, provisional_chunk_config,
};
use protoarc_prost::{ProstBackendError, ProstTree};
use protoarc_tree::RedactionMode;

#[test]
fn prost_tree_get_and_fork_refuse_inexact_paths() {
    let tree = ProstTree::new(
        common::prost_snapshot_descriptor(),
        TreeDesc::sha256(RedactionMode::None, provisional_chunk_config()),
    );
    let last_ten = IndexRange {
        start: Some(-10),
        end: None,
        inclusive: false,
    };
    // 2: repeated txs; 3: map accounts.
    for (path, field, kind) in [
        (
            FieldPath::new(vec![PathStep::wildcard(2)]),
            2,
            SubscriptKind::Wildcard,
        ),
        (
            FieldPath::new(vec![PathStep::range(2, last_ten)]),
            2,
            SubscriptKind::Range,
        ),
        (
            FieldPath::new(vec![PathStep::wildcard(3)]),
            3,
            SubscriptKind::Wildcard,
        ),
        (
            FieldPath::new(vec![PathStep::wildcard(2), PathStep::field(1)]),
            2,
            SubscriptKind::Wildcard,
        ),
    ] {
        let refused = |e: ProstBackendError| {
            matches!(e, ProstBackendError::InexactSubscript { field_number, kind: k }
                if field_number == field && k == kind)
        };
        assert!(refused(tree.get(&path).err().unwrap()), "get {path:?}");
        let set = FieldDiff::new(vec![FieldEdit::set(path.clone(), FieldValue::string("x"))]);
        assert!(refused(tree.fork(&set).err().unwrap()), "fork set {path:?}");
        let remove = FieldDiff::new(vec![FieldEdit::remove(path.clone())]);
        assert!(
            refused(tree.fork(&remove).err().unwrap()),
            "fork remove {path:?}"
        );
    }
    // An exact path still resolves.
    let idx = FieldPath::new(vec![PathStep {
        field_number: 2,
        subscript: Some(Subscript::Index(0)),
    }]);
    assert!(tree.get(&idx).unwrap().is_none());
}
