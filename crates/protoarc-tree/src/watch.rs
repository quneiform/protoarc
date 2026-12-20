// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Pure synchronous `FieldPath` watch index over [`ProtoArc`] diffs and state transitions.
//!
//! Higher layers (such as an async host or subscription manager) own channels, tasks, and
//! backpressure; [`WatchSet`] answers the deterministic data-plane question *"which registered
//! watches could have changed under this [`FieldDiff`] or `(before, after)` transition?"*
//!
//! Lookup complexity for [`WatchSet::match_diff`] is $O(|\text{diff}| \cdot \text{depth})$
//! via a path-step trie, independent of the total number of registered watches $K$.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use protoarc_rule::{FieldPath, MapKey, PathStep, Subscript};

use crate::diff::FieldDiff;
use crate::node::{NodeRef, ProtoArc};
use crate::value::FieldValue;

/// Caller-assigned identifier for a registered watch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct WatchId(pub u64);

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum TrieKey {
    /// Matches any edit touching `field_number` regardless of subscript (whole field or wildcard).
    Any(u32),
    /// Matches an edit touching `field_number[index]`.
    Index(u32, usize),
    /// Matches an edit touching `field_number[key]`.
    MapKey(u32, MapKey),
}

impl TrieKey {
    fn from_step(step: &PathStep) -> Self {
        match &step.subscript {
            None | Some(Subscript::Wildcard) | Some(Subscript::Range(_)) => {
                TrieKey::Any(step.field_number)
            }
            Some(Subscript::Index(i)) => TrieKey::Index(step.field_number, *i),
            Some(Subscript::Key(k)) => TrieKey::MapKey(step.field_number, k.clone()),
        }
    }
}

#[derive(Debug, Default, Clone)]
struct TrieNode {
    /// Watches terminating at this exact path prefix (fired whenever this node or any
    /// descendant of it is touched).
    terminal: BTreeSet<WatchId>,
    /// All watches registered at or below this node (fired if an edit overwrites/removes
    /// this entire ancestor node).
    subtree: BTreeSet<WatchId>,
    children: BTreeMap<TrieKey, TrieNode>,
}

impl TrieNode {
    fn insert(&mut self, steps: &[PathStep], id: WatchId) {
        self.subtree.insert(id);
        let Some((first, rest)) = steps.split_first() else {
            self.terminal.insert(id);
            return;
        };
        let key = TrieKey::from_step(first);
        self.children.entry(key).or_default().insert(rest, id);
    }

    fn remove(&mut self, steps: &[PathStep], id: WatchId) -> bool {
        self.subtree.remove(&id);
        let Some((first, rest)) = steps.split_first() else {
            return self.terminal.remove(&id);
        };
        let key = TrieKey::from_step(first);
        if let Some(child) = self.children.get_mut(&key) {
            let removed = child.remove(rest, id);
            if child.subtree.is_empty() && child.terminal.is_empty() {
                self.children.remove(&key);
            }
            removed
        } else {
            false
        }
    }

    fn collect_matching(&self, steps: &[PathStep], out: &mut BTreeSet<WatchId>) {
        // Any watch terminating at this ancestor prefix covers all edits beneath it.
        out.extend(self.terminal.iter().copied());

        let Some((first, rest)) = steps.split_first() else {
            // The edit replaces/removes this entire node, so every watch in its subtree fires.
            out.extend(self.subtree.iter().copied());
            return;
        };

        let exact = TrieKey::from_step(first);
        if let Some(child) = self.children.get(&exact) {
            child.collect_matching(rest, out);
        }
        // If the edit targets a specific subscript, also check watches registered on the
        // unsubscripted field (wildcard / whole-field watch).
        if !matches!(exact, TrieKey::Any(_)) {
            let wild = TrieKey::Any(first.field_number);
            if let Some(child) = self.children.get(&wild) {
                child.collect_matching(rest, out);
            }
        }
    }
}

/// Pure synchronous trie index mapping [`FieldPath`] patterns to [`WatchId`]s.
#[derive(Debug, Default, Clone)]
pub struct WatchSet {
    root: TrieNode,
    registered: BTreeMap<WatchId, Vec<FieldPath>>,
}

impl WatchSet {
    /// Create an empty watch index.
    pub fn new() -> Self {
        Self::default()
    }

    /// Number of registered watches.
    pub fn len(&self) -> usize {
        self.registered.len()
    }

    /// Returns `true` if no watches are registered.
    pub fn is_empty(&self) -> bool {
        self.registered.is_empty()
    }

    /// Register `id` to watch one or more [`FieldPath`]s. Re-registering an existing `id`
    /// replaces its previous watched paths.
    pub fn watch(&mut self, id: WatchId, paths: Vec<FieldPath>) {
        if self.registered.contains_key(&id) {
            self.unwatch(id);
        }
        for p in &paths {
            self.root.insert(p.steps(), id);
        }
        self.registered.insert(id, paths);
    }

    /// Remove `id` from the watch index. Returns `true` if it was present.
    pub fn unwatch(&mut self, id: WatchId) -> bool {
        let Some(paths) = self.registered.remove(&id) else {
            return false;
        };
        for p in &paths {
            self.root.remove(p.steps(), id);
        }
        true
    }

    /// Return the sorted, deduplicated [`WatchId`]s whose watched paths intersect `diff`.
    /// Runs in $O(|\text{diff}| \cdot \text{depth})$ independent of total watch count.
    pub fn match_diff(&self, diff: &FieldDiff) -> Vec<WatchId> {
        let mut matched = BTreeSet::new();
        for edit in diff.edits() {
            self.root.collect_matching(edit.path.steps(), &mut matched);
        }
        matched.into_iter().collect()
    }

    /// Diff-free transition matcher: given `(before, after)` [`ProtoArc`] roots, returns the
    /// [`WatchId`]s whose watched paths actually changed value/identity between `before` and
    /// `after`, short-circuiting untouched subtrees in $O(1)$ via `Arc::ptr_eq` and `TreeHash`.
    pub fn match_transition(&self, before: &ProtoArc, after: &ProtoArc) -> Vec<WatchId> {
        if NodeRef::Hot(Arc::clone(before.root())) == NodeRef::Hot(Arc::clone(after.root())) {
            return Vec::new();
        }
        let mut matched = BTreeSet::new();
        for (&id, paths) in &self.registered {
            for p in paths {
                if path_changed(before, after, p) {
                    matched.insert(id);
                    break;
                }
            }
        }
        matched.into_iter().collect()
    }
}

fn path_changed(before: &ProtoArc, after: &ProtoArc, path: &FieldPath) -> bool {
    let (Ok(b), Ok(a)) = (before.get(path), after.get(path)) else {
        // Conservatively invalidate whenever either side cannot resolve `path`
        // (e.g., an unhydrated cold ancestor/leaf or wildcard path).
        return true;
    };
    match (b, a) {
        (None, None) => false,
        (Some(bv), Some(av)) => !field_value_same(bv, av),
        _ => true,
    }
}

fn field_value_same(a: &FieldValue, b: &FieldValue) -> bool {
    match (a, b) {
        (FieldValue::Message(ra), FieldValue::Message(rb)) => ra == rb,
        (FieldValue::Bytes(ba), FieldValue::Bytes(bb)) => ba == bb,
        (FieldValue::String(sa), FieldValue::String(sb)) => sa == sb,
        (FieldValue::Scalar(sa), FieldValue::Scalar(sb)) => sa == sb,
        _ => a == b,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::diff::FieldEdit;
    use crate::node::ProtoNode;
    use crate::value::Scalar;
    use protoarc_rule::RedactionMode;

    fn sample_arc() -> ProtoArc {
        let mut child_a = BTreeMap::new();
        child_a.insert(1, FieldValue::Scalar(Scalar::Int64(100)));
        child_a.insert(2, FieldValue::Scalar(Scalar::Bool(false)));
        let node_a = Arc::new(ProtoNode::new(RedactionMode::None, child_a, Vec::new()));

        let mut sections = BTreeMap::new();
        let mut sec0 = BTreeMap::new();
        sec0.insert(1, FieldValue::Scalar(Scalar::Uint64(1)));
        sections.insert(
            MapKey::String("sec_000".into()),
            FieldValue::Message(NodeRef::Hot(Arc::new(ProtoNode::new(
                RedactionMode::None,
                sec0,
                Vec::new(),
            )))),
        );
        let mut sec1 = BTreeMap::new();
        sec1.insert(1, FieldValue::Scalar(Scalar::Uint64(1)));
        sections.insert(
            MapKey::String("sec_001".into()),
            FieldValue::Message(NodeRef::Hot(Arc::new(ProtoNode::new(
                RedactionMode::None,
                sec1,
                Vec::new(),
            )))),
        );

        let mut root = BTreeMap::new();
        root.insert(1, FieldValue::Message(NodeRef::Hot(node_a)));
        root.insert(2, FieldValue::Map(Arc::new(sections)));
        ProtoArc::new(RedactionMode::None, root, Vec::new())
    }

    #[test]
    fn match_diff_routes_only_intersecting_watches() {
        let mut ws = WatchSet::new();
        let p_a1 = FieldPath::new(vec![PathStep::field(1), PathStep::field(1)]);
        let p_a_whole = FieldPath::new(vec![PathStep::field(1)]);
        let p_sec0 = FieldPath::new(vec![PathStep {
            field_number: 2,
            subscript: Some(Subscript::Key(MapKey::String("sec_000".into()))),
        }]);
        let p_sec1 = FieldPath::new(vec![PathStep {
            field_number: 2,
            subscript: Some(Subscript::Key(MapKey::String("sec_001".into()))),
        }]);

        ws.watch(WatchId(1), vec![p_a1.clone()]);
        ws.watch(WatchId(2), vec![p_a_whole]);
        ws.watch(WatchId(3), vec![p_sec0.clone()]);
        ws.watch(WatchId(4), vec![p_sec1]);

        let diff_a1 = FieldDiff::new(vec![FieldEdit::set(
            p_a1,
            FieldValue::Scalar(Scalar::Int64(200)),
        )]);
        assert_eq!(ws.match_diff(&diff_a1), vec![WatchId(1), WatchId(2)]);

        let diff_sec0 = FieldDiff::new(vec![FieldEdit::set(
            FieldPath::new(vec![
                PathStep {
                    field_number: 2,
                    subscript: Some(Subscript::Key(MapKey::String("sec_000".into()))),
                },
                PathStep::field(1),
            ]),
            FieldValue::Scalar(Scalar::Uint64(2)),
        )]);
        assert_eq!(ws.match_diff(&diff_sec0), vec![WatchId(3)]);

        assert!(ws.unwatch(WatchId(3)));
        assert!(ws.match_diff(&diff_sec0).is_empty());
    }

    #[test]
    fn match_transition_skips_unchanged_subtrees_in_o1() {
        let base = sample_arc();
        let mut ws = WatchSet::new();
        let p_a1 = FieldPath::new(vec![PathStep::field(1), PathStep::field(1)]);
        let p_sec1 = FieldPath::new(vec![PathStep {
            field_number: 2,
            subscript: Some(Subscript::Key(MapKey::String("sec_001".into()))),
        }]);
        ws.watch(WatchId(10), vec![p_a1.clone()]);
        ws.watch(WatchId(20), vec![p_sec1]);

        // Unchanged transition returns empty immediately via Arc::ptr_eq.
        assert!(ws.match_transition(&base, &base).is_empty());

        let diff = FieldDiff::new(vec![FieldEdit::set(
            p_a1,
            FieldValue::Scalar(Scalar::Int64(999)),
        )]);
        let next = base.fork(&diff).unwrap();
        assert_eq!(ws.match_transition(&base, &next), vec![WatchId(10)]);
    }

    #[test]
    fn cold_watch_invalidation_before_and_after_hydration() {
        use crate::store::MemStore;

        // 1. Nested message with field path [1, 1] = 100.
        let p_11 = FieldPath::new(vec![PathStep::field(1), PathStep::field(1)]);
        let child_v1 = Arc::new(ProtoNode::new(
            RedactionMode::None,
            BTreeMap::from([(1, FieldValue::Scalar(Scalar::Int64(100)))]),
            Vec::new(),
        ));
        let v1 = ProtoArc::new(
            RedactionMode::None,
            BTreeMap::from([(1, FieldValue::Message(NodeRef::Hot(child_v1)))]),
            Vec::new(),
        );

        // 2. Register watch on [1, 1].
        let mut ws = WatchSet::new();
        ws.watch(WatchId(1), vec![p_11.clone()]);

        // 3. Fork with replacement value 999.
        let diff = FieldDiff::new(vec![FieldEdit::set(
            p_11.clone(),
            FieldValue::Scalar(Scalar::Int64(999)),
        )]);
        let v2 = v1.fork(&diff).unwrap();

        // 4. Confirm match_diff and hot match_transition both identify the watch.
        assert_eq!(ws.match_diff(&diff), vec![WatchId(1)]);
        assert_eq!(ws.match_transition(&v1, &v2), vec![WatchId(1)]);

        // 5. Dehydrate both versions into MemStore.
        let store = MemStore::new();
        let r1 = v1.dehydrate(&store).unwrap();
        let r2 = v2.dehydrate(&store).unwrap();

        // 6. Reopen both through ProtoArc::from_cold.
        let cold1 = ProtoArc::from_cold(r1, &store, RedactionMode::None).unwrap();
        let cold2 = ProtoArc::from_cold(r2, &store, RedactionMode::None).unwrap();

        // 7. Confirm their roots differ (and equal-root optimization still short-circuits).
        assert_ne!(cold1.tree_hash(), cold2.tree_hash());
        assert!(ws.match_transition(&cold1, &cold1).is_empty());

        // 8. Confirm match_transition identifies the watch BEFORE and AFTER explicit hydration.
        assert_eq!(ws.match_transition(&cold1, &cold2), vec![WatchId(1)]);
        let hyd1 = cold1.hydrate_path(&p_11, &store).unwrap();
        let hyd2 = cold2.hydrate_path(&p_11, &store).unwrap();
        assert_eq!(ws.match_transition(&hyd1, &hyd2), vec![WatchId(1)]);
    }

    #[test]
    fn cold_watch_covers_ancestor_replacement_insertion_deletion_and_unavailable_blocks() {
        use crate::store::MemStore;

        let p_1 = FieldPath::fields(&[1]);
        let p_11 = FieldPath::fields(&[1, 1]);
        let p_12 = FieldPath::fields(&[1, 2]);
        let mut ws = WatchSet::new();
        ws.watch(WatchId(11), vec![p_11.clone()]);
        ws.watch(WatchId(12), vec![p_12.clone()]);

        let empty_arc = ProtoArc::empty(RedactionMode::None);
        let child_a = Arc::new(ProtoNode::new(
            RedactionMode::None,
            BTreeMap::from([(1, FieldValue::Scalar(Scalar::Int64(10)))]),
            Vec::new(),
        ));
        let with_a = ProtoArc::new(
            RedactionMode::None,
            BTreeMap::from([(1, FieldValue::Message(NodeRef::Hot(child_a)))]),
            Vec::new(),
        );
        let child_b = Arc::new(ProtoNode::new(
            RedactionMode::None,
            BTreeMap::from([
                (1, FieldValue::Scalar(Scalar::Int64(10))),
                (2, FieldValue::Scalar(Scalar::Int64(20))),
            ]),
            Vec::new(),
        ));
        let with_b = with_a
            .fork(&FieldDiff::new(vec![FieldEdit::set(
                p_1.clone(),
                FieldValue::Message(NodeRef::Hot(child_b)),
            )]))
            .unwrap();
        let deleted = with_b
            .fork(&FieldDiff::new(vec![FieldEdit::remove(p_1)]))
            .unwrap();

        let store = MemStore::new();
        let r_empty = empty_arc.dehydrate(&store).unwrap();
        let r_a = with_a.dehydrate(&store).unwrap();
        let r_b = with_b.dehydrate(&store).unwrap();
        let r_del = deleted.dehydrate(&store).unwrap();

        let c_empty = ProtoArc::from_cold(r_empty, &store, RedactionMode::None).unwrap();
        let c_a = ProtoArc::from_cold(r_a, &store, RedactionMode::None).unwrap();
        let c_b = ProtoArc::from_cold(r_b, &store, RedactionMode::None).unwrap();
        let c_del = ProtoArc::from_cold(r_del, &store, RedactionMode::None).unwrap();

        // Cold insertion (absent -> cold ancestor) conservatively invalidates descendant watches.
        assert_eq!(
            ws.match_transition(&c_empty, &c_a),
            vec![WatchId(11), WatchId(12)]
        );
        // Cold ancestor replacement conservatively invalidates while cold, then narrows once hydrated!
        assert_eq!(
            ws.match_transition(&c_a, &c_b),
            vec![WatchId(11), WatchId(12)]
        );
        let h_a = c_a
            .hydrate_path(&p_11, &store)
            .unwrap()
            .hydrate_path(&p_12, &store)
            .unwrap();
        let h_b = c_b
            .hydrate_path(&p_11, &store)
            .unwrap()
            .hydrate_path(&p_12, &store)
            .unwrap();
        assert_eq!(ws.match_transition(&h_a, &h_b), vec![WatchId(12)]);

        // Cold deletion (cold ancestor -> absent) fires descendant watches.
        assert_eq!(
            ws.match_transition(&c_b, &c_del),
            vec![WatchId(11), WatchId(12)]
        );

        // Unavailable child block: copy only root blocks into a partial store so child hydration fails.
        let partial = MemStore::new();
        use crate::store::BlockStore as _;
        partial.put(r_a, store.get(&r_a).unwrap().unwrap()).unwrap();
        partial.put(r_b, store.get(&r_b).unwrap().unwrap()).unwrap();
        let u_a = ProtoArc::from_cold(r_a, &partial, RedactionMode::None).unwrap();
        let u_b = ProtoArc::from_cold(r_b, &partial, RedactionMode::None).unwrap();
        assert!(u_a.hydrate_path(&p_11, &partial).is_err());
        assert_eq!(
            ws.match_transition(&u_a, &u_b),
            vec![WatchId(11), WatchId(12)]
        );
    }
}
