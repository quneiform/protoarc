// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! `ProtoDraft`: record idiomatic edits against a borrowed `ProtoNode` as a canonical
//! [`FieldDiff`], then apply it with [`ProtoArc::fork`].
//!
//! A draft never changes the node it wraps. Each recorded edit is checked at once against the
//! draft's current state (the base with every earlier edit applied), so an edit that `fork`
//! would refuse is refused when it is made. The draft keeps its diff small and canonical:
//!
//! - an edit that leaves the current value unchanged is not recorded;
//! - a later `set` or `remove` at a path with no list index drops every earlier edit at or
//!   below that path. A step without a subscript covers every element or entry of that
//!   field, so `set labels` drops an earlier `set labels["k"]` and `remove f` drops an
//!   earlier `set f[2].x`;
//! - an edit below an earlier edit whose path has no list index is folded into that earlier
//!   edit, which then sets the whole current value at its path (`set log` followed by
//!   `remove log[0]` is one `set log`);
//! - an edit that returns a value to the base value, with no other edit touching that path,
//!   is dropped;
//! - [`ProtoDraft::finish`] puts edits in one canonical order: edits that do not depend on
//!   each other's order are sorted by path, so two drafts that make the same independent
//!   edits in a different order yield the same bytes. Edits that do depend on order (two
//!   edits on the same list where either has an index, since positions shift) keep their
//!   recorded order.
//!
//! Limits: a draft does not search for the shortest diff with the same net effect. Index
//! edits that are not folded stay as recorded, and [`ProtoDraft::push`] is recorded as a
//! `set` of the whole list, so a diff that appends to a list carries every element of it
//! (shared by reference count in memory, encoded in full as bytes). A list that grows on
//! every fork therefore grows its diffs too; the diff encoding has no append operation.
//!
//! Untouched values, including large chunked ones, are never copied: the draft's current
//! state and the forked result share them with the base by reference count.

use std::sync::Arc;

use protoarc_rule::HasherAlg;

use crate::diff::{EditOp, FieldDiff, FieldEdit};
use crate::node::{ArcError, NodeRef, ProtoArc, ProtoNode, require_exact};
use crate::path::{FieldPath, PathStep, Subscript};
use crate::store::{BlockStore, DecodeOptions};
use crate::value::FieldValue;

/// Where a draft finds `Cold` child messages it must descend through.
#[derive(Clone, Copy)]
struct Hydrator<'a> {
    store: &'a dyn BlockStore,
    alg: &'a dyn HasherAlg,
    opts: DecodeOptions,
}

/// An Immer-style draft over a borrowed [`ProtoNode`] that records edits into a [`FieldDiff`].
pub struct ProtoDraft<'a> {
    base: &'a ProtoNode,
    hydrator: Option<Hydrator<'a>>,
    /// The base as a `ProtoArc` (a shallow copy of the root node; values are shared).
    base_arc: Option<ProtoArc>,
    /// The base with every recorded edit applied.
    current: Option<ProtoArc>,
    edits: Vec<FieldEdit>,
}

impl std::fmt::Debug for ProtoDraft<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProtoDraft")
            .field("edits", &self.edits)
            .field("hydrates", &self.hydrator.is_some())
            .finish()
    }
}

impl<'a> ProtoDraft<'a> {
    /// A draft over a fully hot `base`. An edit beneath a `Cold` child message is refused
    /// with [`ArcError::ColdNode`]; use [`ProtoDraft::with_store`] to descend through them.
    pub fn new(base: &'a ProtoNode) -> Self {
        Self {
            base,
            hydrator: None,
            base_arc: None,
            current: None,
            edits: Vec::new(),
        }
    }

    /// A draft that decodes `Cold` child messages from `store` (verified under `alg` with
    /// `opts`) when an edit or read descends through them, and cold list collections when an
    /// edit or read indexes into one or `push` appends to one. Only message node blocks and
    /// list collection blocks are decoded; chunked `bytes`/`string` values are never read.
    pub fn with_store(
        base: &'a ProtoNode,
        store: &'a dyn BlockStore,
        alg: &'a dyn HasherAlg,
        opts: DecodeOptions,
    ) -> Self {
        Self {
            hydrator: Some(Hydrator { store, alg, opts }),
            ..Self::new(base)
        }
    }

    /// The node this draft wraps.
    pub fn base(&self) -> &'a ProtoNode {
        self.base
    }

    /// `true` when no edit is recorded.
    pub fn is_empty(&self) -> bool {
        self.edits.is_empty()
    }

    fn base_arc(&mut self) -> &ProtoArc {
        let base = self.base;
        self.base_arc
            .get_or_insert_with(|| ProtoArc::from_node(Arc::new(base.clone())))
    }

    fn current(&mut self) -> ProtoArc {
        if self.current.is_none() {
            let base = self.base_arc().clone();
            self.current = Some(base);
        }
        self.current.clone().expect("current set above")
    }

    /// Make every message along `steps` hot in `arc`.
    fn hot_along(&self, arc: ProtoArc, steps: &[PathStep]) -> Result<ProtoArc, ArcError> {
        match self.hydrator {
            Some(h) => hydrate_messages_along(arc, steps, false, h.store, h.alg, &h.opts),
            None => Ok(arc),
        }
    }

    /// The current value at `path` (the base with every recorded edit applied), or `None`
    /// when absent. The value shares its storage with the base; nothing is copied.
    ///
    /// A wildcard or range subscript is refused with [`ArcError::InexactSubscript`].
    pub fn get(&mut self, path: &FieldPath) -> Result<Option<FieldValue>, ArcError> {
        if path.is_empty() {
            return Err(ArcError::EmptyPath);
        }
        require_exact(path)?;
        let current = self.current();
        let current = self.hot_along(current, path.steps())?;
        let value = current.get(path)?.cloned();
        self.current = Some(current);
        Ok(value)
    }

    /// Set the value at `path`. A subscripted last step sets one list element (which must
    /// exist) or one map entry. Setting an empty list or map removes the field. A wildcard or
    /// range subscript is refused with [`ArcError::InexactSubscript`].
    pub fn set(&mut self, path: FieldPath, value: FieldValue) -> Result<&mut Self, ArcError> {
        self.record(FieldEdit::set(path, value))?;
        Ok(self)
    }

    /// Set top-level field `field_number`.
    pub fn set_field(
        &mut self,
        field_number: u32,
        value: FieldValue,
    ) -> Result<&mut Self, ArcError> {
        self.set(FieldPath::fields(&[field_number]), value)
    }

    /// Remove the value at `path`. A last step with an index removes that list element and
    /// shifts the later ones down; with a key it removes that map entry. A wildcard or range
    /// subscript is refused with [`ArcError::InexactSubscript`].
    pub fn remove(&mut self, path: FieldPath) -> Result<&mut Self, ArcError> {
        self.record(FieldEdit::remove(path))?;
        Ok(self)
    }

    /// Remove top-level field `field_number`.
    pub fn remove_field(&mut self, field_number: u32) -> Result<&mut Self, ArcError> {
        self.remove(FieldPath::fields(&[field_number]))
    }

    /// Append `value` to the repeated field at `path` (whose last step has no subscript),
    /// creating the list when the field is absent.
    ///
    /// Recorded as a `set` of the whole list, so the diff carries every element (see the
    /// limits in the module documentation). In memory the new list shares every existing
    /// element with the old one. A wildcard or range subscript anywhere in `path` is refused
    /// with [`ArcError::InexactSubscript`].
    pub fn push(&mut self, path: FieldPath, value: FieldValue) -> Result<&mut Self, ArcError> {
        let last = path.steps().last().ok_or(ArcError::EmptyPath)?;
        require_exact(&path)?;
        if last.subscript.is_some() {
            return Err(ArcError::NotRepeated {
                field_number: last.field_number,
            });
        }
        let field_number = last.field_number;
        let mut current = self.get(&path)?;
        if let Some(FieldValue::ColdRepeated(cold)) = &current {
            // Appending needs the list's elements: decode the list collection.
            let Some(h) = self.hydrator else {
                return Err(ArcError::ColdList(cold.root().primary()));
            };
            let arc = self.current();
            let cfg = *arc.root().chunk_config();
            let arc = arc.hydrate_path_with_alg_and_config(&path, h.alg, h.store, &h.opts, cfg)?;
            current = arc.get(&path)?.cloned();
            self.current = Some(arc);
        }
        let mut items = match current {
            None => Vec::with_capacity(1),
            Some(FieldValue::Repeated(items)) => {
                let mut v = Vec::with_capacity(items.len() + 1);
                v.extend(items.iter().cloned());
                v
            }
            Some(_) => return Err(ArcError::NotRepeated { field_number }),
        };
        items.push(value);
        self.set(path, FieldValue::repeated(items))
    }

    /// Append `value` to top-level repeated field `field_number`.
    pub fn push_field(
        &mut self,
        field_number: u32,
        value: FieldValue,
    ) -> Result<&mut Self, ArcError> {
        self.push(FieldPath::fields(&[field_number]), value)
    }

    fn record(&mut self, edit: FieldEdit) -> Result<(), ArcError> {
        if edit.path.is_empty() {
            return Err(ArcError::EmptyPath);
        }
        require_exact(&edit.path)?;
        let current = self.current();
        let current = self.hot_along(current, edit.path.steps())?;
        let before = current.get(&edit.path)?;
        let unchanged = match (&edit.op, before) {
            (EditOp::Remove, None) => !ends_with_index(&edit.path),
            (EditOp::Set(v), None) => is_empty_collection(v) && !ends_with_index(&edit.path),
            (EditOp::Set(v), Some(old)) => v == old,
            (EditOp::Remove, Some(_)) => false,
        };
        if unchanged {
            self.current = Some(current);
            return Ok(());
        }

        let next = match self.hydrator {
            Some(h) => fork_single_with_store(current, &edit, h.store, h.alg, &h.opts)?,
            None => current.fork(&FieldDiff::new(vec![edit.clone()]))?,
        };

        // An earlier edit with no list index whose path covers this one absorbs it. There is
        // at most one: a covering edit drops the edits below it, and later ones fold into it.
        let mut edit = edit;
        if let Some(i) = self
            .edits
            .iter()
            .position(|e| !has_index(&e.path) && e.path != edit.path && covers(&e.path, &edit.path))
        {
            let path = self.edits.remove(i).path;
            edit = match next.get(&path)? {
                Some(v) => FieldEdit::set(path, v.clone()),
                None => FieldEdit::remove(path),
            };
        }

        let indexless = !has_index(&edit.path);
        if indexless {
            self.edits.retain(|e| !covers(&edit.path, &e.path));
        }
        let restores_base = indexless
            && !self.edits.iter().any(|e| e.path.overlaps(&edit.path))
            && self.matches_base(&edit.path, &next)?;
        if !restores_base {
            self.edits.push(edit);
        }
        self.current = Some(next);
        Ok(())
    }

    /// `true` when the value at `path` in `next` equals the base value there.
    fn matches_base(&mut self, path: &FieldPath, next: &ProtoArc) -> Result<bool, ArcError> {
        let after = next.get(path)?.cloned();
        let base = self.base_arc().clone();
        match base.get(path) {
            Ok(b) => Ok(b.cloned() == after),
            // The base path runs through a Cold message the draft has decoded: keep the edit.
            Err(ArcError::ColdNode(_)) => Ok(false),
            Err(e) => Err(e),
        }
    }

    /// The canonical diff recorded so far.
    ///
    /// Edits are emitted smallest path first among those whose every earlier edit is
    /// independent of them ([`independent`]). That is the lexicographic normal form of the
    /// recorded sequence up to swapping independent edits, so it does not depend on the order
    /// in which independent edits were made.
    ///
    /// Runs in `O(E log E + E * depth)` across real protobuf trees by partitioning independent
    /// top-level fields, splitting at indexed/whole-field barriers, sorting pairwise-disjoint
    /// segments directly, and resolving overlapping paths via a prefix-trie Kahn min-heap.
    pub fn diff(&self) -> FieldDiff {
        canonicalize_edits(&self.edits)
    }

    /// Finish the draft, yielding its canonical diff.
    pub fn finish(self) -> FieldDiff {
        self.diff()
    }
}

fn canonicalize_edits(edits: &[FieldEdit]) -> FieldDiff {
    if edits.len() <= 1 {
        return FieldDiff::new(edits.to_vec());
    }
    if edits.iter().any(|e| e.path.is_empty()) {
        return naive_canonicalize_edits(edits);
    }
    let mut by_top_field: std::collections::BTreeMap<u32, Vec<FieldEdit>> =
        std::collections::BTreeMap::new();
    for e in edits {
        by_top_field
            .entry(e.path.steps()[0].field_number)
            .or_default()
            .push(e.clone());
    }
    let mut out = Vec::with_capacity(edits.len());
    for (_f0, group) in by_top_field {
        canonicalize_same_top_field(group, &mut out);
    }
    FieldDiff::new(out)
}

fn is_top_field_barrier(e: &FieldEdit) -> bool {
    has_index(&e.path) || (e.path.steps().len() == 1 && e.path.steps()[0].subscript.is_none())
}

fn canonicalize_same_top_field(group: Vec<FieldEdit>, out: &mut Vec<FieldEdit>) {
    let mut cur = Vec::new();
    for e in group {
        if is_top_field_barrier(&e) {
            if !cur.is_empty() {
                canonicalize_barrier_free_segment(std::mem::take(&mut cur), out);
            }
            out.push(e);
        } else {
            cur.push(e);
        }
    }
    if !cur.is_empty() {
        canonicalize_barrier_free_segment(cur, out);
    }
}

#[derive(Default)]
struct DiffTrieNode {
    last_terminal: Option<usize>,
    children: std::collections::BTreeMap<(u32, Option<Subscript>), usize>,
    field_meta: std::collections::BTreeMap<u32, FieldSubMeta>,
    active_descendants: Vec<usize>,
}

#[derive(Default)]
struct FieldSubMeta {
    saw_none_non_terminal: bool,
    saw_some: bool,
    last_unsubscripted_terminal: Option<usize>,
    all_child_nodes: Vec<usize>,
}

fn canonicalize_barrier_free_segment(mut segment: Vec<FieldEdit>, out: &mut Vec<FieldEdit>) {
    let n = segment.len();
    if n <= 1 {
        out.extend(segment);
        return;
    }

    let mut nodes = vec![DiffTrieNode::default()];
    let mut has_overlap = false;
    let mut has_non_terminal_mixed = false;

    for (i, edit) in segment.iter().enumerate() {
        let steps = edit.path.steps();
        let mut cur = 0usize;
        let mut parent = 0usize;
        for (d, step) in steps.iter().enumerate() {
            let is_last = d + 1 == steps.len();
            if nodes[cur].last_terminal.is_some() {
                has_overlap = true;
            }
            {
                let meta = nodes[cur].field_meta.entry(step.field_number).or_default();
                if step.subscript.is_none() {
                    if meta.saw_some {
                        has_overlap = true;
                        if !is_last {
                            has_non_terminal_mixed = true;
                        }
                    }
                    if !is_last {
                        meta.saw_none_non_terminal = true;
                    }
                } else {
                    if meta.last_unsubscripted_terminal.is_some() {
                        has_overlap = true;
                    }
                    if meta.saw_none_non_terminal {
                        has_overlap = true;
                        has_non_terminal_mixed = true;
                    }
                    meta.saw_some = true;
                }
            }
            let key = (step.field_number, step.subscript.clone());
            let next = if let Some(&existing) = nodes[cur].children.get(&key) {
                existing
            } else {
                let id = nodes.len();
                nodes.push(DiffTrieNode::default());
                nodes[cur].children.insert(key, id);
                nodes[cur]
                    .field_meta
                    .get_mut(&step.field_number)
                    .unwrap()
                    .all_child_nodes
                    .push(id);
                id
            };
            parent = cur;
            cur = next;
        }
        if !nodes[cur].children.is_empty() || nodes[cur].last_terminal.is_some() {
            has_overlap = true;
        }
        nodes[cur].last_terminal = Some(i);
        let last_step = steps.last().unwrap();
        if last_step.subscript.is_none() {
            let meta = nodes[parent]
                .field_meta
                .get_mut(&last_step.field_number)
                .unwrap();
            if meta.saw_some {
                has_overlap = true;
            }
            meta.last_unsubscripted_terminal = Some(i);
        }
    }

    if !has_overlap {
        segment.sort_by(|a, b| a.path.cmp(&b.path));
        out.extend(segment);
        return;
    }

    let mut adj: Vec<Vec<usize>> = vec![Vec::new(); n];
    let mut indeg: Vec<usize> = vec![0; n];

    if !has_non_terminal_mixed {
        for node in &mut nodes {
            node.last_terminal = None;
            node.active_descendants.clear();
            for meta in node.field_meta.values_mut() {
                meta.last_unsubscripted_terminal = None;
            }
        }
        let mut ancestors = Vec::new();
        let mut preds = Vec::new();
        for (i, edit) in segment.iter().enumerate() {
            ancestors.clear();
            preds.clear();
            let steps = edit.path.steps();
            let mut cur = 0usize;
            for step in steps {
                if let Some(t) = nodes[cur].last_terminal {
                    preds.push(t);
                }
                if step.subscript.is_some()
                    && let Some(ut) =
                        nodes[cur].field_meta[&step.field_number].last_unsubscripted_terminal
                {
                    preds.push(ut);
                }
                ancestors.push(cur);
                let key = (step.field_number, step.subscript.clone());
                cur = nodes[cur].children[&key];
            }
            if let Some(t) = nodes[cur].last_terminal {
                preds.push(t);
            }
            preds.append(&mut nodes[cur].active_descendants);
            nodes[cur].last_terminal = Some(i);

            let last_step = steps.last().unwrap();
            if last_step.subscript.is_none() {
                let parent = *ancestors.last().unwrap();
                let siblings = nodes[parent].field_meta[&last_step.field_number]
                    .all_child_nodes
                    .clone();
                for sib in siblings {
                    if sib != cur {
                        if let Some(t) = nodes[sib].last_terminal {
                            preds.push(t);
                        }
                        preds.append(&mut nodes[sib].active_descendants);
                    }
                }
                nodes[parent]
                    .field_meta
                    .get_mut(&last_step.field_number)
                    .unwrap()
                    .last_unsubscripted_terminal = Some(i);
            }

            for &anc in &ancestors {
                nodes[anc].active_descendants.push(i);
            }

            preds.sort_unstable();
            preds.dedup();
            for u in &preds {
                if *u != i {
                    adj[*u].push(i);
                    indeg[i] += 1;
                }
            }
        }
    } else {
        for i in 0..n {
            for j in (i + 1)..n {
                if segment[i].path.overlaps(&segment[j].path) {
                    adj[i].push(j);
                    indeg[j] += 1;
                }
            }
        }
    }

    let mut heap: std::collections::BinaryHeap<std::cmp::Reverse<(FieldPath, usize)>> =
        std::collections::BinaryHeap::new();
    for (i, &deg) in indeg.iter().enumerate() {
        if deg == 0 {
            heap.push(std::cmp::Reverse((segment[i].path.clone(), i)));
        }
    }
    let mut slots: Vec<Option<FieldEdit>> = segment.into_iter().map(Some).collect();
    while let Some(std::cmp::Reverse((_path, u))) = heap.pop() {
        out.push(slots[u].take().unwrap());
        for &v in &adj[u] {
            indeg[v] -= 1;
            if indeg[v] == 0 {
                let p = slots[v].as_ref().unwrap().path.clone();
                heap.push(std::cmp::Reverse((p, v)));
            }
        }
    }
}

fn naive_canonicalize_edits(edits: &[FieldEdit]) -> FieldDiff {
    let mut pending = edits.to_vec();
    let mut out = Vec::with_capacity(pending.len());
    while !pending.is_empty() {
        let mut best = 0;
        for i in 1..pending.len() {
            if pending[i].path < pending[best].path
                && pending[..i].iter().all(|p| independent(p, &pending[i]))
            {
                best = i;
            }
        }
        out.push(pending.remove(best));
    }
    FieldDiff::new(out)
}

fn has_index(path: &FieldPath) -> bool {
    path.steps()
        .iter()
        .any(|s| matches!(s.subscript, Some(Subscript::Index(_))))
}

/// `true` when `prefix` selects `path` or something containing it: `prefix` is no longer than
/// `path`, and each of its steps names the same field as `path`'s step there, with the same
/// subscript or none (a step without a subscript covers every element or entry).
fn covers(prefix: &FieldPath, path: &FieldPath) -> bool {
    let (p, q) = (prefix.steps(), path.steps());
    p.len() <= q.len()
        && p.iter().zip(q).all(|(a, b)| {
            a.field_number == b.field_number
                && (a.subscript.is_none() || a.subscript == b.subscript)
        })
}

/// `true` when applying `a` then `b` gives the same tree as `b` then `a`, and each applies
/// in either order: they touch different top-level fields, or their paths do not overlap and
/// neither selects a list element by index (removing an element shifts the later ones).
fn independent(a: &FieldEdit, b: &FieldEdit) -> bool {
    a.path.steps()[0].field_number != b.path.steps()[0].field_number
        || (!a.path.overlaps(&b.path) && !has_index(&a.path) && !has_index(&b.path))
}

fn ends_with_index(path: &FieldPath) -> bool {
    path.steps()
        .last()
        .is_some_and(|s| matches!(s.subscript, Some(Subscript::Index(_))))
}

fn is_empty_collection(v: &FieldValue) -> bool {
    match v {
        FieldValue::Repeated(items) => items.is_empty(),
        FieldValue::Map(entries) => entries.is_empty(),
        FieldValue::MerkleMap(mm) => mm.is_empty(),
        _ => false,
    }
}

/// Where a walk along an edit's path first meets something `Cold` it must decode.
enum ColdStop {
    /// A `Cold` message at this depth that the path descends through.
    Message(usize),
    /// A cold list collection at this depth that the path indexes into.
    List(usize),
    /// A lazy `MerkleMap` at this depth whose `PA3X`/`PA3B` path to the key is `Cold`.
    MapKey(usize),
}

/// The first `Cold` thing along `steps` in `root` that the edit at `steps` must decode: a
/// message it descends through (never the last step's own value), a list collection it
/// indexes into (at any step), or a lazy `MerkleMap` whose radix path to the key is `Cold`.
/// `None` when there is none, or when the walk stops at an absent or non-message value, which
/// the caller's edit reports itself.
fn first_cold(root: &ProtoNode, steps: &[PathStep]) -> Option<ColdStop> {
    let mut node = root;
    for (depth, step) in steps.iter().enumerate() {
        let value = node.get_field(step.field_number)?;
        let selected = match (&step.subscript, value) {
            (Some(Subscript::Index(_)), FieldValue::ColdRepeated(_)) => {
                return Some(ColdStop::List(depth));
            }
            (None, v) => v,
            (Some(Subscript::Index(i)), FieldValue::Repeated(items)) => items.get(*i)?,
            (Some(Subscript::Key(k)), FieldValue::Map(entries)) => entries.get(k)?,
            (Some(Subscript::Key(k)), FieldValue::MerkleMap(mm)) => match mm.get_checked(k) {
                Ok(Some(v)) => v,
                Ok(None) => return None,
                Err(ArcError::ColdNode(_)) => return Some(ColdStop::MapKey(depth)),
                Err(_) => return None,
            },
            (Some(Subscript::Index(_) | Subscript::Key(_)), _) => return None,
            // Every draft entry point refuses these before walking (`require_exact`).
            (Some(Subscript::Wildcard | Subscript::Range(_)), _) => return None,
        };
        if depth + 1 == steps.len() {
            return None;
        }
        match selected {
            FieldValue::Message(NodeRef::Hot(child)) => node = child,
            FieldValue::Message(NodeRef::Cold(_)) => return Some(ColdStop::Message(depth)),
            _ => return None,
        }
    }
    None
}

/// Decode every `Cold` message along `steps` (above the last step), every list collection
/// they index into, and every lazy `MerkleMap` key path, one at a time, from `store`. A walk
/// that reaches a chunked value stops there, so `bytes`/`string` chunks are never read.
fn hydrate_messages_along(
    mut arc: ProtoArc,
    steps: &[PathStep],
    for_remove: bool,
    store: &dyn BlockStore,
    alg: &dyn HasherAlg,
    opts: &DecodeOptions,
) -> Result<ProtoArc, ArcError> {
    while let Some(stop) = first_cold(arc.root(), steps) {
        let cfg = *arc.root().chunk_config();
        match stop {
            ColdStop::Message(depth) => {
                let prefix = steps[..=depth].to_vec();
                arc = arc.hydrate_path_with_alg_and_config(
                    &FieldPath::new(prefix),
                    alg,
                    store,
                    opts,
                    cfg,
                )?;
            }
            // The list itself, not the element: a step without its index.
            ColdStop::List(depth) => {
                let mut prefix = steps[..depth].to_vec();
                prefix.push(PathStep::field(steps[depth].field_number));
                arc = arc.hydrate_path_with_alg_and_config(
                    &FieldPath::new(prefix),
                    alg,
                    store,
                    opts,
                    cfg,
                )?;
            }
            ColdStop::MapKey(depth) => {
                let prefix = steps[..=depth].to_vec();
                if depth + 1 < steps.len() {
                    // Descending into the map entry's message: hydrate both map key path & message.
                    arc = arc.hydrate_path_with_alg_and_config(
                        &FieldPath::new(prefix),
                        alg,
                        store,
                        opts,
                        cfg,
                    )?;
                } else {
                    // Stopping at the map key itself: hydrate only the PA3X/PA3B radix structure
                    // without loading chunked bytes/strings or overwritten messages.
                    let root = crate::node::hydrate_map_key_structure(
                        arc.root(),
                        &prefix,
                        for_remove,
                        alg,
                        store,
                        opts,
                        cfg,
                    )?;
                    arc = ProtoArc::from_node(root);
                }
            }
        }
    }
    Ok(arc)
}

/// Apply `edit` to `arc`, hydrating any `Cold` sibling or map structure needed when a `Remove`
/// on a lazy `MerkleMap` triggers canonical collapse or demotion below the inline threshold.
fn fork_single_with_store(
    mut arc: ProtoArc,
    edit: &FieldEdit,
    store: &dyn BlockStore,
    alg: &dyn HasherAlg,
    opts: &DecodeOptions,
) -> Result<ProtoArc, ArcError> {
    let is_remove = matches!(edit.op, EditOp::Remove);
    arc = hydrate_messages_along(arc, edit.path.steps(), is_remove, store, alg, opts)?;
    match arc.fork(&FieldDiff::new(vec![edit.clone()])) {
        Ok(next) => Ok(next),
        Err(ArcError::ColdNode(_)) if is_remove => {
            // A Remove on a lazy MerkleMap may need either a 2->1 Cold sibling check or full
            // hydration when demoting below threshold. Try sibling hydration first, then full map.
            let cfg = *arc.root().chunk_config();
            let steps = edit.path.steps();
            if steps
                .last()
                .is_some_and(|s| matches!(s.subscript, Some(Subscript::Key(_))))
            {
                let root = crate::node::hydrate_map_key_structure(
                    arc.root(),
                    steps,
                    true,
                    alg,
                    store,
                    opts,
                    cfg,
                )?;
                arc = ProtoArc::from_node(root);
                match arc.fork(&FieldDiff::new(vec![edit.clone()])) {
                    Ok(next) => return Ok(next),
                    Err(ArcError::ColdNode(_)) => {
                        let mut map_field_path = steps[..steps.len() - 1].to_vec();
                        map_field_path.push(PathStep::field(steps[steps.len() - 1].field_number));
                        arc = arc.hydrate_path_with_alg_and_config(
                            &FieldPath::new(map_field_path),
                            alg,
                            store,
                            opts,
                            cfg,
                        )?;
                        return arc.fork(&FieldDiff::new(vec![edit.clone()]));
                    }
                    Err(e) => return Err(e),
                }
            }
            Err(ArcError::ColdNode(protoarc_rule::TreeHash::ZERO))
        }
        Err(e) => Err(e),
    }
}

impl ProtoArc {
    /// A [`ProtoDraft`] over this tree's root node.
    pub fn draft(&self) -> ProtoDraft<'_> {
        ProtoDraft::new(self.root())
    }

    /// [`ProtoArc::fork`] for a tree with `Cold` child messages: before each edit, the
    /// messages it descends through and the list collections it indexes into are decoded from
    /// `store` under `alg` and `opts`. Values the diff does not touch stay as they are; chunked
    /// values are never read.
    pub fn fork_with_store(
        &self,
        diff: &FieldDiff,
        alg: &dyn HasherAlg,
        store: &(impl BlockStore + ?Sized),
        opts: &DecodeOptions,
    ) -> Result<Self, ArcError> {
        let store = DynStore(store);
        let mut arc = self.clone();
        for edit in diff.edits() {
            if edit.path.is_empty() {
                return Err(ArcError::EmptyPath);
            }
            arc = fork_single_with_store(arc, edit, &store, alg, opts)?;
        }
        Ok(arc)
    }
}

impl ProtoNode {
    /// A [`ProtoDraft`] over this node.
    pub fn draft(&self) -> ProtoDraft<'_> {
        ProtoDraft::new(self)
    }
}

/// Lets an unsized `impl BlockStore + ?Sized` stand where a `&dyn BlockStore` is needed.
struct DynStore<'s, S: ?Sized>(&'s S);

impl<S: BlockStore + ?Sized> BlockStore for DynStore<'_, S> {
    fn get(
        &self,
        hash: &protoarc_rule::TreeHash,
    ) -> Result<Option<Arc<[u8]>>, crate::store::StoreError> {
        self.0.get(hash)
    }

    fn put(
        &self,
        hash: protoarc_rule::TreeHash,
        bytes: Arc<[u8]>,
    ) -> Result<(), crate::store::StoreError> {
        self.0.put(hash, bytes)
    }

    fn contains(&self, hash: &protoarc_rule::TreeHash) -> Result<bool, crate::store::StoreError> {
        self.0.contains(hash)
    }
}

#[cfg(test)]
mod v041_diff_tests {
    use super::*;
    use crate::value::Scalar;

    #[test]
    fn diff_matches_naive_on_300_random_mixed_sequences() {
        let mut rng = 0x9e37_79b9_7f4a_7c15u64;
        let mut next_u64 = || {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            rng
        };

        for trial in 0..300 {
            let len = ((next_u64() % 28) + 1) as usize;
            let mut seq = Vec::with_capacity(len);
            for step_i in 0..len {
                let f0 = ((next_u64() % 3) + 1) as u32;
                let shape = next_u64() % 7;
                let path = match shape {
                    0 => FieldPath::new(vec![PathStep::field(f0)]),
                    1 => FieldPath::new(vec![PathStep::key(f0, format!("k{}", next_u64() % 6))]),
                    2 => FieldPath::new(vec![
                        PathStep::key(f0, format!("k{}", next_u64() % 6)),
                        PathStep::field(((next_u64() % 3) + 1) as u32),
                    ]),
                    3 => FieldPath::new(vec![
                        PathStep::field(f0),
                        PathStep::field(((next_u64() % 3) + 1) as u32),
                    ]),
                    4 => FieldPath::new(vec![
                        PathStep::field(f0),
                        PathStep::key(2, format!("m{}", next_u64() % 5)),
                    ]),
                    5 => FieldPath::new(vec![
                        PathStep::field(f0),
                        PathStep::key(2, format!("m{}", next_u64() % 5)),
                        PathStep::field(((next_u64() % 2) + 1) as u32),
                    ]),
                    _ => FieldPath::new(vec![PathStep::index(f0, (next_u64() % 4) as usize)]),
                };
                let edit = if next_u64() % 4 == 0 {
                    FieldEdit::remove(path)
                } else {
                    FieldEdit::set(
                        path,
                        FieldValue::Scalar(Scalar::Int64((trial * 100 + step_i) as i64)),
                    )
                };
                seq.push(edit);
            }
            let fast = canonicalize_edits(&seq);
            let naive = naive_canonicalize_edits(&seq);
            assert_eq!(fast, naive, "mismatch on trial {trial}");
        }
    }

    #[test]
    fn diff_65536_reverse_numeric_map_edits_completes_in_o_n_log_n() {
        let count = 65_536u64;
        let mut edits = Vec::with_capacity(count as usize);
        for i in (0..count).rev() {
            let path = FieldPath::new(vec![PathStep::key(14, i)]);
            edits.push(FieldEdit::set(path, FieldValue::Scalar(Scalar::Uint64(i))));
        }
        let t0 = std::time::Instant::now();
        let diff = canonicalize_edits(&edits);
        let elapsed = t0.elapsed();
        assert_eq!(diff.edits().len(), count as usize);
        assert_eq!(
            diff.edits()[0].path,
            FieldPath::new(vec![PathStep::key(14, 0u64)])
        );
        assert_eq!(
            diff.edits()[(count - 1) as usize].path,
            FieldPath::new(vec![PathStep::key(14, count - 1)])
        );
        assert!(
            elapsed.as_secs_f64() < 2.0,
            "expected O(E log E) completion < 2s, took {elapsed:?}"
        );
    }
}
