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
            Some(h) => hydrate_messages_along(arc, steps, h.store, h.alg, &h.opts),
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

        let next = current.fork(&FieldDiff::new(vec![edit.clone()]))?;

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
    pub fn diff(&self) -> FieldDiff {
        let mut pending = self.edits.clone();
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

    /// Finish the draft, yielding its canonical diff.
    pub fn finish(self) -> FieldDiff {
        self.diff()
    }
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
}

/// The first `Cold` thing along `steps` in `root` that the edit at `steps` must decode: a
/// message it descends through (never the last step's own value), or a list collection it
/// indexes into (at any step). `None` when there is none, or when the walk stops at an
/// absent or non-message value, which the caller's edit reports itself.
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
            (Some(Subscript::Key(k)), FieldValue::MerkleMap(mm)) => mm.get(k)?,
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

/// Decode every `Cold` message along `steps` (above the last step) and every list collection
/// they index into, one at a time, from `store`. A walk that reaches a chunked value stops
/// there, so `bytes`/`string` chunks are never read.
fn hydrate_messages_along(
    mut arc: ProtoArc,
    steps: &[PathStep],
    store: &dyn BlockStore,
    alg: &dyn HasherAlg,
    opts: &DecodeOptions,
) -> Result<ProtoArc, ArcError> {
    while let Some(stop) = first_cold(arc.root(), steps) {
        let prefix = match stop {
            ColdStop::Message(depth) => steps[..=depth].to_vec(),
            // The list itself, not the element: a step without its index.
            ColdStop::List(depth) => {
                let mut prefix = steps[..depth].to_vec();
                prefix.push(PathStep::field(steps[depth].field_number));
                prefix
            }
        };
        let cfg = *arc.root().chunk_config();
        arc =
            arc.hydrate_path_with_alg_and_config(&FieldPath::new(prefix), alg, store, opts, cfg)?;
    }
    Ok(arc)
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
            arc = hydrate_messages_along(arc, edit.path.steps(), &store, alg, opts)?;
            arc = arc.fork(&FieldDiff::new(vec![edit.clone()]))?;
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
