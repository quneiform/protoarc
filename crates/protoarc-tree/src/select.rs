// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! `select` and `drop`: a [`Mask`] applied to a `ProtoArc` gives a `ProtoArc` in the same
//! redaction mode (spec §4 "Select and drop").
//!
//! [`ProtoArc::apply`] evaluates `Mask { select, drop }` in one pass over the original tree.
//! `select` keeps what its paths reach; an empty `select` keeps the whole message, so a caller
//! that means "nothing" does not pass one. `drop` then hides what its paths reach inside what
//! `select` kept; a `drop` path outside every `select` path has no effect. [`ProtoArc::select`]
//! and [`ProtoArc::drop`] are `apply` with one side empty. Verbs chain on the [`Selection`]
//! they return, so a chain and the equivalent single `Mask` give the same arc, with one
//! exception: when a `drop` hides every set part that `select` reached inside a nested
//! message, the single `Mask` hides that message whole, where the chain's `select` has already
//! kept it, so the chain keeps it with nothing set in it.
//!
//! Paths take wildcards (`[*]`: every element of a list or entry of a map) and ranges
//! (resolved against the original length, negative offsets from the end, clamped). Positions
//! always mean the original positions, in every mode. Under `NONE` a [`Selection`] records,
//! for each list it shortened, the original length and which positions are placeholders, and
//! a verb chained on that `Selection` resolves against them; [`Selection::into_arc`] gives the
//! arc without that record.
//!
//! Hiding follows the arc's mode:
//!
//! - **`NONE`**: a hidden value is omitted, with no hash or `Cold` reference in its place, and
//!   the result has a root of its own. Lists keep original indices: an element before the
//!   highest kept index that is not kept becomes a default placeholder, and the list ends at
//!   the highest kept index. Unknown fields are kept only when the whole message is
//!   selected (an empty `select`, or the empty path); under any other `select` they are left
//!   out at every level.
//! - **`PLAIN_HASH`**: a hidden value becomes a [`Stub`] holding its kind and digest, so the
//!   root under every algorithm the stubs carry is unchanged. A list keeps its length: a
//!   hidden element is an element stub, and a wholly hidden chunk of a list collection of
//!   scalar or small values is one chunk stub at each of its positions. A map keeps the keys
//!   of hidden entries (the format's entry stub). The unknown-field section has no stub form
//!   (`SPEC.md` §4.4), so a mask that would hide a node's unknown fields while keeping part of
//!   that node is refused with [`ArcError::UnsupportedInMode`] rather than leaving them in
//!   plaintext. Under `PLAIN_HASH` a `select` therefore works only on arcs whose kept nodes
//!   carry no unknown fields, until the section has a digest form (a format change).
//!
//! A `drop` path must name a declared field at every node it is applied to, as a `select` path
//! must; one naming a field number held in the node's unknown-field section is refused
//! ([`ArcError::DropOfUnknownField`]), since no verb can hide that field and leave the rest.
//!
//! In both modes a value reached by `select` whose selected parts are all unset is hidden
//! whole (omitted under `NONE`, one stub under `PLAIN_HASH`). When `select`'s paths reach
//! nothing that is set, the [`Selection`] says so ([`Selection::nothing_set`]), which tells
//! that result apart from a selected message that is present and empty. The flag is decided by
//! `select` alone: a `drop` that hides everything `select` reached does not set it.
//!
//! A kept value that is still `Cold` is an error unless a store is given (the `_hydrating`
//! verbs); a value the store cannot supply is an error there too, never an empty field. A
//! hidden `Cold` value is not loaded: under `PLAIN_HASH` its stub is its digest. A value that is
//! already a stub stays one.
//!
//! The tree does not carry a schema, so the caller supplies a [`FieldKindTable`] saying which
//! fields are singular, lists, maps or oneof members, and what their values are. The table
//! covers every field the output keeps: the fields on the mask's paths, and every field inside
//! a value kept whole. Each kept value is checked against it, and one that disagrees is refused
//! rather than reinterpreted. Two members of one oneof group in the output are refused; hidden
//! members are not looked at, so hidden content never decides whether the verb succeeds.
//!
//! Materializing a result to protobuf bytes (`protoarc-wire`) leaves stubs out, so stubbed
//! lists re-index from 0 there; those bytes do not stand for the original message.

use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet};
use std::ops::{Deref, Range};
use std::sync::Arc;

use protoarc_rule::{
    AlgorithmId, COLLECTION_THRESHOLD, ChunkTreeConfig, EntryDigests, FieldKindTag, HasherAlg,
    LeafKind, MapKey, RedactionMode, Scalar, Sha256Alg, TreeHash,
};

use crate::node::{ArcError, ColdRef, NodeRef, ProtoArc, ProtoNode, whole_chunk_stub};
use crate::path::{FieldPath, PathStep, Subscript};
use crate::store::{
    BlockStore, DecodeOptions, hydrate_bytes_from_store, hydrate_list_from_store,
    hydrate_string_from_store, load_node_with_alg_and_config,
};
use crate::value::{ColdCollection, FieldValue, Stub, StubKind};

/// The protobuf scalar type of a field, used to build default placeholders in lists.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScalarKind {
    Bool,
    Int32,
    Int64,
    Uint32,
    Uint64,
    Float,
    Double,
    Enum,
}

impl ScalarKind {
    /// The protobuf default value of this scalar type.
    pub fn default_value(self) -> Scalar {
        match self {
            Self::Bool => Scalar::Bool(false),
            Self::Int32 => Scalar::Int32(0),
            Self::Int64 => Scalar::Int64(0),
            Self::Uint32 => Scalar::Uint32(0),
            Self::Uint64 => Scalar::Uint64(0),
            Self::Float => Scalar::Float(0.0),
            Self::Double => Scalar::Double(0.0),
            Self::Enum => Scalar::Enum(0),
        }
    }

    fn matches(self, scalar: &Scalar) -> bool {
        matches!(
            (self, scalar),
            (Self::Bool, Scalar::Bool(_))
                | (Self::Int32, Scalar::Int32(_))
                | (Self::Int64, Scalar::Int64(_))
                | (Self::Uint32, Scalar::Uint32(_))
                | (Self::Uint64, Scalar::Uint64(_))
                | (Self::Float, Scalar::Float(_))
                | (Self::Double, Scalar::Double(_))
                | (Self::Enum, Scalar::Enum(_))
        )
    }
}

/// Identifies one message type inside a [`FieldKindTable`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MessageId(usize);

/// The type of a single value: a field's value, a list element or a map value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ValueKind {
    Scalar(ScalarKind),
    String,
    Bytes,
    Message(MessageId),
}

/// The shape of a field as the schema declares it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FieldKind {
    Singular(ValueKind),
    List(ValueKind),
    /// A `map<K, V>` field; the value names `V`.
    Map(ValueKind),
    /// A member of a `oneof`. Only one member of a group is present in a well-formed tree,
    /// so a member is selected like a singular field. A result that would hold
    /// two members of one group is refused.
    Oneof {
        group: u32,
        value: ValueKind,
    },
}

#[derive(Debug, Clone, Default)]
struct MessageKinds {
    fields: BTreeMap<u32, FieldKind>,
}

/// Field kinds for a set of message types, starting at a root message.
///
/// Message types refer to each other by [`MessageId`], so recursive schemas can be described:
/// reserve the ids with [`FieldKindTable::message`] first, then add fields.
#[derive(Debug, Clone)]
pub struct FieldKindTable {
    messages: Vec<MessageKinds>,
}

impl Default for FieldKindTable {
    fn default() -> Self {
        Self::new()
    }
}

impl FieldKindTable {
    /// A table holding one message type, the root, with no fields yet.
    pub fn new() -> Self {
        Self {
            messages: vec![MessageKinds::default()],
        }
    }

    /// The message type of the tree's root node.
    pub fn root(&self) -> MessageId {
        MessageId(0)
    }

    /// Adds a message type with no fields and returns its id.
    pub fn message(&mut self) -> MessageId {
        self.messages.push(MessageKinds::default());
        MessageId(self.messages.len() - 1)
    }

    /// Declares `field_number` on `message`, replacing an earlier declaration.
    ///
    /// Refuses an id that this table did not hand out, in `message` or in `kind`.
    pub fn field(
        &mut self,
        message: MessageId,
        field_number: u32,
        kind: FieldKind,
    ) -> Result<&mut Self, ArcError> {
        let len = self.messages.len();
        let referenced = match kind {
            FieldKind::Singular(v)
            | FieldKind::List(v)
            | FieldKind::Map(v)
            | FieldKind::Oneof { value: v, .. } => v,
        };
        if let ValueKind::Message(MessageId(id)) = referenced
            && id >= len
        {
            return Err(ArcError::UnknownMessageKind { id });
        }
        let entry = self
            .messages
            .get_mut(message.0)
            .ok_or(ArcError::UnknownMessageKind { id: message.0 })?;
        entry.fields.insert(field_number, kind);
        Ok(self)
    }

    fn kind_of(&self, message: MessageId, field_number: u32) -> Result<FieldKind, ArcError> {
        let entry = self
            .messages
            .get(message.0)
            .ok_or(ArcError::UnknownMessageKind { id: message.0 })?;
        entry
            .fields
            .get(&field_number)
            .copied()
            .ok_or(ArcError::FieldNotInKinds { field_number })
    }

    fn oneof_group(&self, message: MessageId, field_number: u32) -> Option<u32> {
        match self.messages.get(message.0)?.fields.get(&field_number)? {
            FieldKind::Oneof { group, .. } => Some(*group),
            _ => None,
        }
    }
}

/// Where selected `Cold` values come from, if anywhere.
struct Source<'a> {
    store: Option<(&'a dyn BlockStore, &'a DecodeOptions)>,
    chunk_config: ChunkTreeConfig,
    map_scheme: protoarc_rule::MapScheme,
    /// The redaction mode of the arc being read: loaded blocks must be of it, and the
    /// output keeps it.
    mode: RedactionMode,
}

impl Source<'_> {
    fn load_node(&self, cold: &ColdRef) -> Result<Arc<ProtoNode>, ArcError> {
        let Some((store, opts)) = self.store else {
            return Err(ArcError::ColdNode(cold.primary()));
        };
        let target = sha256_of(cold)?;
        let node = load_node_with_alg_and_config(
            target,
            &Sha256Alg::new(),
            store,
            opts,
            self.chunk_config,
            self.mode,
        )?;
        Ok(Arc::new(node))
    }

    fn load_bytes(&self, cold: &ColdRef) -> Result<FieldValue, ArcError> {
        let Some((store, opts)) = self.store else {
            return Err(ArcError::ColdBytes(cold.primary()));
        };
        let target = sha256_of(cold)?;
        Ok(FieldValue::Bytes(hydrate_bytes_from_store(
            target,
            &Sha256Alg::new(),
            store,
            opts,
        )?))
    }

    fn load_string(&self, cold: &ColdRef) -> Result<FieldValue, ArcError> {
        let Some((store, opts)) = self.store else {
            return Err(ArcError::ColdBytes(cold.primary()));
        };
        let target = sha256_of(cold)?;
        Ok(FieldValue::String(hydrate_string_from_store(
            target,
            &Sha256Alg::new(),
            store,
            opts,
        )?))
    }

    fn load_list(&self, cold: &ColdCollection) -> Result<Arc<[FieldValue]>, ArcError> {
        let target = sha256_of(cold.root())?;
        let Some((store, opts)) = self.store else {
            return Err(ArcError::ColdList(target));
        };
        let (items, _) = hydrate_list_from_store(cold, &Sha256Alg::new(), store, opts, self.mode)?;
        Ok(Arc::from(items))
    }

    /// The elements of a list value, loading a cold list collection; `None` when `value` is
    /// not a list.
    fn list(&self, value: &FieldValue) -> Result<Option<Arc<[FieldValue]>>, ArcError> {
        match value {
            FieldValue::Repeated(items) => Ok(Some(Arc::clone(items))),
            FieldValue::ColdRepeated(cold) => self.load_list(cold).map(Some),
            _ => Ok(None),
        }
    }

    /// The hot node behind a message value, loading it if it is `Cold`.
    fn message(&self, nref: &NodeRef) -> Result<Arc<ProtoNode>, ArcError> {
        match nref {
            NodeRef::Hot(node) => Ok(Arc::clone(node)),
            NodeRef::Cold(cold) => self.load_node(cold),
        }
    }
}

fn sha256_of(cold: &ColdRef) -> Result<TreeHash, ArcError> {
    cold.get(AlgorithmId::SHA256)
        .ok_or(ArcError::MissingAlgorithmHash {
            algorithm: AlgorithmId::SHA256,
        })
}

/// One reading of a tree, the in-memory form of `protoarc.Mask`: keep what `select` reaches
/// (the whole message when `select` is empty), then hide what `drop` reaches inside that.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Mask {
    pub select: Vec<FieldPath>,
    pub drop: Vec<FieldPath>,
}

impl Mask {
    pub fn new(select: Vec<FieldPath>, drop: Vec<FieldPath>) -> Self {
        Self { select, drop }
    }

    /// A mask that keeps only what `paths` reach.
    pub fn selecting(paths: Vec<FieldPath>) -> Self {
        Self::new(paths, Vec::new())
    }

    /// A mask that keeps the whole message except what `paths` reach.
    pub fn dropping(paths: Vec<FieldPath>) -> Self {
        Self::new(Vec::new(), paths)
    }

    /// `true` when both sides are empty: the mask keeps the whole message.
    pub fn is_empty(&self) -> bool {
        self.select.is_empty() && self.drop.is_empty()
    }
}

/// What [`ProtoArc::select`], [`ProtoArc::drop`] and [`ProtoArc::apply`] return: an arc in the
/// source's redaction mode, and whether `select` reached anything that is set.
///
/// It dereferences to its [`ProtoArc`], and has the verbs of its own, so verbs chain
/// (`arc.select(..)?.drop(..)?`) with positions still meaning the original positions.
#[derive(Debug, Clone, PartialEq)]
pub struct Selection {
    arc: ProtoArc,
    nothing_set: bool,
    /// Under `NONE`, each list this result shortened or filled with placeholders.
    gaps: Gaps,
}

/// Where a list sits in a tree: field numbers, list positions and map keys from the root.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum At {
    Field(u32),
    Index(usize),
    Key(MapKey),
}

/// A `NONE` list that ends before the original's end or holds placeholders: the original
/// length, and the positions below the stored length that are placeholders.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ListGaps {
    len: usize,
    placeholders: BTreeSet<usize>,
}

type Gaps = BTreeMap<Vec<At>, ListGaps>;

impl Selection {
    pub fn arc(&self) -> &ProtoArc {
        &self.arc
    }

    /// The arc alone. Under `NONE` it does not record which list positions are placeholders
    /// or how long a shortened list was, so a verb on it reads placeholders as values and
    /// resolves ranges against the stored length; chain on the `Selection` instead.
    pub fn into_arc(self) -> ProtoArc {
        self.arc
    }

    /// `true` when `select`'s paths reached nothing that is set, before `drop` applies: a
    /// `drop` that hides everything `select` reached leaves it `false`. When it is `true`,
    /// under `NONE` the arc is an empty message, and this is what tells it apart from a
    /// selected message that is present and empty; under `PLAIN_HASH` every field is a stub
    /// and the root is unchanged. Always `false` when `select` is empty or holds the empty
    /// path, since the root itself is selected. In a chain, each `Selection` reports its own
    /// verb's `select`, so a chain ending in `drop` reports `false`.
    pub fn nothing_set(&self) -> bool {
        self.nothing_set
    }

    /// [`ProtoArc::apply`] on this result, reading its `NONE` placeholders as absent and
    /// resolving ranges against original lengths.
    pub fn apply(&self, mask: &Mask, kinds: &FieldKindTable) -> Result<Selection, ArcError> {
        self.apply_with(mask, kinds, &[&Sha256Alg::new()])
    }

    /// [`ProtoArc::apply_with`] on this result; see [`Selection::apply`].
    pub fn apply_with(
        &self,
        mask: &Mask,
        kinds: &FieldKindTable,
        algs: &[&dyn HasherAlg],
    ) -> Result<Selection, ArcError> {
        apply_root(&self.arc, &self.gaps, mask, kinds, None, algs)
    }

    /// [`ProtoArc::apply_hydrating`] on this result; see [`Selection::apply`].
    pub fn apply_hydrating(
        &self,
        mask: &Mask,
        kinds: &FieldKindTable,
        store: &dyn BlockStore,
        opts: &DecodeOptions,
    ) -> Result<Selection, ArcError> {
        apply_root(
            &self.arc,
            &self.gaps,
            mask,
            kinds,
            Some((store, opts)),
            &[&Sha256Alg::new()],
        )
    }

    /// [`ProtoArc::select`] on this result; see [`Selection::apply`].
    pub fn select(
        &self,
        paths: &[FieldPath],
        kinds: &FieldKindTable,
    ) -> Result<Selection, ArcError> {
        self.apply(&Mask::selecting(paths.to_vec()), kinds)
    }

    /// [`ProtoArc::drop`] on this result; see [`Selection::apply`].
    pub fn drop(&self, paths: &[FieldPath], kinds: &FieldKindTable) -> Result<Selection, ArcError> {
        self.apply(&Mask::dropping(paths.to_vec()), kinds)
    }

    /// [`ProtoArc::select_hydrating`] on this result; see [`Selection::apply`].
    pub fn select_hydrating(
        &self,
        paths: &[FieldPath],
        kinds: &FieldKindTable,
        store: &dyn BlockStore,
        opts: &DecodeOptions,
    ) -> Result<Selection, ArcError> {
        self.apply_hydrating(&Mask::selecting(paths.to_vec()), kinds, store, opts)
    }

    /// [`ProtoArc::drop_hydrating`] on this result; see [`Selection::apply`].
    pub fn drop_hydrating(
        &self,
        paths: &[FieldPath],
        kinds: &FieldKindTable,
        store: &dyn BlockStore,
        opts: &DecodeOptions,
    ) -> Result<Selection, ArcError> {
        self.apply_hydrating(&Mask::dropping(paths.to_vec()), kinds, store, opts)
    }
}

impl Deref for Selection {
    type Target = ProtoArc;

    fn deref(&self) -> &ProtoArc {
        &self.arc
    }
}

impl ProtoArc {
    /// Applies `mask` in one pass over this tree: keep what `mask.select` reaches, then hide
    /// what `mask.drop` reaches inside that, hiding by this arc's redaction mode. Stubs carry
    /// SHA-256 digests; see [`ProtoArc::apply_with`] for other algorithms. See the
    /// [`crate::select`] module for the full rules.
    ///
    /// A kept value that is still `Cold` is refused ([`ArcError::ColdNode`],
    /// [`ArcError::ColdBytes`], [`ArcError::ColdList`]); use [`ProtoArc::apply_hydrating`].
    pub fn apply(&self, mask: &Mask, kinds: &FieldKindTable) -> Result<Selection, ArcError> {
        self.apply_with(mask, kinds, &[&Sha256Alg::new()])
    }

    /// [`ProtoArc::apply`] with `PLAIN_HASH` stubs carrying a digest under each of `algs`, so
    /// the root is unchanged under each. `algs` is not used under `NONE`, which makes no
    /// stubs.
    pub fn apply_with(
        &self,
        mask: &Mask,
        kinds: &FieldKindTable,
        algs: &[&dyn HasherAlg],
    ) -> Result<Selection, ArcError> {
        apply_root(self, &Gaps::new(), mask, kinds, None, algs)
    }

    /// [`ProtoArc::apply`], loading kept `Cold` values from `store` (SHA-256). Hidden values
    /// are not loaded. A kept value the store cannot supply is an error, never an empty field.
    pub fn apply_hydrating(
        &self,
        mask: &Mask,
        kinds: &FieldKindTable,
        store: &dyn BlockStore,
        opts: &DecodeOptions,
    ) -> Result<Selection, ArcError> {
        apply_root(
            self,
            &Gaps::new(),
            mask,
            kinds,
            Some((store, opts)),
            &[&Sha256Alg::new()],
        )
    }

    /// Keeps only what `paths` reach: [`ProtoArc::apply`] with an empty `drop`. An empty
    /// `paths` keeps the whole message.
    pub fn select(
        &self,
        paths: &[FieldPath],
        kinds: &FieldKindTable,
    ) -> Result<Selection, ArcError> {
        self.apply(&Mask::selecting(paths.to_vec()), kinds)
    }

    /// Hides what `paths` reach: [`ProtoArc::apply`] with an empty `select`.
    pub fn drop(&self, paths: &[FieldPath], kinds: &FieldKindTable) -> Result<Selection, ArcError> {
        self.apply(&Mask::dropping(paths.to_vec()), kinds)
    }

    /// [`ProtoArc::select`], loading kept `Cold` values from `store`.
    pub fn select_hydrating(
        &self,
        paths: &[FieldPath],
        kinds: &FieldKindTable,
        store: &dyn BlockStore,
        opts: &DecodeOptions,
    ) -> Result<Selection, ArcError> {
        self.apply_hydrating(&Mask::selecting(paths.to_vec()), kinds, store, opts)
    }

    /// [`ProtoArc::drop`], loading kept `Cold` values from `store`.
    pub fn drop_hydrating(
        &self,
        paths: &[FieldPath],
        kinds: &FieldKindTable,
        store: &dyn BlockStore,
        opts: &DecodeOptions,
    ) -> Result<Selection, ArcError> {
        self.apply_hydrating(&Mask::dropping(paths.to_vec()), kinds, store, opts)
    }
}

/// Whether kept values keep their unknown fields.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Unknown {
    /// The whole message is selected.
    Keep,
    /// Any other `select`.
    Drop,
}

/// What `select` asks of one node or value.
enum Sel<'p> {
    /// The whole of it.
    All,
    /// The parts these paths reach, each relative to it and at least one step long.
    Paths(Vec<&'p [PathStep]>),
}

/// What `select` asks of one field: the whole field, or the paths that start at it (each
/// path's first step names the field).
enum FieldSel<'p> {
    Whole,
    Paths(Vec<&'p [PathStep]>),
}

/// What became of one value.
enum Walked {
    Keep(FieldValue),
    /// Hidden by the arc's mode: omitted under `NONE`, a stub under `PLAIN_HASH`.
    Hide,
}

/// One application of a mask.
struct Walk<'a> {
    kinds: &'a FieldKindTable,
    source: Source<'a>,
    algs: &'a [&'a dyn HasherAlg],
    unknown: Unknown,
    /// Whether `select` reached a set value, whatever `drop` then hid.
    reached: Cell<bool>,
    /// Where the walk is, from the root.
    at: RefCell<Vec<At>>,
    /// The `NONE` lists of the input that are shortened or hold placeholders.
    gaps_in: &'a Gaps,
    /// The same for the output.
    gaps_out: RefCell<Gaps>,
}

fn apply_root(
    arc: &ProtoArc,
    gaps: &Gaps,
    mask: &Mask,
    kinds: &FieldKindTable,
    store: Option<(&dyn BlockStore, &DecodeOptions)>,
    algs: &[&dyn HasherAlg],
) -> Result<Selection, ArcError> {
    let mode = arc.mode();
    if mode == RedactionMode::PlainHash && algs.is_empty() {
        return Err(ArcError::EmptyColdRef);
    }
    if mask.drop.iter().any(FieldPath::is_empty) {
        // Dropping the empty path would hide the root itself, which has no stub form.
        return Err(ArcError::EmptyPath);
    }
    let root_all = mask.select.is_empty() || mask.select.iter().any(FieldPath::is_empty);
    let walk = Walk {
        kinds,
        source: Source {
            store,
            chunk_config: *arc.root().chunk_config(),
            map_scheme: arc.map_scheme(),
            mode,
        },
        algs,
        unknown: if root_all {
            Unknown::Keep
        } else {
            Unknown::Drop
        },
        reached: Cell::new(false),
        at: RefCell::new(Vec::new()),
        gaps_in: gaps,
        gaps_out: RefCell::new(Gaps::new()),
    };
    let sel = if root_all {
        Sel::All
    } else {
        Sel::Paths(mask.select.iter().map(FieldPath::steps).collect())
    };
    let drops: Vec<&[PathStep]> = mask.drop.iter().map(FieldPath::steps).collect();
    let root = arc.root();
    let node = match walk.node(root, kinds.root(), &sel, &drops)? {
        Some(node) => node,
        None => {
            let hidden: Vec<u32> = root.fields().keys().copied().collect();
            walk.finish(root, kinds.root(), BTreeMap::new(), &hidden)?
        }
    };
    Ok(Selection {
        arc: ProtoArc::from_node(node),
        nothing_set: !root_all && !walk.reached.get(),
        gaps: walk.gaps_out.into_inner(),
    })
}

/// The positions of a list of length `len` that `subscript` names.
fn positions(subscript: &Subscript, len: usize) -> Range<usize> {
    match subscript {
        Subscript::Index(i) if *i < len => *i..*i + 1,
        Subscript::Index(_) => 0..0,
        Subscript::Wildcard => 0..len,
        Subscript::Range(r) => r.resolve(len),
        // Callers refuse keys on lists before resolving positions.
        Subscript::Key(_) => 0..0,
    }
}

impl Walk<'_> {
    fn mode(&self) -> RedactionMode {
        self.source.mode
    }

    /// Runs `f` one step further from the root.
    fn at<T>(&self, step: At, f: impl FnOnce() -> Result<T, ArcError>) -> Result<T, ArcError> {
        self.at.borrow_mut().push(step);
        let out = f();
        self.at.borrow_mut().pop();
        out
    }

    /// The input's record for the `NONE` list at the current position, if it has one.
    fn gaps_here(&self) -> Option<&ListGaps> {
        if self.mode() != RedactionMode::None {
            return None;
        }
        self.gaps_in.get(self.at.borrow().as_slice())
    }

    /// Records the output `NONE` list at the current position as shortened or holding
    /// placeholders.
    fn record_gaps(&self, gaps: ListGaps) {
        let at = self.at.borrow().clone();
        self.gaps_out.borrow_mut().insert(at, gaps);
    }

    /// Applies `sel` and `drops` (each relative to `node`) to `node`. `None` means `sel`'s
    /// paths reached nothing that is set; the caller hides the node whole.
    fn node(
        &self,
        node: &Arc<ProtoNode>,
        message: MessageId,
        sel: &Sel<'_>,
        drops: &[&[PathStep]],
    ) -> Result<Option<Arc<ProtoNode>>, ArcError> {
        if matches!(sel, Sel::All) && drops.is_empty() {
            return self.whole_node(node, message).map(Some);
        }
        let selected: Option<BTreeMap<u32, Vec<&[PathStep]>>> = match sel {
            Sel::All => None,
            Sel::Paths(paths) => {
                let mut by_field: BTreeMap<u32, Vec<&[PathStep]>> = BTreeMap::new();
                for p in paths {
                    by_field.entry(p[0].field_number).or_default().push(p);
                }
                // Every selected field is declared, whether or not it is set.
                for &field_number in by_field.keys() {
                    self.kinds.kind_of(message, field_number)?;
                }
                Some(by_field)
            }
        };
        let mut dropped: BTreeMap<u32, Vec<&[PathStep]>> = BTreeMap::new();
        for p in drops {
            dropped.entry(p[0].field_number).or_default().push(p);
        }
        // Every dropped field is declared, as every selected one is, and none is held in the
        // unknown section, which no verb can hide while keeping the rest.
        for &field_number in dropped.keys() {
            if node
                .unknown()
                .iter()
                .any(|u| u.field_number == field_number)
            {
                return Err(ArcError::DropOfUnknownField { field_number });
            }
            self.kinds.kind_of(message, field_number)?;
        }

        let mut kept = BTreeMap::new();
        let mut hidden = Vec::new();
        for (&field_number, value) in node.fields() {
            let field_sel = match &selected {
                None => FieldSel::Whole,
                Some(by_field) => match by_field.get(&field_number) {
                    None => {
                        hidden.push(field_number);
                        continue;
                    }
                    Some(group)
                        if group
                            .iter()
                            .any(|p| p.len() == 1 && p[0].subscript.is_none()) =>
                    {
                        FieldSel::Whole
                    }
                    Some(group) => FieldSel::Paths(group.clone()),
                },
            };
            let kind = self.kinds.kind_of(message, field_number)?;
            let field_drops = dropped.get(&field_number).map_or(&[][..], Vec::as_slice);
            let walked = self.at(At::Field(field_number), || {
                self.field(node, value, field_number, kind, &field_sel, field_drops)
            })?;
            match walked {
                Walked::Keep(v) => {
                    kept.insert(field_number, v);
                }
                Walked::Hide => hidden.push(field_number),
            }
        }
        if selected.is_some() && kept.is_empty() {
            return Ok(None);
        }
        self.finish(node, message, kept, &hidden).map(Some)
    }

    /// The output node: `kept`, plus a stub for each of `hidden` under `PLAIN_HASH`.
    fn finish(
        &self,
        node: &ProtoNode,
        message: MessageId,
        mut kept: BTreeMap<u32, FieldValue>,
        hidden: &[u32],
    ) -> Result<Arc<ProtoNode>, ArcError> {
        check_oneofs(
            kept.iter()
                .filter(|(_, v)| !matches!(v, FieldValue::Stub(_)))
                .map(|(n, _)| *n),
            self.kinds,
            message,
        )?;
        let unknown = match (self.unknown, self.mode()) {
            (Unknown::Keep, _) => node.unknown().to_vec(),
            (Unknown::Drop, RedactionMode::PlainHash) if !node.unknown().is_empty() => {
                return Err(unknown_refused());
            }
            (Unknown::Drop, _) => Vec::new(),
        };
        if self.mode() == RedactionMode::PlainHash && !hidden.is_empty() {
            let digests = self.entry_digests(node)?;
            for &field_number in hidden {
                let value = &node.fields()[&field_number];
                let stub = match value {
                    FieldValue::Stub(_) => value.clone(),
                    _ => FieldValue::Stub(entry_stub(&digests, field_number)?),
                };
                kept.insert(field_number, stub);
            }
        }
        Ok(Arc::new(ProtoNode::with_config_and_scheme(
            node.kind(),
            node.mode(),
            node.map_scheme(),
            kept,
            unknown,
            *node.chunk_config(),
        )?))
    }

    /// Applies the paths that start at one present field.
    fn field(
        &self,
        owner: &ProtoNode,
        value: &FieldValue,
        field_number: u32,
        kind: FieldKind,
        sel: &FieldSel<'_>,
        drops: &[&[PathStep]],
    ) -> Result<Walked, ArcError> {
        if matches!(sel, FieldSel::Whole) {
            // A present field, selected whole.
            self.reached.set(true);
        }
        let drop_whole = drops
            .iter()
            .any(|p| p.len() == 1 && p[0].subscript.is_none());
        match kind {
            FieldKind::Singular(vk) | FieldKind::Oneof { value: vk, .. } => {
                let sel_paths = match sel {
                    FieldSel::Whole => &[][..],
                    FieldSel::Paths(paths) => paths.as_slice(),
                };
                if sel_paths
                    .iter()
                    .chain(drops)
                    .any(|p| p[0].subscript.is_some())
                {
                    return Err(ArcError::SubscriptOnSingular { field_number });
                }
                if drop_whole {
                    return Ok(Walked::Hide);
                }
                let value_sel = match sel {
                    FieldSel::Whole => Sel::All,
                    FieldSel::Paths(paths) => Sel::Paths(paths.iter().map(|p| &p[1..]).collect()),
                };
                let tails: Vec<&[PathStep]> = drops.iter().map(|p| &p[1..]).collect();
                self.value(value, vk, field_number, &value_sel, &tails)
            }
            FieldKind::List(vk) => {
                if drop_whole {
                    return Ok(Walked::Hide);
                }
                self.list(owner, value, field_number, vk, sel, drops)
            }
            FieldKind::Map(vk) => {
                if drop_whole {
                    return Ok(Walked::Hide);
                }
                self.map(owner, value, field_number, vk, sel, drops)
            }
        }
    }

    /// Applies `sel` and `drops` (relative to `value`) to one value: a singular field's
    /// value, a list element or a map value.
    fn value(
        &self,
        value: &FieldValue,
        vk: ValueKind,
        field_number: u32,
        sel: &Sel<'_>,
        drops: &[&[PathStep]],
    ) -> Result<Walked, ArcError> {
        if matches!(sel, Sel::All) || matches!(value, FieldValue::Stub(_)) {
            self.reached.set(true);
        }
        if drops.iter().any(|t| t.is_empty()) {
            return Ok(Walked::Hide);
        }
        if let FieldValue::Stub(_) = value {
            // Already hidden: nothing more of it can be kept or hidden.
            return Ok(Walked::Keep(value.clone()));
        }
        if matches!(sel, Sel::All) && drops.is_empty() {
            return self.whole_value(value, vk, field_number).map(Walked::Keep);
        }
        let ValueKind::Message(child_kind) = vk else {
            return Err(ArcError::NotAMessage { field_number });
        };
        let FieldValue::Message(nref) = value else {
            return Err(ArcError::FieldKindMismatch { field_number });
        };
        let child = self.source.message(nref)?;
        Ok(match self.node(&child, child_kind, sel, drops)? {
            Some(n) => Walked::Keep(FieldValue::Message(NodeRef::Hot(n))),
            None => Walked::Hide,
        })
    }

    /// Applies `sel` and `drops` to a list field, by original position.
    fn list(
        &self,
        owner: &ProtoNode,
        value: &FieldValue,
        field_number: u32,
        vk: ValueKind,
        sel: &FieldSel<'_>,
        drops: &[&[PathStep]],
    ) -> Result<Walked, ArcError> {
        if let FieldValue::Stub(_) = value {
            self.reached.set(true);
            return Ok(Walked::Keep(value.clone()));
        }
        if matches!(sel, FieldSel::Whole) && drops.is_empty() {
            return self
                .whole_field(owner, value, FieldKind::List(vk), field_number)
                .map(Walked::Keep);
        }
        let Some(items) = self.source.list(value)? else {
            return Err(match sel {
                FieldSel::Whole => ArcError::FieldKindMismatch { field_number },
                FieldSel::Paths(_) => ArcError::NotRepeated { field_number },
            });
        };
        let on_list = |p: &&[PathStep]| match &p[0].subscript {
            Some(Subscript::Index(_) | Subscript::Wildcard | Subscript::Range(_)) => Ok(()),
            Some(Subscript::Key(_)) | None => Err(ArcError::NotRepeated { field_number }),
        };
        if let FieldSel::Paths(paths) = sel {
            paths.iter().try_for_each(on_list)?;
        }
        drops.iter().try_for_each(on_list)?;

        // Under `NONE` a list this verb's input shortened resolves against its original
        // length, and its placeholders are not values.
        let gaps = self.gaps_here();
        let len = gaps.map_or(items.len(), |g| g.len);
        let placeholder_at = |i: usize| gaps.is_some_and(|g| g.placeholders.contains(&i));
        let resolve = |paths: &[&'_ [PathStep]]| -> Vec<(Range<usize>, usize)> {
            paths
                .iter()
                .enumerate()
                .map(|(j, p)| {
                    let s = p[0].subscript.as_ref().expect("checked above");
                    (positions(s, len), j)
                })
                .collect()
        };
        let sel_ranges = match sel {
            FieldSel::Whole => None,
            FieldSel::Paths(paths) => Some((paths, resolve(paths))),
        };
        let drop_ranges = resolve(drops);

        let mut kept: BTreeMap<usize, FieldValue> = BTreeMap::new();
        for (i, item) in items.iter().enumerate() {
            if placeholder_at(i) {
                continue;
            }
            let element_sel = match &sel_ranges {
                None => Sel::All,
                Some((paths, ranges)) => {
                    let tails: Vec<&[PathStep]> = ranges
                        .iter()
                        .filter(|(r, _)| r.contains(&i))
                        .map(|(_, j)| &paths[*j][1..])
                        .collect();
                    if tails.is_empty() {
                        continue;
                    }
                    if tails.iter().any(|t| t.is_empty()) {
                        Sel::All
                    } else {
                        Sel::Paths(tails)
                    }
                }
            };
            let element_drops: Vec<&[PathStep]> = drop_ranges
                .iter()
                .filter(|(r, _)| r.contains(&i))
                .map(|(_, j)| &drops[*j][1..])
                .collect();
            let walked = self.at(At::Index(i), || {
                self.value(item, vk, field_number, &element_sel, &element_drops)
            })?;
            if let Walked::Keep(v) = walked {
                kept.insert(i, v);
            }
        }
        if matches!(sel, FieldSel::Paths(_)) && kept.is_empty() {
            return Ok(Walked::Hide);
        }
        match self.mode() {
            RedactionMode::PlainHash => self
                .stubbed_list(owner, value, field_number, &items, kept)
                .map(Walked::Keep),
            _ => {
                let Some(&last) = kept.keys().next_back() else {
                    return Ok(Walked::Hide);
                };
                let mut out = Vec::with_capacity(last + 1);
                let mut placeholders = BTreeSet::new();
                for i in 0..=last {
                    match kept.remove(&i) {
                        Some(v) => out.push(v),
                        None => {
                            placeholders.insert(i);
                            out.push(placeholder(vk, &self.source)?);
                        }
                    }
                }
                if out.len() < len || !placeholders.is_empty() {
                    self.record_gaps(ListGaps { len, placeholders });
                }
                Ok(Walked::Keep(FieldValue::repeated(out)))
            }
        }
    }

    fn pack_map_output(
        &self,
        owner: &ProtoNode,
        entries: BTreeMap<MapKey, FieldValue>,
    ) -> Result<FieldValue, ArcError> {
        if let protoarc_rule::MapScheme::Radix16V1 { threshold } = owner.map_scheme()
            && entries.len() > threshold as usize
        {
            let mm = crate::merkle_collection::MerkleMap::from_entries_with_chunk_config(
                entries,
                *owner.chunk_config(),
            )?;
            return Ok(FieldValue::MerkleMap(Arc::new(mm)));
        }
        Ok(FieldValue::map(entries))
    }

    /// Applies `sel` and `drops` to a map field, by key.
    fn map(
        &self,
        owner: &ProtoNode,
        value: &FieldValue,
        field_number: u32,
        vk: ValueKind,
        sel: &FieldSel<'_>,
        drops: &[&[PathStep]],
    ) -> Result<Walked, ArcError> {
        if let FieldValue::Stub(_) = value {
            self.reached.set(true);
            return Ok(Walked::Keep(value.clone()));
        }
        if matches!(sel, FieldSel::Whole) && drops.is_empty() {
            return self
                .whole_field(owner, value, FieldKind::Map(vk), field_number)
                .map(Walked::Keep);
        }
        if !matches!(value, FieldValue::Map(_) | FieldValue::MerkleMap(_)) {
            return Err(match sel {
                FieldSel::Whole => ArcError::FieldKindMismatch { field_number },
                FieldSel::Paths(_) => ArcError::NotAMap { field_number },
            });
        }
        let on_map = |p: &&[PathStep]| match &p[0].subscript {
            Some(Subscript::Key(_) | Subscript::Wildcard) => Ok(()),
            Some(Subscript::Index(_) | Subscript::Range(_)) | None => {
                Err(ArcError::NotAMap { field_number })
            }
        };
        if let FieldSel::Paths(paths) = sel {
            paths.iter().try_for_each(on_map)?;
        }
        drops.iter().try_for_each(on_map)?;
        let reaches = |p: &[PathStep], key: &MapKey| match &p[0].subscript {
            Some(Subscript::Key(k)) => k == key,
            _ => true,
        };

        if let FieldValue::MerkleMap(mm) = value {
            if self.mode() == RedactionMode::PlainHash {
                return Err(ArcError::UnsupportedInMode {
                    mode: RedactionMode::PlainHash,
                    operation: "sub-key select/drop on Radix16V1 MapCollection",
                });
            }
            let mut kept: BTreeMap<MapKey, FieldValue> = BTreeMap::new();
            let specific_keys: Option<BTreeSet<MapKey>> = match sel {
                FieldSel::Paths(paths)
                    if paths
                        .iter()
                        .all(|p| matches!(p[0].subscript, Some(Subscript::Key(_)))) =>
                {
                    let mut set = BTreeSet::new();
                    for p in paths {
                        if let Some(Subscript::Key(k)) = &p[0].subscript {
                            set.insert(k.clone());
                        }
                    }
                    Some(set)
                }
                _ => None,
            };

            if let Some(target_keys) = specific_keys {
                for key in target_keys {
                    let hydrated_mm;
                    let item_opt = if let Some((store, opts)) = self.source.store {
                        hydrated_mm = mm.hydrate_key_path(&key, &Sha256Alg::new(), store, opts)?;
                        hydrated_mm.get_checked(&key)?
                    } else {
                        mm.get_checked(&key)?
                    };
                    let Some(item) = item_opt else {
                        continue;
                    };
                    let FieldSel::Paths(paths) = sel else {
                        unreachable!()
                    };
                    let tails: Vec<&[PathStep]> = paths
                        .iter()
                        .filter(|p| reaches(p, &key))
                        .map(|p| &p[1..])
                        .collect();
                    if tails.is_empty() {
                        continue;
                    }
                    let entry_sel = if tails.iter().any(|t| t.is_empty()) {
                        Sel::All
                    } else {
                        Sel::Paths(tails)
                    };
                    let entry_drops: Vec<&[PathStep]> = drops
                        .iter()
                        .filter(|p| reaches(p, &key))
                        .map(|p| &p[1..])
                        .collect();
                    let walked = self.at(At::Key(key.clone()), || {
                        self.value(item, vk, field_number, &entry_sel, &entry_drops)
                    })?;
                    if let Walked::Keep(v) = walked {
                        kept.insert(key, v);
                    }
                }
            } else {
                let entries = if let Some((store, opts)) = self.source.store {
                    mm.hydrate_all(&Sha256Alg::new(), store, opts)?
                        .collect_entries_checked()?
                } else {
                    mm.collect_entries_checked()?
                };
                for (key, item) in entries.iter() {
                    let entry_sel = match sel {
                        FieldSel::Whole => Sel::All,
                        FieldSel::Paths(paths) => {
                            let tails: Vec<&[PathStep]> = paths
                                .iter()
                                .filter(|p| reaches(p, key))
                                .map(|p| &p[1..])
                                .collect();
                            if tails.is_empty() {
                                continue;
                            }
                            if tails.iter().any(|t| t.is_empty()) {
                                Sel::All
                            } else {
                                Sel::Paths(tails)
                            }
                        }
                    };
                    let entry_drops: Vec<&[PathStep]> = drops
                        .iter()
                        .filter(|p| reaches(p, key))
                        .map(|p| &p[1..])
                        .collect();
                    let walked = self.at(At::Key(key.clone()), || {
                        self.value(item, vk, field_number, &entry_sel, &entry_drops)
                    })?;
                    if let Walked::Keep(v) = walked {
                        kept.insert(key.clone(), v);
                    }
                }
            }

            if kept.is_empty() {
                return Ok(Walked::Hide);
            }
            return Ok(Walked::Keep(self.pack_map_output(owner, kept)?));
        }

        let FieldValue::Map(entries) = value else {
            unreachable!()
        };
        let mut kept: BTreeMap<MapKey, FieldValue> = BTreeMap::new();
        for (key, item) in entries.iter() {
            let entry_sel = match sel {
                FieldSel::Whole => Sel::All,
                FieldSel::Paths(paths) => {
                    let tails: Vec<&[PathStep]> = paths
                        .iter()
                        .filter(|p| reaches(p, key))
                        .map(|p| &p[1..])
                        .collect();
                    if tails.is_empty() {
                        continue;
                    }
                    if tails.iter().any(|t| t.is_empty()) {
                        Sel::All
                    } else {
                        Sel::Paths(tails)
                    }
                }
            };
            let entry_drops: Vec<&[PathStep]> = drops
                .iter()
                .filter(|p| reaches(p, key))
                .map(|p| &p[1..])
                .collect();
            let walked = self.at(At::Key(key.clone()), || {
                self.value(item, vk, field_number, &entry_sel, &entry_drops)
            })?;
            if let Walked::Keep(v) = walked {
                kept.insert(key.clone(), v);
            }
        }
        if matches!(sel, FieldSel::Paths(_)) && kept.is_empty() {
            return Ok(Walked::Hide);
        }
        if self.mode() != RedactionMode::PlainHash {
            if kept.is_empty() {
                return Ok(Walked::Hide);
            }
            return Ok(Walked::Keep(self.pack_map_output(owner, kept)?));
        }
        let digests = self.entry_digests(owner)?;
        let mut out = BTreeMap::new();
        for (key, item) in entries.iter() {
            let v = match kept.remove(key) {
                Some(v) => v,
                None if matches!(item, FieldValue::Stub(_)) => item.clone(),
                None => {
                    let mut kind = None;
                    let mut ds = Vec::with_capacity(digests.len());
                    for per_alg in &digests {
                        let e = find_entry(per_alg, field_number)?
                            .map_entries
                            .iter()
                            .find(|e| &e.key == key)
                            .ok_or_else(|| ArcError::MissingMapKey { key: key.clone() })?;
                        kind = Some(e.kind);
                        ds.push(e.value_digest);
                    }
                    value_stub(kind, ds)?
                }
            };
            out.insert(key.clone(), v);
        }
        Ok(Walked::Keep(FieldValue::map(out)))
    }

    /// A `PLAIN_HASH` list of the original length: `kept` at their positions and a stub at
    /// every other one. A collection chunk of scalar or small values with nothing kept is one
    /// chunk stub at each of its positions; a chunk with some kept has an element stub at each
    /// hidden position.
    fn stubbed_list(
        &self,
        owner: &ProtoNode,
        value: &FieldValue,
        field_number: u32,
        items: &Arc<[FieldValue]>,
        mut kept: BTreeMap<usize, FieldValue>,
    ) -> Result<FieldValue, ArcError> {
        let len = items.len();
        let mut out: Vec<Option<FieldValue>> = (0..len).map(|i| kept.remove(&i)).collect();
        // Positions already holding a stub keep it.
        for (slot, item) in out.iter_mut().zip(items.iter()) {
            if slot.is_none() && matches!(item, FieldValue::Stub(_)) {
                *slot = Some(item.clone());
            }
        }
        if out.iter().all(Option::is_some) {
            return Ok(FieldValue::repeated(out.into_iter().flatten().collect()));
        }

        if len <= COLLECTION_THRESHOLD {
            let digests = self.entry_digests(owner)?;
            for (i, slot) in out.iter_mut().enumerate() {
                if slot.is_some() {
                    continue;
                }
                let mut kind = None;
                let mut ds = Vec::with_capacity(digests.len());
                for per_alg in &digests {
                    let (k, d) = *find_entry(per_alg, field_number)?
                        .elements
                        .get(i)
                        .ok_or(ArcError::IndexOutOfBounds { index: i, len })?;
                    kind = Some(k);
                    ds.push(d);
                }
                *slot = Some(value_stub(kind, ds)?);
            }
            return Ok(FieldValue::repeated(out.into_iter().flatten().collect()));
        }

        // A list collection. Its digests come from the node holding it; a list loaded from a
        // store is held by a stand-in node of the same mode and configuration.
        let stand_in;
        let holder: &ProtoNode = match value {
            FieldValue::Repeated(held) if Arc::ptr_eq(held, items) => owner,
            _ => {
                stand_in = ProtoNode::with_chunk_config(
                    owner.kind(),
                    owner.mode(),
                    BTreeMap::from([(field_number, FieldValue::Repeated(Arc::clone(items)))]),
                    Vec::new(),
                    *owner.chunk_config(),
                )?;
                &stand_in
            }
        };
        let mut levels = Vec::with_capacity(self.algs.len());
        for &alg in self.algs {
            levels.push(
                holder
                    .list_levels(alg, field_number)?
                    .ok_or(ArcError::NotRepeated { field_number })?,
            );
        }
        let shape = levels[0].shape();
        match shape.kind {
            LeafKind::Message => {
                for (slot, item) in out.iter_mut().zip(items.iter()) {
                    if slot.is_some() {
                        continue;
                    }
                    let FieldValue::Message(nref) = item else {
                        return Err(ArcError::FieldKindMismatch { field_number });
                    };
                    let mut ds = Vec::with_capacity(self.algs.len());
                    for &alg in self.algs {
                        ds.push(nref.hash_for(alg)?);
                    }
                    *slot = Some(value_stub(Some(FieldKindTag::Message), ds)?);
                }
            }
            LeafKind::Values => {
                for leaf in 0..shape.leaf_count() {
                    let (start, count) = shape.leaf_elements(leaf);
                    let span = start..start + count;
                    let chunk = &items[span.clone()];
                    if whole_chunk_stub(chunk)?.is_some() {
                        // A hidden chunk stays hidden; kept positions in it already hold it.
                        for i in span {
                            out[i] = Some(items[i].clone());
                        }
                        continue;
                    }
                    // A chunk whose every position is hidden, now or by an element stub of
                    // an earlier verb, is one chunk stub, as one pass would leave it.
                    let hidden = |v: &Option<FieldValue>| match v {
                        None => true,
                        Some(FieldValue::Stub(s)) => matches!(s.kind(), StubKind::Value(_)),
                        Some(_) => false,
                    };
                    let wholly_hidden = out[span.clone()].iter().all(hidden);
                    if !wholly_hidden && out[span.clone()].iter().all(Option::is_some) {
                        continue;
                    }
                    if wholly_hidden {
                        let ds = levels.iter().map(|l| l.leaves()[leaf]).collect::<Vec<_>>();
                        let stub =
                            FieldValue::Stub(Stub::new(StubKind::Chunk, ColdRef::multi(ds)?));
                        for slot in &mut out[span] {
                            *slot = Some(stub.clone());
                        }
                        continue;
                    }
                    let mut per_alg = Vec::with_capacity(self.algs.len());
                    for &alg in self.algs {
                        per_alg.push(holder.chunk_element_digests(alg, chunk)?);
                    }
                    for (offset, i) in span.enumerate() {
                        if out[i].is_some() {
                            continue;
                        }
                        let kind = per_alg[0][offset].0;
                        let ds = per_alg.iter().map(|d| d[offset].1).collect();
                        out[i] = Some(value_stub(Some(kind), ds)?);
                    }
                }
            }
        }
        Ok(FieldValue::repeated(out.into_iter().flatten().collect()))
    }

    /// Mode `PLAIN_HASH` entry digests of `node`, one list per algorithm in use.
    fn entry_digests(&self, node: &ProtoNode) -> Result<Vec<Vec<EntryDigests>>, ArcError> {
        self.algs
            .iter()
            .map(|&alg| node.entry_digests(alg))
            .collect()
    }

    /// A field's value kept whole, checked against the field's declared kind.
    fn whole_field(
        &self,
        owner: &ProtoNode,
        value: &FieldValue,
        kind: FieldKind,
        field_number: u32,
    ) -> Result<FieldValue, ArcError> {
        if let FieldValue::Stub(_) = value {
            return Ok(value.clone());
        }
        match kind {
            FieldKind::Singular(vk) | FieldKind::Oneof { value: vk, .. } => {
                self.whole_value(value, vk, field_number)
            }
            FieldKind::List(vk) => {
                let Some(items) = self.source.list(value)? else {
                    return Err(ArcError::FieldKindMismatch { field_number });
                };
                if let Some(gaps) = self.gaps_here() {
                    // Kept whole, the list keeps its placeholders.
                    self.record_gaps(gaps.clone());
                }
                let mut out = Vec::with_capacity(items.len());
                for (i, item) in items.iter().enumerate() {
                    out.push(self.at(At::Index(i), || self.whole_value(item, vk, field_number))?);
                }
                Ok(FieldValue::repeated(out))
            }
            FieldKind::Map(vk) => match value {
                FieldValue::Map(entries) => {
                    let mut out = BTreeMap::new();
                    for (k, v) in entries.iter() {
                        let whole =
                            self.at(At::Key(k.clone()), || self.whole_value(v, vk, field_number))?;
                        out.insert(k.clone(), whole);
                    }
                    self.pack_map_output(owner, out)
                }
                FieldValue::MerkleMap(mm) => {
                    let hydrated_mm;
                    let active_mm: &crate::merkle_collection::MerkleMap =
                        if let Some((store, opts)) = self.source.store {
                            hydrated_mm = mm.hydrate_all(&Sha256Alg::new(), store, opts)?;
                            &hydrated_mm
                        } else {
                            mm
                        };
                    let entries = active_mm.collect_entries_checked()?;
                    let mut changed = self.source.store.is_some();
                    let mut out = BTreeMap::new();
                    for (k, v) in entries.iter() {
                        let whole =
                            self.at(At::Key(k.clone()), || self.whole_value(v, vk, field_number))?;
                        if !same_value(v, &whole) {
                            changed = true;
                        }
                        out.insert(k.clone(), whole);
                    }
                    if !changed
                        && matches!(
                            owner.map_scheme(),
                            protoarc_rule::MapScheme::Radix16V1 { threshold }
                                if out.len() > threshold as usize
                        )
                    {
                        return Ok(FieldValue::MerkleMap(Arc::clone(mm)));
                    }
                    self.pack_map_output(owner, out)
                }
                _ => Err(ArcError::FieldKindMismatch { field_number }),
            },
        }
    }

    /// One value kept whole (a singular value, a list element or a map value): checked
    /// against `vk`, with every `Cold` value inside it loaded (or refused when there is no
    /// store) and every message inside it checked against the kinds.
    fn whole_value(
        &self,
        value: &FieldValue,
        vk: ValueKind,
        field_number: u32,
    ) -> Result<FieldValue, ArcError> {
        match (vk, value) {
            (_, FieldValue::Stub(_)) => Ok(value.clone()),
            (ValueKind::Scalar(sk), FieldValue::Scalar(s)) if sk.matches(s) => Ok(value.clone()),
            (ValueKind::String, FieldValue::String(_))
            | (ValueKind::Bytes, FieldValue::Bytes(_)) => Ok(value.clone()),
            (ValueKind::String, FieldValue::ColdString(cold)) => self.source.load_string(cold),
            (ValueKind::Bytes, FieldValue::ColdBytes(cold)) => self.source.load_bytes(cold),
            (ValueKind::Message(child_kind), FieldValue::Message(nref)) => {
                let child = self.source.message(nref)?;
                let whole = self.whole_node(&child, child_kind)?;
                Ok(FieldValue::Message(NodeRef::Hot(whole)))
            }
            _ => Err(ArcError::FieldKindMismatch { field_number }),
        }
    }

    /// A node kept whole, every field checked against the kinds and every `Cold` value below
    /// it loaded or refused. Unknown fields are kept at every level under [`Unknown::Keep`];
    /// under [`Unknown::Drop`] they are left out under `NONE` and refused under `PLAIN_HASH`.
    /// Returns the same `Arc` when nothing below changed.
    fn whole_node(
        &self,
        node: &Arc<ProtoNode>,
        message: MessageId,
    ) -> Result<Arc<ProtoNode>, ArcError> {
        let drop_unknown = self.unknown == Unknown::Drop && !node.unknown().is_empty();
        if drop_unknown && self.mode() == RedactionMode::PlainHash {
            return Err(unknown_refused());
        }
        let mut changed = drop_unknown;
        let mut fields = BTreeMap::new();
        for (&field_number, value) in node.fields() {
            let kind = self.kinds.kind_of(message, field_number)?;
            let resolved = self.at(At::Field(field_number), || {
                self.whole_field(node, value, kind, field_number)
            })?;
            if !same_value(value, &resolved) {
                changed = true;
            }
            fields.insert(field_number, resolved);
        }
        check_oneofs(
            fields
                .iter()
                .filter(|(_, v)| !matches!(v, FieldValue::Stub(_)))
                .map(|(n, _)| *n),
            self.kinds,
            message,
        )?;
        if !changed {
            return Ok(Arc::clone(node));
        }
        let unknown_fields = match self.unknown {
            Unknown::Keep => node.unknown().to_vec(),
            Unknown::Drop => Vec::new(),
        };
        Ok(Arc::new(ProtoNode::with_config_and_scheme(
            node.kind(),
            node.mode(),
            node.map_scheme(),
            fields,
            unknown_fields,
            *node.chunk_config(),
        )?))
    }
}

/// The refusal for a `PLAIN_HASH` mask that would hide a kept node's unknown fields.
fn unknown_refused() -> ArcError {
    ArcError::UnsupportedInMode {
        mode: RedactionMode::PlainHash,
        operation: "hiding unknown fields (the unknown section has no stub form)",
    }
}

fn find_entry(entries: &[EntryDigests], field_number: u32) -> Result<&EntryDigests, ArcError> {
    entries
        .iter()
        .find(|e| e.field_number == field_number)
        .ok_or(ArcError::FieldNotFound { field_number })
}

/// The stub of a whole field entry, with a digest under each algorithm in use.
fn entry_stub(digests: &[Vec<EntryDigests>], field_number: u32) -> Result<Stub, ArcError> {
    let mut kind = None;
    let mut ds = Vec::with_capacity(digests.len());
    for per_alg in digests {
        let e = find_entry(per_alg, field_number)?;
        kind = Some(e.kind);
        ds.push(e.digest);
    }
    let FieldValue::Stub(stub) = value_stub(kind, ds)? else {
        unreachable!("value_stub makes a stub")
    };
    Ok(stub)
}

/// A value stub of `kind` over `digests`, one per algorithm in use.
fn value_stub(kind: Option<FieldKindTag>, digests: Vec<TreeHash>) -> Result<FieldValue, ArcError> {
    let kind = kind.ok_or(ArcError::EmptyColdRef)?;
    Ok(FieldValue::Stub(Stub::new(
        StubKind::Value(kind),
        ColdRef::multi(digests)?,
    )))
}

/// Refuses two members of one oneof group among `fields`, the fields of one output node.
fn check_oneofs(
    fields: impl Iterator<Item = u32>,
    kinds: &FieldKindTable,
    message: MessageId,
) -> Result<(), ArcError> {
    let mut seen: BTreeMap<u32, u32> = BTreeMap::new();
    for field_number in fields {
        let Some(group) = kinds.oneof_group(message, field_number) else {
            continue;
        };
        if let Some(&first) = seen.get(&group) {
            return Err(ArcError::OneofConflict {
                first,
                second: field_number,
            });
        }
        seen.insert(group, field_number);
    }
    Ok(())
}

/// Pointer-level sameness, used only to decide whether a node can be shared unchanged.
fn same_value(a: &FieldValue, b: &FieldValue) -> bool {
    match (a, b) {
        (FieldValue::Message(NodeRef::Hot(x)), FieldValue::Message(NodeRef::Hot(y))) => {
            Arc::ptr_eq(x, y)
        }
        (FieldValue::Repeated(x), FieldValue::Repeated(y)) => {
            x.len() == y.len() && x.iter().zip(y.iter()).all(|(p, q)| same_value(p, q))
        }
        (FieldValue::Map(x), FieldValue::Map(y)) => {
            x.len() == y.len()
                && x.iter()
                    .zip(y.iter())
                    .all(|((kp, p), (kq, q))| kp == kq && same_value(p, q))
        }
        (FieldValue::MerkleMap(x), FieldValue::MerkleMap(y)) => Arc::ptr_eq(x, y),
        (FieldValue::Scalar(_), FieldValue::Scalar(_))
        | (FieldValue::Bytes(_), FieldValue::Bytes(_))
        | (FieldValue::String(_), FieldValue::String(_))
        | (FieldValue::Stub(_), FieldValue::Stub(_)) => true,
        _ => false,
    }
}

/// The default value standing in for an unkept list element before a kept one (`NONE`).
fn placeholder(vk: ValueKind, source: &Source<'_>) -> Result<FieldValue, ArcError> {
    Ok(match vk {
        ValueKind::Scalar(sk) => FieldValue::Scalar(sk.default_value()),
        ValueKind::String => FieldValue::string(""),
        ValueKind::Bytes => FieldValue::bytes(b""),
        // `FieldKindTable::field` only accepts ids the table handed out, so the id needs no
        // check here.
        ValueKind::Message(_) => {
            FieldValue::Message(NodeRef::Hot(Arc::new(ProtoNode::with_config_and_scheme(
                protoarc_rule::NodeKind::Message,
                source.mode,
                source.map_scheme,
                BTreeMap::new(),
                Vec::new(),
                source.chunk_config,
            )?)))
        }
    })
}
