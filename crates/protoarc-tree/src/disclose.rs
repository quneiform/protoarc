//! Disclosure projection: the subset of a `ProtoArc` a `FieldMask` selects, with everything
//! else left out.
//!
//! [`ProtoArc::project`] is a structural prune: it keeps hidden child messages as `Cold`
//! hashes so the root hash survives, and keeps the unknown fields of every node it walks
//! through. That is the wrong shape for handing data to a reader who may not see the hidden parts, because an
//! unsalted hash of low-entropy content can be guessed. [`ProtoArc::disclose`] instead builds
//! a new tree that holds only the selected values:
//!
//! - A field outside the mask is absent, with no hash and no `Cold` reference in its place.
//! - Unknown fields are kept only under the whole-message mask (the empty path), which selects
//!   the root and everything below it, unknown fields included. Under any other path they are
//!   dropped at every level, including inside a message, list element or map value that a
//!   path selects whole (`shipping`, `lines[2]`, `notes["k"]`): the reader gets that value's
//!   declared fields only.
//! - `field[i]` on a list keeps original indices: elements before the highest selected index
//!   that are not selected become default placeholders, and the list ends at the highest
//!   index that kept data. An index past the end selects nothing. An element whose selected
//!   fields are all unset is left out like an unselected one.
//! - `field[key]` on a map keeps only that entry.
//! - A selected value that is still `Cold` is an error from [`ProtoArc::disclose`]. Use
//!   [`ProtoArc::disclose_hydrating`] to load selected `Cold` values from a store; a value the
//!   store cannot supply is an error there too. A selected value is never replaced by an
//!   empty one.
//! - When nothing the mask selects is set, or the mask is empty, the result is `None`, so it
//!   can be told apart from a selected message that is present and empty.
//!
//! The tree does not carry a schema, so the caller supplies a [`FieldKindTable`] saying which
//! fields are singular, lists, maps or oneof members, and what their values are. The table
//! covers every field the output can hold: the fields on the mask's paths, and every field
//! inside a value selected whole. Each disclosed value is checked against it, and one that
//! disagrees is refused rather than reinterpreted. Two members of one oneof group in the
//! output are refused; members the mask leaves out are not looked at, so hidden content
//! never decides whether disclosure succeeds.

use std::collections::BTreeMap;
use std::sync::Arc;

use protoarc_rule::{AlgorithmId, ChunkTreeConfig, MapKey, RedactionMode, Scalar, Sha256Alg};

use crate::node::{ArcError, ColdRef, NodeRef, ProtoArc, ProtoNode};
use crate::path::{FieldMask, PathStep, Subscript};
use crate::store::{
    BlockStore, DecodeOptions, hydrate_bytes_from_store, hydrate_list_from_store,
    hydrate_string_from_store, load_node_with_alg_and_config,
};
use crate::value::{ColdCollection, FieldValue};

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
    /// so a member is disclosed like a singular field. A disclosure whose output would hold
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
    /// The redaction mode of the arc being disclosed: loaded blocks must be of it, and the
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

fn sha256_of(cold: &ColdRef) -> Result<protoarc_rule::TreeHash, ArcError> {
    cold.get(AlgorithmId::SHA256)
        .ok_or(ArcError::MissingAlgorithmHash {
            algorithm: AlgorithmId::SHA256,
        })
}

impl ProtoArc {
    /// Returns the part of this tree that `mask` selects, with every other field absent.
    ///
    /// Unlike [`ProtoArc::project`], the result carries no hash or `Cold` reference for
    /// hidden data, so it can be handed to a reader who may not see the hidden fields. It is
    /// not a commitment to the original tree: its root hash is that of the smaller tree. See
    /// the [`crate::disclose`] module for the full rules. `kinds` describes the root message
    /// type and everything the mask reaches.
    ///
    /// Any selected value that is still `Cold` is refused with [`ArcError::ColdNode`] or
    /// [`ArcError::ColdBytes`]; use [`ProtoArc::disclose_hydrating`] to load them. Returns
    /// `None` when the mask is empty or nothing it selects is set.
    pub fn disclose(
        &self,
        mask: &FieldMask,
        kinds: &FieldKindTable,
    ) -> Result<Option<Self>, ArcError> {
        let source = Source {
            store: None,
            chunk_config: *self.root().chunk_config(),
            mode: self.mode(),
        };
        disclose_root(self, mask, kinds, &source)
    }

    /// [`ProtoArc::disclose`], loading selected `Cold` values from `store` (SHA-256).
    ///
    /// Only selected values are loaded. A selected value the store cannot supply is an error,
    /// never an empty field.
    pub fn disclose_hydrating(
        &self,
        mask: &FieldMask,
        kinds: &FieldKindTable,
        store: &dyn BlockStore,
        opts: &DecodeOptions,
    ) -> Result<Option<Self>, ArcError> {
        let source = Source {
            store: Some((store, opts)),
            chunk_config: *self.root().chunk_config(),
            mode: self.mode(),
        };
        disclose_root(self, mask, kinds, &source)
    }
}

/// Whether a value selected whole keeps its unknown fields.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Unknown {
    /// Under the whole-message mask.
    Keep,
    /// Under any other path.
    Drop,
}

fn disclose_root(
    arc: &ProtoArc,
    mask: &FieldMask,
    kinds: &FieldKindTable,
    source: &Source<'_>,
) -> Result<Option<ProtoArc>, ArcError> {
    let paths: Vec<&[PathStep]> = mask.paths().iter().map(|p| p.steps()).collect();
    if paths.is_empty() {
        return Ok(None);
    }
    let root = arc.root();
    if paths.iter().any(|p| p.is_empty()) {
        let whole = whole_node(root, kinds, kinds.root(), source, Unknown::Keep)?;
        return Ok(Some(ProtoArc::from_node(whole)));
    }
    Ok(disclose_node(root, &paths, kinds, kinds.root(), source)?.map(ProtoArc::from_node))
}

/// Discloses `node` under `paths`, each relative to `node` and each at least one step long
/// (an empty path is the whole-message mask, which only the root takes). `None` means
/// nothing selected was set.
fn disclose_node(
    node: &Arc<ProtoNode>,
    paths: &[&[PathStep]],
    kinds: &FieldKindTable,
    message: MessageId,
    source: &Source<'_>,
) -> Result<Option<Arc<ProtoNode>>, ArcError> {
    let mut by_field: BTreeMap<u32, Vec<&[PathStep]>> = BTreeMap::new();
    for p in paths {
        by_field.entry(p[0].field_number).or_default().push(p);
    }

    let mut out = BTreeMap::new();
    for (field_number, group) in by_field {
        let kind = kinds.kind_of(message, field_number)?;
        let Some(value) = node.fields().get(&field_number) else {
            continue;
        };
        if let Some(disclosed) = disclose_field(value, field_number, kind, &group, kinds, source)? {
            out.insert(field_number, disclosed);
        }
    }

    if out.is_empty() {
        return Ok(None);
    }
    check_oneofs(out.keys().copied(), kinds, message)?;
    Ok(Some(Arc::new(ProtoNode::with_chunk_config(
        node.kind(),
        node.mode(),
        out,
        Vec::new(),
        *node.chunk_config(),
    )?)))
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

/// Discloses one present field under the paths that start at it.
fn disclose_field(
    value: &FieldValue,
    field_number: u32,
    kind: FieldKind,
    group: &[&[PathStep]],
    kinds: &FieldKindTable,
    source: &Source<'_>,
) -> Result<Option<FieldValue>, ArcError> {
    let whole = group
        .iter()
        .any(|p| p.len() == 1 && p[0].subscript.is_none());

    match kind {
        FieldKind::Singular(vk) | FieldKind::Oneof { value: vk, .. } => {
            if group.iter().any(|p| p[0].subscript.is_some()) {
                return Err(ArcError::SubscriptOnSingular { field_number });
            }
            if whole {
                return whole_value(value, vk, field_number, kinds, source, Unknown::Drop)
                    .map(Some);
            }
            let tails: Vec<&[PathStep]> = group.iter().map(|p| &p[1..]).collect();
            disclose_element(value, vk, field_number, &tails, kinds, source)
        }
        FieldKind::List(vk) => {
            if whole {
                return whole_field(value, kind, field_number, kinds, source, Unknown::Drop)
                    .map(Some);
            }
            let Some(items) = source.list(value)? else {
                return Err(ArcError::NotRepeated { field_number });
            };
            let mut by_index: BTreeMap<usize, Vec<&[PathStep]>> = BTreeMap::new();
            for p in group {
                match &p[0].subscript {
                    Some(Subscript::Index(i)) => {
                        if *i < items.len() {
                            by_index.entry(*i).or_default().push(&p[1..]);
                        }
                    }
                    // Wildcards and ranges come with `select` (core/E5.2.1); disclose names
                    // single elements only.
                    Some(s @ (Subscript::Wildcard | Subscript::Range(_))) => {
                        return Err(ArcError::inexact(field_number, s));
                    }
                    Some(Subscript::Key(_)) | None => {
                        return Err(ArcError::NotRepeated { field_number });
                    }
                }
            }
            let mut kept: BTreeMap<usize, FieldValue> = BTreeMap::new();
            for (i, tails) in by_index {
                if let Some(v) =
                    disclose_element(&items[i], vk, field_number, &tails, kinds, source)?
                {
                    kept.insert(i, v);
                }
            }
            let Some(&last) = kept.keys().next_back() else {
                return Ok(None);
            };
            let mut out = Vec::with_capacity(last + 1);
            for i in 0..=last {
                match kept.remove(&i) {
                    Some(v) => out.push(v),
                    None => out.push(placeholder(vk, source)?),
                }
            }
            Ok(Some(FieldValue::repeated(out)))
        }
        FieldKind::Map(vk) => {
            if whole {
                return whole_field(value, kind, field_number, kinds, source, Unknown::Drop)
                    .map(Some);
            }
            let FieldValue::Map(entries) = value else {
                return Err(ArcError::NotAMap { field_number });
            };
            let mut by_key: BTreeMap<&MapKey, Vec<&[PathStep]>> = BTreeMap::new();
            for p in group {
                match &p[0].subscript {
                    Some(Subscript::Key(k)) => {
                        if let Some((key, _)) = entries.get_key_value(k) {
                            by_key.entry(key).or_default().push(&p[1..]);
                        }
                    }
                    Some(s @ (Subscript::Wildcard | Subscript::Range(_))) => {
                        return Err(ArcError::inexact(field_number, s));
                    }
                    Some(Subscript::Index(_)) | None => {
                        return Err(ArcError::NotAMap { field_number });
                    }
                }
            }
            let mut out = BTreeMap::new();
            for (k, tails) in by_key {
                if let Some(v) =
                    disclose_element(&entries[k], vk, field_number, &tails, kinds, source)?
                {
                    out.insert(k.clone(), v);
                }
            }
            if out.is_empty() {
                Ok(None)
            } else {
                Ok(Some(FieldValue::map(out)))
            }
        }
    }
}

/// Discloses one value (a singular field's value, a list element or a map value) under
/// `tails`, the remaining path steps below it. An empty tail selects the value whole.
fn disclose_element(
    value: &FieldValue,
    vk: ValueKind,
    field_number: u32,
    tails: &[&[PathStep]],
    kinds: &FieldKindTable,
    source: &Source<'_>,
) -> Result<Option<FieldValue>, ArcError> {
    if tails.iter().any(|t| t.is_empty()) {
        return whole_value(value, vk, field_number, kinds, source, Unknown::Drop).map(Some);
    }
    let ValueKind::Message(child_kind) = vk else {
        return Err(ArcError::NotAMessage { field_number });
    };
    let FieldValue::Message(nref) = value else {
        return Err(ArcError::FieldKindMismatch { field_number });
    };
    let child = source.message(nref)?;
    Ok(disclose_node(&child, tails, kinds, child_kind, source)?
        .map(|n| FieldValue::Message(NodeRef::Hot(n))))
}

/// A field's value selected whole, checked against the field's declared kind.
fn whole_field(
    value: &FieldValue,
    kind: FieldKind,
    field_number: u32,
    kinds: &FieldKindTable,
    source: &Source<'_>,
    unknown: Unknown,
) -> Result<FieldValue, ArcError> {
    match kind {
        FieldKind::Singular(vk) | FieldKind::Oneof { value: vk, .. } => {
            whole_value(value, vk, field_number, kinds, source, unknown)
        }
        FieldKind::List(vk) => {
            let Some(items) = source.list(value)? else {
                return Err(ArcError::FieldKindMismatch { field_number });
            };
            let mut out = Vec::with_capacity(items.len());
            for item in items.iter() {
                out.push(whole_value(item, vk, field_number, kinds, source, unknown)?);
            }
            Ok(FieldValue::repeated(out))
        }
        FieldKind::Map(vk) => {
            let FieldValue::Map(entries) = value else {
                return Err(ArcError::FieldKindMismatch { field_number });
            };
            let mut out = BTreeMap::new();
            for (k, v) in entries.iter() {
                out.insert(
                    k.clone(),
                    whole_value(v, vk, field_number, kinds, source, unknown)?,
                );
            }
            Ok(FieldValue::map(out))
        }
    }
}

/// One value selected whole (a singular value, a list element or a map value): checked
/// against `vk`, with every `Cold` value inside it loaded (or refused when there is no
/// store) and every message inside it checked against `kinds`.
fn whole_value(
    value: &FieldValue,
    vk: ValueKind,
    field_number: u32,
    kinds: &FieldKindTable,
    source: &Source<'_>,
    unknown: Unknown,
) -> Result<FieldValue, ArcError> {
    match (vk, value) {
        (ValueKind::Scalar(sk), FieldValue::Scalar(s)) if sk.matches(s) => Ok(value.clone()),
        (ValueKind::String, FieldValue::String(_)) | (ValueKind::Bytes, FieldValue::Bytes(_)) => {
            Ok(value.clone())
        }
        (ValueKind::String, FieldValue::ColdString(cold)) => source.load_string(cold),
        (ValueKind::Bytes, FieldValue::ColdBytes(cold)) => source.load_bytes(cold),
        (ValueKind::Message(child_kind), FieldValue::Message(nref)) => {
            let child = source.message(nref)?;
            let whole = whole_node(&child, kinds, child_kind, source, unknown)?;
            Ok(FieldValue::Message(NodeRef::Hot(whole)))
        }
        _ => Err(ArcError::FieldKindMismatch { field_number }),
    }
}

/// A node selected whole, every field checked against `kinds` and every `Cold` value below
/// it loaded or refused. Unknown fields are kept at every level under [`Unknown::Keep`] and
/// dropped at every level under [`Unknown::Drop`]. Returns the same `Arc` when nothing below
/// changed.
fn whole_node(
    node: &Arc<ProtoNode>,
    kinds: &FieldKindTable,
    message: MessageId,
    source: &Source<'_>,
    unknown: Unknown,
) -> Result<Arc<ProtoNode>, ArcError> {
    let mut changed = unknown == Unknown::Drop && !node.unknown().is_empty();
    let mut fields = BTreeMap::new();
    for (&field_number, value) in node.fields() {
        let kind = kinds.kind_of(message, field_number)?;
        let resolved = whole_field(value, kind, field_number, kinds, source, unknown)?;
        if !same_value(value, &resolved) {
            changed = true;
        }
        fields.insert(field_number, resolved);
    }
    check_oneofs(fields.keys().copied(), kinds, message)?;
    if !changed {
        return Ok(Arc::clone(node));
    }
    let unknown_fields = match unknown {
        Unknown::Keep => node.unknown().to_vec(),
        Unknown::Drop => Vec::new(),
    };
    Ok(Arc::new(ProtoNode::with_chunk_config(
        node.kind(),
        node.mode(),
        fields,
        unknown_fields,
        *node.chunk_config(),
    )?))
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
        (FieldValue::Scalar(_), FieldValue::Scalar(_))
        | (FieldValue::Bytes(_), FieldValue::Bytes(_))
        | (FieldValue::String(_), FieldValue::String(_)) => true,
        _ => false,
    }
}

/// The default value standing in for an unselected list element before a selected one.
fn placeholder(vk: ValueKind, source: &Source<'_>) -> Result<FieldValue, ArcError> {
    Ok(match vk {
        ValueKind::Scalar(sk) => FieldValue::Scalar(sk.default_value()),
        ValueKind::String => FieldValue::string(""),
        ValueKind::Bytes => FieldValue::bytes(b""),
        // `FieldKindTable::field` only accepts ids the table handed out, so the id needs no
        // check here.
        ValueKind::Message(_) => {
            FieldValue::Message(NodeRef::Hot(Arc::new(ProtoNode::with_chunk_config(
                protoarc_rule::NodeKind::Message,
                source.mode,
                BTreeMap::new(),
                Vec::new(),
                source.chunk_config,
            )?)))
        }
    })
}
