use std::collections::BTreeMap;
use std::sync::Arc;

use thiserror::Error;

use crate::diff::{EditOp, FieldDiff};
use crate::digest::{NodeKind, TreeHash, hash_node_with_cache};
use crate::path::{FieldMask, FieldPath, MaskDescent, PathStep, Subscript};
use crate::proof::{FieldProof, prove_path};
use crate::scheme::EncodingScheme;
use crate::store::{BlockStore, DecodeOptions, dehydrate_node, load_node_with};
use crate::value::{FieldValue, MapKey, UnknownField};
use crate::wire::{WireError, from_wire, from_wire_with_scheme, to_wire_with_scheme};

/// Errors returned by `ProtoArc` operations (`get`, `fork`, `hydrate_path`, `from_cold`, `prove`).
#[non_exhaustive]
#[derive(Debug, Error, PartialEq, Eq)]
pub enum ArcError {
    #[error("empty field path")]
    EmptyPath,
    #[error("cannot descend into cold node {0} without hydration")]
    ColdNode(TreeHash),
    #[error("field {field_number} not found")]
    FieldNotFound { field_number: u32 },
    #[error("field {field_number} is not a message")]
    NotAMessage { field_number: u32 },
    #[error("field {field_number} is not a repeated collection")]
    NotRepeated { field_number: u32 },
    #[error("field {field_number} is not a map")]
    NotAMap { field_number: u32 },
    #[error("repeated index {index} out of bounds (len {len})")]
    IndexOutOfBounds { index: usize, len: usize },
    #[error("map key {key:?} not found")]
    MissingMapKey { key: MapKey },
    #[error("block {0} not found in store")]
    MissingBlock(TreeHash),
    #[error("corrupt block: expected {expected}, got {actual}")]
    CorruptBlock {
        expected: TreeHash,
        actual: TreeHash,
    },
    #[error("failed to decode block: {0}")]
    DecodeBlock(String),
    #[error("block store error: {0}")]
    Store(String),
}

/// Reference to a child `ProtoNode`: either in-memory (`Hot`) or content-addressed (`Cold`).
#[non_exhaustive]
#[derive(Debug, Clone)]
pub enum NodeRef {
    Hot(Arc<ProtoNode>),
    Cold(TreeHash),
}

impl NodeRef {
    pub fn hot(node: ProtoNode) -> Self {
        Self::Hot(Arc::new(node))
    }

    pub fn tree_hash(&self) -> TreeHash {
        match self {
            Self::Hot(n) => n.tree_hash(),
            Self::Cold(h) => *h,
        }
    }

    pub fn as_hot(&self) -> Option<&Arc<ProtoNode>> {
        match self {
            Self::Hot(n) => Some(n),
            Self::Cold(_) => None,
        }
    }

    /// `O(1)` pointer equality when both are `Hot`, otherwise `false`.
    pub fn ptr_eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Hot(a), Self::Hot(b)) => Arc::ptr_eq(a, b),
            _ => false,
        }
    }

    /// Collapse a `Hot` node into a `Cold(TreeHash)` commitment.
    pub fn dehydrate(&self) -> Self {
        Self::Cold(self.tree_hash())
    }
}

impl PartialEq for NodeRef {
    fn eq(&self, other: &Self) -> bool {
        self.ptr_eq(other) || self.tree_hash() == other.tree_hash()
    }
}

/// Immutable, canonically hashed protobuf message node (or internal Merkle bucket node).
///
/// Field presence is explicit (aligned with Protobuf Edition 2023 / `proto3 optional`):
/// default scalar or empty values (`0`, `false`, `""`, `b""`) stored in `fields` are
/// preserved and hashed distinctly from absent fields.
#[derive(Debug, Clone)]
pub struct ProtoNode {
    kind: NodeKind,
    tree_hash: TreeHash,
    fields: BTreeMap<u32, FieldValue>,
    unknown: Vec<UnknownField>,
    leaf_digests: Option<Arc<BTreeMap<u32, TreeHash>>>,
}

impl ProtoNode {
    pub fn empty() -> Self {
        Self::new(BTreeMap::new(), Vec::new())
    }

    /// Construct a message `ProtoNode`, preserving all explicitly present fields (including
    /// default values such as `0`, `false`, `""`, `b""`) and computing its structural
    /// [`TreeHash`].
    pub fn new(fields: BTreeMap<u32, FieldValue>, unknown: Vec<UnknownField>) -> Self {
        Self::new_with_kind(NodeKind::Message, fields, unknown)
    }

    /// Construct an internal 4-ary Merkle collection bucket `ProtoNode` (`NodeKind::Bucket`).
    pub(crate) fn new_bucket(fields: BTreeMap<u32, FieldValue>) -> Self {
        Self::new_with_kind(NodeKind::Bucket, fields, Vec::new())
    }

    pub(crate) fn new_with_kind(
        kind: NodeKind,
        fields: BTreeMap<u32, FieldValue>,
        unknown: Vec<UnknownField>,
    ) -> Self {
        let (tree_hash, leaf_digests) = hash_node_with_cache(kind, &fields, &unknown, None, None);
        Self {
            kind,
            tree_hash,
            fields,
            unknown,
            leaf_digests,
        }
    }

    fn new_reusing_cache(
        kind: NodeKind,
        fields: BTreeMap<u32, FieldValue>,
        unknown: Vec<UnknownField>,
        prev: &ProtoNode,
    ) -> Self {
        let (tree_hash, leaf_digests) = hash_node_with_cache(
            kind,
            &fields,
            &unknown,
            Some(&prev.fields),
            prev.leaf_digests.as_deref(),
        );
        Self {
            kind,
            tree_hash,
            fields,
            unknown,
            leaf_digests,
        }
    }

    /// Construct a `ProtoNode` with a caller-supplied `tree_hash`, skipping hashing.
    /// Used by `DecodeOptions::trusted()` and hash-preserving `hydrate_path`.
    pub(crate) fn from_parts_unchecked(
        kind: NodeKind,
        tree_hash: TreeHash,
        fields: BTreeMap<u32, FieldValue>,
        unknown: Vec<UnknownField>,
        leaf_digests: Option<Arc<BTreeMap<u32, TreeHash>>>,
    ) -> Self {
        Self {
            kind,
            tree_hash,
            fields,
            unknown,
            leaf_digests,
        }
    }

    /// Structural kind of this node (`Message` or `Bucket`).
    pub fn kind(&self) -> NodeKind {
        self.kind
    }

    /// Structural [`TreeHash`] of this node (never a raw wire-bytes hash).
    pub fn tree_hash(&self) -> TreeHash {
        self.tree_hash
    }

    pub fn fields(&self) -> &BTreeMap<u32, FieldValue> {
        &self.fields
    }

    pub fn unknown(&self) -> &[UnknownField] {
        &self.unknown
    }

    pub fn get_field(&self, field_number: u32) -> Option<&FieldValue> {
        self.fields.get(&field_number)
    }

    pub(crate) fn cached_leaf_digest(&self, field_number: u32) -> Option<TreeHash> {
        self.leaf_digests
            .as_deref()
            .and_then(|d| d.get(&field_number).copied())
    }
}

/// Persistent, `O(1)`-cloneable handle to an immutable `ProtoNode` tree.
#[derive(Debug, Clone)]
pub struct ProtoArc {
    root: Arc<ProtoNode>,
}

impl Default for ProtoArc {
    fn default() -> Self {
        Self::empty()
    }
}

impl PartialEq for ProtoArc {
    fn eq(&self, other: &Self) -> bool {
        self.ptr_eq(other) || self.tree_hash() == other.tree_hash()
    }
}

impl ProtoArc {
    pub fn empty() -> Self {
        Self {
            root: Arc::new(ProtoNode::empty()),
        }
    }

    pub fn new(fields: BTreeMap<u32, FieldValue>, unknown: Vec<UnknownField>) -> Self {
        Self {
            root: Arc::new(ProtoNode::new(fields, unknown)),
        }
    }

    pub fn from_node(node: Arc<ProtoNode>) -> Self {
        Self { root: node }
    }

    /// Descriptor-guided protobuf wire decoding.
    ///
    /// Decodes `bytes` against `desc` into structured `ProtoNode`s, dropping implicit-presence
    /// defaults and empty lists/maps, merging repeated singular sub-messages, and rejecting
    /// unknown fields inside map entries. Two wire-reordered encodings of the same message
    /// decode to identical `ProtoNode`s and identical [`TreeHash`]es.
    pub fn from_wire(
        desc: &buffa_reflect::MessageDescriptor,
        bytes: &[u8],
    ) -> Result<Self, WireError> {
        from_wire(desc, bytes)
    }

    /// Verify `bytes` against `scheme` for `desc`, then decode into a [`ProtoArc`].
    pub fn from_wire_with_scheme(
        scheme: &dyn EncodingScheme,
        desc: &buffa_reflect::MessageDescriptor,
        bytes: &[u8],
    ) -> Result<Self, WireError> {
        from_wire_with_scheme(scheme, desc, bytes)
    }

    /// Encode this `ProtoArc` into protobuf wire bytes according to `scheme` and `desc`.
    pub fn to_wire_with_scheme(
        &self,
        scheme: &dyn EncodingScheme,
        desc: &buffa_reflect::MessageDescriptor,
    ) -> Result<Vec<u8>, WireError> {
        to_wire_with_scheme(scheme, desc, self)
    }

    pub fn root(&self) -> &Arc<ProtoNode> {
        &self.root
    }

    /// Structural [`TreeHash`] of the root node (never a raw wire-bytes hash).
    pub fn tree_hash(&self) -> TreeHash {
        self.root.tree_hash()
    }

    /// `O(1)` pointer equality check between two `ProtoArc` roots.
    pub fn ptr_eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.root, &other.root)
    }

    /// `O(depth)` lookup of a `FieldValue` by numbered `FieldPath`.
    pub fn get(&self, path: &FieldPath) -> Result<Option<&FieldValue>, ArcError> {
        if path.is_empty() {
            return Err(ArcError::EmptyPath);
        }
        get_in_node(&self.root, path.steps())
    }

    /// Copy-on-write fork: applies all edits in `diff` as a single batch, rebuilding and
    /// hashing each touched node **once** while sharing untouched siblings via `Arc`.
    pub fn fork(&self, diff: &FieldDiff) -> Result<Self, ArcError> {
        if diff.is_empty() {
            return Ok(self.clone());
        }
        let mut draft = NodeDraft::from_existing(Arc::clone(&self.root));
        for edit in diff.edits() {
            if edit.path.is_empty() {
                return Err(ArcError::EmptyPath);
            }
            draft.apply(edit.path.steps(), &edit.op)?;
        }
        Ok(Self {
            root: draft.finalize(),
        })
    }

    /// Returns a pruned `ProtoArc` retaining only paths in `mask`.
    /// Untouched child messages are collapsed to `NodeRef::Cold(TreeHash)` so the
    /// projected tree preserves the exact structural `TreeHash` of sub-message commitments.
    pub fn project(&self, mask: &FieldMask) -> Self {
        Self {
            root: project_node(&self.root, mask),
        }
    }

    /// Persist all reachable `Hot` nodes into `store` and return the structural root [`TreeHash`].
    pub fn dehydrate(&self, store: &(impl BlockStore + ?Sized)) -> Result<TreeHash, ArcError> {
        dehydrate_node(&self.root, store)
    }

    /// Load a root `ProtoNode` from `store` with default (untrusted) options, leaving child
    /// message references `Cold(TreeHash)`.
    pub fn from_cold(root: TreeHash, store: &(impl BlockStore + ?Sized)) -> Result<Self, ArcError> {
        Self::from_cold_with(root, store, &DecodeOptions::untrusted())
    }

    /// Load a root `ProtoNode` from `store` using explicit `DecodeOptions`.
    pub fn from_cold_with(
        root: TreeHash,
        store: &(impl BlockStore + ?Sized),
        opts: &DecodeOptions,
    ) -> Result<Self, ArcError> {
        let node = load_node_with(root, store, opts)?;
        Ok(Self {
            root: Arc::new(node),
        })
    }

    /// Hydrate only the `Cold(TreeHash)` nodes along `path` from `store` using default
    /// (untrusted) options, keeping untouched sibling sub-messages `Cold`.
    pub fn hydrate_path(
        &self,
        path: &FieldPath,
        store: &(impl BlockStore + ?Sized),
    ) -> Result<Self, ArcError> {
        self.hydrate_path_with(path, store, &DecodeOptions::untrusted())
    }

    /// Hydrate only the `Cold(TreeHash)` nodes along `path` from `store` using explicit
    /// `DecodeOptions` (e.g. `DecodeOptions::trusted()` for trusted local stores).
    pub fn hydrate_path_with(
        &self,
        path: &FieldPath,
        store: &(impl BlockStore + ?Sized),
        opts: &DecodeOptions,
    ) -> Result<Self, ArcError> {
        if path.is_empty() {
            return Err(ArcError::EmptyPath);
        }
        let root = hydrate_node_path(&self.root, path.steps(), store, opts)?;
        Ok(Self { root })
    }

    /// Construct a self-contained Merkle inclusion proof for the field value at `path`.
    pub fn prove(&self, path: &FieldPath) -> Result<FieldProof, ArcError> {
        prove_path(&self.root, path)
    }
}

fn get_in_node<'a>(
    node: &'a ProtoNode,
    steps: &[PathStep],
) -> Result<Option<&'a FieldValue>, ArcError> {
    let (head, tail) = steps.split_first().ok_or(ArcError::EmptyPath)?;
    let Some(val) = node.fields.get(&head.field_number) else {
        return Ok(None);
    };
    let selected = match &head.subscript {
        None => val,
        Some(Subscript::Index(idx)) => match val {
            FieldValue::Repeated(items) => match items.get(*idx) {
                Some(item) => item,
                None => return Ok(None),
            },
            _ => {
                return Err(ArcError::NotRepeated {
                    field_number: head.field_number,
                });
            }
        },
        Some(Subscript::Key(k)) => match val {
            FieldValue::Map(entries) => match entries.get(k) {
                Some(v) => v,
                None => return Ok(None),
            },
            _ => {
                return Err(ArcError::NotAMap {
                    field_number: head.field_number,
                });
            }
        },
    };

    if tail.is_empty() {
        return Ok(Some(selected));
    }

    match selected {
        FieldValue::Message(NodeRef::Hot(child)) => get_in_node(child, tail),
        FieldValue::Message(NodeRef::Cold(d)) => Err(ArcError::ColdNode(*d)),
        _ => Err(ArcError::NotAMessage {
            field_number: head.field_number,
        }),
    }
}

// ── Batched COW fork draft ──────────────────────────────────────────────────

struct NodeDraft {
    original: Option<Arc<ProtoNode>>,
    kind: NodeKind,
    fields: BTreeMap<u32, ValueDraft>,
    unknown: Vec<UnknownField>,
    dirty: bool,
}

enum ValueDraft {
    Ready(FieldValue),
    Message(Box<NodeDraft>),
    Repeated(Vec<ValueDraft>),
    Map(BTreeMap<MapKey, ValueDraft>),
}

impl ValueDraft {
    fn into_field_value(self) -> FieldValue {
        match self {
            Self::Ready(v) => v,
            Self::Message(draft) => FieldValue::Message(NodeRef::Hot(draft.finalize())),
            Self::Repeated(items) => FieldValue::repeated(
                items
                    .into_iter()
                    .map(ValueDraft::into_field_value)
                    .collect(),
            ),
            Self::Map(entries) => FieldValue::map(
                entries
                    .into_iter()
                    .map(|(k, v)| (k, v.into_field_value()))
                    .collect(),
            ),
        }
    }

    fn as_repeated_mut(&mut self, field_number: u32) -> Result<&mut Vec<ValueDraft>, ArcError> {
        if let Self::Ready(FieldValue::Repeated(items)) = self {
            let vec = items.iter().cloned().map(ValueDraft::Ready).collect();
            *self = Self::Repeated(vec);
        }
        match self {
            Self::Repeated(vec) => Ok(vec),
            _ => Err(ArcError::NotRepeated { field_number }),
        }
    }

    fn as_map_mut(
        &mut self,
        field_number: u32,
    ) -> Result<&mut BTreeMap<MapKey, ValueDraft>, ArcError> {
        if let Self::Ready(FieldValue::Map(entries)) = self {
            let map = entries
                .iter()
                .map(|(k, v)| (k.clone(), ValueDraft::Ready(v.clone())))
                .collect();
            *self = Self::Map(map);
        }
        match self {
            Self::Map(map) => Ok(map),
            _ => Err(ArcError::NotAMap { field_number }),
        }
    }

    fn as_message_mut(&mut self, field_number: u32) -> Result<&mut NodeDraft, ArcError> {
        match self {
            Self::Message(draft) => Ok(draft),
            Self::Ready(FieldValue::Message(NodeRef::Hot(c))) => {
                let draft = NodeDraft::from_existing(Arc::clone(c));
                *self = Self::Message(Box::new(draft));
                let Self::Message(d) = self else {
                    unreachable!()
                };
                Ok(d)
            }
            Self::Ready(FieldValue::Message(NodeRef::Cold(d))) => Err(ArcError::ColdNode(*d)),
            _ => Err(ArcError::NotAMessage { field_number }),
        }
    }
}

fn is_empty_collection(v: &FieldValue) -> bool {
    match v {
        FieldValue::Repeated(items) => items.is_empty(),
        FieldValue::Map(entries) => entries.is_empty(),
        _ => false,
    }
}

impl NodeDraft {
    fn from_existing(node: Arc<ProtoNode>) -> Self {
        let fields = node
            .fields
            .iter()
            .map(|(&k, v)| (k, ValueDraft::Ready(v.clone())))
            .collect();
        let kind = node.kind;
        let unknown = node.unknown.clone();
        Self {
            original: Some(node),
            kind,
            fields,
            unknown,
            dirty: false,
        }
    }

    fn empty_message() -> Self {
        Self {
            original: None,
            kind: NodeKind::Message,
            fields: BTreeMap::new(),
            unknown: Vec::new(),
            dirty: false,
        }
    }

    fn apply(&mut self, steps: &[PathStep], op: &EditOp) -> Result<(), ArcError> {
        let (head, tail) = steps.split_first().ok_or(ArcError::EmptyPath)?;

        if tail.is_empty() {
            match &head.subscript {
                None => match op {
                    EditOp::Set(v) => {
                        if is_empty_collection(v) {
                            if self.fields.remove(&head.field_number).is_some() {
                                self.dirty = true;
                            }
                        } else {
                            self.fields
                                .insert(head.field_number, ValueDraft::Ready(v.clone()));
                            self.dirty = true;
                        }
                    }
                    EditOp::Remove => {
                        if self.fields.remove(&head.field_number).is_some() {
                            self.dirty = true;
                        }
                    }
                },
                Some(Subscript::Index(idx)) => {
                    let Some(entry) = self.fields.get_mut(&head.field_number) else {
                        return Err(ArcError::NotRepeated {
                            field_number: head.field_number,
                        });
                    };
                    let vec = entry.as_repeated_mut(head.field_number)?;
                    if *idx >= vec.len() {
                        return Err(ArcError::IndexOutOfBounds {
                            index: *idx,
                            len: vec.len(),
                        });
                    }
                    match op {
                        EditOp::Set(v) => {
                            vec[*idx] = ValueDraft::Ready(v.clone());
                            self.dirty = true;
                        }
                        EditOp::Remove => {
                            vec.remove(*idx);
                            if vec.is_empty() {
                                self.fields.remove(&head.field_number);
                            }
                            self.dirty = true;
                        }
                    }
                }
                Some(Subscript::Key(k)) => {
                    if matches!(op, EditOp::Remove) {
                        let Some(entry) = self.fields.get_mut(&head.field_number) else {
                            return Ok(());
                        };
                        let map = entry.as_map_mut(head.field_number)?;
                        if map.remove(k).is_some() {
                            if map.is_empty() {
                                self.fields.remove(&head.field_number);
                            }
                            self.dirty = true;
                        }
                    } else if let EditOp::Set(v) = op {
                        let entry = self
                            .fields
                            .entry(head.field_number)
                            .or_insert_with(|| ValueDraft::Map(BTreeMap::new()));
                        let map = entry.as_map_mut(head.field_number)?;
                        map.insert(k.clone(), ValueDraft::Ready(v.clone()));
                        self.dirty = true;
                    }
                }
            }
            return Ok(());
        }

        // Descend through a nested message (possibly inside a repeated/map element).
        match &head.subscript {
            None => match self.fields.entry(head.field_number) {
                std::collections::btree_map::Entry::Vacant(vacant) => {
                    if matches!(op, EditOp::Remove) {
                        // Removing below an absent parent is a no-op; do not materialize the parent.
                        return Ok(());
                    }
                    let mut child = NodeDraft::empty_message();
                    child.apply(tail, op)?;
                    if child.dirty {
                        vacant.insert(ValueDraft::Message(Box::new(child)));
                        self.dirty = true;
                    }
                }
                std::collections::btree_map::Entry::Occupied(mut occupied) => {
                    let child = occupied.get_mut().as_message_mut(head.field_number)?;
                    child.apply(tail, op)?;
                    if child.dirty {
                        self.dirty = true;
                    }
                }
            },
            Some(Subscript::Index(idx)) => {
                let Some(entry) = self.fields.get_mut(&head.field_number) else {
                    return Err(ArcError::NotRepeated {
                        field_number: head.field_number,
                    });
                };
                let vec = entry.as_repeated_mut(head.field_number)?;
                let len = vec.len();
                let item = vec
                    .get_mut(*idx)
                    .ok_or(ArcError::IndexOutOfBounds { index: *idx, len })?;
                let child = item.as_message_mut(head.field_number)?;
                child.apply(tail, op)?;
                if child.dirty {
                    self.dirty = true;
                }
            }
            Some(Subscript::Key(k)) => {
                let Some(entry) = self.fields.get_mut(&head.field_number) else {
                    if matches!(op, EditOp::Remove) {
                        return Ok(());
                    }
                    return Err(ArcError::NotAMap {
                        field_number: head.field_number,
                    });
                };
                let map = entry.as_map_mut(head.field_number)?;
                let Some(item) = map.get_mut(k) else {
                    if matches!(op, EditOp::Remove) {
                        return Ok(());
                    }
                    return Err(ArcError::MissingMapKey { key: k.clone() });
                };
                let child = item.as_message_mut(head.field_number)?;
                child.apply(tail, op)?;
                if child.dirty {
                    self.dirty = true;
                }
            }
        }
        Ok(())
    }

    fn finalize(self) -> Arc<ProtoNode> {
        if !self.dirty
            && let Some(orig) = self.original
        {
            return orig;
        }
        let fields: BTreeMap<u32, FieldValue> = self
            .fields
            .into_iter()
            .map(|(k, v)| (k, v.into_field_value()))
            .collect();
        let node = match self.original {
            Some(orig) => ProtoNode::new_reusing_cache(self.kind, fields, self.unknown, &orig),
            None => ProtoNode::new_with_kind(self.kind, fields, self.unknown),
        };
        Arc::new(node)
    }
}

fn project_node(node: &Arc<ProtoNode>, mask: &FieldMask) -> Arc<ProtoNode> {
    let mut fields = BTreeMap::new();
    for (&field_number, value) in &node.fields {
        match mask.descend_field(field_number) {
            MaskDescent::All => {
                fields.insert(field_number, value.clone());
            }
            MaskDescent::Sub(sub_mask) => match value {
                FieldValue::Message(NodeRef::Hot(child)) => {
                    let projected = project_node(child, &sub_mask);
                    fields.insert(field_number, FieldValue::Message(NodeRef::Hot(projected)));
                }
                other => {
                    fields.insert(field_number, other.clone());
                }
            },
            MaskDescent::None => {
                if let FieldValue::Message(nref) = value {
                    fields.insert(field_number, FieldValue::Message(nref.dehydrate()));
                }
            }
        }
    }
    Arc::new(ProtoNode::new_reusing_cache(
        node.kind,
        fields,
        node.unknown.clone(),
        node,
    ))
}

fn hydrate_node_path(
    node: &Arc<ProtoNode>,
    steps: &[PathStep],
    store: &(impl BlockStore + ?Sized),
    opts: &DecodeOptions,
) -> Result<Arc<ProtoNode>, ArcError> {
    let (head, tail) = steps.split_first().ok_or(ArcError::EmptyPath)?;
    let Some(val) = node.fields.get(&head.field_number) else {
        return Ok(Arc::clone(node));
    };

    let mut fields = node.fields.clone();
    match &head.subscript {
        None => {
            let hydrated = hydrate_value(val, head.field_number, tail, store, opts)?;
            fields.insert(head.field_number, hydrated);
        }
        Some(Subscript::Index(idx)) => {
            let FieldValue::Repeated(items) = val else {
                return Err(ArcError::NotRepeated {
                    field_number: head.field_number,
                });
            };
            let Some(item) = items.get(*idx) else {
                return Ok(Arc::clone(node));
            };
            let hydrated_item = hydrate_value(item, head.field_number, tail, store, opts)?;
            let mut vec = items.to_vec();
            vec[*idx] = hydrated_item;
            fields.insert(head.field_number, FieldValue::repeated(vec));
        }
        Some(Subscript::Key(k)) => {
            let FieldValue::Map(entries) = val else {
                return Err(ArcError::NotAMap {
                    field_number: head.field_number,
                });
            };
            let Some(item) = entries.get(k) else {
                return Ok(Arc::clone(node));
            };
            let hydrated_item = hydrate_value(item, head.field_number, tail, store, opts)?;
            let mut map = entries.as_ref().clone();
            map.insert(k.clone(), hydrated_item);
            fields.insert(head.field_number, FieldValue::map(map));
        }
    }

    // Hydrating Cold(h) -> Hot(node with hash h) preserves the parent's exact TreeHash.
    Ok(Arc::new(ProtoNode::from_parts_unchecked(
        node.kind,
        node.tree_hash,
        fields,
        node.unknown.clone(),
        node.leaf_digests.clone(),
    )))
}

fn hydrate_value(
    val: &FieldValue,
    field_number: u32,
    tail: &[PathStep],
    store: &(impl BlockStore + ?Sized),
    opts: &DecodeOptions,
) -> Result<FieldValue, ArcError> {
    match val {
        FieldValue::Message(NodeRef::Cold(d)) => {
            let loaded = Arc::new(load_node_with(*d, store, opts)?);
            let child = if tail.is_empty() {
                loaded
            } else {
                hydrate_node_path(&loaded, tail, store, opts)?
            };
            Ok(FieldValue::Message(NodeRef::Hot(child)))
        }
        FieldValue::Message(NodeRef::Hot(child)) => {
            let updated = if tail.is_empty() {
                Arc::clone(child)
            } else {
                hydrate_node_path(child, tail, store, opts)?
            };
            Ok(FieldValue::Message(NodeRef::Hot(updated)))
        }
        other => {
            if tail.is_empty() {
                Ok(other.clone())
            } else {
                Err(ArcError::NotAMessage { field_number })
            }
        }
    }
}
