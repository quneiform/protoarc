use std::collections::BTreeMap;
use std::sync::Arc;

use thiserror::Error;

use crate::diff::{EditOp, FieldDiff};
use crate::digest::{TreeHash, hash_node};
use crate::path::{FieldMask, FieldPath, MaskDescent, PathStep, Subscript};
use crate::proof::{FieldProof, prove_path};
use crate::scheme::EncodingScheme;
use crate::store::{BlockStore, DecodeOptions, dehydrate_node, load_node_with};
use crate::value::{FieldValue, MapKey, UnknownField};
use crate::wire::{WireError, from_wire, from_wire_with_scheme};

/// Errors returned by `ProtoArc` operations (`get`, `fork`, `hydrate_path`, `from_cold`, `prove`).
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
}

/// Reference to a child `ProtoNode`: either in-memory (`Hot`) or content-addressed (`Cold`).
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

/// Immutable, canonically hashed protobuf message node.
///
/// Field presence is explicit (aligned with Protobuf Edition 2023 / `proto3 optional`):
/// default scalar or empty values (`0`, `false`, `""`, `b""`) stored in `fields` are
/// preserved and hashed distinctly from absent fields.
#[derive(Debug, Clone)]
pub struct ProtoNode {
    tree_hash: TreeHash,
    fields: BTreeMap<u32, FieldValue>,
    unknown: Vec<UnknownField>,
}

impl ProtoNode {
    pub fn empty() -> Self {
        Self::new(BTreeMap::new(), Vec::new())
    }

    /// Construct a `ProtoNode`, preserving all explicitly present fields (including
    /// default values such as `0`, `false`, `""`, `b""`) and computing its structural
    /// [`TreeHash`].
    pub fn new(fields: BTreeMap<u32, FieldValue>, unknown: Vec<UnknownField>) -> Self {
        let tree_hash = hash_node(&fields, &unknown);
        Self {
            tree_hash,
            fields,
            unknown,
        }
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

    /// Descriptor-guided protobuf wire decoding via `buffa-reflect`.
    ///
    /// Decodes `bytes` against `desc` into structured `ProtoNode`s so two wire-reordered
    /// encodings of the same message produce identical `ProtoNode`s and identical
    /// [`TreeHash`]es.
    pub fn from_wire(
        desc: &buffa_reflect::MessageDescriptor,
        bytes: &[u8],
    ) -> Result<Self, WireError> {
        from_wire(desc, bytes)
    }

    /// Verify `bytes` against `scheme` for `desc`, then decode into a [`ProtoArc`] via
    /// [`Self::from_wire`].
    pub fn from_wire_with_scheme(
        scheme: &dyn EncodingScheme,
        desc: &buffa_reflect::MessageDescriptor,
        bytes: &[u8],
    ) -> Result<Self, WireError> {
        from_wire_with_scheme(scheme, desc, bytes)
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

    /// Copy-on-write fork: applies all edits in `diff`, cloning only the `O(depth)` spine
    /// along edited paths while sharing untouched siblings via `Arc`.
    pub fn fork(&self, diff: &FieldDiff) -> Result<Self, ArcError> {
        if diff.is_empty() {
            return Ok(self.clone());
        }
        let mut current = Arc::clone(&self.root);
        for edit in diff.edits() {
            if edit.path.is_empty() {
                return Err(ArcError::EmptyPath);
            }
            current = apply_steps(&current, edit.path.steps(), &edit.op)?;
        }
        Ok(Self { root: current })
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
    pub fn dehydrate(&self, store: &impl BlockStore) -> TreeHash {
        dehydrate_node(&self.root, store)
    }

    /// Load a root `ProtoNode` from `store` with default (untrusted) options, leaving child
    /// message references `Cold(TreeHash)`.
    pub fn from_cold(root: TreeHash, store: &impl BlockStore) -> Result<Self, ArcError> {
        Self::from_cold_with(root, store, &DecodeOptions::untrusted())
    }

    /// Load a root `ProtoNode` from `store` using explicit `DecodeOptions`.
    pub fn from_cold_with(
        root: TreeHash,
        store: &impl BlockStore,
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
        store: &impl BlockStore,
    ) -> Result<Self, ArcError> {
        self.hydrate_path_with(path, store, &DecodeOptions::untrusted())
    }

    /// Hydrate only the `Cold(TreeHash)` nodes along `path` from `store` using explicit
    /// `DecodeOptions` (e.g. `DecodeOptions::trusted()` for trusted local stores).
    pub fn hydrate_path_with(
        &self,
        path: &FieldPath,
        store: &impl BlockStore,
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

fn apply_steps(
    node: &Arc<ProtoNode>,
    steps: &[PathStep],
    op: &EditOp,
) -> Result<Arc<ProtoNode>, ArcError> {
    let (head, tail) = steps.split_first().ok_or(ArcError::EmptyPath)?;
    let mut fields = node.fields.clone();

    if tail.is_empty() {
        match &head.subscript {
            None => match op {
                EditOp::Set(v) => {
                    fields.insert(head.field_number, v.clone());
                }
                EditOp::Remove => {
                    fields.remove(&head.field_number);
                }
            },
            Some(Subscript::Index(idx)) => {
                let Some(FieldValue::Repeated(items)) = fields.get(&head.field_number) else {
                    return Err(ArcError::NotRepeated {
                        field_number: head.field_number,
                    });
                };
                let mut vec = items.to_vec();
                if *idx >= vec.len() {
                    return Err(ArcError::IndexOutOfBounds {
                        index: *idx,
                        len: vec.len(),
                    });
                }
                match op {
                    EditOp::Set(v) => vec[*idx] = v.clone(),
                    EditOp::Remove => {
                        vec.remove(*idx);
                    }
                }
                if vec.is_empty() {
                    fields.remove(&head.field_number);
                } else {
                    fields.insert(head.field_number, FieldValue::repeated(vec));
                }
            }
            Some(Subscript::Key(k)) => {
                let mut map = match fields.get(&head.field_number) {
                    Some(FieldValue::Map(m)) => m.clone(),
                    None => BTreeMap::new(),
                    Some(_) => {
                        return Err(ArcError::NotAMap {
                            field_number: head.field_number,
                        });
                    }
                };
                match op {
                    EditOp::Set(v) => {
                        map.insert(k.clone(), v.clone());
                    }
                    EditOp::Remove => {
                        map.remove(k);
                    }
                }
                if map.is_empty() {
                    fields.remove(&head.field_number);
                } else {
                    fields.insert(head.field_number, FieldValue::Map(map));
                }
            }
        }
    } else {
        // Descend through a nested message (possibly inside a repeated/map element).
        match &head.subscript {
            None => {
                let child = match fields.get(&head.field_number) {
                    Some(FieldValue::Message(NodeRef::Hot(c))) => Arc::clone(c),
                    Some(FieldValue::Message(NodeRef::Cold(d))) => {
                        return Err(ArcError::ColdNode(*d));
                    }
                    None => Arc::new(ProtoNode::empty()),
                    Some(_) => {
                        return Err(ArcError::NotAMessage {
                            field_number: head.field_number,
                        });
                    }
                };
                let updated = apply_steps(&child, tail, op)?;
                fields.insert(head.field_number, FieldValue::Message(NodeRef::Hot(updated)));
            }
            Some(Subscript::Index(idx)) => {
                let Some(FieldValue::Repeated(items)) = fields.get(&head.field_number) else {
                    return Err(ArcError::NotRepeated {
                        field_number: head.field_number,
                    });
                };
                let mut vec = items.to_vec();
                let item = vec.get(*idx).ok_or(ArcError::IndexOutOfBounds {
                    index: *idx,
                    len: vec.len(),
                })?;
                let child = match item {
                    FieldValue::Message(NodeRef::Hot(c)) => Arc::clone(c),
                    FieldValue::Message(NodeRef::Cold(d)) => return Err(ArcError::ColdNode(*d)),
                    _ => {
                        return Err(ArcError::NotAMessage {
                            field_number: head.field_number,
                        });
                    }
                };
                let updated = apply_steps(&child, tail, op)?;
                vec[*idx] = FieldValue::Message(NodeRef::Hot(updated));
                fields.insert(head.field_number, FieldValue::repeated(vec));
            }
            Some(Subscript::Key(k)) => {
                let Some(FieldValue::Map(m)) = fields.get(&head.field_number) else {
                    return Err(ArcError::NotAMap {
                        field_number: head.field_number,
                    });
                };
                let mut map = m.clone();
                let item = map
                    .get(k)
                    .ok_or_else(|| ArcError::MissingMapKey { key: k.clone() })?;
                let child = match item {
                    FieldValue::Message(NodeRef::Hot(c)) => Arc::clone(c),
                    FieldValue::Message(NodeRef::Cold(d)) => return Err(ArcError::ColdNode(*d)),
                    _ => {
                        return Err(ArcError::NotAMessage {
                            field_number: head.field_number,
                        });
                    }
                };
                let updated = apply_steps(&child, tail, op)?;
                map.insert(k.clone(), FieldValue::Message(NodeRef::Hot(updated)));
                fields.insert(head.field_number, FieldValue::Map(map));
            }
        }
    }

    Ok(Arc::new(ProtoNode::new(fields, node.unknown.clone())))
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
                // Collapse untouched sub-messages into Cold(TreeHash) commitments so
                // parent hash invariants stay inspectable; keep non-message fields omitted
                // only when pruning strictly, or retain Cold(TreeHash) for messages.
                if let FieldValue::Message(nref) = value {
                    fields.insert(field_number, FieldValue::Message(nref.dehydrate()));
                }
            }
        }
    }
    Arc::new(ProtoNode::new(fields, node.unknown.clone()))
}

fn hydrate_node_path(
    node: &Arc<ProtoNode>,
    steps: &[PathStep],
    store: &impl BlockStore,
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
            let mut map = entries.clone();
            map.insert(k.clone(), hydrated_item);
            fields.insert(head.field_number, FieldValue::Map(map));
        }
    }

    Ok(Arc::new(ProtoNode::new(fields, node.unknown.clone())))
}

fn hydrate_value(
    val: &FieldValue,
    field_number: u32,
    tail: &[PathStep],
    store: &impl BlockStore,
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
