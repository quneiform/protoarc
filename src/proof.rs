use std::collections::BTreeMap;

use crate::digest::{
    NodeKind, TreeHash, hash_bytes_leaf, hash_collection_root, hash_proof_node, hash_string_leaf,
};
use crate::node::{ArcError, NodeRef, ProtoNode};
use crate::path::{FieldPath, PathStep, Subscript};
use crate::value::{FieldValue, MapKey, Scalar, UnknownField};

/// Compact sibling representation inside a [`FieldProof`].
///
/// `Bytes`, `String`, and `Message` siblings carry only their 32-byte domain-separated
/// [`TreeHash`] rather than full raw bytes or subtrees.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq)]
pub enum ProofValue {
    Scalar(Scalar),
    BytesDigest(TreeHash),
    StringDigest(TreeHash),
    MessageDigest(TreeHash),
    Repeated(Vec<ProofValue>),
    Map(BTreeMap<MapKey, ProofValue>),
}

impl ProofValue {
    /// Convert any [`FieldValue`] into its compact [`ProofValue`] form.
    pub fn from_field_value(value: &FieldValue) -> Self {
        match value {
            FieldValue::Scalar(s) => Self::Scalar(*s),
            FieldValue::Bytes(b) => Self::BytesDigest(hash_bytes_leaf(b)),
            FieldValue::String(s) => Self::StringDigest(hash_string_leaf(s)),
            FieldValue::Message(nref) => Self::MessageDigest(nref.tree_hash()),
            FieldValue::Repeated(items) => {
                Self::Repeated(items.iter().map(Self::from_field_value).collect())
            }
            FieldValue::Map(entries) => Self::Map(
                entries
                    .iter()
                    .map(|(k, v)| (k.clone(), Self::from_field_value(v)))
                    .collect(),
            ),
        }
    }
}

impl From<&FieldValue> for ProofValue {
    fn from(value: &FieldValue) -> Self {
        Self::from_field_value(value)
    }
}

impl From<FieldValue> for ProofValue {
    fn from(value: FieldValue) -> Self {
        Self::from_field_value(&value)
    }
}

/// Sibling elements within a `Repeated` or `Map` field at a single proof step.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq)]
pub enum CollectionSiblings {
    None,
    Repeated {
        prefix: Vec<ProofValue>,
        suffix: Vec<ProofValue>,
    },
    Map {
        entries: BTreeMap<MapKey, ProofValue>,
    },
}

/// One level of a Merkle field-inclusion proof, corresponding to one `ProtoNode`
/// along the proven `FieldPath`.
#[derive(Debug, Clone, PartialEq)]
pub struct ProofStep {
    /// Structural kind (`Message` or `Bucket`) of this `ProtoNode`.
    pub kind: NodeKind,
    pub step: PathStep,
    /// All sibling fields in this `ProtoNode`, with `Message`, `Bytes`, and `String`
    /// siblings collapsed to their 32-byte [`TreeHash`]es.
    pub sibling_fields: BTreeMap<u32, ProofValue>,
    /// Sibling collection elements when `step.subscript` selects into a `Repeated` or `Map` field.
    pub collection_siblings: CollectionSiblings,
    /// Preserved unknown fields of this `ProtoNode`.
    pub unknown: Vec<UnknownField>,
}

/// Self-contained Merkle inclusion proof for a single field value at `path` under a root [`TreeHash`].
#[derive(Debug, Clone, PartialEq)]
pub struct FieldProof {
    pub path: FieldPath,
    /// Proven value at `path` (with any child messages collapsed to `Cold(TreeHash)`).
    pub value: FieldValue,
    /// Proof steps ordered from the root `ProtoNode` down to the parent of `value`.
    pub steps: Vec<ProofStep>,
}

/// Self-contained Merkle inclusion proof for a field inside a [`crate::MerkleCollection`].
#[derive(Debug, Clone, PartialEq)]
pub struct CollectionProof {
    /// Number of leaves in the collection.
    pub len: usize,
    /// Structural root [`TreeHash`] of the inner 4-ary bucket tree.
    pub root_hash: TreeHash,
    /// Inclusion proof from the inner root down to the proven leaf field.
    pub proof: FieldProof,
}

/// Construct a self-contained `FieldProof` for `path` starting from `root`.
pub(crate) fn prove_path(root: &ProtoNode, path: &FieldPath) -> Result<FieldProof, ArcError> {
    if path.is_empty() {
        return Err(ArcError::EmptyPath);
    }

    let mut steps = Vec::with_capacity(path.steps().len());
    let mut current_node = root;
    let mut remaining = path.steps();

    loop {
        let (head, tail) = remaining.split_first().ok_or(ArcError::EmptyPath)?;
        let val = current_node
            .fields()
            .get(&head.field_number)
            .ok_or(ArcError::FieldNotFound {
                field_number: head.field_number,
            })?;

        let mut sibling_fields = BTreeMap::new();
        for (&k, v) in current_node.fields() {
            if k != head.field_number {
                let pv = match v {
                    FieldValue::Bytes(b) => ProofValue::BytesDigest(
                        current_node
                            .cached_leaf_digest(k)
                            .unwrap_or_else(|| hash_bytes_leaf(b)),
                    ),
                    FieldValue::String(s) => ProofValue::StringDigest(
                        current_node
                            .cached_leaf_digest(k)
                            .unwrap_or_else(|| hash_string_leaf(s)),
                    ),
                    other => ProofValue::from_field_value(other),
                };
                sibling_fields.insert(k, pv);
            }
        }

        let (selected, collection_siblings) = match &head.subscript {
            None => (val, CollectionSiblings::None),
            Some(Subscript::Index(idx)) => match val {
                FieldValue::Repeated(items) => {
                    let Some(item) = items.get(*idx) else {
                        return Err(ArcError::IndexOutOfBounds {
                            index: *idx,
                            len: items.len(),
                        });
                    };
                    let prefix = items[..*idx]
                        .iter()
                        .map(ProofValue::from_field_value)
                        .collect();
                    let suffix = items[*idx + 1..]
                        .iter()
                        .map(ProofValue::from_field_value)
                        .collect();
                    (item, CollectionSiblings::Repeated { prefix, suffix })
                }
                _ => {
                    return Err(ArcError::NotRepeated {
                        field_number: head.field_number,
                    });
                }
            },
            Some(Subscript::Key(k)) => match val {
                FieldValue::Map(entries) => {
                    let Some(item) = entries.get(k) else {
                        return Err(ArcError::MissingMapKey { key: k.clone() });
                    };
                    let sib_entries = entries
                        .iter()
                        .filter(|(ek, _)| *ek != k)
                        .map(|(ek, ev)| (ek.clone(), ProofValue::from_field_value(ev)))
                        .collect();
                    (
                        item,
                        CollectionSiblings::Map {
                            entries: sib_entries,
                        },
                    )
                }
                _ => {
                    return Err(ArcError::NotAMap {
                        field_number: head.field_number,
                    });
                }
            },
        };

        steps.push(ProofStep {
            kind: current_node.kind(),
            step: head.clone(),
            sibling_fields,
            collection_siblings,
            unknown: current_node.unknown().to_vec(),
        });

        if tail.is_empty() {
            return Ok(FieldProof {
                path: path.clone(),
                value: dehydrate_proven_value(selected),
                steps,
            });
        }

        match selected {
            FieldValue::Message(NodeRef::Hot(child)) => {
                current_node = child;
                remaining = tail;
            }
            FieldValue::Message(NodeRef::Cold(d)) => return Err(ArcError::ColdNode(*d)),
            _ => {
                return Err(ArcError::NotAMessage {
                    field_number: head.field_number,
                });
            }
        }
    }
}

/// Verify a `FieldProof` against an expected structural root [`TreeHash`] using the exact
/// domain-separated SHA-256 rules in `digest`.
pub fn verify_proof(root: TreeHash, proof: &FieldProof) -> bool {
    if proof.steps.is_empty() || proof.path.steps().len() != proof.steps.len() {
        return false;
    }

    for (path_step, proof_step) in proof.path.steps().iter().zip(proof.steps.iter()) {
        if path_step != &proof_step.step {
            return false;
        }
    }

    let mut current = ProofValue::from_field_value(&proof.value);

    for pstep in proof.steps.iter().rev() {
        if pstep.sibling_fields.contains_key(&pstep.step.field_number) {
            return false;
        }

        let reconstructed = match (&pstep.step.subscript, &pstep.collection_siblings) {
            (None, CollectionSiblings::None) => current,
            (Some(Subscript::Index(idx)), CollectionSiblings::Repeated { prefix, suffix }) => {
                if prefix.len() != *idx {
                    return false;
                }
                let mut vec = Vec::with_capacity(prefix.len() + 1 + suffix.len());
                vec.extend(prefix.iter().cloned());
                vec.push(current);
                vec.extend(suffix.iter().cloned());
                ProofValue::Repeated(vec)
            }
            (Some(Subscript::Key(k)), CollectionSiblings::Map { entries }) => {
                if entries.contains_key(k) {
                    return false;
                }
                let mut map = entries.clone();
                map.insert(k.clone(), current);
                ProofValue::Map(map)
            }
            _ => return false,
        };

        let mut fields = pstep.sibling_fields.clone();
        fields.insert(pstep.step.field_number, reconstructed);
        let node_hash = hash_proof_node(pstep.kind, &fields, &pstep.unknown);
        current = ProofValue::MessageDigest(node_hash);
    }

    matches!(current, ProofValue::MessageDigest(h) if h == root)
}

/// Verify a [`CollectionProof`] against an expected [`crate::MerkleCollection::tree_hash`].
pub fn verify_collection_proof(collection_root: TreeHash, proof: &CollectionProof) -> bool {
    if proof.len == 0 {
        return false;
    }
    if hash_collection_root(proof.len, Some(proof.root_hash)) != collection_root {
        return false;
    }
    verify_proof(proof.root_hash, &proof.proof)
}

/// Dehydrate any `Hot` message references inside the proven value so a `FieldProof` is
/// self-contained.
fn dehydrate_proven_value(value: &FieldValue) -> FieldValue {
    match value {
        FieldValue::Scalar(s) => FieldValue::Scalar(*s),
        FieldValue::Bytes(b) => FieldValue::Bytes(b.clone()),
        FieldValue::String(s) => FieldValue::String(std::sync::Arc::clone(s)),
        FieldValue::Message(nref) => FieldValue::Message(nref.dehydrate()),
        FieldValue::Repeated(items) => {
            FieldValue::repeated(items.iter().map(dehydrate_proven_value).collect())
        }
        FieldValue::Map(entries) => FieldValue::map(
            entries
                .iter()
                .map(|(k, v)| (k.clone(), dehydrate_proven_value(v)))
                .collect(),
        ),
    }
}
