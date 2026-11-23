use std::collections::BTreeMap;
use std::sync::Arc;

use crate::digest::{Digest, hash_node};
use crate::node::{ArcError, NodeRef, ProtoNode};
use crate::path::{FieldPath, PathStep, Subscript};
use crate::value::{FieldValue, MapKey, UnknownField};

/// Sibling elements within a `Repeated` or `Map` field at a single proof step.
#[derive(Debug, Clone, PartialEq)]
pub enum CollectionSiblings {
    None,
    Repeated {
        prefix: Vec<FieldValue>,
        suffix: Vec<FieldValue>,
    },
    Map {
        entries: BTreeMap<MapKey, FieldValue>,
    },
}

/// One level of a Merkle field-inclusion proof, corresponding to one `ProtoNode`
/// along the proven `FieldPath`.
#[derive(Debug, Clone, PartialEq)]
pub struct ProofStep {
    pub step: PathStep,
    /// All sibling fields in this `ProtoNode`, with child messages collapsed to `Cold(Digest)`.
    pub sibling_fields: BTreeMap<u32, FieldValue>,
    /// Sibling collection elements when `step.subscript` selects into a `Repeated` or `Map` field.
    pub collection_siblings: CollectionSiblings,
    /// Preserved unknown fields of this `ProtoNode`.
    pub unknown: Vec<UnknownField>,
}

/// Self-contained Merkle inclusion proof for a single field value at `path` under a root `Digest`.
#[derive(Debug, Clone, PartialEq)]
pub struct FieldProof {
    pub path: FieldPath,
    /// Proven value at `path` (with any child messages collapsed to `Cold(Digest)`).
    pub value: FieldValue,
    /// Proof steps ordered from the root `ProtoNode` down to the parent of `value`.
    pub steps: Vec<ProofStep>,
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
                sibling_fields.insert(k, dehydrate_value(v));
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
                    let prefix = items[..*idx].iter().map(dehydrate_value).collect();
                    let suffix = items[*idx + 1..].iter().map(dehydrate_value).collect();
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
                        .map(|(ek, ev)| (ek.clone(), dehydrate_value(ev)))
                        .collect();
                    (item, CollectionSiblings::Map { entries: sib_entries })
                }
                _ => {
                    return Err(ArcError::NotAMap {
                        field_number: head.field_number,
                    });
                }
            },
        };

        steps.push(ProofStep {
            step: head.clone(),
            sibling_fields,
            collection_siblings,
            unknown: current_node.unknown().to_vec(),
        });

        if tail.is_empty() {
            return Ok(FieldProof {
                path: path.clone(),
                value: dehydrate_value(selected),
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

/// Verify a `FieldProof` against an expected canonical root `Digest` using the exact
/// domain-separated SHA-256 rules in `digest::hash_node`.
pub fn verify_proof(root: Digest, proof: &FieldProof) -> bool {
    if proof.steps.is_empty() || proof.path.steps().len() != proof.steps.len() {
        return false;
    }

    for (path_step, proof_step) in proof.path.steps().iter().zip(proof.steps.iter()) {
        if path_step != &proof_step.step {
            return false;
        }
    }

    let mut current = proof.value.clone();

    for pstep in proof.steps.iter().rev() {
        if pstep.sibling_fields.contains_key(&pstep.step.field_number) {
            return false;
        }
        if pstep.sibling_fields.values().any(FieldValue::is_proto3_default) {
            return false;
        }

        let reconstructed = match (&pstep.step.subscript, &pstep.collection_siblings) {
            (None, CollectionSiblings::None) => {
                if current.is_proto3_default() {
                    return false;
                }
                current
            }
            (Some(Subscript::Index(idx)), CollectionSiblings::Repeated { prefix, suffix }) => {
                if prefix.len() != *idx {
                    return false;
                }
                let mut vec = Vec::with_capacity(prefix.len() + 1 + suffix.len());
                vec.extend(prefix.iter().cloned());
                vec.push(current);
                vec.extend(suffix.iter().cloned());
                FieldValue::repeated(vec)
            }
            (Some(Subscript::Key(k)), CollectionSiblings::Map { entries }) => {
                if entries.contains_key(k) {
                    return false;
                }
                let mut map = entries.clone();
                map.insert(k.clone(), current);
                FieldValue::Map(map)
            }
            _ => return false,
        };

        let mut fields = pstep.sibling_fields.clone();
        fields.insert(pstep.step.field_number, reconstructed);
        let node_digest = hash_node(&fields, &pstep.unknown);
        current = FieldValue::Message(NodeRef::Cold(node_digest));
    }

    matches!(current, FieldValue::Message(NodeRef::Cold(d)) if d == root)
}

/// Dehydrate any `Hot` message references (and copy any mmap-backed `FrozenBytes`)
/// so a `FieldProof` is minimal and self-contained.
fn dehydrate_value(value: &FieldValue) -> FieldValue {
    match value {
        FieldValue::Scalar(s) => FieldValue::Scalar(*s),
        FieldValue::Bytes(b) => FieldValue::Bytes(Arc::clone(b)),
        #[cfg(feature = "mmap")]
        FieldValue::FrozenBytes(leaf) => FieldValue::Bytes(Arc::from(leaf.as_bytes())),
        FieldValue::String(s) => FieldValue::String(Arc::clone(s)),
        FieldValue::Message(nref) => FieldValue::Message(nref.dehydrate()),
        FieldValue::Repeated(items) => {
            FieldValue::repeated(items.iter().map(dehydrate_value).collect())
        }
        FieldValue::Map(entries) => FieldValue::Map(
            entries
                .iter()
                .map(|(k, v)| (k.clone(), dehydrate_value(v)))
                .collect(),
        ),
    }
}
