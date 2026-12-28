// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::collections::BTreeMap;
use std::sync::Arc;

pub use protoarc_rule::{
    ByteRange, ByteRangeProof, ChunkLevelSiblings, CollectionLevel, CollectionPath,
    CollectionProof, CollectionSiblings, FieldByteRangeProof, FieldByteRangeUpdateWitness,
    FieldProof, KeyedMapAbsenceProof, KeyedMapInclusionProof, KeyedMapPath, KeyedMapSiblingProof,
    KeyedMapStep, KeyedMapUpdateWitness, MapFieldAbsenceProof, ProofStep, ProofValue,
    UpdateWitness, WitnessElementEdit, WitnessFieldEdit, WitnessMapEdit, WitnessNode, WitnessOp,
};
use protoarc_rule::{
    COLLECTION_THRESHOLD, ChunkTreeConfig, EntryDigests, FieldKindTag, HasherAlg, MapKey,
    RedactionMode, Subscript, TreeHash, collection_levels_dyn, encode_list_chunk_dyn,
    hash_bytes_chunk_tree_dyn, hash_string_chunk_tree_dyn, plain_hash_chunk_digests,
    plain_hash_entry_digests,
};

use crate::byte_range::prove_bytes_range;

use crate::diff::EditOp;
use crate::digest::provisional_chunk_config;
use crate::node::{ArcError, NodeRef, ProtoNode, ProtoRepeatedView, stub_digest, whole_chunk_stub};
use crate::path::{FieldPath, PathStep};
use crate::value::{FieldValue, StubKind};

/// Verify a [`FieldProof`] of a tree of redaction `mode` under [`provisional_chunk_config`];
/// the root's algorithm (SHA-256, BLAKE3, or Keccak-256) picks the hasher.
pub fn verify_proof(root: TreeHash, proof: &FieldProof<TreeHash>, mode: RedactionMode) -> bool {
    protoarc_rule::verify_proof(root, proof, &provisional_chunk_config(), mode)
}

/// Verify a standalone [`ByteRangeProof`] under [`provisional_chunk_config`].
pub fn verify_byte_range_proof(value_digest: TreeHash, proof: &ByteRangeProof<TreeHash>) -> bool {
    protoarc_rule::verify_byte_range_proof(value_digest, proof, &provisional_chunk_config())
}

/// Verify a composed [`FieldByteRangeProof`] under [`provisional_chunk_config`].
pub fn verify_field_byte_range_proof(
    root: TreeHash,
    proof: &FieldByteRangeProof<TreeHash>,
    mode: RedactionMode,
) -> bool {
    protoarc_rule::verify_field_byte_range_proof(root, proof, &provisional_chunk_config(), mode)
}

/// Verify a [`FieldByteRangeUpdateWitness`] against `old_root` under [`provisional_chunk_config`]
/// and return the authenticated post-overwrite root [`TreeHash`].
pub fn verify_and_update_field_byte_range(
    old_root: TreeHash,
    witness: &FieldByteRangeUpdateWitness<TreeHash>,
    mode: RedactionMode,
) -> Result<TreeHash, protoarc_rule::RuleError> {
    protoarc_rule::verify_and_update_field_byte_range(
        old_root,
        witness,
        &provisional_chunk_config(),
        mode,
    )
}

/// A stub [`ProofValue`] for a value of `kind` with value digest `digest`; a message is its
/// digest.
fn stub_proof_value(kind: FieldKindTag, digest: TreeHash) -> ProofValue<TreeHash> {
    if kind == FieldKindTag::Message {
        ProofValue::MessageDigest(digest)
    } else {
        ProofValue::Stub { kind, digest }
    }
}

/// The [`ProofValue`] of a [`FieldValue::Stub`] list element or field (not a chunk stub).
fn stub_value(
    stub: &crate::value::Stub,
    alg: &dyn HasherAlg,
) -> Result<ProofValue<TreeHash>, ArcError> {
    let StubKind::Value(kind) = stub.kind() else {
        return Err(ArcError::Rule(protoarc_rule::RuleError::InvalidChunkStub));
    };
    Ok(stub_proof_value(kind, stub_digest(stub, alg)?))
}

/// The mode `PLAIN_HASH` digests of every field entry of `node` under `alg`, read from its
/// stored body.
pub(crate) fn node_entry_digests(
    node: &ProtoNode,
    alg: &dyn HasherAlg,
) -> Result<BTreeMap<u32, EntryDigests>, ArcError> {
    let block = node.encode_block_with(alg)?;
    Ok(plain_hash_entry_digests(alg, &block[4..])?
        .into_iter()
        .map(|e| (e.field_number, e))
        .collect())
}

/// Verify a SHA-256 [`CollectionProof`] under [`provisional_chunk_config`].
pub fn verify_collection_proof(
    collection_root: TreeHash,
    proof: &CollectionProof<TreeHash>,
) -> bool {
    protoarc_rule::verify_collection_proof(collection_root, proof, &provisional_chunk_config())
}

fn repeated_siblings<'a>(
    items: &'a [FieldValue],
    idx: usize,
    cfg: &ChunkTreeConfig,
    alg: &dyn HasherAlg,
) -> Result<(&'a FieldValue, CollectionSiblings<TreeHash>), ArcError> {
    let Some(item) = items.get(idx) else {
        return Err(ArcError::IndexOutOfBounds {
            index: idx,
            len: items.len(),
        });
    };
    let mut prefix = Vec::with_capacity(idx);
    for it in &items[..idx] {
        prefix.push(proof_value_from_field(it, None, cfg, alg)?);
    }
    let mut suffix = Vec::with_capacity(items.len().saturating_sub(idx + 1));
    for it in &items[idx + 1..] {
        suffix.push(proof_value_from_field(it, None, cfg, alg)?);
    }
    Ok((item, CollectionSiblings::Repeated { prefix, suffix }))
}

fn map_siblings<'a>(
    entries: &'a BTreeMap<MapKey, FieldValue>,
    exclude: &MapKey,
    cfg: &ChunkTreeConfig,
    alg: &dyn HasherAlg,
) -> Result<(Option<&'a FieldValue>, CollectionSiblings<TreeHash>), ArcError> {
    let mut sib_entries = BTreeMap::new();
    for (ek, ev) in entries.iter() {
        if ek != exclude {
            sib_entries.insert(ek.clone(), proof_value_from_field(ev, None, cfg, alg)?);
        }
    }
    Ok((
        entries.get(exclude),
        CollectionSiblings::Map {
            entries: sib_entries,
        },
    ))
}

fn descend_into<'a>(
    val: &'a FieldValue,
    step: &PathStep,
    cfg: &ChunkTreeConfig,
    alg: &dyn HasherAlg,
) -> Result<(&'a FieldValue, CollectionSiblings<TreeHash>), ArcError> {
    match &step.subscript {
        None => Ok((val, CollectionSiblings::None)),
        Some(Subscript::Index(idx)) => match val {
            FieldValue::Repeated(items) => repeated_siblings(items, *idx, cfg, alg),
            FieldValue::ColdRepeated(cold) => Err(ArcError::ColdList(cold.root().primary())),
            _ => Err(ArcError::NotRepeated {
                field_number: step.field_number,
            }),
        },
        Some(Subscript::Key(k)) => match val {
            FieldValue::Map(entries) => {
                let (item, sibs) = map_siblings(entries, k, cfg, alg)?;
                let item = item.ok_or_else(|| ArcError::MissingMapKey { key: k.clone() })?;
                Ok((item, sibs))
            }
            _ => Err(ArcError::NotAMap {
                field_number: step.field_number,
            }),
        },
        Some(s @ (Subscript::Wildcard | Subscript::Range(_))) => {
            Err(ArcError::inexact(step.field_number, s))
        }
    }
}

/// Convert a [`FieldValue`] into a [`ProofValue`], collapsing `Message` and large
/// `Bytes`/`String` (`> cfg.inline_bytes_threshold`) to 32-byte digests.
///
/// This is the mode `NONE` sibling form (a sibling scalar or small value is plaintext); under
/// mode `PLAIN_HASH` siblings come from [`node_entry_digests`] instead.
pub(crate) fn proof_value_from_field(
    value: &FieldValue,
    cached_leaf: Option<TreeHash>,
    cfg: &ChunkTreeConfig,
    alg: &dyn HasherAlg,
) -> Result<ProofValue<TreeHash>, ArcError> {
    let alg_id = alg.algorithm_id();
    match value {
        FieldValue::Scalar(s) => Ok(ProofValue::Scalar(*s)),
        FieldValue::Bytes(b) => {
            if b.len() <= cfg.inline_bytes_threshold {
                Ok(ProofValue::BytesInline(b.to_vec()))
            } else {
                let d = match cached_leaf {
                    Some(h) => h,
                    None => hash_bytes_chunk_tree_dyn(alg, b, cfg)?,
                };
                Ok(ProofValue::Stub {
                    kind: FieldKindTag::BytesTree,
                    digest: d,
                })
            }
        }
        FieldValue::ColdBytes(cold) => {
            let h = cold
                .get(alg_id)
                .ok_or(ArcError::MissingAlgorithmHash { algorithm: alg_id })?;
            Ok(ProofValue::Stub {
                kind: FieldKindTag::BytesTree,
                digest: h,
            })
        }
        FieldValue::String(s) => {
            if s.len() <= cfg.inline_bytes_threshold {
                Ok(ProofValue::StringInline(s.to_string()))
            } else {
                let d = match cached_leaf {
                    Some(h) => h,
                    None => hash_string_chunk_tree_dyn(alg, s, cfg)?,
                };
                Ok(ProofValue::Stub {
                    kind: FieldKindTag::StringTree,
                    digest: d,
                })
            }
        }
        FieldValue::ColdString(cold) => {
            let h = cold
                .get(alg_id)
                .ok_or(ArcError::MissingAlgorithmHash { algorithm: alg_id })?;
            Ok(ProofValue::Stub {
                kind: FieldKindTag::StringTree,
                digest: h,
            })
        }
        FieldValue::Message(nref) => Ok(ProofValue::MessageDigest(nref.hash_for(alg)?)),
        FieldValue::Stub(stub) => stub_value(stub, alg),
        FieldValue::Repeated(items) if items.len() > COLLECTION_THRESHOLD => {
            let view = ProtoRepeatedView {
                items,
                alg,
                child_hashes: None,
                digest: None,
            };
            Ok(ProofValue::Collection {
                len: items.len(),
                digest: collection_levels_dyn(alg, cfg, RedactionMode::None, &view)?.root(),
            })
        }
        FieldValue::Repeated(items) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items.iter() {
                out.push(proof_value_from_field(item, None, cfg, alg)?);
            }
            Ok(ProofValue::Repeated(out))
        }
        FieldValue::ColdRepeated(cold) => Ok(ProofValue::Collection {
            len: cold.len(),
            digest: cold
                .get(alg_id)
                .ok_or(ArcError::MissingAlgorithmHash { algorithm: alg_id })?,
        }),
        FieldValue::Map(entries) => {
            let mut out = BTreeMap::new();
            for (k, v) in entries.iter() {
                out.insert(k.clone(), proof_value_from_field(v, None, cfg, alg)?);
            }
            Ok(ProofValue::Map(out))
        }
        FieldValue::MerkleMap(mm) => Ok(ProofValue::MapCollection {
            len: mm.len(),
            digest: mm.promoted_root_hash(alg)?,
        }),
    }
}

/// The [`ProofValue`] of field `field_number` of `node`, reusing the node's cached digests:
/// a list above the inline threshold is its collection root and length.
pub(crate) fn field_proof_value(
    node: &ProtoNode,
    field_number: u32,
    value: &FieldValue,
    alg: &dyn HasherAlg,
) -> Result<ProofValue<TreeHash>, ArcError> {
    if let Some(levels) = node.list_levels(alg, field_number)? {
        return Ok(ProofValue::Collection {
            len: levels.shape().len,
            digest: levels.root(),
        });
    }
    let cached = node.cached_leaf_digest(alg.algorithm_id(), field_number);
    proof_value_from_field(value, cached, node.chunk_config(), alg)
}

/// The path from element `index` of the hot list collection at `field_number` of `node` to
/// its root: at most three sibling digests per level, and for a value chunk the other
/// elements of that chunk.
fn list_element_path(
    node: &ProtoNode,
    field_number: u32,
    items: &[FieldValue],
    index: usize,
    alg: &dyn HasherAlg,
) -> Result<CollectionSiblings<TreeHash>, ArcError> {
    let levels = node
        .list_levels(alg, field_number)?
        .expect("a hot list above the threshold has list levels");
    let shape = levels.shape();
    let (leaf, offset) = shape.locate(index);
    let (start, count) = shape.leaf_elements(leaf);
    let cfg = node.chunk_config();
    let (chunk_before, chunk_after) = match shape.kind {
        protoarc_rule::LeafKind::Message => (Vec::new(), Vec::new()),
        protoarc_rule::LeafKind::Values if node.mode() == RedactionMode::PlainHash => {
            // Under PLAIN_HASH the other elements of the chunk travel as digests only.
            let chunk = &items[start..start + count];
            if whole_chunk_stub(chunk)?.is_some() {
                return Err(ArcError::HiddenValue { field_number });
            }
            let view = ProtoRepeatedView {
                items: chunk,
                alg,
                child_hashes: None,
                digest: None,
            };
            let (_, block) = encode_list_chunk_dyn(alg, cfg, node.mode(), &view)?;
            let digests = plain_hash_chunk_digests(alg, &block[4..])?;
            let stubs: Vec<ProofValue<TreeHash>> = digests
                .into_iter()
                .map(|(k, d)| stub_proof_value(k, d))
                .collect();
            (stubs[..offset].to_vec(), stubs[offset + 1..].to_vec())
        }
        protoarc_rule::LeafKind::Values => {
            let mut before = Vec::with_capacity(offset);
            for it in &items[start..index] {
                before.push(proof_value_from_field(it, None, cfg, alg)?);
            }
            let mut after = Vec::with_capacity(count - offset - 1);
            for it in &items[index + 1..start + count] {
                after.push(proof_value_from_field(it, None, cfg, alg)?);
            }
            (before, after)
        }
    };
    Ok(CollectionSiblings::Collection(CollectionPath {
        kind: shape.kind,
        len: shape.len,
        chunk_before,
        chunk_after,
        levels: levels.siblings(leaf)?,
    }))
}

/// Convert the proven target [`FieldValue`] into [`ProofValue`], preserving inline `Bytes`/`String`
/// payloads where in-memory.
fn proven_target_value(
    value: &FieldValue,
    alg: &dyn HasherAlg,
) -> Result<ProofValue<TreeHash>, ArcError> {
    let alg_id = alg.algorithm_id();
    match value {
        FieldValue::Scalar(s) => Ok(ProofValue::Scalar(*s)),
        FieldValue::Bytes(b) => Ok(ProofValue::BytesInline(b.to_vec())),
        FieldValue::ColdBytes(cold) => {
            let h = cold
                .get(alg_id)
                .ok_or(ArcError::MissingAlgorithmHash { algorithm: alg_id })?;
            Ok(ProofValue::Stub {
                kind: FieldKindTag::BytesTree,
                digest: h,
            })
        }
        FieldValue::String(s) => Ok(ProofValue::StringInline(s.to_string())),
        FieldValue::ColdString(cold) => {
            let h = cold
                .get(alg_id)
                .ok_or(ArcError::MissingAlgorithmHash { algorithm: alg_id })?;
            Ok(ProofValue::Stub {
                kind: FieldKindTag::StringTree,
                digest: h,
            })
        }
        FieldValue::Message(nref) => Ok(ProofValue::MessageDigest(nref.hash_for(alg)?)),
        FieldValue::Stub(stub) => stub_value(stub, alg),
        FieldValue::Repeated(items) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items.iter() {
                out.push(proven_target_value(item, alg)?);
            }
            Ok(ProofValue::Repeated(out))
        }
        FieldValue::ColdRepeated(cold) => Ok(ProofValue::Collection {
            len: cold.len(),
            digest: cold
                .get(alg_id)
                .ok_or(ArcError::MissingAlgorithmHash { algorithm: alg_id })?,
        }),
        FieldValue::Map(entries) => {
            let mut out = BTreeMap::new();
            for (k, v) in entries.iter() {
                out.insert(k.clone(), proven_target_value(v, alg)?);
            }
            Ok(ProofValue::Map(out))
        }
        FieldValue::MerkleMap(mm) => Ok(ProofValue::MapCollection {
            len: mm.len(),
            digest: mm.promoted_root_hash(alg)?,
        }),
    }
}

/// Construct a self-contained [`FieldProof`] for `path` starting from `root` under `alg`.
pub(crate) fn prove_path(
    root: &ProtoNode,
    path: &FieldPath,
    alg: &dyn HasherAlg,
) -> Result<FieldProof<TreeHash>, ArcError> {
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

        let cfg = current_node.chunk_config();
        let plain_hash = current_node.mode() == RedactionMode::PlainHash;
        // Under PLAIN_HASH every sibling travels as its kind and value digest, never as
        // plaintext.
        let entries = if plain_hash {
            Some(node_entry_digests(current_node, alg)?)
        } else {
            None
        };
        let mut sibling_fields = BTreeMap::new();
        for (&k, v) in current_node.fields() {
            if k != head.field_number {
                let pv = match &entries {
                    Some(entries) => {
                        let e = &entries[&k];
                        stub_proof_value(e.kind, e.digest)
                    }
                    None => field_proof_value(current_node, k, v, alg)?,
                };
                sibling_fields.insert(k, pv);
            }
        }
        let inline_list =
            matches!(val, FieldValue::Repeated(items) if items.len() <= COLLECTION_THRESHOLD);

        let (selected, collection_siblings) = match &head.subscript {
            None => (val, CollectionSiblings::None),
            Some(Subscript::Index(_) | Subscript::Key(_)) if matches!(val, FieldValue::Stub(_)) => {
                return Err(ArcError::HiddenValue {
                    field_number: head.field_number,
                });
            }
            Some(Subscript::Index(idx)) if plain_hash && inline_list => {
                let FieldValue::Repeated(items) = val else {
                    unreachable!("an inline list")
                };
                let Some(item) = items.get(*idx) else {
                    return Err(ArcError::IndexOutOfBounds {
                        index: *idx,
                        len: items.len(),
                    });
                };
                let elements =
                    &entries.as_ref().expect("plain hash entries")[&head.field_number].elements;
                let stubs: Vec<ProofValue<TreeHash>> = elements
                    .iter()
                    .map(|(k, d)| stub_proof_value(*k, *d))
                    .collect();
                (
                    item,
                    CollectionSiblings::Repeated {
                        prefix: stubs[..*idx].to_vec(),
                        suffix: stubs[*idx + 1..].to_vec(),
                    },
                )
            }
            Some(Subscript::Key(k)) if plain_hash && matches!(val, FieldValue::Map(_)) => {
                let FieldValue::Map(map) = val else {
                    unreachable!("a map")
                };
                let Some(item) = map.get(k) else {
                    return Err(ArcError::MissingMapKey { key: k.clone() });
                };
                let map_entries =
                    &entries.as_ref().expect("plain hash entries")[&head.field_number].map_entries;
                let pos = map_entries
                    .iter()
                    .position(|e| &e.key == k)
                    .expect("the map holds the key");
                (
                    item,
                    CollectionSiblings::MapEntries {
                        before: map_entries[..pos].iter().map(|e| e.entry_digest).collect(),
                        after: map_entries[pos + 1..]
                            .iter()
                            .map(|e| e.entry_digest)
                            .collect(),
                    },
                )
            }
            Some(Subscript::Index(idx)) => match val {
                FieldValue::Repeated(items) if items.len() > COLLECTION_THRESHOLD => {
                    let Some(item) = items.get(*idx) else {
                        return Err(ArcError::IndexOutOfBounds {
                            index: *idx,
                            len: items.len(),
                        });
                    };
                    (
                        item,
                        list_element_path(current_node, head.field_number, items, *idx, alg)?,
                    )
                }
                FieldValue::ColdRepeated(cold) => {
                    return Err(ArcError::ColdList(cold.root().primary()));
                }
                FieldValue::Repeated(items) => repeated_siblings(items, *idx, cfg, alg)?,
                _ => {
                    return Err(ArcError::NotRepeated {
                        field_number: head.field_number,
                    });
                }
            },
            Some(Subscript::Key(k)) => match val {
                FieldValue::Map(entries) => {
                    let (item, sibs) = map_siblings(entries, k, cfg, alg)?;
                    let item = item.ok_or_else(|| ArcError::MissingMapKey { key: k.clone() })?;
                    (item, sibs)
                }
                FieldValue::MerkleMap(mm) => {
                    let (item, km_path) = mm.prove_radix16_v1_path_and_value(k, alg)?;
                    (item, CollectionSiblings::MapCollection(km_path))
                }
                _ => {
                    return Err(ArcError::NotAMap {
                        field_number: head.field_number,
                    });
                }
            },
            Some(s @ (Subscript::Wildcard | Subscript::Range(_))) => {
                return Err(ArcError::inexact(head.field_number, s));
            }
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
                value: proven_target_value(selected, alg)?,
                steps,
            });
        }

        match selected {
            FieldValue::Message(NodeRef::Hot(child)) => {
                current_node = child;
                remaining = tail;
            }
            FieldValue::Message(NodeRef::Cold(c)) => return Err(ArcError::ColdNode(c.primary())),
            FieldValue::Stub(_) => {
                return Err(ArcError::HiddenValue {
                    field_number: head.field_number,
                });
            }
            _ => {
                return Err(ArcError::NotAMessage {
                    field_number: head.field_number,
                });
            }
        }
    }
}

/// Construct a [`MapFieldAbsenceProof`] for `target_key` in the map field addressed by `path_to_map`.
pub(crate) fn prove_map_field_absence(
    root: &ProtoNode,
    path_to_map: &FieldPath,
    target_key: &MapKey,
    alg: &dyn HasherAlg,
) -> Result<MapFieldAbsenceProof<TreeHash>, ArcError> {
    let Some((last, parent_steps_slice)) = path_to_map.steps().split_last() else {
        return Err(ArcError::EmptyPath);
    };
    if last.subscript.is_some() {
        return Err(ArcError::NotAMap {
            field_number: last.field_number,
        });
    }

    let parent_path = FieldPath::new(parent_steps_slice.to_vec());
    let (parent_node, parent_steps) = if parent_path.is_empty() {
        (root, Vec::new())
    } else {
        // Walk to parent message and reuse `prove_path` for its ancestry.
        let mut cur = root;
        for step in parent_steps_slice {
            let val = cur
                .fields()
                .get(&step.field_number)
                .ok_or(ArcError::FieldNotFound {
                    field_number: step.field_number,
                })?;
            let target = match &step.subscript {
                None => val,
                Some(Subscript::Index(idx)) => match val {
                    FieldValue::Repeated(items) => {
                        items.get(*idx).ok_or(ArcError::IndexOutOfBounds {
                            index: *idx,
                            len: items.len(),
                        })?
                    }
                    FieldValue::ColdRepeated(cold) => {
                        return Err(ArcError::ColdList(cold.root().primary()));
                    }
                    _ => {
                        return Err(ArcError::NotRepeated {
                            field_number: step.field_number,
                        });
                    }
                },
                Some(Subscript::Key(k)) => match val {
                    FieldValue::Map(entries) => entries
                        .get(k)
                        .ok_or_else(|| ArcError::MissingMapKey { key: k.clone() })?,
                    FieldValue::MerkleMap(mm) => mm
                        .get(k)
                        .ok_or_else(|| ArcError::MissingMapKey { key: k.clone() })?,
                    _ => {
                        return Err(ArcError::NotAMap {
                            field_number: step.field_number,
                        });
                    }
                },
                Some(s @ (Subscript::Wildcard | Subscript::Range(_))) => {
                    return Err(ArcError::inexact(step.field_number, s));
                }
            };
            cur = match target {
                FieldValue::Message(NodeRef::Hot(c)) => c,
                FieldValue::Message(NodeRef::Cold(c)) => {
                    return Err(ArcError::ColdNode(c.primary()));
                }
                _ => {
                    return Err(ArcError::NotAMessage {
                        field_number: step.field_number,
                    });
                }
            };
        }
        let p_proof = prove_path(root, &parent_path, alg)?;
        (cur, p_proof.steps)
    };

    match parent_node.fields().get(&last.field_number) {
        None => {
            let mut sibling_fields = BTreeMap::new();
            for (&k, v) in parent_node.fields() {
                sibling_fields.insert(k, field_proof_value(parent_node, k, v, alg)?);
            }
            Ok(MapFieldAbsenceProof::FieldAbsent {
                parent_path,
                field_number: last.field_number,
                sibling_fields,
                unknown: parent_node.unknown().to_vec(),
                parent_steps,
            })
        }
        Some(FieldValue::Map(entries)) => {
            if entries.contains_key(target_key) {
                return Err(ArcError::DecodeBlock(format!(
                    "key {target_key:?} is present in map field {}",
                    last.field_number
                )));
            }
            let proof = prove_path(root, path_to_map, alg)?;
            let ProofValue::Map(pv_entries) = proof.value else {
                unreachable!()
            };
            Ok(MapFieldAbsenceProof::EntryAbsent {
                path_to_map: path_to_map.clone(),
                target_key: target_key.clone(),
                entries: pv_entries,
                steps: proof.steps,
            })
        }
        Some(FieldValue::MerkleMap(mm)) => {
            let km_proof = mm.prove_radix16_v1_absence_internal(target_key, alg)?;
            let proof = prove_path(root, path_to_map, alg)?;
            Ok(MapFieldAbsenceProof::MapCollectionAbsent {
                path_to_map: path_to_map.clone(),
                proof: km_proof,
                steps: proof.steps,
            })
        }
        Some(_) => Err(ArcError::NotAMap {
            field_number: last.field_number,
        }),
    }
}

/// Construct a composed [`FieldByteRangeProof`] for `range` inside the `bytes` or `string`
/// value addressed by `value_path` under `alg`.
///
/// For values larger than `chunk_config().inline_bytes_threshold`, the enclosing `FieldProof`
/// carries only the `BytesTree` / `StringTree` digest stub so untouched byte chunks are never
/// disclosed.
pub(crate) fn prove_field_byte_range(
    root: &ProtoNode,
    value_path: &FieldPath,
    range: ByteRange,
    alg: &dyn HasherAlg,
) -> Result<FieldByteRangeProof<TreeHash>, ArcError> {
    if value_path.is_empty() {
        return Err(ArcError::EmptyPath);
    }
    if value_path.has_byte_range() {
        return Err(ArcError::DecodeBlock(
            "prove_field_byte_range expects value_path without embedded byte_range".to_string(),
        ));
    }
    let mut fp = prove_path(root, value_path, alg)?;
    let cfg = *root.chunk_config();
    let (bytes, is_string) = match &fp.value {
        ProofValue::BytesInline(b) => (b.clone(), false),
        ProofValue::StringInline(s) => (s.as_bytes().to_vec(), true),
        _ => {
            return Err(ArcError::DecodeBlock(format!(
                "path {:?} does not address an in-memory bytes or string value",
                value_path
            )));
        }
    };
    let range_proof = prove_bytes_range(&bytes, is_string, range, &cfg, alg)?;
    if bytes.len() > cfg.inline_bytes_threshold {
        let digest = if is_string {
            protoarc_rule::hash_string_chunk_tree_dyn(
                alg,
                core::str::from_utf8(&bytes).map_err(|e| ArcError::DecodeBlock(e.to_string()))?,
                &cfg,
            )?
        } else {
            protoarc_rule::hash_bytes_chunk_tree_dyn(alg, &bytes, &cfg)?
        };
        fp.value = ProofValue::Stub {
            kind: if is_string {
                FieldKindTag::StringTree
            } else {
                FieldKindTag::BytesTree
            },
            digest,
        };
    }
    Ok(FieldByteRangeProof {
        field_proof: fp,
        range_proof,
    })
}

/// Construct a single-path [`UpdateWitness`] for applying `(path, op)` to `root` under `alg`.
pub(crate) fn witness_for_update(
    root: &ProtoNode,
    path: &FieldPath,
    op: &EditOp,
    alg: &dyn HasherAlg,
) -> Result<UpdateWitness<TreeHash>, ArcError> {
    if path.is_empty() {
        return Err(ArcError::EmptyPath);
    }

    let mut steps = Vec::with_capacity(path.steps().len());
    let mut current_node = root;
    let mut remaining = path.steps();

    loop {
        let (head, tail) = remaining.split_first().ok_or(ArcError::EmptyPath)?;
        let cfg = current_node.chunk_config();

        let mut sibling_fields = BTreeMap::new();
        for (&k, v) in current_node.fields() {
            if k != head.field_number {
                sibling_fields.insert(k, field_proof_value(current_node, k, v, alg)?);
            }
        }

        let val_opt = current_node.fields().get(&head.field_number);

        if tail.is_empty() {
            // Leaf edit point.
            let (old_pv, col_sibs) = match (&head.subscript, val_opt) {
                (None, None) => (None, CollectionSiblings::None),
                (None, Some(v)) => (
                    Some(field_proof_value(current_node, head.field_number, v, alg)?),
                    CollectionSiblings::None,
                ),
                (Some(Subscript::Index(idx)), Some(FieldValue::Repeated(items))) => {
                    let (item, sibs) = repeated_siblings(items, *idx, cfg, alg)?;
                    (Some(proof_value_from_field(item, None, cfg, alg)?), sibs)
                }
                (Some(Subscript::Index(_)), Some(FieldValue::ColdRepeated(cold))) => {
                    return Err(ArcError::ColdList(cold.root().primary()));
                }
                (Some(Subscript::Index(_)), _) => {
                    return Err(ArcError::NotRepeated {
                        field_number: head.field_number,
                    });
                }
                (Some(Subscript::Key(_k)), None) => (
                    None,
                    CollectionSiblings::Map {
                        entries: BTreeMap::new(),
                    },
                ),
                (Some(Subscript::Key(k)), Some(FieldValue::Map(entries))) => {
                    let (entry_val, sibs) = map_siblings(entries, k, cfg, alg)?;
                    let old_pv = match entry_val {
                        Some(v) => Some(proof_value_from_field(v, None, cfg, alg)?),
                        None => None,
                    };
                    (old_pv, sibs)
                }
                (Some(Subscript::Key(_)), Some(_)) => {
                    return Err(ArcError::NotAMap {
                        field_number: head.field_number,
                    });
                }
                (Some(s @ (Subscript::Wildcard | Subscript::Range(_))), _) => {
                    return Err(ArcError::inexact(head.field_number, s));
                }
            };

            steps.push(ProofStep {
                kind: current_node.kind(),
                step: head.clone(),
                sibling_fields,
                collection_siblings: col_sibs,
                unknown: current_node.unknown().to_vec(),
            });

            let witness_op = match op {
                EditOp::Set(new_val) => WitnessOp::Set {
                    old: old_pv,
                    new: proven_target_value(new_val, alg)?,
                },
                EditOp::Remove => WitnessOp::Remove {
                    old: old_pv.ok_or(ArcError::FieldNotFound {
                        field_number: head.field_number,
                    })?,
                },
            };

            return Ok(UpdateWitness {
                path: path.clone(),
                op: witness_op,
                steps,
            });
        }

        // Intermediate descent step.
        let val = val_opt.ok_or(ArcError::FieldNotFound {
            field_number: head.field_number,
        })?;
        let (selected, col_sibs) = descend_into(val, head, cfg, alg)?;

        steps.push(ProofStep {
            kind: current_node.kind(),
            step: head.clone(),
            sibling_fields,
            collection_siblings: col_sibs,
            unknown: current_node.unknown().to_vec(),
        });

        match selected {
            FieldValue::Message(NodeRef::Hot(child)) => {
                current_node = child;
                remaining = tail;
            }
            FieldValue::Message(NodeRef::Cold(c)) => return Err(ArcError::ColdNode(c.primary())),
            FieldValue::Stub(_) => {
                return Err(ArcError::HiddenValue {
                    field_number: head.field_number,
                });
            }
            _ => {
                return Err(ArcError::NotAMessage {
                    field_number: head.field_number,
                });
            }
        }
    }
}

fn same_field_value(a: &FieldValue, b: &FieldValue) -> bool {
    match (a, b) {
        (
            FieldValue::Scalar(protoarc_rule::Scalar::Float(x)),
            FieldValue::Scalar(protoarc_rule::Scalar::Float(y)),
        ) => x.to_bits() == y.to_bits(),
        (
            FieldValue::Scalar(protoarc_rule::Scalar::Double(x)),
            FieldValue::Scalar(protoarc_rule::Scalar::Double(y)),
        ) => x.to_bits() == y.to_bits(),
        (FieldValue::String(x), FieldValue::String(y)) => Arc::ptr_eq(x, y) || x == y,
        (FieldValue::Message(NodeRef::Hot(x)), FieldValue::Message(NodeRef::Hot(y))) => {
            Arc::ptr_eq(x, y)
        }
        (FieldValue::Repeated(x), FieldValue::Repeated(y)) => Arc::ptr_eq(x, y),
        (FieldValue::Map(x), FieldValue::Map(y)) => Arc::ptr_eq(x, y),
        _ => a == b,
    }
}

/// Construct a sparse batched [`WitnessNode`] explaining the structural diff from `orig` to `next`.
pub(crate) fn diff_nodes_to_witness(
    orig: &ProtoNode,
    next: &ProtoNode,
    alg: &dyn HasherAlg,
) -> Result<WitnessNode<TreeHash>, ArcError> {
    let cfg = orig.chunk_config();
    let mut untouched_fields = BTreeMap::new();
    let mut edited_fields = BTreeMap::new();

    for (&field_number, orig_val) in orig.fields() {
        let Some(next_val) = next.fields().get(&field_number) else {
            if let FieldValue::MerkleMap(a) = orig_val
                && !a.is_empty()
            {
                let mut keys: Vec<MapKey> = Vec::with_capacity(a.len());
                a.try_for_each_entry(|k, _| {
                    keys.push(k.clone());
                    Ok(())
                })?;
                keys.sort();
                let mut cur = (**a).clone();
                let mut updates = Vec::with_capacity(keys.len());
                for k in keys {
                    updates.push(cur.witness_update(&k, None, alg)?);
                    cur = cur.try_remove(&k)?;
                }
                edited_fields.insert(field_number, WitnessFieldEdit::MapCollection { updates });
            } else {
                edited_fields.insert(
                    field_number,
                    WitnessFieldEdit::Leaf {
                        old: Some(field_proof_value(orig, field_number, orig_val, alg)?),
                        new: None,
                    },
                );
            }
            continue;
        };

        match (orig_val, next_val) {
            (FieldValue::Message(NodeRef::Hot(a)), FieldValue::Message(NodeRef::Hot(b))) => {
                if Arc::ptr_eq(a, b) {
                    untouched_fields.insert(
                        field_number,
                        field_proof_value(orig, field_number, orig_val, alg)?,
                    );
                } else {
                    edited_fields.insert(
                        field_number,
                        WitnessFieldEdit::Descend(diff_nodes_to_witness(a, b, alg)?),
                    );
                }
            }
            (FieldValue::Map(a), FieldValue::Map(b)) => {
                if Arc::ptr_eq(a, b) {
                    untouched_fields.insert(
                        field_number,
                        field_proof_value(orig, field_number, orig_val, alg)?,
                    );
                    continue;
                }
                let mut untouched = BTreeMap::new();
                let mut edits = BTreeMap::new();
                for (k, va) in a.iter() {
                    match b.get(k) {
                        None => {
                            edits.insert(
                                k.clone(),
                                WitnessMapEdit::Remove {
                                    old: proof_value_from_field(va, None, cfg, alg)?,
                                },
                            );
                        }
                        Some(vb) if same_field_value(va, vb) => {
                            untouched
                                .insert(k.clone(), proof_value_from_field(va, None, cfg, alg)?);
                        }
                        Some(vb) => {
                            if let (
                                FieldValue::Message(NodeRef::Hot(ma)),
                                FieldValue::Message(NodeRef::Hot(mb)),
                            ) = (va, vb)
                            {
                                edits.insert(
                                    k.clone(),
                                    WitnessMapEdit::Descend(diff_nodes_to_witness(ma, mb, alg)?),
                                );
                            } else {
                                edits.insert(
                                    k.clone(),
                                    WitnessMapEdit::Replace {
                                        old: proof_value_from_field(va, None, cfg, alg)?,
                                        new: proof_value_from_field(vb, None, cfg, alg)?,
                                    },
                                );
                            }
                        }
                    }
                }
                for (k, vb) in b.iter() {
                    if !a.contains_key(k) {
                        edits.insert(
                            k.clone(),
                            WitnessMapEdit::Insert {
                                new: proof_value_from_field(vb, None, cfg, alg)?,
                            },
                        );
                    }
                }
                if edits.is_empty() {
                    untouched_fields.insert(
                        field_number,
                        field_proof_value(orig, field_number, orig_val, alg)?,
                    );
                } else {
                    edited_fields.insert(field_number, WitnessFieldEdit::Map { untouched, edits });
                }
            }
            (FieldValue::MerkleMap(a), FieldValue::MerkleMap(b))
                if !a.is_empty() && !b.is_empty() =>
            {
                if Arc::ptr_eq(a, b) || a.ptr_eq(b) {
                    untouched_fields.insert(
                        field_number,
                        field_proof_value(orig, field_number, orig_val, alg)?,
                    );
                    continue;
                }
                let old_root = a.promoted_root_hash(alg)?;
                let new_root = b.promoted_root_hash(alg)?;
                if old_root == new_root {
                    untouched_fields.insert(
                        field_number,
                        field_proof_value(orig, field_number, orig_val, alg)?,
                    );
                    continue;
                }
                let mut changes: Vec<(MapKey, Option<FieldValue>)> = Vec::new();
                a.try_diff_entries(b, |k, _old, new_v| {
                    changes.push((k.clone(), new_v.cloned()));
                    Ok(())
                })?;
                // Deterministic order: inserts/replacements first, then removals, sorted by key.
                changes.sort_by(|x, y| {
                    x.1.is_none()
                        .cmp(&y.1.is_none())
                        .then_with(|| x.0.cmp(&y.0))
                });
                let mut cur = (**a).clone();
                let mut updates = Vec::with_capacity(changes.len());
                for (k, nv) in changes {
                    updates.push(cur.witness_update(&k, nv.as_ref(), alg)?);
                    cur = match nv {
                        Some(v) => cur.insert(k, v)?,
                        None => cur.try_remove(&k)?,
                    };
                }
                if !updates.is_empty() && cur.promoted_root_hash(alg)? == new_root {
                    edited_fields.insert(field_number, WitnessFieldEdit::MapCollection { updates });
                } else {
                    edited_fields.insert(
                        field_number,
                        WitnessFieldEdit::Leaf {
                            old: Some(field_proof_value(orig, field_number, orig_val, alg)?),
                            new: Some(field_proof_value(next, field_number, next_val, alg)?),
                        },
                    );
                }
            }
            (FieldValue::Repeated(a), FieldValue::Repeated(b))
                if a.len() == b.len() && a.len() <= COLLECTION_THRESHOLD =>
            {
                if Arc::ptr_eq(a, b) {
                    untouched_fields.insert(
                        field_number,
                        field_proof_value(orig, field_number, orig_val, alg)?,
                    );
                    continue;
                }
                let mut untouched = BTreeMap::new();
                let mut edits = Vec::new();
                for (idx, (ea, eb)) in a.iter().zip(b.iter()).enumerate() {
                    if same_field_value(ea, eb) {
                        untouched.insert(idx, proof_value_from_field(ea, None, cfg, alg)?);
                    } else if let (
                        FieldValue::Message(NodeRef::Hot(ma)),
                        FieldValue::Message(NodeRef::Hot(mb)),
                    ) = (ea, eb)
                    {
                        edits.push(WitnessElementEdit::Descend {
                            index: idx,
                            node: diff_nodes_to_witness(ma, mb, alg)?,
                        });
                    } else {
                        edits.push(WitnessElementEdit::Replace {
                            index: idx,
                            old: proof_value_from_field(ea, None, cfg, alg)?,
                            new: proof_value_from_field(eb, None, cfg, alg)?,
                        });
                    }
                }
                if edits.is_empty() {
                    untouched_fields.insert(
                        field_number,
                        field_proof_value(orig, field_number, orig_val, alg)?,
                    );
                } else {
                    edited_fields.insert(
                        field_number,
                        WitnessFieldEdit::Repeated {
                            old_len: a.len(),
                            untouched,
                            edits,
                        },
                    );
                }
            }
            _ if same_field_value(orig_val, next_val) => {
                untouched_fields.insert(
                    field_number,
                    field_proof_value(orig, field_number, orig_val, alg)?,
                );
            }
            _ => {
                edited_fields.insert(
                    field_number,
                    WitnessFieldEdit::Leaf {
                        old: Some(field_proof_value(orig, field_number, orig_val, alg)?),
                        new: Some(field_proof_value(next, field_number, next_val, alg)?),
                    },
                );
            }
        }
    }

    for (&field_number, next_val) in next.fields() {
        if !orig.fields().contains_key(&field_number) {
            if let FieldValue::MerkleMap(b) = next_val
                && !b.is_empty()
            {
                let mut entries: Vec<(MapKey, FieldValue)> = Vec::with_capacity(b.len());
                b.try_for_each_entry(|k, v| {
                    entries.push((k.clone(), v.clone()));
                    Ok(())
                })?;
                entries.sort_by(|x, y| x.0.cmp(&y.0));
                let mut cur = crate::merkle_collection::MerkleMap::from_entries_with_chunk_config(
                    core::iter::empty(),
                    b.chunk_config(),
                )?;
                let mut updates = Vec::with_capacity(entries.len());
                for (k, v) in entries {
                    updates.push(cur.witness_update(&k, Some(&v), alg)?);
                    cur = cur.insert(k, v)?;
                }
                edited_fields.insert(field_number, WitnessFieldEdit::MapCollection { updates });
            } else {
                edited_fields.insert(
                    field_number,
                    WitnessFieldEdit::Leaf {
                        old: None,
                        new: Some(field_proof_value(next, field_number, next_val, alg)?),
                    },
                );
            }
        }
    }

    Ok(WitnessNode {
        kind: orig.kind(),
        untouched_fields,
        edited_fields,
        unknown: orig.unknown().to_vec(),
    })
}

/// Default convenience SHA-256 helper validating a [`UpdateWitness`] under [`provisional_chunk_config`].
pub fn verify_and_update_root(
    old_root: TreeHash,
    witness: &UpdateWitness<TreeHash>,
) -> Result<TreeHash, protoarc_rule::RuleError> {
    protoarc_rule::verify_and_update_root_sha256(old_root, witness, &provisional_chunk_config())
}

/// Multi-algorithm convenience helper validating a [`WitnessNode`] under
/// [`provisional_chunk_config`] (SHA-256, BLAKE3, or Keccak-256, selected by `old_root`).
pub fn verify_and_update_batch(
    old_root: TreeHash,
    witness: &WitnessNode<TreeHash>,
) -> Result<TreeHash, protoarc_rule::RuleError> {
    protoarc_rule::verify_and_update_batch_tree(old_root, witness, &provisional_chunk_config())
}

/// Convenience helper validating a `PARC3` v2 `Radix16V1` [`KeyedMapUpdateWitness`] under
/// [`provisional_chunk_config`] (SHA-256, BLAKE3, or Keccak-256, selected by `old_root`).
pub fn verify_and_update_radix16_v1(
    old_root: TreeHash,
    witness: &KeyedMapUpdateWitness<TreeHash>,
) -> Result<(TreeHash, Option<TreeHash>, usize), protoarc_rule::RuleError> {
    protoarc_rule::verify_and_update_radix16_v1(old_root, witness, &provisional_chunk_config())
}

/// Convenience helper validating a [`MapFieldAbsenceProof`] under [`provisional_chunk_config`].
pub fn verify_map_field_absence(root: TreeHash, proof: &MapFieldAbsenceProof<TreeHash>) -> bool {
    protoarc_rule::verify_map_field_absence(root, proof, &provisional_chunk_config())
}

/// Convenience helper validating a provisional [`KeyedMapInclusionProof`] under [`provisional_chunk_config`].
pub fn verify_keyed_map_inclusion(
    root: TreeHash,
    proof: &KeyedMapInclusionProof<TreeHash>,
) -> bool {
    protoarc_rule::verify_keyed_map_inclusion(root, proof, &provisional_chunk_config())
}

/// Convenience helper validating a provisional [`KeyedMapAbsenceProof`] under [`provisional_chunk_config`].
pub fn verify_keyed_map_absence(root: TreeHash, proof: &KeyedMapAbsenceProof<TreeHash>) -> bool {
    protoarc_rule::verify_keyed_map_absence(root, proof, &provisional_chunk_config())
}

/// Convenience helper validating a provisional [`KeyedMapUpdateWitness`] under [`provisional_chunk_config`].
pub fn verify_and_update_keyed_map(
    old_root: TreeHash,
    witness: &KeyedMapUpdateWitness<TreeHash>,
) -> Result<TreeHash, protoarc_rule::RuleError> {
    protoarc_rule::verify_and_update_keyed_map_sha256(
        old_root,
        witness,
        &provisional_chunk_config(),
    )
}
