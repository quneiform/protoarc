use std::collections::BTreeMap;

use protoarc_rule::{
    COLLECTION_THRESHOLD, ChunkTreeConfig, EntryDigests, FieldKindTag, HasherAlg, MapKey,
    RedactionMode, Sha256Alg, Subscript, TreeHash, collection_levels_dyn, encode_list_chunk_dyn,
    hash_bytes_chunk_tree_dyn, hash_string_chunk_tree_dyn, plain_hash_chunk_digests,
    plain_hash_entry_digests,
};
pub use protoarc_rule::{
    CollectionLevel, CollectionPath, CollectionProof, CollectionSiblings, FieldProof,
    KeyedMapAbsenceProof, KeyedMapInclusionProof, KeyedMapSiblingProof, KeyedMapStep,
    KeyedMapUpdateWitness, MapFieldAbsenceProof, ProofStep, ProofValue, UpdateWitness,
    WitnessElementEdit, WitnessFieldEdit, WitnessMapEdit, WitnessNode, WitnessOp,
};

use crate::diff::{EditOp, FieldDiff};
use crate::digest::provisional_chunk_config;
use crate::node::{ArcError, NodeRef, ProtoNode, ProtoRepeatedView, stub_digest, whole_chunk_stub};
use crate::path::{FieldPath, PathStep};
use crate::value::{FieldValue, StubKind};

/// Verify a [`FieldProof`] of a tree of redaction `mode` under [`provisional_chunk_config`];
/// the root's algorithm (SHA-256 or BLAKE3) picks the hasher.
pub fn verify_proof(root: TreeHash, proof: &FieldProof<TreeHash>, mode: RedactionMode) -> bool {
    protoarc_rule::verify_proof(root, proof, &provisional_chunk_config(), mode)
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
        // plaintext (core/E5.1.1, `E5.A6` (c)).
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
                FieldValue::Repeated(items) => {
                    let Some(item) = items.get(*idx) else {
                        return Err(ArcError::IndexOutOfBounds {
                            index: *idx,
                            len: items.len(),
                        });
                    };
                    let mut prefix = Vec::with_capacity(*idx);
                    for it in &items[..*idx] {
                        prefix.push(proof_value_from_field(it, None, cfg, alg)?);
                    }
                    let mut suffix = Vec::with_capacity(items.len().saturating_sub(*idx + 1));
                    for it in &items[*idx + 1..] {
                        suffix.push(proof_value_from_field(it, None, cfg, alg)?);
                    }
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
                    let mut sib_entries = BTreeMap::new();
                    for (ek, ev) in entries.iter() {
                        if ek != k {
                            sib_entries
                                .insert(ek.clone(), proof_value_from_field(ev, None, cfg, alg)?);
                        }
                    }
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
        Some(_) => Err(ArcError::NotAMap {
            field_number: last.field_number,
        }),
    }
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
                    if *idx > items.len() {
                        return Err(ArcError::IndexOutOfBounds {
                            index: *idx,
                            len: items.len(),
                        });
                    }
                    let (old_pv, suffix_start) = match op {
                        EditOp::Set(_) | EditOp::Remove => {
                            let Some(item) = items.get(*idx) else {
                                return Err(ArcError::IndexOutOfBounds {
                                    index: *idx,
                                    len: items.len(),
                                });
                            };
                            (
                                Some(proof_value_from_field(item, None, cfg, alg)?),
                                *idx + 1,
                            )
                        }
                    };
                    let mut prefix = Vec::with_capacity(*idx);
                    for it in &items[..*idx] {
                        prefix.push(proof_value_from_field(it, None, cfg, alg)?);
                    }
                    let mut suffix = Vec::with_capacity(items.len().saturating_sub(suffix_start));
                    for it in &items[suffix_start..] {
                        suffix.push(proof_value_from_field(it, None, cfg, alg)?);
                    }
                    (old_pv, CollectionSiblings::Repeated { prefix, suffix })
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
                    let old_pv = match entries.get(k) {
                        Some(v) => Some(proof_value_from_field(v, None, cfg, alg)?),
                        None => None,
                    };
                    let mut sib_entries = BTreeMap::new();
                    for (ek, ev) in entries.iter() {
                        if ek != k {
                            sib_entries
                                .insert(ek.clone(), proof_value_from_field(ev, None, cfg, alg)?);
                        }
                    }
                    (
                        old_pv,
                        CollectionSiblings::Map {
                            entries: sib_entries,
                        },
                    )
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
        let (selected, col_sibs) = match &head.subscript {
            None => (val, CollectionSiblings::None),
            Some(Subscript::Index(idx)) => match val {
                FieldValue::Repeated(items) => {
                    let Some(item) = items.get(*idx) else {
                        return Err(ArcError::IndexOutOfBounds {
                            index: *idx,
                            len: items.len(),
                        });
                    };
                    let mut prefix = Vec::with_capacity(*idx);
                    for it in &items[..*idx] {
                        prefix.push(proof_value_from_field(it, None, cfg, alg)?);
                    }
                    let mut suffix = Vec::with_capacity(items.len().saturating_sub(*idx + 1));
                    for it in &items[*idx + 1..] {
                        suffix.push(proof_value_from_field(it, None, cfg, alg)?);
                    }
                    (item, CollectionSiblings::Repeated { prefix, suffix })
                }
                FieldValue::ColdRepeated(cold) => {
                    return Err(ArcError::ColdList(cold.root().primary()));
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
                    let mut sib_entries = BTreeMap::new();
                    for (ek, ev) in entries.iter() {
                        if ek != k {
                            sib_entries
                                .insert(ek.clone(), proof_value_from_field(ev, None, cfg, alg)?);
                        }
                    }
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
            Some(s @ (Subscript::Wildcard | Subscript::Range(_))) => {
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

/// Construct a batched [`WitnessNode`] for applying `diff` to `root` under `alg`.
pub(crate) fn witness_for_batch(
    root: &ProtoNode,
    diff: &FieldDiff,
    alg: &dyn HasherAlg,
) -> Result<WitnessNode<TreeHash>, ArcError> {
    // Build a sparse tree of edits over the current `ProtoNode` hierarchy,
    // matching `NodeDraft::apply` semantics while preserving original-slot provenance.
    let mut draft = BatchWitnessDraft::from_node(root);
    for edit in diff.edits() {
        if edit.path.is_empty() {
            return Err(ArcError::EmptyPath);
        }
        draft.apply(edit.path.steps(), &edit.op)?;
    }
    draft.into_witness(alg)
}

fn is_empty_collection_val(v: &FieldValue) -> bool {
    match v {
        FieldValue::Repeated(items) => items.is_empty(),
        FieldValue::Map(entries) => entries.is_empty(),
        _ => false,
    }
}

struct OwnedNodeDraft {
    original: Option<std::sync::Arc<ProtoNode>>,
    kind: protoarc_rule::NodeKind,
    mode: RedactionMode,
    chunk_config: ChunkTreeConfig,
    fields: BTreeMap<u32, OwnedValueDraft>,
    unknown: Vec<protoarc_rule::UnknownField>,
    dirty: bool,
}

enum OwnedValueDraft {
    Ready(FieldValue),
    Message(Box<OwnedNodeDraft>),
    Repeated(Vec<OwnedValueDraft>),
    Map(BTreeMap<MapKey, OwnedValueDraft>),
}

impl OwnedValueDraft {
    fn into_field_value(self) -> FieldValue {
        match self {
            Self::Ready(v) => v,
            Self::Message(draft) => FieldValue::Message(NodeRef::Hot(draft.finalize())),
            Self::Repeated(items) => FieldValue::repeated(
                items
                    .into_iter()
                    .map(OwnedValueDraft::into_field_value)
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

    fn as_repeated_mut(
        &mut self,
        field_number: u32,
    ) -> Result<&mut Vec<OwnedValueDraft>, ArcError> {
        if let Self::Ready(FieldValue::ColdRepeated(cold)) = self {
            return Err(ArcError::ColdList(cold.root().primary()));
        }
        if let Self::Ready(FieldValue::Repeated(items)) = self {
            let vec = items.iter().cloned().map(OwnedValueDraft::Ready).collect();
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
    ) -> Result<&mut BTreeMap<MapKey, OwnedValueDraft>, ArcError> {
        if let Self::Ready(FieldValue::Map(entries)) = self {
            let map = entries
                .iter()
                .map(|(k, v)| (k.clone(), OwnedValueDraft::Ready(v.clone())))
                .collect();
            *self = Self::Map(map);
        }
        match self {
            Self::Map(map) => Ok(map),
            _ => Err(ArcError::NotAMap { field_number }),
        }
    }

    fn as_message_mut(&mut self, field_number: u32) -> Result<&mut OwnedNodeDraft, ArcError> {
        match self {
            Self::Message(draft) => Ok(draft),
            Self::Ready(FieldValue::Message(NodeRef::Hot(c))) => {
                let draft = OwnedNodeDraft::from_existing(std::sync::Arc::clone(c));
                *self = Self::Message(Box::new(draft));
                let Self::Message(d) = self else {
                    unreachable!()
                };
                Ok(d)
            }
            Self::Ready(FieldValue::Message(NodeRef::Cold(c))) => {
                Err(ArcError::ColdNode(c.primary()))
            }
            _ => Err(ArcError::NotAMessage { field_number }),
        }
    }
}

impl OwnedNodeDraft {
    fn from_existing(node: std::sync::Arc<ProtoNode>) -> Self {
        let fields = node
            .fields()
            .iter()
            .map(|(&k, v)| (k, OwnedValueDraft::Ready(v.clone())))
            .collect();
        let kind = node.kind();
        let mode = node.mode();
        let chunk_config = *node.chunk_config();
        let unknown = node.unknown().to_vec();
        Self {
            original: Some(node),
            kind,
            mode,
            chunk_config,
            fields,
            unknown,
            dirty: false,
        }
    }

    fn empty_message(mode: RedactionMode, chunk_config: ChunkTreeConfig) -> Self {
        Self {
            original: None,
            kind: protoarc_rule::NodeKind::Message,
            mode,
            chunk_config,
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
                        if is_empty_collection_val(v) {
                            if self.fields.remove(&head.field_number).is_some() {
                                self.dirty = true;
                            }
                        } else {
                            self.fields
                                .insert(head.field_number, OwnedValueDraft::Ready(v.clone()));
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
                            vec[*idx] = OwnedValueDraft::Ready(v.clone());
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
                            .or_insert_with(|| OwnedValueDraft::Map(BTreeMap::new()));
                        let map = entry.as_map_mut(head.field_number)?;
                        map.insert(k.clone(), OwnedValueDraft::Ready(v.clone()));
                        self.dirty = true;
                    }
                }
                Some(s @ (Subscript::Wildcard | Subscript::Range(_))) => {
                    return Err(ArcError::inexact(head.field_number, s));
                }
            }
            return Ok(());
        }

        match &head.subscript {
            None => match self.fields.entry(head.field_number) {
                std::collections::btree_map::Entry::Vacant(vacant) => {
                    if matches!(op, EditOp::Remove) {
                        return Ok(());
                    }
                    let mut child = OwnedNodeDraft::empty_message(self.mode, self.chunk_config);
                    child.apply(tail, op)?;
                    if child.dirty {
                        vacant.insert(OwnedValueDraft::Message(Box::new(child)));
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
            Some(s @ (Subscript::Wildcard | Subscript::Range(_))) => {
                return Err(ArcError::inexact(head.field_number, s));
            }
        }
        Ok(())
    }

    fn finalize(self) -> std::sync::Arc<ProtoNode> {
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
        std::sync::Arc::new(
            ProtoNode::with_chunk_config(
                self.kind,
                self.mode,
                fields,
                self.unknown,
                self.chunk_config,
            )
            .expect("valid chunk config"),
        )
    }
}

struct BatchWitnessDraft<'a> {
    orig: &'a ProtoNode,
    fields: BTreeMap<u32, FieldState<'a>>,
    dirty: bool,
}

enum FieldState<'a> {
    Orig(&'a FieldValue),
    Descend(Box<BatchWitnessDraft<'a>>),
    Repeated {
        orig_items: &'a [FieldValue],
        items: Vec<RepElemState<'a>>,
    },
    Map {
        orig_entries: Option<&'a BTreeMap<MapKey, FieldValue>>,
        entries: BTreeMap<MapKey, MapElemState<'a>>,
    },
    Owned(OwnedValueDraft),
}

enum RepElemState<'a> {
    Orig(usize, &'a FieldValue),
    Descend(usize, Box<BatchWitnessDraft<'a>>),
    Owned(usize, OwnedValueDraft),
}

impl RepElemState<'_> {
    fn orig_idx(&self) -> usize {
        match self {
            Self::Orig(idx, _) | Self::Descend(idx, _) | Self::Owned(idx, _) => *idx,
        }
    }
}

enum MapElemState<'a> {
    Orig(&'a FieldValue),
    Descend(Box<BatchWitnessDraft<'a>>),
    Owned(OwnedValueDraft),
}

impl<'a> FieldState<'a> {
    fn upgrade_repeated(&mut self, field_number: u32) -> Result<(), ArcError> {
        if let Self::Orig(val) = self {
            let FieldValue::Repeated(orig_items) = val else {
                return Err(ArcError::NotRepeated { field_number });
            };
            let items = orig_items
                .iter()
                .enumerate()
                .map(|(i, it)| RepElemState::Orig(i, it))
                .collect();
            *self = Self::Repeated { orig_items, items };
        }
        Ok(())
    }

    fn upgrade_map(&mut self, field_number: u32) -> Result<(), ArcError> {
        if let Self::Orig(val) = self {
            let FieldValue::Map(orig_map) = val else {
                return Err(ArcError::NotAMap { field_number });
            };
            let entries = orig_map
                .iter()
                .map(|(k, v)| (k.clone(), MapElemState::Orig(v)))
                .collect();
            *self = Self::Map {
                orig_entries: Some(orig_map.as_ref()),
                entries,
            };
        }
        Ok(())
    }
}

impl<'a> BatchWitnessDraft<'a> {
    fn from_node(node: &'a ProtoNode) -> Self {
        let fields = node
            .fields()
            .iter()
            .map(|(&k, v)| (k, FieldState::Orig(v)))
            .collect();
        Self {
            orig: node,
            fields,
            dirty: false,
        }
    }

    fn apply(&mut self, steps: &[PathStep], op: &EditOp) -> Result<(), ArcError> {
        let (head, tail) = steps.split_first().ok_or(ArcError::EmptyPath)?;

        if tail.is_empty() {
            match &head.subscript {
                None => match op {
                    EditOp::Set(v) => {
                        if is_empty_collection_val(v) {
                            if self.fields.remove(&head.field_number).is_some() {
                                self.dirty = true;
                            }
                        } else {
                            self.fields.insert(
                                head.field_number,
                                FieldState::Owned(OwnedValueDraft::Ready(v.clone())),
                            );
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
                    let Some(state) = self.fields.get_mut(&head.field_number) else {
                        return Err(ArcError::NotRepeated {
                            field_number: head.field_number,
                        });
                    };
                    state.upgrade_repeated(head.field_number)?;
                    match state {
                        FieldState::Repeated { items, .. } => {
                            if *idx >= items.len() {
                                return Err(ArcError::IndexOutOfBounds {
                                    index: *idx,
                                    len: items.len(),
                                });
                            }
                            match op {
                                EditOp::Set(v) => {
                                    let orig_idx = items[*idx].orig_idx();
                                    items[*idx] = RepElemState::Owned(
                                        orig_idx,
                                        OwnedValueDraft::Ready(v.clone()),
                                    );
                                    self.dirty = true;
                                }
                                EditOp::Remove => {
                                    items.remove(*idx);
                                    if items.is_empty() {
                                        self.fields.remove(&head.field_number);
                                    }
                                    self.dirty = true;
                                }
                            }
                        }
                        FieldState::Owned(owned) => {
                            let vec = owned.as_repeated_mut(head.field_number)?;
                            if *idx >= vec.len() {
                                return Err(ArcError::IndexOutOfBounds {
                                    index: *idx,
                                    len: vec.len(),
                                });
                            }
                            match op {
                                EditOp::Set(v) => {
                                    vec[*idx] = OwnedValueDraft::Ready(v.clone());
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
                        _ => {
                            return Err(ArcError::NotRepeated {
                                field_number: head.field_number,
                            });
                        }
                    }
                }
                Some(Subscript::Key(k)) => {
                    if matches!(op, EditOp::Remove) {
                        let Some(state) = self.fields.get_mut(&head.field_number) else {
                            return Ok(());
                        };
                        state.upgrade_map(head.field_number)?;
                        match state {
                            FieldState::Map { entries, .. } => {
                                if entries.remove(k).is_some() {
                                    if entries.is_empty() {
                                        self.fields.remove(&head.field_number);
                                    }
                                    self.dirty = true;
                                }
                            }
                            FieldState::Owned(owned) => {
                                let map = owned.as_map_mut(head.field_number)?;
                                if map.remove(k).is_some() {
                                    if map.is_empty() {
                                        self.fields.remove(&head.field_number);
                                    }
                                    self.dirty = true;
                                }
                            }
                            _ => {
                                return Err(ArcError::NotAMap {
                                    field_number: head.field_number,
                                });
                            }
                        }
                    } else if let EditOp::Set(v) = op {
                        let had_orig = self.orig.fields().contains_key(&head.field_number);
                        let state = self.fields.entry(head.field_number).or_insert_with(|| {
                            if had_orig {
                                FieldState::Owned(OwnedValueDraft::Map(BTreeMap::new()))
                            } else {
                                FieldState::Map {
                                    orig_entries: None,
                                    entries: BTreeMap::new(),
                                }
                            }
                        });
                        state.upgrade_map(head.field_number)?;
                        match state {
                            FieldState::Map { entries, .. } => {
                                entries.insert(
                                    k.clone(),
                                    MapElemState::Owned(OwnedValueDraft::Ready(v.clone())),
                                );
                                self.dirty = true;
                            }
                            FieldState::Owned(owned) => {
                                let map = owned.as_map_mut(head.field_number)?;
                                map.insert(k.clone(), OwnedValueDraft::Ready(v.clone()));
                                self.dirty = true;
                            }
                            _ => {
                                return Err(ArcError::NotAMap {
                                    field_number: head.field_number,
                                });
                            }
                        }
                    }
                }
                Some(s @ (Subscript::Wildcard | Subscript::Range(_))) => {
                    return Err(ArcError::inexact(head.field_number, s));
                }
            }
            return Ok(());
        }

        // Intermediate descent
        match &head.subscript {
            None => match self.fields.entry(head.field_number) {
                std::collections::btree_map::Entry::Vacant(vacant) => {
                    if matches!(op, EditOp::Remove) {
                        return Ok(());
                    }
                    let mut child =
                        OwnedNodeDraft::empty_message(self.orig.mode(), *self.orig.chunk_config());
                    child.apply(tail, op)?;
                    if child.dirty {
                        vacant.insert(FieldState::Owned(OwnedValueDraft::Message(Box::new(child))));
                        self.dirty = true;
                    }
                }
                std::collections::btree_map::Entry::Occupied(mut occupied) => {
                    let state = occupied.get_mut();
                    if let FieldState::Orig(val) = state {
                        match val {
                            FieldValue::Message(NodeRef::Hot(child)) => {
                                *state = FieldState::Descend(Box::new(
                                    BatchWitnessDraft::from_node(child),
                                ));
                            }
                            FieldValue::Message(NodeRef::Cold(c)) => {
                                return Err(ArcError::ColdNode(c.primary()));
                            }
                            _ => {
                                return Err(ArcError::NotAMessage {
                                    field_number: head.field_number,
                                });
                            }
                        }
                    }
                    match state {
                        FieldState::Descend(sub) => {
                            sub.apply(tail, op)?;
                            if sub.dirty {
                                self.dirty = true;
                            }
                        }
                        FieldState::Owned(owned) => {
                            let child = owned.as_message_mut(head.field_number)?;
                            child.apply(tail, op)?;
                            if child.dirty {
                                self.dirty = true;
                            }
                        }
                        _ => {
                            return Err(ArcError::NotAMessage {
                                field_number: head.field_number,
                            });
                        }
                    }
                }
            },
            Some(Subscript::Index(idx)) => {
                let Some(state) = self.fields.get_mut(&head.field_number) else {
                    return Err(ArcError::NotRepeated {
                        field_number: head.field_number,
                    });
                };
                state.upgrade_repeated(head.field_number)?;
                match state {
                    FieldState::Repeated { items, .. } => {
                        let len = items.len();
                        let item = items
                            .get_mut(*idx)
                            .ok_or(ArcError::IndexOutOfBounds { index: *idx, len })?;
                        if let RepElemState::Orig(orig_idx, val) = item {
                            match val {
                                FieldValue::Message(NodeRef::Hot(c)) => {
                                    *item = RepElemState::Descend(
                                        *orig_idx,
                                        Box::new(BatchWitnessDraft::from_node(c)),
                                    );
                                }
                                FieldValue::Message(NodeRef::Cold(c)) => {
                                    return Err(ArcError::ColdNode(c.primary()));
                                }
                                _ => {
                                    return Err(ArcError::NotAMessage {
                                        field_number: head.field_number,
                                    });
                                }
                            }
                        }
                        match item {
                            RepElemState::Descend(_, sub) => {
                                sub.apply(tail, op)?;
                                if sub.dirty {
                                    self.dirty = true;
                                }
                            }
                            RepElemState::Owned(_, owned) => {
                                let child = owned.as_message_mut(head.field_number)?;
                                child.apply(tail, op)?;
                                if child.dirty {
                                    self.dirty = true;
                                }
                            }
                            RepElemState::Orig(_, _) => unreachable!(),
                        }
                    }
                    FieldState::Owned(owned) => {
                        let vec = owned.as_repeated_mut(head.field_number)?;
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
                    _ => {
                        return Err(ArcError::NotRepeated {
                            field_number: head.field_number,
                        });
                    }
                }
            }
            Some(Subscript::Key(k)) => {
                let Some(state) = self.fields.get_mut(&head.field_number) else {
                    if matches!(op, EditOp::Remove) {
                        return Ok(());
                    }
                    return Err(ArcError::NotAMap {
                        field_number: head.field_number,
                    });
                };
                state.upgrade_map(head.field_number)?;
                match state {
                    FieldState::Map { entries, .. } => {
                        let Some(item) = entries.get_mut(k) else {
                            if matches!(op, EditOp::Remove) {
                                return Ok(());
                            }
                            return Err(ArcError::MissingMapKey { key: k.clone() });
                        };
                        if let MapElemState::Orig(val) = item {
                            match val {
                                FieldValue::Message(NodeRef::Hot(c)) => {
                                    *item = MapElemState::Descend(Box::new(
                                        BatchWitnessDraft::from_node(c),
                                    ));
                                }
                                FieldValue::Message(NodeRef::Cold(c)) => {
                                    return Err(ArcError::ColdNode(c.primary()));
                                }
                                _ => {
                                    return Err(ArcError::NotAMessage {
                                        field_number: head.field_number,
                                    });
                                }
                            }
                        }
                        match item {
                            MapElemState::Descend(sub) => {
                                sub.apply(tail, op)?;
                                if sub.dirty {
                                    self.dirty = true;
                                }
                            }
                            MapElemState::Owned(owned) => {
                                let child = owned.as_message_mut(head.field_number)?;
                                child.apply(tail, op)?;
                                if child.dirty {
                                    self.dirty = true;
                                }
                            }
                            MapElemState::Orig(_) => unreachable!(),
                        }
                    }
                    FieldState::Owned(owned) => {
                        let map = owned.as_map_mut(head.field_number)?;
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
                    _ => {
                        return Err(ArcError::NotAMap {
                            field_number: head.field_number,
                        });
                    }
                }
            }
            Some(s @ (Subscript::Wildcard | Subscript::Range(_))) => {
                return Err(ArcError::inexact(head.field_number, s));
            }
        }
        Ok(())
    }

    fn into_witness(mut self, alg: &dyn HasherAlg) -> Result<WitnessNode<TreeHash>, ArcError> {
        let cfg = self.orig.chunk_config();
        let mut untouched_fields = BTreeMap::new();
        let mut edited_fields = BTreeMap::new();

        for (&field_number, orig_val) in self.orig.fields() {
            let orig_pv = || field_proof_value(self.orig, field_number, orig_val, alg);
            let Some(state) = self.fields.remove(&field_number) else {
                edited_fields.insert(
                    field_number,
                    WitnessFieldEdit::Leaf {
                        old: Some(orig_pv()?),
                        new: None,
                    },
                );
                continue;
            };
            match state {
                FieldState::Orig(_) => {
                    untouched_fields.insert(field_number, orig_pv()?);
                }
                FieldState::Descend(sub) => {
                    if !sub.dirty {
                        untouched_fields.insert(field_number, orig_pv()?);
                    } else {
                        edited_fields.insert(
                            field_number,
                            WitnessFieldEdit::Descend(sub.into_witness(alg)?),
                        );
                    }
                }
                FieldState::Repeated { orig_items, items } => {
                    let mut seen_orig = vec![false; orig_items.len()];
                    let mut untouched = BTreeMap::new();
                    let mut edits = Vec::new();
                    for elem in items {
                        let orig_idx = elem.orig_idx();
                        seen_orig[orig_idx] = true;
                        match elem {
                            RepElemState::Orig(_, v) => {
                                untouched
                                    .insert(orig_idx, proof_value_from_field(v, None, cfg, alg)?);
                            }
                            RepElemState::Descend(_, sub) => {
                                if !sub.dirty {
                                    untouched.insert(
                                        orig_idx,
                                        proof_value_from_field(
                                            &orig_items[orig_idx],
                                            None,
                                            cfg,
                                            alg,
                                        )?,
                                    );
                                } else {
                                    edits.push(WitnessElementEdit::Descend {
                                        index: orig_idx,
                                        node: sub.into_witness(alg)?,
                                    });
                                }
                            }
                            RepElemState::Owned(_, owned) => {
                                let fv = owned.into_field_value();
                                edits.push(WitnessElementEdit::Replace {
                                    index: orig_idx,
                                    old: proof_value_from_field(
                                        &orig_items[orig_idx],
                                        None,
                                        cfg,
                                        alg,
                                    )?,
                                    new: proven_target_value(&fv, alg)?,
                                });
                            }
                        }
                    }
                    for (orig_idx, seen) in seen_orig.into_iter().enumerate() {
                        if !seen {
                            edits.push(WitnessElementEdit::Remove {
                                index: orig_idx,
                                old: proof_value_from_field(&orig_items[orig_idx], None, cfg, alg)?,
                            });
                        }
                    }
                    if edits.is_empty() {
                        untouched_fields.insert(field_number, orig_pv()?);
                    } else {
                        edited_fields.insert(
                            field_number,
                            WitnessFieldEdit::Repeated {
                                old_len: orig_items.len(),
                                untouched,
                                edits,
                            },
                        );
                    }
                }
                FieldState::Map {
                    orig_entries,
                    mut entries,
                } => {
                    let orig_map = orig_entries.expect("orig field was map");
                    let mut untouched = BTreeMap::new();
                    let mut edits = BTreeMap::new();
                    for (k, orig_v) in orig_map {
                        match entries.remove(k) {
                            None => {
                                edits.insert(
                                    k.clone(),
                                    WitnessMapEdit::Remove {
                                        old: proof_value_from_field(orig_v, None, cfg, alg)?,
                                    },
                                );
                            }
                            Some(MapElemState::Orig(_)) => {
                                untouched.insert(
                                    k.clone(),
                                    proof_value_from_field(orig_v, None, cfg, alg)?,
                                );
                            }
                            Some(MapElemState::Descend(sub)) => {
                                if !sub.dirty {
                                    untouched.insert(
                                        k.clone(),
                                        proof_value_from_field(orig_v, None, cfg, alg)?,
                                    );
                                } else {
                                    edits.insert(
                                        k.clone(),
                                        WitnessMapEdit::Descend(sub.into_witness(alg)?),
                                    );
                                }
                            }
                            Some(MapElemState::Owned(owned)) => {
                                let fv = owned.into_field_value();
                                edits.insert(
                                    k.clone(),
                                    WitnessMapEdit::Replace {
                                        old: proof_value_from_field(orig_v, None, cfg, alg)?,
                                        new: proven_target_value(&fv, alg)?,
                                    },
                                );
                            }
                        }
                    }
                    for (k, remaining) in entries {
                        let MapElemState::Owned(owned) = remaining else {
                            unreachable!("new map entry must be Owned");
                        };
                        let fv = owned.into_field_value();
                        edits.insert(
                            k,
                            WitnessMapEdit::Insert {
                                new: proven_target_value(&fv, alg)?,
                            },
                        );
                    }
                    if edits.is_empty() {
                        untouched_fields.insert(field_number, orig_pv()?);
                    } else {
                        edited_fields
                            .insert(field_number, WitnessFieldEdit::Map { untouched, edits });
                    }
                }
                FieldState::Owned(owned) => {
                    let fv = owned.into_field_value();
                    let new_pv = if is_empty_collection_val(&fv) {
                        None
                    } else {
                        Some(proven_target_value(&fv, alg)?)
                    };
                    edited_fields.insert(
                        field_number,
                        WitnessFieldEdit::Leaf {
                            old: Some(orig_pv()?),
                            new: new_pv,
                        },
                    );
                }
            }
        }

        // Remaining fields not present on `self.orig`.
        for (field_number, state) in self.fields {
            match state {
                FieldState::Map { entries, .. } => {
                    if !entries.is_empty() {
                        let mut edits = BTreeMap::new();
                        for (k, elem) in entries {
                            let MapElemState::Owned(owned) = elem else {
                                unreachable!("new map entry must be Owned");
                            };
                            let fv = owned.into_field_value();
                            edits.insert(
                                k,
                                WitnessMapEdit::Insert {
                                    new: proven_target_value(&fv, alg)?,
                                },
                            );
                        }
                        edited_fields.insert(
                            field_number,
                            WitnessFieldEdit::Map {
                                untouched: BTreeMap::new(),
                                edits,
                            },
                        );
                    }
                }
                FieldState::Owned(owned) => {
                    let fv = owned.into_field_value();
                    if !is_empty_collection_val(&fv) {
                        edited_fields.insert(
                            field_number,
                            WitnessFieldEdit::Leaf {
                                old: None,
                                new: Some(proven_target_value(&fv, alg)?),
                            },
                        );
                    }
                }
                FieldState::Orig(_) | FieldState::Descend(_) | FieldState::Repeated { .. } => {
                    unreachable!("non-orig field cannot be Orig/Descend/Repeated");
                }
            }
        }

        Ok(WitnessNode {
            kind: self.orig.kind(),
            untouched_fields,
            edited_fields,
            unknown: self.orig.unknown().to_vec(),
        })
    }
}

/// Default convenience SHA-256 helper validating a [`UpdateWitness`] under [`provisional_chunk_config`].
pub fn verify_and_update_root(
    old_root: TreeHash,
    witness: &UpdateWitness<TreeHash>,
) -> Result<TreeHash, protoarc_rule::RuleError> {
    protoarc_rule::verify_and_update_root_sha256(old_root, witness, &provisional_chunk_config())
}

/// Default convenience SHA-256 helper validating a [`WitnessNode`] under [`provisional_chunk_config`].
pub fn verify_and_update_batch(
    old_root: TreeHash,
    witness: &WitnessNode<TreeHash>,
) -> Result<TreeHash, protoarc_rule::RuleError> {
    protoarc_rule::verify_and_update_batch_sha256(old_root, witness, &provisional_chunk_config())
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

/// Default SHA-256 proof helper using `Sha256Alg`.
#[allow(dead_code)]
fn _sha_ref() -> Sha256Alg {
    Sha256Alg::new()
}
