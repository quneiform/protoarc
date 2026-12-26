// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The size of a field proof.

use std::collections::BTreeMap;

use protoarc_rule::{
    CollectionLevel, CollectionSiblings, FieldProof, MapKey, ProofValue, TreeHash,
};

/// What `proof` carries, counted in bytes: 32 for every digest, the length of every `bytes` or
/// string value, 8 for every scalar, and 4 for every step of its path.
///
/// Map keys count as the values they are, and an unknown field as its bytes. Field numbers, kinds,
/// list lengths and framing are not counted, so this is a lower bound on the size of a wire
/// encoding, not the size of one.
///
/// `None` if the proof has a form that protoarc added after this was written.
pub fn field_proof_size(proof: &FieldProof<TreeHash>) -> Option<usize> {
    let steps = proof.steps.iter().map(|step| {
        let unknown = step.unknown.iter().map(|field| field.raw_bytes.len());
        let siblings = values(step.sibling_fields.values())? + siblings(&step.collection_siblings)?;
        Some(siblings + unknown.sum::<usize>())
    });
    Some(value(&proof.value)? + steps.sum::<Option<usize>>()? + 4 * proof.path.steps().len())
}

fn digests(count: usize) -> usize {
    32 * count
}

fn values<'a>(all: impl IntoIterator<Item = &'a ProofValue<TreeHash>>) -> Option<usize> {
    all.into_iter().map(value).sum()
}

fn entries(entries: &BTreeMap<MapKey, ProofValue<TreeHash>>) -> Option<usize> {
    Some(entries.keys().map(key).sum::<Option<usize>>()? + values(entries.values())?)
}

fn value(value: &ProofValue<TreeHash>) -> Option<usize> {
    Some(match value {
        ProofValue::Scalar(_) => 8,
        ProofValue::BytesInline(bytes) => bytes.len(),
        ProofValue::StringInline(string) => string.len(),
        ProofValue::MessageDigest(_) | ProofValue::Stub { .. } | ProofValue::Collection { .. } => {
            digests(1)
        }
        ProofValue::Repeated(entries) => values(entries)?,
        ProofValue::Map(map) => entries(map)?,
        _ => return None,
    })
}

fn key(key: &MapKey) -> Option<usize> {
    match key {
        MapKey::Bool(_) | MapKey::Int(_) | MapKey::Uint(_) => Some(8),
        MapKey::String(string) => Some(string.len()),
        _ => None,
    }
}

fn siblings(siblings: &CollectionSiblings<TreeHash>) -> Option<usize> {
    Some(match siblings {
        CollectionSiblings::None => 0,
        CollectionSiblings::Repeated { prefix, suffix } => values(prefix)? + values(suffix)?,
        CollectionSiblings::Map { entries: map } => entries(map)?,
        CollectionSiblings::Collection(path) => {
            let levels = path.levels.iter().map(CollectionLevel::len);
            values(&path.chunk_before)? + values(&path.chunk_after)? + digests(levels.sum())
        }
        CollectionSiblings::MapEntries { before, after } => digests(before.len() + after.len()),
        _ => return None,
    })
}
