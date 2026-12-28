// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Minimal `#![no_std]` zero-serde zkVM guest verifier for an authenticated ProtoArc Cut
//! transition (`S0 -> S1`, derived index `I0 -> I1`, and append-only domain invariant).
//!
//! This library crate depends **only** on `protoarc-rule` (`default-features = false, features =
//! ["alloc"]`) — zero `std`, zero `serde`, zero `postcard`, and zero zkVM crate dependencies.
//! Any zkVM (Jolt Whiteout, Open Magnetar, RISC Zero) plugs in its SHA-256 precompile via the
//! 8-line [`RuleHasher`] trait and calls [`verify_ledger_append_transition`].

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::vec;
use alloc::vec::Vec;

use protoarc_rule::{
    ChunkTreeConfig, CutTransitionWitness, DERIVED_INDEX_DIR_FIELD, DERIVED_INDEX_ENTRIES_FIELD,
    FieldPath, MapFieldAbsenceProof, MapKey, PathStep, ProofValue, RuleError, RuleHasher, Scalar,
    WitnessFieldEdit, WitnessMapEdit, derived_index_count_path, derived_index_entries_map_path,
    verify_cut_transition_wire_with_rule,
};

/// Field number on the root ledger state message holding `map<string, Record>` (`Radix16V1`).
pub const STATE_RECORDS_FIELD: u32 = 1;
/// Field number inside `Record` holding the indexed category string.
pub const RECORD_CATEGORY_FIELD: u32 = 1;
/// Field number inside `Record` holding the amount (`uint64`).
pub const RECORD_AMOUNT_FIELD: u32 = 2;
/// Logical name of the `CumulativeCount` derived index maintained alongside state.
pub const CATEGORY_INDEX_NAME: &str = "by_category";

/// Verify a single-record append Cut transition (`S0 -> S1`, `I0 -> I1`) from canonical wire bytes
/// under any [`RuleHasher`] `H` (including zkVM SHA-256 precompile hashers) and return canonical
/// `protoarc.CutTransitionJournal` wire bytes ready to commit to a zkVM public journal.
///
/// Cryptographically authenticates:
/// 1. `prev_cut.state_root -> next_cut.state_root` via sparse `O(log_16 N)` `Radix16V1` updates.
/// 2. `prev_cut.derived_index_root -> next_cut.derived_index_root` via sparse derived-index updates.
/// 3. Monotonic `cut_sequence` (`prev + 1`) and unchanged `schema_digest`.
/// 4. Append-only state semantics: exactly one new key `K` inserted into `records`, no edits or
///    deletions to existing keys, and `post_state_reads` binds `records[K].category ==
///    expected_category`.
/// 5. Derived-index consistency: only `(CATEGORY_INDEX_NAME, expected_category)` mutates in
///    `I0 -> I1` (or the bucket is initialized on genesis), and `expected_category`'s count
///    advances strictly from `0` (proven absent via `pre_index_absences`) to `1`, or from `c`
///    (proven via `pre_index_reads`) to `c + 1` (proven via `post_index_reads`).
pub fn verify_ledger_append_transition<H: RuleHasher<Digest = [u8; 32]>>(
    witness_bytes: &[u8],
    expected_category: &str,
    cfg: &ChunkTreeConfig,
) -> Result<Vec<u8>, RuleError> {
    let journal = verify_cut_transition_wire_with_rule::<H, _>(witness_bytes, cfg, |w| {
        check_append_invariant(w, expected_category)
    })?;
    Ok(journal.into_tree_hash(H::ALGORITHM_ID).to_wire_bytes())
}

fn check_append_invariant(w: &CutTransitionWitness<[u8; 32]>, expected_category: &str) -> bool {
    // 1. State transition must touch ONLY field 1 (`records`) with exactly one pure insertion.
    if w.state_witness.edited_fields.len() != 1 {
        return false;
    }
    let Some(WitnessFieldEdit::MapCollection { updates }) =
        w.state_witness.edited_fields.get(&STATE_RECORDS_FIELD)
    else {
        return false;
    };
    if updates.len() != 1 || updates[0].old_value.is_some() || updates[0].new_value.is_none() {
        return false;
    }
    let inserted_key = &updates[0].key;

    // 2. Bind the inserted record's `category` field in `S1` to `expected_category`.
    let inserted_cat_path = FieldPath::new(vec![
        PathStep::key(STATE_RECORDS_FIELD, inserted_key.clone()),
        PathStep::field(RECORD_CATEGORY_FIELD),
    ]);
    let category_bound = w.post_state_reads.iter().any(|fp| {
        fp.path == inserted_cat_path
            && matches!(&fp.value, ProofValue::StringInline(s) if s == expected_category)
    });
    if !category_bound {
        return false;
    }

    // 3. Derived-index transition must mutate ONLY `(CATEGORY_INDEX_NAME, expected_category)`
    //    (or create the directory from empty on genesis).
    if !derived_index_only_touches_category(w, expected_category) {
        return false;
    }

    // 4. Post-transition derived index count for `expected_category` must equal `prev_count + 1`.
    let count_path = derived_index_count_path(CATEGORY_INDEX_NAME, expected_category);
    let Some(post_count) = w.post_index_reads.iter().find_map(|fp| {
        (fp.path == count_path)
            .then_some(&fp.value)
            .and_then(extract_u64)
    }) else {
        return false;
    };

    let prev_count = if let Some(c) = w.pre_index_reads.iter().find_map(|fp| {
        (fp.path == count_path)
            .then_some(&fp.value)
            .and_then(extract_u64)
    }) {
        c
    } else if has_category_absence(w, expected_category) {
        0
    } else {
        return false;
    };

    prev_count.checked_add(1) == Some(post_count)
}

fn derived_index_only_touches_category(
    w: &CutTransitionWitness<[u8; 32]>,
    expected_category: &str,
) -> bool {
    if w.derived_index_witness.edited_fields.len() != 1 {
        return false;
    }
    let bucket_key = MapKey::String(CATEGORY_INDEX_NAME.into());
    let category_key = MapKey::String(expected_category.into());
    match w
        .derived_index_witness
        .edited_fields
        .get(&DERIVED_INDEX_DIR_FIELD)
    {
        // Normal transition: `indexes["by_category"].entries[expected_category]` updated alone.
        Some(WitnessFieldEdit::Map { edits, .. }) => {
            if edits.len() != 1 {
                return false;
            }
            match edits.get(&bucket_key) {
                Some(WitnessMapEdit::Descend(bucket_node)) => {
                    if bucket_node.edited_fields.len() != 1 {
                        return false;
                    }
                    matches!(
                        bucket_node.edited_fields.get(&DERIVED_INDEX_ENTRIES_FIELD),
                        Some(WitnessFieldEdit::MapCollection { updates })
                            if updates.len() == 1 && updates[0].key == category_key
                    )
                }
                _ => false,
            }
        }
        // Genesis transition: directory field 1 created from empty (`old == None`) holding solely
        // `CATEGORY_INDEX_NAME` (whose sole entry's count == 1 is bound by `post_index_reads`).
        Some(WitnessFieldEdit::Leaf {
            old: None,
            new: Some(ProofValue::Map(dir_map)),
        }) => dir_map.len() == 1 && dir_map.contains_key(&bucket_key),
        _ => false,
    }
}

fn extract_u64(v: &ProofValue<[u8; 32]>) -> Option<u64> {
    match v {
        ProofValue::Scalar(Scalar::Uint64(n)) => Some(*n),
        _ => None,
    }
}

fn has_category_absence(w: &CutTransitionWitness<[u8; 32]>, category: &str) -> bool {
    let entries_path = derived_index_entries_map_path(CATEGORY_INDEX_NAME);
    let expected_key = MapKey::String(category.into());
    w.pre_index_absences.iter().any(|abs| match abs {
        MapFieldAbsenceProof::FieldAbsent {
            parent_path,
            field_number,
            ..
        } => {
            (parent_path.is_empty() && *field_number == DERIVED_INDEX_DIR_FIELD)
                || *field_number == DERIVED_INDEX_ENTRIES_FIELD
        }
        MapFieldAbsenceProof::EntryAbsent {
            path_to_map,
            target_key,
            ..
        } => *path_to_map == entries_path && *target_key == expected_key,
        MapFieldAbsenceProof::MapCollectionAbsent {
            path_to_map, proof, ..
        } => {
            *path_to_map == entries_path
                && match proof {
                    protoarc_rule::KeyedMapAbsenceProof::Empty => true,
                    protoarc_rule::KeyedMapAbsenceProof::EmptySlot { key, .. }
                    | protoarc_rule::KeyedMapAbsenceProof::LeafMismatch { key, .. } => {
                        *key == expected_key
                    }
                    _ => false,
                }
        }
        _ => false,
    })
}
