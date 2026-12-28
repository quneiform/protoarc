// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! `#![no_std]` Cut commitment (`protoarc.cut.v1`) and Cut-bound derived index verifiers for
//! $O(\log K)$ indexed inclusion, indexed absence (matched negative proofs), windowed washout,
//! and incremental Cut-to-Cut transition verification.

#[cfg(feature = "alloc")]
use alloc::vec::Vec;

#[cfg(feature = "alloc")]
use crate::chunk::ChunkTreeConfig;
use crate::codec::validate_digest;
use crate::error::RuleError;
#[cfg(feature = "blake3")]
use crate::hasher::Blake3Hasher;
#[cfg(feature = "keccak256")]
use crate::hasher::Keccak256Hasher;
use crate::hasher::{HasherSink, RuleHasher, Sha256Hasher};
#[cfg(feature = "alloc")]
use crate::proof::{
    FieldByteRangeProof, FieldProof, MapFieldAbsenceProof, ProofValue, WitnessNode,
    try_convert_field_proof_for, try_convert_map_field_absence_for, try_convert_witness_node_for,
    verify_and_update_batch, verify_and_update_batch_sha256, verify_field_byte_range_proof_with,
    verify_map_field_absence_with, verify_proof_with,
};
use crate::types::{AlgorithmId, TreeHash};
#[cfg(feature = "alloc")]
use crate::types::{FieldPath, MapKey, PathStep, RedactionMode, Scalar};
use crate::varint::write_varint_u64;
use crate::view::ByteSink;

/// Domain-separation tag for `CutCommitment` (`"protoarc.cut.v1"`).
pub const TAG_CUT_V1: &[u8] = b"protoarc.cut.v1";

/// Field numbers of the canonical `ProtoArc` representation of a Cut's derived index directory:
/// - Root message field `1` (`indexes`): `map<string, DerivedIndexBucket>` keyed by `index_name`
/// - `DerivedIndexBucket` field `1` (`entries`): `map<string, ConceptIndexEntry>` keyed by `concept_key`
/// - `ConceptIndexEntry` field `1` (`count`): `uint64` (`>= 1`; zero-count concepts are omitted)
/// - `ConceptIndexEntry` field `2` (`intervals_packed`): `bytes` (sorted, disjoint, coalesced `(lo: u64 LE, hi: u64 LE)` pairs)
/// - `ConceptIndexEntry` field `3` (`min_ordinal`): `uint64` (optional rollup bound)
/// - `ConceptIndexEntry` field `4` (`max_ordinal`): `uint64` (optional rollup bound)
pub const DERIVED_INDEX_DIR_FIELD: u32 = 1;
pub const DERIVED_INDEX_ENTRIES_FIELD: u32 = 1;
pub const CONCEPT_ENTRY_COUNT_FIELD: u32 = 1;
pub const CONCEPT_ENTRY_INTERVALS_FIELD: u32 = 2;
pub const CONCEPT_ENTRY_MIN_ORDINAL_FIELD: u32 = 3;
pub const CONCEPT_ENTRY_MAX_ORDINAL_FIELD: u32 = 4;

/// Domain-separated commitment binding a Cut's sequence number, primary `state_root`,
/// `derived_index_root`, and `schema_digest` under [`TAG_CUT_V1`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct CutCommitment<D = TreeHash> {
    pub cut_sequence: u64,
    pub state_root: D,
    pub derived_index_root: D,
    pub schema_digest: [u8; 32],
}

/// Compute the [`TAG_CUT_V1`] commitment digest under any [`RuleHasher`].
pub fn compute_cut_commitment_with<H: RuleHasher>(
    cut: &CutCommitment<H::Digest>,
) -> Result<H::Digest, RuleError>
where
    H::Digest: AsRef<[u8]> + Copy,
{
    validate_digest(cut.state_root, H::ALGORITHM_ID)?;
    validate_digest(cut.derived_index_root, H::ALGORITHM_ID)?;
    let mut sink = HasherSink::<H>::new();
    sink.write(TAG_CUT_V1)?;
    write_varint_u64(cut.cut_sequence, &mut sink)?;
    sink.write(cut.state_root.as_ref())?;
    sink.write(cut.derived_index_root.as_ref())?;
    sink.write(&cut.schema_digest)?;
    Ok(sink.finalize())
}

/// Compute the [`TAG_CUT_V1`] commitment [`TreeHash`] (SHA-256, BLAKE3, or Keccak-256,
/// selected by `cut.state_root.algorithm_id()`, which must match `cut.derived_index_root`).
pub fn compute_cut_commitment(cut: &CutCommitment<TreeHash>) -> Result<TreeHash, RuleError> {
    let alg = cut.state_root.algorithm_id();
    if cut.derived_index_root.algorithm_id() != alg {
        return Err(RuleError::InvalidAlgorithmId(
            cut.derived_index_root.algorithm_id().as_u8(),
        ));
    }
    let raw = CutCommitment {
        cut_sequence: cut.cut_sequence,
        state_root: *cut.state_root.as_bytes(),
        derived_index_root: *cut.derived_index_root.as_bytes(),
        schema_digest: cut.schema_digest,
    };
    let digest = match alg {
        AlgorithmId::SHA256 => compute_cut_commitment_with::<Sha256Hasher>(&raw)?,
        #[cfg(feature = "blake3")]
        AlgorithmId::BLAKE3 => compute_cut_commitment_with::<Blake3Hasher>(&raw)?,
        #[cfg(feature = "keccak256")]
        AlgorithmId::KECCAK256 => compute_cut_commitment_with::<Keccak256Hasher>(&raw)?,
        _ => return Err(RuleError::InvalidAlgorithmId(alg.as_u8())),
    };
    Ok(TreeHash::with_algorithm_id(alg, digest))
}

/// `#![no_std]` witness proving that `concept_key` has zero occurrences intersecting the inclusive
/// ordinal/date window `[window_start, window_end]` at a committed Cut.
#[cfg(feature = "alloc")]
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum CutWindowedWashoutProof<D = TreeHash> {
    /// `concept_key` has zero occurrences anywhere in the record (or `index_name` itself is empty).
    ConceptAbsent(MapFieldAbsenceProof<D>),
    /// `concept_key` has historical occurrences, and its inline packed sorted coalesced interval
    /// list `intervals_packed` contains zero intervals intersecting `[window_start, window_end]`.
    DisjointIntervals(FieldProof<D>),
    /// `concept_key` has a large (> `inline_bytes_threshold`) chunked `intervals_packed` array,
    /// and `range_proof` opens a 16-byte-aligned sub-slice of consecutive intervals bracketing
    /// `[window_start, window_end]` (or the first/last interval when the window falls entirely
    /// before/after all recorded history) without disclosing the remaining intervals.
    DisjointIntervalRange(FieldByteRangeProof<D>),
}

/// Build the canonical `FieldPath` to `ConceptIndexEntry.count` for `(index_name, concept_key)`.
#[cfg(feature = "alloc")]
pub fn derived_index_count_path(index_name: &str, concept_key: &str) -> FieldPath {
    FieldPath::new(alloc::vec![
        PathStep::key(DERIVED_INDEX_DIR_FIELD, MapKey::String(index_name.into())),
        PathStep::key(
            DERIVED_INDEX_ENTRIES_FIELD,
            MapKey::String(concept_key.into()),
        ),
        PathStep::field(CONCEPT_ENTRY_COUNT_FIELD),
    ])
}

/// Build the canonical `FieldPath` to `ConceptIndexEntry.intervals_packed` for `(index_name, concept_key)`.
#[cfg(feature = "alloc")]
pub fn derived_index_intervals_path(index_name: &str, concept_key: &str) -> FieldPath {
    FieldPath::new(alloc::vec![
        PathStep::key(DERIVED_INDEX_DIR_FIELD, MapKey::String(index_name.into())),
        PathStep::key(
            DERIVED_INDEX_ENTRIES_FIELD,
            MapKey::String(concept_key.into()),
        ),
        PathStep::field(CONCEPT_ENTRY_INTERVALS_FIELD),
    ])
}

/// Build the canonical `FieldPath` to `DerivedIndexBucket.entries` map for `index_name`.
#[cfg(feature = "alloc")]
pub fn derived_index_entries_map_path(index_name: &str) -> FieldPath {
    FieldPath::new(alloc::vec![
        PathStep::key(DERIVED_INDEX_DIR_FIELD, MapKey::String(index_name.into())),
        PathStep::field(DERIVED_INDEX_ENTRIES_FIELD),
    ])
}

/// Verify in `#![no_std]` that `expected_cut_digest` authenticates `cut` AND `count_proof` proves
/// `concept_key` appears at least `min_count` (`>= 1`) times in `index_name`, returning the exact
/// verified count on success.
#[cfg(feature = "alloc")]
pub fn verify_cut_indexed_inclusion(
    expected_cut_digest: TreeHash,
    cut: &CutCommitment<TreeHash>,
    index_name: &str,
    concept_key: &str,
    min_count: u64,
    count_proof: &FieldProof<TreeHash>,
    cfg: &ChunkTreeConfig,
) -> Option<u64> {
    if min_count == 0 {
        return None;
    }
    let committed = compute_cut_commitment(cut).ok()?;
    if committed != expected_cut_digest {
        return None;
    }
    if count_proof.path != derived_index_count_path(index_name, concept_key) {
        return None;
    }
    if !crate::proof::verify_proof(
        cut.derived_index_root,
        count_proof,
        cfg,
        RedactionMode::None,
    ) {
        return None;
    }
    match count_proof.value {
        ProofValue::Scalar(Scalar::Uint64(c)) if c >= min_count => Some(c),
        _ => None,
    }
}

/// Generic [`RuleHasher`] counterpart to [`verify_cut_indexed_inclusion`].
#[cfg(feature = "alloc")]
pub fn verify_cut_indexed_inclusion_with<H: RuleHasher>(
    expected_cut_digest: H::Digest,
    cut: &CutCommitment<H::Digest>,
    index_name: &str,
    concept_key: &str,
    min_count: u64,
    count_proof: &FieldProof<H::Digest>,
    cfg: &ChunkTreeConfig,
) -> Option<u64>
where
    H::Digest: AsRef<[u8]> + Copy,
{
    if min_count == 0 {
        return None;
    }
    let committed = compute_cut_commitment_with::<H>(cut).ok()?;
    if committed != expected_cut_digest {
        return None;
    }
    if count_proof.path != derived_index_count_path(index_name, concept_key) {
        return None;
    }
    if !verify_proof_with::<H>(
        cut.derived_index_root,
        count_proof,
        cfg,
        RedactionMode::None,
    ) {
        return None;
    }
    match count_proof.value {
        ProofValue::Scalar(Scalar::Uint64(c)) if c >= min_count => Some(c),
        _ => None,
    }
}

/// Verify in `#![no_std]` that `expected_cut_digest` authenticates `cut` AND `absence_proof`
/// proves `concept_key` has zero occurrences in `index_name` in $O(\log_{16} C)$ hashes without
/// scanning raw collection entries.
#[cfg(feature = "alloc")]
pub fn verify_cut_indexed_absence(
    expected_cut_digest: TreeHash,
    cut: &CutCommitment<TreeHash>,
    index_name: &str,
    concept_key: &str,
    absence_proof: &MapFieldAbsenceProof<TreeHash>,
    cfg: &ChunkTreeConfig,
) -> bool {
    let Ok(committed) = compute_cut_commitment(cut) else {
        return false;
    };
    if committed != expected_cut_digest {
        return false;
    }
    if !absence_proof_targets_concept(absence_proof, index_name, concept_key) {
        return false;
    }
    crate::proof::verify_map_field_absence(cut.derived_index_root, absence_proof, cfg)
}

/// Generic [`RuleHasher`] counterpart to [`verify_cut_indexed_absence`].
#[cfg(feature = "alloc")]
pub fn verify_cut_indexed_absence_with<H: RuleHasher>(
    expected_cut_digest: H::Digest,
    cut: &CutCommitment<H::Digest>,
    index_name: &str,
    concept_key: &str,
    absence_proof: &MapFieldAbsenceProof<H::Digest>,
    cfg: &ChunkTreeConfig,
) -> bool
where
    H::Digest: AsRef<[u8]> + Copy,
{
    let Ok(committed) = compute_cut_commitment_with::<H>(cut) else {
        return false;
    };
    if committed != expected_cut_digest {
        return false;
    }
    if !absence_proof_targets_concept(absence_proof, index_name, concept_key) {
        return false;
    }
    verify_map_field_absence_with::<H>(cut.derived_index_root, absence_proof, cfg)
}

#[cfg(feature = "alloc")]
fn absence_proof_targets_concept<D>(
    proof: &MapFieldAbsenceProof<D>,
    index_name: &str,
    concept_key: &str,
) -> bool {
    let entries_map_path = derived_index_entries_map_path(index_name);
    let dir_map_path = FieldPath::fields(&[DERIVED_INDEX_DIR_FIELD]);
    let index_mk = MapKey::String(index_name.into());
    let concept_mk = MapKey::String(concept_key.into());

    match proof {
        MapFieldAbsenceProof::FieldAbsent {
            parent_path,
            field_number,
            ..
        } => {
            // Either the entire `indexes` directory (field 1 at root) is empty, OR
            // `DerivedIndexBucket.entries` (field 1 under `[key(1, index_name)]`) is empty.
            (parent_path.is_empty() && *field_number == DERIVED_INDEX_DIR_FIELD)
                || (*parent_path
                    == FieldPath::new(alloc::vec![PathStep::key(
                        DERIVED_INDEX_DIR_FIELD,
                        index_mk
                    )])
                    && *field_number == DERIVED_INDEX_ENTRIES_FIELD)
        }
        MapFieldAbsenceProof::EntryAbsent {
            path_to_map,
            target_key,
            ..
        } => {
            (*path_to_map == entries_map_path && *target_key == concept_mk)
                || (*path_to_map == dir_map_path && *target_key == index_mk)
        }
        MapFieldAbsenceProof::MapCollectionAbsent {
            path_to_map, proof, ..
        } => {
            let proved_key = match proof {
                crate::proof::KeyedMapAbsenceProof::Empty => None,
                crate::proof::KeyedMapAbsenceProof::EmptySlot { key, .. }
                | crate::proof::KeyedMapAbsenceProof::LeafMismatch { key, .. } => Some(key),
            };
            (*path_to_map == entries_map_path && proved_key.is_none_or(|k| *k == concept_mk))
                || (*path_to_map == dir_map_path && proved_key.is_none_or(|k| *k == index_mk))
        }
    }
}

/// Validate a packed `(lo: u64 LE, hi: u64 LE)` interval slice as non-empty, strictly sorted,
/// disjoint, and coalesced (`lo <= hi` and `prev_hi < lo`, with `prev_hi.saturating_add(1) < lo`).
#[cfg(feature = "alloc")]
pub fn validate_packed_intervals(packed: &[u8]) -> Option<usize> {
    if packed.is_empty() || !packed.len().is_multiple_of(16) {
        return None;
    }
    let count = packed.len() / 16;
    let mut prev_hi: Option<u64> = None;
    for chunk in packed.as_chunks::<16>().0 {
        let lo = u64::from_le_bytes(chunk[0..8].try_into().ok()?);
        let hi = u64::from_le_bytes(chunk[8..16].try_into().ok()?);
        if lo > hi {
            return None;
        }
        if let Some(ph) = prev_hi
            && lo <= ph.saturating_add(1)
        {
            return None;
        }
        prev_hi = Some(hi);
    }
    Some(count)
}

#[cfg(feature = "alloc")]
fn decode_interval_at(packed: &[u8], idx: usize) -> (u64, u64) {
    let base = idx * 16;
    let lo = u64::from_le_bytes(packed[base..base + 8].try_into().unwrap());
    let hi = u64::from_le_bytes(packed[base + 8..base + 16].try_into().unwrap());
    (lo, hi)
}

/// Verify in `#![no_std]` that `concept_key` has **zero** occurrences intersecting the inclusive
/// washout/lookback window `[window_start, window_end]` at `cut`.
#[cfg(feature = "alloc")]
#[allow(clippy::too_many_arguments)]
pub fn verify_cut_windowed_washout(
    expected_cut_digest: TreeHash,
    cut: &CutCommitment<TreeHash>,
    index_name: &str,
    concept_key: &str,
    window_start: u64,
    window_end: u64,
    proof: &CutWindowedWashoutProof<TreeHash>,
    cfg: &ChunkTreeConfig,
) -> bool {
    if window_start > window_end {
        return false;
    }
    match proof {
        CutWindowedWashoutProof::ConceptAbsent(abs) => {
            verify_cut_indexed_absence(expected_cut_digest, cut, index_name, concept_key, abs, cfg)
        }
        CutWindowedWashoutProof::DisjointIntervals(fp) => {
            let Ok(committed) = compute_cut_commitment(cut) else {
                return false;
            };
            if committed != expected_cut_digest
                || fp.path != derived_index_intervals_path(index_name, concept_key)
                || !crate::proof::verify_proof(cut.derived_index_root, fp, cfg, RedactionMode::None)
            {
                return false;
            }
            let ProofValue::BytesInline(ref packed) = fp.value else {
                return false;
            };
            check_complete_intervals_disjoint(packed, window_start, window_end)
        }
        CutWindowedWashoutProof::DisjointIntervalRange(rp) => {
            let Ok(committed) = compute_cut_commitment(cut) else {
                return false;
            };
            if committed != expected_cut_digest
                || rp.field_proof.path != derived_index_intervals_path(index_name, concept_key)
                || !crate::proof::verify_field_byte_range_proof(
                    cut.derived_index_root,
                    rp,
                    cfg,
                    RedactionMode::None,
                )
            {
                return false;
            }
            check_ranged_intervals_bracket_window(rp, window_start, window_end)
        }
    }
}

/// Generic [`RuleHasher`] counterpart to [`verify_cut_windowed_washout`].
#[cfg(feature = "alloc")]
#[allow(clippy::too_many_arguments)]
pub fn verify_cut_windowed_washout_with<H: RuleHasher>(
    expected_cut_digest: H::Digest,
    cut: &CutCommitment<H::Digest>,
    index_name: &str,
    concept_key: &str,
    window_start: u64,
    window_end: u64,
    proof: &CutWindowedWashoutProof<H::Digest>,
    cfg: &ChunkTreeConfig,
) -> bool
where
    H::Digest: AsRef<[u8]> + Copy,
{
    if window_start > window_end {
        return false;
    }
    match proof {
        CutWindowedWashoutProof::ConceptAbsent(abs) => verify_cut_indexed_absence_with::<H>(
            expected_cut_digest,
            cut,
            index_name,
            concept_key,
            abs,
            cfg,
        ),
        CutWindowedWashoutProof::DisjointIntervals(fp) => {
            let Ok(committed) = compute_cut_commitment_with::<H>(cut) else {
                return false;
            };
            if committed != expected_cut_digest
                || fp.path != derived_index_intervals_path(index_name, concept_key)
                || !verify_proof_with::<H>(cut.derived_index_root, fp, cfg, RedactionMode::None)
            {
                return false;
            }
            let ProofValue::BytesInline(ref packed) = fp.value else {
                return false;
            };
            check_complete_intervals_disjoint(packed, window_start, window_end)
        }
        CutWindowedWashoutProof::DisjointIntervalRange(rp) => {
            let Ok(committed) = compute_cut_commitment_with::<H>(cut) else {
                return false;
            };
            if committed != expected_cut_digest
                || rp.field_proof.path != derived_index_intervals_path(index_name, concept_key)
                || !verify_field_byte_range_proof_with::<H>(
                    cut.derived_index_root,
                    rp,
                    cfg,
                    RedactionMode::None,
                )
            {
                return false;
            }
            check_ranged_intervals_bracket_window(rp, window_start, window_end)
        }
    }
}

#[cfg(feature = "alloc")]
fn check_complete_intervals_disjoint(packed: &[u8], window_start: u64, window_end: u64) -> bool {
    let Some(count) = validate_packed_intervals(packed) else {
        return false;
    };
    // Binary search for the first interval with `hi >= window_start`.
    let mut lo_idx = 0usize;
    let mut hi_idx = count;
    while lo_idx < hi_idx {
        let mid = lo_idx + (hi_idx - lo_idx) / 2;
        let (_, hi) = decode_interval_at(packed, mid);
        if hi < window_start {
            lo_idx = mid + 1;
        } else {
            hi_idx = mid;
        }
    }
    if lo_idx < count {
        let (lo, _) = decode_interval_at(packed, lo_idx);
        if lo <= window_end {
            return false;
        }
    }
    true
}

#[cfg(feature = "alloc")]
fn check_ranged_intervals_bracket_window<D>(
    rp: &FieldByteRangeProof<D>,
    window_start: u64,
    window_end: u64,
) -> bool {
    let total = rp.range_proof.total_len;
    if total == 0 || !total.is_multiple_of(16) {
        return false;
    }
    let req_start = rp.range_proof.requested.start;
    let Some(req_end) = rp.range_proof.requested.end else {
        return false;
    };
    if req_start >= req_end
        || req_end > total
        || !req_start.is_multiple_of(16)
        || !req_end.is_multiple_of(16)
    {
        return false;
    }
    let Ok(slice) = rp.range_proof.extract_bytes() else {
        return false;
    };
    let Some(n) = validate_packed_intervals(&slice) else {
        return false;
    };
    // Because the full committed array is sorted and disjoint:
    // - If `req_start == 0` and the very first interval `[lo_0, hi_0]` has `lo_0 > window_end`,
    //   all intervals are strictly after `window_end`!
    // - If `req_end == total` and the very last interval `[lo_{n-1}, hi_{n-1}]` has
    //   `hi_{n-1} < window_start`, all intervals are strictly before `window_start`!
    // - Otherwise, the opened slice must contain an adjacent pair `(i, i + 1)` with
    //   `hi_i < window_start` and `lo_{i+1} > window_end`, proving no interval in the sorted
    //   array can fall inside `[window_start, window_end]`!
    let (first_lo, _) = decode_interval_at(&slice, 0);
    if req_start == 0 && first_lo > window_end {
        return true;
    }
    let (_, last_hi) = decode_interval_at(&slice, n - 1);
    if req_end == total && last_hi < window_start {
        return true;
    }
    for i in 0..n.saturating_sub(1) {
        let (_, left_hi) = decode_interval_at(&slice, i);
        let (right_lo, _) = decode_interval_at(&slice, i + 1);
        if left_hi < window_start && right_lo > window_end {
            return true;
        }
    }
    false
}

/// Verify an authenticated SHA-256 Cut-to-Cut state + derived-index transition (`prev_cut -> next_cut`).
#[cfg(feature = "alloc")]
pub fn verify_cut_derived_index_transition_sha256(
    expected_prev_cut_digest: TreeHash,
    prev_cut: &CutCommitment<TreeHash>,
    next_cut: &CutCommitment<TreeHash>,
    state_witness: &WitnessNode<TreeHash>,
    derived_index_witness: &WitnessNode<TreeHash>,
    cfg: &ChunkTreeConfig,
) -> Result<TreeHash, RuleError> {
    if compute_cut_commitment(prev_cut)? != expected_prev_cut_digest {
        return Err(RuleError::WitnessMismatch);
    }
    if next_cut.cut_sequence != prev_cut.cut_sequence.saturating_add(1)
        || next_cut.schema_digest != prev_cut.schema_digest
    {
        return Err(RuleError::WitnessMismatch);
    }
    let computed_next_state =
        verify_and_update_batch_sha256(prev_cut.state_root, state_witness, cfg)?;
    if computed_next_state != next_cut.state_root {
        return Err(RuleError::WitnessMismatch);
    }
    let computed_next_index =
        verify_and_update_batch_sha256(prev_cut.derived_index_root, derived_index_witness, cfg)?;
    if computed_next_index != next_cut.derived_index_root {
        return Err(RuleError::WitnessMismatch);
    }
    compute_cut_commitment(next_cut)
}

/// Self-contained `#![no_std]` Cut-to-Cut state and derived-index transition witness
/// (`S0 -> S1`, `I0 -> I1`, plus optional authenticated pre/post reads and absence preconditions).
///
/// Designed as the canonical zero-serde input to zkVM guest verifiers (Jolt Whiteout, Open
/// Magnetar, RISC Zero) and [`protoarc-wasm`](https://docs.rs/protoarc-wasm).
#[cfg(feature = "alloc")]
#[derive(Debug, Clone, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct CutTransitionWitness<D = TreeHash> {
    pub prev_cut: CutCommitment<D>,
    pub next_cut: CutCommitment<D>,
    pub state_witness: WitnessNode<D>,
    pub derived_index_witness: WitnessNode<D>,
    /// Optional read-set proofs authenticated against `prev_cut.state_root`.
    pub pre_state_reads: Vec<FieldProof<D>>,
    /// Optional post-state proofs authenticated against `next_cut.state_root`.
    pub post_state_reads: Vec<FieldProof<D>>,
    /// Optional derived-index proofs authenticated against `prev_cut.derived_index_root`.
    pub pre_index_reads: Vec<FieldProof<D>>,
    /// Optional derived-index proofs authenticated against `next_cut.derived_index_root`.
    pub post_index_reads: Vec<FieldProof<D>>,
    /// Optional negative preconditions authenticated against `prev_cut.derived_index_root`.
    pub pre_index_absences: Vec<MapFieldAbsenceProof<D>>,
}

#[cfg(feature = "alloc")]
impl<D> CutTransitionWitness<D> {
    /// Construct a minimal transition witness with no extra read or absence preconditions.
    pub fn new(
        prev_cut: CutCommitment<D>,
        next_cut: CutCommitment<D>,
        state_witness: WitnessNode<D>,
        derived_index_witness: WitnessNode<D>,
    ) -> Self {
        Self {
            prev_cut,
            next_cut,
            state_witness,
            derived_index_witness,
            pre_state_reads: Vec::new(),
            post_state_reads: Vec::new(),
            pre_index_reads: Vec::new(),
            post_index_reads: Vec::new(),
            pre_index_absences: Vec::new(),
        }
    }

    pub fn with_pre_state_read(mut self, proof: FieldProof<D>) -> Self {
        self.pre_state_reads.push(proof);
        self
    }

    pub fn with_post_state_read(mut self, proof: FieldProof<D>) -> Self {
        self.post_state_reads.push(proof);
        self
    }

    pub fn with_pre_index_read(mut self, proof: FieldProof<D>) -> Self {
        self.pre_index_reads.push(proof);
        self
    }

    pub fn with_post_index_read(mut self, proof: FieldProof<D>) -> Self {
        self.post_index_reads.push(proof);
        self
    }

    pub fn with_pre_index_absence(mut self, proof: MapFieldAbsenceProof<D>) -> Self {
        self.pre_index_absences.push(proof);
        self
    }
}

/// Public commitment journal emitted after verifying a [`CutTransitionWitness`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct CutTransitionJournal<D = TreeHash> {
    pub prev_cut_digest: D,
    pub next_cut_digest: D,
    pub prev_cut_sequence: u64,
    pub next_cut_sequence: u64,
    pub schema_digest: [u8; 32],
}

impl CutTransitionJournal<[u8; 32]> {
    /// Tag the raw `[u8; 32]` Cut digests with `alg` so the journal can be encoded via
    /// [`CutTransitionJournal::to_wire_bytes`] or compared with host [`TreeHash`] digests.
    pub const fn into_tree_hash(self, alg: AlgorithmId) -> CutTransitionJournal<TreeHash> {
        CutTransitionJournal {
            prev_cut_digest: TreeHash::with_algorithm_id(alg, self.prev_cut_digest),
            next_cut_digest: TreeHash::with_algorithm_id(alg, self.next_cut_digest),
            prev_cut_sequence: self.prev_cut_sequence,
            next_cut_sequence: self.next_cut_sequence,
            schema_digest: self.schema_digest,
        }
    }
}

/// Convert a [`TreeHash`]-tagged [`CutTransitionWitness`] into raw `[u8; 32]` digests verified
/// against `alg` so any [`RuleHasher<Digest = [u8; 32]>`] zkVM guest can run directly on it.
#[cfg(feature = "alloc")]
pub fn convert_cut_transition_witness_for(
    witness: &CutTransitionWitness<TreeHash>,
    alg: AlgorithmId,
) -> Result<CutTransitionWitness<[u8; 32]>, RuleError> {
    let conv_hash = |h: TreeHash| -> Result<[u8; 32], RuleError> {
        if h.algorithm_id() != alg {
            return Err(RuleError::InvalidAlgorithmId(h.algorithm_id().as_u8()));
        }
        Ok(*h.as_bytes())
    };
    let prev_cut = CutCommitment {
        cut_sequence: witness.prev_cut.cut_sequence,
        state_root: conv_hash(witness.prev_cut.state_root)?,
        derived_index_root: conv_hash(witness.prev_cut.derived_index_root)?,
        schema_digest: witness.prev_cut.schema_digest,
    };
    let next_cut = CutCommitment {
        cut_sequence: witness.next_cut.cut_sequence,
        state_root: conv_hash(witness.next_cut.state_root)?,
        derived_index_root: conv_hash(witness.next_cut.derived_index_root)?,
        schema_digest: witness.next_cut.schema_digest,
    };
    Ok(CutTransitionWitness {
        prev_cut,
        next_cut,
        state_witness: try_convert_witness_node_for(&witness.state_witness, alg)?,
        derived_index_witness: try_convert_witness_node_for(&witness.derived_index_witness, alg)?,
        pre_state_reads: witness
            .pre_state_reads
            .iter()
            .map(|p| try_convert_field_proof_for(p, alg))
            .collect::<Result<Vec<_>, _>>()?,
        post_state_reads: witness
            .post_state_reads
            .iter()
            .map(|p| try_convert_field_proof_for(p, alg))
            .collect::<Result<Vec<_>, _>>()?,
        pre_index_reads: witness
            .pre_index_reads
            .iter()
            .map(|p| try_convert_field_proof_for(p, alg))
            .collect::<Result<Vec<_>, _>>()?,
        post_index_reads: witness
            .post_index_reads
            .iter()
            .map(|p| try_convert_field_proof_for(p, alg))
            .collect::<Result<Vec<_>, _>>()?,
        pre_index_absences: witness
            .pre_index_absences
            .iter()
            .map(|p| try_convert_map_field_absence_for(p, alg))
            .collect::<Result<Vec<_>, _>>()?,
    })
}

/// Verify a [`CutTransitionWitness`] under any [`RuleHasher`] `H` (including zkVM SHA-256
/// precompile hashers) and return its authenticated [`CutTransitionJournal`].
///
/// Authenticates:
/// 1. Monotonic `cut_sequence` (`prev + 1`, non-overflowing) and unchanged `schema_digest`.
/// 2. State transition `prev_cut.state_root -> next_cut.state_root` via `state_witness`
///    (including sparse `Radix16V1` `MerkleMap` updates).
/// 3. Derived-index transition `prev_cut.derived_index_root -> next_cut.derived_index_root`
///    via `derived_index_witness`.
/// 4. Every attached `pre_state_reads`, `post_state_reads`, `pre_index_reads`,
///    `post_index_reads`, and `pre_index_absences` witness against its committed root.
#[cfg(feature = "alloc")]
pub fn verify_cut_transition_with<H: RuleHasher>(
    witness: &CutTransitionWitness<H::Digest>,
    cfg: &ChunkTreeConfig,
) -> Result<CutTransitionJournal<H::Digest>, RuleError>
where
    H::Digest: AsRef<[u8]> + Copy,
{
    verify_cut_transition_with_rule::<H, _>(witness, cfg, |_| true)
}

/// Verify a [`CutTransitionWitness`] under `H` AND enforce an application-specific transition
/// predicate `rule` over the cryptographically authenticated witness before emitting the journal.
#[cfg(feature = "alloc")]
pub fn verify_cut_transition_with_rule<H: RuleHasher, F>(
    witness: &CutTransitionWitness<H::Digest>,
    cfg: &ChunkTreeConfig,
    rule: F,
) -> Result<CutTransitionJournal<H::Digest>, RuleError>
where
    H::Digest: AsRef<[u8]> + Copy,
    F: FnOnce(&CutTransitionWitness<H::Digest>) -> bool,
{
    let expected_next_seq = witness
        .prev_cut
        .cut_sequence
        .checked_add(1)
        .ok_or(RuleError::WitnessMismatch)?;
    if witness.next_cut.cut_sequence != expected_next_seq
        || witness.next_cut.schema_digest != witness.prev_cut.schema_digest
    {
        return Err(RuleError::WitnessMismatch);
    }

    let prev_cut_digest = compute_cut_commitment_with::<H>(&witness.prev_cut)?;

    let computed_next_state =
        verify_and_update_batch::<H>(witness.prev_cut.state_root, &witness.state_witness, cfg)?;
    if computed_next_state != witness.next_cut.state_root {
        return Err(RuleError::WitnessMismatch);
    }

    let computed_next_index = verify_and_update_batch::<H>(
        witness.prev_cut.derived_index_root,
        &witness.derived_index_witness,
        cfg,
    )?;
    if computed_next_index != witness.next_cut.derived_index_root {
        return Err(RuleError::WitnessMismatch);
    }

    for fp in &witness.pre_state_reads {
        if !verify_proof_with::<H>(witness.prev_cut.state_root, fp, cfg, RedactionMode::None) {
            return Err(RuleError::WitnessMismatch);
        }
    }
    for fp in &witness.post_state_reads {
        if !verify_proof_with::<H>(witness.next_cut.state_root, fp, cfg, RedactionMode::None) {
            return Err(RuleError::WitnessMismatch);
        }
    }
    for fp in &witness.pre_index_reads {
        if !verify_proof_with::<H>(
            witness.prev_cut.derived_index_root,
            fp,
            cfg,
            RedactionMode::None,
        ) {
            return Err(RuleError::WitnessMismatch);
        }
    }
    for fp in &witness.post_index_reads {
        if !verify_proof_with::<H>(
            witness.next_cut.derived_index_root,
            fp,
            cfg,
            RedactionMode::None,
        ) {
            return Err(RuleError::WitnessMismatch);
        }
    }
    for abs in &witness.pre_index_absences {
        if !verify_map_field_absence_with::<H>(witness.prev_cut.derived_index_root, abs, cfg) {
            return Err(RuleError::WitnessMismatch);
        }
    }

    if !rule(witness) {
        return Err(RuleError::WitnessMismatch);
    }

    let next_cut_digest = compute_cut_commitment_with::<H>(&witness.next_cut)?;
    Ok(CutTransitionJournal {
        prev_cut_digest,
        next_cut_digest,
        prev_cut_sequence: witness.prev_cut.cut_sequence,
        next_cut_sequence: witness.next_cut.cut_sequence,
        schema_digest: witness.prev_cut.schema_digest,
    })
}

/// Multi-algorithm convenience verifier for [`CutTransitionWitness<TreeHash>`] (SHA-256, BLAKE3,
/// or Keccak-256, selected by `witness.prev_cut.state_root.algorithm_id()`).
#[cfg(feature = "alloc")]
pub fn verify_cut_transition(
    witness: &CutTransitionWitness<TreeHash>,
    cfg: &ChunkTreeConfig,
) -> Result<CutTransitionJournal<TreeHash>, RuleError> {
    verify_cut_transition_with_rule_tree(witness, cfg, |_| true)
}

/// Multi-algorithm convenience verifier for [`CutTransitionWitness<TreeHash>`] with an
/// application-specific predicate `rule`.
#[cfg(feature = "alloc")]
pub fn verify_cut_transition_with_rule_tree<F>(
    witness: &CutTransitionWitness<TreeHash>,
    cfg: &ChunkTreeConfig,
    rule: F,
) -> Result<CutTransitionJournal<TreeHash>, RuleError>
where
    F: FnOnce(&CutTransitionWitness<[u8; 32]>) -> bool,
{
    let alg = witness.prev_cut.state_root.algorithm_id();
    let converted = convert_cut_transition_witness_for(witness, alg)?;
    let j = match alg {
        AlgorithmId::SHA256 => {
            verify_cut_transition_with_rule::<Sha256Hasher, _>(&converted, cfg, rule)?
        }
        #[cfg(feature = "blake3")]
        AlgorithmId::BLAKE3 => {
            verify_cut_transition_with_rule::<Blake3Hasher, _>(&converted, cfg, rule)?
        }
        #[cfg(feature = "keccak256")]
        AlgorithmId::KECCAK256 => {
            verify_cut_transition_with_rule::<Keccak256Hasher, _>(&converted, cfg, rule)?
        }
        _ => return Err(RuleError::InvalidAlgorithmId(alg.as_u8())),
    };
    Ok(CutTransitionJournal {
        prev_cut_digest: TreeHash::with_algorithm_id(alg, j.prev_cut_digest),
        next_cut_digest: TreeHash::with_algorithm_id(alg, j.next_cut_digest),
        prev_cut_sequence: j.prev_cut_sequence,
        next_cut_sequence: j.next_cut_sequence,
        schema_digest: j.schema_digest,
    })
}
