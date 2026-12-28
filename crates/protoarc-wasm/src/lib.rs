// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Lightweight WebAssembly and wire verifier for canonical ProtoArc proofs
//! (`proto/protoarc/proof.proto`), including field, byte-range, collection, keyed-map,
//! Cut-indexed, windowed washout, and `CutTransitionWitness` proofs.
//!
//! Depends strictly on `protoarc-rule` (zero `buffa`, zero `prost`, zero filesystem or network
//! I/O). Exposes both a safe Rust byte-slice verification API and a 13-export C-ABI WebAssembly
//! surface on `wasm32` targets.

#![cfg_attr(not(target_arch = "wasm32"), forbid(unsafe_code))]

use protoarc_rule::{
    AlgorithmId, ChunkTreeConfig, ProofEnvelope, RedactionMode, RuleError, TreeHash,
    compute_cut_commitment, decode_byte_range_proof, decode_collection_proof,
    decode_cut_commitment, decode_cut_transition_witness, decode_cut_windowed_washout_proof,
    decode_field_byte_range_proof, decode_field_proof, decode_keyed_map_absence_proof,
    decode_keyed_map_inclusion_proof, decode_map_field_absence_proof, decode_proof_envelope,
    decode_tree_hash_wire, encode_cut_transition_journal, encode_tree_hash_wire,
    verify_byte_range_proof, verify_collection_proof, verify_cut_indexed_absence,
    verify_cut_indexed_inclusion, verify_cut_transition, verify_cut_windowed_washout,
    verify_field_byte_range_proof, verify_keyed_map_absence, verify_keyed_map_inclusion,
    verify_map_field_absence, verify_proof,
};

/// Current C-ABI / WASM linear-memory export version.
pub const WASM_ABI_VERSION: u32 = 1;

/// Verification succeeded: the canonical proof matches the expected root/Cut commitment.
pub const STATUS_VALID: i32 = 0;
/// Decoding succeeded, but cryptographic proof verification failed.
pub const STATUS_INVALID: i32 = 1;
/// Input bytes were malformed or violated canonical proof wire rules.
pub const STATUS_MALFORMED: i32 = -1;
/// Unsupported redaction mode, algorithm, chunk configuration, or envelope kind.
pub const STATUS_UNSUPPORTED: i32 = -2;

/// Decode a root [`TreeHash`] encoded either as 33 raw bytes (`[alg_id, digest[32]]`) or as
/// canonical `protoarc.TreeHash` Protobuf wire bytes.
pub fn decode_root_input(bytes: &[u8]) -> Result<TreeHash, RuleError> {
    if bytes.len() == 33 {
        let alg = AlgorithmId::from_u8(bytes[0])?;
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&bytes[1..33]);
        return Ok(TreeHash::with_algorithm_id(alg, arr));
    }
    decode_tree_hash_wire(bytes)
}

#[cfg(target_arch = "wasm32")]
fn decode_mode(mode_u32: u32) -> Option<RedactionMode> {
    u8::try_from(mode_u32).ok().and_then(RedactionMode::from_u8)
}

#[cfg(target_arch = "wasm32")]
fn decode_chunk_config(
    inline_bytes_threshold: u64,
    chunk_size: u64,
    arity: u32,
) -> Option<ChunkTreeConfig> {
    let threshold = usize::try_from(inline_bytes_threshold).ok()?;
    let chunk = usize::try_from(chunk_size).ok()?;
    let arity = usize::try_from(arity).ok()?;
    ChunkTreeConfig::new(threshold, chunk, arity).ok()
}

/// Verify canonical `protoarc.FieldProof` wire bytes against `root_bytes`.
pub fn verify_field_proof_wire(
    root_bytes: &[u8],
    proof_bytes: &[u8],
    cfg: ChunkTreeConfig,
    mode: RedactionMode,
) -> i32 {
    let Ok(root) = decode_root_input(root_bytes) else {
        return STATUS_MALFORMED;
    };
    let Ok(proof) = decode_field_proof(proof_bytes) else {
        return STATUS_MALFORMED;
    };
    if verify_proof(root, &proof, &cfg, mode) {
        STATUS_VALID
    } else {
        STATUS_INVALID
    }
}

/// Verify canonical `protoarc.ByteRangeProof` wire bytes against `root_bytes`.
pub fn verify_byte_range_proof_wire(
    root_bytes: &[u8],
    proof_bytes: &[u8],
    cfg: ChunkTreeConfig,
) -> i32 {
    let Ok(root) = decode_root_input(root_bytes) else {
        return STATUS_MALFORMED;
    };
    let Ok(proof) = decode_byte_range_proof(proof_bytes) else {
        return STATUS_MALFORMED;
    };
    if verify_byte_range_proof(root, &proof, &cfg) {
        STATUS_VALID
    } else {
        STATUS_INVALID
    }
}

/// Verify canonical `protoarc.FieldByteRangeProof` wire bytes against `root_bytes`.
pub fn verify_field_byte_range_proof_wire(
    root_bytes: &[u8],
    proof_bytes: &[u8],
    cfg: ChunkTreeConfig,
    mode: RedactionMode,
) -> i32 {
    let Ok(root) = decode_root_input(root_bytes) else {
        return STATUS_MALFORMED;
    };
    let Ok(proof) = decode_field_byte_range_proof(proof_bytes) else {
        return STATUS_MALFORMED;
    };
    if verify_field_byte_range_proof(root, &proof, &cfg, mode) {
        STATUS_VALID
    } else {
        STATUS_INVALID
    }
}

/// Verify canonical `protoarc.CollectionProof` wire bytes against `root_bytes`.
pub fn verify_collection_proof_wire(
    root_bytes: &[u8],
    proof_bytes: &[u8],
    cfg: ChunkTreeConfig,
) -> i32 {
    let Ok(root) = decode_root_input(root_bytes) else {
        return STATUS_MALFORMED;
    };
    let Ok(proof) = decode_collection_proof(proof_bytes) else {
        return STATUS_MALFORMED;
    };
    if verify_collection_proof(root, &proof, &cfg) {
        STATUS_VALID
    } else {
        STATUS_INVALID
    }
}

/// Verify canonical `protoarc.KeyedMapInclusionProof` wire bytes against `root_bytes`.
pub fn verify_keyed_map_inclusion_wire(
    root_bytes: &[u8],
    proof_bytes: &[u8],
    cfg: ChunkTreeConfig,
) -> i32 {
    let Ok(root) = decode_root_input(root_bytes) else {
        return STATUS_MALFORMED;
    };
    let Ok(proof) = decode_keyed_map_inclusion_proof(proof_bytes) else {
        return STATUS_MALFORMED;
    };
    if verify_keyed_map_inclusion(root, &proof, &cfg) {
        STATUS_VALID
    } else {
        STATUS_INVALID
    }
}

/// Verify canonical `protoarc.KeyedMapAbsenceProof` wire bytes against `root_bytes`.
pub fn verify_keyed_map_absence_wire(
    root_bytes: &[u8],
    proof_bytes: &[u8],
    cfg: ChunkTreeConfig,
) -> i32 {
    let Ok(root) = decode_root_input(root_bytes) else {
        return STATUS_MALFORMED;
    };
    let Ok(proof) = decode_keyed_map_absence_proof(proof_bytes) else {
        return STATUS_MALFORMED;
    };
    if verify_keyed_map_absence(root, &proof, &cfg) {
        STATUS_VALID
    } else {
        STATUS_INVALID
    }
}

/// Verify canonical `protoarc.MapFieldAbsenceProof` wire bytes against `root_bytes`.
pub fn verify_map_field_absence_wire(
    root_bytes: &[u8],
    proof_bytes: &[u8],
    cfg: ChunkTreeConfig,
) -> i32 {
    let Ok(root) = decode_root_input(root_bytes) else {
        return STATUS_MALFORMED;
    };
    let Ok(proof) = decode_map_field_absence_proof(proof_bytes) else {
        return STATUS_MALFORMED;
    };
    if verify_map_field_absence(root, &proof, &cfg) {
        STATUS_VALID
    } else {
        STATUS_INVALID
    }
}

/// Verify a Cut-bound indexed inclusion proof (`FieldProof` over `ConceptIndexEntry.count`).
pub fn verify_cut_indexed_inclusion_wire(
    expected_cut_bytes: &[u8],
    cut_bytes: &[u8],
    index_name: &str,
    concept_key: &str,
    min_count: u64,
    proof_bytes: &[u8],
    cfg: ChunkTreeConfig,
) -> i32 {
    let Ok(expected_cut) = decode_root_input(expected_cut_bytes) else {
        return STATUS_MALFORMED;
    };
    let Ok(cut) = decode_cut_commitment(cut_bytes) else {
        return STATUS_MALFORMED;
    };
    let Ok(proof) = decode_field_proof(proof_bytes) else {
        return STATUS_MALFORMED;
    };
    match verify_cut_indexed_inclusion(
        expected_cut,
        &cut,
        index_name,
        concept_key,
        min_count,
        &proof,
        &cfg,
    ) {
        Some(_) => STATUS_VALID,
        None => STATUS_INVALID,
    }
}

/// Verify a Cut-bound indexed absence proof (`MapFieldAbsenceProof` over `DerivedIndexBucket.entries`).
pub fn verify_cut_indexed_absence_wire(
    expected_cut_bytes: &[u8],
    cut_bytes: &[u8],
    index_name: &str,
    concept_key: &str,
    proof_bytes: &[u8],
    cfg: ChunkTreeConfig,
) -> i32 {
    let Ok(expected_cut) = decode_root_input(expected_cut_bytes) else {
        return STATUS_MALFORMED;
    };
    let Ok(cut) = decode_cut_commitment(cut_bytes) else {
        return STATUS_MALFORMED;
    };
    let Ok(proof) = decode_map_field_absence_proof(proof_bytes) else {
        return STATUS_MALFORMED;
    };
    if verify_cut_indexed_absence(expected_cut, &cut, index_name, concept_key, &proof, &cfg) {
        STATUS_VALID
    } else {
        STATUS_INVALID
    }
}

/// Verify a Cut-bound windowed washout proof (`CutWindowedWashoutProof`).
#[allow(clippy::too_many_arguments)]
pub fn verify_cut_windowed_washout_wire(
    expected_cut_bytes: &[u8],
    cut_bytes: &[u8],
    index_name: &str,
    concept_key: &str,
    window_start: u64,
    window_end: u64,
    proof_bytes: &[u8],
    cfg: ChunkTreeConfig,
) -> i32 {
    let Ok(expected_cut) = decode_root_input(expected_cut_bytes) else {
        return STATUS_MALFORMED;
    };
    let Ok(cut) = decode_cut_commitment(cut_bytes) else {
        return STATUS_MALFORMED;
    };
    let Ok(proof) = decode_cut_windowed_washout_proof(proof_bytes) else {
        return STATUS_MALFORMED;
    };
    if verify_cut_windowed_washout(
        expected_cut,
        &cut,
        index_name,
        concept_key,
        window_start,
        window_end,
        &proof,
        &cfg,
    ) {
        STATUS_VALID
    } else {
        STATUS_INVALID
    }
}

/// Compute canonical `protoarc.TreeHash` wire bytes for a canonical `protoarc.CutCommitment`.
pub fn compute_cut_commitment_wire(cut_bytes: &[u8]) -> Result<Vec<u8>, RuleError> {
    let cut = decode_cut_commitment(cut_bytes)?;
    let digest = compute_cut_commitment(&cut)?;
    Ok(encode_tree_hash_wire(&digest))
}

/// Verify a canonical `protoarc.CutTransitionWitness` wire payload (authenticating `S0 -> S1`,
/// `I0 -> I1`, monotonic `cut_sequence`, unchanged `schema_digest`, and every attached pre/post
/// read or absence proof) and return canonical `protoarc.CutTransitionJournal` wire bytes.
pub fn verify_cut_transition_wire(
    witness_bytes: &[u8],
    cfg: ChunkTreeConfig,
) -> Result<Vec<u8>, RuleError> {
    let witness = decode_cut_transition_witness(witness_bytes)?;
    let journal = verify_cut_transition(&witness, &cfg)?;
    Ok(encode_cut_transition_journal(&journal))
}

/// Verify a canonical `protoarc.CutTransitionWitness` wire payload and, when
/// `expected_journal_bytes` is non-empty, require byte-for-byte equality with the emitted
/// canonical `protoarc.CutTransitionJournal`.
pub fn verify_cut_transition_status_wire(
    witness_bytes: &[u8],
    expected_journal_bytes: &[u8],
    cfg: ChunkTreeConfig,
) -> i32 {
    let Ok(witness) = decode_cut_transition_witness(witness_bytes) else {
        return STATUS_MALFORMED;
    };
    let Ok(journal) = verify_cut_transition(&witness, &cfg) else {
        return STATUS_INVALID;
    };
    if !expected_journal_bytes.is_empty() {
        let actual = encode_cut_transition_journal(&journal);
        if actual.as_slice() != expected_journal_bytes {
            return STATUS_INVALID;
        }
    }
    STATUS_VALID
}

/// Verify any single-root proof wrapped in a canonical `protoarc.ProofEnvelope` against `root_bytes`.
///
/// Cut-bound washout proofs and Cut transition witnesses require additional parameters or return
/// a journal and therefore return [`STATUS_UNSUPPORTED`] here; call
/// [`verify_cut_windowed_washout_wire`] or [`verify_cut_transition_wire`] directly for those.
pub fn verify_envelope_wire(
    root_bytes: &[u8],
    envelope_bytes: &[u8],
    cfg: ChunkTreeConfig,
    mode: RedactionMode,
) -> i32 {
    let Ok(root) = decode_root_input(root_bytes) else {
        return STATUS_MALFORMED;
    };
    let Ok(env) = decode_proof_envelope(envelope_bytes) else {
        return STATUS_MALFORMED;
    };
    let ok = match &env {
        ProofEnvelope::Field(p) => verify_proof(root, p, &cfg, mode),
        ProofEnvelope::ByteRange(p) => verify_byte_range_proof(root, p, &cfg),
        ProofEnvelope::FieldByteRange(p) => verify_field_byte_range_proof(root, p, &cfg, mode),
        ProofEnvelope::Collection(p) => verify_collection_proof(root, p, &cfg),
        ProofEnvelope::KeyedMapInclusion(p) => verify_keyed_map_inclusion(root, p, &cfg),
        ProofEnvelope::KeyedMapAbsence(p) => verify_keyed_map_absence(root, p, &cfg),
        ProofEnvelope::MapFieldAbsence(p) => verify_map_field_absence(root, p, &cfg),
        ProofEnvelope::CutWindowedWashout(_) | ProofEnvelope::CutTransition(_) => {
            return STATUS_UNSUPPORTED;
        }
        _ => return STATUS_UNSUPPORTED,
    };
    if ok { STATUS_VALID } else { STATUS_INVALID }
}

// ---------------------------------------------------------------------------
// Zero-Dependency WebAssembly C-ABI Exports (`wasm32`)
// ---------------------------------------------------------------------------

#[cfg(target_arch = "wasm32")]
mod wasm_abi {
    use super::*;

    unsafe fn slice_from_raw<'a>(ptr: *const u8, len: usize) -> &'a [u8] {
        if len == 0 {
            &[]
        } else {
            unsafe { core::slice::from_raw_parts(ptr, len) }
        }
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn protoarc_abi_version() -> u32 {
        WASM_ABI_VERSION
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn protoarc_alloc(len: usize) -> *mut u8 {
        let mut buf = Vec::<u8>::with_capacity(len);
        let ptr = buf.as_mut_ptr();
        core::mem::forget(buf);
        ptr
    }

    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn protoarc_dealloc(ptr: *mut u8, len: usize) {
        if !ptr.is_null() && len > 0 {
            let _ = unsafe { Vec::from_raw_parts(ptr, 0, len) };
        }
    }

    #[unsafe(no_mangle)]
    #[allow(clippy::too_many_arguments)]
    pub unsafe extern "C" fn protoarc_verify_field_proof(
        root_ptr: *const u8,
        root_len: usize,
        proof_ptr: *const u8,
        proof_len: usize,
        inline_bytes_threshold: u64,
        chunk_size: u64,
        arity: u32,
        redaction_mode: u32,
    ) -> i32 {
        let Some(mode) = decode_mode(redaction_mode) else {
            return STATUS_UNSUPPORTED;
        };
        let Some(cfg) = decode_chunk_config(inline_bytes_threshold, chunk_size, arity) else {
            return STATUS_UNSUPPORTED;
        };
        let root = unsafe { slice_from_raw(root_ptr, root_len) };
        let proof = unsafe { slice_from_raw(proof_ptr, proof_len) };
        verify_field_proof_wire(root, proof, cfg, mode)
    }

    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn protoarc_verify_byte_range_proof(
        root_ptr: *const u8,
        root_len: usize,
        proof_ptr: *const u8,
        proof_len: usize,
        inline_bytes_threshold: u64,
        chunk_size: u64,
        arity: u32,
    ) -> i32 {
        let Some(cfg) = decode_chunk_config(inline_bytes_threshold, chunk_size, arity) else {
            return STATUS_UNSUPPORTED;
        };
        let root = unsafe { slice_from_raw(root_ptr, root_len) };
        let proof = unsafe { slice_from_raw(proof_ptr, proof_len) };
        verify_byte_range_proof_wire(root, proof, cfg)
    }

    #[unsafe(no_mangle)]
    #[allow(clippy::too_many_arguments)]
    pub unsafe extern "C" fn protoarc_verify_field_byte_range_proof(
        root_ptr: *const u8,
        root_len: usize,
        proof_ptr: *const u8,
        proof_len: usize,
        inline_bytes_threshold: u64,
        chunk_size: u64,
        arity: u32,
        redaction_mode: u32,
    ) -> i32 {
        let Some(mode) = decode_mode(redaction_mode) else {
            return STATUS_UNSUPPORTED;
        };
        let Some(cfg) = decode_chunk_config(inline_bytes_threshold, chunk_size, arity) else {
            return STATUS_UNSUPPORTED;
        };
        let root = unsafe { slice_from_raw(root_ptr, root_len) };
        let proof = unsafe { slice_from_raw(proof_ptr, proof_len) };
        verify_field_byte_range_proof_wire(root, proof, cfg, mode)
    }

    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn protoarc_verify_collection_proof(
        root_ptr: *const u8,
        root_len: usize,
        proof_ptr: *const u8,
        proof_len: usize,
        inline_bytes_threshold: u64,
        chunk_size: u64,
        arity: u32,
    ) -> i32 {
        let Some(cfg) = decode_chunk_config(inline_bytes_threshold, chunk_size, arity) else {
            return STATUS_UNSUPPORTED;
        };
        let root = unsafe { slice_from_raw(root_ptr, root_len) };
        let proof = unsafe { slice_from_raw(proof_ptr, proof_len) };
        verify_collection_proof_wire(root, proof, cfg)
    }

    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn protoarc_verify_keyed_map_inclusion(
        root_ptr: *const u8,
        root_len: usize,
        proof_ptr: *const u8,
        proof_len: usize,
        inline_bytes_threshold: u64,
        chunk_size: u64,
        arity: u32,
    ) -> i32 {
        let Some(cfg) = decode_chunk_config(inline_bytes_threshold, chunk_size, arity) else {
            return STATUS_UNSUPPORTED;
        };
        let root = unsafe { slice_from_raw(root_ptr, root_len) };
        let proof = unsafe { slice_from_raw(proof_ptr, proof_len) };
        verify_keyed_map_inclusion_wire(root, proof, cfg)
    }

    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn protoarc_verify_keyed_map_absence(
        root_ptr: *const u8,
        root_len: usize,
        proof_ptr: *const u8,
        proof_len: usize,
        inline_bytes_threshold: u64,
        chunk_size: u64,
        arity: u32,
    ) -> i32 {
        let Some(cfg) = decode_chunk_config(inline_bytes_threshold, chunk_size, arity) else {
            return STATUS_UNSUPPORTED;
        };
        let root = unsafe { slice_from_raw(root_ptr, root_len) };
        let proof = unsafe { slice_from_raw(proof_ptr, proof_len) };
        verify_keyed_map_absence_wire(root, proof, cfg)
    }

    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn protoarc_verify_map_field_absence(
        root_ptr: *const u8,
        root_len: usize,
        proof_ptr: *const u8,
        proof_len: usize,
        inline_bytes_threshold: u64,
        chunk_size: u64,
        arity: u32,
    ) -> i32 {
        let Some(cfg) = decode_chunk_config(inline_bytes_threshold, chunk_size, arity) else {
            return STATUS_UNSUPPORTED;
        };
        let root = unsafe { slice_from_raw(root_ptr, root_len) };
        let proof = unsafe { slice_from_raw(proof_ptr, proof_len) };
        verify_map_field_absence_wire(root, proof, cfg)
    }

    #[unsafe(no_mangle)]
    #[allow(clippy::too_many_arguments)]
    pub unsafe extern "C" fn protoarc_verify_cut_windowed_washout(
        expected_cut_ptr: *const u8,
        expected_cut_len: usize,
        cut_ptr: *const u8,
        cut_len: usize,
        index_ptr: *const u8,
        index_len: usize,
        concept_ptr: *const u8,
        concept_len: usize,
        window_start: u64,
        window_end: u64,
        proof_ptr: *const u8,
        proof_len: usize,
        inline_bytes_threshold: u64,
        chunk_size: u64,
        arity: u32,
    ) -> i32 {
        let Some(cfg) = decode_chunk_config(inline_bytes_threshold, chunk_size, arity) else {
            return STATUS_UNSUPPORTED;
        };
        let expected_cut = unsafe { slice_from_raw(expected_cut_ptr, expected_cut_len) };
        let cut = unsafe { slice_from_raw(cut_ptr, cut_len) };
        let Ok(index_name) = core::str::from_utf8(unsafe { slice_from_raw(index_ptr, index_len) })
        else {
            return STATUS_MALFORMED;
        };
        let Ok(concept_key) =
            core::str::from_utf8(unsafe { slice_from_raw(concept_ptr, concept_len) })
        else {
            return STATUS_MALFORMED;
        };
        let proof = unsafe { slice_from_raw(proof_ptr, proof_len) };
        verify_cut_windowed_washout_wire(
            expected_cut,
            cut,
            index_name,
            concept_key,
            window_start,
            window_end,
            proof,
            cfg,
        )
    }

    #[unsafe(no_mangle)]
    #[allow(clippy::too_many_arguments)]
    pub unsafe extern "C" fn protoarc_verify_cut_transition(
        witness_ptr: *const u8,
        witness_len: usize,
        expected_journal_ptr: *const u8,
        expected_journal_len: usize,
        inline_bytes_threshold: u64,
        chunk_size: u64,
        arity: u32,
    ) -> i32 {
        let Some(cfg) = decode_chunk_config(inline_bytes_threshold, chunk_size, arity) else {
            return STATUS_UNSUPPORTED;
        };
        let witness = unsafe { slice_from_raw(witness_ptr, witness_len) };
        let expected_journal =
            unsafe { slice_from_raw(expected_journal_ptr, expected_journal_len) };
        verify_cut_transition_status_wire(witness, expected_journal, cfg)
    }

    #[unsafe(no_mangle)]
    #[allow(clippy::too_many_arguments)]
    pub unsafe extern "C" fn protoarc_verify_envelope(
        root_ptr: *const u8,
        root_len: usize,
        envelope_ptr: *const u8,
        envelope_len: usize,
        inline_bytes_threshold: u64,
        chunk_size: u64,
        arity: u32,
        redaction_mode: u32,
    ) -> i32 {
        let Some(mode) = decode_mode(redaction_mode) else {
            return STATUS_UNSUPPORTED;
        };
        let Some(cfg) = decode_chunk_config(inline_bytes_threshold, chunk_size, arity) else {
            return STATUS_UNSUPPORTED;
        };
        let root = unsafe { slice_from_raw(root_ptr, root_len) };
        let envelope = unsafe { slice_from_raw(envelope_ptr, envelope_len) };
        verify_envelope_wire(root, envelope, cfg, mode)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::Arc;

    use protoarc_rule::{
        Blake3Alg, ByteRange, CONCEPT_ENTRY_COUNT_FIELD, CONCEPT_ENTRY_INTERVALS_FIELD,
        ChunkTreeConfig, CutCommitment, CutWindowedWashoutProof, DERIVED_INDEX_DIR_FIELD,
        DERIVED_INDEX_ENTRIES_FIELD, FieldPath, MapKey, ProofEnvelope, RedactionMode, Scalar,
        Sha256Alg, compute_cut_commitment, encode_tree_hash_wire,
    };
    use protoarc_tree::{
        Bytes, FieldValue, MerkleCollection, MerkleMap, NodeRef, PathStep, ProtoArc, ProtoNode,
        provisional_chunk_config,
    };

    use super::*;

    fn raw_root(hash: &TreeHash) -> [u8; 33] {
        let mut out = [0u8; 33];
        out[0] = hash.algorithm_id().as_u8();
        out[1..33].copy_from_slice(hash.as_bytes());
        out
    }

    #[test]
    fn wasm_verifier_verifies_field_byte_range_collection_and_map_proofs() {
        let cfg = ChunkTreeConfig::new(64, 64, 4).unwrap();
        let payload = vec![0x42u8; 512];
        let child = ProtoNode::with_chunk_config(
            protoarc_rule::NodeKind::Message,
            RedactionMode::None,
            BTreeMap::from([
                (1, FieldValue::Scalar(Scalar::Int64(-99))),
                (2, FieldValue::Bytes(Bytes::from(payload))),
            ]),
            Vec::new(),
            cfg,
        )
        .unwrap();
        let root_node = ProtoNode::with_chunk_config(
            protoarc_rule::NodeKind::Message,
            RedactionMode::None,
            BTreeMap::from([(1, FieldValue::Message(NodeRef::Hot(Arc::new(child))))]),
            Vec::new(),
            cfg,
        )
        .unwrap();
        let arc = ProtoArc::from_node(Arc::new(root_node));
        let sha_root = arc.root_hash(&Sha256Alg::new()).unwrap();
        let b3_root = arc.root_hash(&Blake3Alg::new()).unwrap();

        // 1. FieldProof (both 33-byte raw root and canonical protoarc.TreeHash root bytes).
        let fp = arc
            .prove_with(&FieldPath::fields(&[1, 1]), &Sha256Alg::new())
            .unwrap();
        let fp_bytes = fp.to_wire_bytes();
        assert_eq!(
            verify_field_proof_wire(&raw_root(&sha_root), &fp_bytes, cfg, RedactionMode::None),
            STATUS_VALID
        );
        assert_eq!(
            verify_field_proof_wire(
                &encode_tree_hash_wire(&sha_root),
                &fp_bytes,
                cfg,
                RedactionMode::None
            ),
            STATUS_VALID
        );
        assert_eq!(
            verify_field_proof_wire(&raw_root(&b3_root), &fp_bytes, cfg, RedactionMode::None),
            STATUS_INVALID
        );

        // Tampered byte in proof returns STATUS_INVALID or STATUS_MALFORMED, never STATUS_VALID.
        let mut tampered = fp_bytes.clone();
        *tampered.last_mut().unwrap() ^= 0x01;
        assert_ne!(
            verify_field_proof_wire(&raw_root(&sha_root), &tampered, cfg, RedactionMode::None),
            STATUS_VALID
        );

        // 2. FieldByteRangeProof & ByteRangeProof under BLAKE3.
        let fbr = arc
            .prove_byte_range_with(
                &FieldPath::fields(&[1, 2]),
                ByteRange::bounded(100, 140),
                &Blake3Alg::new(),
            )
            .unwrap();
        let fbr_bytes = fbr.to_wire_bytes();
        assert_eq!(
            verify_field_byte_range_proof_wire(
                &raw_root(&b3_root),
                &fbr_bytes,
                cfg,
                RedactionMode::None
            ),
            STATUS_VALID
        );
        let env_bytes = ProofEnvelope::FieldByteRange(fbr.clone()).to_wire_bytes();
        assert_eq!(
            verify_envelope_wire(&raw_root(&b3_root), &env_bytes, cfg, RedactionMode::None),
            STATUS_VALID
        );
        // Inner ByteRangeProof against the field's chunk-tree digest.
        let chunk_root = match fbr.field_proof.value {
            protoarc_rule::ProofValue::Stub { digest, .. } => digest,
            other => panic!("expected Stub for chunked bytes, got {other:?}"),
        };
        assert_eq!(
            verify_byte_range_proof_wire(
                &raw_root(&chunk_root),
                &fbr.range_proof.to_wire_bytes(),
                cfg
            ),
            STATUS_VALID
        );

        // 3. CollectionProof.
        let leaves: Vec<ProtoNode> = (0u64..8)
            .map(|i| {
                ProtoNode::new(
                    RedactionMode::None,
                    BTreeMap::from([(1, FieldValue::Scalar(Scalar::Uint64(i * 10)))]),
                    Vec::new(),
                )
            })
            .collect();
        let col = MerkleCollection::from_leaves(leaves).unwrap();
        let sha = Sha256Alg::new();
        let col_root = col.root_hash(&sha).unwrap();
        let col_proof = col.prove(3, &[PathStep::field(1)]).unwrap();
        assert_eq!(
            verify_collection_proof_wire(
                &raw_root(&col_root),
                &col_proof.to_wire_bytes(),
                provisional_chunk_config()
            ),
            STATUS_VALID
        );

        // 4. KeyedMapInclusionProof and KeyedMapAbsenceProof.
        let mut mm = MerkleMap::empty();
        for i in 0u64..24 {
            mm = mm
                .insert(
                    MapKey::String(format!("k{i:02}")),
                    FieldValue::Scalar(Scalar::Uint64(i)),
                )
                .unwrap();
        }
        let mm_root = mm.root_hash(&sha).unwrap();
        let inc = mm
            .prove_inclusion(&MapKey::String("k07".into()), &sha)
            .unwrap();
        let abs = mm
            .prove_absence(&MapKey::String("missing".into()), &sha)
            .unwrap();
        assert_eq!(
            verify_keyed_map_inclusion_wire(
                &raw_root(&mm_root),
                &inc.to_wire_bytes(),
                provisional_chunk_config()
            ),
            STATUS_VALID
        );
        assert_eq!(
            verify_keyed_map_absence_wire(
                &raw_root(&mm_root),
                &abs.to_wire_bytes(),
                provisional_chunk_config()
            ),
            STATUS_VALID
        );
    }

    #[test]
    fn wasm_verifier_verifies_cut_inclusion_absence_and_windowed_washout() {
        let cfg = provisional_chunk_config();
        let mut packed = Vec::new();
        for (lo, hi) in [(10u64, 20u64), (50u64, 60u64)] {
            packed.extend_from_slice(&lo.to_le_bytes());
            packed.extend_from_slice(&hi.to_le_bytes());
        }
        let concept_entry = ProtoNode::new(
            RedactionMode::None,
            BTreeMap::from([
                (
                    CONCEPT_ENTRY_COUNT_FIELD,
                    FieldValue::Scalar(Scalar::Uint64(2)),
                ),
                (
                    CONCEPT_ENTRY_INTERVALS_FIELD,
                    FieldValue::Bytes(Bytes::from(packed)),
                ),
            ]),
            Vec::new(),
        );
        let bucket = ProtoNode::new(
            RedactionMode::None,
            BTreeMap::from([(
                DERIVED_INDEX_ENTRIES_FIELD,
                FieldValue::map(BTreeMap::from([(
                    MapKey::String("rx:metformin".into()),
                    FieldValue::Message(NodeRef::Hot(Arc::new(concept_entry))),
                )])),
            )]),
            Vec::new(),
        );
        let dir_arc = ProtoArc::from_node(Arc::new(ProtoNode::new(
            RedactionMode::None,
            BTreeMap::from([(
                DERIVED_INDEX_DIR_FIELD,
                FieldValue::map(BTreeMap::from([(
                    MapKey::String("meds".into()),
                    FieldValue::Message(NodeRef::Hot(Arc::new(bucket))),
                )])),
            )]),
            Vec::new(),
        )));

        let cut = CutCommitment {
            cut_sequence: 7,
            state_root: TreeHash::sha256([0x11; 32]),
            derived_index_root: dir_arc.tree_hash(),
            schema_digest: [0x22; 32],
        };
        let cut_digest = compute_cut_commitment(&cut).unwrap();
        let cut_bytes = cut.to_wire_bytes();
        assert_eq!(
            compute_cut_commitment_wire(&cut_bytes).unwrap(),
            encode_tree_hash_wire(&cut_digest)
        );

        let count_proof = dir_arc
            .prove(&protoarc_rule::derived_index_count_path(
                "meds",
                "rx:metformin",
            ))
            .unwrap();
        assert_eq!(
            verify_cut_indexed_inclusion_wire(
                &raw_root(&cut_digest),
                &cut_bytes,
                "meds",
                "rx:metformin",
                2,
                &count_proof.to_wire_bytes(),
                cfg
            ),
            STATUS_VALID
        );

        let absent_proof = dir_arc
            .prove_map_absence(
                &FieldPath::new(vec![
                    PathStep::key(DERIVED_INDEX_DIR_FIELD, MapKey::String("meds".into())),
                    PathStep::field(DERIVED_INDEX_ENTRIES_FIELD),
                ]),
                &MapKey::String("rx:insulin".into()),
                &Sha256Alg::new(),
            )
            .unwrap();
        assert_eq!(
            verify_cut_indexed_absence_wire(
                &raw_root(&cut_digest),
                &cut_bytes,
                "meds",
                "rx:insulin",
                &absent_proof.to_wire_bytes(),
                cfg
            ),
            STATUS_VALID
        );

        let intervals_proof = dir_arc
            .prove(&protoarc_rule::derived_index_intervals_path(
                "meds",
                "rx:metformin",
            ))
            .unwrap();
        let washout = CutWindowedWashoutProof::DisjointIntervals(intervals_proof);
        assert_eq!(
            verify_cut_windowed_washout_wire(
                &raw_root(&cut_digest),
                &cut_bytes,
                "meds",
                "rx:metformin",
                25,
                45,
                &washout.to_wire_bytes(),
                cfg
            ),
            STATUS_VALID
        );
        // Window [15, 25] overlaps [10, 20] -> must return STATUS_INVALID.
        assert_eq!(
            verify_cut_windowed_washout_wire(
                &raw_root(&cut_digest),
                &cut_bytes,
                "meds",
                "rx:metformin",
                15,
                25,
                &washout.to_wire_bytes(),
                cfg
            ),
            STATUS_INVALID
        );
    }

    #[test]
    fn wasm_verifier_verifies_cut_transition_wire() {
        use protoarc_rule::{HasherAlg, Keccak256Alg, MapScheme, decode_cut_transition_journal};
        use protoarc_tree::{
            CommittedDerivedIndex, DeclaredDerivedIndexKind, DeclaredDerivedIndexSpec,
        };

        let cfg = provisional_chunk_config();
        let schema_digest = [0x42u8; 32];
        let specs = [DeclaredDerivedIndexSpec::new(
            "by_cat",
            FieldPath::fields(&[1]),
            DeclaredDerivedIndexKind::CumulativeCount,
            1,
        )];

        let make_state = |n: u64| -> ProtoArc {
            let mut entries = Vec::with_capacity(n as usize);
            for i in 0..n {
                let rec = ProtoNode::new(
                    RedactionMode::None,
                    BTreeMap::from([(1, FieldValue::string(format!("cat:{}", i % 8)))]),
                    Vec::new(),
                );
                entries.push((
                    MapKey::String(format!("rec:{i:04}")),
                    FieldValue::Message(NodeRef::Hot(Arc::new(rec))),
                ));
            }
            let mm = MerkleMap::from_entries_with_chunk_config(entries, cfg).unwrap();
            ProtoArc::from_node(Arc::new(
                ProtoNode::with_config_and_scheme(
                    protoarc_rule::NodeKind::Message,
                    RedactionMode::None,
                    MapScheme::Radix16V1 { threshold: 0 },
                    BTreeMap::from([(1, FieldValue::MerkleMap(Arc::new(mm)))]),
                    Vec::new(),
                    cfg,
                )
                .unwrap(),
            ))
        };

        let s0 = make_state(32);
        let s1 = make_state(33);

        let algs: [&dyn HasherAlg; 3] =
            [&Sha256Alg::new(), &Blake3Alg::new(), &Keccak256Alg::new()];
        for alg in algs {
            let idx0 =
                CommittedDerivedIndex::build_with_config(&s0, &specs, schema_digest, 10, cfg, alg)
                    .unwrap();
            let (idx1, mut witness) = idx0.build_transition_witness(&s0, &s1, alg).unwrap();
            witness = witness
                .with_pre_index_read(idx0.prove_inclusion_with("by_cat", "cat:0", alg).unwrap())
                .with_post_index_read(idx1.prove_inclusion_with("by_cat", "cat:0", alg).unwrap())
                .with_pre_index_absence(idx0.prove_absence_with("by_cat", "cat:99", alg).unwrap());

            let witness_bytes = witness.to_wire_bytes();
            let journal_bytes = verify_cut_transition_wire(&witness_bytes, cfg).unwrap();
            let journal = decode_cut_transition_journal(&journal_bytes).unwrap();
            assert_eq!(journal.prev_cut_digest, idx0.cut_digest().unwrap());
            assert_eq!(journal.next_cut_digest, idx1.cut_digest().unwrap());
            assert_eq!(journal.prev_cut_sequence, 10);
            assert_eq!(journal.next_cut_sequence, 11);
            assert_eq!(journal.schema_digest, schema_digest);

            assert_eq!(
                verify_cut_transition_status_wire(&witness_bytes, &journal_bytes, cfg),
                STATUS_VALID
            );
            assert_eq!(
                verify_cut_transition_status_wire(&witness_bytes, &[], cfg),
                STATUS_VALID
            );

            // Wrong expected journal -> STATUS_INVALID.
            let mut wrong_journal = journal_bytes.clone();
            *wrong_journal.last_mut().unwrap() ^= 0xFF;
            assert_eq!(
                verify_cut_transition_status_wire(&witness_bytes, &wrong_journal, cfg),
                STATUS_INVALID
            );

            // Tampered witness cut_sequence -> STATUS_INVALID.
            let mut bad_w = witness.clone();
            bad_w.next_cut.cut_sequence = 99;
            assert_eq!(
                verify_cut_transition_status_wire(&bad_w.to_wire_bytes(), &[], cfg),
                STATUS_INVALID
            );

            // Single-root envelope endpoint explicitly rejects CutTransition with STATUS_UNSUPPORTED.
            let env_bytes = ProofEnvelope::CutTransition(witness).to_wire_bytes();
            assert_eq!(
                verify_envelope_wire(
                    &raw_root(&idx0.cut_digest().unwrap()),
                    &env_bytes,
                    cfg,
                    RedactionMode::None
                ),
                STATUS_UNSUPPORTED
            );
        }
    }
}
