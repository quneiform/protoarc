// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! `protoarc-rule` — `#![no_std]` structural tree-hash rules, compact block layout,
//! proof/witness verification, and specification test vectors for ProtoArc commitment
//! format v3.

#![no_std]
#![forbid(unsafe_code)]

#[cfg(feature = "alloc")]
#[macro_use]
extern crate alloc;

pub mod chunk;
pub mod codec;
pub mod collection;
pub mod cut_index;
pub mod error;
pub mod hasher;
pub mod profile;
#[cfg(feature = "alloc")]
pub mod proof;
#[cfg(feature = "alloc")]
pub mod proof_codec;
pub mod sim;
pub mod types;
pub mod varint;
pub mod view;

pub use chunk::{
    ChunkTreeConfig, TAG_BUCKET, TAG_BYTES_CHUNK_LEAF, TAG_BYTES_CHUNK_NODE, TAG_BYTES_ROOT,
    TAG_COLLECTION, TAG_MAP_RADIX16_V1, TAG_MESSAGE, TAG_PH_BUCKET, TAG_PH_MAP_ENTRY,
    TAG_PH_MESSAGE, TAG_PH_VALUE, TAG_STRING_CHUNK_LEAF, TAG_STRING_CHUNK_NODE, TAG_STRING_ROOT,
    TAG_UNKNOWN_SECTION, hash_bytes_chunk_tree_dyn, hash_bytes_leaf, hash_bytes_value,
    hash_chunk_tree, hash_collection_root, hash_collection_root_with, hash_map_radix16_root_dyn,
    hash_map_radix16_root_with, hash_string_chunk_tree_dyn, hash_string_leaf, hash_string_value,
};
pub use codec::{
    DEFAULT_MAX_DECODE_DEPTH, hash_node, verify_stored_block, verify_stored_block_sha256,
    write_node_body,
};
#[cfg(feature = "alloc")]
pub use codec::{
    DecodedNode, DecodedValue, EntryDigests, MapEntryDigests, collection_levels_dyn,
    decode_hidden_chunk_body, decode_list_chunk_body, decode_list_node_body, decode_list_root_body,
    decode_map_root_body, decode_node_block, decode_node_block_any_map_scheme,
    decode_node_block_for_profile, decode_node_body, decode_node_body_any_map_scheme,
    decode_node_body_for_profile, decode_node_body_lists_unbounded, encode_hidden_chunk_block,
    encode_list_chunk_dyn, encode_list_node_block, encode_list_root_block, encode_map_root_block,
    encode_node_block, encode_node_block_with, hash_list_chunk_body, hash_node_block_body,
    hash_node_dyn, hidden_chunk_key, plain_hash_chunk_digests, plain_hash_entry_digests,
};
#[cfg(feature = "alloc")]
pub use collection::CollectionLevels;
pub use collection::{
    COLLECTION_ARITY, COLLECTION_CHUNK_SIZE, COLLECTION_THRESHOLD, CollectionShape, LeafKind,
    TAG_LIST_CHUNK, TAG_LIST_NODE, TAG_LIST_ROOT, TAG_PH_HIDDEN_CHUNK, TAG_PH_LIST_CHUNK,
    TAG_PH_LIST_NODE, TAG_PH_LIST_ROOT, list_chunk_tag, list_node_tag, list_root_tag,
};
pub use cut_index::{
    CONCEPT_ENTRY_COUNT_FIELD, CONCEPT_ENTRY_INTERVALS_FIELD, CONCEPT_ENTRY_MAX_ORDINAL_FIELD,
    CONCEPT_ENTRY_MIN_ORDINAL_FIELD, CutCommitment, CutTransitionJournal, DERIVED_INDEX_DIR_FIELD,
    DERIVED_INDEX_ENTRIES_FIELD, TAG_CUT_V1, compute_cut_commitment, compute_cut_commitment_with,
};
#[cfg(feature = "alloc")]
pub use cut_index::{
    CutTransitionWitness, CutWindowedWashoutProof, convert_cut_transition_witness_for,
    derived_index_count_path, derived_index_entries_map_path, derived_index_intervals_path,
    validate_packed_intervals, verify_cut_derived_index_transition_sha256,
    verify_cut_indexed_absence, verify_cut_indexed_absence_with, verify_cut_indexed_inclusion,
    verify_cut_indexed_inclusion_with, verify_cut_transition, verify_cut_transition_with,
    verify_cut_transition_with_rule, verify_cut_transition_with_rule_tree,
    verify_cut_windowed_washout, verify_cut_windowed_washout_with,
};
pub use error::RuleError;
#[cfg(feature = "blake3")]
pub use hasher::{Blake3Alg, Blake3Hasher};
pub use hasher::{HasherAlg, HasherSink, RuleHasher, RuleHasherAlg, Sha256Alg, Sha256Hasher};
#[cfg(feature = "keccak256")]
pub use hasher::{Keccak256Alg, Keccak256Hasher};
pub use profile::{
    MAP_COLLECTION_THRESHOLD, MAP_SCHEME_TAG_RADIX16_V1, MAX_PROFILE_ALGORITHMS, MapScheme,
    PROFILE_MAGIC, PROFILE_MAX_LEN, PROFILE_TAIL_MAX_LEN, PROFILE_VERSION, PROFILE_VERSION_V2,
    ProtoArcProfile, TAG_PROFILE_ALGS, TAG_PROFILE_FULL, decode_map_scheme_tail_prefix,
    decode_profile_tail, decode_profile_tail_prefix, encode_map_scheme_tail_into,
    encode_profile_tail_into,
};
#[cfg(feature = "alloc")]
pub use proof::{
    ByteRangeProof, ChunkLevelSiblings, CollectionLevel, CollectionPath, CollectionProof,
    CollectionSiblings, FieldByteRangeProof, FieldByteRangeUpdateWitness, FieldProof,
    KeyedMapAbsenceProof, KeyedMapInclusionProof, KeyedMapPath, KeyedMapSiblingProof, KeyedMapStep,
    KeyedMapUpdateWitness, MapFieldAbsenceProof, ProofStep, ProofValue, UpdateWitness,
    WitnessElementEdit, WitnessFieldEdit, WitnessMapEdit, WitnessNode, WitnessOp, keyed_map_radix,
    keyed_map_radix_sha256, verify_and_update_batch, verify_and_update_batch_sha256,
    verify_and_update_batch_tree, verify_and_update_field_byte_range,
    verify_and_update_field_byte_range_with, verify_and_update_keyed_map,
    verify_and_update_keyed_map_sha256, verify_and_update_radix16_v1,
    verify_and_update_radix16_v1_with, verify_and_update_root, verify_and_update_root_sha256,
    verify_byte_range_proof, verify_byte_range_proof_with, verify_collection_proof,
    verify_collection_proof_with, verify_field_byte_range_proof,
    verify_field_byte_range_proof_with, verify_keyed_map_absence, verify_keyed_map_absence_with,
    verify_keyed_map_inclusion, verify_keyed_map_inclusion_with, verify_map_field_absence,
    verify_map_field_absence_with, verify_proof, verify_proof_with, verify_radix16_v1_absence_with,
    verify_radix16_v1_inclusion_with,
};
#[cfg(feature = "alloc")]
pub use proof_codec::{
    PROOF_WIRE_FORMAT_VERSION, ProofEnvelope, decode_byte_range_proof, decode_collection_proof,
    decode_cut_commitment, decode_cut_transition_journal, decode_cut_transition_witness,
    decode_cut_windowed_washout_proof, decode_field_byte_range_proof, decode_field_proof,
    decode_keyed_map_absence_proof, decode_keyed_map_inclusion_proof,
    decode_keyed_map_update_witness, decode_map_field_absence_proof, decode_proof_envelope,
    decode_tree_hash_wire, decode_witness_node, encode_byte_range_proof, encode_collection_proof,
    encode_cut_commitment, encode_cut_transition_journal, encode_cut_transition_witness,
    encode_cut_windowed_washout_proof, encode_field_byte_range_proof, encode_field_proof,
    encode_keyed_map_absence_proof, encode_keyed_map_inclusion_proof,
    encode_keyed_map_update_witness, encode_map_field_absence_proof, encode_proof_envelope,
    encode_tree_hash_wire, encode_witness_node, verify_cut_transition_wire_with,
    verify_cut_transition_wire_with_rule,
};
pub use types::{
    AlgorithmId, BlockKind, ByteRange, FieldKindTag, HashAlgorithm, IndexRange, MapKeyRef,
    MapKeyTag, NodeKind, RedactionMode, Scalar, SubscriptKind, TreeHash, WireType,
};
#[cfg(feature = "alloc")]
pub use types::{FieldPath, MapKey, PathStep, Subscript, UnknownField};
#[cfg(feature = "alloc")]
pub use view::VecSink;
pub use view::{
    ByteSink, FieldVisitor, MapEntryVisitor, MapView, NodeView, RepeatedView, SliceSink,
    UnknownVisitor, ValueVisitor,
};
