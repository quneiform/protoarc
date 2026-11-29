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
pub mod error;
pub mod hasher;
#[cfg(feature = "alloc")]
pub mod proof;
pub mod types;
pub mod varint;
pub mod view;

pub use chunk::{
    ChunkTreeConfig, TAG_BUCKET, TAG_BYTES_CHUNK_LEAF, TAG_BYTES_CHUNK_NODE, TAG_BYTES_ROOT,
    TAG_COLLECTION, TAG_MESSAGE, TAG_STRING_CHUNK_LEAF, TAG_STRING_CHUNK_NODE, TAG_STRING_ROOT,
    TAG_UNKNOWN_SECTION, hash_bytes_chunk_tree_dyn, hash_bytes_leaf, hash_bytes_value,
    hash_chunk_tree, hash_collection_root, hash_collection_root_with, hash_string_chunk_tree_dyn,
    hash_string_leaf, hash_string_value,
};
pub use codec::{
    DEFAULT_MAX_DECODE_DEPTH, hash_node, verify_stored_block, verify_stored_block_sha256,
    write_node_body,
};
#[cfg(feature = "alloc")]
pub use codec::{
    DecodedNode, DecodedValue, collection_levels_dyn, decode_list_chunk_body,
    decode_list_node_body, decode_list_root_body, decode_node_block, decode_node_body,
    decode_node_body_lists_unbounded, encode_list_chunk_dyn, encode_list_node_block,
    encode_list_root_block, encode_node_block, encode_node_block_with, hash_node_dyn,
};
#[cfg(feature = "alloc")]
pub use collection::CollectionLevels;
pub use collection::{
    COLLECTION_ARITY, COLLECTION_CHUNK_SIZE, COLLECTION_THRESHOLD, CollectionShape, LeafKind,
    TAG_LIST_CHUNK, TAG_LIST_NODE, TAG_LIST_ROOT,
};
pub use error::RuleError;
pub use hasher::{HasherAlg, HasherSink, RuleHasher, RuleHasherAlg, Sha256Alg, Sha256Hasher};
#[cfg(feature = "alloc")]
pub use proof::{
    CollectionLevel, CollectionPath, CollectionProof, CollectionSiblings, FieldProof,
    KeyedMapAbsenceProof, KeyedMapInclusionProof, KeyedMapSiblingProof, KeyedMapStep,
    KeyedMapUpdateWitness, MapFieldAbsenceProof, ProofStep, ProofValue, UpdateWitness,
    WitnessElementEdit, WitnessFieldEdit, WitnessMapEdit, WitnessNode, WitnessOp, keyed_map_radix,
    verify_and_update_batch, verify_and_update_batch_sha256, verify_and_update_keyed_map,
    verify_and_update_keyed_map_sha256, verify_and_update_root, verify_and_update_root_sha256,
    verify_collection_proof, verify_collection_proof_with, verify_keyed_map_absence,
    verify_keyed_map_absence_with, verify_keyed_map_inclusion, verify_keyed_map_inclusion_with,
    verify_map_field_absence, verify_map_field_absence_with, verify_proof, verify_proof_with,
};
pub use types::{
    AlgorithmId, BlockKind, FieldKindTag, HashAlgorithm, IndexRange, MapKeyRef, MapKeyTag,
    NodeKind, Scalar, SubscriptKind, TreeHash, WireType,
};
#[cfg(feature = "alloc")]
pub use types::{FieldPath, MapKey, PathStep, Subscript, UnknownField};
#[cfg(feature = "alloc")]
pub use view::VecSink;
pub use view::{
    ByteSink, FieldVisitor, MapEntryVisitor, MapView, NodeView, RepeatedView, SliceSink,
    UnknownVisitor, ValueVisitor,
};
