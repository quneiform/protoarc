//! `protoarc` — Manifold-native immutable copy-on-write protobuf trees.
//!
//! Facade crate re-exporting [`protoarc_rule`], [`protoarc_tree`], and [`protoarc_wire`].

pub use protoarc_rule as rule;
pub use protoarc_tree as tree;
pub use protoarc_wire as wire_codec;

#[cfg(feature = "mmap")]
pub use protoarc_tree::slab;
pub use protoarc_tree::{diff, digest, merkle_collection, node, path, proof, store, value};
pub use protoarc_wire::{scheme, wire};

pub use bytes::Bytes;
pub use protoarc_tree::{
    AlgorithmId, ArcError, BlockStore, ChunkTreeConfig, ColdRef, CollectionProof,
    CollectionSiblings, DEFAULT_MAX_DECODE_DEPTH, DecodeOptions, EditOp, FieldDiff, FieldEdit,
    FieldMask, FieldPath, FieldProof, FieldValue, HashAlgorithm, HasherAlg, KeyedMapAbsenceProof,
    KeyedMapInclusionProof, KeyedMapSiblingProof, KeyedMapStep, KeyedMapUpdateWitness,
    MERKLE_ARITY, MapFieldAbsenceProof, MapKey, MapKeyRef, MemStore, MerkleCollection, MerkleMap,
    NodeKind, NodeRef, PathStep, ProofStep, ProofValue, ProtoArc, ProtoNode, RuleHasher,
    RuleHasherAlg, Scalar, Sha256Alg, Sha256Hasher, StoreError, Subscript, TreeHash, UnknownField,
    UpdateWitness, WireType, WitnessElementEdit, WitnessFieldEdit, WitnessMapEdit, WitnessNode,
    WitnessOp, build_4ary_merkle_tree, decode_node_block, decode_node_block_with,
    decode_node_block_with_config, encode_node_block, encode_node_block_with, hash_bytes_leaf,
    hash_collection_root, hash_string_leaf, merkle_4ary_path, provisional_chunk_config,
    verify_and_update_batch, verify_and_update_keyed_map, verify_and_update_root,
    verify_collection_proof, verify_keyed_map_absence, verify_keyed_map_inclusion,
    verify_map_field_absence, verify_proof,
};
#[cfg(feature = "mmap")]
pub use protoarc_tree::{FrozenLeaf, LeafRef, SlabBuilder, SlabError, SlabPin};
#[cfg(feature = "mmap")]
pub use protoarc_wire::FrozenLeafExt;
pub use protoarc_wire::{
    CanonicalScheme, CosmosAdr027Scheme, EncodingScheme, ExactScheme, ImplementationScheme,
    PackageSemVer, PackageVersionRange, ProtoArcWireExt, SchemeError, WireError, from_wire,
    from_wire_raw, from_wire_with_scheme, root_from_wire, root_from_wire_with,
    root_from_wire_with_scheme, roots_from_wire, to_wire_raw, to_wire_with_scheme,
};
