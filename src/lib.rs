//! `protoarc` — Manifold-native immutable copy-on-write protobuf trees.

pub mod diff;
pub mod digest;
pub mod merkle_collection;
pub mod node;
pub mod path;
pub mod proof;
pub mod scheme;
#[cfg(feature = "mmap")]
pub mod slab;
pub mod store;
pub mod value;
pub mod wire;

pub use bytes::Bytes;
pub use diff::{EditOp, FieldDiff, FieldEdit};
pub use digest::{
    HashAlgorithm, NodeKind, TreeHash, hash_bytes_leaf, hash_collection_root, hash_string_leaf,
};
pub use merkle_collection::{
    MERKLE_ARITY, MerkleCollection, build_4ary_merkle_tree, merkle_4ary_path,
};
pub use node::{ArcError, NodeRef, ProtoArc, ProtoNode};
pub use path::{FieldMask, FieldPath, PathStep, Subscript};
pub use proof::{
    CollectionProof, CollectionSiblings, FieldProof, ProofStep, ProofValue,
    verify_collection_proof, verify_proof,
};
pub use scheme::{CanonicalScheme, CosmosAdr027Scheme, EncodingScheme, ExactScheme, SchemeError};
#[cfg(feature = "mmap")]
pub use slab::{FrozenLeaf, LeafRef, SlabBuilder, SlabError, SlabPin};
pub use store::{
    BlockStore, DEFAULT_MAX_DECODE_DEPTH, DecodeOptions, MemStore, StoreError, decode_node_block,
    decode_node_block_with, encode_node_block,
};
pub use value::{FieldValue, MapKey, Scalar, UnknownField, WireType};
pub use wire::{
    WireError, from_wire, from_wire_raw, from_wire_with_scheme, to_wire_raw, to_wire_with_scheme,
};
