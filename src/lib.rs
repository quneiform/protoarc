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

pub use diff::{EditOp, FieldDiff, FieldEdit};
pub use digest::{HashAlgorithm, TreeHash};
pub use merkle_collection::{MERKLE_ARITY, build_4ary_merkle_tree, merkle_4ary_path};
pub use node::{ArcError, NodeRef, ProtoArc, ProtoNode};
pub use path::{FieldMask, FieldPath, PathStep, Subscript};
pub use proof::{CollectionSiblings, FieldProof, ProofStep, verify_proof};
pub use scheme::{
    CanonicalScheme, CosmosAdr027Scheme, EncodingScheme, ExactScheme, SchemeError,
};
#[cfg(feature = "mmap")]
pub use slab::{FrozenLeaf, LeafRef, SlabBuilder, SlabError, SlabPin};
pub use store::{
    BlockStore, DEFAULT_MAX_DECODE_DEPTH, DecodeOptions, MemStore, decode_node_block,
    decode_node_block_with, encode_node_block,
};
pub use value::{FieldValue, MapKey, Scalar, UnknownField, WireType};
pub use wire::{WireError, from_wire, from_wire_raw, from_wire_with_scheme, to_wire};
