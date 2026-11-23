//! `protoarc` — Manifold-native immutable copy-on-write protobuf trees.

pub mod diff;
pub mod digest;
pub mod node;
pub mod path;
pub mod proof;
#[cfg(feature = "mmap")]
pub mod slab;
pub mod store;
pub mod value;
pub mod wire;

pub use diff::{EditOp, FieldDiff, FieldEdit};
pub use digest::Digest;
pub use node::{ArcError, NodeRef, ProtoArc, ProtoNode};
pub use path::{FieldMask, FieldPath, PathStep, Subscript};
pub use proof::{CollectionSiblings, FieldProof, ProofStep, verify_proof};
#[cfg(feature = "mmap")]
pub use slab::{FrozenLeaf, LeafRef, SlabBuilder, SlabError, SlabPin};
pub use store::{
    BlockStore, DEFAULT_MAX_DECODE_DEPTH, DecodeOptions, MemStore, decode_node_block,
    decode_node_block_with, encode_node_block,
};
pub use value::{FieldValue, MapKey, Scalar, UnknownField, WireType};
pub use wire::{WireError, from_wire_raw, to_wire};
