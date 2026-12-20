// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! `protoarc-tree` — Immutable copy-on-write protobuf field trees, `BlockStore`,
//! `MerkleCollection`, encapsulated `MerkleMap`, and optional `mmap` slabs.
//!
//! Depends on `protoarc-rule` with **zero** `buffa` dependency.

#![cfg_attr(not(feature = "mmap"), forbid(unsafe_code))]

pub mod cache;
pub mod chunk_view;
pub mod diff;
pub mod diff_codec;
pub mod digest;
pub mod draft;
pub mod merkle_collection;
pub mod migrate;
pub mod node;
pub mod observer;
pub mod path;
pub mod persistent;
pub mod profile;
pub mod proof;
pub mod remote;
pub mod select;
pub mod sieve;
#[cfg(feature = "mmap")]
pub mod slab;
pub mod store;
pub mod traits;
pub mod typed_cow;
pub mod v04;
pub mod value;
pub mod watch;

pub use bytes::Bytes;
pub use cache::{CacheStats, CachedBlockStore, NodeCache};
pub use chunk_view::{
    ChunkReader, ColdView, ReaderStore, TREE_DESC_MAX_LEN, TREE_DESC_VERSION, TREE_DESC_VERSION_V3,
    TreeDesc, ViewBytes, ViewError, borrow_contiguous,
};
pub use diff::{EditOp, FieldDiff, FieldEdit};
pub use diff_codec::{DiffCodecError, FIELD_DIFF_MAGIC, FIELD_DIFF_VERSION};
pub use digest::{
    AlgorithmId, Blake3Alg, Blake3Hasher, ChunkTreeConfig, HashAlgorithm, HasherAlg, NodeKind,
    RuleHasher, RuleHasherAlg, Sha256Alg, Sha256Hasher, TreeHash, hash_bytes_leaf,
    hash_collection_root, hash_string_leaf, provisional_chunk_config,
};
pub use draft::ProtoDraft;
pub use merkle_collection::{
    MERKLE_ARITY, MerkleCollection, MerkleMap, build_4ary_merkle_tree, merkle_4ary_path,
};
pub use migrate::{MigrateError, migrate_v2_to_v3, migrate_v2_to_v3_profiled};
pub use node::{ArcError, ColdRef, NodeRef, ProtoArc, ProtoNode};
pub use observer::{
    NoopObserver, ObservableTree, ObservedTree, ObserverSnapshot, ProtoArcObserver,
    RecordingObserver,
};
pub use path::{FieldPath, IndexRange, PathStep, Subscript, SubscriptKind};
pub use persistent::{PersistentMap, PersistentVec};
pub use profile::ProfiledRoots;
pub use proof::{
    CollectionLevel, CollectionPath, CollectionProof, CollectionSiblings, FieldProof,
    KeyedMapAbsenceProof, KeyedMapInclusionProof, KeyedMapSiblingProof, KeyedMapStep,
    KeyedMapUpdateWitness, MapFieldAbsenceProof, ProofStep, ProofValue, UpdateWitness,
    WitnessElementEdit, WitnessFieldEdit, WitnessMapEdit, WitnessNode, WitnessOp,
    verify_and_update_batch, verify_and_update_keyed_map, verify_and_update_root,
    verify_collection_proof, verify_keyed_map_absence, verify_keyed_map_inclusion,
    verify_map_field_absence, verify_proof,
};
pub use protoarc_rule::{
    BlockKind, COLLECTION_CHUNK_SIZE, COLLECTION_THRESHOLD, CollectionLevels, CollectionShape,
    FieldKindTag, LeafKind, MAP_COLLECTION_THRESHOLD, MAX_PROFILE_ALGORITHMS, MapScheme,
    PROFILE_MAGIC, PROFILE_MAX_LEN, PROFILE_VERSION, PROFILE_VERSION_V2, ProtoArcProfile,
    RedactionMode, TAG_MAP_RADIX16_V1, TAG_PROFILE_ALGS, TAG_PROFILE_FULL,
    verify_radix16_v1_absence_with, verify_radix16_v1_inclusion_with,
};
pub use remote::StoreBackedTree;
pub use select::{FieldKind, FieldKindTable, Mask, MessageId, ScalarKind, Selection, ValueKind};
pub use sieve::{
    CelestiaNamespacedDaStore, ClassEpochKey, CutBoundDerivedIndex, DA_SHARE_BYTES,
    DA_SHARE_PAYLOAD_CAP, DescriptorBinding, EncryptedTeeBlockStore, EpochDaCutHeader,
    EpochSaltKey, IndexDependencyBasis, SALTED_PROOF_V1_MAGIC, SaltedLeafProof, SaltedRecordTree,
    ShreddedWitnessRollup, SieveError, UseClassSieve, WitnessShard, celestia_v0_namespace,
    hash_rollup_roots, hash_salted_leaf, hash_shard_entries, shred_entries_by_witness_budget,
    unwrap_key_in_attested_tee, verify_salted_leaf_proof, verify_shredded_rollup,
    wrap_key_for_attested_tee,
};
#[cfg(feature = "mmap")]
pub use slab::{FrozenLeaf, LeafRef, SlabBuilder, SlabError, SlabPin};
pub use store::{
    BlockStore, BlockStoreCounters, CountingBlockStore, DEFAULT_MAX_DECODE_DEPTH, DecodeOptions,
    Dehydrator, MemStore, ShardedBlockStore, StoreError, decode_node_block, decode_node_block_with,
    decode_node_block_with_config, encode_node_block, encode_node_block_with,
};
pub use traits::{ColdTree, ProtoTree, ProvableTree, RootedTree, ValueView, WireCodec};
pub use typed_cow::{CachedNode, TypedNodeRef};
pub use v04::{
    CommittedProtoArc, FIELD_DELTA_V1_MAGIC, FIELD_DELTA_V1_VERSION, FieldDeltaError, FieldDeltaOp,
    FieldDeltaV1, MapDeltaV1, ProjectionMask, ProtoArcValue, RepeatedDeltaV1,
};
pub use value::{
    ColdCollection, FieldValue, MapKey, MapKeyRef, Scalar, Stub, StubKind, UnknownField, WireType,
};
pub use watch::{WatchId, WatchSet};

#[cfg(feature = "mmap-sealed")]
pub mod sealed;
#[cfg(feature = "mmap-sealed")]
pub use sealed::{
    ChunkLocation, MmapSealedOptions, MmapSealedStore, SealedStoreError, SlabBacking,
};
