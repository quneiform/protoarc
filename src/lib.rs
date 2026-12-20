// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! `protoarc` — Verifiable, structurally shared, copy-on-write Protocol Buffer trees.
//!
//! Facade crate re-exporting [`protoarc_rule`], [`protoarc_tree`], and [`protoarc_wire`].

pub use protoarc_rule as rule;
pub use protoarc_tree as tree;
pub use protoarc_wire as wire_codec;

#[cfg(feature = "mmap")]
pub use protoarc_tree::slab;
pub use protoarc_tree::{
    cache, diff, digest, merkle_collection, node, observer, path, profile, proof, remote, sieve,
    store, traits, typed_cow, value, watch,
};
pub use protoarc_wire::{buffa_backend, compiled_schema, lazy, scheme, sieve as wire_sieve, wire};

pub use bytes::Bytes;
pub use protoarc_tree::{
    AlgorithmId, ArcError, Blake3Alg, Blake3Hasher, BlockKind, BlockStore, BlockStoreCounters,
    COLLECTION_CHUNK_SIZE, COLLECTION_THRESHOLD, CacheStats, CachedBlockStore, CachedNode,
    CelestiaNamespacedDaStore, ChunkTreeConfig, ClassEpochKey, ColdCollection, ColdRef, ColdTree,
    CollectionLevel, CollectionLevels, CollectionPath, CollectionProof, CollectionShape,
    CollectionSiblings, CountingBlockStore, CutBoundDerivedIndex, DA_SHARE_BYTES,
    DEFAULT_MAX_DECODE_DEPTH, DecodeOptions, DescriptorBinding, EditOp, EncryptedTeeBlockStore,
    EpochDaCutHeader, EpochSaltKey, FieldDiff, FieldEdit, FieldKind, FieldKindTable, FieldKindTag,
    FieldPath, FieldProof, FieldValue, HashAlgorithm, HasherAlg, IndexDependencyBasis, IndexRange,
    KeyedMapAbsenceProof, KeyedMapInclusionProof, KeyedMapSiblingProof, KeyedMapStep,
    KeyedMapUpdateWitness, LeafKind, MAP_COLLECTION_THRESHOLD, MAX_PROFILE_ALGORITHMS,
    MERKLE_ARITY, MapFieldAbsenceProof, MapKey, MapKeyRef, MapScheme, Mask, MemStore,
    MerkleCollection, MerkleMap, MessageId, NodeCache, NodeKind, NodeRef, NoopObserver,
    ObservableTree, ObservedTree, ObserverSnapshot, PROFILE_MAGIC, PROFILE_MAX_LEN,
    PROFILE_VERSION, PROFILE_VERSION_V2, PathStep, ProfiledRoots, ProofStep, ProofValue, ProtoArc,
    ProtoArcObserver, ProtoArcProfile, ProtoNode, ProtoTree, ProvableTree, RecordingObserver,
    RedactionMode, RootedTree, RuleHasher, RuleHasherAlg, SaltedLeafProof, SaltedRecordTree,
    Scalar, ScalarKind, Selection, Sha256Alg, Sha256Hasher, ShardedBlockStore,
    ShreddedWitnessRollup, SieveError, StoreBackedTree, StoreError, Stub, StubKind, Subscript,
    SubscriptKind, TAG_MAP_RADIX16_V1, TAG_PROFILE_ALGS, TAG_PROFILE_FULL, TREE_DESC_VERSION,
    TREE_DESC_VERSION_V3, TreeDesc, TreeHash, TypedNodeRef, UnknownField, UpdateWitness,
    UseClassSieve, ValueKind, ValueView, WatchId, WatchSet, WireCodec, WireType,
    WitnessElementEdit, WitnessFieldEdit, WitnessMapEdit, WitnessNode, WitnessOp, WitnessShard,
    build_4ary_merkle_tree, celestia_v0_namespace, decode_node_block, decode_node_block_with,
    decode_node_block_with_config, encode_node_block, encode_node_block_with, hash_bytes_leaf,
    hash_collection_root, hash_string_leaf, merkle_4ary_path, migrate_v2_to_v3_profiled,
    provisional_chunk_config, shred_entries_by_witness_budget, unwrap_key_in_attested_tee,
    verify_and_update_batch, verify_and_update_keyed_map, verify_and_update_root,
    verify_collection_proof, verify_keyed_map_absence, verify_keyed_map_inclusion,
    verify_map_field_absence, verify_proof, verify_radix16_v1_absence_with,
    verify_radix16_v1_inclusion_with, verify_salted_leaf_proof, verify_shredded_rollup,
    wrap_key_for_attested_tee,
};
#[cfg(feature = "mmap")]
pub use protoarc_tree::{FrozenLeaf, LeafRef, SlabBuilder, SlabError, SlabPin};
#[cfg(feature = "mmap")]
pub use protoarc_wire::FrozenLeafExt;
pub use protoarc_wire::{
    BuffaBackendError, BuffaTree, CanonicalScheme, CompiledField, CompiledFieldKind,
    CompiledMapKeyKind, CompiledMessage, CompiledSchema, CompiledSchemaRegistry, CompiledValueKind,
    CosmosAdr027Scheme, DeclaredScheme, EncodingScheme, ExactScheme, ImplementationScheme,
    LazyProtoArc, PackageSemVer, PackageVersionRange, ProtoArcWireExt, ProtoSchema,
    SIEVE_FIELD_OPTION_TAG, SchemeError, WireError, extract_use_class_sieve, from_wire,
    from_wire_compiled, from_wire_compiled_observed, from_wire_raw, from_wire_with_scheme,
    root_from_wire, root_from_wire_with, root_from_wire_with_scheme, roots_from_wire,
    to_wire_compiled, to_wire_compiled_declared, to_wire_raw, to_wire_with_scheme,
};
