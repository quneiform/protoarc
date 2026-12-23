// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! `protoarc` — Verifiable, structurally shared, copy-on-write Protocol Buffer trees.
//!
//! Facade crate re-exporting [`protoarc_rule`], [`protoarc_tree`], and [`protoarc_wire`].

pub use protoarc_rule as rule;
pub use protoarc_tree as tree;
pub use protoarc_wire as wire_codec;

#[cfg(feature = "conformance")]
pub use protoarc_tree::conformance;
#[cfg(feature = "mmap")]
pub use protoarc_tree::slab;
pub use protoarc_tree::{
    arena, cache, diff, digest, mask_tree, merkle_collection, morton, node, observer, ordered,
    path, profile, proof, provider, remote, sieve, store, traits, transfer, typed_cow, value,
    watch,
};
pub use protoarc_wire::{buffa_backend, compiled_schema, lazy, scheme, sieve as wire_sieve, wire};

pub use bytes::Bytes;
pub use protoarc_tree::{
    AlgorithmId, ArcError, Blake3Alg, Blake3Hasher, BlockKind, BlockReader, BlockStore,
    BlockStoreBridge, BlockStoreCounters, BlockWriter, BorrowedBlock, BorrowedBlockReader,
    BulkIngestWriter, COLLECTION_CHUNK_SIZE, COLLECTION_THRESHOLD, CacheStats, CachedBlockStore,
    CachedNode, CachedSnapshot, CasArena, CasArenaConfig, CasArenaStats, CasError, CasSlabBacking,
    CelestiaNamespacedDaStore, ChunkTreeConfig, ClassEpochKey, ColdCollection, ColdOrderedView,
    ColdRef, ColdTree, CollectionLevel, CollectionLevels, CollectionPath, CollectionProof,
    CollectionShape, CollectionSiblings, CommitReceipt, CountingBlockStore, CutBoundDerivedIndex,
    DA_SHARE_BYTES, DEFAULT_CAS_SLAB_BYTES, DEFAULT_MAX_DECODE_DEPTH, DecodeOptions,
    DescriptorBinding, DynBorrowedBlockReader, EditOp, EncryptedTeeBlockStore, EpochDaCutHeader,
    EpochDropReport, EpochId, EpochSaltKey, EpochScope, FieldDiff, FieldEdit, FieldKind,
    FieldKindTable, FieldKindTag, FieldPath, FieldProof, FieldValue, ForkHandle, HashAlgorithm,
    HasherAlg, IndexDependencyBasis, IndexRange, Keccak256Alg, Keccak256Hasher,
    KeyedMapAbsenceProof, KeyedMapInclusionProof, KeyedMapSiblingProof, KeyedMapStep,
    KeyedMapUpdateWitness, LayeredOrderedView, LeafKind, LocalityHint, MAP_COLLECTION_THRESHOLD,
    MAX_PROFILE_ALGORITHMS, MERKLE_ARITY, MapFieldAbsenceProof, MapKey, MapKeyRef, MapScheme, Mask,
    MaskAnnotation, MaskGroup, MaskIndexRange, MaskOverlap, MaskTree, MemBlockGuard, MemProvider,
    MemSnapshot, MemStore, MemWriteTx, MerkleCollection, MerkleMap, MessageId, MortonBox,
    MortonBoxProof, MortonQueryResult, MortonQueryStats, MortonZRange, NodeCache, NodeKind,
    NodeRef, NoopObserver, ObservableTree, ObservedTree, ObserverSnapshot, OrderedDelta,
    OrderedIndexView, OrderedKey, OrderedMapView, OrderedProofNode, OrderedProtoMap,
    OrderedRangeProof, OrderedReader, OrderedWriter, PROFILE_MAGIC, PROFILE_MAX_LEN,
    PROFILE_VERSION, PROFILE_VERSION_V2, PathStep, Presence, ProfiledRoots, ProjectedExportReport,
    ProjectedRootSpec, PromoteReport, PromotionPin, ProofStep, ProofValue, ProtoArc,
    ProtoArcObserver, ProtoArcProfile, ProtoNode, ProtoTree, ProvableTree, ProviderError,
    PublishedManifest, ReaderAsBlockStore, ReclaimOptions, ReclaimReport, RecordingObserver,
    RedactionMode, RegionMask, RootedTree, RuleHasher, RuleHasherAlg, SaltedLeafProof,
    SaltedRecordTree, Scalar, ScalarKind, Selection, Sha256Alg, Sha256Hasher, ShardedBlockStore,
    ShreddedWitnessRollup, SieveError, SlotId, SnapshotId, SnapshotOrderedView, SnapshotView,
    SpatialIndexView, StorageProvider, StoreBackedTree, StoreError, Stub, StubKind, Subscript,
    SubscriptKind, SyncMode, TAG_MAP_RADIX16_V1, TAG_PROFILE_ALGS, TAG_PROFILE_FULL,
    TREE_DESC_VERSION, TREE_DESC_VERSION_V3, TransferError, TransferOptions, TransferReport,
    TreeDesc, TreeHash, TypedNodeRef, UnknownField, UpdateWitness, UseClassSieve, ValueKind,
    ValueView, VecSlabBacking, VerifyMode, VerifyReport, WatchId, WatchSet, WireCodec, WireType,
    WitnessElementEdit, WitnessFieldEdit, WitnessMapEdit, WitnessNode, WitnessOp, WitnessShard,
    WriteTransaction, ZSet, build_4ary_merkle_tree, celestia_v0_namespace, decode_node_block,
    decode_node_block_with, decode_node_block_with_config, dehydrate_into_tx, encode_node_block,
    encode_node_block_with, export_manifests, export_manifests_into_bulk,
    export_manifests_with_hook, export_projected_manifest, hash_bytes_leaf, hash_collection_root,
    hash_string_leaf, merkle_4ary_path, migrate_v2_to_v3_profiled, morton_decode,
    morton_decode_with_tie, morton_encode, morton_encode_with_tie, morton_signed_coord,
    morton_unsign_coord, next_prefix_bound, provisional_chunk_config, query_morton_box,
    shred_entries_by_witness_budget, unwrap_key_in_attested_tee, verify_and_update_batch,
    verify_and_update_keyed_map, verify_and_update_root, verify_collection_proof,
    verify_keyed_map_absence, verify_keyed_map_inclusion, verify_map_field_absence,
    verify_morton_box_proof, verify_ordered_range_proof, verify_proof,
    verify_radix16_v1_absence_with, verify_radix16_v1_inclusion_with, verify_salted_leaf_proof,
    verify_shredded_rollup, wrap_key_for_attested_tee,
};
#[cfg(feature = "mmap-protected-slab")]
pub use protoarc_tree::{
    ChunkLocation, MmapProtectedSlab, MmapProtectedSlabOptions, ProtectedSlabError,
    ProtectedSlabGuard, ProtectedSlabProvider, ProtectedSlabSnapshot, ProtectedSlabWriteTx,
    SlabBacking, SlabCompactionReport,
};
#[cfg(feature = "mmap-protected-slab")]
#[deprecated(note = "renamed to `MmapProtectedSlab`")]
pub type MmapSealedStore = MmapProtectedSlab;
#[cfg(feature = "mmap-protected-slab")]
#[deprecated(note = "renamed to `MmapProtectedSlabOptions`")]
pub type MmapSealedOptions = MmapProtectedSlabOptions;
#[cfg(feature = "mmap-protected-slab")]
#[deprecated(note = "renamed to `ProtectedSlabError`")]
pub type SealedStoreError = ProtectedSlabError;
#[cfg(feature = "mmap-protected-slab")]
#[deprecated(note = "renamed to `ProtectedSlabGuard`")]
pub type SealedBlockGuard = ProtectedSlabGuard;
#[cfg(feature = "mmap-protected-slab")]
#[deprecated(note = "renamed to `ProtectedSlabProvider`")]
pub type SealedProvider = ProtectedSlabProvider;
#[cfg(feature = "mmap-protected-slab")]
#[deprecated(note = "renamed to `ProtectedSlabSnapshot`")]
pub type SealedSnapshot = ProtectedSlabSnapshot;
#[cfg(feature = "mmap-protected-slab")]
#[deprecated(note = "renamed to `ProtectedSlabWriteTx`")]
pub type SealedWriteTx<'a> = ProtectedSlabWriteTx<'a>;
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
