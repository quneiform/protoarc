// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! `protoarc` — Verifiable, structurally shared, copy-on-write Protocol Buffer trees.
//!
//! Facade crate re-exporting [`protoarc_rule`], [`protoarc_tree`], and [`protoarc_wire`].

#[cfg(feature = "arcstar")]
pub use protoarc_arcstar as arcstar;
#[cfg(feature = "der")]
pub use protoarc_der as der;
#[cfg(feature = "layout")]
pub use protoarc_layout as layout;
pub use protoarc_rule as rule;
pub use protoarc_tree as tree;
#[cfg(feature = "view")]
pub use protoarc_view as view;
pub use protoarc_wire as wire_codec;

#[cfg(feature = "conformance")]
pub use protoarc_tree::conformance;
#[cfg(feature = "mmap-protected-slab")]
#[deprecated(note = "renamed to `protected_slab`")]
#[allow(deprecated)]
pub use protoarc_tree::sealed;
#[cfg(feature = "mmap-protected-slab")]
#[deprecated(note = "renamed to `protected_slab_provider`")]
#[allow(deprecated)]
pub use protoarc_tree::sealed_provider;
#[cfg(feature = "mmap")]
pub use protoarc_tree::slab;
pub use protoarc_tree::{
    arena, byte_range, cache, derived_index, diff, digest, exposure, functor, hydration, mask_tree,
    merkle_collection, morton, node, observer, ordered, patch_tree, path, profile, proof, provider,
    region_hash, remote, sieve, store, traits, transfer, typed_cow, value, watch,
};
#[cfg(feature = "mmap-protected-slab")]
pub use protoarc_tree::{protected_slab, protected_slab_provider};
pub use protoarc_wire::{
    buffa_backend, compiled_schema, derived_index as wire_derived_index, lazy, mask_algebra,
    scheme, sieve as wire_sieve, wire,
};

pub use bytes::Bytes;
pub use protoarc_tree::{
    AddI64Vec, AlgorithmId, ArcError, BitsetOr, Blake3Alg, Blake3Hasher, BlockKind, BlockReader,
    BlockStore, BlockStoreBridge, BlockStoreCounters, BlockWriter, BorrowedBlock,
    BorrowedBlockReader, BulkIngestWriter, COLLECTION_CHUNK_SIZE, COLLECTION_THRESHOLD, CacheStats,
    CachedBlockStore, CachedNode, CachedSnapshot, CappedAddU64, CasArena, CasArenaConfig,
    CasArenaStats, CasError, CasSlabBacking, CelestiaNamespacedDaStore, ChunkTreeConfig,
    ClassEpochKey, ColdCollection, ColdOrderedView, ColdRef, ColdTree, CollectionLevel,
    CollectionLevels, CollectionPath, CollectionProof, CollectionShape, CollectionSiblings,
    CommitReceipt, CommittedMaskTreeMeta, CountingBlockStore, CrossCutDiffReport,
    CutBoundDerivedIndex, DA_SHARE_BYTES, DEFAULT_CAS_SLAB_BYTES, DEFAULT_MAX_DECODE_DEPTH,
    DecodeOptions, DescriptorBinding, DisclosureStats, DynBorrowedBlockReader, EditOp,
    EncryptedTeeBlockStore, EpochDaCutHeader, EpochDropReport, EpochId, EpochSaltKey, EpochScope,
    ExposureTracker, FieldDiff, FieldEdit, FieldKind, FieldKindTable, FieldKindTag, FieldPath,
    FieldProof, FieldValue, ForkHandle, GuardedMaskTree, HashAlgorithm, HashDemand, HasherAlg,
    HydrationDemand, IndexDependencyBasis, IndexRange, JoinSemilattice, Keccak256Alg,
    Keccak256Hasher, KeyedMapAbsenceProof, KeyedMapInclusionProof, KeyedMapSiblingProof,
    KeyedMapStep, KeyedMapUpdateWitness, Lattice, LayeredOrderedView, LeafKind, LocalityHint,
    MAP_COLLECTION_THRESHOLD, MAX_PROFILE_ALGORITHMS, MERKLE_ARITY, MapFieldAbsenceProof, MapKey,
    MapKeyRef, MapScheme, Mask, MaskAnnotation, MaskCodecError, MaskGroup, MaskIndexRange,
    MaskOverlap, MaskTree, MaxU64, MemBlockGuard, MemProvider, MemSnapshot, MemStore, MemWriteTx,
    MerkleCollection, MerkleMap, MessageId, MinU64, MortonBox, MortonBoxProof, MortonQueryResult,
    MortonQueryStats, MortonZRange, NodeCache, NodeKind, NodeRef, NoopObserver,
    NovelExposureReport, ObservableTree, ObservedTree, ObserverSnapshot, OrderedDelta,
    OrderedIndexView, OrderedKey, OrderedMapView, OrderedProofNode, OrderedProtoMap,
    OrderedRangeProof, OrderedReader, OrderedWriter, PROFILE_MAGIC, PROFILE_MAX_LEN,
    PROFILE_VERSION, PROFILE_VERSION_V2, PathStep, Presence, ProfiledRoots, ProjectedExportReport,
    ProjectedRootSpec, PromoteReport, PromotionPin, ProofStep, ProofValue, ProtoArc,
    ProtoArcObserver, ProtoArcProfile, ProtoNode, ProtoTree, ProvableTree, ProviderError,
    PublishedManifest, ReaderAsBlockStore, ReclaimOptions, ReclaimReport, RecordingObserver,
    RedactionMode, RegionMask, RegionalHoldProjection, RootedTree, RuleHasher, RuleHasherAlg,
    SaltedLeafProof, SaltedRecordTree, Scalar, ScalarKind, Selection, Sha256Alg, Sha256Hasher,
    ShardedBlockStore, ShreddedWitnessRollup, SieveError, SlotId, SnapshotId, SnapshotOrderedView,
    SnapshotView, SpatialIndexView, StorageProvider, StoreBackedTree, StoreError, Stub, StubKind,
    Subscript, SubscriptKind, SyncMode, TAG_MAP_RADIX16_V1, TAG_PROFILE_ALGS, TAG_PROFILE_FULL,
    TREE_DESC_VERSION, TREE_DESC_VERSION_V3, TransferError, TransferOptions, TransferReport,
    TreeDesc, TreeHash, TypedNodeRef, UnknownField, UpdateWitness, UseClassSieve, ValueKind,
    ValueView, VecSlabBacking, VerifyMode, VerifyReport, WatchId, WatchSet, WireCodec, WireType,
    WitnessElementEdit, WitnessFieldEdit, WitnessMapEdit, WitnessNode, WitnessOp, WitnessShard,
    WriteTransaction, ZSet, build_4ary_merkle_tree, celestia_v0_namespace,
    check_cross_cut_differencing, decode_node_block, decode_node_block_with,
    decode_node_block_with_config, dehydrate_into_tx, dehydrate_region, diff_region_between_cuts,
    encode_node_block, encode_node_block_with, evict_alg_region, export_manifests,
    export_manifests_into_bulk, export_manifests_with_hook, export_projected_manifest,
    has_path_overlap, hash_bytes_leaf, hash_collection_root, hash_string_leaf, hydrate_region,
    hydrate_region_with, materialize_alg_region, merkle_4ary_path, migrate_v2_to_v3_profiled,
    morton_decode, morton_decode_with_tie, morton_encode, morton_encode_with_tie,
    morton_signed_coord, morton_unsign_coord, next_prefix_bound, novel_region_for_value,
    project_held_hashes, project_regional_hold, project_regional_hold_with,
    provisional_chunk_config, query_morton_box, shred_entries_by_witness_budget,
    unwrap_key_in_attested_tee, verify_and_update_batch, verify_and_update_keyed_map,
    verify_and_update_root, verify_collection_proof, verify_keyed_map_absence,
    verify_keyed_map_inclusion, verify_map_field_absence, verify_morton_box_proof,
    verify_ordered_range_proof, verify_proof, verify_radix16_v1_absence_with,
    verify_radix16_v1_inclusion_with, verify_salted_leaf_proof, verify_shredded_rollup,
    wrap_key_for_attested_tee,
};
pub use protoarc_tree::{
    ByteColumnKernels, BytePatchOp, ByteRange, ByteRangeProof, BytesChunkLevels,
    CONCEPT_ENTRY_COUNT_FIELD, CONCEPT_ENTRY_INTERVALS_FIELD, CONCEPT_ENTRY_MAX_ORDINAL_FIELD,
    CONCEPT_ENTRY_MIN_ORDINAL_FIELD, ChunkLevelSiblings, CommittedDerivedIndex, CutCommitment,
    CutWindowedWashoutProof, DERIVED_INDEX_DIR_FIELD, DERIVED_INDEX_ENTRIES_FIELD,
    DeclaredDerivedIndexKind, DeclaredDerivedIndexSpec, DerivationId, DerivedCache,
    DerivedUpdatePlan, DisclosureQuant, ExecutionHint, ExecutionStrategy, FIELD_DIFF_VERSION_V2,
    FieldByteRangeProof, FieldByteRangeUpdateWitness, FunctorDemand, IncrementalMapFold,
    KeyedMapPath, MaskedMapStats, MemoizeError, PatchError, PatchOp, PatchTree,
    ProofDisclosureAudit, SharedBlockPool, SharedPoolStats, SpanBoundDerived, TAG_CUT_V1,
    TAG_DERIVED_INDEX_SPEC_V1, TAG_REGION_HASH, compute_cut_commitment,
    compute_cut_commitment_with, derived_index_count_path, derived_index_entries_map_path,
    derived_index_intervals_path, masked_map_fixed_bytes, masked_map_values,
    opened_region_from_proofs, patch_tree_from_byte_range_overwrite, prove_bytes_range,
    region_byte_count, specs_computation_digest, validate_packed_intervals,
    verify_and_update_field_byte_range, verify_byte_range_proof,
    verify_cut_derived_index_transition_sha256, verify_cut_indexed_absence,
    verify_cut_indexed_absence_with, verify_cut_indexed_inclusion,
    verify_cut_indexed_inclusion_with, verify_cut_windowed_washout,
    verify_cut_windowed_washout_with, verify_field_byte_range_proof, verify_homomorphism,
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
    ALGEBRA_FIELD_OPTION_TAG, AlgebraClass, BinaryCombinerFn, BuffaBackendError, BuffaTree,
    BuiltinFieldAlgebra, CanonicalScheme, CompiledField, CompiledFieldKind, CompiledMapKeyKind,
    CompiledMessage, CompiledSchema, CompiledSchemaRegistry, CompiledValueKind, CosmosAdr027Scheme,
    CustomAlgebraRegistry, DERIVED_INDEX_FIELD_OPTION_TAG, DeclaredScheme, EncodingScheme,
    ExactScheme, ExpandedRegion, FieldAlgebraRule, ImplementationScheme, LawVerificationReceipt,
    LawViolation, LazyProtoArc, MaskAlgebraError, PackageSemVer, PackageVersionRange,
    ProductAlgebraEngine, ProductAlgebraPlan, ProtoArcWireExt, ProtoSchema,
    RegisteredCustomAlgebra, SIEVE_FIELD_OPTION_TAG, SchemeError, UnaryNegateFn, WireError,
    expand_positive_region, extract_derived_index_specs, extract_field_algebra_options,
    extract_message_algebra_plan, extract_use_class_sieve, fold_canonical, from_wire,
    from_wire_compiled, from_wire_compiled_observed, from_wire_raw, from_wire_with_scheme,
    root_from_wire, root_from_wire_with, root_from_wire_with_scheme, roots_from_wire,
    to_wire_compiled, to_wire_compiled_declared, to_wire_raw, to_wire_with_scheme,
    verify_algebra_laws,
};
