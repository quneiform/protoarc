// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! `protoarc-tree` — Immutable copy-on-write protobuf field trees, `StorageProvider` and
//! `CasArena` persistence, cold-spine PA3B ordered and Morton maps (`OrderedIndexCatalog`,
//! `OrderedBucketCache`, `fold_cold_roots`), fail-closed structural block and closure
//! verification (`verify_protoarc_block`, `verify_closure*`), `MaskTree` / `FunctorDemand` /
//! logarithmic `DerivedCache`, `CommittedDerivedIndex` and Cut transition witness builders,
//! plane-and-epoch disclosure salting, and storage-backed MultiRep (`RepArena`, `MultiRepArc`).
//!
//! Depends on `protoarc-rule` with **zero** `buffa` dependency.

#![cfg_attr(not(feature = "mmap"), forbid(unsafe_code))]

pub mod arena;
pub mod byte_range;
pub mod cache;
pub mod chunk_view;
#[cfg(any(feature = "conformance", all(test, feature = "multihash")))]
pub mod conformance;
pub mod derived_index;
pub mod diff;
pub mod diff_codec;
pub mod digest;
pub mod draft;
pub mod exposure;
pub mod functor;
pub mod hydration;
pub mod mask_tree;
pub mod merkle_collection;
pub mod migrate;
pub mod morton;
pub mod multirep;
pub mod node;
pub mod observer;
pub mod ordered;
pub mod patch_tree;
pub mod path;
pub mod persistent;
pub mod profile;
pub mod proof;
pub mod provider;
pub mod region_hash;
pub mod remote;
pub mod remote_transport;
pub mod select;
pub mod sieve;
#[cfg(feature = "mmap")]
pub mod slab;
pub mod store;
pub mod traits;
pub mod transfer;
pub mod typed_cow;
pub mod v04;
pub mod value;
pub mod watch;

pub use arena::{
    CasArena, CasArenaConfig, CasArenaStats, CasError, CasSlabBacking, DEFAULT_CAS_SLAB_BYTES,
    EpochDropReport, EpochId, EpochScope, ForkHandle, PromoteReport, PromotionPin, SlotId,
    VecSlabBacking,
};
pub use byte_range::{BytesChunkLevels, prove_bytes_range};
pub use bytes::Bytes;
pub use cache::{CacheStats, CachedBlockStore, NodeCache};
pub use chunk_view::{
    ChunkReader, ColdView, ReaderStore, TREE_DESC_MAX_LEN, TREE_DESC_VERSION, TREE_DESC_VERSION_V3,
    TreeDesc, ViewBytes, ViewError, borrow_contiguous,
};
pub use derived_index::{
    CommittedDerivedIndex, DeclaredDerivedIndexKind, DeclaredDerivedIndexSpec,
    TAG_DERIVED_INDEX_SPEC_V1, specs_computation_digest,
};
pub use diff::{EditOp, FieldDiff, FieldEdit};
pub use diff_codec::{DiffCodecError, FIELD_DIFF_MAGIC, FIELD_DIFF_VERSION, FIELD_DIFF_VERSION_V2};
pub use digest::{
    AlgorithmId, ChunkTreeConfig, HashAlgorithm, HasherAlg, NodeKind, RuleHasher, RuleHasherAlg,
    Sha256Alg, Sha256Hasher, TreeHash, hash_bytes_leaf, hash_collection_root, hash_string_leaf,
    provisional_chunk_config,
};
#[cfg(feature = "blake3")]
pub use digest::{Blake3Alg, Blake3Hasher};
#[cfg(feature = "keccak256")]
pub use digest::{Keccak256Alg, Keccak256Hasher};
pub use draft::ProtoDraft;
pub use exposure::{
    CrossCutDiffReport, DisclosureQuant, DisclosureStats, ExposureTracker, NovelExposureReport,
    ProofDisclosureAudit, check_cross_cut_differencing, diff_region_between_cuts,
    novel_region_for_value, opened_region_from_proofs, region_byte_count,
};
pub use functor::{
    ByteColumnKernels, CacheBudgetScope, CacheWeight, DEFAULT_DEAD_SWEEP_PROBE, DerivationId,
    DerivedCache, DerivedCachePolicy, DerivedCacheStats, DerivedUpdatePlan, ExecutionHint,
    ExecutionStrategy, FunctorDemand, IncrementalMapFold, MaskedMapStats, MemoizeError,
    SpanBoundDerived, masked_map_fixed_bytes, masked_map_values,
};
pub use hydration::{
    HashDemand, HydrationDemand, RegionalHoldProjection, dehydrate_region, evict_alg_region,
    hydrate_region, hydrate_region_with, materialize_alg_region, project_held_hashes,
    project_regional_hold, project_regional_hold_with,
};
pub use mask_tree::{
    AddI64Vec, BitsetOr, CappedAddU64, CommittedMaskTreeMeta, GuardedMaskTree,
    IndexRange as MaskIndexRange, JoinSemilattice, Lattice, MaskAnnotation, MaskCodecError,
    MaskGroup, MaskOverlap, MaskTree, MaxU64, MinU64, Presence, RegionMask, ZSet, has_path_overlap,
    verify_homomorphism,
};
pub use merkle_collection::{
    MERKLE_ARITY, MerkleCollection, MerkleMap, build_4ary_merkle_tree, merkle_4ary_path,
};
pub use migrate::{MigrateError, migrate_v2_to_v3, migrate_v2_to_v3_profiled};
pub use morton::{
    MortonBox, MortonBoxProof, MortonQueryResult, MortonQueryStats, MortonZRange, SpatialIndexView,
    morton_decode, morton_decode_with_tie, morton_encode, morton_encode_with_tie,
    morton_signed_coord, morton_unsign_coord, prove_cold_morton_box, query_morton_box,
    verify_morton_box_proof,
};
pub use multirep::{
    CrepId, CrepKind, JsonRepParams, MREP_BLOCK_MAGIC, MrepId, MultiRepArc, REP_INDEX_MANIFEST_TAG,
    RepArena, RepArenaStats, RepChildKey, RepDemand, RepEncoderFn, RepError, RepId,
    RepIndexCommitReceipt, RepIndexStagePlan, RepNode, RepNodeBuilder, SnapshotRepIndex,
};
pub use node::{ArcError, ColdRef, NodeRef, ProtoArc, ProtoNode};
pub use observer::{
    NoopObserver, ObservableTree, ObservedTree, ObserverSnapshot, ProtoArcObserver,
    RecordingObserver,
};
pub use ordered::{
    ColdFoldStats, ColdOrderedMutationStats, ColdOrderedPatch, ColdOrderedPatchBlock,
    ColdOrderedView, FoldedBlockReader, FoldedOrderedRoot, LayeredOrderedView, OrderedBucketCache,
    OrderedDelta, OrderedIndexCatalog, OrderedIndexSpec, OrderedIndexView, OrderedKey,
    OrderedMapView, OrderedProofNode, OrderedProtoMap, OrderedRangeProof, OrderedReader,
    OrderedWriter, SnapshotOrderedView, StagedOrderedIndexCommit, fold_cold_roots,
    next_prefix_bound, prove_cold_range, verify_ordered_range_proof,
};
pub use patch_tree::{
    BytePatchOp, PatchError, PatchOp, PatchTree, patch_tree_from_byte_range_overwrite,
};
pub use path::{ByteRange, FieldPath, IndexRange, PathStep, Subscript, SubscriptKind};
pub use persistent::{PersistentMap, PersistentVec};
pub use profile::{
    IndexingProfile, ProfiledRoots, provisional_radix16_sha256_profile, provisional_sha256_profile,
};
pub use proof::{
    ByteRangeProof, ChunkLevelSiblings, CollectionLevel, CollectionPath, CollectionProof,
    CollectionSiblings, FieldByteRangeProof, FieldByteRangeUpdateWitness, FieldProof,
    KeyedMapAbsenceProof, KeyedMapInclusionProof, KeyedMapPath, KeyedMapSiblingProof, KeyedMapStep,
    KeyedMapUpdateWitness, MapFieldAbsenceProof, ProofStep, ProofValue, UpdateWitness,
    WitnessElementEdit, WitnessFieldEdit, WitnessMapEdit, WitnessNode, WitnessOp,
    verify_and_update_batch, verify_and_update_field_byte_range, verify_and_update_keyed_map,
    verify_and_update_radix16_v1, verify_and_update_root, verify_byte_range_proof,
    verify_collection_proof, verify_field_byte_range_proof, verify_keyed_map_absence,
    verify_keyed_map_inclusion, verify_map_field_absence, verify_proof,
};
pub use protoarc_rule::{
    BlockKind, COLLECTION_CHUNK_SIZE, COLLECTION_THRESHOLD, CONCEPT_ENTRY_COUNT_FIELD,
    CONCEPT_ENTRY_INTERVALS_FIELD, CONCEPT_ENTRY_MAX_ORDINAL_FIELD,
    CONCEPT_ENTRY_MIN_ORDINAL_FIELD, CollectionLevels, CollectionShape, CutCommitment,
    CutTransitionJournal, CutTransitionWitness, CutWindowedWashoutProof, DERIVED_INDEX_DIR_FIELD,
    DERIVED_INDEX_ENTRIES_FIELD, FieldKindTag, LeafKind, MAP_COLLECTION_THRESHOLD,
    MAX_PROFILE_ALGORITHMS, MapScheme, PROFILE_MAGIC, PROFILE_MAX_LEN, PROFILE_VERSION,
    PROFILE_VERSION_V2, PROOF_WIRE_FORMAT_VERSION, ProofEnvelope, ProtoArcProfile, RedactionMode,
    TAG_CUT_V1, TAG_MAP_RADIX16_V1, TAG_PROFILE_ALGS, TAG_PROFILE_FULL, compute_cut_commitment,
    compute_cut_commitment_with, convert_cut_transition_witness_for, decode_byte_range_proof,
    decode_collection_proof, decode_cut_commitment, decode_cut_transition_journal,
    decode_cut_transition_witness, decode_cut_windowed_washout_proof,
    decode_field_byte_range_proof, decode_field_proof, decode_keyed_map_absence_proof,
    decode_keyed_map_inclusion_proof, decode_keyed_map_update_witness,
    decode_map_field_absence_proof, decode_proof_envelope, decode_tree_hash_wire,
    decode_witness_node, derived_index_count_path, derived_index_entries_map_path,
    derived_index_intervals_path, encode_byte_range_proof, encode_collection_proof,
    encode_cut_commitment, encode_cut_transition_journal, encode_cut_transition_witness,
    encode_cut_windowed_washout_proof, encode_field_byte_range_proof, encode_field_proof,
    encode_keyed_map_absence_proof, encode_keyed_map_inclusion_proof,
    encode_keyed_map_update_witness, encode_map_field_absence_proof, encode_proof_envelope,
    encode_tree_hash_wire, encode_witness_node, validate_packed_intervals,
    verify_and_update_batch_tree, verify_and_update_radix16_v1_with,
    verify_cut_derived_index_transition_sha256, verify_cut_indexed_absence,
    verify_cut_indexed_absence_with, verify_cut_indexed_inclusion,
    verify_cut_indexed_inclusion_with, verify_cut_transition, verify_cut_transition_wire_with,
    verify_cut_transition_wire_with_rule, verify_cut_transition_with,
    verify_cut_transition_with_rule, verify_cut_transition_with_rule_tree,
    verify_cut_windowed_washout, verify_cut_windowed_washout_with, verify_radix16_v1_absence_with,
    verify_radix16_v1_inclusion_with,
};
pub use provider::{
    BlockReader, BlockStoreBridge, BlockWriter, BorrowedBlock, BorrowedBlockReader,
    BulkIngestWriter, CachedSnapshot, CommitReceipt, DynBorrowedBlockReader, ExpectedBlockKind,
    LocalityHint, MemBlockGuard, MemProvider, MemSnapshot, MemWriteTx, ProviderError,
    PublishedManifest, ReaderAsBlockStore, ReclaimOptions, ReclaimReport, SharedBlockPool,
    SharedPoolStats, SnapshotId, SnapshotView, StorageProvider, SyncMode, VerifiedBlock,
    VerifyMode, VerifyReport, WriteTransaction, compute_reachable_closure, dehydrate_into_tx,
    extract_protoarc_children, verify_block_digest, verify_closure,
    verify_closure_allowing_missing, verify_closure_with, verify_protoarc_block,
};
pub use region_hash::TAG_REGION_HASH;
pub use remote::StoreBackedTree;
pub use remote_transport::{
    DEFAULT_REMOTE_BATCH_SIZE, HttpCasConfig, HttpCasTransport, RemoteBlockStore,
    RemoteBlockStoreConfig, RemoteBlockTransport, RemoteTransportError, RemoteTransportStats,
    decode_batch_request, decode_batch_response, decode_closure_stream, encode_batch_request,
    encode_batch_response, encode_closure_frame, format_hash_path,
};
pub use select::{FieldKind, FieldKindTable, Mask, MessageId, ScalarKind, Selection, ValueKind};
pub use sieve::{
    CelestiaNamespacedDaStore, ClassEpochKey, CutBoundDerivedIndex, DA_SHARE_BYTES,
    DA_SHARE_PAYLOAD_CAP, DescriptorBinding, EncryptedBlockStore, EpochDaCutHeader, EpochSaltKey,
    IndexDependencyBasis, SALTED_PROOF_V1_MAGIC, SaltedLeafProof, SaltedRecordTree,
    ShreddedWitnessRollup, SieveError, UseClassSieve, WitnessShard, celestia_v0_namespace,
    hash_rollup_roots, hash_salted_leaf, hash_shard_entries, shred_entries_by_witness_budget,
    unwrap_scoped_class_key, verify_salted_leaf_proof, verify_shredded_rollup,
    wrap_scoped_class_key,
};
#[allow(deprecated)]
pub use sieve::{EncryptedTeeBlockStore, unwrap_key_in_attested_tee, wrap_key_for_attested_tee};
#[cfg(feature = "mmap")]
pub use slab::{FrozenLeaf, LeafRef, SlabBuilder, SlabError, SlabPin};
pub use store::{
    BlockStore, BlockStoreCounters, CountingBlockStore, DEFAULT_MAX_DECODE_DEPTH,
    DEFAULT_SHARD_COUNT, DecodeOptions, Dehydrator, MemStore, ShardedBlockStore, StoreError,
    decode_node_block, decode_node_block_with, decode_node_block_with_config, encode_node_block,
    encode_node_block_with,
};
pub use traits::{ColdTree, ProtoTree, ProvableTree, RootedTree, ValueView, WireCodec};
pub use transfer::{
    ProjectedExportReport, ProjectedRootSpec, TransferError, TransferOptions, TransferReport,
    export_manifests, export_manifests_into_bulk, export_manifests_with_hook,
    export_projected_manifest,
};
pub use typed_cow::{CachedNode, TypedNodeRef};
pub use v04::{
    CommittedProtoArc, FIELD_DELTA_V1_MAGIC, FIELD_DELTA_V1_VERSION, FieldDeltaError, FieldDeltaOp,
    FieldDeltaV1, MapDeltaV1, ProjectionMask, ProtoArcValue, RepeatedDeltaV1,
};
pub use value::{
    ColdCollection, FieldValue, MapKey, MapKeyRef, Scalar, Stub, StubKind, UnknownField, WireType,
};
pub use watch::{WatchId, WatchSet};

#[cfg(feature = "mmap-protected-slab")]
pub mod protected_slab;
#[cfg(feature = "mmap-protected-slab")]
pub mod protected_slab_provider;
#[cfg(feature = "mmap-protected-slab")]
pub use protected_slab::{
    ChunkLocation, MmapProtectedSlab, MmapProtectedSlabOptions, ProtectedSlabError,
    ProtectedSlabGuard, SlabBacking, SlabCompactionReport,
};
#[cfg(feature = "mmap-protected-slab")]
pub use protected_slab_provider::{
    ProtectedSlabProvider, ProtectedSlabSnapshot, ProtectedSlabWriteTx,
};

#[cfg(feature = "mmap-protected-slab")]
#[deprecated(note = "renamed to `protected_slab`")]
pub mod sealed {
    pub use crate::protected_slab::{
        ChunkLocation, MmapProtectedSlab, MmapProtectedSlabOptions, ProtectedSlabError,
        ProtectedSlabGuard, SlabBacking, SlabCompactionReport, page_size,
    };

    #[deprecated(note = "renamed to `MmapProtectedSlab`")]
    pub type MmapSealedStore = MmapProtectedSlab;
    #[deprecated(note = "renamed to `MmapProtectedSlabOptions`")]
    pub type MmapSealedOptions = MmapProtectedSlabOptions;
    #[deprecated(note = "renamed to `ProtectedSlabError`")]
    pub type SealedStoreError = ProtectedSlabError;
    #[deprecated(note = "renamed to `ProtectedSlabGuard`")]
    pub type SealedBlockGuard = ProtectedSlabGuard;
}

#[cfg(feature = "mmap-protected-slab")]
#[deprecated(note = "renamed to `protected_slab_provider`")]
pub mod sealed_provider {
    pub use crate::protected_slab_provider::{
        ProtectedSlabProvider, ProtectedSlabSnapshot, ProtectedSlabWriteTx,
    };

    #[deprecated(note = "renamed to `ProtectedSlabProvider`")]
    pub type SealedProvider = ProtectedSlabProvider;
    #[deprecated(note = "renamed to `ProtectedSlabSnapshot`")]
    pub type SealedSnapshot = ProtectedSlabSnapshot;
    #[deprecated(note = "renamed to `ProtectedSlabWriteTx`")]
    pub type SealedWriteTx<'a> = ProtectedSlabWriteTx<'a>;
}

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
