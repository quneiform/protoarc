// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! PaDB — Spanner-inspired ProtoArc 0.9.2 example database combining:
//! - **Hard locality over disclosure planes:** mandatory, fail-closed isolation per
//!   `protoarc.sieve` use class (`public`, `eu_residency`, `enclave_notes`) with disjoint physical
//!   storage providers, domain-scoped AEAD encryption (`EncryptedBlockStore` + `ClassEpochKey`),
//!   epoch-salted cross-domain boundary commitments (`EpochSaltKey` + `SaltedRecordTree`),
//!   mixed-plane inline block refusal, fail-closed `verify_closure` audits, and independent
//!   crypto-shredding.
//! - **Soft locality over 2D Morton Z-order maps:** advisory 2D spatial clustering via
//!   `OrderedKey::from_morton_with_tie([x, y], record_id)`, cold-spine `OrderedIndexCatalog` +
//!   `ColdOrderedPatch` + `OrderedBucketCache` updates (zero full in-memory map mirrors),
//!   nibble-aligned dynamic splits and merges, soft shard-bucket affinity via
//!   `LocalityHint::key_prefix`, bounded-stale local-zone follower reads, and split-invariant cold
//!   Patricia folding (`protoarc::fold_cold_roots`) producing canonical `OrderedProtoMap` roots
//!   and verifiable `MortonBoxProof<2>` / `ProofEnvelope` proofs with zero global roots on the
//!   write path.

#![forbid(unsafe_code)]

pub mod clock;
pub mod db;
pub mod locality;
pub mod split;

pub use clock::{Clock, SimClock, Timestamp, TimestampBounds};
pub use db::{
    ClusterConfig, EnclaveNotesInput, EntityFieldView, GEO_LEDGER_FDS_BYTES, GEO_RECORD_MESSAGE,
    GeoRecordInput, PaDb, PaDbCommitReceipt, PaDbEntity, PaDbMortonQueryResult, PaDbSnapshot,
    PaDbWriteTx, PreparedTwoPcHandle, ResidentIdentityInput, RootScope, RootedCut,
    load_geo_ledger_sieve,
};
pub use locality::{
    AuthContext, DecomposedRecord, DomainCounters, DomainMetricsSnapshot, DomainPolicy,
    DomainReplicaStore, DomainSnapshotView, PLANE_ENCLAVE_NOTES, PLANE_EU_RESIDENCY, PLANE_PUBLIC,
    PaDbError, PlacementDomain, ReplicaBackend, ReplicaProvider, ReplicaSnapshot, ReplicaWriteTx,
    decompose_record_by_sieve, field_owner_domain, geo_fields, morton_locality_hint,
    morton_soft_shard, validate_no_mixed_plane_inline,
};
pub use split::{
    PreparedTxState, SplitCutRecord, SplitGroup, SplitId, SplitKeyRange, SplitReplica,
    bytes_to_nibbles, decode_entity_ptr, encode_entity_ptr, nibbles_to_bytes_padded,
};
