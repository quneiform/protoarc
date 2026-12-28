// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Main `PaDb` coordinator: hard disclosure-plane isolation, soft 2D Morton Z-order splits,
//! single-split fast path and 2PC transactions, lock-free snapshot reads, dynamic split/merge,
//! and optional verifiable roots (`Entity`, `Split`, `Domain`, `Global`).

use std::collections::{BTreeMap, BTreeSet};
use std::ops::Bound;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};

use buffa::Message as _;
use buffa_descriptor::generated::descriptor::FileDescriptorSet;
use bytes::Bytes;
use protoarc::prelude::*;
use protoarc::{
    ClassEpochKey, ColdFoldStats, ColdOrderedView, DerivationId, EpochSaltKey, FoldedBlockReader,
    MortonBox, MortonBoxProof, MortonQueryStats, OrderedDelta, OrderedKey, OrderedMapView,
    OrderedRangeProof, SaltedLeafProof, SnapshotOrderedView, SpatialIndexView, UseClassSieve,
    extract_use_class_sieve, fold_cold_roots, hydrate_region_with, prove_cold_morton_box,
    prove_cold_range, query_morton_box,
};

use crate::clock::{Clock, SimClock, Timestamp};
use crate::locality::{
    AuthContext, DomainCounters, DomainMetricsSnapshot, DomainPolicy, DomainSnapshotView,
    PLANE_ENCLAVE_NOTES, PLANE_EU_RESIDENCY, PLANE_PUBLIC, PaDbError, PlacementDomain,
    ReplicaBackend, decompose_record_by_sieve, geo_fields, validate_no_mixed_plane_inline,
};
use crate::split::{SplitGroup, SplitId, SplitKeyRange, decode_entity_ptr};

/// Compiled descriptor set for `proto/padb_geo_ledger.proto` embedded by `build.rs`.
pub const GEO_LEDGER_FDS_BYTES: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/padb_geo_ledger.fds"));

/// Full Protobuf message name of `GeoRecord`.
pub const GEO_RECORD_MESSAGE: &str = "padb.geo.v1.GeoRecord";

/// Extract the canonical [`UseClassSieve`] directly from the compiled `padb_geo_ledger.fds`.
pub fn load_geo_ledger_sieve() -> UseClassSieve {
    let fds = FileDescriptorSet::decode_from_slice(GEO_LEDGER_FDS_BYTES)
        .expect("embedded padb_geo_ledger.fds must decode");
    extract_use_class_sieve(&fds, GEO_RECORD_MESSAGE)
        .expect("padb.geo.v1.GeoRecord must be present in FDS")
}

/// Typed input helper representing a logical multi-plane `GeoRecord` at 2D coordinates `(x, y)`.
#[derive(Clone, Debug)]
pub struct GeoRecordInput {
    pub tenant_id: u64,
    pub record_id: u64,
    pub coord_x: u64,
    pub coord_y: u64,
    pub cohort_flags: u32,
    pub category: String,
    pub eu_identity: Option<ResidentIdentityInput>,
    pub enclave_notes: Option<EnclaveNotesInput>,
}

#[derive(Clone, Debug)]
pub struct ResidentIdentityInput {
    pub legal_name: String,
    pub national_id: String,
    pub region_code: String,
}

#[derive(Clone, Debug)]
pub struct EnclaveNotesInput {
    pub clinical_summary: String,
    pub attachment: Vec<u8>,
}

impl GeoRecordInput {
    /// Compute this record's canonical 24-byte 2D Morton Z-order key `(x, y, record_id)`.
    pub fn morton_key(&self) -> OrderedKey {
        OrderedKey::from_morton_with_tie([self.coord_x, self.coord_y], self.record_id)
    }

    /// Build the full logical `ProtoNode` matching `padb.geo.v1.GeoRecord` field numbers.
    pub fn to_proto_node(&self) -> ProtoNode {
        let mut fields = BTreeMap::new();
        fields.insert(
            geo_fields::TENANT_ID,
            FieldValue::Scalar(Scalar::Uint64(self.tenant_id)),
        );
        fields.insert(
            geo_fields::RECORD_ID,
            FieldValue::Scalar(Scalar::Uint64(self.record_id)),
        );
        fields.insert(
            geo_fields::COORD_X,
            FieldValue::Scalar(Scalar::Uint64(self.coord_x)),
        );
        fields.insert(
            geo_fields::COORD_Y,
            FieldValue::Scalar(Scalar::Uint64(self.coord_y)),
        );
        fields.insert(
            geo_fields::COHORT_FLAGS,
            FieldValue::Scalar(Scalar::Uint32(self.cohort_flags)),
        );
        fields.insert(
            geo_fields::CATEGORY,
            FieldValue::string(self.category.clone()),
        );
        if let Some(id) = &self.eu_identity {
            let mut m = BTreeMap::new();
            m.insert(1, FieldValue::string(id.legal_name.clone()));
            m.insert(2, FieldValue::string(id.national_id.clone()));
            m.insert(3, FieldValue::string(id.region_code.clone()));
            fields.insert(
                geo_fields::EU_IDENTITY,
                FieldValue::Message(NodeRef::hot(ProtoNode::new(
                    RedactionMode::None,
                    m,
                    Vec::new(),
                ))),
            );
        }
        if let Some(notes) = &self.enclave_notes {
            let mut m = BTreeMap::new();
            m.insert(1, FieldValue::string(notes.clinical_summary.clone()));
            m.insert(2, FieldValue::Bytes(Bytes::from(notes.attachment.clone())));
            fields.insert(
                geo_fields::ENCLAVE_NOTES,
                FieldValue::Message(NodeRef::hot(ProtoNode::new(
                    RedactionMode::None,
                    m,
                    Vec::new(),
                ))),
            );
        }
        ProtoNode::new(RedactionMode::None, fields, Vec::new())
    }
}

/// Configuration for opening a [`PaDb`] cluster.
#[derive(Clone, Debug)]
pub struct ClusterConfig {
    pub domains: Vec<DomainPolicy>,
    pub master_secret: [u8; 32],
    /// Byte offset inside the 16-byte 2D Morton prefix where the active spatial high nibble lives
    /// for soft shard affinity (default `14`, ideal for 8-bit..16-bit spatial coordinates `0..65536`;
    /// use `0` for full 64-bit coordinates).
    pub active_high_byte: usize,
    /// Simulated TrueTime uncertainty half-width epsilon in nanoseconds (0 for instant tests,
    /// e.g. `5_000_000` for 5 ms commit-wait testing).
    pub clock_epsilon_ns: u64,
    /// When true, store all 3 logical planes inside a single local `PLANE_PUBLIC` store as child
    /// `PA3M` subtrees (1 replica, 0 2PC, selective subtree hydration on read — direct apples-to-apples
    /// embedded database mode matching single-file SQLite).
    pub co_located_single_store: bool,
}

impl Default for ClusterConfig {
    fn default() -> Self {
        Self {
            domains: vec![
                DomainPolicy::public_default(),
                DomainPolicy::eu_residency_default(),
                DomainPolicy::enclave_notes_default(),
            ],
            master_secret: [0xA5; 32],
            active_high_byte: 14,
            clock_epsilon_ns: 0,
            co_located_single_store: false,
        }
    }
}

impl ClusterConfig {
    /// Embedded single-store in-memory mode (1 replica, single-hash SHA-256, 0 2PC, 0 AEAD —
    /// apples-to-apples with `SQLite :memory:` while retaining `PA3B` Merkle proofs and COW forks).
    pub fn single_store_in_memory() -> Self {
        Self {
            domains: vec![DomainPolicy::single_replica_local(
                PLANE_PUBLIC,
                ReplicaBackend::Memory,
            )],
            master_secret: [0xA5; 32],
            active_high_byte: 14,
            clock_epsilon_ns: 0,
            co_located_single_store: true,
        }
    }

    /// Embedded single-store on-disk SQLite WAL mode (`SqliteProvider`, 1 replica, single-hash
    /// SHA-256, native accelerated B-tree ordered index — apples-to-apples with `SQLite WAL disk`).
    pub fn single_store_sqlite(dir: impl Into<std::path::PathBuf>) -> Self {
        Self {
            domains: vec![DomainPolicy::single_replica_local(
                PLANE_PUBLIC,
                ReplicaBackend::SqliteWal(dir.into()),
            )],
            master_secret: [0xA5; 32],
            active_high_byte: 14,
            clock_epsilon_ns: 0,
            co_located_single_store: true,
        }
    }

    /// Embedded single-store on-disk Fjall LSM mode (`FjallProvider`, 1 replica, single-hash
    /// SHA-256, native accelerated LSM ordered index).
    pub fn single_store_fjall(dir: impl Into<std::path::PathBuf>) -> Self {
        Self {
            domains: vec![DomainPolicy::single_replica_local(
                PLANE_PUBLIC,
                ReplicaBackend::FjallWal(dir.into()),
            )],
            master_secret: [0xA5; 32],
            active_high_byte: 14,
            clock_epsilon_ns: 0,
            co_located_single_store: true,
        }
    }

    /// Local 1-replica 3-domain physically isolated mode (3 separate stores + 2PC + epoch-salted
    /// boundary commitments, without 3x quorum replication or AEAD encryption).
    pub fn local_3plane_in_memory() -> Self {
        Self {
            domains: vec![
                DomainPolicy::single_replica_local(PLANE_PUBLIC, ReplicaBackend::Memory),
                DomainPolicy::single_replica_local(PLANE_EU_RESIDENCY, ReplicaBackend::Memory),
                DomainPolicy::single_replica_local(PLANE_ENCLAVE_NOTES, ReplicaBackend::Memory),
            ],
            master_secret: [0xA5; 32],
            active_high_byte: 14,
            clock_epsilon_ns: 0,
            co_located_single_store: false,
        }
    }
}

/// Optional root scopes mintable lazily from any consistent snapshot without blocking writers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RootScope {
    Entity {
        domain: PlacementDomain,
        coord_x: u64,
        coord_y: u64,
        record_id: u64,
    },
    Split {
        domain: PlacementDomain,
        split_id: SplitId,
    },
    Domain {
        domain: PlacementDomain,
    },
    Global {
        domains: Vec<PlacementDomain>,
    },
}

/// Receipt returned by a committed [`PaDbWriteTx`].
#[derive(Clone, Debug)]
pub struct PaDbCommitReceipt {
    pub commit_ts: Timestamp,
    pub used_two_pc: bool,
    pub splits_touched: Vec<(PlacementDomain, SplitId)>,
    pub salted_proofs: BTreeMap<(Vec<u8>, PlacementDomain), ([u8; 32], SaltedLeafProof)>,
}

/// Handle to an intentionally paused 2PC transaction between Prepare and Commit (for crash + GC
/// verification tests).
#[derive(Clone, Debug)]
pub struct PreparedTwoPcHandle {
    pub tx_id: u64,
    pub prepare_ts: Timestamp,
    pub participants: Vec<(PlacementDomain, SplitId)>,
}

/// Output of a 2D Morton bounding-box query over one hard placement domain.
#[derive(Clone, Debug)]
pub struct PaDbMortonQueryResult {
    /// Matched `(morton_key, entity_root)` pairs in ascending Z-order.
    pub entries: Vec<(Vec<u8>, TreeHash)>,
    pub stats: MortonQueryStats,
    pub splits_touched: usize,
    pub total_splits: usize,
    pub served_by_follower: bool,
}

/// Multi-plane entity handle returned by [`PaDbSnapshot::entity`].
///
/// Authorized planes are hydrated into canonical `ProtoArc` fields; unauthorized planes are never
/// read from storage and appear explicitly as withheld stubs.
#[derive(Clone, Debug)]
pub struct PaDbEntity {
    pub key: OrderedKey,
    arc: ProtoArc,
    withheld_fields: BTreeSet<u32>,
}

impl PaDbEntity {
    pub fn proto_arc(&self) -> &ProtoArc {
        &self.arc
    }

    pub fn withheld_fields(&self) -> &BTreeSet<u32> {
        &self.withheld_fields
    }

    /// Read a field path. Returns `Ok(Some(EntityFieldView::WithheldStub))` if the field belongs
    /// to an unauthorized disclosure plane (with zero reads to that plane's storage).
    pub fn get(&self, path: &FieldPath) -> Result<Option<EntityFieldView>, PaDbError> {
        if let Some(first) = path.steps().first()
            && self.withheld_fields.contains(&first.field_number)
        {
            return Ok(Some(EntityFieldView::WithheldStub));
        }
        let val = self
            .arc
            .get(path)
            .map_err(|e| PaDbError::Arc(e.to_string()))?;
        Ok(val.map(|v| EntityFieldView::Value(v.clone())))
    }

    /// Speculative in-memory O(depth) copy-on-write fork (0 RPCs, 0 storage writes).
    pub fn fork(&self, diff: &FieldDiff) -> Result<Self, PaDbError> {
        for edit in diff.edits() {
            if let Some(first) = edit.path.steps().first()
                && self.withheld_fields.contains(&first.field_number)
            {
                return Err(PaDbError::HardLocalityViolation {
                    domain: format!("field {}", first.field_number),
                    reason: "cannot fork withheld unauthorized disclosure-plane field".into(),
                });
            }
        }
        let next_arc = self
            .arc
            .fork(diff)
            .map_err(|e| PaDbError::Arc(e.to_string()))?;
        Ok(Self {
            key: self.key.clone(),
            arc: next_arc,
            withheld_fields: self.withheld_fields.clone(),
        })
    }
}

/// Field read result on [`PaDbEntity`].
#[derive(Clone, Debug, PartialEq)]
pub enum EntityFieldView {
    Value(FieldValue),
    /// Field lives in a hard disclosure plane excluded from the caller's `AuthContext`.
    WithheldStub,
}

/// Minted verifiable root returned by [`PaDbSnapshot::mint_root`].
pub struct RootedCut {
    pub scope: RootScope,
    pub read_ts: Timestamp,
    pub root_hash: TreeHash,
    pub fold_stats: ColdFoldStats,
    /// Optional backing data for proof generation depending on scope.
    proof_backing: RootedCutBacking,
}

enum SplitBlockReader {
    Domain(Box<DomainSnapshotView>),
    Ephemeral(protoarc::MemSnapshot),
}

impl BlockReader for SplitBlockReader {
    fn get(&self, hash: &TreeHash) -> Result<Option<Bytes>, protoarc::StoreError> {
        match self {
            Self::Domain(s) => s.get(hash),
            Self::Ephemeral(s) => s.get(hash),
        }
    }

    fn contains(&self, hash: &TreeHash) -> Result<bool, protoarc::StoreError> {
        match self {
            Self::Domain(s) => s.contains(hash),
            Self::Ephemeral(s) => s.contains(hash),
        }
    }
}

enum RootedCutBacking {
    Entity(ProtoArc),
    Domain {
        overlay: BTreeMap<TreeHash, Bytes>,
        split_snaps: Vec<SplitBlockReader>,
    },
    Global(ProtoArc),
    SplitOnly,
}

impl RootedCut {
    pub fn root_hash(&self) -> TreeHash {
        self.root_hash
    }

    /// Prove a field path inside an `Entity` or `Global` cut as a canonical `FieldProof` +
    /// `ProofEnvelope` verifiable offline strictly via `protoarc-rule`.
    pub fn prove_field(
        &self,
        path: &FieldPath,
        alg: &dyn HasherAlg,
    ) -> Result<(FieldProof, ProofEnvelope), PaDbError> {
        let arc = match &self.proof_backing {
            RootedCutBacking::Entity(a) | RootedCutBacking::Global(a) => a,
            _ => {
                return Err(PaDbError::Proof(
                    "prove_field is supported on Entity and Global RootedCuts".into(),
                ));
            }
        };
        let fp = arc
            .prove_with(path, alg)
            .map_err(|e| PaDbError::Proof(e.to_string()))?;
        let env = ProofEnvelope::Field(fp.clone());
        Ok((fp, env))
    }

    /// Prove a 2D Morton bounding-box query directly against a `Domain` root (folded across all
    /// dynamic splits!), verifiable offline via [`protoarc::verify_morton_box_proof`].
    pub fn prove_morton_box_2d(
        &self,
        query: &MortonBox<2>,
        max_ranges: usize,
        alg: &dyn HasherAlg,
    ) -> Result<MortonBoxProof<2>, PaDbError> {
        let RootedCutBacking::Domain {
            overlay,
            split_snaps,
        } = &self.proof_backing
        else {
            return Err(PaDbError::Proof(
                "prove_morton_box_2d requires a Domain RootedCut".into(),
            ));
        };
        let readers: Vec<&dyn BlockReader> =
            split_snaps.iter().map(|s| s as &dyn BlockReader).collect();
        let reader = FoldedBlockReader::new(overlay, readers);
        prove_cold_morton_box::<2, _>(
            self.root_hash,
            query,
            max_ranges,
            &reader,
            alg,
            &DecodeOptions::untrusted(),
        )
        .map_err(|e| PaDbError::Proof(e.to_string()))
    }

    /// Prove an arbitrary ordered byte-key range `[start, end)` directly against a `Domain` root.
    pub fn prove_range(
        &self,
        start: Bound<&[u8]>,
        end: Bound<&[u8]>,
        alg: &dyn HasherAlg,
    ) -> Result<OrderedRangeProof, PaDbError> {
        let RootedCutBacking::Domain {
            overlay,
            split_snaps,
        } = &self.proof_backing
        else {
            return Err(PaDbError::Proof(
                "prove_range requires a Domain RootedCut".into(),
            ));
        };
        let readers: Vec<&dyn BlockReader> =
            split_snaps.iter().map(|s| s as &dyn BlockReader).collect();
        let reader = FoldedBlockReader::new(overlay, readers);
        prove_cold_range(
            self.root_hash,
            start,
            end,
            &reader,
            alg,
            &DecodeOptions::untrusted(),
        )
        .map_err(|e| PaDbError::Proof(e.to_string()))
    }
}

struct DomainCatalog {
    policy: DomainPolicy,
    counters: Arc<DomainCounters>,
    domain_key: Option<(ClassEpochKey, [u8; 32])>,
    /// Active splits ordered by ascending `range.start_key`.
    splits: Vec<SplitGroup>,
    /// Historical retired splits kept for time-travel reads prior to dynamic split/merge.
    retired_splits: Vec<SplitGroup>,
    shredded: bool,
}

impl DomainCatalog {
    fn find_split_idx(&self, key: &[u8]) -> Option<usize> {
        self.splits.iter().position(|s| s.range.contains_key(key))
    }

    /// Return all splits (active or retired) visible at snapshot timestamp `read_ts`, sorted by
    /// ascending key range start — enabling historical MVCC time-travel across dynamic splits and
    /// merges!
    fn splits_visible_at(&self, read_ts: Timestamp) -> Vec<&SplitGroup> {
        let mut vis: Vec<&SplitGroup> = self
            .splits
            .iter()
            .chain(self.retired_splits.iter())
            .filter(|s| s.created_at <= read_ts && s.retired_at.is_none_or(|r| read_ts < r))
            .collect();
        vis.sort_by(|a, b| a.range.start_key.cmp(&b.range.start_key));
        vis
    }

    fn split_by_id(&self, id: SplitId) -> Option<&SplitGroup> {
        self.splits
            .iter()
            .chain(self.retired_splits.iter())
            .find(|s| s.id == id)
    }
}

/// Spanner-inspired ProtoArc database with hard locality over disclosure planes and soft locality
/// over 2D Morton Z-order splits.
pub struct PaDb {
    sieve: UseClassSieve,
    clock: Arc<SimClock>,
    master_secret: [u8; 32],
    active_high_byte: usize,
    co_located_single_store: bool,
    domains: BTreeMap<PlacementDomain, RwLock<DomainCatalog>>,
    next_split_id: AtomicU64,
    next_tx_id: AtomicU64,
    global_roots_computed: AtomicU64,
}

impl PaDb {
    pub fn open(config: ClusterConfig) -> Result<Self, PaDbError> {
        let sieve = load_geo_ledger_sieve();
        let clock = Arc::new(SimClock::new(1_000_000_000, config.clock_epsilon_ns));
        let mut domains = BTreeMap::new();
        let mut next_split = 1u64;

        for policy in config.domains {
            let counters = Arc::new(DomainCounters::new(policy.soft_shard_count));
            let domain_key = if policy.encrypted_at_rest {
                let class_key = ClassEpochKey::derive(
                    &config.master_secret,
                    policy.domain.as_str(),
                    policy.epoch,
                );
                let mut index_key = [0u8; 32];
                for (i, b) in index_key.iter_mut().enumerate() {
                    *b = config.master_secret[i] ^ 0x5C ^ (policy.epoch as u8);
                }
                Some((class_key, index_key))
            } else {
                None
            };
            let split_id = SplitId(next_split);
            next_split += 1;
            let root_split = SplitGroup::new(
                split_id,
                &policy,
                SplitKeyRange::full(),
                config.active_high_byte,
                domain_key.clone(),
                Arc::clone(&counters),
            )?;
            let dom = policy.domain.clone();
            domains.insert(
                dom,
                RwLock::new(DomainCatalog {
                    policy,
                    counters,
                    domain_key,
                    splits: vec![root_split],
                    retired_splits: Vec::new(),
                    shredded: false,
                }),
            );
        }

        Ok(Self {
            sieve,
            clock,
            master_secret: config.master_secret,
            active_high_byte: config.active_high_byte,
            co_located_single_store: config.co_located_single_store,
            domains,
            next_split_id: AtomicU64::new(next_split),
            next_tx_id: AtomicU64::new(1),
            global_roots_computed: AtomicU64::new(0),
        })
    }

    pub fn sieve(&self) -> &UseClassSieve {
        &self.sieve
    }

    pub fn clock(&self) -> &Arc<SimClock> {
        &self.clock
    }

    /// Broadcast a Spanner-style leader safe-time heartbeat across all splits in all live domains,
    /// advancing each replica's consensus safe time to `clock.now().earliest` (still bounded below
    /// any undecided 2PC `prepare_ts` inside `SplitGroup::replica_safe_ts`).
    pub fn heartbeat_safe_time(&self) {
        let safe = self.clock.now().earliest;
        for lock in self.domains.values() {
            let mut cat = lock.write().expect("domain catalog lock");
            if cat.shredded {
                continue;
            }
            for split in &mut cat.splits {
                for replica in &mut split.replicas {
                    if safe > replica.safe_ts {
                        replica.safe_ts = safe;
                    }
                }
            }
        }
    }

    pub fn global_roots_computed(&self) -> u64 {
        self.global_roots_computed.load(Ordering::Relaxed)
    }

    pub fn derive_domain_key(&self, domain: &str) -> Result<ClassEpochKey, PaDbError> {
        let dom = PlacementDomain::new(domain);
        let lock = self
            .domains
            .get(&dom)
            .ok_or_else(|| PaDbError::UnknownDomain(domain.to_string()))?;
        let cat = lock.read().expect("domain catalog lock");
        Ok(ClassEpochKey::derive(
            &self.master_secret,
            domain,
            cat.policy.epoch,
        ))
    }

    pub fn derive_epoch_salt(&self, domain: &str) -> Result<EpochSaltKey, PaDbError> {
        let dom = PlacementDomain::new(domain);
        let lock = self
            .domains
            .get(&dom)
            .ok_or_else(|| PaDbError::UnknownDomain(domain.to_string()))?;
        let cat = lock.read().expect("domain catalog lock");
        Ok(EpochSaltKey::derive(&self.master_secret, cat.policy.epoch))
    }

    /// Build a full-authority [`AuthContext`] covering all configured domains (for admin/demo use).
    pub fn full_auth(&self, caller_zone: Option<&str>) -> AuthContext {
        let mut auth = AuthContext::new();
        for (dom, lock) in &self.domains {
            let cat = lock.read().expect("domain catalog lock");
            auth.allowed_domains.insert(dom.clone());
            if cat.policy.encrypted_at_rest {
                let k = ClassEpochKey::derive(&self.master_secret, dom.as_str(), cat.policy.epoch);
                auth.domain_keys.insert(dom.clone(), k);
            }
            let salt = EpochSaltKey::derive(&self.master_secret, cat.policy.epoch);
            auth.epoch_salt_keys.insert(dom.clone(), salt);
        }
        if self.co_located_single_store {
            for cls in self.sieve.class_names() {
                auth.allowed_domains.insert(PlacementDomain::new(cls));
            }
        }
        if let Some(z) = caller_zone {
            auth.caller_zone = Some(z.to_string());
        }
        auth
    }

    /// Inspect physical I/O and soft-shard metrics for one hard domain.
    pub fn domain_metrics(&self, domain: &str) -> Result<DomainMetricsSnapshot, PaDbError> {
        let dom = PlacementDomain::new(domain);
        let lock = self
            .domains
            .get(&dom)
            .ok_or_else(|| PaDbError::UnknownDomain(domain.to_string()))?;
        let cat = lock.read().expect("domain catalog lock");
        Ok(cat.counters.snapshot())
    }

    /// Inspect total AEAD ciphertext bytes written across all active splits in `domain`.
    pub fn domain_encrypted_cipher_bytes(&self, domain: &str) -> Result<u64, PaDbError> {
        let dom = PlacementDomain::new(domain);
        let lock = self
            .domains
            .get(&dom)
            .ok_or_else(|| PaDbError::UnknownDomain(domain.to_string()))?;
        let cat = lock.read().expect("domain catalog lock");
        Ok(cat
            .splits
            .iter()
            .map(|s| s.replicas[0].store.encrypted_cipher_bytes_written())
            .sum())
    }

    /// List active 2D Morton splits in `domain` with their key ranges and entry counts.
    pub fn active_splits(
        &self,
        domain: &str,
    ) -> Result<Vec<(SplitId, SplitKeyRange, usize)>, PaDbError> {
        let dom = PlacementDomain::new(domain);
        let lock = self
            .domains
            .get(&dom)
            .ok_or_else(|| PaDbError::UnknownDomain(domain.to_string()))?;
        let cat = lock.read().expect("domain catalog lock");
        Ok(cat
            .splits
            .iter()
            .map(|s| (s.id, s.range.clone(), s.entry_count()))
            .collect())
    }

    /// Check domain-isolated `try_retain` (H3): proves zero deduplication across hard domains.
    pub fn try_retain_in_domain(&self, domain: &str, hash: &TreeHash) -> Result<bool, PaDbError> {
        let dom = PlacementDomain::new(domain);
        let lock = self
            .domains
            .get(&dom)
            .ok_or_else(|| PaDbError::UnknownDomain(domain.to_string()))?;
        let cat = lock.read().expect("domain catalog lock");
        if cat.shredded {
            return Err(PaDbError::DomainShredded(domain.to_string()));
        }
        for split in &cat.splits {
            if split.replicas[0].store.try_retain_in_domain(&dom, hash)? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Check cross-domain replica routing guard explicitly (H2).
    pub fn check_replica_domain_guard(
        &self,
        physical_domain: &str,
        attempted_target_domain: &str,
    ) -> Result<(), PaDbError> {
        let phys = PlacementDomain::new(physical_domain);
        let target = PlacementDomain::new(attempted_target_domain);
        let lock = self
            .domains
            .get(&phys)
            .ok_or_else(|| PaDbError::UnknownDomain(physical_domain.to_string()))?;
        let cat = lock.read().expect("domain catalog lock");
        cat.splits[0].replicas[0].store.check_domain(&target)
    }

    /// Open an externally consistent snapshot at `clock.now().latest`.
    pub fn snapshot(&self, auth: &AuthContext) -> Result<PaDbSnapshot<'_>, PaDbError> {
        let ts = self.clock.now().latest;
        Ok(PaDbSnapshot {
            db: self,
            read_ts: ts,
            auth: auth.clone(),
            allow_follower: false,
            pinned_views: RwLock::new(BTreeMap::new()),
        })
    }

    /// Open a historical snapshot at an explicit timestamp `ts`.
    pub fn snapshot_at(
        &self,
        ts: Timestamp,
        auth: &AuthContext,
    ) -> Result<PaDbSnapshot<'_>, PaDbError> {
        Ok(PaDbSnapshot {
            db: self,
            read_ts: ts,
            auth: auth.clone(),
            allow_follower: false,
            pinned_views: RwLock::new(BTreeMap::new()),
        })
    }

    /// Open a bounded-stale snapshot (`now - max_staleness_ns`) eligible for S4 local-zone
    /// follower reads (zero leader RPCs when a same-zone follower's safe time covers `read_ts`).
    pub fn snapshot_bounded_stale(
        &self,
        max_staleness_ns: u64,
        auth: &AuthContext,
    ) -> Result<PaDbSnapshot<'_>, PaDbError> {
        let now = self.clock.now().earliest;
        let read_ts = now.saturating_sub(max_staleness_ns);
        Ok(PaDbSnapshot {
            db: self,
            read_ts,
            auth: auth.clone(),
            allow_follower: true,
            pinned_views: RwLock::new(BTreeMap::new()),
        })
    }

    /// Begin an atomic single-split or multi-split write transaction.
    pub fn begin_write(&self, auth: &AuthContext) -> Result<PaDbWriteTx<'_>, PaDbError> {
        Ok(PaDbWriteTx {
            db: self,
            auth: auth.clone(),
            staged_puts: BTreeMap::new(),
            staged_deletes: BTreeMap::new(),
            salted_proofs: BTreeMap::new(),
        })
    }

    /// Dynamically split a hot 2D Morton tablet into two disjoint child tablets strictly within
    /// the same hard [`PlacementDomain`].
    pub fn split_tablet(
        &self,
        domain: &str,
        split_id: SplitId,
        auth: &AuthContext,
    ) -> Result<(SplitId, SplitId), PaDbError> {
        let dom = PlacementDomain::new(domain);
        auth.require_domain(&dom)?;
        let lock = self
            .domains
            .get(&dom)
            .ok_or_else(|| PaDbError::UnknownDomain(domain.to_string()))?;
        let mut cat = lock.write().expect("domain catalog lock");
        if cat.shredded {
            return Err(PaDbError::DomainShredded(domain.to_string()));
        }
        let pos = cat
            .splits
            .iter()
            .position(|s| s.id == split_id)
            .ok_or(PaDbError::UnknownSplit(split_id.0))?;

        let split_boundary = cat.splits[pos]
            .choose_morton_split_boundary(auth)?
            .ok_or_else(|| {
                PaDbError::InvalidMorton(format!(
                    "split {} has fewer than 2 entries and cannot be split",
                    split_id.0
                ))
            })?;
        let entities = cat.splits[pos].export_live_entities(auth)?;
        let old_range = cat.splits[pos].range.clone();

        let left_range = SplitKeyRange {
            start_key: old_range.start_key.clone(),
            end_key: Some(split_boundary.clone()),
        };
        let right_range = SplitKeyRange {
            start_key: split_boundary.clone(),
            end_key: old_range.end_key.clone(),
        };

        let left_id = SplitId(self.next_split_id.fetch_add(1, Ordering::SeqCst));
        let right_id = SplitId(self.next_split_id.fetch_add(1, Ordering::SeqCst));

        let mut left_split = SplitGroup::new(
            left_id,
            &cat.policy,
            left_range,
            self.active_high_byte,
            cat.domain_key.clone(),
            Arc::clone(&cat.counters),
        )?;
        let mut right_split = SplitGroup::new(
            right_id,
            &cat.policy,
            right_range,
            self.active_high_byte,
            cat.domain_key.clone(),
            Arc::clone(&cat.counters),
        )?;

        let mut left_puts = BTreeMap::new();
        let mut right_puts = BTreeMap::new();
        for (k, node) in entities {
            if k < split_boundary {
                left_puts.insert(k, node);
            } else {
                right_puts.insert(k, node);
            }
        }

        let split_ts = self.clock.now().latest;
        left_split.created_at = split_ts;
        right_split.created_at = split_ts;
        let extra_algs: Vec<AlgorithmId> =
            cat.splits[pos].extra_index_ids.keys().copied().collect();
        for alg_id in &extra_algs {
            if *alg_id == AlgorithmId::KECCAK256 {
                let kec = Keccak256Alg::new();
                left_split.register_extra_alg_demand(&kec, auth)?;
                right_split.register_extra_alg_demand(&kec, auth)?;
            }
        }
        if !left_puts.is_empty() {
            left_split.commit_mutations(split_ts, &left_puts, &[], SyncMode::Synced)?;
        }
        if !right_puts.is_empty() {
            right_split.commit_mutations(split_ts, &right_puts, &[], SyncMode::Synced)?;
        }

        let mut old = cat.splits.remove(pos);
        old.retired_at = Some(split_ts);
        cat.retired_splits.push(old);
        cat.splits.insert(pos, right_split);
        cat.splits.insert(pos, left_split);

        Ok((left_id, right_id))
    }

    /// Dynamically merge two adjacent 2D Morton tablets back into one tablet strictly inside the
    /// same hard [`PlacementDomain`].
    pub fn merge_tablets(
        &self,
        domain: &str,
        left_id: SplitId,
        right_id: SplitId,
        auth: &AuthContext,
    ) -> Result<SplitId, PaDbError> {
        let dom = PlacementDomain::new(domain);
        auth.require_domain(&dom)?;
        let lock = self
            .domains
            .get(&dom)
            .ok_or_else(|| PaDbError::UnknownDomain(domain.to_string()))?;
        let mut cat = lock.write().expect("domain catalog lock");
        if cat.shredded {
            return Err(PaDbError::DomainShredded(domain.to_string()));
        }
        let left_pos = cat
            .splits
            .iter()
            .position(|s| s.id == left_id)
            .ok_or(PaDbError::UnknownSplit(left_id.0))?;
        let right_pos = cat
            .splits
            .iter()
            .position(|s| s.id == right_id)
            .ok_or(PaDbError::UnknownSplit(right_id.0))?;
        if right_pos != left_pos + 1 {
            return Err(PaDbError::InvalidMorton(
                "merge_tablets requires two adjacent splits".into(),
            ));
        }

        let mut merged_entities = cat.splits[left_pos].export_live_entities(auth)?;
        merged_entities.extend(cat.splits[right_pos].export_live_entities(auth)?);
        let merged_range = SplitKeyRange {
            start_key: cat.splits[left_pos].range.start_key.clone(),
            end_key: cat.splits[right_pos].range.end_key.clone(),
        };

        let merged_id = SplitId(self.next_split_id.fetch_add(1, Ordering::SeqCst));
        let mut merged = SplitGroup::new(
            merged_id,
            &cat.policy,
            merged_range,
            self.active_high_byte,
            cat.domain_key.clone(),
            Arc::clone(&cat.counters),
        )?;
        let merge_ts = self.clock.now().latest;
        merged.created_at = merge_ts;
        let extra_algs: Vec<AlgorithmId> = cat.splits[left_pos]
            .extra_index_ids
            .keys()
            .copied()
            .collect();
        for alg_id in &extra_algs {
            if *alg_id == AlgorithmId::KECCAK256 {
                let kec = Keccak256Alg::new();
                merged.register_extra_alg_demand(&kec, auth)?;
            }
        }
        if !merged_entities.is_empty() {
            merged.commit_mutations(merge_ts, &merged_entities, &[], SyncMode::Synced)?;
        }

        let mut old_right = cat.splits.remove(right_pos);
        let mut old_left = cat.splits.remove(left_pos);
        old_left.retired_at = Some(merge_ts);
        old_right.retired_at = Some(merge_ts);
        cat.retired_splits.push(old_left);
        cat.retired_splits.push(old_right);
        cat.splits.insert(left_pos, merged);

        Ok(merged_id)
    }

    /// Register dynamic `FunctorDemand` for an additional hash algorithm (e.g., `Keccak256Alg`)
    /// across every active split in `domain`, backfilling cold `PA3B` index roots so subsequent
    /// `mint_root` calls fold coldly in `O(S)` block reads without rescanning rows.
    pub fn register_index_demand(
        &self,
        domain: &str,
        alg: &dyn HasherAlg,
        auth: &AuthContext,
    ) -> Result<Vec<DerivationId>, PaDbError> {
        let dom = PlacementDomain::new(domain);
        auth.require_domain(&dom)?;
        let lock = self
            .domains
            .get(&dom)
            .ok_or_else(|| PaDbError::UnknownDomain(domain.to_string()))?;
        let mut cat = lock.write().expect("domain catalog lock");
        if cat.shredded {
            return Err(PaDbError::DomainShredded(domain.to_string()));
        }
        let mut ids = Vec::with_capacity(cat.splits.len());
        for split in &mut cat.splits {
            ids.push(split.register_extra_alg_demand(alg, auth)?);
        }
        Ok(ids)
    }

    /// Release dynamic `FunctorDemand` for an extra hash algorithm across active splits in
    /// `domain` (`1 -> 0`).
    pub fn release_index_demand(
        &self,
        domain: &str,
        alg_id: AlgorithmId,
    ) -> Result<bool, PaDbError> {
        let dom = PlacementDomain::new(domain);
        let lock = self
            .domains
            .get(&dom)
            .ok_or_else(|| PaDbError::UnknownDomain(domain.to_string()))?;
        let mut cat = lock.write().expect("domain catalog lock");
        let mut any = false;
        for split in &mut cat.splits {
            any |= split.release_extra_alg_demand(alg_id);
        }
        Ok(any)
    }

    /// Crypto-shred an entire hard disclosure-plane domain (H5) without affecting any other
    /// domain's data, splits, or cryptographic proofs.
    pub fn shred_domain(&self, domain: &str) -> Result<(), PaDbError> {
        let dom = PlacementDomain::new(domain);
        let lock = self
            .domains
            .get(&dom)
            .ok_or_else(|| PaDbError::UnknownDomain(domain.to_string()))?;
        let mut cat = lock.write().expect("domain catalog lock");
        cat.shredded = true;
        cat.domain_key = None;
        let cat = &mut *cat;
        for split in cat.splits.iter_mut().chain(cat.retired_splits.iter_mut()) {
            for replica in &split.replicas {
                replica.store.shred()?;
            }
            split.live_count = 0;
            split.cuts.clear();
        }
        Ok(())
    }

    /// Simulate leader kill + follower election on a split (proving failover preserves committed
    /// cuts and safe time).
    pub fn failover_split_leader(
        &self,
        domain: &str,
        split_id: SplitId,
    ) -> Result<usize, PaDbError> {
        let dom = PlacementDomain::new(domain);
        let lock = self
            .domains
            .get(&dom)
            .ok_or_else(|| PaDbError::UnknownDomain(domain.to_string()))?;
        let mut cat = lock.write().expect("domain catalog lock");
        let split = cat
            .splits
            .iter_mut()
            .find(|s| s.id == split_id)
            .ok_or(PaDbError::UnknownSplit(split_id.0))?;
        split.failover_leader()
    }

    /// Verify the full structural block closure (`PA3B` ordered index buckets across every
    /// materialized hash algorithm plus every live entity `PA3M`/`PA3C` tree) across all active
    /// splits in `domain` via ProtoArc 0.9.2's fail-closed [`verify_closure`].
    ///
    /// Returns the total number of uniquely verified blocks across all active splits in `domain`.
    pub fn verify_split_closures(
        &self,
        domain: &str,
        auth: &AuthContext,
    ) -> Result<usize, PaDbError> {
        let dom = PlacementDomain::new(domain);
        auth.require_domain(&dom)?;
        let lock = self
            .domains
            .get(&dom)
            .ok_or_else(|| PaDbError::UnknownDomain(domain.to_string()))?;
        let cat = lock.read().expect("domain catalog lock");
        if cat.shredded {
            return Err(PaDbError::DomainShredded(domain.to_string()));
        }

        let sha = Sha256Alg::new();
        let mut total_verified = 0usize;
        for split in &cat.splits {
            let Some(cut) = split.cuts.last() else {
                continue;
            };
            let leader_idx = split.replicas.iter().position(|r| r.is_leader).unwrap_or(0);
            let snap = split.open_replica_snapshot(leader_idx, auth)?;

            let mut roots = vec![(cut.sha256_root, ExpectedBlockKind::Bucket)];
            if let Some(b3_root) = cut.blake3_root {
                roots.push((b3_root, ExpectedBlockKind::Bucket));
            }
            for &extra_root in cut.extra_roots.values() {
                roots.push((extra_root, ExpectedBlockKind::Bucket));
            }
            let view = ColdOrderedView::with_cache(
                cut.sha256_root,
                &sha,
                &snap,
                DecodeOptions::untrusted(),
                snap.bucket_cache(),
            );
            let entries = view
                .range(Bound::Unbounded, Bound::Unbounded)
                .map_err(|e| PaDbError::Storage(e.to_string()))?;
            for (_, ptr_bytes) in entries {
                let entity_root = decode_entity_ptr(&ptr_bytes)?;
                roots.push((entity_root, ExpectedBlockKind::Node));
            }

            let verified = verify_closure(roots, Some(RedactionMode::None), |h| snap.get(h))
                .map_err(|e| PaDbError::Storage(e.to_string()))?;
            total_verified += verified.len();
        }
        Ok(total_verified)
    }

    /// Simulate replica crash + `FullScan` reopen + `reclaim_unreachable` across all active splits
    /// in `domain` (tests that `PublishedManifest::delivery_roots` protects in-flight 2PC blocks).
    pub fn simulate_domain_crash_and_reclaim(&self, domain: &str) -> Result<usize, PaDbError> {
        let dom = PlacementDomain::new(domain);
        let lock = self
            .domains
            .get(&dom)
            .ok_or_else(|| PaDbError::UnknownDomain(domain.to_string()))?;
        let mut cat = lock.write().expect("domain catalog lock");
        let mut total_reclaimed = 0usize;
        for split in &mut cat.splits {
            for report in split.simulate_crash_and_reclaim()? {
                total_reclaimed += report.blocks_reclaimed;
            }
        }
        Ok(total_reclaimed)
    }

    /// Resolve a paused 2PC transaction (either Commit or Abort) after an injected crash + GC pass.
    pub fn resolve_prepared_2pc(
        &self,
        handle: PreparedTwoPcHandle,
        commit: bool,
    ) -> Result<Option<Timestamp>, PaDbError> {
        if commit {
            let commit_ts = Timestamp(handle.prepare_ts.0.max(self.clock.now().latest.0));
            self.clock.wait_until_after(commit_ts);
            for (dom, split_id) in &handle.participants {
                let lock = self
                    .domains
                    .get(dom)
                    .ok_or_else(|| PaDbError::UnknownDomain(dom.0.clone()))?;
                let mut cat = lock.write().expect("domain catalog lock");
                let split = cat
                    .splits
                    .iter_mut()
                    .find(|s| s.id == *split_id)
                    .ok_or(PaDbError::UnknownSplit(split_id.0))?;
                split.commit_2pc(handle.tx_id, commit_ts, SyncMode::Synced)?;
            }
            Ok(Some(commit_ts))
        } else {
            for (dom, split_id) in &handle.participants {
                let lock = self
                    .domains
                    .get(dom)
                    .ok_or_else(|| PaDbError::UnknownDomain(dom.0.clone()))?;
                let mut cat = lock.write().expect("domain catalog lock");
                let split = cat
                    .splits
                    .iter_mut()
                    .find(|s| s.id == *split_id)
                    .ok_or(PaDbError::UnknownSplit(split_id.0))?;
                split.abort_2pc(handle.tx_id)?;
            }
            Ok(None)
        }
    }
}

/// Consistent, lock-free snapshot view scoped to an [`AuthContext`] at timestamp `read_ts`.
pub struct PaDbSnapshot<'a> {
    db: &'a PaDb,
    read_ts: Timestamp,
    auth: AuthContext,
    allow_follower: bool,
    pinned_views: RwLock<BTreeMap<(PlacementDomain, SplitId, usize), Arc<DomainSnapshotView>>>,
}

impl PaDbSnapshot<'_> {
    pub fn read_ts(&self) -> Timestamp {
        self.read_ts
    }

    fn pinned_replica_snapshot(
        &self,
        domain: &PlacementDomain,
        split: &SplitGroup,
        replica_idx: usize,
    ) -> Result<Arc<DomainSnapshotView>, PaDbError> {
        let cache_key = (domain.clone(), split.id, replica_idx);
        if let Some(existing) = self
            .pinned_views
            .read()
            .expect("pinned_views lock")
            .get(&cache_key)
            .cloned()
        {
            return Ok(existing);
        }
        let opened = Arc::new(split.open_replica_snapshot(replica_idx, &self.auth)?);
        self.pinned_views
            .write()
            .expect("pinned_views lock")
            .insert(cache_key, Arc::clone(&opened));
        Ok(opened)
    }

    /// Read one multi-plane `GeoRecord` at `(coord_x, coord_y, record_id)`.
    ///
    /// Hard-locality guarantee (H2): domains absent from `self.auth` are NEVER touched (0 block
    /// reads in their storage providers); their fields appear strictly as
    /// [`EntityFieldView::WithheldStub`].
    pub fn entity(
        &self,
        coord_x: u64,
        coord_y: u64,
        record_id: u64,
    ) -> Result<Option<PaDbEntity>, PaDbError> {
        let key = OrderedKey::from_morton_with_tie([coord_x, coord_y], record_id);
        let pub_dom = PlacementDomain::new(PLANE_PUBLIC);
        self.auth.require_domain(&pub_dom)?;

        if self.db.co_located_single_store {
            return self.read_co_located_entity(&pub_dom, key);
        }

        let Some(pub_node) = self.read_domain_entity(&pub_dom, key.as_bytes())? else {
            return Ok(None);
        };

        let mut merged_fields = BTreeMap::new();
        for (&fnum, fv) in pub_node.fields() {
            if fnum == geo_fields::BOUNDARY_EU_COMMITMENT
                || fnum == geo_fields::BOUNDARY_ENCLAVE_COMMITMENT
            {
                continue;
            }
            merged_fields.insert(fnum, fv.clone());
        }

        let mut withheld_fields = BTreeSet::new();
        for (plane_name, field_num, boundary_tag) in [
            (
                PLANE_EU_RESIDENCY,
                geo_fields::EU_IDENTITY,
                geo_fields::BOUNDARY_EU_COMMITMENT,
            ),
            (
                PLANE_ENCLAVE_NOTES,
                geo_fields::ENCLAVE_NOTES,
                geo_fields::BOUNDARY_ENCLAVE_COMMITMENT,
            ),
        ] {
            let dom = PlacementDomain::new(plane_name);
            let has_boundary = pub_node.fields().contains_key(&boundary_tag);
            if !self.auth.authorizes(&dom) {
                if has_boundary {
                    withheld_fields.insert(field_num);
                }
                continue;
            }
            if let Some(sub_node) = self.read_domain_entity(&dom, key.as_bytes())? {
                merged_fields.insert(field_num, FieldValue::Message(NodeRef::hot(sub_node)));
            }
        }

        let arc = ProtoArc::from_node(Arc::new(ProtoNode::new(
            RedactionMode::None,
            merged_fields,
            Vec::new(),
        )));
        Ok(Some(PaDbEntity {
            key,
            arc,
            withheld_fields,
        }))
    }

    fn read_co_located_entity(
        &self,
        pub_dom: &PlacementDomain,
        key: OrderedKey,
    ) -> Result<Option<PaDbEntity>, PaDbError> {
        let lock = self
            .db
            .domains
            .get(pub_dom)
            .ok_or_else(|| PaDbError::UnknownDomain(pub_dom.0.clone()))?;
        let cat = lock.read().expect("domain catalog lock");
        if cat.shredded {
            return Err(PaDbError::DomainShredded(pub_dom.0.clone()));
        }
        let visible = cat.splits_visible_at(self.read_ts);
        let Some(split) = visible
            .into_iter()
            .find(|s| s.range.contains_key(key.as_bytes()))
        else {
            return Ok(None);
        };
        let Some(cut) = split.cut_at(self.read_ts) else {
            return Ok(None);
        };
        let (replica_idx, _) = split.select_replica_for_read(
            self.read_ts,
            self.auth.caller_zone.as_deref(),
            self.allow_follower,
        );
        let snap_arc = self.pinned_replica_snapshot(pub_dom, split, replica_idx)?;
        let snap = snap_arc.as_ref();
        let sha = Sha256Alg::new();
        let ptr_opt = if snap.is_encrypted() {
            ColdOrderedView::with_cache(
                cut.sha256_root,
                &sha,
                &snap,
                DecodeOptions::untrusted(),
                snap.bucket_cache(),
            )
            .get(key.as_bytes())
            .map_err(|e| PaDbError::Arc(e.to_string()))?
        } else {
            let idx_name = split.sha256_index_name();
            SnapshotOrderedView::open_with_cache(
                snap.inner_snapshot(),
                &idx_name,
                cut.sha256_root,
                &sha,
                DecodeOptions::untrusted(),
                snap.bucket_cache(),
            )
            .map_err(|e| PaDbError::Arc(e.to_string()))?
            .get(key.as_bytes())
            .map_err(|e| PaDbError::Arc(e.to_string()))?
        };
        let Some(ptr_bytes) = ptr_opt else {
            return Ok(None);
        };
        let entity_root = decode_entity_ptr(&ptr_bytes)?;
        let ro = protoarc::ReaderAsBlockStore(&snap);
        let cold_arc = ProtoArc::from_cold_with_alg_and_config(
            entity_root,
            &sha,
            &ro,
            &DecodeOptions::untrusted(),
            protoarc::provisional_chunk_config(),
            RedactionMode::None,
        )
        .map_err(|e| PaDbError::Arc(e.to_string()))?;

        let eu_auth = self
            .auth
            .authorizes(&PlacementDomain::new(PLANE_EU_RESIDENCY));
        let enc_auth = self
            .auth
            .authorizes(&PlacementDomain::new(PLANE_ENCLAVE_NOTES));

        let mut withheld_fields = BTreeSet::new();
        let top_fields = cold_arc.root().fields();
        if !eu_auth && top_fields.contains_key(&geo_fields::EU_IDENTITY) {
            withheld_fields.insert(geo_fields::EU_IDENTITY);
        }
        if !enc_auth && top_fields.contains_key(&geo_fields::ENCLAVE_NOTES) {
            withheld_fields.insert(geo_fields::ENCLAVE_NOTES);
        }

        let hydrated = if eu_auth && enc_auth {
            hydrate_region_with(&cold_arc, &RegionMask::all(), &ro, &sha)
                .map_err(|e| PaDbError::Arc(e.to_string()))?
        } else {
            let mut paths = vec![
                FieldPath::fields(&[geo_fields::TENANT_ID]),
                FieldPath::fields(&[geo_fields::RECORD_ID]),
                FieldPath::fields(&[geo_fields::COORD_X]),
                FieldPath::fields(&[geo_fields::COORD_Y]),
                FieldPath::fields(&[geo_fields::COHORT_FLAGS]),
                FieldPath::fields(&[geo_fields::CATEGORY]),
            ];
            if eu_auth {
                paths.push(FieldPath::fields(&[geo_fields::EU_IDENTITY]));
            }
            if enc_auth {
                paths.push(FieldPath::fields(&[geo_fields::ENCLAVE_NOTES]));
            }
            let mask = RegionMask::from_paths(&paths);
            hydrate_region_with(&cold_arc, &mask, &ro, &sha)
                .map_err(|e| PaDbError::Arc(e.to_string()))?
        };

        let arc = if withheld_fields.is_empty() {
            hydrated
        } else {
            let mut merged = BTreeMap::new();
            for (&fnum, fv) in hydrated.root().fields() {
                if !withheld_fields.contains(&fnum) {
                    merged.insert(fnum, fv.clone());
                }
            }
            ProtoArc::from_node(Arc::new(ProtoNode::new(
                RedactionMode::None,
                merged,
                Vec::new(),
            )))
        };

        Ok(Some(PaDbEntity {
            key,
            arc,
            withheld_fields,
        }))
    }

    fn read_domain_entity(
        &self,
        domain: &PlacementDomain,
        key: &[u8],
    ) -> Result<Option<ProtoNode>, PaDbError> {
        self.auth.require_domain(domain)?;
        let lock = self
            .db
            .domains
            .get(domain)
            .ok_or_else(|| PaDbError::UnknownDomain(domain.0.clone()))?;
        let cat = lock.read().expect("domain catalog lock");
        if cat.shredded {
            return Err(PaDbError::DomainShredded(domain.0.clone()));
        }
        let visible = cat.splits_visible_at(self.read_ts);
        let Some(split) = visible.into_iter().find(|s| s.range.contains_key(key)) else {
            return Ok(None);
        };
        let Some(cut) = split.cut_at(self.read_ts) else {
            return Ok(None);
        };
        let (replica_idx, _) = split.select_replica_for_read(
            self.read_ts,
            self.auth.caller_zone.as_deref(),
            self.allow_follower,
        );
        let snap_arc = self.pinned_replica_snapshot(domain, split, replica_idx)?;
        let snap = snap_arc.as_ref();
        let sha = Sha256Alg::new();
        let ptr_opt = if snap.is_encrypted() {
            ColdOrderedView::with_cache(
                cut.sha256_root,
                &sha,
                &snap,
                DecodeOptions::untrusted(),
                snap.bucket_cache(),
            )
            .get(key)
            .map_err(|e| PaDbError::Arc(e.to_string()))?
        } else {
            let idx_name = split.sha256_index_name();
            SnapshotOrderedView::open_with_cache(
                snap.inner_snapshot(),
                &idx_name,
                cut.sha256_root,
                &sha,
                DecodeOptions::untrusted(),
                snap.bucket_cache(),
            )
            .map_err(|e| PaDbError::Arc(e.to_string()))?
            .get(key)
            .map_err(|e| PaDbError::Arc(e.to_string()))?
        };
        let Some(ptr_bytes) = ptr_opt else {
            return Ok(None);
        };
        let entity_root = decode_entity_ptr(&ptr_bytes)?;
        let ro = protoarc::ReaderAsBlockStore(&snap);
        let arc = ProtoArc::from_cold_with_alg_and_config(
            entity_root,
            &sha,
            &ro,
            &DecodeOptions::untrusted(),
            protoarc::provisional_chunk_config(),
            RedactionMode::None,
        )
        .map_err(|e| PaDbError::Arc(e.to_string()))?;
        let hydrated = hydrate_region_with(&arc, &RegionMask::all(), &ro, &sha)
            .map_err(|e| PaDbError::Arc(e.to_string()))?;
        Ok(Some((**hydrated.root()).clone()))
    }

    /// Execute a soft-locality 2D Morton bounding-box query over one hard placement domain,
    /// routing ONLY to splits whose Z-order key range overlaps the decomposed `MortonZRange`s.
    pub fn query_morton_box_2d(
        &self,
        domain: &str,
        query: &MortonBox<2>,
        max_ranges: usize,
    ) -> Result<PaDbMortonQueryResult, PaDbError> {
        let dom = PlacementDomain::new(domain);
        self.auth.require_domain(&dom)?;
        let lock = self
            .db
            .domains
            .get(&dom)
            .ok_or_else(|| PaDbError::UnknownDomain(domain.to_string()))?;
        let cat = lock.read().expect("domain catalog lock");
        if cat.shredded {
            return Err(PaDbError::DomainShredded(domain.to_string()));
        }

        let z_ranges = query.decompose_ranges(max_ranges.max(1));
        let visible_splits = cat.splits_visible_at(self.read_ts);
        let total_splits = visible_splits.len();
        let mut splits_touched = 0usize;
        let mut entries = Vec::new();
        let mut stats = MortonQueryStats::default();
        let mut any_follower = false;
        let mut all_follower = true;

        for split in visible_splits {
            let overlaps = z_ranges.iter().any(|zr| {
                let (s, e) = zr.range_bounds();
                split.range.overlaps_range(&s, e.as_deref())
            });
            if !overlaps {
                continue;
            }
            splits_touched += 1;
            let (replica_idx, is_follower) = split.select_replica_for_read(
                self.read_ts,
                self.auth.caller_zone.as_deref(),
                self.allow_follower,
            );
            any_follower |= is_follower;
            all_follower &= is_follower;

            // Open replica snapshot (verifies domain auth/ClassEpochKey and tracks replica counters).
            let snap_arc = self.pinned_replica_snapshot(&dom, split, replica_idx)?;
            let snap = snap_arc.as_ref();
            let Some(cut) = split.cut_at(self.read_ts) else {
                continue;
            };
            let sha = Sha256Alg::new();
            let res = if snap.is_encrypted() {
                let cold_view = ColdOrderedView::with_cache(
                    cut.sha256_root,
                    &sha,
                    &snap,
                    DecodeOptions::untrusted(),
                    snap.bucket_cache(),
                );
                query_morton_box(&cold_view, query, max_ranges)
                    .map_err(|e| PaDbError::Arc(e.to_string()))?
            } else {
                let idx_name = split.sha256_index_name();
                let view = SnapshotOrderedView::open_with_cache(
                    snap.inner_snapshot(),
                    &idx_name,
                    cut.sha256_root,
                    &sha,
                    DecodeOptions::untrusted(),
                    snap.bucket_cache(),
                )
                .map_err(|e| PaDbError::Arc(e.to_string()))?;
                view.query_box(query, max_ranges)
                    .map_err(|e| PaDbError::Arc(e.to_string()))?
            };
            stats.z_ranges_scanned += res.stats.z_ranges_scanned;
            stats.candidates_scanned += res.stats.candidates_scanned;
            stats.exact_matches += res.stats.exact_matches;
            stats.false_positive_scans += res.stats.false_positive_scans;

            // Touch each matched entity's block in the replica snapshot to exercise soft shard
            // locality accounting (reads hit only the matched Z-order shard buckets!).
            for (k, v) in res.entries {
                let entity_root = decode_entity_ptr(&v)?;
                let _ = snap
                    .get(&entity_root)
                    .map_err(|e| PaDbError::Storage(e.to_string()))?;
                entries.push((k, entity_root));
            }
        }

        Ok(PaDbMortonQueryResult {
            entries,
            stats,
            splits_touched,
            total_splits,
            served_by_follower: splits_touched > 0 && any_follower && all_follower,
        })
    }

    /// Mint any of the optional verifiable roots (`Entity`, `Split`, `Domain`, `Global`) lazily
    /// at `self.read_ts` without ever blocking writers.
    pub fn mint_root(&self, scope: RootScope, alg: &dyn HasherAlg) -> Result<RootedCut, PaDbError> {
        match &scope {
            RootScope::Entity {
                domain,
                coord_x,
                coord_y,
                record_id,
            } => {
                let key = OrderedKey::from_morton_with_tie([*coord_x, *coord_y], *record_id);
                let node = self
                    .read_domain_entity(domain, key.as_bytes())?
                    .ok_or_else(|| {
                        PaDbError::Proof(format!(
                            "entity ({coord_x}, {coord_y}, {record_id}) not found in `{domain}`"
                        ))
                    })?;
                let arc = ProtoArc::from_node(Arc::new(node));
                let root_hash = arc
                    .root_hash(alg)
                    .map_err(|e| PaDbError::Proof(e.to_string()))?;
                Ok(RootedCut {
                    scope,
                    read_ts: self.read_ts,
                    root_hash,
                    fold_stats: ColdFoldStats::default(),
                    proof_backing: RootedCutBacking::Entity(arc),
                })
            }

            RootScope::Split { domain, split_id } => {
                self.auth.require_domain(domain)?;
                let lock = self
                    .db
                    .domains
                    .get(domain)
                    .ok_or_else(|| PaDbError::UnknownDomain(domain.0.clone()))?;
                let cat = lock.read().expect("domain catalog lock");
                if cat.shredded {
                    return Err(PaDbError::DomainShredded(domain.0.clone()));
                }
                let split = cat
                    .split_by_id(*split_id)
                    .ok_or(PaDbError::UnknownSplit(split_id.0))?;
                let root_hash = match split.cut_at(self.read_ts) {
                    Some(cut) if cut.root_for(alg.algorithm_id()).is_some() => {
                        cut.root_for(alg.algorithm_id()).unwrap()
                    }
                    Some(cut) => {
                        let (replica_idx, _) = split.select_replica_for_read(
                            self.read_ts,
                            self.auth.caller_zone.as_deref(),
                            self.allow_follower,
                        );
                        let snap = split.open_replica_snapshot(replica_idx, &self.auth)?;
                        materialize_cold_alg_root(cut.sha256_root, &snap, alg)?.0
                    }
                    None => empty_ordered_root(alg)?,
                };
                Ok(RootedCut {
                    scope,
                    read_ts: self.read_ts,
                    root_hash,
                    fold_stats: ColdFoldStats {
                        splits_folded: 1,
                        blocks_read: 0,
                        cold_subtrees_reused: 1,
                        overlay_blocks_created: 0,
                    },
                    proof_backing: RootedCutBacking::SplitOnly,
                })
            }

            RootScope::Domain { domain } => {
                self.auth.require_domain(domain)?;
                let lock = self
                    .db
                    .domains
                    .get(domain)
                    .ok_or_else(|| PaDbError::UnknownDomain(domain.0.clone()))?;
                let cat = lock.read().expect("domain catalog lock");
                if cat.shredded {
                    return Err(PaDbError::DomainShredded(domain.0.clone()));
                }
                let visible_splits = cat.splits_visible_at(self.read_ts);
                let mut split_snaps = Vec::with_capacity(visible_splits.len());
                let mut split_roots = Vec::with_capacity(visible_splits.len());
                for split in visible_splits {
                    let (replica_idx, _) = split.select_replica_for_read(
                        self.read_ts,
                        self.auth.caller_zone.as_deref(),
                        self.allow_follower,
                    );
                    let snap = split.open_replica_snapshot(replica_idx, &self.auth)?;
                    let Some(cut) = split.cut_at(self.read_ts) else {
                        continue;
                    };
                    if let Some(r) = cut.root_for(alg.algorithm_id()) {
                        split_snaps.push(SplitBlockReader::Domain(Box::new(snap)));
                        split_roots.push(r);
                    } else {
                        // Ad-hoc undemanded algorithm: read leaves through ColdOrderedView
                        // (authenticating domain ClassEpochKey on encrypted domains!) and materialize
                        // cold PA3B blocks into an ephemeral MemProvider via apply_cold_into_tx.
                        let (r, committed_snap) =
                            materialize_cold_alg_root(cut.sha256_root, &snap, alg)?;
                        split_snaps.push(SplitBlockReader::Ephemeral(committed_snap));
                        split_roots.push(r);
                    }
                }
                if split_roots.is_empty() {
                    let folded = fold_cold_roots(&[], alg, &DecodeOptions::untrusted())
                        .map_err(|e| PaDbError::Proof(e.to_string()))?;
                    return Ok(RootedCut {
                        scope,
                        read_ts: self.read_ts,
                        root_hash: folded.root_hash,
                        fold_stats: folded.stats,
                        proof_backing: RootedCutBacking::Domain {
                            overlay: folded.overlay,
                            split_snaps: Vec::new(),
                        },
                    });
                }
                let pairs: Vec<(TreeHash, &dyn BlockReader)> = split_roots
                    .iter()
                    .copied()
                    .zip(split_snaps.iter().map(|s| s as &dyn BlockReader))
                    .collect();
                let folded = fold_cold_roots(&pairs, alg, &DecodeOptions::untrusted())
                    .map_err(|e| PaDbError::Proof(e.to_string()))?;
                Ok(RootedCut {
                    scope,
                    read_ts: self.read_ts,
                    root_hash: folded.root_hash,
                    fold_stats: folded.stats,
                    proof_backing: RootedCutBacking::Domain {
                        overlay: folded.overlay,
                        split_snaps,
                    },
                })
            }

            RootScope::Global { domains } => {
                self.db
                    .global_roots_computed
                    .fetch_add(1, Ordering::Relaxed);
                let mut fields = BTreeMap::new();
                let mut total_stats = ColdFoldStats::default();
                for (idx, dom) in domains.iter().enumerate() {
                    let dom_cut = self.mint_root(
                        RootScope::Domain {
                            domain: dom.clone(),
                        },
                        alg,
                    )?;
                    total_stats.splits_folded += dom_cut.fold_stats.splits_folded;
                    total_stats.blocks_read += dom_cut.fold_stats.blocks_read;
                    total_stats.cold_subtrees_reused += dom_cut.fold_stats.cold_subtrees_reused;
                    total_stats.overlay_blocks_created += dom_cut.fold_stats.overlay_blocks_created;
                    fields.insert(
                        (idx + 1) as u32,
                        FieldValue::Message(NodeRef::cold(dom_cut.root_hash)),
                    );
                }
                let global_arc = ProtoArc::from_node(Arc::new(ProtoNode::new(
                    RedactionMode::None,
                    fields,
                    Vec::new(),
                )));
                let root_hash = global_arc
                    .root_hash(alg)
                    .map_err(|e| PaDbError::Proof(e.to_string()))?;
                Ok(RootedCut {
                    scope,
                    read_ts: self.read_ts,
                    root_hash,
                    fold_stats: total_stats,
                    proof_backing: RootedCutBacking::Global(global_arc),
                })
            }
        }
    }
}

/// Atomic single-split or multi-split (2PC) write transaction.
pub struct PaDbWriteTx<'a> {
    db: &'a PaDb,
    auth: AuthContext,
    staged_puts: BTreeMap<PlacementDomain, BTreeMap<Vec<u8>, ProtoNode>>,
    staged_deletes: BTreeMap<PlacementDomain, Vec<Vec<u8>>>,
    salted_proofs: BTreeMap<(Vec<u8>, PlacementDomain), ([u8; 32], SaltedLeafProof)>,
}

impl PaDbWriteTx<'_> {
    /// Stage a full logical multi-plane `GeoRecord`, decomposing it automatically at every
    /// `protoarc.sieve` disclosure-plane boundary (enforcing H2 and H4 fail-closed).
    pub fn put_record(&mut self, record: &GeoRecordInput) -> Result<(), PaDbError> {
        let key = record.morton_key();
        let full_node = record.to_proto_node();
        if self.db.co_located_single_store {
            self.auth
                .require_domain(&PlacementDomain::new(PLANE_PUBLIC))?;
            if record.eu_identity.is_some() {
                self.auth
                    .require_domain(&PlacementDomain::new(PLANE_EU_RESIDENCY))?;
            }
            if record.enclave_notes.is_some() {
                self.auth
                    .require_domain(&PlacementDomain::new(PLANE_ENCLAVE_NOTES))?;
            }
            return self.put_domain_node(
                PlacementDomain::new(PLANE_PUBLIC),
                key.as_bytes().to_vec(),
                full_node,
            );
        }
        let decomposed =
            decompose_record_by_sieve(&self.db.sieve, key.as_bytes(), &full_node, &self.auth)?;
        for (dom, proof) in decomposed.salted_proofs {
            self.salted_proofs
                .insert((key.as_bytes().to_vec(), dom), proof);
        }
        for (dom, node) in decomposed.domain_nodes {
            self.put_domain_node(dom, key.as_bytes().to_vec(), node)?;
        }
        Ok(())
    }

    /// Stage a single-domain `ProtoNode` directly (still enforcing H2 auth and H4 single-plane
    /// inline validation when isolated domains are enabled).
    pub fn put_domain_node(
        &mut self,
        domain: PlacementDomain,
        morton_key: Vec<u8>,
        node: ProtoNode,
    ) -> Result<(), PaDbError> {
        self.auth.require_domain(&domain)?;
        if !self.db.domains.contains_key(&domain) {
            return Err(PaDbError::UnknownDomain(domain.0));
        }
        if !self.db.co_located_single_store && domain.as_str() == PLANE_PUBLIC {
            validate_no_mixed_plane_inline(&self.db.sieve, &domain, &node)?;
        }
        self.staged_puts
            .entry(domain)
            .or_default()
            .insert(morton_key, node);
        Ok(())
    }

    /// Stage deletion of a 2D Morton key in `domain`.
    pub fn delete_key(
        &mut self,
        domain: PlacementDomain,
        morton_key: Vec<u8>,
    ) -> Result<(), PaDbError> {
        self.auth.require_domain(&domain)?;
        if !self.db.domains.contains_key(&domain) {
            return Err(PaDbError::UnknownDomain(domain.0));
        }
        self.staged_deletes
            .entry(domain)
            .or_default()
            .push(morton_key);
        Ok(())
    }

    /// Group staged puts/deletes by `(PlacementDomain, SplitId)`.
    #[allow(clippy::type_complexity)]
    fn partition_by_split(
        &self,
    ) -> Result<
        BTreeMap<(PlacementDomain, SplitId), (BTreeMap<Vec<u8>, ProtoNode>, Vec<Vec<u8>>)>,
        PaDbError,
    > {
        let mut by_split: BTreeMap<
            (PlacementDomain, SplitId),
            (BTreeMap<Vec<u8>, ProtoNode>, Vec<Vec<u8>>),
        > = BTreeMap::new();

        for (dom, puts) in &self.staged_puts {
            let lock = self
                .db
                .domains
                .get(dom)
                .ok_or_else(|| PaDbError::UnknownDomain(dom.0.clone()))?;
            let cat = lock.read().expect("domain catalog lock");
            if cat.shredded {
                return Err(PaDbError::DomainShredded(dom.0.clone()));
            }
            for (k, node) in puts {
                let idx = cat
                    .find_split_idx(k)
                    .ok_or_else(|| PaDbError::InvalidMorton("no split covers staged key".into()))?;
                let sid = cat.splits[idx].id;
                by_split
                    .entry((dom.clone(), sid))
                    .or_default()
                    .0
                    .insert(k.clone(), node.clone());
            }
        }
        for (dom, dels) in &self.staged_deletes {
            let lock = self
                .db
                .domains
                .get(dom)
                .ok_or_else(|| PaDbError::UnknownDomain(dom.0.clone()))?;
            let cat = lock.read().expect("domain catalog lock");
            if cat.shredded {
                return Err(PaDbError::DomainShredded(dom.0.clone()));
            }
            for k in dels {
                let idx = cat.find_split_idx(k).ok_or_else(|| {
                    PaDbError::InvalidMorton("no split covers deleted key".into())
                })?;
                let sid = cat.splits[idx].id;
                by_split
                    .entry((dom.clone(), sid))
                    .or_default()
                    .1
                    .push(k.clone());
            }
        }
        Ok(by_split)
    }

    /// Run ONLY 2PC Phase 1 (Prepare) and pause, returning a handle so tests can inject a crash +
    /// `reclaim_unreachable` pass before committing or aborting via [`PaDb::resolve_prepared_2pc`].
    pub fn prepare_2pc_only(self) -> Result<PreparedTwoPcHandle, PaDbError> {
        let by_split = self.partition_by_split()?;
        let tx_id = self.db.next_tx_id.fetch_add(1, Ordering::SeqCst);
        let mut max_prepare_ts = self.db.clock.now().latest;
        let mut participants = Vec::with_capacity(by_split.len());

        for ((dom, sid), (puts, dels)) in by_split {
            let lock = self
                .db
                .domains
                .get(&dom)
                .ok_or_else(|| PaDbError::UnknownDomain(dom.0.clone()))?;
            let mut cat = lock.write().expect("domain catalog lock");
            let split = cat
                .splits
                .iter_mut()
                .find(|s| s.id == sid)
                .ok_or(PaDbError::UnknownSplit(sid.0))?;
            let prep_ts = Timestamp(self.db.clock.now().latest.0.max(split.last_commit_ts.0 + 1));
            max_prepare_ts = Timestamp(max_prepare_ts.0.max(prep_ts.0));
            split.prepare_2pc(tx_id, prep_ts, puts, dels)?;
            participants.push((dom, sid));
        }

        Ok(PreparedTwoPcHandle {
            tx_id,
            prepare_ts: max_prepare_ts,
            participants,
        })
    }

    /// Commit atomically via 1-split fast path (0 2PC messages) or 2PC across participating splits.
    /// Never computes a global root.
    pub fn commit(self, sync: SyncMode) -> Result<PaDbCommitReceipt, PaDbError> {
        let by_split = self.partition_by_split()?;
        if by_split.is_empty() {
            return Ok(PaDbCommitReceipt {
                commit_ts: self.db.clock.now().latest,
                used_two_pc: false,
                splits_touched: Vec::new(),
                salted_proofs: self.salted_proofs,
            });
        }

        if by_split.len() == 1 {
            // 1-split fast path: 1 local consensus round, 0 2PC, 0 global roots!
            let ((dom, sid), (puts, dels)) = by_split.into_iter().next().unwrap();
            let lock = self
                .db
                .domains
                .get(&dom)
                .ok_or_else(|| PaDbError::UnknownDomain(dom.0.clone()))?;
            let mut cat = lock.write().expect("domain catalog lock");
            let split = cat
                .splits
                .iter_mut()
                .find(|s| s.id == sid)
                .ok_or(PaDbError::UnknownSplit(sid.0))?;
            let commit_ts = Timestamp(self.db.clock.now().latest.0.max(split.last_commit_ts.0 + 1));
            split.commit_mutations(commit_ts, &puts, &dels, sync)?;
            cat.counters
                .single_split_commits
                .fetch_add(1, Ordering::Relaxed);
            drop(cat);
            self.db.clock.wait_until_after(commit_ts);
            return Ok(PaDbCommitReceipt {
                commit_ts,
                used_two_pc: false,
                splits_touched: vec![(dom, sid)],
                salted_proofs: self.salted_proofs,
            });
        }

        // Multi-split atomic 2PC (across Z-order splits and/or across hard disclosure planes).
        let tx_id = self.db.next_tx_id.fetch_add(1, Ordering::SeqCst);
        let mut max_prepare_ts = self.db.clock.now().latest;
        let mut participants = Vec::with_capacity(by_split.len());

        // Phase 1: Prepare on every participating split (anchoring `delivery_roots`).
        for ((dom, sid), (puts, dels)) in by_split {
            let lock = self
                .db
                .domains
                .get(&dom)
                .ok_or_else(|| PaDbError::UnknownDomain(dom.0.clone()))?;
            let mut cat = lock.write().expect("domain catalog lock");
            let split = cat
                .splits
                .iter_mut()
                .find(|s| s.id == sid)
                .ok_or(PaDbError::UnknownSplit(sid.0))?;
            let prep_ts = Timestamp(self.db.clock.now().latest.0.max(split.last_commit_ts.0 + 1));
            max_prepare_ts = Timestamp(max_prepare_ts.0.max(prep_ts.0));
            split.prepare_2pc(tx_id, prep_ts, puts, dels)?;
            participants.push((dom, sid));
        }

        // Coordinator chooses commit_ts >= max(prepare_ts, now.latest) and enforces commit-wait.
        let commit_ts = Timestamp(max_prepare_ts.0.max(self.db.clock.now().latest.0));
        self.db.clock.wait_until_after(commit_ts);

        // Phase 2: Promote prepared Cuts and clean up prepare manifests.
        for (dom, sid) in &participants {
            let lock = self
                .db
                .domains
                .get(dom)
                .ok_or_else(|| PaDbError::UnknownDomain(dom.0.clone()))?;
            let mut cat = lock.write().expect("domain catalog lock");
            let split = cat
                .splits
                .iter_mut()
                .find(|s| s.id == *sid)
                .ok_or(PaDbError::UnknownSplit(sid.0))?;
            split.commit_2pc(tx_id, commit_ts, sync)?;
            cat.counters.two_pc_commits.fetch_add(1, Ordering::Relaxed);
        }

        Ok(PaDbCommitReceipt {
            commit_ts,
            used_two_pc: true,
            splits_touched: participants,
            salted_proofs: self.salted_proofs,
        })
    }
}

fn empty_ordered_root(alg: &dyn HasherAlg) -> Result<TreeHash, PaDbError> {
    let folded = fold_cold_roots(&[], alg, &DecodeOptions::untrusted())
        .map_err(|e| PaDbError::Proof(e.to_string()))?;
    Ok(folded.root_hash)
}

fn materialize_cold_alg_root(
    sha256_root: TreeHash,
    snap: &DomainSnapshotView,
    alg: &dyn HasherAlg,
) -> Result<(TreeHash, protoarc::MemSnapshot), PaDbError> {
    let sha = Sha256Alg::new();
    let view = ColdOrderedView::with_cache(
        sha256_root,
        &sha,
        snap,
        DecodeOptions::untrusted(),
        snap.bucket_cache(),
    );
    let entries = view
        .range(Bound::Unbounded, Bound::Unbounded)
        .map_err(|e| PaDbError::Proof(e.to_string()))?;
    let mut delta = OrderedDelta::new();
    for (k, v) in entries {
        delta.insert(k, v);
    }
    let eph = protoarc::MemProvider::new();
    let eph_snap = eph
        .snapshot()
        .map_err(|e| PaDbError::Storage(e.to_string()))?;
    let mut tx = eph
        .begin_write()
        .map_err(|e| PaDbError::Storage(e.to_string()))?;
    let (root, _) = delta
        .apply_cold_into_tx(None, alg, &eph_snap, &mut tx, &DecodeOptions::untrusted())
        .map_err(|e| PaDbError::Proof(e.to_string()))?;
    drop(eph_snap);
    tx.commit(SyncMode::Synced)
        .map_err(|e| PaDbError::Storage(e.to_string()))?;
    let committed_snap = eph
        .snapshot()
        .map_err(|e| PaDbError::Storage(e.to_string()))?;
    Ok((root, committed_snap))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verify_split_closures_rejects_tampered_block_fail_closed() {
        let db = PaDb::open(ClusterConfig::default()).unwrap();
        let pub_auth = AuthContext::new().with_domain(PLANE_PUBLIC);

        let mut tx = db.begin_write(&pub_auth).unwrap();
        tx.put_record(&GeoRecordInput {
            tenant_id: 1,
            record_id: 42,
            coord_x: 12,
            coord_y: 24,
            cohort_flags: 1,
            category: "integrity-check".into(),
            eu_identity: None,
            enclave_notes: None,
        })
        .unwrap();
        tx.commit(SyncMode::Synced).unwrap();

        let verified_ok = db.verify_split_closures(PLANE_PUBLIC, &pub_auth).unwrap();
        assert!(verified_ok >= 3);

        // Point the committed BLAKE3 PA3B root to tampered bytes stored under a mismatched hash
        // (MemProvider is write-once per hash, so we store under a fresh mismatched hash).
        let dom = PlacementDomain::new(PLANE_PUBLIC);
        {
            let mut cat = db.domains[&dom].write().unwrap();
            let split = &mut cat.splits[0];
            let orig_b3 = split.cuts.last().unwrap().blake3_root.unwrap();
            let provider = split.replicas[0].store.provider();
            let raw = provider.snapshot().unwrap().get(&orig_b3).unwrap().unwrap();
            let mut corrupted = raw.to_vec();
            let last = corrupted.len() - 1;
            corrupted[last] ^= 0xFF;
            let mismatched_hash = TreeHash::with_algorithm_id(AlgorithmId::BLAKE3, [0xDE; 32]);
            let mut wtx = provider.begin_write().unwrap();
            wtx.put_block(BorrowedBlock::new(mismatched_hash, &corrupted))
                .unwrap();
            wtx.commit(SyncMode::Synced).unwrap();
            split.cuts.last_mut().unwrap().blake3_root = Some(mismatched_hash);
        }

        let err = db
            .verify_split_closures(PLANE_PUBLIC, &pub_auth)
            .expect_err("tampered PA3B block must fail closed in verify_split_closures");
        assert!(matches!(err, PaDbError::Storage(_)));
    }
}
