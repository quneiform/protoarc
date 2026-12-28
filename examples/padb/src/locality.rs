// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Hard locality (mandatory fail-closed disclosure-plane placement) and soft locality (advisory
//! 2D Morton Z-order shard clustering and follower-zone proximity).

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, RwLock};

use bytes::Bytes;
use protoarc::prelude::*;
use protoarc::{
    BorrowedBlockReader, ClassEpochKey, CommitReceipt, DynBorrowedBlockReader, EncryptedBlockStore,
    EpochSaltKey, IndexingProfile, LocalityHint, MemSnapshot, MemWriteTx, OrderedBucketCache,
    OrderedReader, OrderedWriter, ReclaimOptions, ReclaimReport, SaltedLeafProof, SaltedRecordTree,
    SnapshotId, StoreError, UseClassSieve, VerifyReport, verify_salted_leaf_proof,
};
use protoarc_store_fjall::{FjallProvider, FjallSnapshot, FjallWriteTx};
use protoarc_store_sqlite::{SqliteProvider, SqliteSnapshot, SqliteWriteTx};
use thiserror::Error;

/// Canonical disclosure-plane names matching `proto/padb_geo_ledger.proto`.
pub const PLANE_PUBLIC: &str = "public";
pub const PLANE_EU_RESIDENCY: &str = "eu_residency";
pub const PLANE_ENCLAVE_NOTES: &str = "enclave_notes";

/// Field numbers of `padb.geo.v1.GeoRecord`.
pub mod geo_fields {
    pub const TENANT_ID: u32 = 1;
    pub const RECORD_ID: u32 = 2;
    pub const COORD_X: u32 = 3;
    pub const COORD_Y: u32 = 4;
    pub const COHORT_FLAGS: u32 = 5;
    pub const CATEGORY: u32 = 6;
    pub const EU_IDENTITY: u32 = 7;
    pub const ENCLAVE_NOTES: u32 = 8;

    /// Synthetic boundary stub fields stored only inside a domain's boundary metadata node
    /// (never overlapping `GeoRecord`'s schema fields 1..=8).
    pub const BOUNDARY_EU_COMMITMENT: u32 = 107;
    pub const BOUNDARY_ENCLAVE_COMMITMENT: u32 = 108;
}

/// Errors returned by PaDB operations.
#[derive(Debug, Error)]
pub enum PaDbError {
    #[error("hard locality violation on domain `{domain}`: {reason}")]
    HardLocalityViolation { domain: String, reason: String },

    #[error(
        "mixed-plane inline block refused for domain `{domain}`: field {field_number} belongs to `{owner_domain}`"
    )]
    MixedPlaneInlineBlock {
        domain: String,
        field_number: u32,
        owner_domain: String,
    },

    #[error("domain `{0}` has been crypto-shredded and is permanently unreadable")]
    DomainShredded(String),

    #[error("unknown placement domain `{0}`")]
    UnknownDomain(String),

    #[error("unknown split `{0}`")]
    UnknownSplit(u64),

    #[error("transaction conflict on split {split_id}: {reason}")]
    TransactionConflict { split_id: u64, reason: String },

    #[error("invalid 2D Morton query or coordinate: {0}")]
    InvalidMorton(String),

    #[error("ProtoArc tree error: {0}")]
    Arc(String),

    #[error("storage error: {0}")]
    Storage(String),

    #[error("proof or fold error: {0}")]
    Proof(String),
}

/// Mandatory hard placement boundary (never ignored, always fail-closed).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PlacementDomain(pub String);

impl PlacementDomain {
    pub fn new(name: impl Into<String>) -> Self {
        Self(name.into())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for PlacementDomain {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// Storage engine backing a [`DomainReplicaStore`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum ReplicaBackend {
    /// In-memory HAMT-manifest [`MemProvider`] (matches `SQLite :memory:`).
    #[default]
    Memory,
    /// On-disk bundled SQLite WAL [`SqliteProvider`] rooted under `<dir>/<domain>/<zone>`
    /// (matches `SQLite WAL disk` with native ordered B-tree index acceleration).
    SqliteWal(PathBuf),
    /// On-disk pure-Rust LSM [`FjallProvider`] rooted under `<dir>/<domain>/<zone>`
    /// (buffered WAL + native LSM ordered index acceleration).
    FjallWal(PathBuf),
}

/// Concrete [`StorageProvider`] sum type backing a PaDB replica.
pub enum ReplicaProvider {
    Mem(MemProvider),
    Sqlite {
        provider: SqliteProvider,
        dir: PathBuf,
    },
    Fjall {
        provider: FjallProvider,
        dir: PathBuf,
    },
}

/// Pinned MVCC [`SnapshotView`] across [`ReplicaProvider`] backends.
pub enum ReplicaSnapshot {
    Mem(MemSnapshot),
    Sqlite(Box<SqliteSnapshot>),
    Fjall(Box<FjallSnapshot>),
}

/// Atomic [`WriteTransaction`] across [`ReplicaProvider`] backends.
pub enum ReplicaWriteTx<'a> {
    Mem(MemWriteTx<'a>),
    Sqlite(SqliteWriteTx<'a>),
    Fjall(FjallWriteTx<'a>),
}

impl BlockReader for ReplicaSnapshot {
    fn get(&self, hash: &TreeHash) -> Result<Option<Bytes>, StoreError> {
        match self {
            Self::Mem(s) => s.get(hash),
            Self::Sqlite(s) => s.get(hash),
            Self::Fjall(s) => s.get(hash),
        }
    }

    fn contains(&self, hash: &TreeHash) -> Result<bool, StoreError> {
        match self {
            Self::Mem(s) => s.contains(hash),
            Self::Sqlite(s) => s.contains(hash),
            Self::Fjall(s) => s.contains(hash),
        }
    }
}

impl DynBorrowedBlockReader for ReplicaSnapshot {
    fn get_with(&self, hash: &TreeHash, f: &mut dyn FnMut(&[u8])) -> Result<bool, StoreError> {
        match self {
            Self::Mem(s) => s.get_with(hash, f),
            Self::Sqlite(s) => s.get_with(hash, f),
            Self::Fjall(s) => s.get_with(hash, f),
        }
    }
}

impl BorrowedBlockReader for ReplicaSnapshot {
    type Guard<'a> = Bytes;

    fn get_borrowed<'a>(&'a self, hash: &TreeHash) -> Result<Option<Self::Guard<'a>>, StoreError> {
        self.get(hash)
    }
}

impl SnapshotView for ReplicaSnapshot {
    fn snapshot_id(&self) -> SnapshotId {
        match self {
            Self::Mem(s) => s.snapshot_id(),
            Self::Sqlite(s) => s.snapshot_id(),
            Self::Fjall(s) => s.snapshot_id(),
        }
    }

    fn get_manifest(&self, name: &str) -> Result<Option<PublishedManifest>, StoreError> {
        match self {
            Self::Mem(s) => s.get_manifest(name),
            Self::Sqlite(s) => s.get_manifest(name),
            Self::Fjall(s) => s.get_manifest(name),
        }
    }

    fn list_manifests(&self, prefix: &str) -> Result<Vec<(String, PublishedManifest)>, StoreError> {
        match self {
            Self::Mem(s) => s.list_manifests(prefix),
            Self::Sqlite(s) => s.list_manifests(prefix),
            Self::Fjall(s) => s.list_manifests(prefix),
        }
    }

    fn as_ordered_reader(&self) -> Option<&dyn OrderedReader> {
        match self {
            Self::Mem(s) => s.as_ordered_reader(),
            Self::Sqlite(s) => s.as_ordered_reader(),
            Self::Fjall(s) => s.as_ordered_reader(),
        }
    }
}

impl WriteTransaction for ReplicaWriteTx<'_> {
    fn put_block(&mut self, block: BorrowedBlock<'_>) -> Result<(), StoreError> {
        match self {
            Self::Mem(tx) => tx.put_block(block),
            Self::Sqlite(tx) => tx.put_block(block),
            Self::Fjall(tx) => tx.put_block(block),
        }
    }

    fn publish_manifest(
        &mut self,
        name: &str,
        manifest: &PublishedManifest,
    ) -> Result<(), StoreError> {
        match self {
            Self::Mem(tx) => tx.publish_manifest(name, manifest),
            Self::Sqlite(tx) => tx.publish_manifest(name, manifest),
            Self::Fjall(tx) => tx.publish_manifest(name, manifest),
        }
    }

    fn cas_manifest(
        &mut self,
        name: &str,
        expected_gen: Option<u64>,
        manifest: &PublishedManifest,
    ) -> Result<bool, StoreError> {
        match self {
            Self::Mem(tx) => tx.cas_manifest(name, expected_gen, manifest),
            Self::Sqlite(tx) => tx.cas_manifest(name, expected_gen, manifest),
            Self::Fjall(tx) => tx.cas_manifest(name, expected_gen, manifest),
        }
    }

    fn delete_manifest(&mut self, name: &str) -> Result<(), StoreError> {
        match self {
            Self::Mem(tx) => tx.delete_manifest(name),
            Self::Sqlite(tx) => tx.delete_manifest(name),
            Self::Fjall(tx) => tx.delete_manifest(name),
        }
    }

    fn as_ordered_writer(&mut self) -> Option<&mut dyn OrderedWriter> {
        match self {
            Self::Mem(tx) => tx.as_ordered_writer(),
            Self::Sqlite(tx) => tx.as_ordered_writer(),
            Self::Fjall(tx) => tx.as_ordered_writer(),
        }
    }

    fn commit(self, sync: SyncMode) -> Result<CommitReceipt, StoreError> {
        match self {
            Self::Mem(tx) => tx.commit(sync),
            Self::Sqlite(tx) => tx.commit(sync),
            Self::Fjall(tx) => tx.commit(sync),
        }
    }
}

impl StorageProvider for ReplicaProvider {
    type Snapshot = ReplicaSnapshot;
    type WriteTx<'a> = ReplicaWriteTx<'a>;

    fn snapshot(&self) -> Result<Self::Snapshot, StoreError> {
        match self {
            Self::Mem(p) => p.snapshot().map(ReplicaSnapshot::Mem),
            Self::Sqlite { provider, .. } => provider
                .snapshot()
                .map(|s| ReplicaSnapshot::Sqlite(Box::new(s))),
            Self::Fjall { provider, .. } => provider
                .snapshot()
                .map(|s| ReplicaSnapshot::Fjall(Box::new(s))),
        }
    }

    fn begin_write(&self) -> Result<Self::WriteTx<'_>, StoreError> {
        match self {
            Self::Mem(p) => p.begin_write().map(ReplicaWriteTx::Mem),
            Self::Sqlite { provider, .. } => provider.begin_write().map(ReplicaWriteTx::Sqlite),
            Self::Fjall { provider, .. } => provider.begin_write().map(ReplicaWriteTx::Fjall),
        }
    }

    fn verify(&self, mode: VerifyMode) -> Result<VerifyReport, StoreError> {
        match self {
            Self::Mem(p) => p.verify(mode),
            Self::Sqlite { provider, .. } => provider.verify(mode),
            Self::Fjall { provider, .. } => provider.verify(mode),
        }
    }

    fn reclaim_unreachable(&self, opts: ReclaimOptions) -> Result<ReclaimReport, StoreError> {
        match self {
            Self::Mem(p) => p.reclaim_unreachable(opts),
            Self::Sqlite { provider, .. } => provider.reclaim_unreachable(opts),
            Self::Fjall { provider, .. } => provider.reclaim_unreachable(opts),
        }
    }
}

/// Physical placement, encryption, and soft-sharding configuration for one hard domain.
#[derive(Clone, Debug)]
pub struct DomainPolicy {
    pub domain: PlacementDomain,
    /// Zones where replicas for this hard domain may legally be placed.
    pub allowed_zones: Vec<String>,
    /// When true, blocks in this hard domain are AEAD-encrypted and index-blinded at rest via
    /// [`EncryptedBlockStore`] + [`ClassEpochKey`].
    pub encrypted_at_rest: bool,
    /// Number of soft-locality Z-order shard buckets inside this hard domain (advisory only).
    pub soft_shard_count: usize,
    /// Epoch number for key derivation / salting.
    pub epoch: u64,
    /// Storage backend used by each replica in this domain.
    pub backend: ReplicaBackend,
    /// When true, maintain a secondary BLAKE3 `PA3B` index alongside SHA-256 on every commit;
    /// when false, maintain SHA-256 only unless additional algorithms are dynamically demanded.
    pub eager_blake3_index: bool,
}

impl DomainPolicy {
    pub fn public_default() -> Self {
        Self {
            domain: PlacementDomain::new(PLANE_PUBLIC),
            allowed_zones: vec!["us-east".into(), "eu-central".into(), "ap-south".into()],
            encrypted_at_rest: false,
            soft_shard_count: 16,
            epoch: 1,
            backend: ReplicaBackend::Memory,
            eager_blake3_index: true,
        }
    }

    pub fn eu_residency_default() -> Self {
        Self {
            domain: PlacementDomain::new(PLANE_EU_RESIDENCY),
            allowed_zones: vec!["eu-central".into(), "eu-west".into()],
            encrypted_at_rest: false,
            soft_shard_count: 16,
            epoch: 1,
            backend: ReplicaBackend::Memory,
            eager_blake3_index: true,
        }
    }

    pub fn enclave_notes_default() -> Self {
        Self {
            domain: PlacementDomain::new(PLANE_ENCLAVE_NOTES),
            allowed_zones: vec!["vault-zone-a".into(), "vault-zone-b".into()],
            encrypted_at_rest: true,
            soft_shard_count: 16,
            epoch: 1,
            backend: ReplicaBackend::Memory,
            eager_blake3_index: true,
        }
    }

    /// Single-replica, single-hash SHA-256 unencrypted domain policy on `backend`.
    pub fn single_replica_local(domain: &str, backend: ReplicaBackend) -> Self {
        Self {
            domain: PlacementDomain::new(domain),
            allowed_zones: vec!["local".into()],
            encrypted_at_rest: false,
            soft_shard_count: 16,
            epoch: 1,
            backend,
            eager_blake3_index: false,
        }
    }
}

/// Caller capabilities and soft-locality zone preference for snapshots and write transactions.
#[derive(Clone, Default)]
pub struct AuthContext {
    pub allowed_domains: BTreeSet<PlacementDomain>,
    pub domain_keys: BTreeMap<PlacementDomain, ClassEpochKey>,
    pub epoch_salt_keys: BTreeMap<PlacementDomain, EpochSaltKey>,
    /// Optional caller zone for soft follower-read routing (e.g. `"eu-central"`).
    pub caller_zone: Option<String>,
}

impl AuthContext {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_domain(mut self, domain: impl Into<String>) -> Self {
        self.allowed_domains.insert(PlacementDomain::new(domain));
        self
    }

    pub fn with_domain_key(mut self, domain: impl Into<String>, key: ClassEpochKey) -> Self {
        let dom = PlacementDomain::new(domain);
        self.allowed_domains.insert(dom.clone());
        self.domain_keys.insert(dom, key);
        self
    }

    pub fn with_epoch_salt(mut self, domain: impl Into<String>, key: EpochSaltKey) -> Self {
        self.epoch_salt_keys
            .insert(PlacementDomain::new(domain), key);
        self
    }

    pub fn with_caller_zone(mut self, zone: impl Into<String>) -> Self {
        self.caller_zone = Some(zone.into());
        self
    }

    pub fn authorizes(&self, domain: &PlacementDomain) -> bool {
        self.allowed_domains.contains(domain)
    }

    pub fn require_domain(&self, domain: &PlacementDomain) -> Result<(), PaDbError> {
        if !self.authorizes(domain) {
            return Err(PaDbError::HardLocalityViolation {
                domain: domain.0.clone(),
                reason: "caller AuthContext lacks authority for this disclosure plane".into(),
            });
        }
        Ok(())
    }
}

/// Atomic observability counters per hard placement domain (including soft Z-order shard buckets).
#[derive(Debug)]
pub struct DomainCounters {
    pub block_reads: AtomicU64,
    pub block_writes: AtomicU64,
    pub try_retain_hits: AtomicU64,
    pub try_retain_misses: AtomicU64,
    pub leader_reads: AtomicU64,
    pub follower_reads: AtomicU64,
    pub single_split_commits: AtomicU64,
    pub two_pc_commits: AtomicU64,
    pub shard_writes: Vec<AtomicU64>,
    pub shard_reads: Vec<AtomicU64>,
}

impl DomainCounters {
    pub fn new(soft_shard_count: usize) -> Self {
        let n = soft_shard_count.max(1);
        Self {
            block_reads: AtomicU64::new(0),
            block_writes: AtomicU64::new(0),
            try_retain_hits: AtomicU64::new(0),
            try_retain_misses: AtomicU64::new(0),
            leader_reads: AtomicU64::new(0),
            follower_reads: AtomicU64::new(0),
            single_split_commits: AtomicU64::new(0),
            two_pc_commits: AtomicU64::new(0),
            shard_writes: (0..n).map(|_| AtomicU64::new(0)).collect(),
            shard_reads: (0..n).map(|_| AtomicU64::new(0)).collect(),
        }
    }

    pub fn snapshot(&self) -> DomainMetricsSnapshot {
        DomainMetricsSnapshot {
            block_reads: self.block_reads.load(Ordering::Relaxed),
            block_writes: self.block_writes.load(Ordering::Relaxed),
            try_retain_hits: self.try_retain_hits.load(Ordering::Relaxed),
            try_retain_misses: self.try_retain_misses.load(Ordering::Relaxed),
            leader_reads: self.leader_reads.load(Ordering::Relaxed),
            follower_reads: self.follower_reads.load(Ordering::Relaxed),
            single_split_commits: self.single_split_commits.load(Ordering::Relaxed),
            two_pc_commits: self.two_pc_commits.load(Ordering::Relaxed),
            shard_writes: self
                .shard_writes
                .iter()
                .map(|c| c.load(Ordering::Relaxed))
                .collect(),
            shard_reads: self
                .shard_reads
                .iter()
                .map(|c| c.load(Ordering::Relaxed))
                .collect(),
        }
    }
}

/// Point-in-time read-out of a hard domain's physical I/O and soft-shard locality counters.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DomainMetricsSnapshot {
    pub block_reads: u64,
    pub block_writes: u64,
    pub try_retain_hits: u64,
    pub try_retain_misses: u64,
    pub leader_reads: u64,
    pub follower_reads: u64,
    pub single_split_commits: u64,
    pub two_pc_commits: u64,
    pub shard_writes: Vec<u64>,
    pub shard_reads: Vec<u64>,
}

impl DomainMetricsSnapshot {
    /// Number of distinct soft-locality shard buckets that saw at least one write.
    pub fn active_write_shards(&self) -> usize {
        self.shard_writes.iter().filter(|&&c| c > 0).count()
    }

    /// Number of distinct soft-locality shard buckets that saw at least one read.
    pub fn active_read_shards(&self) -> usize {
        self.shard_reads.iter().filter(|&&c| c > 0).count()
    }
}

/// Compute a soft-locality shard bucket index from a 2D Morton key's active spatial prefix.
///
/// Maps spatially adjacent 2D Morton keys (sharing upper Z-order bits) into the same shard bucket
/// so range and bounding-box queries exhibit strong soft shard locality inside their hard domain.
///
/// For coordinates bounded in `[0..2^k)` (`morton_bits_per_axis`), extracts the top 4 bits of the
/// active Morton code (the 4x4 top-level Z-order quadtree tile) modulo `shard_count`.
pub fn morton_soft_shard(morton_key: &[u8], active_high_byte: usize, shard_count: usize) -> usize {
    let n = shard_count.max(1);
    if morton_key.is_empty() {
        return 0;
    }
    let idx = active_high_byte.min(morton_key.len() - 1);
    let b = morton_key[idx];
    // Top nibble (4 bits = 2 bits X interleaved with 2 bits Y = exact 4x4 spatial tile).
    let tile = (b >> 4) as usize;
    tile % n
}

/// Build a [`LocalityHint`] carrying the 2D Morton spatial prefix for soft shard clustering.
pub fn morton_locality_hint(
    table_id: u64,
    depth: u8,
    morton_key: &[u8],
    active_high_byte: usize,
) -> LocalityHint {
    let mut key_prefix = [0u8; 8];
    if !morton_key.is_empty() {
        let start = active_high_byte.min(morton_key.len().saturating_sub(1));
        let slice = &morton_key[start..];
        let copy_len = slice.len().min(8);
        key_prefix[..copy_len].copy_from_slice(&slice[..copy_len]);
    }
    LocalityHint {
        namespace_id: table_id,
        depth,
        key_prefix,
    }
}

/// Physical storage backing a single split replica inside ONE hard [`PlacementDomain`].
///
/// - Enforces hard domain isolation on every read, write, and `try_retain` call.
/// - For encrypted hard domains (`encrypted_at_rest = true`), stores every block payload through
///   ProtoArc's real [`EncryptedBlockStore`] + [`ClassEpochKey`] (index-blinded + AEAD sealed),
///   while keeping canonical `PA3B`/`PA3M` manifests anchored in the replica's [`MemProvider`] for
///   MVCC snapshots, `PublishedManifest` holds, `delivery_roots`, and closed-index GC.
/// - Routes blocks into soft-locality shard buckets indexed by [`LocalityHint::key_prefix`]
///   (derived from 2D Morton Z-order coordinates) so spatially local queries stay within minimal
///   soft shards inside the hard domain.
pub struct DomainReplicaStore {
    domain: PlacementDomain,
    zone: String,
    provider: ReplicaProvider,
    /// Optional scoped AEAD store for hard-encrypted domains (`None` once crypto-shredded).
    encrypted_store: RwLock<Option<Arc<EncryptedBlockStore<MemStore>>>>,
    encrypted_at_rest: bool,
    shredded: AtomicBool,
    /// Soft-locality shard assignment per stored block hash (shared via Arc so `open_snapshot` is O(1)).
    block_shards: Arc<RwLock<HashMap<TreeHash, usize>>>,
    /// Shared immutable `PA3B` bucket decode cache for unencrypted domains (cleared on `shred()`).
    /// Never shared across snapshots on encrypted domains so every caller authenticates its
    /// own `ClassEpochKey` against ciphertext before reading any bucket.
    bucket_cache: Arc<OrderedBucketCache>,
    soft_shard_count: usize,
    counters: Arc<DomainCounters>,
}

impl DomainReplicaStore {
    pub fn new(
        policy: &DomainPolicy,
        zone: impl Into<String>,
        domain_key: Option<(ClassEpochKey, [u8; 32])>,
        counters: Arc<DomainCounters>,
    ) -> Result<Self, PaDbError> {
        let zone = zone.into();
        if !policy.allowed_zones.is_empty() && !policy.allowed_zones.iter().any(|z| z == &zone) {
            return Err(PaDbError::HardLocalityViolation {
                domain: policy.domain.0.clone(),
                reason: format!(
                    "zone `{zone}` is outside allowed hard-locality zones {:?}",
                    policy.allowed_zones
                ),
            });
        }
        let encrypted_store = if policy.encrypted_at_rest {
            let (class_key, index_key) =
                domain_key.ok_or_else(|| PaDbError::HardLocalityViolation {
                    domain: policy.domain.0.clone(),
                    reason: "encrypted hard domain requires a ClassEpochKey".into(),
                })?;
            Some(Arc::new(EncryptedBlockStore::new(
                MemStore::new(),
                index_key,
                class_key,
            )))
        } else {
            None
        };
        let provider = match &policy.backend {
            ReplicaBackend::Memory => ReplicaProvider::Mem(MemProvider::new()),
            ReplicaBackend::SqliteWal(base) => {
                let dir = base.join(policy.domain.as_str()).join(&zone);
                std::fs::create_dir_all(&dir).map_err(|e| PaDbError::Storage(e.to_string()))?;
                let p = SqliteProvider::open_with(&dir, VerifyMode::TrustedMetadata)
                    .map_err(|e| PaDbError::Storage(e.to_string()))?;
                ReplicaProvider::Sqlite { provider: p, dir }
            }
            ReplicaBackend::FjallWal(base) => {
                let dir = base.join(policy.domain.as_str()).join(&zone);
                std::fs::create_dir_all(&dir).map_err(|e| PaDbError::Storage(e.to_string()))?;
                let p = FjallProvider::open_with(&dir, VerifyMode::TrustedMetadata)
                    .map_err(|e| PaDbError::Storage(e.to_string()))?;
                ReplicaProvider::Fjall { provider: p, dir }
            }
        };
        Ok(Self {
            domain: policy.domain.clone(),
            zone,
            provider,
            encrypted_store: RwLock::new(encrypted_store),
            encrypted_at_rest: policy.encrypted_at_rest,
            shredded: AtomicBool::new(false),
            block_shards: Arc::new(RwLock::new(HashMap::new())),
            bucket_cache: Arc::new(
                IndexingProfile::reactive_indexed()
                    .ordered_bucket_cache()
                    .expect("reactive_indexed configures ordered_bucket_cache"),
            ),
            soft_shard_count: policy.soft_shard_count.max(1),
            counters,
        })
    }

    pub fn domain(&self) -> &PlacementDomain {
        &self.domain
    }

    pub fn zone(&self) -> &str {
        &self.zone
    }

    pub fn is_shredded(&self) -> bool {
        self.shredded.load(Ordering::SeqCst)
    }

    pub fn counters(&self) -> &Arc<DomainCounters> {
        &self.counters
    }

    pub fn check_domain(&self, target: &PlacementDomain) -> Result<(), PaDbError> {
        if target != &self.domain {
            return Err(PaDbError::HardLocalityViolation {
                domain: target.0.clone(),
                reason: format!(
                    "refused cross-domain routing into replica owned by `{}`",
                    self.domain
                ),
            });
        }
        if self.is_shredded() {
            return Err(PaDbError::DomainShredded(self.domain.0.clone()));
        }
        Ok(())
    }

    /// Domain-isolated `try_retain` (H3): fails closed across domains and only returns `true` if
    /// the block is already live in THIS hard domain's physical store.
    pub fn try_retain_in_domain(
        &self,
        target_domain: &PlacementDomain,
        hash: &TreeHash,
    ) -> Result<bool, PaDbError> {
        self.check_domain(target_domain)?;
        let snap = self
            .provider
            .snapshot()
            .map_err(|e| PaDbError::Storage(e.to_string()))?;
        let present = snap
            .contains(hash)
            .map_err(|e| PaDbError::Storage(e.to_string()))?;
        if present {
            self.counters
                .try_retain_hits
                .fetch_add(1, Ordering::Relaxed);
        } else {
            self.counters
                .try_retain_misses
                .fetch_add(1, Ordering::Relaxed);
        }
        Ok(present)
    }

    /// Whether this hard domain encrypts all blocks at rest in `EncryptedBlockStore`.
    pub fn is_encrypted_at_rest(&self) -> bool {
        self.encrypted_at_rest
    }

    /// Mirror a single block (such as an `OrderedProtoMap` `PA3B` index node) into the scoped AEAD
    /// store when `encrypted_at_rest` is enabled, without altering entity soft-shard histograms.
    pub fn record_encrypted_block(
        &self,
        target_domain: &PlacementDomain,
        hash: TreeHash,
        bytes: &[u8],
    ) -> Result<(), PaDbError> {
        self.check_domain(target_domain)?;
        if self.encrypted_at_rest {
            let guard = self.encrypted_store.read().expect("encrypted_store lock");
            let enc = guard
                .as_ref()
                .ok_or_else(|| PaDbError::DomainShredded(self.domain.0.clone()))?;
            enc.put(hash, Bytes::copy_from_slice(bytes))
                .map_err(|e| PaDbError::Storage(e.to_string()))?;
        }
        Ok(())
    }

    /// Record soft-locality shard placement and mirror payload into the scoped AEAD store when
    /// `encrypted_at_rest` is enabled.
    pub fn record_written_block(
        &self,
        target_domain: &PlacementDomain,
        hash: TreeHash,
        bytes: &[u8],
        hint: LocalityHint,
    ) -> Result<(), PaDbError> {
        self.check_domain(target_domain)?;
        let shard = ((hint.key_prefix[0] >> 4) as usize) % self.soft_shard_count;
        self.counters.block_writes.fetch_add(1, Ordering::Relaxed);
        self.counters.shard_writes[shard].fetch_add(1, Ordering::Relaxed);
        self.block_shards
            .write()
            .expect("block_shards lock")
            .insert(hash, shard);
        if self.encrypted_at_rest {
            let guard = self.encrypted_store.read().expect("encrypted_store lock");
            let enc = guard
                .as_ref()
                .ok_or_else(|| PaDbError::DomainShredded(self.domain.0.clone()))?;
            enc.put(hash, Bytes::copy_from_slice(bytes))
                .map_err(|e| PaDbError::Storage(e.to_string()))?;
        }
        Ok(())
    }

    /// Open a hard-domain-scoped pinned snapshot view (zero cross-domain visibility).
    pub fn open_snapshot(
        &self,
        target_domain: &PlacementDomain,
        auth: &AuthContext,
    ) -> Result<DomainSnapshotView, PaDbError> {
        self.check_domain(target_domain)?;
        auth.require_domain(target_domain)?;
        let caller_key = if self.encrypted_at_rest {
            let key = auth.domain_keys.get(target_domain).ok_or_else(|| {
                PaDbError::HardLocalityViolation {
                    domain: target_domain.0.clone(),
                    reason: "missing ClassEpochKey for encrypted disclosure plane".into(),
                }
            })?;
            Some(key.clone())
        } else {
            None
        };
        let encrypted = if self.encrypted_at_rest {
            let guard = self.encrypted_store.read().expect("encrypted_store lock");
            let store = guard
                .as_ref()
                .ok_or_else(|| PaDbError::DomainShredded(self.domain.0.clone()))?;
            Some(Arc::clone(store))
        } else {
            None
        };
        let snap = self
            .provider
            .snapshot()
            .map_err(|e| PaDbError::Storage(e.to_string()))?;
        let bucket_cache = if self.encrypted_at_rest {
            Arc::new(
                IndexingProfile::protected_slab()
                    .ordered_bucket_cache()
                    .expect("protected_slab configures isolated per-snapshot ordered_bucket_cache"),
            )
        } else {
            Arc::clone(&self.bucket_cache)
        };
        Ok(DomainSnapshotView {
            domain: self.domain.clone(),
            snap,
            encrypted,
            caller_key,
            block_shards: Arc::clone(&self.block_shards),
            bucket_cache,
            soft_shard_count: self.soft_shard_count,
            counters: Arc::clone(&self.counters),
        })
    }

    pub fn provider(&self) -> &ReplicaProvider {
        &self.provider
    }

    /// Simulate crash recovery on this replica, preserving strictly `SyncMode::Synced` manifests
    /// (including `delivery_roots` for in-flight 2PC).
    pub fn simulate_crash_and_reclaim(&mut self) -> Result<protoarc::ReclaimReport, PaDbError> {
        match &mut self.provider {
            ReplicaProvider::Mem(mem) => {
                let reopened = mem
                    .simulate_crash_reopen(VerifyMode::FullScan)
                    .map_err(|e| PaDbError::Storage(e.to_string()))?;
                *mem = reopened;
            }
            ReplicaProvider::Sqlite { provider, dir } => {
                let reopened = SqliteProvider::open_with(dir, VerifyMode::FullScan)
                    .map_err(|e| PaDbError::Storage(e.to_string()))?;
                *provider = reopened;
            }
            ReplicaProvider::Fjall { provider, dir } => {
                let reopened = FjallProvider::open_with(dir, VerifyMode::FullScan)
                    .map_err(|e| PaDbError::Storage(e.to_string()))?;
                *provider = reopened;
            }
        }
        self.provider
            .reclaim_unreachable(protoarc::ReclaimOptions::default())
            .map_err(|e| PaDbError::Storage(e.to_string()))
    }

    /// Reclaim unreachable blocks strictly within this hard domain (H3 / H5).
    pub fn reclaim_unreachable(&self) -> Result<protoarc::ReclaimReport, PaDbError> {
        self.provider
            .reclaim_unreachable(protoarc::ReclaimOptions::default())
            .map_err(|e| PaDbError::Storage(e.to_string()))
    }

    /// Crypto-shred this hard domain (H5): destroy its `ClassEpochKey` / `EncryptedBlockStore`,
    /// delete all manifests, and reclaim all blocks without touching any other domain.
    pub fn shred(&self) -> Result<(), PaDbError> {
        self.shredded.store(true, Ordering::SeqCst);
        *self.encrypted_store.write().expect("encrypted_store lock") = None;
        let snap = self
            .provider
            .snapshot()
            .map_err(|e| PaDbError::Storage(e.to_string()))?;
        let manifests = snap
            .list_manifests("")
            .map_err(|e| PaDbError::Storage(e.to_string()))?;
        drop(snap);
        let mut tx = self
            .provider
            .begin_write()
            .map_err(|e| PaDbError::Storage(e.to_string()))?;
        for (name, _) in manifests {
            tx.delete_manifest(&name)
                .map_err(|e| PaDbError::Storage(e.to_string()))?;
        }
        tx.commit(SyncMode::Synced)
            .map_err(|e| PaDbError::Storage(e.to_string()))?;
        let _ = self
            .provider
            .reclaim_unreachable(protoarc::ReclaimOptions::default());
        self.block_shards
            .write()
            .expect("block_shards lock")
            .clear();
        self.bucket_cache.clear();
        Ok(())
    }

    /// Inspect raw ciphertext bytes written into this replica's encrypted store (0 for unencrypted).
    pub fn encrypted_cipher_bytes_written(&self) -> u64 {
        self.encrypted_store
            .read()
            .expect("encrypted_store lock")
            .as_ref()
            .map_or(0, |t| t.cipher_bytes_written())
    }
}

/// Hard-domain-scoped [`BlockReader`] pinned to one replica's [`SnapshotView`].
pub struct DomainSnapshotView {
    domain: PlacementDomain,
    snap: ReplicaSnapshot,
    encrypted: Option<Arc<EncryptedBlockStore<MemStore>>>,
    caller_key: Option<ClassEpochKey>,
    block_shards: Arc<RwLock<HashMap<TreeHash, usize>>>,
    bucket_cache: Arc<OrderedBucketCache>,
    soft_shard_count: usize,
    counters: Arc<DomainCounters>,
}

impl DomainSnapshotView {
    pub fn domain(&self) -> &PlacementDomain {
        &self.domain
    }

    pub fn bucket_cache(&self) -> Arc<OrderedBucketCache> {
        Arc::clone(&self.bucket_cache)
    }

    pub fn is_encrypted(&self) -> bool {
        self.encrypted.is_some()
    }

    pub fn inner_snapshot(&self) -> &ReplicaSnapshot {
        &self.snap
    }

    pub fn get_manifest(&self, name: &str) -> Result<Option<PublishedManifest>, PaDbError> {
        self.snap
            .get_manifest(name)
            .map_err(|e| PaDbError::Storage(e.to_string()))
    }

    pub fn list_manifests(
        &self,
        prefix: &str,
    ) -> Result<Vec<(String, PublishedManifest)>, PaDbError> {
        self.snap
            .list_manifests(prefix)
            .map_err(|e| PaDbError::Storage(e.to_string()))
    }
}

impl BlockReader for DomainSnapshotView {
    fn get(&self, hash: &TreeHash) -> Result<Option<Bytes>, protoarc::StoreError> {
        self.counters.block_reads.fetch_add(1, Ordering::Relaxed);
        if let Ok(shards) = self.block_shards.read()
            && let Some(&shard) = shards.get(hash)
        {
            self.counters.shard_reads[shard % self.soft_shard_count]
                .fetch_add(1, Ordering::Relaxed);
        }
        if let Some(enc) = &self.encrypted {
            // For AEAD-encrypted domains, verify the block exists in the MVCC snapshot and open
            // its blinded AEAD ciphertext strictly using the CALLER'S `ClassEpochKey` so a forged
            // or wrong-epoch key fails closed with `AuthenticationFailed` (never falling back to
            // plaintext storage).
            if !self.snap.contains(hash)? {
                return Ok(None);
            }
            let caller_key = self
                .caller_key
                .as_ref()
                .ok_or_else(|| -> protoarc::StoreError {
                    Box::new(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        "missing ClassEpochKey for encrypted domain",
                    ))
                })?;
            let handle = enc.blind_handle(hash);
            let Some(cipher) = protoarc::BlockReader::get(enc.inner(), &handle)? else {
                return Ok(None);
            };
            let pt = caller_key
                .open(hash.as_bytes(), &cipher)
                .map_err(|e| -> protoarc::StoreError { Box::new(e) })?;
            return Ok(Some(Bytes::from(pt)));
        }
        self.snap.get(hash)
    }

    fn contains(&self, hash: &TreeHash) -> Result<bool, protoarc::StoreError> {
        self.snap.contains(hash)
    }
}

// ---------------------------------------------------------------------------
// Schema-Driven Plane-Boundary Decomposition & Mixed-Plane Inline Guard (H4)
// ---------------------------------------------------------------------------

/// Result of decomposing a multi-plane `GeoRecord` at every hard disclosure-plane boundary.
#[derive(Clone, Debug)]
pub struct DecomposedRecord {
    /// Canonical `ProtoNode` per hard domain (never containing plaintext from another plane).
    pub domain_nodes: BTreeMap<PlacementDomain, ProtoNode>,
    /// Epoch-salted inclusion proofs for fields marked `require_epoch_salt = true`.
    pub salted_proofs: BTreeMap<PlacementDomain, ([u8; 32], SaltedLeafProof)>,
}

/// Resolve the unique owning hard placement domain for a top-level `GeoRecord` field tag using the
/// schema-extracted [`UseClassSieve`].
pub fn field_owner_domain(
    sieve: &UseClassSieve,
    field_number: u32,
) -> Result<PlacementDomain, PaDbError> {
    let mut owners = Vec::new();
    for cls in sieve.class_names() {
        if let Ok(mask) = sieve.mask_for_class(cls)
            && mask.fields.contains_key(&field_number)
        {
            owners.push(cls);
        }
    }
    match owners.as_slice() {
        [only] => Ok(PlacementDomain::new(*only)),
        [] => Err(PaDbError::HardLocalityViolation {
            domain: "<unclassified>".into(),
            reason: format!("field {field_number} has no protoarc.sieve use_class"),
        }),
        many => Err(PaDbError::HardLocalityViolation {
            domain: many.join(","),
            reason: format!(
                "field {field_number} belongs to multiple hard planes ({many:?}); hard-locality fields must have a single owning domain"
            ),
        }),
    }
}

/// Fail-closed H4 guard: verify that a `ProtoNode` being persisted into `target_domain` contains
/// ZERO inline plaintext fields owned by any other hard disclosure plane.
pub fn validate_no_mixed_plane_inline(
    sieve: &UseClassSieve,
    target_domain: &PlacementDomain,
    node: &ProtoNode,
) -> Result<(), PaDbError> {
    for &fnum in node.fields().keys() {
        // Synthetic boundary commitment fields carry only epoch-salted digests, never plaintext.
        if fnum == geo_fields::BOUNDARY_EU_COMMITMENT
            || fnum == geo_fields::BOUNDARY_ENCLAVE_COMMITMENT
        {
            continue;
        }
        let owner = field_owner_domain(sieve, fnum)?;
        if &owner != target_domain {
            return Err(PaDbError::MixedPlaneInlineBlock {
                domain: target_domain.0.clone(),
                field_number: fnum,
                owner_domain: owner.0,
            });
        }
    }
    Ok(())
}

/// Decompose a full logical `GeoRecord` `ProtoNode` into strictly isolated per-domain subtrees
/// according to `sieve`, anchoring any `require_epoch_salt = true` cross-domain boundaries in the
/// `"public"` node via `EpochSaltKey` / `SaltedRecordTree` (never inlining restricted plaintext).
pub fn decompose_record_by_sieve(
    sieve: &UseClassSieve,
    record_key: &[u8],
    full_record: &ProtoNode,
    auth: &AuthContext,
) -> Result<DecomposedRecord, PaDbError> {
    let mut public_fields = BTreeMap::new();
    let mut domain_nodes = BTreeMap::new();
    let mut salted_proofs = BTreeMap::new();

    for (&fnum, fval) in full_record.fields() {
        let owner = field_owner_domain(sieve, fnum)?;
        auth.require_domain(&owner)?;
        if owner.as_str() == PLANE_PUBLIC {
            public_fields.insert(fnum, fval.clone());
        } else {
            // Restricted hard-locality plane: store its own subtree strictly in `owner`'s store.
            let sub_node = match fval {
                FieldValue::Message(NodeRef::Hot(child)) => (**child).clone(),
                other => {
                    let mut m = BTreeMap::new();
                    m.insert(fnum, other.clone());
                    ProtoNode::new(RedactionMode::None, m, Vec::new())
                }
            };
            let sub_hash = sub_node
                .hash_for(&Sha256Alg::new())
                .map_err(|e| PaDbError::Arc(e.to_string()))?;

            // Cross-domain boundary commitment placed in `"public"` (never plaintext!).
            let boundary_tag = match fnum {
                geo_fields::EU_IDENTITY => geo_fields::BOUNDARY_EU_COMMITMENT,
                geo_fields::ENCLAVE_NOTES => geo_fields::BOUNDARY_ENCLAVE_COMMITMENT,
                other => 100 + other,
            };
            if sieve.requires_epoch_salt(&[fnum]) {
                let salt_key = auth.epoch_salt_keys.get(&owner).ok_or_else(|| {
                    PaDbError::HardLocalityViolation {
                        domain: owner.0.clone(),
                        reason: format!(
                            "field {fnum} requires epoch salting but AuthContext has no EpochSaltKey for `{owner}`"
                        ),
                    }
                })?;
                let tree = SaltedRecordTree::build(
                    salt_key,
                    record_key,
                    &[(vec![fnum], sub_hash.as_bytes().to_vec())],
                );
                let salted_root = tree.root();
                let proof = tree.prove_leaf(0);
                debug_assert!(verify_salted_leaf_proof(salted_root, &proof));
                public_fields.insert(
                    boundary_tag,
                    FieldValue::Bytes(Bytes::copy_from_slice(&salted_root)),
                );
                salted_proofs.insert(owner.clone(), (salted_root, proof));
            } else {
                public_fields.insert(
                    boundary_tag,
                    FieldValue::Bytes(Bytes::copy_from_slice(sub_hash.as_bytes())),
                );
            }

            domain_nodes.insert(owner, sub_node);
        }
    }

    if !public_fields.is_empty() {
        let pub_dom = PlacementDomain::new(PLANE_PUBLIC);
        let pub_node = ProtoNode::new(RedactionMode::None, public_fields, Vec::new());
        validate_no_mixed_plane_inline(sieve, &pub_dom, &pub_node)?;
        domain_nodes.insert(pub_dom, pub_node);
    }

    Ok(DecomposedRecord {
        domain_nodes,
        salted_proofs,
    })
}
