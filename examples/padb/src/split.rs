// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Replicated 2D Morton Z-order splits inside a single hard [`PlacementDomain`].
//!
//! Each split is the atomic unit of consensus, MVCC `PAM1` cut anchoring, 2PC prepared-block
//! holding (`PublishedManifest::delivery_roots`), bounded-stale follower routing, and dynamic
//! tablet splitting/merging.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use protoarc::prelude::*;
use protoarc::{
    ClassEpochKey, ColdOrderedMutationStats, ColdOrderedPatch, ColdOrderedView, DerivationId,
    LocalityHint, OrderedDelta, OrderedIndexCatalog, OrderedIndexSpec, OrderedMapView,
    ReclaimReport, StagedOrderedIndexCommit, extract_protoarc_children, hydrate_region_with,
};

use crate::clock::Timestamp;
use crate::locality::{
    AuthContext, DomainCounters, DomainPolicy, DomainReplicaStore, DomainSnapshotView, PaDbError,
    PlacementDomain, morton_locality_hint,
};

/// Unique identifier for a split within a cluster.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SplitId(pub u64);

/// Half-open byte-key range `[start_key, end_key)` owned by a split (empty `end_key` = unbounded).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SplitKeyRange {
    /// Inclusive lower bound (empty = minimum key).
    pub start_key: Vec<u8>,
    /// Exclusive upper bound (`None` = +infinity).
    pub end_key: Option<Vec<u8>>,
}

impl SplitKeyRange {
    pub fn full() -> Self {
        Self {
            start_key: Vec::new(),
            end_key: None,
        }
    }

    pub fn contains_key(&self, key: &[u8]) -> bool {
        if key < self.start_key.as_slice() {
            return false;
        }
        match &self.end_key {
            None => true,
            Some(end) => key < end.as_slice(),
        }
    }

    /// Returns true if this split's key range overlaps `[query_start, query_end)`.
    pub fn overlaps_range(&self, query_start: &[u8], query_end: Option<&[u8]>) -> bool {
        if let Some(end) = &self.end_key
            && query_start >= end.as_slice()
        {
            return false;
        }
        if let Some(q_end) = query_end
            && q_end <= self.start_key.as_slice()
        {
            return false;
        }
        true
    }
}

/// Encode a `TreeHash` as canonical 33-byte value (`alg_id || digest[32]`) stored inside the
/// split's 2D Morton `OrderedProtoMap`.
pub fn encode_entity_ptr(hash: TreeHash) -> Bytes {
    let mut buf = [0u8; 33];
    buf[0] = hash.algorithm_id().as_u8();
    buf[1..33].copy_from_slice(hash.as_bytes());
    Bytes::copy_from_slice(&buf)
}

/// Decode a 33-byte entity pointer back into a [`TreeHash`].
pub fn decode_entity_ptr(bytes: &[u8]) -> Result<TreeHash, PaDbError> {
    if bytes.len() != 33 {
        return Err(PaDbError::Proof(format!(
            "invalid 33-byte entity pointer (len {})",
            bytes.len()
        )));
    }
    let alg = AlgorithmId::from_u8(bytes[0]).map_err(|e| PaDbError::Proof(e.to_string()))?;
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&bytes[1..33]);
    Ok(TreeHash::with_algorithm_id(alg, arr))
}

/// Historical committed Cut metadata anchored in a split's `PublishedManifest`.
///
/// Stores strictly 32-byte canonical roots (no hot in-memory `OrderedProtoMap` mirror!).
#[derive(Clone, Debug)]
pub struct SplitCutRecord {
    pub commit_ts: Timestamp,
    pub generation: u64,
    pub manifest_name: String,
    pub sha256_root: TreeHash,
    pub blake3_root: Option<TreeHash>,
    /// Additional dynamically demanded algorithm roots (e.g., Keccak-256 via `FunctorDemand`).
    pub extra_roots: BTreeMap<AlgorithmId, TreeHash>,
    /// Cold-spine `PA3B` mutation I/O stats for the primary SHA-256 index on this commit.
    pub cold_mutation_stats: ColdOrderedMutationStats,
}

impl SplitCutRecord {
    /// Look up the persisted canonical `PA3B` root for `alg_id`, if materialized for this cut.
    pub fn root_for(&self, alg_id: AlgorithmId) -> Option<TreeHash> {
        match alg_id {
            AlgorithmId::SHA256 => Some(self.sha256_root),
            AlgorithmId::BLAKE3 => self
                .blake3_root
                .or_else(|| self.extra_roots.get(&AlgorithmId::BLAKE3).copied()),
            other => self.extra_roots.get(&other).copied(),
        }
    }
}

/// In-flight 2PC prepared state held durably in `PublishedManifest::delivery_roots`.
#[derive(Clone, Debug)]
pub struct PreparedTxState {
    pub tx_id: u64,
    pub prepare_ts: Timestamp,
    pub manifest_name: String,
    pub pending_puts: BTreeMap<Vec<u8>, ProtoNode>,
    pub pending_deletes: Vec<Vec<u8>>,
    pub staged_entity_roots: Vec<TreeHash>,
}

/// One replica of a split inside a hard [`PlacementDomain`].
pub struct SplitReplica {
    pub replica_id: usize,
    pub is_leader: bool,
    pub store: DomainReplicaStore,
    pub safe_ts: Timestamp,
}

/// Replicated split group owning a contiguous 2D Morton key range inside ONE hard domain.
///
/// Maintains its ordered 2D Morton indexes strictly through ProtoArc 0.9.2's `FunctorDemand`-backed
/// [`OrderedIndexCatalog::plan_delta_with_leaf_children`], pre-encoded [`ColdOrderedPatch`]
/// replication, and [`ColdOrderedView::with_cache`] (`OrderedBucketCache`) — never holding a full
/// hot `OrderedProtoMap` in RAM.
pub struct SplitGroup {
    pub id: SplitId,
    pub domain: PlacementDomain,
    pub range: SplitKeyRange,
    pub active_high_byte: usize,
    pub replicas: Vec<SplitReplica>,
    pub cuts: Vec<SplitCutRecord>,
    /// `FunctorDemand`-driven index catalog (SHA-256 + optional BLAKE3 + any dynamically demanded algs).
    pub index_catalog: OrderedIndexCatalog,
    pub sha256_index_id: DerivationId,
    pub blake3_index_id: Option<DerivationId>,
    pub extra_index_ids: BTreeMap<AlgorithmId, DerivationId>,
    /// Live entry count maintained incrementally from `ColdOrderedPatch` (O(1) RAM, no full map mirror).
    pub live_count: usize,
    pub next_generation: u64,
    pub last_commit_ts: Timestamp,
    pub prepared: BTreeMap<u64, PreparedTxState>,
    /// Timestamp when this split became active (`Timestamp::ZERO` for the initial root split).
    pub created_at: Timestamp,
    /// Active timestamp cutoff if this split was later dynamically split/merged.
    pub retired_at: Option<Timestamp>,
}

impl SplitGroup {
    pub fn new(
        id: SplitId,
        policy: &DomainPolicy,
        range: SplitKeyRange,
        active_high_byte: usize,
        domain_key: Option<(ClassEpochKey, [u8; 32])>,
        counters: Arc<DomainCounters>,
    ) -> Result<Self, PaDbError> {
        let zones = if policy.allowed_zones.is_empty() {
            vec!["default".to_string()]
        } else {
            policy.allowed_zones.clone()
        };
        let mut replicas = Vec::with_capacity(zones.len());
        for (idx, zone) in zones.iter().enumerate() {
            let store = DomainReplicaStore::new(
                policy,
                zone.clone(),
                domain_key.clone(),
                Arc::clone(&counters),
            )?;
            replicas.push(SplitReplica {
                replica_id: idx,
                is_leader: idx == 0,
                store,
                safe_ts: Timestamp::ZERO,
            });
        }
        let mut index_catalog = OrderedIndexCatalog::new();
        let (sha256_index_id, _) = index_catalog.register(OrderedIndexSpec::new(
            format!("{}/split/{}/morton_2d/sha256", policy.domain.as_str(), id.0),
            RegionMask::all(),
            AlgorithmId::SHA256,
        ));
        let blake3_index_id = policy.eager_blake3_index.then(|| {
            index_catalog
                .register(OrderedIndexSpec::new(
                    format!("{}/split/{}/morton_2d/blake3", policy.domain.as_str(), id.0),
                    RegionMask::all(),
                    AlgorithmId::BLAKE3,
                ))
                .0
        });
        Ok(Self {
            id,
            domain: policy.domain.clone(),
            range,
            active_high_byte,
            replicas,
            cuts: Vec::new(),
            index_catalog,
            sha256_index_id,
            blake3_index_id,
            extra_index_ids: BTreeMap::new(),
            live_count: 0,
            next_generation: 1,
            last_commit_ts: Timestamp::ZERO,
            prepared: BTreeMap::new(),
            created_at: Timestamp::ZERO,
            retired_at: None,
        })
    }

    /// Canonical index name of the primary SHA-256 2D Morton index mirrored into native providers.
    pub fn sha256_index_name(&self) -> String {
        self.index_catalog
            .spec(self.sha256_index_id)
            .map(|s| s.index_name.clone())
            .unwrap_or_default()
    }

    /// Dynamically register `FunctorDemand` for an additional hash algorithm (e.g., `Keccak256Alg`)
    /// on this split, backfilling its cold `PA3B` root from the current persisted index if present.
    pub fn register_extra_alg_demand(
        &mut self,
        alg: &dyn HasherAlg,
        auth: &AuthContext,
    ) -> Result<DerivationId, PaDbError> {
        let alg_id = alg.algorithm_id();
        if alg_id == AlgorithmId::SHA256 {
            return Ok(self.sha256_index_id);
        }
        if alg_id == AlgorithmId::BLAKE3
            && let Some(b3_id) = self.blake3_index_id
        {
            return Ok(b3_id);
        }
        if let Some(&existing) = self.extra_index_ids.get(&alg_id) {
            return Ok(existing);
        }
        let spec = OrderedIndexSpec::new(
            format!(
                "{}/split/{}/morton_2d/alg_{}",
                self.domain.as_str(),
                self.id.0,
                alg_id.as_u8()
            ),
            RegionMask::all(),
            alg_id,
        );
        let (deriv_id, _) = self.index_catalog.register(spec);
        self.extra_index_ids.insert(alg_id, deriv_id);

        // If the split already has committed entries, backfill the newly demanded algorithm's
        // cold PA3B blocks by planning ONCE on replica 0 and replicating the patch across replicas.
        if let Some(last_cut) = self.cuts.last().cloned() {
            let leader_snap = self.open_replica_snapshot(0, auth)?;
            let sha = Sha256Alg::new();
            let view = ColdOrderedView::with_cache(
                last_cut.sha256_root,
                &sha,
                &leader_snap,
                DecodeOptions::untrusted(),
                leader_snap.bucket_cache(),
            );
            let entries = view
                .range(std::ops::Bound::Unbounded, std::ops::Bound::Unbounded)
                .map_err(|e| PaDbError::Arc(e.to_string()))?;
            let mut delta = OrderedDelta::new();
            for (k, v) in entries {
                delta.insert(k, v);
            }
            let domain = self.domain.clone();
            let leader_prov_snap = self.replicas[0]
                .store
                .provider()
                .snapshot()
                .map_err(|e| PaDbError::Storage(e.to_string()))?;
            let planned = self
                .index_catalog
                .plan_delta_with_leaf_children(
                    deriv_id,
                    &RegionMask::all(),
                    &delta,
                    alg,
                    &leader_prov_snap,
                    &DecodeOptions::untrusted(),
                    |_, _| {},
                )
                .map_err(|e| PaDbError::Arc(e.to_string()))?;
            drop(leader_prov_snap);
            if let Some((patch, sc)) = planned {
                let index_name = self
                    .index_catalog
                    .spec(deriv_id)
                    .map(|s| s.index_name.clone())
                    .unwrap_or_default();
                for replica in &mut self.replicas {
                    replica.store.check_domain(&domain)?;
                    let mut tx = replica
                        .store
                        .provider()
                        .begin_write()
                        .map_err(|e| PaDbError::Storage(e.to_string()))?;
                    {
                        let mut mirror_tx = EncryptedMirrorWriteTx {
                            inner: &mut tx,
                            store: &replica.store,
                            domain: &domain,
                        };
                        patch
                            .stage_with_delta_into_tx(&index_name, &delta, &mut mirror_tx)
                            .map_err(|e| PaDbError::Arc(e.to_string()))?;
                    }
                    tx.commit(SyncMode::Synced)
                        .map_err(|e| PaDbError::Storage(e.to_string()))?;
                }
                self.index_catalog.apply_committed(sc);
                if let Some(last) = self.cuts.last_mut() {
                    last.extra_roots.insert(alg_id, sc.new_root);
                }
            }
        }
        Ok(deriv_id)
    }

    /// Release dynamic `FunctorDemand` for an extra hash algorithm (`1 -> 0`).
    pub fn release_extra_alg_demand(&mut self, alg_id: AlgorithmId) -> bool {
        if let Some(deriv_id) = self.extra_index_ids.remove(&alg_id) {
            self.index_catalog.release(deriv_id);
            return true;
        }
        false
    }

    pub fn entry_count(&self) -> usize {
        self.live_count
    }

    pub fn counters(&self) -> &Arc<DomainCounters> {
        self.replicas[0].store.counters()
    }

    /// Minimum timestamp guaranteed not to see future commits or undecided 2PC prepares.
    pub fn replica_safe_ts(&self, replica_idx: usize) -> Timestamp {
        let base = self.replicas[replica_idx].safe_ts;
        match self.prepared.values().map(|p| p.prepare_ts).min() {
            Some(min_prep) => Timestamp(base.0.min(min_prep.0.saturating_sub(1))),
            None => base,
        }
    }

    /// Select the best replica for a read at `read_ts` respecting hard-domain isolation and soft
    /// zone proximity (S4 bounded-stale local follower reads).
    pub fn select_replica_for_read(
        &self,
        read_ts: Timestamp,
        caller_zone: Option<&str>,
        allow_follower: bool,
    ) -> (usize, bool) {
        if allow_follower && let Some(zone) = caller_zone {
            for (idx, r) in self.replicas.iter().enumerate() {
                if !r.is_leader && r.store.zone() == zone && self.replica_safe_ts(idx) >= read_ts {
                    self.counters()
                        .follower_reads
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    return (idx, true);
                }
            }
        }
        let leader_idx = self.replicas.iter().position(|r| r.is_leader).unwrap_or(0);
        self.counters()
            .leader_reads
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        (leader_idx, false)
    }

    /// Look up the highest committed Cut with `commit_ts <= read_ts`.
    pub fn cut_at(&self, read_ts: Timestamp) -> Option<&SplitCutRecord> {
        self.cuts.iter().rev().find(|c| c.commit_ts <= read_ts)
    }

    /// Open a pinned hard-domain snapshot view on the selected replica.
    pub fn open_replica_snapshot(
        &self,
        replica_idx: usize,
        auth: &AuthContext,
    ) -> Result<DomainSnapshotView, PaDbError> {
        self.replicas[replica_idx]
            .store
            .open_snapshot(&self.domain, auth)
    }

    /// Persist a set of entity node puts/deletes atomically into every replica of this split in
    /// one `WriteTransaction`, planning the `O(|delta| * log_16 N)` modified `PA3B` spine ONCE on
    /// replica 0 via `OrderedIndexCatalog::plan_delta_with_leaf_children` (attaching GC-traceable
    /// entity edges so `PublishedManifest::pinned_roots` stays O(1)), replicating the pre-encoded
    /// `ColdOrderedPatch` across all replicas, and publishing a `PAM1` cut manifest at `commit_ts`.
    pub fn commit_mutations(
        &mut self,
        commit_ts: Timestamp,
        puts: &BTreeMap<Vec<u8>, ProtoNode>,
        deletes: &[Vec<u8>],
        sync: SyncMode,
    ) -> Result<SplitCutRecord, PaDbError> {
        self.commit_mutations_internal(commit_ts, puts, deletes, sync, None)
    }

    fn commit_mutations_internal(
        &mut self,
        commit_ts: Timestamp,
        puts: &BTreeMap<Vec<u8>, ProtoNode>,
        deletes: &[Vec<u8>],
        sync: SyncMode,
        delete_manifest_in_tx: Option<&str>,
    ) -> Result<SplitCutRecord, PaDbError> {
        let mut delta = OrderedDelta::new();
        let mut write_mask = if deletes.is_empty() {
            RegionMask::empty()
        } else {
            RegionMask::all()
        };

        // Collect all dirty entity blocks (recursively for nested messages) plus soft hints and
        // nested GC child edges.
        let mut staged_entity_blocks: Vec<(TreeHash, Bytes, LocalityHint, Vec<TreeHash>)> =
            Vec::new();
        let sha = Sha256Alg::new();
        let b3 = Blake3Alg::new();
        let kec = Keccak256Alg::new();

        for (key, node) in puts {
            if !self.range.contains_key(key) {
                return Err(PaDbError::HardLocalityViolation {
                    domain: self.domain.0.clone(),
                    reason: format!("key does not belong to split {}", self.id.0),
                });
            }
            for &fnum in node.fields().keys() {
                write_mask = write_mask.union(&RegionMask::from_path(&FieldPath::fields(&[fnum])));
            }
            if write_mask.is_empty() {
                write_mask = RegionMask::all();
            }
            let hint = morton_locality_hint(1, 0, key, self.active_high_byte);
            let root = dehydrate_entity_blocks(node, &sha, hint, &mut staged_entity_blocks)?;
            delta.insert(key.clone(), encode_entity_ptr(root));
        }
        for key in deletes {
            delta.remove(key.clone());
        }

        let generation = self.next_generation;
        self.next_generation += 1;
        let manifest_name = format!("split/{}/cut/{:020}", self.id.0, commit_ts.0);
        let head_name = format!("split/{}/head", self.id.0);
        let payload = Bytes::from(commit_ts.0.to_be_bytes().to_vec());
        let opts = DecodeOptions::untrusted();
        let domain = self.domain.clone();

        // Plan cold-spine `PA3B` patches ONCE against replica 0's snapshot, attaching entity
        // `TreeHash` leaf child edges on the primary SHA-256 index so `reclaim_unreachable` traces
        // every live entity directly from `sha256_root` with O(1) `PublishedManifest::pinned_roots`.
        self.replicas[0].store.check_domain(&domain)?;
        let leader_snap = self.replicas[0]
            .store
            .provider()
            .snapshot()
            .map_err(|e| PaDbError::Storage(e.to_string()))?;
        let sha_planned: Option<(ColdOrderedPatch, StagedOrderedIndexCommit)> = self
            .index_catalog
            .plan_delta_with_leaf_children(
                self.sha256_index_id,
                &write_mask,
                &delta,
                &sha,
                &leader_snap,
                &opts,
                |val, out| {
                    if let Ok(entity_root) = decode_entity_ptr(val) {
                        out.push(entity_root);
                    }
                },
            )
            .map_err(|e| PaDbError::Arc(e.to_string()))?;
        let b3_planned: Option<(ColdOrderedPatch, StagedOrderedIndexCommit)> =
            if let Some(b3_id) = self.blake3_index_id {
                self.index_catalog
                    .plan_delta_with_leaf_children(
                        b3_id,
                        &write_mask,
                        &delta,
                        &b3,
                        &leader_snap,
                        &opts,
                        |_, _| {},
                    )
                    .map_err(|e| PaDbError::Arc(e.to_string()))?
            } else {
                None
            };
        let mut extra_planned: Vec<(
            AlgorithmId,
            String,
            ColdOrderedPatch,
            StagedOrderedIndexCommit,
        )> = Vec::new();
        for (&alg_id, &deriv_id) in &self.extra_index_ids {
            let dyn_alg: Option<&dyn HasherAlg> = match alg_id {
                AlgorithmId::BLAKE3 => Some(&b3),
                AlgorithmId::KECCAK256 => Some(&kec),
                _ => None,
            };
            if let Some(a) = dyn_alg
                && let Some((patch, sc)) = self
                    .index_catalog
                    .plan_delta_with_leaf_children(
                        deriv_id,
                        &write_mask,
                        &delta,
                        a,
                        &leader_snap,
                        &opts,
                        |_, _| {},
                    )
                    .map_err(|e| PaDbError::Arc(e.to_string()))?
            {
                let idx_name = self
                    .index_catalog
                    .spec(deriv_id)
                    .map(|s| s.index_name.clone())
                    .unwrap_or_default();
                extra_planned.push((alg_id, idx_name, patch, sc));
            }
        }
        drop(leader_snap);

        let sha_index_name = self.sha256_index_name();
        let b3_index_name = self
            .blake3_index_id
            .and_then(|id| self.index_catalog.spec(id))
            .map(|s| s.index_name.clone())
            .unwrap_or_default();

        let sha256_root = sha_planned
            .as_ref()
            .map(|(_, c)| c.new_root)
            .or_else(|| self.index_catalog.root(self.sha256_index_id))
            .ok_or_else(|| PaDbError::Arc("missing SHA-256 index root".into()))?;
        let blake3_root = self.blake3_index_id.and_then(|b3_id| {
            b3_planned
                .as_ref()
                .map(|(_, c)| c.new_root)
                .or_else(|| self.index_catalog.root(b3_id))
        });

        // O(1) `pinned_roots`! Every live entity block is transitively reachable via `sha256_root`
        // leaf child edges persisted by `plan_delta_with_leaf_children`.
        let mut pinned_roots = Vec::with_capacity(2 + self.extra_index_ids.len());
        pinned_roots.push(sha256_root);
        if let Some(b3_r) = blake3_root {
            pinned_roots.push(b3_r);
        }
        for (_, _, _, ec) in &extra_planned {
            pinned_roots.push(ec.new_root);
        }
        for (&alg_id, &deriv_id) in &self.extra_index_ids {
            if !extra_planned.iter().any(|(a, _, _, _)| *a == alg_id)
                && let Some(r) = self.index_catalog.root(deriv_id)
            {
                pinned_roots.push(r);
            }
        }

        let manifest =
            PublishedManifest::new(generation, "padb-split-cut/1", pinned_roots, payload);

        // Replicate the pre-planned entity blocks + `ColdOrderedPatch`es across all replicas.
        for replica in &mut self.replicas {
            replica.store.check_domain(&domain)?;
            let mut tx = replica
                .store
                .provider()
                .begin_write()
                .map_err(|e| PaDbError::Storage(e.to_string()))?;

            // Stage entity blocks with 2D Morton soft locality hints and nested GC edges.
            for (h, bytes, hint, children) in &staged_entity_blocks {
                let blk = if children.is_empty() {
                    BorrowedBlock::new(*h, bytes).with_hint(*hint)
                } else {
                    BorrowedBlock::new(*h, bytes)
                        .with_hint(*hint)
                        .with_children(children)
                };
                tx.put_block(blk)
                    .map_err(|e| PaDbError::Storage(e.to_string()))?;
                replica
                    .store
                    .record_written_block(&domain, *h, bytes, *hint)?;
            }

            {
                let mut mirror_tx = EncryptedMirrorWriteTx {
                    inner: &mut tx,
                    store: &replica.store,
                    domain: &domain,
                };
                if let Some((patch, _)) = &sha_planned {
                    patch
                        .stage_with_delta_into_tx(&sha_index_name, &delta, &mut mirror_tx)
                        .map_err(|e| PaDbError::Arc(e.to_string()))?;
                }
                if let Some((patch, _)) = &b3_planned {
                    patch
                        .stage_with_delta_into_tx(&b3_index_name, &delta, &mut mirror_tx)
                        .map_err(|e| PaDbError::Arc(e.to_string()))?;
                }
                for (_, idx_name, patch, _) in &extra_planned {
                    patch
                        .stage_with_delta_into_tx(idx_name, &delta, &mut mirror_tx)
                        .map_err(|e| PaDbError::Arc(e.to_string()))?;
                }
            }

            tx.publish_manifest(&manifest_name, &manifest)
                .map_err(|e| PaDbError::Storage(e.to_string()))?;
            tx.publish_manifest(&head_name, &manifest)
                .map_err(|e| PaDbError::Storage(e.to_string()))?;
            if let Some(del_name) = delete_manifest_in_tx {
                tx.delete_manifest(del_name)
                    .map_err(|e| PaDbError::Storage(e.to_string()))?;
            }
            tx.commit(sync)
                .map_err(|e| PaDbError::Storage(e.to_string()))?;
            replica.safe_ts = Timestamp(replica.safe_ts.0.max(commit_ts.0));
        }

        // Advance `OrderedIndexCatalog` durable roots strictly AFTER all replicas committed!
        let cold_mutation_stats = sha_planned
            .as_ref()
            .map(|(_, c)| c.stats)
            .unwrap_or_default();
        if let Some((patch, sc)) = sha_planned {
            self.live_count = self
                .live_count
                .saturating_add(patch.entries_added)
                .saturating_sub(patch.entries_removed);
            self.index_catalog.apply_committed(sc);
        }
        if let Some((_, bc)) = b3_planned {
            self.index_catalog.apply_committed(bc);
        }
        let mut extra_roots = BTreeMap::new();
        for (alg_id, _, _, ec) in extra_planned {
            self.index_catalog.apply_committed(ec);
            extra_roots.insert(alg_id, ec.new_root);
        }
        for (&alg_id, &deriv_id) in &self.extra_index_ids {
            if let Some(r) = self.index_catalog.root(deriv_id) {
                extra_roots.entry(alg_id).or_insert(r);
            }
        }

        let sha256_root = self
            .index_catalog
            .root(self.sha256_index_id)
            .ok_or_else(|| PaDbError::Arc("missing committed SHA-256 index root".into()))?;
        let blake3_root = self
            .blake3_index_id
            .and_then(|id| self.index_catalog.root(id));

        let cut = SplitCutRecord {
            commit_ts,
            generation,
            manifest_name,
            sha256_root,
            blake3_root,
            extra_roots,
            cold_mutation_stats,
        };
        self.last_commit_ts = Timestamp(self.last_commit_ts.0.max(commit_ts.0));
        self.cuts.push(cut.clone());
        Ok(cut)
    }

    /// 2PC Phase 1 (Prepare): dehydrate staged entity blocks into every replica's storage and
    /// anchor them durably in `PublishedManifest::delivery_roots` so crash + `reclaim_unreachable`
    /// can never garbage-collect prepared blocks before 2PC resolves.
    pub fn prepare_2pc(
        &mut self,
        tx_id: u64,
        prepare_ts: Timestamp,
        puts: BTreeMap<Vec<u8>, ProtoNode>,
        deletes: Vec<Vec<u8>>,
    ) -> Result<(), PaDbError> {
        let sha = Sha256Alg::new();
        let mut staged_blocks: Vec<(TreeHash, Bytes, LocalityHint, Vec<TreeHash>)> = Vec::new();
        let mut staged_entity_roots = Vec::new();

        for (key, node) in &puts {
            if !self.range.contains_key(key) {
                return Err(PaDbError::HardLocalityViolation {
                    domain: self.domain.0.clone(),
                    reason: format!("key does not belong to split {}", self.id.0),
                });
            }
            let hint = morton_locality_hint(1, 0, key, self.active_high_byte);
            let root = dehydrate_entity_blocks(node, &sha, hint, &mut staged_blocks)?;
            staged_entity_roots.push(root);
        }

        let generation = self.next_generation;
        self.next_generation += 1;
        let manifest_name = format!("split/{}/tx/{}", self.id.0, tx_id);
        let mut manifest = PublishedManifest::new(
            generation,
            "padb-2pc-prepare/1",
            Vec::new(),
            Bytes::from(prepare_ts.0.to_be_bytes().to_vec()),
        );
        // Crucial crash-GC hold: prepared blocks live in `delivery_roots`!
        manifest.delivery_roots = staged_entity_roots.clone();

        let domain = self.domain.clone();
        for replica in &mut self.replicas {
            replica.store.check_domain(&domain)?;
            let mut tx = replica
                .store
                .provider()
                .begin_write()
                .map_err(|e| PaDbError::Storage(e.to_string()))?;
            for (h, bytes, hint, children) in &staged_blocks {
                let blk = if children.is_empty() {
                    BorrowedBlock::new(*h, bytes).with_hint(*hint)
                } else {
                    BorrowedBlock::new(*h, bytes)
                        .with_hint(*hint)
                        .with_children(children)
                };
                tx.put_block(blk)
                    .map_err(|e| PaDbError::Storage(e.to_string()))?;
                replica
                    .store
                    .record_written_block(&domain, *h, bytes, *hint)?;
            }
            tx.publish_manifest(&manifest_name, &manifest)
                .map_err(|e| PaDbError::Storage(e.to_string()))?;
            tx.commit(SyncMode::Synced)
                .map_err(|e| PaDbError::Storage(e.to_string()))?;
        }

        self.prepared.insert(
            tx_id,
            PreparedTxState {
                tx_id,
                prepare_ts,
                manifest_name,
                pending_puts: puts,
                pending_deletes: deletes,
                staged_entity_roots,
            },
        );
        Ok(())
    }

    /// 2PC Phase 2 (Commit): promote prepared mutations into a committed Cut at `commit_ts` and
    /// remove the temporary `tx/{tx_id}` prepare manifest atomically in the same transaction.
    pub fn commit_2pc(
        &mut self,
        tx_id: u64,
        commit_ts: Timestamp,
        sync: SyncMode,
    ) -> Result<SplitCutRecord, PaDbError> {
        let prep = self
            .prepared
            .remove(&tx_id)
            .ok_or(PaDbError::TransactionConflict {
                split_id: self.id.0,
                reason: format!("unknown prepared tx {tx_id}"),
            })?;
        self.commit_mutations_internal(
            commit_ts,
            &prep.pending_puts,
            &prep.pending_deletes,
            sync,
            Some(&prep.manifest_name),
        )
    }

    /// 2PC Phase 2 (Abort): remove the `tx/{tx_id}` prepare manifest so subsequent
    /// `reclaim_unreachable` frees all staged blocks.
    pub fn abort_2pc(&mut self, tx_id: u64) -> Result<(), PaDbError> {
        let Some(prep) = self.prepared.remove(&tx_id) else {
            return Ok(());
        };
        for replica in &mut self.replicas {
            let mut tx = replica
                .store
                .provider()
                .begin_write()
                .map_err(|e| PaDbError::Storage(e.to_string()))?;
            tx.delete_manifest(&prep.manifest_name)
                .map_err(|e| PaDbError::Storage(e.to_string()))?;
            tx.commit(SyncMode::Synced)
                .map_err(|e| PaDbError::Storage(e.to_string()))?;
        }
        Ok(())
    }

    /// Simulate crash + `FullScan` reopen + closed-index `reclaim_unreachable` on every replica.
    pub fn simulate_crash_and_reclaim(&mut self) -> Result<Vec<ReclaimReport>, PaDbError> {
        let mut reports = Vec::with_capacity(self.replicas.len());
        for replica in &mut self.replicas {
            reports.push(replica.store.simulate_crash_and_reclaim()?);
        }
        Ok(reports)
    }

    /// Compute a clean 2D Morton Z-order nibble-aligned split boundary key from the split's live
    /// entries in the persisted `PA3B` index, returning `None` if fewer than 2 keys are present.
    pub fn choose_morton_split_boundary(
        &self,
        auth: &AuthContext,
    ) -> Result<Option<Vec<u8>>, PaDbError> {
        let Some(last_cut) = self.cuts.last() else {
            return Ok(None);
        };
        let snap = self.open_replica_snapshot(0, auth)?;
        let sha = Sha256Alg::new();
        let view = ColdOrderedView::with_cache(
            last_cut.sha256_root,
            &sha,
            &snap,
            DecodeOptions::untrusted(),
            snap.bucket_cache(),
        );
        let all = view
            .range(std::ops::Bound::Unbounded, std::ops::Bound::Unbounded)
            .map_err(|e| PaDbError::Arc(e.to_string()))?;
        if all.len() < 2 {
            return Ok(None);
        }
        let mid_idx = all.len() / 2;
        let left_nib = bytes_to_nibbles(&all[mid_idx - 1].0);
        let right_nib = bytes_to_nibbles(&all[mid_idx].0);

        // Find the first nibble where the median pair diverges to align cleanly with the 16-way
        // `PA3B` quadtree!
        let mut diff = 0usize;
        while diff < left_nib.len() && diff < right_nib.len() && left_nib[diff] == right_nib[diff] {
            diff += 1;
        }
        let mut boundary_nibs = right_nib[..=diff.min(right_nib.len() - 1)].to_vec();
        // Ensure exact byte boundary (even nibble count) so all keys `< split_key` vs `>= split_key`
        // separate cleanly along the chosen nibble prefix!
        if boundary_nibs.len() % 2 == 1 {
            boundary_nibs.push(0);
        }
        let split_key = nibbles_to_bytes_padded(&boundary_nibs);
        if split_key <= all[0].0 || split_key > all[all.len() - 1].0 {
            return Ok(Some(all[mid_idx].0.clone()));
        }
        Ok(Some(split_key))
    }

    /// Reconstruct all live `(key, ProtoNode)` pairs from the leader replica's storage for
    /// dynamic split/merge closure export (strictly within the same hard domain!).
    pub fn export_live_entities(
        &self,
        auth: &AuthContext,
    ) -> Result<BTreeMap<Vec<u8>, ProtoNode>, PaDbError> {
        let Some(last_cut) = self.cuts.last() else {
            return Ok(BTreeMap::new());
        };
        let snap = self.open_replica_snapshot(0, auth)?;
        let ro = protoarc::ReaderAsBlockStore(&snap);
        let sha = Sha256Alg::new();
        let view = ColdOrderedView::with_cache(
            last_cut.sha256_root,
            &sha,
            &snap,
            DecodeOptions::untrusted(),
            snap.bucket_cache(),
        );
        let entries = view
            .range(std::ops::Bound::Unbounded, std::ops::Bound::Unbounded)
            .map_err(|e| PaDbError::Arc(e.to_string()))?;
        let mut out = BTreeMap::new();
        for (key, ptr_bytes) in entries {
            let entity_root = decode_entity_ptr(&ptr_bytes)?;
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
            out.insert(key, (**hydrated.root()).clone());
        }
        Ok(out)
    }

    /// Kill the current leader and elect the next healthy replica within this hard domain.
    pub fn failover_leader(&mut self) -> Result<usize, PaDbError> {
        if self.replicas.len() < 2 {
            return Err(PaDbError::TransactionConflict {
                split_id: self.id.0,
                reason: "cannot failover single-replica split".into(),
            });
        }
        let old_leader = self.replicas.iter().position(|r| r.is_leader).unwrap_or(0);
        self.replicas[old_leader].is_leader = false;
        let new_leader = (old_leader + 1) % self.replicas.len();
        self.replicas[new_leader].is_leader = true;
        Ok(new_leader)
    }
}

/// Borrowing `WriteTransaction` adapter that mirrors dehydrated index (`PA3B`) blocks into the
/// replica's `EncryptedBlockStore` when the hard domain encrypts at rest.
struct EncryptedMirrorWriteTx<'a, Tx> {
    inner: &'a mut Tx,
    store: &'a DomainReplicaStore,
    domain: &'a PlacementDomain,
}

impl<Tx: WriteTransaction> WriteTransaction for EncryptedMirrorWriteTx<'_, Tx> {
    fn put_block(&mut self, block: BorrowedBlock<'_>) -> Result<(), protoarc::StoreError> {
        self.inner.put_block(block)?;
        if self.store.is_encrypted_at_rest() {
            self.store
                .record_encrypted_block(self.domain, block.hash, block.bytes)
                .map_err(|e| -> protoarc::StoreError {
                    Box::new(std::io::Error::other(e.to_string()))
                })?;
        }
        Ok(())
    }

    fn publish_manifest(
        &mut self,
        name: &str,
        manifest: &PublishedManifest,
    ) -> Result<(), protoarc::StoreError> {
        self.inner.publish_manifest(name, manifest)
    }

    fn cas_manifest(
        &mut self,
        name: &str,
        expected_gen: Option<u64>,
        manifest: &PublishedManifest,
    ) -> Result<bool, protoarc::StoreError> {
        self.inner.cas_manifest(name, expected_gen, manifest)
    }

    fn delete_manifest(&mut self, name: &str) -> Result<(), protoarc::StoreError> {
        self.inner.delete_manifest(name)
    }

    fn as_ordered_writer(&mut self) -> Option<&mut dyn protoarc::OrderedWriter> {
        if self.store.is_encrypted_at_rest() {
            None
        } else {
            self.inner.as_ordered_writer()
        }
    }

    fn commit(self, _sync: SyncMode) -> Result<protoarc::CommitReceipt, protoarc::StoreError> {
        Err(Box::new(std::io::Error::other(
            "EncryptedMirrorWriteTx does not own commit",
        )))
    }
}

/// Convert raw key bytes to MSB-first nibbles (`0..=15`).
pub fn bytes_to_nibbles(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(b >> 4);
        out.push(b & 0x0F);
    }
    out
}

/// Convert a nibble slice back to bytes (zero-padded on the right if odd length).
pub fn nibbles_to_bytes_padded(nibbles: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(nibbles.len().div_ceil(2));
    for pair in nibbles.chunks(2) {
        let hi = pair[0] & 0x0F;
        let lo = if pair.len() == 2 { pair[1] & 0x0F } else { 0 };
        out.push((hi << 4) | lo);
    }
    out
}

/// Ephemeral in-memory `BlockStore` collector used to dehydrate a `ProtoNode` via core
/// [`ProtoArc::dehydrate_with`] (capturing `PA3M`, nested sub-messages, and `PA3C` chunk trees)
/// before stamping soft `LocalityHint` and explicit GC child edges onto each block.
#[derive(Default)]
struct EntityBlockCollector {
    blocks: Mutex<Vec<(TreeHash, Bytes)>>,
}

impl BlockStore for EntityBlockCollector {
    fn get(&self, _hash: &TreeHash) -> Result<Option<Bytes>, protoarc::StoreError> {
        Ok(None)
    }

    fn put(&self, hash: TreeHash, bytes: Bytes) -> Result<(), protoarc::StoreError> {
        self.blocks
            .lock()
            .expect("EntityBlockCollector lock")
            .push((hash, bytes));
        Ok(())
    }
}

fn dehydrate_entity_blocks(
    node: &ProtoNode,
    alg: &dyn HasherAlg,
    hint: LocalityHint,
    out: &mut Vec<(TreeHash, Bytes, LocalityHint, Vec<TreeHash>)>,
) -> Result<TreeHash, PaDbError> {
    let collector = EntityBlockCollector::default();
    let arc = ProtoArc::from_node(Arc::new(node.clone()));
    let roots = arc
        .dehydrate_with(&[alg], &collector)
        .map_err(|e| PaDbError::Arc(e.to_string()))?;
    let root = roots[&alg.algorithm_id()];
    for (hash, bytes) in collector.blocks.into_inner().expect("collector lock") {
        let mut children = Vec::new();
        extract_protoarc_children(hash, &bytes, &mut children);
        out.push((hash, bytes, hint, children));
    }
    Ok(root)
}
