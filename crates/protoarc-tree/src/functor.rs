// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! ProtoArc 0.7 `FunctorDemand`, side-by-side `DerivedCache`, and shape-preserving
//! vectorized masked maps (`masked_map_values`, `masked_map_fixed_bytes`).
//!
//! - [`FunctorDemand`] generalizes `HydrationDemand` and `HashDemand` via
//!   `MaskTree<ZSet<DerivationId>>`, tracking which pure derived views are demanded over each
//!   region and computing exact dirty sub-regions on writes (`affected_derivations`).
//! - [`DerivedCache`] attaches read-only side-by-side derived views keyed by
//!   `(TreeHash, DerivationId)` without mutating or bloating canonical `ProtoNode` commitments,
//!   enabling zero-recompute structural sharing across forks and `O(|dirty|)` incremental folds
//!   for abelian-group aggregations (`IncrementalMapFold`).
//! - [`masked_map_values`] applies a shape-preserving value transform strictly over subtrees
//!   and byte slices selected by a [`RegionMask`], rehashing each changed path once.
//! - [`masked_map_fixed_bytes`] gathers fixed-width byte slices (e.g. a C-struct field or
//!   tensor column across thousands of 4 KiB memory pages in a `Radix16V1` `MerkleMap` or
//!   `repeated bytes`) into a contiguous columnar slab, runs an auto-vectorizable or
//!   parallel (`std::thread::scope`) batch kernel according to [`ExecutionHint`], scatters
//!   modified slices back, and commits in a single `MerkleMap::fork_batch`.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, Weak};

use bytes::Bytes;
use protoarc_rule::{ByteRange, FieldPath, HasherAlg, MapKey, PathStep, Sha256Alg, TreeHash};
use thiserror::Error;

use crate::mask_tree::{MaskGroup, MaskTree, RegionMask, ZSet};
use crate::multirep::{CrepKind, RepId, encode_crep_kind_key, encode_rep_id_key};
use crate::node::{ArcError, NodeRef, ProtoArc, ProtoNode};
use crate::store::{BlockStore, DecodeOptions};
use crate::value::FieldValue;

/// Domain tag for deriving named [`DerivationId`] digests.
const TAG_DERIVATION_ID: &[u8] = b"protoarc:v7:derivation";
/// Domain tag for deriving representation-scoped [`DerivationId`] digests.
const TAG_DERIVATION_REP_ID: &[u8] = b"protoarc:v7:derivation:rep";
/// Sentinel [`DerivationId`] used by the single-derivation `*_by_region` / `memoize_for_mask`
/// convenience helpers.
const DEFAULT_REGION_DERIVATION: DerivationId =
    DerivationId::from_digest(TreeHash::sha256([0u8; 32]));

/// Content-addressed identifier for a pinned pure derivation (such as a serialized schema wire
/// encoding, columnar SoA projection, decoded struct view, EVM `JumpTable`, or monoid fold).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DerivationId(TreeHash);

impl DerivationId {
    /// Wrap a digest of a pinned pure computation as a [`DerivationId`].
    pub const fn from_digest(digest: TreeHash) -> Self {
        Self(digest)
    }

    /// Derive a deterministic [`DerivationId`] from a canonical human-readable name.
    pub fn from_name(name: &str) -> Self {
        let alg = Sha256Alg::new();
        Self(alg.hash_parts(&[TAG_DERIVATION_ID, name.as_bytes()]))
    }

    /// Derive a deterministic [`DerivationId`] binding a canonical equivalence class [`CrepKind`]
    /// to a physical representation format [`RepId`].
    ///
    /// Allows [`FunctorDemand`] and [`DerivedCache`] to manage demand-driven serialized
    /// representations (e.g. `Exact` wire, `Canonical` wire, `ProtoJSON`, `DER`, C ABI layouts)
    /// through the exact same demand/cut/eviction machinery as secondary indexes and folds.
    pub fn for_rep(kind: &CrepKind, rep: &RepId) -> Self {
        let mut buf = Vec::with_capacity(64);
        encode_crep_kind_key(kind, &mut buf);
        encode_rep_id_key(rep, &mut buf);
        let alg = Sha256Alg::new();
        Self(alg.hash_parts(&[TAG_DERIVATION_REP_ID, &buf]))
    }

    /// Convenience [`DerivationId`] for `CanonicalScheme` Protobuf wire bytes of `full_name`
    /// (optionally pinned to descriptor `schema_digest`).
    pub fn for_proto_wire(full_name: &str, schema_digest: Option<TreeHash>) -> Self {
        let kind = CrepKind::ProtoMessage {
            full_name: full_name.to_owned(),
            schema_digest,
        };
        Self::for_rep(&kind, &RepId::ProtoWire)
    }

    /// Convenience [`DerivationId`] for `ExactScheme` Protobuf wire bytes (e.g. `qune.core.Exact`)
    /// of `full_name`, optionally pinned to descriptor `schema_digest`.
    pub fn for_proto_wire_exact(full_name: &str, schema_digest: Option<TreeHash>) -> Self {
        let kind = CrepKind::ProtoMessage {
            full_name: full_name.to_owned(),
            schema_digest,
        };
        Self::for_rep(&kind, &RepId::ProtoWireExact)
    }

    /// Convenience [`DerivationId`] for a named encoding scheme of schema `full_name`
    /// (optionally pinned to descriptor `schema_digest`).
    pub fn for_schema_encoding(
        full_name: &str,
        schema_digest: Option<TreeHash>,
        encoding_name: &str,
    ) -> Self {
        let kind = CrepKind::ProtoMessage {
            full_name: full_name.to_owned(),
            schema_digest,
        };
        Self::for_rep(&kind, &RepId::Custom(encoding_name.to_owned()))
    }

    /// Underlying content-addressed [`TreeHash`].
    pub const fn digest(self) -> TreeHash {
        self.0
    }
}

/// Reference-counted per-region derivation demand tracker backed by
/// `MaskTree<ZSet<DerivationId>>`.
///
/// Mirrors [`crate::HydrationDemand`] and [`crate::HashDemand`]:
/// - `register(region, id)` returns strictly the newly demanded delta region (`0 -> 1`).
/// - `release(region, id)` returns strictly the newly unneeded delta region (`1 -> 0`).
/// - `affected_derivations(write_mask)` intersects a write mask against every active
///   derivation's declared read region, returning only derivations whose inputs changed along
///   with their exact dirty sub-regions.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct FunctorDemand {
    demand: MaskTree<ZSet<DerivationId>>,
    known_ids: BTreeSet<DerivationId>,
}

impl FunctorDemand {
    /// Create an empty derivation demand tracker.
    pub fn new() -> Self {
        Self {
            demand: MaskTree::new(),
            known_ids: BTreeSet::new(),
        }
    }

    /// Borrow the underlying signed multi-set demand tree.
    pub fn as_mask_tree(&self) -> &MaskTree<ZSet<DerivationId>> {
        &self.demand
    }

    /// Exact set of [`DerivationId`]s with positive demand at `path`.
    pub fn active_derivations_at(&self, path: &FieldPath) -> BTreeSet<DerivationId> {
        self.demand.effective_at(path).support().copied().collect()
    }

    /// Exact canonical [`RegionMask`] of every path demanding `id` (`weight > 0`).
    pub fn region_for(&self, id: DerivationId) -> RegionMask {
        self.demand.support_region(|z| z.weight(&id) > 0)
    }

    /// Every [`DerivationId`] currently demanded anywhere in the tree.
    pub fn active_derivations(&self) -> BTreeSet<DerivationId> {
        self.known_ids
            .iter()
            .copied()
            .filter(|&id| !self.region_for(id).is_empty())
            .collect()
    }

    /// Returns `true` when no derivation has positive demand anywhere.
    pub fn is_empty(&self) -> bool {
        self.active_derivations().is_empty()
    }

    /// Register a consumer demanding derivation `id` over `region`.
    ///
    /// Returns strictly the delta [`RegionMask`] where `id`'s demand transitioned `0 -> 1`.
    pub fn register(&mut self, region: &RegionMask, id: DerivationId) -> RegionMask {
        let prev = self.region_for(id);
        let to_materialize = region.difference(&prev);
        let delta = ZSet::singleton(id, 1);
        self.demand.add_region(region, &delta);
        if !region.is_empty() {
            self.known_ids.insert(id);
        }
        to_materialize
    }

    /// Release a consumer's demand for derivation `id` over `region`.
    ///
    /// Returns strictly the delta [`RegionMask`] where `id`'s demand dropped `1 -> 0`.
    pub fn release(&mut self, region: &RegionMask, id: DerivationId) -> RegionMask {
        let prev = self.region_for(id);
        let delta = ZSet::singleton(id, 1);
        self.demand.retract_region(region, &delta);
        let next = self.region_for(id);
        if next.is_empty() {
            self.known_ids.remove(&id);
        }
        prev.difference(&next)
    }

    /// Register demand for physical representation `(kind, rep)` over `region`, returning the
    /// `0 -> 1` delta region.
    pub fn register_rep(
        &mut self,
        region: &RegionMask,
        kind: &CrepKind,
        rep: &RepId,
    ) -> RegionMask {
        self.register(region, DerivationId::for_rep(kind, rep))
    }

    /// Release demand for physical representation `(kind, rep)` over `region`, returning the
    /// `1 -> 0` delta region.
    pub fn release_rep(&mut self, region: &RegionMask, kind: &CrepKind, rep: &RepId) -> RegionMask {
        self.release(region, DerivationId::for_rep(kind, rep))
    }

    /// Exact canonical [`RegionMask`] of every path demanding representation `(kind, rep)`.
    pub fn region_for_rep(&self, kind: &CrepKind, rep: &RepId) -> RegionMask {
        self.region_for(DerivationId::for_rep(kind, rep))
    }

    /// Intersect `write_mask` against active derivations by restricting the demand
    /// `MaskTree<ZSet<DerivationId>>` to `write_mask` first (`O(|write_mask| + |restricted|)`
    /// for targeted map-key or list-index writes), then extracting exact dirty sub-regions
    /// for each affected derivation.
    ///
    /// - For a targeted write touching `k` keys/indices across `N` consumers (`k << N`), work
    ///   is `O(log N + k)` (independent of total inactive consumers).
    /// - For a broad write affecting `M` disjoint per-key/per-index consumers simultaneously
    ///   (such as a wildcard write `#1[*]`), single-pass extraction avoids `O(M^2)` rescans.
    pub fn affected_derivations(
        &self,
        write_mask: &RegionMask,
    ) -> BTreeMap<DerivationId, RegionMask> {
        let mut out = BTreeMap::new();
        if write_mask.is_empty() || self.known_ids.is_empty() {
            return out;
        }
        let restricted = self.demand.intersect(write_mask);
        if restricted.is_empty() {
            return out;
        }
        restricted.split_positive_supports_into(&mut out);
        out
    }

    /// Reference `O(|known_ids| * |tree|)` scan over all registered derivations (kept for
    /// oracle equivalence tests and before/after scaling benchmarks).
    pub fn affected_derivations_linear_scan(
        &self,
        write_mask: &RegionMask,
    ) -> BTreeMap<DerivationId, RegionMask> {
        let mut out = BTreeMap::new();
        if write_mask.is_empty() {
            return out;
        }
        for &id in &self.known_ids {
            let read_region = self.region_for(id);
            let dirty = write_mask.intersect(&read_region);
            if !dirty.is_empty() {
                out.insert(id, dirty);
            }
        }
        out
    }
}

/// Error returned by [`DerivedCache::memoize_for_mask`] and its algorithm/hydrating variants.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum MemoizeError<E> {
    /// Computing the canonical `region_hash` over `demand_mask` failed (for example,
    /// encountering a `Cold` interior node without a backing [`BlockStore`]).
    #[error("region hash failed: {0}")]
    RegionHash(#[from] ArcError),
    /// The caller-supplied derivation closure returned an error.
    #[error("derivation compute failed: {0}")]
    Compute(E),
}

enum InFlightOutcome<V> {
    Pending,
    Ready(Arc<V>),
    Failed,
}

struct InFlightSlot<V> {
    state: Mutex<InFlightOutcome<V>>,
    cvar: Condvar,
}

impl<V> InFlightSlot<V> {
    fn new() -> Self {
        Self {
            state: Mutex::new(InFlightOutcome::Pending),
            cvar: Condvar::new(),
        }
    }
}

/// Estimated retained payload weight in bytes for values stored in a byte-budgeted
/// [`DerivedCache`].
pub trait CacheWeight {
    fn cache_weight_bytes(&self) -> usize;
}

impl CacheWeight for Bytes {
    fn cache_weight_bytes(&self) -> usize {
        self.len()
    }
}

impl CacheWeight for Vec<u8> {
    fn cache_weight_bytes(&self) -> usize {
        self.len()
    }
}

impl CacheWeight for String {
    fn cache_weight_bytes(&self) -> usize {
        self.len()
    }
}

impl CacheWeight for Box<[u8]> {
    fn cache_weight_bytes(&self) -> usize {
        self.len()
    }
}

impl<T: CacheWeight + ?Sized> CacheWeight for Arc<T> {
    fn cache_weight_bytes(&self) -> usize {
        (**self).cache_weight_bytes()
    }
}

impl<V: CacheWeight> CacheWeight for SpanBoundDerived<V> {
    fn cache_weight_bytes(&self) -> usize {
        self.value.cache_weight_bytes()
    }
}

/// How [`DerivedCachePolicy`] limits interact with Cut-pinned entries.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum CacheBudgetScope {
    /// Limits apply strictly to **unpinned** entries (`unpinned_entries` and
    /// `unpinned_bytes_resident`). Cut-pinned entries are accounted separately in
    /// `pinned_entries` / `pinned_bytes_resident` as guaranteed retention and never starve the
    /// unpinned eviction pool or trigger `oversize_skips`.
    #[default]
    UnpinnedOnly,
    /// Limits apply as a soft ceiling over **total** resident entries (`pinned + unpinned`).
    /// Cut-pinned entries are still never evicted, so pinned retention shrinks the available
    /// unpinned headroom.
    TotalResident,
}

/// Default per-eviction volatile dead-reference probe budget on [`DerivedCachePolicy`].
///
/// Sweeps small volatile tables (up to 16 entries) completely before evicting any live entry,
/// while bounding sustained-churn work on large volatile tables to `O(log N)`.
pub const DEFAULT_DEAD_SWEEP_PROBE: usize = 16;

/// Retention and eviction bounds for unpinned entries inside a [`DerivedCache`].
///
/// By default (`budget_scope == CacheBudgetScope::UnpinnedOnly`), `max_entries` and `max_bytes`
/// govern only the evictable unpinned pool while Cut-pinned roots are tracked separately as
/// guaranteed retention (`pinned_entries` / `pinned_bytes_resident`). Setting either limit to
/// `Some(0)` disables unpinned retention while still executing `compute` closures on demand.
///
/// `dead_sweep_probe` controls how many volatile `Weak<ProtoNode>` entries are probed from the
/// rolling cursor on each capacity-eviction pass before evicting live entries (`0` disables
/// speculative probing; `DEFAULT_DEAD_SWEEP_PROBE` (16) bounds churn work to `O(log N)`;
/// `usize::MAX` performs a full volatile sweep before any live eviction).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DerivedCachePolicy {
    pub max_entries: Option<usize>,
    pub max_bytes: Option<usize>,
    pub budget_scope: CacheBudgetScope,
    pub dead_sweep_probe: usize,
    pub track_cuts: bool,
}

impl Default for DerivedCachePolicy {
    fn default() -> Self {
        Self::unbounded()
    }
}

impl DerivedCachePolicy {
    /// Unbounded retention (evict only on explicit `release_cut` / `evict_derivation` /
    /// `reclaim_unpinned`). Secondary LRU and Cut-pin indexes stay unallocated until bounded
    /// limits or `pin_cut` are actually used.
    pub const fn unbounded() -> Self {
        Self {
            max_entries: None,
            max_bytes: None,
            budget_scope: CacheBudgetScope::UnpinnedOnly,
            dead_sweep_probe: DEFAULT_DEAD_SWEEP_PROBE,
            track_cuts: true,
        }
    }

    /// Lean unbounded memoization with Cut pinning and speculative volatile sweeping disabled
    /// (ideal for batch branch sweeps that drop the cache at the end of an epoch).
    pub const fn lean_unbounded() -> Self {
        Self {
            max_entries: None,
            max_bytes: None,
            budget_scope: CacheBudgetScope::UnpinnedOnly,
            dead_sweep_probe: 0,
            track_cuts: false,
        }
    }

    /// Preset for high-fanout speculative branch / beam exploration (bounded entry window,
    /// light volatile sweeping, no Cut-pin reverse index).
    pub const fn beam_explorer() -> Self {
        Self {
            max_entries: Some(16_384),
            max_bytes: None,
            budget_scope: CacheBudgetScope::UnpinnedOnly,
            dead_sweep_probe: 8,
            track_cuts: false,
        }
    }

    /// Preset for long-lived reactive indexed services (`FunctorDemand` + Cut retention +
    /// entry and byte bounds).
    pub const fn reactive_indexed() -> Self {
        Self {
            max_entries: Some(65_536),
            max_bytes: Some(64 * 1024 * 1024),
            budget_scope: CacheBudgetScope::UnpinnedOnly,
            dead_sweep_probe: DEFAULT_DEAD_SWEEP_PROBE,
            track_cuts: true,
        }
    }

    /// Preset for cold protected-slab and scoped encrypted-at-rest demand-hydration memoization.
    pub const fn protected_slab() -> Self {
        Self {
            max_entries: Some(16_384),
            max_bytes: Some(16 * 1024 * 1024),
            budget_scope: CacheBudgetScope::UnpinnedOnly,
            dead_sweep_probe: 0,
            track_cuts: true,
        }
    }

    /// Disable unpinned retention completely (every unpinned lookup computes fresh and inserts
    /// nothing; Cut-pinned entries remain governed by explicit `pin_cut`/`release_cut` calls).
    pub const fn disabled() -> Self {
        Self {
            max_entries: Some(0),
            max_bytes: Some(0),
            budget_scope: CacheBudgetScope::UnpinnedOnly,
            dead_sweep_probe: 0,
            track_cuts: false,
        }
    }

    /// Bound unpinned entries by entry count and/or total weighted bytes.
    pub const fn with_limits(max_entries: Option<usize>, max_bytes: Option<usize>) -> Self {
        Self {
            max_entries,
            max_bytes,
            budget_scope: CacheBudgetScope::UnpinnedOnly,
            dead_sweep_probe: DEFAULT_DEAD_SWEEP_PROBE,
            track_cuts: true,
        }
    }

    /// Bound unpinned entries by entry count only.
    pub const fn with_max_entries(max_entries: usize) -> Self {
        Self {
            max_entries: Some(max_entries),
            max_bytes: None,
            budget_scope: CacheBudgetScope::UnpinnedOnly,
            dead_sweep_probe: DEFAULT_DEAD_SWEEP_PROBE,
            track_cuts: true,
        }
    }

    /// Bound unpinned entries by total weighted bytes only.
    pub const fn with_max_bytes(max_bytes: usize) -> Self {
        Self {
            max_entries: None,
            max_bytes: Some(max_bytes),
            budget_scope: CacheBudgetScope::UnpinnedOnly,
            dead_sweep_probe: DEFAULT_DEAD_SWEEP_PROBE,
            track_cuts: true,
        }
    }

    /// Override how capacity limits interact with Cut-pinned entries.
    pub const fn with_scope(mut self, budget_scope: CacheBudgetScope) -> Self {
        self.budget_scope = budget_scope;
        self
    }

    /// Override how many volatile `Weak<ProtoNode>` entries are probed per capacity-eviction pass
    /// before evicting live entries (`0` = no speculative rolling probes, `usize::MAX` = full
    /// sweep before any live eviction).
    pub const fn with_dead_sweep_probe(mut self, dead_sweep_probe: usize) -> Self {
        self.dead_sweep_probe = dead_sweep_probe;
        self
    }

    /// Enable or disable Cut-pin reverse-index maintenance (`pin_cut` / `release_cut`).
    pub const fn with_cut_tracking(mut self, track_cuts: bool) -> Self {
        self.track_cuts = track_cuts;
        self
    }

    /// Returns `true` when finite entry or byte eviction bounds are active.
    pub const fn has_limits(self) -> bool {
        (self.max_entries.is_some() || self.max_bytes.is_some()) && !self.is_disabled()
    }

    /// Returns `true` when unpinned retention is disabled (`max_entries == Some(0)` or
    /// `max_bytes == Some(0)`).
    pub const fn is_disabled(self) -> bool {
        matches!(self.max_entries, Some(0)) || matches!(self.max_bytes, Some(0))
    }
}

/// Unified observability counters for a [`DerivedCache`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DerivedCacheStats {
    /// Total retained entries across legacy, content-addressed region, and volatile root tables.
    pub entries: usize,
    /// Retained content-addressed `(TreeHash, DerivationId)` entries in the shared memo store.
    pub region_entries: usize,
    /// Retained unhashed volatile `(Weak<ProtoNode>, DerivationId)` entries in the shared store.
    pub volatile_entries: usize,
    /// Distinct roots currently pinned by at least one live Cut.
    pub pinned_roots: usize,
    /// Retained entries currently protected by at least one live Cut pin (guaranteed retention).
    pub pinned_entries: usize,
    /// Retained entries currently subject to LRU/byte eviction policy.
    pub unpinned_entries: usize,
    /// Total weighted payload bytes currently retained in the shared memo store
    /// (`pinned_bytes_resident + unpinned_bytes_resident`).
    pub bytes_resident: usize,
    /// Weighted payload bytes held under live Cut pins (guaranteed retention).
    pub pinned_bytes_resident: usize,
    /// Weighted payload bytes held in the evictable unpinned pool.
    pub unpinned_bytes_resident: usize,
    /// Cumulative cache hits (including singleflight coalesced waits and volatile promotions).
    pub hits: u64,
    /// Cumulative cache misses.
    pub misses: u64,
    /// Cumulative concurrent waiters coalesced onto an in-flight computation.
    pub coalesced: u64,
    /// Cumulative LRU capacity evictions and Cut/derivation reclamations.
    pub evictions: u64,
    /// Cumulative unpinned computed entries skipped because `weight > policy.max_bytes`.
    pub oversize_skips: u64,
    /// Cumulative dead volatile `Weak<ProtoNode>` entries swept automatically.
    pub dead_sweeps: u64,
}

type WeigherFn<V> = Arc<dyn Fn(&V) -> usize + Send + Sync>;

/// Fixed stack batch size used by bounded rolling dead-weak probing so arbitrary configured
/// `dead_sweep_probe` limits never heap-allocate on eviction.
const PROBE_STACK_BATCH: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum MemoKey {
    Region(TreeHash, DerivationId),
    Volatile(usize, DerivationId),
}

struct VolatileEntry<V> {
    weak: Weak<ProtoNode>,
    value: Arc<V>,
    tick: u64,
    weight: usize,
}

#[derive(Clone)]
enum RootDerivations {
    One(DerivationId),
    Many(Vec<DerivationId>),
}

impl RootDerivations {
    fn insert(&mut self, id: DerivationId) {
        match self {
            Self::One(existing) => {
                if *existing != id {
                    *self = Self::Many(vec![*existing, id]);
                }
            }
            Self::Many(list) => {
                if !list.contains(&id) {
                    list.push(id);
                }
            }
        }
    }

    /// Remove `id`; returns `true` when no derivations remain for this root.
    fn remove(&mut self, id: DerivationId) -> bool {
        match self {
            Self::One(existing) => *existing == id,
            Self::Many(list) => {
                if let Some(pos) = list.iter().position(|&x| x == id) {
                    list.swap_remove(pos);
                }
                if list.len() == 1 {
                    *self = Self::One(list[0]);
                    false
                } else {
                    list.is_empty()
                }
            }
        }
    }

    fn for_each(&self, mut f: impl FnMut(DerivationId)) {
        match self {
            Self::One(id) => f(*id),
            Self::Many(list) => {
                for &id in list {
                    f(id);
                }
            }
        }
    }
}

struct RegionMemoInner<V> {
    entries: HashMap<(TreeHash, DerivationId), (Arc<V>, u64, usize)>,
    volatile: HashMap<(usize, DerivationId), VolatileEntry<V>>,
    /// Exact LRU order (`tick -> key`) over **unpinned** `entries` when `lru_index_populated`
    /// (`policy.has_limits()`), avoiding `BTreeMap` allocations and `O(log N)` updates on
    /// unbounded memo tables.
    unpinned_region_lru: BTreeMap<u64, (TreeHash, DerivationId)>,
    lru_index_populated: bool,
    /// Exact LRU order (`tick -> key`) over `volatile` entries, enabling `O(log N)` eviction
    /// and bounded `O(log N)` dead-`Weak` probing via `volatile_sweep_cursor`.
    volatile_lru: BTreeMap<u64, (usize, DerivationId)>,
    /// Lazy secondary index `root -> derivations` populated only when `pin_cut` is used, using
    /// inline [`RootDerivations::One`] so single-derivation roots never allocate a heap `Vec`.
    root_index: HashMap<TreeHash, RootDerivations>,
    root_index_populated: bool,
    inflight: HashMap<MemoKey, Arc<InFlightSlot<V>>>,
    cut_pins: HashMap<u64, BTreeSet<TreeHash>>,
    pinned: HashMap<TreeHash, usize>,
    pinned_entries: usize,
    unpinned_entries: usize,
    pinned_bytes_resident: usize,
    unpinned_bytes_resident: usize,
    volatile_sweep_cursor: u64,
    clock: u64,
    policy: DerivedCachePolicy,
}

impl<V> RegionMemoInner<V> {
    fn new(policy: DerivedCachePolicy) -> Self {
        Self {
            entries: HashMap::new(),
            volatile: HashMap::new(),
            unpinned_region_lru: BTreeMap::new(),
            lru_index_populated: false,
            volatile_lru: BTreeMap::new(),
            root_index: HashMap::new(),
            root_index_populated: false,
            inflight: HashMap::new(),
            cut_pins: HashMap::new(),
            pinned: HashMap::new(),
            pinned_entries: 0,
            unpinned_entries: 0,
            pinned_bytes_resident: 0,
            unpinned_bytes_resident: 0,
            volatile_sweep_cursor: 0,
            clock: 0,
            policy,
        }
    }

    fn sync_policy_indexes(&mut self) {
        if !self.policy.has_limits() && self.lru_index_populated {
            self.unpinned_region_lru.clear();
            self.lru_index_populated = false;
        }
    }

    fn ensure_lru_index_populated(&mut self) {
        if !self.lru_index_populated {
            for (&(h, id), &(_, tick, _)) in &self.entries {
                if !self.pinned.contains_key(&h) {
                    self.unpinned_region_lru.insert(tick, (h, id));
                }
            }
            self.lru_index_populated = true;
        }
    }

    fn ensure_root_index_populated(&mut self) {
        if !self.root_index_populated {
            for &(h, id) in self.entries.keys() {
                self.root_index
                    .entry(h)
                    .and_modify(|slot| slot.insert(id))
                    .or_insert(RootDerivations::One(id));
            }
            self.root_index_populated = true;
        }
    }

    fn next_tick(&mut self) -> u64 {
        self.clock = self.clock.wrapping_add(1);
        self.clock
    }

    fn total_len(&self) -> usize {
        self.entries.len() + self.volatile.len()
    }

    fn bytes_resident(&self) -> usize {
        self.pinned_bytes_resident
            .saturating_add(self.unpinned_bytes_resident)
    }

    fn root_index_add(&mut self, root: TreeHash, id: DerivationId) {
        if !self.root_index_populated {
            return;
        }
        self.root_index
            .entry(root)
            .and_modify(|slot| slot.insert(id))
            .or_insert(RootDerivations::One(id));
    }

    fn root_index_remove(&mut self, root: TreeHash, id: DerivationId) {
        if !self.root_index_populated {
            return;
        }
        if let Some(slot) = self.root_index.get_mut(&root)
            && slot.remove(id)
        {
            self.root_index.remove(&root);
        }
    }

    fn remove_region_entry(&mut self, h: TreeHash, id: DerivationId) -> Option<(Arc<V>, usize)> {
        let (v, old_tick, old_w) = self.entries.remove(&(h, id))?;
        self.root_index_remove(h, id);
        if self.pinned.contains_key(&h) {
            self.pinned_entries = self.pinned_entries.saturating_sub(1);
            self.pinned_bytes_resident = self.pinned_bytes_resident.saturating_sub(old_w);
        } else {
            if self.lru_index_populated {
                self.unpinned_region_lru.remove(&old_tick);
            }
            self.unpinned_entries = self.unpinned_entries.saturating_sub(1);
            self.unpinned_bytes_resident = self.unpinned_bytes_resident.saturating_sub(old_w);
        }
        Some((v, old_w))
    }

    fn remove_volatile_entry(&mut self, ptr: usize, id: DerivationId) -> Option<VolatileEntry<V>> {
        let entry = self.volatile.remove(&(ptr, id))?;
        self.volatile_lru.remove(&entry.tick);
        self.unpinned_entries = self.unpinned_entries.saturating_sub(1);
        self.unpinned_bytes_resident = self.unpinned_bytes_resident.saturating_sub(entry.weight);
        Some(entry)
    }

    /// Probe at most `self.policy.dead_sweep_probe` volatile entries starting at the rolling
    /// cursor in `O(min(probe, V) * log V)` with zero heap allocation, sweeping dead
    /// `Weak<ProtoNode>` references.
    fn sweep_dead_volatile_bounded(&mut self) -> usize {
        let max_probes = self.policy.dead_sweep_probe;
        if max_probes == 0 || self.volatile_lru.is_empty() {
            return 0;
        }
        if max_probes >= self.volatile_lru.len() {
            self.volatile_sweep_cursor = 0;
            return self.sweep_dead_volatile();
        }

        let mut remaining = max_probes;
        let mut swept = 0usize;
        let mut cursor = self.volatile_sweep_cursor;
        let start_cursor = cursor;
        let mut wrapped = false;

        while remaining > 0 && !self.volatile_lru.is_empty() {
            let batch_limit = remaining.min(PROBE_STACK_BATCH);
            let mut dead = [(0u64, (0usize, DEFAULT_REGION_DERIVATION)); PROBE_STACK_BATCH];
            let mut dead_len = 0usize;
            let mut probed = 0usize;
            let mut next_cursor: Option<u64> = None;

            if !wrapped {
                for (&tick, &vkey) in self.volatile_lru.range(cursor..) {
                    if self
                        .volatile
                        .get(&vkey)
                        .is_some_and(|e| e.weak.strong_count() == 0)
                    {
                        dead[dead_len] = (tick, vkey);
                        dead_len += 1;
                    }
                    probed += 1;
                    next_cursor = Some(tick.wrapping_add(1));
                    if probed >= batch_limit {
                        break;
                    }
                }
                if probed < batch_limit {
                    wrapped = true;
                    cursor = 0;
                    next_cursor = Some(0);
                    if start_cursor > 0 {
                        for (&tick, &vkey) in self.volatile_lru.range(..start_cursor) {
                            if self
                                .volatile
                                .get(&vkey)
                                .is_some_and(|e| e.weak.strong_count() == 0)
                            {
                                dead[dead_len] = (tick, vkey);
                                dead_len += 1;
                            }
                            probed += 1;
                            next_cursor = Some(tick.wrapping_add(1));
                            if probed >= batch_limit {
                                break;
                            }
                        }
                    }
                }
            } else {
                if cursor >= start_cursor {
                    break;
                }
                for (&tick, &vkey) in self.volatile_lru.range(cursor..start_cursor) {
                    if self
                        .volatile
                        .get(&vkey)
                        .is_some_and(|e| e.weak.strong_count() == 0)
                    {
                        dead[dead_len] = (tick, vkey);
                        dead_len += 1;
                    }
                    probed += 1;
                    next_cursor = Some(tick.wrapping_add(1));
                    if probed >= batch_limit {
                        break;
                    }
                }
            }

            if let Some(c) = next_cursor {
                cursor = c;
            }

            for &(tick, vkey) in &dead[..dead_len] {
                self.volatile_lru.remove(&tick);
                if let Some(e) = self.volatile.remove(&vkey) {
                    self.unpinned_entries = self.unpinned_entries.saturating_sub(1);
                    self.unpinned_bytes_resident =
                        self.unpinned_bytes_resident.saturating_sub(e.weight);
                    swept += 1;
                }
            }

            if probed == 0 {
                break;
            }
            remaining = remaining.saturating_sub(probed);
            if wrapped && probed < batch_limit {
                break;
            }
        }

        self.volatile_sweep_cursor = cursor;
        swept
    }

    /// Explicit full sweep over every dead volatile `Weak<ProtoNode>` entry.
    fn sweep_dead_volatile(&mut self) -> usize {
        let mut swept = 0usize;
        let unpinned_entries = &mut self.unpinned_entries;
        let unpinned_bytes = &mut self.unpinned_bytes_resident;
        let volatile_lru = &mut self.volatile_lru;
        self.volatile.retain(|_, entry| {
            if entry.weak.strong_count() == 0 {
                volatile_lru.remove(&entry.tick);
                *unpinned_entries = unpinned_entries.saturating_sub(1);
                *unpinned_bytes = unpinned_bytes.saturating_sub(entry.weight);
                swept += 1;
                false
            } else {
                true
            }
        });
        swept
    }

    fn over_limit(&self) -> bool {
        match self.policy.budget_scope {
            CacheBudgetScope::UnpinnedOnly => {
                self.policy
                    .max_entries
                    .is_some_and(|cap| self.unpinned_entries > cap)
                    || self
                        .policy
                        .max_bytes
                        .is_some_and(|cap| self.unpinned_bytes_resident > cap)
            }
            CacheBudgetScope::TotalResident => {
                self.policy
                    .max_entries
                    .is_some_and(|cap| self.total_len() > cap)
                    || self
                        .policy
                        .max_bytes
                        .is_some_and(|cap| self.bytes_resident() > cap)
            }
        }
    }

    /// Pop the oldest evictable unpinned entry in `O(log N)`, returning
    /// `Some(was_dead_volatile)` or `None` if no evictable unpinned entry exists.
    fn pop_lru_victim(&mut self, protect: Option<MemoKey>) -> Option<bool> {
        let region_cand = self
            .unpinned_region_lru
            .iter()
            .find(|&(_, &k)| protect != Some(MemoKey::Region(k.0, k.1)))
            .map(|(&tick, &k)| (tick, MemoKey::Region(k.0, k.1)));
        let volatile_cand = self
            .volatile_lru
            .iter()
            .find(|&(_, &k)| protect != Some(MemoKey::Volatile(k.0, k.1)))
            .map(|(&tick, &k)| (tick, MemoKey::Volatile(k.0, k.1)));

        let victim_key = match (region_cand, volatile_cand) {
            (Some((tr, kr)), Some((tv, kv))) => Some(if tr <= tv { kr } else { kv }),
            (Some((_, kr)), None) => Some(kr),
            (None, Some((_, kv))) => Some(kv),
            (None, None) => None,
        }?;

        match victim_key {
            MemoKey::Region(h, id) => {
                self.remove_region_entry(h, id);
                Some(false)
            }
            MemoKey::Volatile(ptr, id) => {
                let was_dead = self
                    .remove_volatile_entry(ptr, id)
                    .is_some_and(|e| e.weak.strong_count() == 0);
                Some(was_dead)
            }
        }
    }

    /// Enforce both `max_entries` and `max_bytes` on unpinned entries in `O(log N)` amortized
    /// time, probing dead `Weak` volatile entries before evicting live entries.
    /// Returns `(evicted, dead_swept)`.
    fn enforce_capacity(&mut self, protect: Option<MemoKey>) -> (u64, u64) {
        if !self.over_limit() {
            return (0, 0);
        }
        let mut dead_swept = self.sweep_dead_volatile_bounded() as u64;
        if !self.over_limit() {
            return (0, dead_swept);
        }
        self.ensure_lru_index_populated();
        let mut evicted = 0u64;
        while self.over_limit() {
            let Some(was_dead) = self.pop_lru_victim(protect) else {
                break;
            };
            if was_dead {
                dead_swept += 1;
            } else {
                evicted += 1;
            }
        }
        (evicted, dead_swept)
    }

    /// Insert or replace `key` honoring `policy`. Cut-pinned roots receive guaranteed retention
    /// outside the unpinned eviction budget. Returns `(evicted, dead_swept, oversize)`.
    fn insert_keyed(
        &mut self,
        key: MemoKey,
        weak: Option<Weak<ProtoNode>>,
        value: Arc<V>,
        weight: usize,
    ) -> (u64, u64, bool) {
        let is_pinned = matches!(key, MemoKey::Region(h, _) if self.pinned.contains_key(&h));
        if !is_pinned {
            if self.policy.is_disabled() {
                match key {
                    MemoKey::Region(h, id) => {
                        let _ = self.remove_region_entry(h, id);
                    }
                    MemoKey::Volatile(ptr, id) => {
                        let _ = self.remove_volatile_entry(ptr, id);
                    }
                }
                return (0, 0, false);
            }
            if self.policy.max_bytes.is_some_and(|max_b| weight > max_b) {
                match key {
                    MemoKey::Region(h, id) => {
                        let _ = self.remove_region_entry(h, id);
                    }
                    MemoKey::Volatile(ptr, id) => {
                        let _ = self.remove_volatile_entry(ptr, id);
                    }
                }
                return (0, 0, true);
            }
        }

        let tick = self.next_tick();
        match key {
            MemoKey::Region(h, id) => {
                if let Some((_, old_tick, old_w)) =
                    self.entries.insert((h, id), (value, tick, weight))
                {
                    if is_pinned {
                        self.pinned_bytes_resident =
                            self.pinned_bytes_resident.saturating_sub(old_w);
                    } else {
                        if self.lru_index_populated {
                            self.unpinned_region_lru.remove(&old_tick);
                        }
                        self.unpinned_bytes_resident =
                            self.unpinned_bytes_resident.saturating_sub(old_w);
                    }
                } else {
                    self.root_index_add(h, id);
                    if is_pinned {
                        self.pinned_entries += 1;
                    } else {
                        self.unpinned_entries += 1;
                    }
                }
                if is_pinned {
                    self.pinned_bytes_resident = self.pinned_bytes_resident.saturating_add(weight);
                } else {
                    if self.lru_index_populated {
                        self.unpinned_region_lru.insert(tick, (h, id));
                    }
                    self.unpinned_bytes_resident =
                        self.unpinned_bytes_resident.saturating_add(weight);
                }
            }
            MemoKey::Volatile(ptr, id) => {
                let Some(weak) = weak else {
                    return (0, 0, false);
                };
                if let Some(old) = self.volatile.insert(
                    (ptr, id),
                    VolatileEntry {
                        weak,
                        value,
                        tick,
                        weight,
                    },
                ) {
                    self.volatile_lru.remove(&old.tick);
                    self.unpinned_bytes_resident =
                        self.unpinned_bytes_resident.saturating_sub(old.weight);
                } else {
                    self.unpinned_entries += 1;
                }
                self.volatile_lru.insert(tick, (ptr, id));
                self.unpinned_bytes_resident = self.unpinned_bytes_resident.saturating_add(weight);
            }
        }
        let (evicted, swept) = self.enforce_capacity(Some(key));
        (evicted, swept, false)
    }
}

struct RegionMemoStore<V> {
    inner: Mutex<RegionMemoInner<V>>,
    weigher: WeigherFn<V>,
    hits: AtomicU64,
    misses: AtomicU64,
    coalesced: AtomicU64,
    evictions: AtomicU64,
    oversize_skips: AtomicU64,
    dead_sweeps: AtomicU64,
}

impl<V> RegionMemoStore<V> {
    fn new(policy: DerivedCachePolicy, weigher: WeigherFn<V>) -> Self {
        Self {
            inner: Mutex::new(RegionMemoInner::new(policy)),
            weigher,
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
            coalesced: AtomicU64::new(0),
            evictions: AtomicU64::new(0),
            oversize_skips: AtomicU64::new(0),
            dead_sweeps: AtomicU64::new(0),
        }
    }

    fn policy(&self) -> DerivedCachePolicy {
        self.inner.lock().unwrap_or_else(|p| p.into_inner()).policy
    }

    fn set_policy(&self, policy: DerivedCachePolicy) {
        let (evicted, swept) = {
            let mut inner = self.inner.lock().unwrap_or_else(|p| p.into_inner());
            inner.policy = policy;
            inner.sync_policy_indexes();
            inner.enforce_capacity(None)
        };
        if evicted > 0 {
            self.evictions.fetch_add(evicted, Ordering::Relaxed);
        }
        if swept > 0 {
            self.dead_sweeps.fetch_add(swept, Ordering::Relaxed);
        }
    }

    fn len(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .entries
            .len()
    }

    fn volatile_len(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .volatile
            .len()
    }

    fn total_len(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .total_len()
    }

    fn bytes_resident(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .bytes_resident()
    }

    fn pinned_entries(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .pinned_entries
    }

    fn unpinned_entries(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .unpinned_entries
    }

    fn pinned_bytes_resident(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .pinned_bytes_resident
    }

    fn unpinned_bytes_resident(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .unpinned_bytes_resident
    }

    fn pinned_root_count(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .pinned
            .len()
    }

    fn is_empty(&self) -> bool {
        self.total_len() == 0
    }

    fn hits(&self) -> u64 {
        self.hits.load(Ordering::Relaxed)
    }

    fn misses(&self) -> u64 {
        self.misses.load(Ordering::Relaxed)
    }

    fn coalesced(&self) -> u64 {
        self.coalesced.load(Ordering::Relaxed)
    }

    fn evictions(&self) -> u64 {
        self.evictions.load(Ordering::Relaxed)
    }

    fn oversize_skips(&self) -> u64 {
        self.oversize_skips.load(Ordering::Relaxed)
    }

    fn dead_sweeps(&self) -> u64 {
        self.dead_sweeps.load(Ordering::Relaxed)
    }

    fn sweep_dead_volatile(&self) -> usize {
        let swept = self
            .inner
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .sweep_dead_volatile();
        if swept > 0 {
            self.dead_sweeps.fetch_add(swept as u64, Ordering::Relaxed);
        }
        swept
    }

    fn get(&self, region_hash: TreeHash, id: DerivationId) -> Option<Arc<V>> {
        let mut inner = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        let is_pinned = inner.pinned.contains_key(&region_hash);
        if inner.policy.is_disabled() && !is_pinned {
            return None;
        }
        let tick = inner.next_tick();
        if let Some(entry) = inner.entries.get_mut(&(region_hash, id)) {
            let old_tick = entry.1;
            entry.1 = tick;
            let val = Arc::clone(&entry.0);
            if !is_pinned && inner.lru_index_populated {
                inner.unpinned_region_lru.remove(&old_tick);
                inner.unpinned_region_lru.insert(tick, (region_hash, id));
            }
            drop(inner);
            self.hits.fetch_add(1, Ordering::Relaxed);
            return Some(val);
        }
        None
    }

    fn insert(&self, region_hash: TreeHash, id: DerivationId, value: Arc<V>) {
        let weight = (self.weigher)(&value);
        let (evicted, swept, oversize) = {
            let mut inner = self.inner.lock().unwrap_or_else(|p| p.into_inner());
            inner.insert_keyed(MemoKey::Region(region_hash, id), None, value, weight)
        };
        if evicted > 0 {
            self.evictions.fetch_add(evicted, Ordering::Relaxed);
        }
        if swept > 0 {
            self.dead_sweeps.fetch_add(swept, Ordering::Relaxed);
        }
        if oversize {
            self.oversize_skips.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn remove(&self, region_hash: TreeHash, id: DerivationId) -> Option<Arc<V>> {
        let mut inner = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        inner.remove_region_entry(region_hash, id).map(|(v, _)| v)
    }

    fn pin_cut(&self, cut_id: u64, root: TreeHash) {
        let mut guard = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        let inner = &mut *guard;
        inner.ensure_root_index_populated();
        let roots = inner.cut_pins.entry(cut_id).or_default();
        if roots.insert(root) {
            let count = inner.pinned.entry(root).or_insert(0);
            let was_unpinned = *count == 0;
            *count += 1;
            if was_unpinned && let Some(ids) = inner.root_index.get(&root).cloned() {
                ids.for_each(|id| {
                    if let Some(&(_, tick, w)) = inner.entries.get(&(root, id)) {
                        if inner.lru_index_populated {
                            inner.unpinned_region_lru.remove(&tick);
                        }
                        inner.unpinned_entries = inner.unpinned_entries.saturating_sub(1);
                        inner.unpinned_bytes_resident =
                            inner.unpinned_bytes_resident.saturating_sub(w);
                        inner.pinned_entries += 1;
                        inner.pinned_bytes_resident = inner.pinned_bytes_resident.saturating_add(w);
                    }
                });
            }
        }
    }

    fn release_cut(&self, cut_id: u64) -> usize {
        let mut guard = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        let inner = &mut *guard;
        let Some(roots) = inner.cut_pins.remove(&cut_id) else {
            return 0;
        };
        let mut evicted = 0usize;
        for &r in &roots {
            let became_unpinned = if let Some(count) = inner.pinned.get_mut(&r) {
                *count = count.saturating_sub(1);
                if *count == 0 {
                    inner.pinned.remove(&r);
                    true
                } else {
                    false
                }
            } else {
                false
            };
            if became_unpinned && let Some(ids) = inner.root_index.remove(&r) {
                ids.for_each(|id| {
                    if let Some((_, _, w)) = inner.entries.remove(&(r, id)) {
                        inner.pinned_entries = inner.pinned_entries.saturating_sub(1);
                        inner.pinned_bytes_resident = inner.pinned_bytes_resident.saturating_sub(w);
                        evicted += 1;
                    }
                });
            }
        }
        if inner.pinned.is_empty() && inner.cut_pins.is_empty() && !inner.policy.track_cuts {
            inner.root_index.clear();
            inner.root_index_populated = false;
        }
        drop(guard);
        if evicted > 0 {
            self.evictions.fetch_add(evicted as u64, Ordering::Relaxed);
        }
        evicted
    }

    fn reclaim_unpinned(&self) -> usize {
        let mut guard = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        let inner = &mut *guard;
        let mut evicted = 0usize;
        if inner.lru_index_populated {
            let unpinned_keys: Vec<(TreeHash, DerivationId)> =
                std::mem::take(&mut inner.unpinned_region_lru)
                    .into_values()
                    .collect();
            inner.lru_index_populated = false;
            for (h, id) in unpinned_keys {
                if let Some((_, _, w)) = inner.entries.remove(&(h, id)) {
                    inner.root_index_remove(h, id);
                    inner.unpinned_entries = inner.unpinned_entries.saturating_sub(1);
                    inner.unpinned_bytes_resident = inner.unpinned_bytes_resident.saturating_sub(w);
                    evicted += 1;
                }
            }
        } else if inner.pinned.is_empty() {
            evicted += inner.entries.len();
            inner.entries.clear();
            inner.root_index.clear();
            inner.root_index_populated = false;
            inner.unpinned_entries = 0;
            inner.unpinned_bytes_resident = 0;
        } else {
            let mut removed_keys = Vec::new();
            inner.entries.retain(|&(h, id), &mut (_, _, w)| {
                if inner.pinned.contains_key(&h) {
                    true
                } else {
                    removed_keys.push((h, id, w));
                    false
                }
            });
            for (h, id, w) in removed_keys {
                inner.root_index_remove(h, id);
                inner.unpinned_entries = inner.unpinned_entries.saturating_sub(1);
                inner.unpinned_bytes_resident = inner.unpinned_bytes_resident.saturating_sub(w);
                evicted += 1;
            }
        }
        let mut swept = 0usize;
        inner.volatile_lru.clear();
        for (_, e) in inner.volatile.drain() {
            inner.unpinned_entries = inner.unpinned_entries.saturating_sub(1);
            inner.unpinned_bytes_resident = inner.unpinned_bytes_resident.saturating_sub(e.weight);
            if e.weak.strong_count() == 0 {
                swept += 1;
            } else {
                evicted += 1;
            }
        }
        drop(guard);
        if evicted > 0 {
            self.evictions.fetch_add(evicted as u64, Ordering::Relaxed);
        }
        if swept > 0 {
            self.dead_sweeps.fetch_add(swept as u64, Ordering::Relaxed);
        }
        evicted
    }

    fn evict_derivation(&self, id: DerivationId) -> usize {
        let mut guard = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        let inner = &mut *guard;
        let mut evicted = 0usize;
        let matching_region: Vec<(TreeHash, DerivationId)> = inner
            .entries
            .keys()
            .copied()
            .filter(|&(_, k_id)| k_id == id)
            .collect();
        for (h, k_id) in matching_region {
            if inner.remove_region_entry(h, k_id).is_some() {
                evicted += 1;
            }
        }
        let matching_volatile: Vec<(usize, DerivationId)> = inner
            .volatile
            .keys()
            .copied()
            .filter(|&(_, k_id)| k_id == id)
            .collect();
        for (ptr, k_id) in matching_volatile {
            if inner.remove_volatile_entry(ptr, k_id).is_some() {
                evicted += 1;
            }
        }
        drop(guard);
        if evicted > 0 {
            self.evictions.fetch_add(evicted as u64, Ordering::Relaxed);
        }
        evicted
    }

    fn get_or_compute<F, E>(
        &self,
        region_hash: TreeHash,
        id: DerivationId,
        compute: F,
    ) -> Result<(Arc<V>, bool), E>
    where
        F: FnOnce() -> Result<V, E>,
    {
        self.get_or_compute_internal(MemoKey::Region(region_hash, id), None, None, compute)
    }

    /// Zero-hashing fast path for hot volatile [`ProtoArc`] roots, automatically promoting to
    /// content-addressed `(TreeHash, DerivationId)` whenever `arc.cached_tree_hash()` is present.
    fn memoize_for_arc<F, E>(
        &self,
        arc: &ProtoArc,
        id: DerivationId,
        compute: F,
    ) -> Result<(Arc<V>, bool), E>
    where
        F: FnOnce() -> Result<V, E>,
    {
        let ptr = Arc::as_ptr(arc.root()) as usize;
        if let Some(root_hash) = arc.cached_tree_hash() {
            self.get_or_compute_internal(
                MemoKey::Region(root_hash, id),
                Some((ptr, id)),
                None,
                compute,
            )
        } else {
            self.get_or_compute_internal(
                MemoKey::Volatile(ptr, id),
                None,
                Some(Arc::downgrade(arc.root())),
                compute,
            )
        }
    }

    fn get_or_compute_internal<F, E>(
        &self,
        key: MemoKey,
        promote_from_volatile: Option<(usize, DerivationId)>,
        weak: Option<Weak<ProtoNode>>,
        compute: F,
    ) -> Result<(Arc<V>, bool), E>
    where
        F: FnOnce() -> Result<V, E>,
    {
        let mut compute = Some(compute);
        loop {
            enum Action<V> {
                Disabled,
                Hit(Arc<V>),
                Wait(Arc<InFlightSlot<V>>),
                Compute(Arc<InFlightSlot<V>>),
            }

            let mut swept_now = 0u64;
            let mut evicted_now = 0u64;
            let mut oversize_now = false;

            let action = {
                let mut inner = self.inner.lock().unwrap_or_else(|p| p.into_inner());
                let is_pinned =
                    matches!(key, MemoKey::Region(h, _) if inner.pinned.contains_key(&h));
                if inner.policy.is_disabled() && !is_pinned {
                    Action::Disabled
                } else {
                    let tick = inner.next_tick();
                    match key {
                        MemoKey::Region(h, id) => {
                            if let Some(entry) = inner.entries.get_mut(&(h, id)) {
                                let old_tick = entry.1;
                                entry.1 = tick;
                                let val = Arc::clone(&entry.0);
                                if !is_pinned && inner.lru_index_populated {
                                    inner.unpinned_region_lru.remove(&old_tick);
                                    inner.unpinned_region_lru.insert(tick, (h, id));
                                }
                                Action::Hit(val)
                            } else if let Some(vkey) = promote_from_volatile
                                && let Some(ventry) = inner.remove_volatile_entry(vkey.0, vkey.1)
                            {
                                if ventry.weak.strong_count() > 0 {
                                    let val = Arc::clone(&ventry.value);
                                    let (ev, sw, ov) = inner.insert_keyed(
                                        key,
                                        None,
                                        Arc::clone(&val),
                                        ventry.weight,
                                    );
                                    evicted_now += ev;
                                    swept_now += sw;
                                    oversize_now = ov;
                                    Action::Hit(val)
                                } else {
                                    swept_now += 1;
                                    if let Some(slot) = inner.inflight.get(&key).or_else(|| {
                                        inner.inflight.get(&MemoKey::Volatile(vkey.0, vkey.1))
                                    }) {
                                        Action::Wait(Arc::clone(slot))
                                    } else {
                                        let slot = Arc::new(InFlightSlot::new());
                                        inner.inflight.insert(key, Arc::clone(&slot));
                                        Action::Compute(slot)
                                    }
                                }
                            } else if let Some(slot) = inner.inflight.get(&key).or_else(|| {
                                promote_from_volatile.and_then(|vkey| {
                                    inner.inflight.get(&MemoKey::Volatile(vkey.0, vkey.1))
                                })
                            }) {
                                Action::Wait(Arc::clone(slot))
                            } else {
                                let slot = Arc::new(InFlightSlot::new());
                                inner.inflight.insert(key, Arc::clone(&slot));
                                Action::Compute(slot)
                            }
                        }
                        MemoKey::Volatile(ptr, id) => {
                            let dead = inner
                                .volatile
                                .get(&(ptr, id))
                                .is_some_and(|e| e.weak.strong_count() == 0);
                            if dead && inner.remove_volatile_entry(ptr, id).is_some() {
                                swept_now += 1;
                            }
                            if let Some(entry) = inner.volatile.get_mut(&(ptr, id)) {
                                let old_tick = entry.tick;
                                entry.tick = tick;
                                let val = Arc::clone(&entry.value);
                                inner.volatile_lru.remove(&old_tick);
                                inner.volatile_lru.insert(tick, (ptr, id));
                                Action::Hit(val)
                            } else if let Some(slot) = inner.inflight.get(&key) {
                                Action::Wait(Arc::clone(slot))
                            } else {
                                let slot = Arc::new(InFlightSlot::new());
                                inner.inflight.insert(key, Arc::clone(&slot));
                                Action::Compute(slot)
                            }
                        }
                    }
                }
            };

            if evicted_now > 0 {
                self.evictions.fetch_add(evicted_now, Ordering::Relaxed);
            }
            if swept_now > 0 {
                self.dead_sweeps.fetch_add(swept_now, Ordering::Relaxed);
            }
            if oversize_now {
                self.oversize_skips.fetch_add(1, Ordering::Relaxed);
            }

            match action {
                Action::Disabled => {
                    self.misses.fetch_add(1, Ordering::Relaxed);
                    let f = compute
                        .take()
                        .expect("compute closure invoked at most once");
                    return Ok((Arc::new(f()?), false));
                }
                Action::Hit(val) => {
                    self.hits.fetch_add(1, Ordering::Relaxed);
                    return Ok((val, true));
                }
                Action::Wait(slot) => {
                    let st = slot.state.lock().unwrap_or_else(|p| p.into_inner());
                    let st = slot
                        .cvar
                        .wait_while(st, |outcome| matches!(outcome, InFlightOutcome::Pending))
                        .unwrap_or_else(|p| p.into_inner());
                    match &*st {
                        InFlightOutcome::Ready(val) => {
                            let val = Arc::clone(val);
                            drop(st);
                            self.hits.fetch_add(1, Ordering::Relaxed);
                            self.coalesced.fetch_add(1, Ordering::Relaxed);
                            return Ok((val, true));
                        }
                        InFlightOutcome::Failed => {
                            // Leader errored or panicked; loop cleanly to re-check cache or
                            // elect a new leader without deadlocking.
                            continue;
                        }
                        InFlightOutcome::Pending => unreachable!("wait_while exited while Pending"),
                    }
                }
                Action::Compute(slot) => {
                    self.misses.fetch_add(1, Ordering::Relaxed);
                    let mut guard = InFlightGuard {
                        store: self,
                        key,
                        slot: Arc::clone(&slot),
                        completed: false,
                    };
                    let f = compute
                        .take()
                        .expect("compute closure invoked at most once per leader");
                    match f() {
                        Ok(val) => {
                            let weight = (self.weigher)(&val);
                            let arc_val = Arc::new(val);
                            // Atomically publish into cache and remove from `inflight` before
                            // waking waiters so no concurrent caller can miss both.
                            let (evicted, swept, oversize) = {
                                let mut inner =
                                    self.inner.lock().unwrap_or_else(|p| p.into_inner());
                                if inner
                                    .inflight
                                    .get(&key)
                                    .is_some_and(|s| Arc::ptr_eq(s, &slot))
                                {
                                    inner.inflight.remove(&key);
                                }
                                inner.insert_keyed(key, weak.clone(), Arc::clone(&arc_val), weight)
                            };
                            if evicted > 0 {
                                self.evictions.fetch_add(evicted, Ordering::Relaxed);
                            }
                            if swept > 0 {
                                self.dead_sweeps.fetch_add(swept, Ordering::Relaxed);
                            }
                            if oversize {
                                self.oversize_skips.fetch_add(1, Ordering::Relaxed);
                            }
                            {
                                let mut st = slot.state.lock().unwrap_or_else(|p| p.into_inner());
                                *st = InFlightOutcome::Ready(Arc::clone(&arc_val));
                                slot.cvar.notify_all();
                            }
                            guard.completed = true;
                            return Ok((arc_val, false));
                        }
                        Err(err) => {
                            // Dropping `guard` removes the in-flight slot, marks it `Failed`,
                            // and wakes all waiting threads cleanly.
                            drop(guard);
                            return Err(err);
                        }
                    }
                }
            }
        }
    }
}

struct InFlightGuard<'a, V> {
    store: &'a RegionMemoStore<V>,
    key: MemoKey,
    slot: Arc<InFlightSlot<V>>,
    completed: bool,
}

impl<V> Drop for InFlightGuard<'_, V> {
    fn drop(&mut self) {
        if !self.completed {
            {
                let mut inner = self.store.inner.lock().unwrap_or_else(|p| p.into_inner());
                if inner
                    .inflight
                    .get(&self.key)
                    .is_some_and(|s| Arc::ptr_eq(s, &self.slot))
                {
                    inner.inflight.remove(&self.key);
                }
            }
            let mut st = self.slot.state.lock().unwrap_or_else(|p| p.into_inner());
            *st = InFlightOutcome::Failed;
            self.slot.cvar.notify_all();
        }
    }
}

impl<V> Clone for RegionMemoStore<V> {
    fn clone(&self) -> Self {
        let inner = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        let cloned_inner = RegionMemoInner {
            entries: inner
                .entries
                .iter()
                .map(|(&k, (v, tick, w))| (k, (Arc::clone(v), *tick, *w)))
                .collect(),
            volatile: inner
                .volatile
                .iter()
                .map(|(&k, e)| {
                    (
                        k,
                        VolatileEntry {
                            weak: e.weak.clone(),
                            value: Arc::clone(&e.value),
                            tick: e.tick,
                            weight: e.weight,
                        },
                    )
                })
                .collect(),
            unpinned_region_lru: inner.unpinned_region_lru.clone(),
            lru_index_populated: inner.lru_index_populated,
            volatile_lru: inner.volatile_lru.clone(),
            root_index: inner.root_index.clone(),
            root_index_populated: inner.root_index_populated,
            inflight: HashMap::new(),
            cut_pins: inner.cut_pins.clone(),
            pinned: inner.pinned.clone(),
            pinned_entries: inner.pinned_entries,
            unpinned_entries: inner.unpinned_entries,
            pinned_bytes_resident: inner.pinned_bytes_resident,
            unpinned_bytes_resident: inner.unpinned_bytes_resident,
            volatile_sweep_cursor: inner.volatile_sweep_cursor,
            clock: inner.clock,
            policy: inner.policy,
        };
        drop(inner);
        Self {
            inner: Mutex::new(cloned_inner),
            weigher: Arc::clone(&self.weigher),
            hits: AtomicU64::new(self.hits()),
            misses: AtomicU64::new(self.misses()),
            coalesced: AtomicU64::new(self.coalesced()),
            evictions: AtomicU64::new(self.evictions()),
            oversize_skips: AtomicU64::new(self.oversize_skips()),
            dead_sweeps: AtomicU64::new(self.dead_sweeps()),
        }
    }
}

impl<V: std::fmt::Debug> std::fmt::Debug for RegionMemoStore<V> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let inner = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        f.debug_struct("RegionMemoStore")
            .field("entries", &inner.entries.len())
            .field("volatile", &inner.volatile.len())
            .field("inflight", &inner.inflight.len())
            .field("pinned_entries", &inner.pinned_entries)
            .field("unpinned_entries", &inner.unpinned_entries)
            .field("bytes_resident", &inner.bytes_resident())
            .field("pinned_bytes_resident", &inner.pinned_bytes_resident)
            .field("unpinned_bytes_resident", &inner.unpinned_bytes_resident)
            .field("policy", &inner.policy)
            .field("hits", &self.hits())
            .field("misses", &self.misses())
            .field("coalesced", &self.coalesced())
            .field("evictions", &self.evictions())
            .field("oversize_skips", &self.oversize_skips())
            .field("dead_sweeps", &self.dead_sweeps())
            .finish()
    }
}

/// Side-by-side read-only cache of derived views keyed by `(subtree_root, DerivationId)`,
/// `(region_hash, DerivationId)`, or unhashed volatile `(Weak<ProtoNode>, DerivationId)`, with
/// cut-bound retention pins, unified entry/byte capacity eviction, and concurrent singleflight
/// coalescing.
///
/// Because content-addressed keys are canonical [`TreeHash`]es, unchanged subtrees across forks —
/// as well as divergent forks that reconverge on the same `region_hash(RX ∪ RO ∪ R_f)` — share
/// derived values automatically without storing derived representations inside canonical
/// `ProtoNode`s. For volatile simulation trees whose SHA-256 hash has not been computed yet,
/// [`Self::memoize_for_arc`] keys by live `Arc<ProtoNode>` identity with zero hashing and
/// promotes entries transparently if `tree_hash()` is later computed.
pub struct DerivedCache<V> {
    entries: HashMap<(TreeHash, DerivationId), (V, u64)>,
    /// Cut ID -> set of roots retained by that cut.
    cut_pins: HashMap<u64, BTreeSet<TreeHash>>,
    /// Root -> refcount of live cuts pinning it.
    root_pin_counts: HashMap<TreeHash, usize>,
    max_entries: Option<usize>,
    clock: u64,
    hits: u64,
    misses: u64,
    evictions: u64,
    region_store: RegionMemoStore<V>,
}

impl<V: std::fmt::Debug> std::fmt::Debug for DerivedCache<V> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DerivedCache")
            .field("entries", &self.entries)
            .field("cut_pins", &self.cut_pins)
            .field("root_pin_counts", &self.root_pin_counts)
            .field("max_entries", &self.max_entries)
            .field("clock", &self.clock)
            .field("hits", &self.hits)
            .field("misses", &self.misses)
            .field("evictions", &self.evictions)
            .field("region_store", &self.region_store)
            .finish()
    }
}

impl<V: Clone> Clone for DerivedCache<V> {
    fn clone(&self) -> Self {
        Self {
            entries: self.entries.clone(),
            cut_pins: self.cut_pins.clone(),
            root_pin_counts: self.root_pin_counts.clone(),
            max_entries: self.max_entries,
            clock: self.clock,
            hits: self.hits,
            misses: self.misses,
            evictions: self.evictions,
            region_store: self.region_store.clone(),
        }
    }
}

impl<V> Default for DerivedCache<V> {
    fn default() -> Self {
        Self::new()
    }
}

impl<V: CacheWeight> DerivedCache<V> {
    /// Create a [`DerivedCache`] governed by `policy` using [`CacheWeight::cache_weight_bytes`]
    /// to account for retained payload bytes.
    pub fn with_policy(policy: DerivedCachePolicy) -> Self {
        Self::with_policy_and_weigher(policy, |v: &V| v.cache_weight_bytes())
    }
}

impl<V> DerivedCache<V> {
    /// Create an unbounded derived-view cache.
    pub fn new() -> Self {
        Self {
            entries: HashMap::new(),
            cut_pins: HashMap::new(),
            root_pin_counts: HashMap::new(),
            max_entries: None,
            clock: 0,
            hits: 0,
            misses: 0,
            evictions: 0,
            region_store: RegionMemoStore::new(DerivedCachePolicy::unbounded(), Arc::new(|_| 0)),
        }
    }

    /// Create a derived-view cache that automatically evicts least-recently-used **unpinned**
    /// entries whenever total resident entries would exceed `max_entries`
    /// (`CacheBudgetScope::TotalResident`). Pinned roots are never evicted while any live Cut
    /// pins them.
    ///
    /// For separate unpinned eviction budgets and byte accounting, prefer
    /// [`Self::with_policy`] or [`Self::with_policy_and_weigher`].
    pub fn with_max_entries(max_entries: usize) -> Self {
        Self {
            max_entries: Some(max_entries),
            region_store: RegionMemoStore::new(
                DerivedCachePolicy::with_max_entries(max_entries)
                    .with_scope(CacheBudgetScope::TotalResident),
                Arc::new(|_| 0),
            ),
            ..Self::new()
        }
    }

    /// Create a [`DerivedCache`] governed by `policy` with a custom payload weight function
    /// (for example `|any| any.type_url.len() + any.value.len()` for protobuf `Any` values).
    pub fn with_policy_and_weigher(
        policy: DerivedCachePolicy,
        weigher: impl Fn(&V) -> usize + Send + Sync + 'static,
    ) -> Self {
        Self {
            max_entries: policy.max_entries,
            region_store: RegionMemoStore::new(policy, Arc::new(weigher)),
            ..Self::new()
        }
    }

    /// Current retention policy governing the shared memo store.
    pub fn policy(&self) -> DerivedCachePolicy {
        self.region_store.policy()
    }

    /// Update the retention policy on the shared memo store, immediately sweeping dead volatile
    /// entries and evicting unpinned entries if the new limits are tighter.
    pub fn set_policy(&self, policy: DerivedCachePolicy) {
        self.region_store.set_policy(policy);
    }

    /// Pin `root` under `cut_id` so derived entries for `root` remain retained while `cut_id`
    /// is alive.
    pub fn pin_cut(&mut self, cut_id: u64, root: TreeHash) {
        let roots = self.cut_pins.entry(cut_id).or_default();
        if roots.insert(root) {
            *self.root_pin_counts.entry(root).or_insert(0) += 1;
            self.region_store.pin_cut(cut_id, root);
        }
    }

    /// Thread-safe `&self` counterpart to [`Self::pin_cut`] for shared `Arc<DerivedCache<V>>`
    /// hosts operating on the region/arc memo store.
    pub fn pin_cut_shared(&self, cut_id: u64, root: TreeHash) {
        self.region_store.pin_cut(cut_id, root);
    }

    /// Release `cut_id` and automatically reclaim cached derived entries for any root that is
    /// no longer pinned by any remaining Cut. Returns the number of evicted cache entries.
    pub fn release_cut(&mut self, cut_id: u64) -> usize {
        let mut evicted = 0usize;
        if let Some(roots) = self.cut_pins.remove(&cut_id) {
            let mut unpinned_roots = BTreeSet::new();
            for r in &roots {
                if let Some(count) = self.root_pin_counts.get_mut(r) {
                    *count = count.saturating_sub(1);
                    if *count == 0 {
                        self.root_pin_counts.remove(r);
                        unpinned_roots.insert(*r);
                    }
                }
            }
            if !unpinned_roots.is_empty() {
                let before = self.entries.len();
                self.entries
                    .retain(|(root, _), _| !unpinned_roots.contains(root));
                evicted = before - self.entries.len();
                self.evictions += evicted as u64;
            }
        }
        let region_evicted = self.region_store.release_cut(cut_id);
        evicted + region_evicted
    }

    /// Thread-safe `&self` counterpart to [`Self::release_cut`] for shared `Arc<DerivedCache<V>>`
    /// hosts.
    pub fn release_cut_shared(&self, cut_id: u64) -> usize {
        self.region_store.release_cut(cut_id)
    }

    /// Reclaim every cached entry whose `TreeHash` is not currently pinned by any Cut.
    pub fn reclaim_unpinned(&mut self) -> usize {
        let before = self.entries.len();
        self.entries
            .retain(|(root, _), _| self.root_pin_counts.contains_key(root));
        let evicted = before - self.entries.len();
        self.evictions += evicted as u64;
        let region_evicted = self.region_store.reclaim_unpinned();
        evicted + region_evicted
    }

    /// Thread-safe `&self` counterpart to [`Self::reclaim_unpinned`] for shared
    /// `Arc<DerivedCache<V>>` hosts.
    pub fn reclaim_unpinned_shared(&self) -> usize {
        self.region_store.reclaim_unpinned()
    }

    /// Sweep retired unhashed volatile entries whose `Weak<ProtoNode>` is dead (`strong_count == 0`).
    pub fn sweep_dead_volatile(&self) -> usize {
        self.region_store.sweep_dead_volatile()
    }

    /// Number of distinct roots currently pinned by at least one live Cut.
    pub fn pinned_root_count(&self) -> usize {
        self.root_pin_counts
            .len()
            .max(self.region_store.pinned_root_count())
    }

    /// Number of cached entries across legacy, content-addressed region, and volatile root tables.
    pub fn len(&self) -> usize {
        self.entries.len() + self.region_store.total_len()
    }

    /// Returns `true` when all cache tables are empty.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty() && self.region_store.is_empty()
    }

    /// Cumulative cache hit count (including region-hash hits, volatile hits, and singleflight
    /// coalesces).
    pub fn hits(&self) -> u64 {
        self.hits + self.region_store.hits()
    }

    /// Cumulative cache miss count (including region-hash and volatile misses).
    pub fn misses(&self) -> u64 {
        self.misses + self.region_store.misses()
    }

    /// Cumulative cache eviction count (capacity evictions + cut/derivation reclamations).
    pub fn evictions(&self) -> u64 {
        self.evictions + self.region_store.evictions()
    }

    /// Cumulative computed entries skipped because their weight exceeded `policy.max_bytes`.
    pub fn oversize_skips(&self) -> u64 {
        self.region_store.oversize_skips()
    }

    /// Cumulative dead volatile `Weak<ProtoNode>` entries swept automatically.
    pub fn dead_sweeps(&self) -> u64 {
        self.region_store.dead_sweeps()
    }

    /// Total weighted payload bytes currently resident in the shared memo store
    /// (`pinned_bytes_resident() + unpinned_bytes_resident()`).
    pub fn bytes_resident(&self) -> usize {
        self.region_store.bytes_resident()
    }

    /// Weighted payload bytes held under active Cut pins (guaranteed retention).
    pub fn pinned_bytes_resident(&self) -> usize {
        self.region_store.pinned_bytes_resident()
    }

    /// Weighted payload bytes held in the evictable unpinned pool.
    pub fn unpinned_bytes_resident(&self) -> usize {
        self.region_store.unpinned_bytes_resident()
    }

    /// Retained entries currently protected by at least one live Cut pin.
    pub fn pinned_entries(&self) -> usize {
        let legacy_pinned = self
            .entries
            .keys()
            .filter(|(root, _)| self.root_pin_counts.contains_key(root))
            .count();
        legacy_pinned + self.region_store.pinned_entries()
    }

    /// Retained entries currently subject to unpinned eviction policy.
    pub fn unpinned_entries(&self) -> usize {
        let legacy_unpinned = self
            .entries
            .keys()
            .filter(|(root, _)| !self.root_pin_counts.contains_key(root))
            .count();
        legacy_unpinned + self.region_store.unpinned_entries()
    }

    /// Number of content-addressed entries currently stored in the shared region-hash memo table.
    pub fn region_len(&self) -> usize {
        self.region_store.len()
    }

    /// Number of unhashed volatile entries currently stored in the shared memo table.
    pub fn volatile_len(&self) -> usize {
        self.region_store.volatile_len()
    }

    /// Cumulative region-hash / shared memo hit count (including singleflight coalesced waits).
    pub fn region_hits(&self) -> u64 {
        self.region_store.hits()
    }

    /// Cumulative region-hash / shared memo miss count.
    pub fn region_misses(&self) -> u64 {
        self.region_store.misses()
    }

    /// Cumulative number of concurrent waiters coalesced onto an in-flight computation.
    pub fn region_coalesced(&self) -> u64 {
        self.region_store.coalesced()
    }

    /// Snapshot unified retention and hit/miss/eviction statistics.
    pub fn stats(&self) -> DerivedCacheStats {
        let region_entries = self.region_store.len();
        let volatile_entries = self.region_store.volatile_len();
        let pinned_bytes_resident = self.region_store.pinned_bytes_resident();
        let unpinned_bytes_resident = self.region_store.unpinned_bytes_resident();
        DerivedCacheStats {
            entries: self.entries.len() + region_entries + volatile_entries,
            region_entries,
            volatile_entries,
            pinned_roots: self.pinned_root_count(),
            pinned_entries: self.pinned_entries(),
            unpinned_entries: self.unpinned_entries(),
            bytes_resident: pinned_bytes_resident.saturating_add(unpinned_bytes_resident),
            pinned_bytes_resident,
            unpinned_bytes_resident,
            hits: self.hits(),
            misses: self.misses(),
            coalesced: self.region_store.coalesced(),
            evictions: self.evictions(),
            oversize_skips: self.region_store.oversize_skips(),
            dead_sweeps: self.region_store.dead_sweeps(),
        }
    }

    /// Look up a cached value by its canonical `region_hash` (`&self`, thread-safe).
    pub fn get_by_region(&self, region_hash: TreeHash) -> Option<Arc<V>> {
        self.region_store
            .get(region_hash, DEFAULT_REGION_DERIVATION)
    }

    /// Look up a cached value by `(region_hash, id)` (`&self`, thread-safe).
    pub fn get_by_region_for(&self, region_hash: TreeHash, id: DerivationId) -> Option<Arc<V>> {
        self.region_store.get(region_hash, id)
    }

    /// Insert or overwrite a cached value by its canonical `region_hash` (`&self`, thread-safe).
    pub fn insert_by_region(&self, region_hash: TreeHash, value: Arc<V>) {
        self.region_store
            .insert(region_hash, DEFAULT_REGION_DERIVATION, value);
    }

    /// Insert or overwrite a cached value by `(region_hash, id)` (`&self`, thread-safe).
    pub fn insert_by_region_for(&self, region_hash: TreeHash, id: DerivationId, value: Arc<V>) {
        self.region_store.insert(region_hash, id, value);
    }

    /// Remove a cached value by its canonical `region_hash` (`&self`, thread-safe).
    pub fn remove_by_region(&self, region_hash: TreeHash) -> Option<Arc<V>> {
        self.region_store
            .remove(region_hash, DEFAULT_REGION_DERIVATION)
    }

    /// Remove a cached value by `(region_hash, id)` (`&self`, thread-safe).
    pub fn remove_by_region_for(&self, region_hash: TreeHash, id: DerivationId) -> Option<Arc<V>> {
        self.region_store.remove(region_hash, id)
    }

    /// Return the cached `Arc<V>` for `region_hash`, or run `compute` once across all
    /// concurrent callers requesting the same `region_hash` (singleflight coalescing).
    ///
    /// Returns `Ok((value, was_cache_hit))` where `was_cache_hit` is `false` for the single
    /// leader thread that executed `compute` and `true` for cached hits and coalesced waiters
    /// (all receiving `Arc::ptr_eq`-identical handles).
    ///
    /// If `compute` returns `Err(e)` or unwinds with a panic, the in-flight slot is cleaned up
    /// via a RAII guard and all waiting threads are woken so no caller ever deadlocks.
    pub fn get_or_compute_by_region<F, E>(
        &self,
        region_hash: TreeHash,
        compute: F,
    ) -> Result<(Arc<V>, bool), E>
    where
        F: FnOnce() -> Result<V, E>,
    {
        self.region_store
            .get_or_compute(region_hash, DEFAULT_REGION_DERIVATION, compute)
    }

    /// Multi-derivation counterpart to [`Self::get_or_compute_by_region`], keying a single shared
    /// [`DerivedCache`] by `(region_hash, id)` so multiple schemas, encoding schemes, and
    /// projections coexist safely with singleflight coalescing.
    pub fn get_or_compute_by_region_for<F, E>(
        &self,
        region_hash: TreeHash,
        id: DerivationId,
        compute: F,
    ) -> Result<(Arc<V>, bool), E>
    where
        F: FnOnce() -> Result<V, E>,
    {
        self.region_store.get_or_compute(region_hash, id, compute)
    }

    /// Memoize derivation `id` over `arc` with **zero hashing overhead** on volatile unhashed
    /// trees and automatic cross-fork content-addressed promotion once `arc.cached_tree_hash()`
    /// is populated.
    ///
    /// - When `arc` already has a cached SHA-256 root hash, keys by `(root_hash, id)` in the
    ///   shared content-addressed table (reusing and promoting any prior volatile entry for the
    ///   same `Arc<ProtoNode>` without recomputing).
    /// - When `arc` has not been hashed yet, keys by `(Weak<ProtoNode> address, id)` with
    ///   automatic dead-reference sweeping, singleflight coalescing, and unified LRU/byte policy.
    pub fn memoize_for_arc<F, E>(
        &self,
        arc: &ProtoArc,
        id: DerivationId,
        compute: F,
    ) -> Result<(Arc<V>, bool), E>
    where
        F: FnOnce() -> Result<V, E>,
    {
        self.region_store.memoize_for_arc(arc, id, compute)
    }

    /// Compute `arc.region_hash(demand_mask)` and memoize `compute` under that single canonical
    /// digest with concurrent singleflight coalescing.
    ///
    /// Models Harvard Stele closures (`ClosureDigest = region_hash(RX_reachable ∪ RO_reachable)`)
    /// composed with input demand `R_f` as one unified `region_hash(RX ∪ RO ∪ R_f)`.
    /// Returns `Ok((value, was_cache_hit, region_hash))`.
    pub fn memoize_for_mask<F, E>(
        &self,
        arc: &ProtoArc,
        demand_mask: &RegionMask,
        compute: F,
    ) -> Result<(Arc<V>, bool, TreeHash), MemoizeError<E>>
    where
        F: FnOnce() -> Result<V, E>,
    {
        self.memoize_derivation_for_mask_with_alg(
            arc,
            demand_mask,
            DEFAULT_REGION_DERIVATION,
            &Sha256Alg::new(),
            compute,
        )
    }

    /// Algorithm-generic version of [`Self::memoize_for_mask`].
    pub fn memoize_for_mask_with_alg<F, E>(
        &self,
        arc: &ProtoArc,
        demand_mask: &RegionMask,
        alg: &dyn HasherAlg,
        compute: F,
    ) -> Result<(Arc<V>, bool, TreeHash), MemoizeError<E>>
    where
        F: FnOnce() -> Result<V, E>,
    {
        self.memoize_derivation_for_mask_with_alg(
            arc,
            demand_mask,
            DEFAULT_REGION_DERIVATION,
            alg,
            compute,
        )
    }

    /// Multi-derivation version of [`Self::memoize_for_mask`], keying by
    /// `(arc.region_hash(demand_mask), id)`.
    pub fn memoize_derivation_for_mask<F, E>(
        &self,
        arc: &ProtoArc,
        demand_mask: &RegionMask,
        id: DerivationId,
        compute: F,
    ) -> Result<(Arc<V>, bool, TreeHash), MemoizeError<E>>
    where
        F: FnOnce() -> Result<V, E>,
    {
        self.memoize_derivation_for_mask_with_alg(arc, demand_mask, id, &Sha256Alg::new(), compute)
    }

    /// Algorithm-generic multi-derivation version of [`Self::memoize_derivation_for_mask`].
    pub fn memoize_derivation_for_mask_with_alg<F, E>(
        &self,
        arc: &ProtoArc,
        demand_mask: &RegionMask,
        id: DerivationId,
        alg: &dyn HasherAlg,
        compute: F,
    ) -> Result<(Arc<V>, bool, TreeHash), MemoizeError<E>>
    where
        F: FnOnce() -> Result<V, E>,
    {
        let key = arc.region_hash_with_alg(demand_mask, alg)?;
        let (val, hit) = self
            .get_or_compute_by_region_for(key, id, compute)
            .map_err(MemoizeError::Compute)?;
        Ok((val, hit, key))
    }

    /// Cold-tree variant of [`Self::memoize_for_mask`] using [`ProtoArc::region_hash_hydrating`]
    /// so cold routing spines above `demand_mask` are walked without hydrating disjoint siblings
    /// or fully-covered `Cold` boundary leaves.
    pub fn memoize_for_mask_hydrating<F, E>(
        &self,
        arc: &ProtoArc,
        demand_mask: &RegionMask,
        store: &(impl BlockStore + ?Sized),
        opts: &DecodeOptions,
        compute: F,
    ) -> Result<(Arc<V>, bool, TreeHash), MemoizeError<E>>
    where
        F: FnOnce() -> Result<V, E>,
    {
        self.memoize_derivation_for_mask_hydrating_with_alg(
            arc,
            demand_mask,
            DEFAULT_REGION_DERIVATION,
            &Sha256Alg::new(),
            store,
            opts,
            compute,
        )
    }

    /// Algorithm-generic version of [`Self::memoize_for_mask_hydrating`].
    pub fn memoize_for_mask_hydrating_with_alg<F, E>(
        &self,
        arc: &ProtoArc,
        demand_mask: &RegionMask,
        alg: &dyn HasherAlg,
        store: &(impl BlockStore + ?Sized),
        opts: &DecodeOptions,
        compute: F,
    ) -> Result<(Arc<V>, bool, TreeHash), MemoizeError<E>>
    where
        F: FnOnce() -> Result<V, E>,
    {
        self.memoize_derivation_for_mask_hydrating_with_alg(
            arc,
            demand_mask,
            DEFAULT_REGION_DERIVATION,
            alg,
            store,
            opts,
            compute,
        )
    }

    /// Cold-tree multi-derivation variant of [`Self::memoize_derivation_for_mask`].
    pub fn memoize_derivation_for_mask_hydrating<F, E>(
        &self,
        arc: &ProtoArc,
        demand_mask: &RegionMask,
        id: DerivationId,
        store: &(impl BlockStore + ?Sized),
        opts: &DecodeOptions,
        compute: F,
    ) -> Result<(Arc<V>, bool, TreeHash), MemoizeError<E>>
    where
        F: FnOnce() -> Result<V, E>,
    {
        self.memoize_derivation_for_mask_hydrating_with_alg(
            arc,
            demand_mask,
            id,
            &Sha256Alg::new(),
            store,
            opts,
            compute,
        )
    }

    /// Algorithm-generic cold-tree multi-derivation variant of [`Self::memoize_derivation_for_mask`].
    #[allow(clippy::too_many_arguments)]
    pub fn memoize_derivation_for_mask_hydrating_with_alg<F, E>(
        &self,
        arc: &ProtoArc,
        demand_mask: &RegionMask,
        id: DerivationId,
        alg: &dyn HasherAlg,
        store: &(impl BlockStore + ?Sized),
        opts: &DecodeOptions,
        compute: F,
    ) -> Result<(Arc<V>, bool, TreeHash), MemoizeError<E>>
    where
        F: FnOnce() -> Result<V, E>,
    {
        let key = arc.region_hash_hydrating_with_alg(demand_mask, alg, store, opts)?;
        let (val, hit) = self
            .get_or_compute_by_region_for(key, id, compute)
            .map_err(MemoizeError::Compute)?;
        Ok((val, hit, key))
    }

    /// Look up a cached derived value without mutating counters.
    pub fn peek(&self, root: TreeHash, id: DerivationId) -> Option<&V> {
        self.entries.get(&(root, id)).map(|(v, _)| v)
    }

    fn enforce_capacity(&mut self, protect: (TreeHash, DerivationId)) {
        let Some(cap) = self.max_entries else {
            return;
        };
        while self.entries.len() > cap {
            let victim = self
                .entries
                .iter()
                .filter(|&(k, _)| *k != protect && !self.root_pin_counts.contains_key(&k.0))
                .min_by_key(|(_, (_, tick))| *tick)
                .map(|(k, _)| *k);
            let Some(victim_key) = victim else {
                break;
            };
            self.entries.remove(&victim_key);
            self.evictions += 1;
        }
    }

    /// Return the cached derived value for `(root, id)`, computing and inserting it on miss.
    ///
    /// Note: this is a pure side-by-side cache keyed by `(TreeHash, DerivationId)`.
    /// For span-tied zero-copy carry-forward and incremental field invalidation across
    /// byte-range [`crate::PatchTree`] edits, store [`SpanBoundDerived<V>`] entries and call
    /// [`DerivedCache::plan_or_carry_forward`].
    /// Returns `(value_ref, was_cache_hit)`.
    pub fn get_or_compute(
        &mut self,
        root: TreeHash,
        id: DerivationId,
        compute: impl FnOnce() -> V,
    ) -> (&V, bool) {
        self.clock = self.clock.wrapping_add(1);
        let tick = self.clock;
        let key = (root, id);
        if let Some(entry) = self.entries.get_mut(&key) {
            entry.1 = tick;
            self.hits += 1;
            return (&self.entries.get(&key).expect("key checked").0, true);
        }
        self.misses += 1;
        let val = compute();
        self.entries.insert(key, (val, tick));
        self.enforce_capacity(key);
        (&self.entries.get(&key).expect("key inserted").0, false)
    }

    /// Evict every cached entry belonging to `id` across both the legacy table and the shared
    /// region/volatile memo store (for example after `FunctorDemand::release` drops `id`'s
    /// demand to zero).
    pub fn evict_derivation(&mut self, id: DerivationId) -> usize {
        let before = self.entries.len();
        self.entries.retain(|(_, k_id), _| *k_id != id);
        let evicted = before - self.entries.len();
        self.evictions += evicted as u64;
        let region_evicted = self.region_store.evict_derivation(id);
        evicted + region_evicted
    }

    /// Thread-safe `&self` eviction of every entry belonging to `id` in the shared region and
    /// volatile memo store (for example after `FunctorDemand::release` drops `id`'s demand to
    /// zero on a shared `Arc<DerivedCache<V>>`).
    pub fn evict_region_derivation(&self, id: DerivationId) -> usize {
        self.region_store.evict_derivation(id)
    }

    /// Evict a single `(root, id)` entry.
    pub fn remove(&mut self, root: TreeHash, id: DerivationId) -> Option<V> {
        self.entries.remove(&(root, id)).map(|(v, _)| v)
    }

    /// Insert or overwrite a cached entry directly.
    pub fn insert(&mut self, root: TreeHash, id: DerivationId, value: V) {
        self.clock = self.clock.wrapping_add(1);
        let tick = self.clock;
        let key = (root, id);
        self.entries.insert(key, (value, tick));
        self.enforce_capacity(key);
    }
}

/// A derived representation `V` bound to its exact underlying ProtoArc read/shape/per-field
/// span masks (for example populated directly from a `protoarc-view::View`).
///
/// Enables three-tier incremental maintenance across [`crate::PatchTree`] edits:
/// 1. `write_mask ∩ read_mask == ∅` -> **zero-copy carry-forward** of `Arc<V>` onto `new_root`.
/// 2. `write_mask ∩ shape_mask == ∅` -> **incremental field patch** of only the touched derived
///    fields.
/// 3. Otherwise -> **full recompute**.
#[derive(Debug)]
pub struct SpanBoundDerived<V> {
    pub value: Arc<V>,
    /// Whole read region deciding `value` (disjoint writes leave `value` bit-identical).
    pub read_mask: RegionMask,
    /// Structural framing region deciding which fields exist (disjoint writes keep field set).
    pub shape_mask: RegionMask,
    /// Per-derived-field read masks (used to select the exact touched subset on incremental updates).
    pub field_read_masks: BTreeMap<FieldPath, RegionMask>,
}

impl<V> Clone for SpanBoundDerived<V> {
    fn clone(&self) -> Self {
        Self {
            value: Arc::clone(&self.value),
            read_mask: self.read_mask.clone(),
            shape_mask: self.shape_mask.clone(),
            field_read_masks: self.field_read_masks.clone(),
        }
    }
}

/// Outcome of [`DerivedCache::plan_or_carry_forward`] across a tree transition
/// `old_root -> new_root` with write effect `write_mask`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DerivedUpdatePlan {
    /// No cached entry existed for `(old_root, id)`.
    CacheMiss,
    /// `write_mask` was disjoint from `read_mask`: the exact `Arc<V>` was carried forward
    /// to `(new_root, id)` with zero re-decoding or allocation.
    CarriedForward,
    /// `write_mask` was disjoint from `shape_mask`: only the returned derived fields were
    /// touched and need incremental re-decoding.
    IncrementalFields(Vec<FieldPath>),
    /// `write_mask` intersected `shape_mask`: full re-decode is required.
    FullRecompute,
}

impl<V> DerivedCache<SpanBoundDerived<V>> {
    /// Plan (and when possible perform) zero-copy carry-forward of a span-bound derived
    /// representation across a [`crate::PatchTree`] transition `old_root -> new_root`.
    pub fn plan_or_carry_forward(
        &mut self,
        old_root: TreeHash,
        new_root: TreeHash,
        id: DerivationId,
        write_mask: &RegionMask,
    ) -> DerivedUpdatePlan {
        if self.entries.contains_key(&(new_root, id)) {
            self.hits += 1;
            return DerivedUpdatePlan::CarriedForward;
        }
        let Some((prev, _)) = self.entries.get(&(old_root, id)).cloned() else {
            self.misses += 1;
            return DerivedUpdatePlan::CacheMiss;
        };
        if write_mask.is_disjoint(&prev.read_mask) {
            self.hits += 1;
            self.insert(new_root, id, prev);
            return DerivedUpdatePlan::CarriedForward;
        }
        if write_mask.is_disjoint(&prev.shape_mask) {
            let touched: Vec<FieldPath> = prev
                .field_read_masks
                .iter()
                .filter(|(_, r)| !write_mask.is_disjoint(r))
                .map(|(p, _)| p.clone())
                .collect();
            return DerivedUpdatePlan::IncrementalFields(touched);
        }
        DerivedUpdatePlan::FullRecompute
    }
}

/// Incremental abelian-group fold over a map field (`Map` or `Radix16V1` `MerkleMap`)
/// restricted to a [`RegionMask`].
///
/// Additive (`MaskGroup`) folds update in `O(|dirty_keys|)` from `(old_value, new_value)`
/// without rescanning untouched entries.
pub struct IncrementalMapFold;

impl IncrementalMapFold {
    /// Compute the initial group fold over every entry of `field_number` selected by
    /// `read_region`, returning `(accumulator, entries_visited)`.
    pub fn compute_initial<S: MaskGroup>(
        arc: &ProtoArc,
        field_number: u32,
        read_region: &RegionMask,
        extract: impl Fn(&MapKey, &FieldValue, &[ByteRange]) -> S,
    ) -> Result<(S, usize), ArcError> {
        let mut acc = S::zero();
        let mut visited = 0usize;
        let Some(fv) = arc.root().get_field(field_number) else {
            return Ok((acc, 0));
        };
        if !read_region.intersects_field(field_number) {
            return Ok((acc, 0));
        }
        match fv {
            FieldValue::Map(map) => {
                if let Some(keys) = read_region.explicit_map_keys(field_number) {
                    for k in keys {
                        if let Some(v) = map.get(&k) {
                            let ranges =
                                read_region.project_key(field_number, &k).root_byte_ranges();
                            if !ranges.is_empty() {
                                acc.combine_assign(&extract(&k, v, &ranges));
                                visited += 1;
                            }
                        }
                    }
                } else {
                    for (k, v) in map.iter() {
                        let ranges = read_region.project_key(field_number, k).root_byte_ranges();
                        if !ranges.is_empty() {
                            acc.combine_assign(&extract(k, v, &ranges));
                            visited += 1;
                        }
                    }
                }
            }
            FieldValue::MerkleMap(mm) => {
                if let Some(keys) = read_region.explicit_map_keys(field_number) {
                    for k in keys {
                        if let Some(v) = mm.get_checked(&k)? {
                            let ranges =
                                read_region.project_key(field_number, &k).root_byte_ranges();
                            if !ranges.is_empty() {
                                acc.combine_assign(&extract(&k, v, &ranges));
                                visited += 1;
                            }
                        }
                    }
                } else {
                    mm.try_for_each_entry(|k, v| {
                        let ranges = read_region.project_key(field_number, k).root_byte_ranges();
                        if !ranges.is_empty() {
                            acc.combine_assign(&extract(k, v, &ranges));
                            visited += 1;
                        }
                        Ok(())
                    })?;
                }
            }
            _ => return Err(ArcError::NotAMap { field_number }),
        }
        Ok((acc, visited))
    }

    /// Incrementally update `prev_state` from `prev_arc -> next_arc` touching ONLY
    /// `dirty_keys` that fall inside `read_region`, returning `(next_state, keys_updated)`.
    pub fn apply_delta<S: MaskGroup>(
        prev_state: &S,
        prev_arc: &ProtoArc,
        next_arc: &ProtoArc,
        field_number: u32,
        read_region: &RegionMask,
        dirty_keys: &[MapKey],
        extract: impl Fn(&MapKey, &FieldValue, &[ByteRange]) -> S,
    ) -> Result<(S, usize), ArcError> {
        let mut acc = prev_state.clone();
        let mut updated = 0usize;
        if dirty_keys.is_empty() || !read_region.intersects_field(field_number) {
            return Ok((acc, 0));
        }
        fn lookup_map_entry<'a>(
            arc: &'a ProtoArc,
            field_number: u32,
            k: &MapKey,
        ) -> Result<Option<&'a FieldValue>, ArcError> {
            match arc.root().get_field(field_number) {
                None => Ok(None),
                Some(FieldValue::Map(m)) => Ok(m.get(k)),
                Some(FieldValue::MerkleMap(mm)) => mm.get_checked(k),
                Some(_) => Err(ArcError::NotAMap { field_number }),
            }
        }
        let mut seen = BTreeSet::new();
        for k in dirty_keys {
            if !seen.insert(k) {
                continue;
            }
            let ranges = read_region.project_key(field_number, k).root_byte_ranges();
            if ranges.is_empty() {
                continue;
            }
            let old_v = lookup_map_entry(prev_arc, field_number, k)?;
            let new_v = lookup_map_entry(next_arc, field_number, k)?;
            if let Some(ov) = old_v {
                acc.sub_assign(&extract(k, ov, &ranges));
            }
            if let Some(nv) = new_v {
                acc.combine_assign(&extract(k, nv, &ranges));
            }
            updated += 1;
        }
        Ok((acc, updated))
    }
}

// ── Execution Planning & Vectorized Masked Maps ─────────────────────────────

/// Execution strategy chosen by [`ExecutionHint`] based on batch cardinality and slice width.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExecutionStrategy {
    /// Small batch: mutate each selected slice directly without allocating a columnar slab.
    ScalarInPlace,
    /// Medium batch: gather fixed-width slices into one contiguous cache-aligned columnar
    /// buffer, run a tight auto-vectorizable kernel, and scatter back.
    ColumnarBatch,
    /// Large batch: gather into a contiguous columnar buffer, run the kernel in parallel
    /// across `threads` via `std::thread::scope`, and scatter back in parallel.
    ParallelColumnar { threads: usize },
}

/// Strategy tuning parameters for [`masked_map_fixed_bytes`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExecutionHint {
    /// Minimum selected item count to use a contiguous columnar gather/scatter slab.
    pub columnar_threshold: usize,
    /// Minimum selected item count to fan out across worker threads via `std::thread::scope`.
    pub parallel_threshold: usize,
    /// Upper bound on worker thread count for [`ExecutionStrategy::ParallelColumnar`].
    pub max_threads: usize,
    /// Optional forced strategy (useful for deterministic A/B benchmarking and equivalence tests).
    pub force_strategy: Option<ExecutionStrategy>,
}

impl Default for ExecutionHint {
    fn default() -> Self {
        let cores = std::thread::available_parallelism()
            .map(usize::from)
            .unwrap_or(1)
            .clamp(1, 8);
        Self {
            columnar_threshold: 16,
            parallel_threshold: 256,
            max_threads: cores,
            force_strategy: None,
        }
    }
}

impl ExecutionHint {
    /// Force scalar in-place execution (useful as a baseline oracle).
    pub fn scalar() -> Self {
        Self {
            force_strategy: Some(ExecutionStrategy::ScalarInPlace),
            ..Self::default()
        }
    }

    /// Force single-thread columnar batch execution.
    pub fn columnar() -> Self {
        Self {
            force_strategy: Some(ExecutionStrategy::ColumnarBatch),
            ..Self::default()
        }
    }

    /// Force parallel columnar execution with `threads` workers.
    pub fn parallel(threads: usize) -> Self {
        Self {
            force_strategy: Some(ExecutionStrategy::ParallelColumnar {
                threads: threads.max(1),
            }),
            ..Self::default()
        }
    }

    /// Select an [`ExecutionStrategy`] for `item_count` fixed-width slices of `slice_width` bytes.
    pub fn select_strategy(&self, item_count: usize, slice_width: usize) -> ExecutionStrategy {
        if let Some(forced) = self.force_strategy {
            return forced;
        }
        if item_count < self.columnar_threshold || slice_width == 0 {
            return ExecutionStrategy::ScalarInPlace;
        }
        if item_count >= self.parallel_threshold && self.max_threads > 1 {
            return ExecutionStrategy::ParallelColumnar {
                threads: self.max_threads.min(item_count / 32).max(1),
            };
        }
        ExecutionStrategy::ColumnarBatch
    }
}

/// Observability counters returned by [`masked_map_values`] and [`masked_map_fixed_bytes`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MaskedMapStats {
    pub values_visited: usize,
    pub values_modified: usize,
    pub bytes_transformed: usize,
    pub strategy: ExecutionStrategy,
}

/// Apply a shape-preserving value transform strictly to leaves and byte slices selected by
/// `region`, skipping untouched subtrees in `O(1)` and rehashing each modified path once.
///
/// - When `region` selects a whole leaf value, `transform_value` receives `(&path, current_val)`
///   and returns `Some(new_val)` to replace it or `None` to leave it unchanged.
/// - When `region` selects sub-value [`ByteRange`] slices of a `FieldValue::Bytes`,
///   `transform_bytes_slice` is invoked in-place on each selected byte slice (clamped to the
///   buffer's length), leaving bytes outside `region` untouched.
pub fn masked_map_values(
    arc: &ProtoArc,
    region: &RegionMask,
    mut transform_value: impl FnMut(&FieldPath, &FieldValue) -> Option<FieldValue>,
    mut transform_bytes_slice: impl FnMut(&FieldPath, ByteRange, &mut [u8]) -> bool,
) -> Result<(ProtoArc, MaskedMapStats), ArcError> {
    let mut stats = MaskedMapStats {
        values_visited: 0,
        values_modified: 0,
        bytes_transformed: 0,
        strategy: ExecutionStrategy::ScalarInPlace,
    };
    if region.is_empty() {
        return Ok((arc.clone(), stats));
    }
    let mut prefix = Vec::new();
    let next_root = map_node_values(
        arc.root(),
        region,
        &mut prefix,
        &mut transform_value,
        &mut transform_bytes_slice,
        &mut stats,
    )?;
    Ok((ProtoArc::from_node(next_root), stats))
}

fn apply_leaf_transform(
    path: &FieldPath,
    fv: &FieldValue,
    sub_region: &RegionMask,
    transform_value: &mut impl FnMut(&FieldPath, &FieldValue) -> Option<FieldValue>,
    transform_bytes_slice: &mut impl FnMut(&FieldPath, ByteRange, &mut [u8]) -> bool,
    stats: &mut MaskedMapStats,
) -> Option<FieldValue> {
    let byte_ranges = sub_region.root_byte_ranges();
    if byte_ranges.is_empty() {
        return None;
    }
    stats.values_visited += 1;
    if byte_ranges.len() == 1 && byte_ranges[0] == ByteRange::all() {
        if let Some(next) = transform_value(path, fv) {
            if let FieldValue::Bytes(b) = &next {
                stats.bytes_transformed += b.len();
            }
            stats.values_modified += 1;
            return Some(next);
        }
        return None;
    }
    if let FieldValue::Bytes(raw) = fv {
        // Transform each selected slice into a small scratch buffer first so no-op transforms
        // avoid allocating/copying the enclosing `Bytes` buffer.
        let mut buf: Option<Vec<u8>> = None;
        let mut any_changed = false;
        for br in byte_ranges {
            let resolved = br.resolve(raw.len());
            if resolved.is_empty() {
                continue;
            }
            let slice_len = resolved.end - resolved.start;
            if let Some(full) = buf.as_mut() {
                if transform_bytes_slice(
                    path,
                    ByteRange::bounded(resolved.start as u64, resolved.end as u64),
                    &mut full[resolved],
                ) {
                    any_changed = true;
                    stats.bytes_transformed += slice_len;
                }
            } else {
                let mut scratch = raw[resolved.clone()].to_vec();
                if transform_bytes_slice(
                    path,
                    ByteRange::bounded(resolved.start as u64, resolved.end as u64),
                    &mut scratch,
                ) && scratch.as_slice() != &raw[resolved.clone()]
                {
                    let mut full = raw.to_vec();
                    full[resolved].copy_from_slice(&scratch);
                    buf = Some(full);
                    any_changed = true;
                    stats.bytes_transformed += slice_len;
                }
            }
        }
        if any_changed && let Some(full) = buf {
            stats.values_modified += 1;
            return Some(FieldValue::Bytes(Bytes::from(full)));
        }
    }
    None
}

fn map_node_values(
    node: &Arc<ProtoNode>,
    region: &RegionMask,
    prefix: &mut Vec<PathStep>,
    transform_value: &mut impl FnMut(&FieldPath, &FieldValue) -> Option<FieldValue>,
    transform_bytes_slice: &mut impl FnMut(&FieldPath, ByteRange, &mut [u8]) -> bool,
    stats: &mut MaskedMapStats,
) -> Result<Arc<ProtoNode>, ArcError> {
    if region.is_empty() {
        return Ok(Arc::clone(node));
    }
    let mut changed = false;
    let mut new_fields = node.fields().clone();

    for (&field_num, fv) in node.fields() {
        if !region.intersects_field(field_num) {
            continue;
        }
        match fv {
            FieldValue::Message(NodeRef::Hot(child)) => {
                let sub = region.project_field_whole(field_num);
                if sub.is_empty() {
                    continue;
                }
                prefix.push(PathStep::field(field_num));
                let next_child = map_node_values(
                    child,
                    &sub,
                    prefix,
                    transform_value,
                    transform_bytes_slice,
                    stats,
                )?;
                prefix.pop();
                if !Arc::ptr_eq(&next_child, child) {
                    changed = true;
                    new_fields.insert(field_num, FieldValue::Message(NodeRef::Hot(next_child)));
                }
            }
            FieldValue::Repeated(list) => {
                let mut list_changed = false;
                let mut next_list: Vec<FieldValue> = list.iter().cloned().collect();
                let indices: Vec<usize> = match region.explicit_indices(field_number_or(field_num))
                {
                    Some(explicit) => explicit.into_iter().filter(|&i| i < list.len()).collect(),
                    None => (0..list.len()).collect(),
                };
                for idx in indices {
                    let sub = region.project_index(field_num, idx);
                    if sub.is_empty() {
                        continue;
                    }
                    prefix.push(PathStep::index(field_num, idx));
                    let updated = match &list[idx] {
                        FieldValue::Message(NodeRef::Hot(child)) => {
                            let nc = map_node_values(
                                child,
                                &sub,
                                prefix,
                                transform_value,
                                transform_bytes_slice,
                                stats,
                            )?;
                            (!Arc::ptr_eq(&nc, child))
                                .then_some(FieldValue::Message(NodeRef::Hot(nc)))
                        }
                        other => {
                            let path = FieldPath::new(prefix.clone());
                            apply_leaf_transform(
                                &path,
                                other,
                                &sub,
                                transform_value,
                                transform_bytes_slice,
                                stats,
                            )
                        }
                    };
                    prefix.pop();
                    if let Some(nv) = updated {
                        next_list[idx] = nv;
                        list_changed = true;
                    }
                }
                if list_changed {
                    changed = true;
                    new_fields.insert(field_num, FieldValue::Repeated(Arc::from(next_list)));
                }
            }
            FieldValue::Map(map) => {
                let mut map_changed = false;
                let mut next_map = (**map).clone();
                let keys: Vec<MapKey> = match region.explicit_map_keys(field_num) {
                    Some(explicit) => explicit
                        .into_iter()
                        .filter(|k| map.contains_key(k))
                        .collect(),
                    None => map.keys().cloned().collect(),
                };
                for key in keys {
                    let sub = region.project_key(field_num, &key);
                    if sub.is_empty() {
                        continue;
                    }
                    prefix.push(PathStep::key(field_num, key.clone()));
                    let updated = match &map[&key] {
                        FieldValue::Message(NodeRef::Hot(child)) => {
                            let nc = map_node_values(
                                child,
                                &sub,
                                prefix,
                                transform_value,
                                transform_bytes_slice,
                                stats,
                            )?;
                            (!Arc::ptr_eq(&nc, child))
                                .then_some(FieldValue::Message(NodeRef::Hot(nc)))
                        }
                        other => {
                            let path = FieldPath::new(prefix.clone());
                            apply_leaf_transform(
                                &path,
                                other,
                                &sub,
                                transform_value,
                                transform_bytes_slice,
                                stats,
                            )
                        }
                    };
                    prefix.pop();
                    if let Some(nv) = updated {
                        next_map.insert(key, nv);
                        map_changed = true;
                    }
                }
                if map_changed {
                    changed = true;
                    new_fields.insert(field_num, FieldValue::Map(Arc::new(next_map)));
                }
            }
            FieldValue::MerkleMap(mm) => {
                let mut batch: Vec<(MapKey, Option<FieldValue>)> = Vec::new();
                let keys: Vec<MapKey> = match region.explicit_map_keys(field_num) {
                    Some(explicit) => explicit
                        .into_iter()
                        .filter(|k| mm.contains_key(k))
                        .collect(),
                    None => {
                        let mut ks = Vec::with_capacity(mm.len());
                        mm.for_each_entry(|k, _| ks.push(k.clone()));
                        ks
                    }
                };
                for key in keys {
                    let sub = region.project_key(field_num, &key);
                    if sub.is_empty() {
                        continue;
                    }
                    let Some(val) = mm.get(&key) else {
                        continue;
                    };
                    prefix.push(PathStep::key(field_num, key.clone()));
                    let updated = match val {
                        FieldValue::Message(NodeRef::Hot(child)) => {
                            let nc = map_node_values(
                                child,
                                &sub,
                                prefix,
                                transform_value,
                                transform_bytes_slice,
                                stats,
                            )?;
                            (!Arc::ptr_eq(&nc, child))
                                .then_some(FieldValue::Message(NodeRef::Hot(nc)))
                        }
                        other => {
                            let path = FieldPath::new(prefix.clone());
                            apply_leaf_transform(
                                &path,
                                other,
                                &sub,
                                transform_value,
                                transform_bytes_slice,
                                stats,
                            )
                        }
                    };
                    prefix.pop();
                    if let Some(nv) = updated {
                        batch.push((key, Some(nv)));
                    }
                }
                if !batch.is_empty() {
                    changed = true;
                    let next_mm = mm.fork_batch(&batch)?;
                    new_fields.insert(field_num, FieldValue::MerkleMap(Arc::new(next_mm)));
                }
            }
            other => {
                let sub = region.project_field_whole(field_num);
                if sub.is_empty() {
                    continue;
                }
                prefix.push(PathStep::field(field_num));
                let path = FieldPath::new(prefix.clone());
                let updated = apply_leaf_transform(
                    &path,
                    other,
                    &sub,
                    transform_value,
                    transform_bytes_slice,
                    stats,
                );
                prefix.pop();
                if let Some(nv) = updated {
                    changed = true;
                    new_fields.insert(field_num, nv);
                }
            }
        }
    }

    if !changed {
        return Ok(Arc::clone(node));
    }
    Ok(Arc::new(ProtoNode::with_config_and_scheme(
        node.kind(),
        node.mode(),
        node.map_scheme(),
        new_fields,
        node.unknown().to_vec(),
        *node.chunk_config(),
    )?))
}

#[inline]
fn field_number_or(f: u32) -> u32 {
    f
}

// ── Fixed-Layout Multi-Page Vectorized Columnar Kernel ──────────────────────

/// Built-in SIMD-friendly fixed-layout byte kernels operating on contiguous columnar slabs.
pub struct ByteColumnKernels;

impl ByteColumnKernels {
    /// XOR every little-endian `u64` lane in `slab` with `mask` (plus trailing bytes).
    /// Auto-vectorizes cleanly to NEON/AVX2 on contiguous columnar buffers.
    #[inline]
    pub fn xor_u64_le(slab: &mut [u8], mask: u64) {
        let mask_bytes = mask.to_le_bytes();
        let (chunks, rem) = slab.as_chunks_mut::<8>();
        for c in chunks {
            let v = u64::from_le_bytes(*c);
            *c = (v ^ mask).to_le_bytes();
        }
        for (i, b) in rem.iter_mut().enumerate() {
            *b ^= mask_bytes[i];
        }
    }

    /// Wrapping-add `delta` to every little-endian `u64` lane in `slab`.
    #[inline]
    pub fn add_u64_le(slab: &mut [u8], delta: u64) {
        let (chunks, _) = slab.as_chunks_mut::<8>();
        for c in chunks {
            let v = u64::from_le_bytes(*c);
            *c = v.wrapping_add(delta).to_le_bytes();
        }
    }

    /// Affine transform + clamp (`min(v * mul + add, max_val)`) over every little-endian `u32`
    /// lane in `slab`.
    #[inline]
    pub fn scale_clamp_u32_le(slab: &mut [u8], mul: u32, add: u32, max_val: u32) {
        let (chunks, _) = slab.as_chunks_mut::<4>();
        for c in chunks {
            let v = u32::from_le_bytes(*c);
            let next = v.saturating_mul(mul).saturating_add(add).min(max_val);
            *c = next.to_le_bytes();
        }
    }
}

/// Apply a vectorized fixed-layout batch `kernel` to the byte slice `slice_range` (`[start..end)`)
/// across all pages in `field_number` (`map<K, bytes>` inline `Map`, promoted `Radix16V1`
/// `MerkleMap`, or `repeated bytes`) that are covered by `region`.
///
/// - Only pages whose projected `region` covers `slice_range` are touched; excluded pages
///   (e.g., via Möbius `-1` `pages[*][bytes 64..128] \ pages[7][bytes 64..128]`) remain
///   structurally shared with zero copies.
/// - `kernel` receives a contiguous mutable byte slice of length `k * width` containing `k`
///   fixed-width slices packed back-to-back, and runs either in-place, over a single
///   contiguous columnar slab, or in parallel across `std::thread::scope` chunks per `hint`.
/// - The updated `ProtoArc` is guaranteed bit-for-bit identical in `TreeHash` (under every
///   hash algorithm) to applying the same transform one page at a time.
pub fn masked_map_fixed_bytes<F>(
    arc: &ProtoArc,
    field_number: u32,
    region: &RegionMask,
    slice_range: ByteRange,
    hint: ExecutionHint,
    kernel: F,
) -> Result<(ProtoArc, MaskedMapStats), ArcError>
where
    F: Fn(&mut [u8]) + Sync,
{
    let Some(end) = slice_range.end else {
        return Err(ArcError::DecodeBlock(
            "masked_map_fixed_bytes requires a bounded ByteRange [start..end)".to_string(),
        ));
    };
    let start = usize::try_from(slice_range.start)
        .map_err(|_| ArcError::DecodeBlock("byte range start overflow".to_string()))?;
    let end = usize::try_from(end)
        .map_err(|_| ArcError::DecodeBlock("byte range end overflow".to_string()))?;
    if end <= start || region.is_empty() || !region.intersects_field(field_number) {
        return Ok((
            arc.clone(),
            MaskedMapStats {
                values_visited: 0,
                values_modified: 0,
                bytes_transformed: 0,
                strategy: ExecutionStrategy::ScalarInPlace,
            },
        ));
    }
    let width = end - start;
    let Some(fv) = arc.root().get_field(field_number) else {
        return Ok((
            arc.clone(),
            MaskedMapStats {
                values_visited: 0,
                values_modified: 0,
                bytes_transformed: 0,
                strategy: ExecutionStrategy::ScalarInPlace,
            },
        ));
    };

    let covers_slice = |sub: &RegionMask| {
        sub.root_byte_ranges()
            .into_iter()
            .any(|br| br.covers(slice_range))
    };

    match fv {
        FieldValue::MerkleMap(mm) => {
            let mut selected: Vec<(MapKey, Bytes)> = Vec::new();
            if let Some(explicit) = region.explicit_map_keys(field_number) {
                for key in explicit {
                    if !covers_slice(&region.project_key(field_number, &key)) {
                        continue;
                    }
                    if let Some(FieldValue::Bytes(b)) = mm.get(&key)
                        && b.len() >= end
                    {
                        selected.push((key, b.clone()));
                    }
                }
            } else {
                mm.for_each_entry(|key, val| {
                    if !covers_slice(&region.project_key(field_number, key)) {
                        return;
                    }
                    if let FieldValue::Bytes(b) = val
                        && b.len() >= end
                    {
                        selected.push((key.clone(), b.clone()));
                    }
                });
            }

            let count = selected.len();
            let strategy = hint.select_strategy(count, width);
            if count == 0 {
                return Ok((
                    arc.clone(),
                    MaskedMapStats {
                        values_visited: 0,
                        values_modified: 0,
                        bytes_transformed: 0,
                        strategy,
                    },
                ));
            }

            let updated_bytes = run_fixed_bytes_kernel(&selected, start, end, strategy, &kernel);
            let mut batch: Vec<(MapKey, Option<FieldValue>)> = Vec::with_capacity(count);
            let mut modified = 0usize;
            for ((key, orig), next_b) in selected.into_iter().zip(updated_bytes) {
                if next_b != orig {
                    modified += 1;
                    batch.push((key, Some(FieldValue::Bytes(next_b))));
                }
            }

            if batch.is_empty() {
                return Ok((
                    arc.clone(),
                    MaskedMapStats {
                        values_visited: count,
                        values_modified: 0,
                        bytes_transformed: 0,
                        strategy,
                    },
                ));
            }
            let next_mm = mm.fork_batch(&batch)?;
            if let ExecutionStrategy::ParallelColumnar { threads } = strategy {
                let _ = next_mm.warm_hashes_parallel(&Sha256Alg::new(), threads)?;
            }
            let mut new_fields = arc.root().fields().clone();
            new_fields.insert(field_number, FieldValue::MerkleMap(Arc::new(next_mm)));
            let next_node = Arc::new(ProtoNode::with_config_and_scheme(
                arc.root().kind(),
                arc.root().mode(),
                arc.root().map_scheme(),
                new_fields,
                arc.root().unknown().to_vec(),
                *arc.root().chunk_config(),
            )?);
            Ok((
                ProtoArc::from_node(next_node),
                MaskedMapStats {
                    values_visited: count,
                    values_modified: modified,
                    bytes_transformed: modified * width,
                    strategy,
                },
            ))
        }
        FieldValue::Map(map) => {
            let mut selected: Vec<(MapKey, Bytes)> = Vec::new();
            if let Some(explicit) = region.explicit_map_keys(field_number) {
                for key in explicit {
                    if !covers_slice(&region.project_key(field_number, &key)) {
                        continue;
                    }
                    if let Some(FieldValue::Bytes(b)) = map.get(&key)
                        && b.len() >= end
                    {
                        selected.push((key, b.clone()));
                    }
                }
            } else {
                for (key, val) in map.iter() {
                    if !covers_slice(&region.project_key(field_number, key)) {
                        continue;
                    }
                    if let FieldValue::Bytes(b) = val
                        && b.len() >= end
                    {
                        selected.push((key.clone(), b.clone()));
                    }
                }
            }

            let count = selected.len();
            let strategy = hint.select_strategy(count, width);
            if count == 0 {
                return Ok((
                    arc.clone(),
                    MaskedMapStats {
                        values_visited: 0,
                        values_modified: 0,
                        bytes_transformed: 0,
                        strategy,
                    },
                ));
            }

            let updated_bytes = run_fixed_bytes_kernel(&selected, start, end, strategy, &kernel);
            let mut next_map = (**map).clone();
            let mut modified = 0usize;
            for ((key, orig), next_b) in selected.into_iter().zip(updated_bytes) {
                if next_b != orig {
                    modified += 1;
                    next_map.insert(key, FieldValue::Bytes(next_b));
                }
            }
            if modified == 0 {
                return Ok((
                    arc.clone(),
                    MaskedMapStats {
                        values_visited: count,
                        values_modified: 0,
                        bytes_transformed: 0,
                        strategy,
                    },
                ));
            }
            let mut new_fields = arc.root().fields().clone();
            new_fields.insert(field_number, FieldValue::Map(Arc::new(next_map)));
            let next_node = Arc::new(ProtoNode::with_config_and_scheme(
                arc.root().kind(),
                arc.root().mode(),
                arc.root().map_scheme(),
                new_fields,
                arc.root().unknown().to_vec(),
                *arc.root().chunk_config(),
            )?);
            Ok((
                ProtoArc::from_node(next_node),
                MaskedMapStats {
                    values_visited: count,
                    values_modified: modified,
                    bytes_transformed: modified * width,
                    strategy,
                },
            ))
        }
        FieldValue::Repeated(list) => {
            let mut selected: Vec<(usize, Bytes)> = Vec::new();
            if let Some(explicit) = region.explicit_indices(field_number) {
                for idx in explicit {
                    if idx >= list.len() || !covers_slice(&region.project_index(field_number, idx))
                    {
                        continue;
                    }
                    if let FieldValue::Bytes(b) = &list[idx]
                        && b.len() >= end
                    {
                        selected.push((idx, b.clone()));
                    }
                }
            } else {
                for (idx, val) in list.iter().enumerate() {
                    if !covers_slice(&region.project_index(field_number, idx)) {
                        continue;
                    }
                    if let FieldValue::Bytes(b) = val
                        && b.len() >= end
                    {
                        selected.push((idx, b.clone()));
                    }
                }
            }

            let count = selected.len();
            let strategy = hint.select_strategy(count, width);
            if count == 0 {
                return Ok((
                    arc.clone(),
                    MaskedMapStats {
                        values_visited: 0,
                        values_modified: 0,
                        bytes_transformed: 0,
                        strategy,
                    },
                ));
            }

            let updated_bytes = run_fixed_bytes_kernel(&selected, start, end, strategy, &kernel);
            let mut next_list: Vec<FieldValue> = list.iter().cloned().collect();
            let mut modified = 0usize;
            for ((idx, orig), next_b) in selected.into_iter().zip(updated_bytes) {
                if next_b != orig {
                    modified += 1;
                    next_list[idx] = FieldValue::Bytes(next_b);
                }
            }
            if modified == 0 {
                return Ok((
                    arc.clone(),
                    MaskedMapStats {
                        values_visited: count,
                        values_modified: 0,
                        bytes_transformed: 0,
                        strategy,
                    },
                ));
            }
            let mut new_fields = arc.root().fields().clone();
            new_fields.insert(field_number, FieldValue::Repeated(Arc::from(next_list)));
            let next_node = Arc::new(ProtoNode::with_config_and_scheme(
                arc.root().kind(),
                arc.root().mode(),
                arc.root().map_scheme(),
                new_fields,
                arc.root().unknown().to_vec(),
                *arc.root().chunk_config(),
            )?);
            Ok((
                ProtoArc::from_node(next_node),
                MaskedMapStats {
                    values_visited: count,
                    values_modified: modified,
                    bytes_transformed: modified * width,
                    strategy,
                },
            ))
        }
        _ => Err(ArcError::DecodeBlock(format!(
            "field {field_number} is not a Map, MerkleMap, or Repeated bytes collection"
        ))),
    }
}

fn run_fixed_bytes_kernel<K: Sync, F: Fn(&mut [u8]) + Sync>(
    selected: &[(K, Bytes)],
    start: usize,
    end: usize,
    strategy: ExecutionStrategy,
    kernel: &F,
) -> Vec<Bytes> {
    let width = end - start;
    match strategy {
        ExecutionStrategy::ScalarInPlace => selected
            .iter()
            .map(|(_, orig)| {
                let mut scratch = orig[start..end].to_vec();
                kernel(&mut scratch);
                if scratch.as_slice() == &orig[start..end] {
                    return orig.clone();
                }
                let mut buf = orig.to_vec();
                buf[start..end].copy_from_slice(&scratch);
                Bytes::from(buf)
            })
            .collect(),
        ExecutionStrategy::ColumnarBatch => {
            let mut slab = vec![0u8; selected.len() * width];
            for (i, (_, orig)) in selected.iter().enumerate() {
                slab[i * width..(i + 1) * width].copy_from_slice(&orig[start..end]);
            }
            kernel(&mut slab);
            selected
                .iter()
                .enumerate()
                .map(|(i, (_, orig))| {
                    let slice = &slab[i * width..(i + 1) * width];
                    if slice == &orig[start..end] {
                        return orig.clone();
                    }
                    let mut buf = orig.to_vec();
                    buf[start..end].copy_from_slice(slice);
                    Bytes::from(buf)
                })
                .collect()
        }
        ExecutionStrategy::ParallelColumnar { threads } => {
            let n = selected.len();
            let threads = threads.clamp(1, n);
            let items_per_thread = n.div_ceil(threads);
            let mut slab = vec![0u8; n * width];

            // Parallel gather + columnar kernel in one scoped pass per partition.
            std::thread::scope(|s| {
                let mut remaining_slab = slab.as_mut_slice();
                let mut offset = 0usize;
                while offset < n {
                    let take = items_per_thread.min(n - offset);
                    let (chunk_slab, rest) = remaining_slab.split_at_mut(take * width);
                    remaining_slab = rest;
                    let items = &selected[offset..offset + take];
                    offset += take;
                    s.spawn(move || {
                        for (i, (_, orig)) in items.iter().enumerate() {
                            chunk_slab[i * width..(i + 1) * width]
                                .copy_from_slice(&orig[start..end]);
                        }
                        kernel(chunk_slab);
                    });
                }
            });

            // Parallel scatter back into updated page Bytes buffers.
            let mut out = vec![Bytes::new(); n];
            std::thread::scope(|s| {
                let mut remaining_out = out.as_mut_slice();
                let mut offset = 0usize;
                let slab_ref = slab.as_slice();
                while offset < n {
                    let take = items_per_thread.min(n - offset);
                    let (out_chunk, rest) = remaining_out.split_at_mut(take);
                    remaining_out = rest;
                    let items = &selected[offset..offset + take];
                    let slab_slice = &slab_ref[offset * width..(offset + take) * width];
                    offset += take;
                    s.spawn(move || {
                        for (i, (_, orig)) in items.iter().enumerate() {
                            let new_slice = &slab_slice[i * width..(i + 1) * width];
                            if new_slice == &orig[start..end] {
                                out_chunk[i] = orig.clone();
                            } else {
                                let mut buf = orig.to_vec();
                                buf[start..end].copy_from_slice(new_slice);
                                out_chunk[i] = Bytes::from(buf);
                            }
                        }
                    });
                }
            });
            out
        }
    }
}
