// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! `(ProtoArcProfile, bare roots)` commitment profiles and [`IndexingProfile`] runtime
//! indexing/caching presets.
//!
//! - [`ProtoArcProfile`] + [`ProfiledRoots`] govern on-disk `PARC3` commitment parameters
//!   (`mode`, `chunk_config`, `map_scheme`, and declared [`AlgorithmId`]s, defaulting to
//!   single-algorithm SHA-256 unless multi-hash is explicitly requested).
//! - [`IndexingProfile`] bundles non-hash-defining runtime indexing, [`DerivedCachePolicy`],
//!   cold-spine [`OrderedBucketCache`], [`FunctorDemand`](crate::FunctorDemand) routing,
//!   [`VerifyMode`], and [`SyncMode`] presets so switching runtime indexing profiles never alters
//!   canonical [`TreeHash`]es.

use std::sync::Arc;

#[cfg(feature = "blake3")]
use protoarc_rule::Blake3Alg;
#[cfg(feature = "keccak256")]
use protoarc_rule::Keccak256Alg;
pub use protoarc_rule::ProtoArcProfile;
use protoarc_rule::{
    AlgorithmId, HasherAlg, MapScheme, RedactionMode, RuleError, Sha256Alg, TreeHash,
};

use crate::chunk_view::{ChunkReader, ColdView, TreeDesc, ViewError};
use crate::digest::provisional_chunk_config;
use crate::functor::{CacheWeight, DerivedCache, DerivedCachePolicy};
use crate::migrate::MigrateError;
use crate::node::{ArcError, ProtoArc};
use crate::ordered::OrderedBucketCache;
use crate::provider::{SyncMode, VerifyMode};
use crate::remote::StoreBackedTree;
use crate::store::{BlockStore, DecodeOptions, dehydrate_node_with};

static SHA256: Sha256Alg = Sha256Alg::new();
#[cfg(feature = "blake3")]
static BLAKE3: Blake3Alg = Blake3Alg::new();
#[cfg(feature = "keccak256")]
static KECCAK256: Keccak256Alg = Keccak256Alg::new();

pub(crate) fn builtin_hasher(alg: AlgorithmId) -> Result<&'static dyn HasherAlg, ArcError> {
    match alg {
        AlgorithmId::SHA256 => Ok(&SHA256),
        #[cfg(feature = "blake3")]
        AlgorithmId::BLAKE3 => Ok(&BLAKE3),
        #[cfg(feature = "keccak256")]
        AlgorithmId::KECCAK256 => Ok(&KECCAK256),
        other => Err(ArcError::Rule(RuleError::InvalidAlgorithmId(other.as_u8()))),
    }
}

/// Construct the canonical single-hash SHA-256 `PARC3` v1 [`ProtoArcProfile`] using
/// [`provisional_chunk_config`].
pub fn provisional_sha256_profile(mode: RedactionMode) -> ProtoArcProfile {
    ProtoArcProfile::sha256(mode, provisional_chunk_config())
        .expect("provisional chunk config is valid")
}

/// Construct the canonical single-hash SHA-256 `PARC3` v2 [`ProtoArcProfile`] with
/// `MapScheme::Radix16V1` promotion at
/// [`MAP_COLLECTION_THRESHOLD`](protoarc_rule::MAP_COLLECTION_THRESHOLD) (16 entries).
pub fn provisional_radix16_sha256_profile(mode: RedactionMode) -> ProtoArcProfile {
    ProtoArcProfile::v2_radix_maps_sha256(mode, provisional_chunk_config())
        .expect("provisional chunk config is valid")
}

/// Non-hash-defining runtime profile bundling [`DerivedCachePolicy`], cold-spine
/// [`OrderedBucketCache`] sizing, [`FunctorDemand`](crate::FunctorDemand) routing,
/// [`VerifyMode`], and [`SyncMode`].
///
/// Because [`IndexingProfile`] governs strictly runtime caching, index short-circuiting, and
/// durability/verification trade-offs, changing [`IndexingProfile`] never changes canonical
/// [`TreeHash`] commitments or proof formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IndexingProfile {
    name: &'static str,
    cache_policy: DerivedCachePolicy,
    ordered_bucket_cache_capacity: usize,
    demand_routing: bool,
    verify_mode: VerifyMode,
    sync_mode: SyncMode,
}

impl Default for IndexingProfile {
    fn default() -> Self {
        Self::reactive_indexed()
    }
}

impl IndexingProfile {
    /// Zero-retention profile for stateless proof verifiers, light clients, and guests:
    /// disables unpinned [`DerivedCache`] retention and [`OrderedBucketCache`], and verifies
    /// block digests on read (`VerifyMode::OnRead`).
    pub const fn stateless_verifier() -> Self {
        Self {
            name: "stateless_verifier",
            cache_policy: DerivedCachePolicy::disabled(),
            ordered_bucket_cache_capacity: 0,
            demand_routing: false,
            verify_mode: VerifyMode::OnRead,
            sync_mode: SyncMode::Buffered,
        }
    }

    /// Lean profile for high-fanout speculative branching (4,096+ forks, beam search,
    /// multi-hypothesis / Prio / SDC branch sweeps): skips Cut-pin reverse indexing, bounds
    /// unpinned memo retention, keeps a compact 256-bucket ordered cache, and uses buffered
    /// trusted-metadata reads.
    pub const fn beam_explorer() -> Self {
        Self {
            name: "beam_explorer",
            cache_policy: DerivedCachePolicy::beam_explorer(),
            ordered_bucket_cache_capacity: 256,
            demand_routing: true,
            verify_mode: VerifyMode::TrustedMetadata,
            sync_mode: SyncMode::Buffered,
        }
    }

    /// Interactive indexed-service profile (PaDB, `OrderedIndexCatalog` cold-spine mutations,
    /// and multi-consumer `FunctorDemand` singleflight pipelines): Cut-aware entry/byte-bounded
    /// [`DerivedCache`], 4,096-bucket [`OrderedBucketCache`], and demand short-circuiting.
    pub const fn reactive_indexed() -> Self {
        Self {
            name: "reactive_indexed",
            cache_policy: DerivedCachePolicy::reactive_indexed(),
            ordered_bucket_cache_capacity: 4_096,
            demand_routing: true,
            verify_mode: VerifyMode::TrustedMetadata,
            sync_mode: SyncMode::Buffered,
        }
    }

    /// Durable cold-slab and scoped encrypted-at-rest profile (`MmapProtectedSlab`,
    /// `EncryptedBlockStore`, demand `hydrate_region` + `region_hash` memoization,
    /// `VerifyMode::OnRead`, `SyncMode::Synced`).
    pub const fn protected_slab() -> Self {
        Self {
            name: "protected_slab",
            cache_policy: DerivedCachePolicy::protected_slab(),
            ordered_bucket_cache_capacity: 512,
            demand_routing: true,
            verify_mode: VerifyMode::OnRead,
            sync_mode: SyncMode::Synced,
        }
    }

    /// Canonical identifier of this preset (`"stateless_verifier"`, `"beam_explorer"`,
    /// `"reactive_indexed"`, or `"protected_slab"`).
    #[inline]
    pub const fn name(&self) -> &'static str {
        self.name
    }

    /// [`DerivedCachePolicy`] configured by this profile.
    #[inline]
    pub const fn cache_policy(&self) -> DerivedCachePolicy {
        self.cache_policy
    }

    /// Decoded `PA3B` bucket cache capacity for cold-spine ordered maps (`0` = disabled).
    #[inline]
    pub const fn ordered_bucket_cache_capacity(&self) -> usize {
        self.ordered_bucket_cache_capacity
    }

    /// Whether `FunctorDemand` / `OrderedIndexCatalog` disjoint-write short-circuiting is active.
    #[inline]
    pub const fn demand_routing(&self) -> bool {
        self.demand_routing
    }

    /// Block integrity verification policy configured by this profile.
    #[inline]
    pub const fn verify_mode(&self) -> VerifyMode {
        self.verify_mode
    }

    /// Default transaction commit durability policy configured by this profile.
    #[inline]
    pub const fn sync_mode(&self) -> SyncMode {
        self.sync_mode
    }

    /// Override the [`DerivedCachePolicy`] on this profile.
    #[inline]
    pub const fn with_cache_policy(mut self, cache_policy: DerivedCachePolicy) -> Self {
        self.cache_policy = cache_policy;
        self
    }

    /// Override the [`OrderedBucketCache`] capacity (`0` disables bucket caching).
    #[inline]
    pub const fn with_ordered_bucket_cache_capacity(mut self, capacity: usize) -> Self {
        self.ordered_bucket_cache_capacity = capacity;
        self
    }

    /// Enable or disable `FunctorDemand` / `OrderedIndexCatalog` short-circuiting.
    #[inline]
    pub const fn with_demand_routing(mut self, demand_routing: bool) -> Self {
        self.demand_routing = demand_routing;
        self
    }

    /// Override the [`VerifyMode`] on this profile.
    #[inline]
    pub const fn with_verify_mode(mut self, verify_mode: VerifyMode) -> Self {
        self.verify_mode = verify_mode;
        self
    }

    /// Override the [`SyncMode`] on this profile.
    #[inline]
    pub const fn with_sync_mode(mut self, sync_mode: SyncMode) -> Self {
        self.sync_mode = sync_mode;
        self
    }

    /// Instantiate a [`DerivedCache<V>`] governed by this profile's [`DerivedCachePolicy`]
    /// (for fixed-size or unweighted derived values).
    pub fn derived_cache<V>(&self) -> DerivedCache<V> {
        DerivedCache::with_policy_and_weigher(self.cache_policy, |_| 0)
    }

    /// Instantiate a byte-weighted [`DerivedCache<V>`] governed by this profile's
    /// [`DerivedCachePolicy`].
    pub fn weighted_derived_cache<V: CacheWeight>(&self) -> DerivedCache<V> {
        DerivedCache::with_policy(self.cache_policy)
    }

    /// Instantiate an [`OrderedBucketCache`] sized to this profile, or `None` when
    /// `ordered_bucket_cache_capacity == 0`.
    pub fn ordered_bucket_cache(&self) -> Option<OrderedBucketCache> {
        (self.ordered_bucket_cache_capacity > 0)
            .then(|| OrderedBucketCache::with_capacity(self.ordered_bucket_cache_capacity))
    }

    /// Derive [`DecodeOptions`] matching this profile's [`VerifyMode`] and the given [`MapScheme`].
    pub fn decode_options(&self, map_scheme: MapScheme) -> DecodeOptions {
        let base = match self.verify_mode {
            VerifyMode::TrustedMetadata => DecodeOptions::trusted(),
            VerifyMode::OnRead | VerifyMode::FullScan => DecodeOptions::untrusted(),
        };
        base.with_map_scheme(map_scheme)
    }
}

/// Pair of a [`ProtoArcProfile`] and its corresponding bare v3 roots in canonical algorithm
/// order.
///
/// Every entry in `roots()` is the bare v3 [`TreeHash`] computed by that algorithm alone, so
/// adding or removing an algorithm from the profile never changes the bare root under another
/// algorithm (`Q20`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfiledRoots {
    profile: ProtoArcProfile,
    roots: Vec<(AlgorithmId, TreeHash)>,
}

impl ProfiledRoots {
    /// Validate and construct [`ProfiledRoots`] from an explicit `(AlgorithmId, TreeHash)` list.
    ///
    /// Requires `roots` to match `profile.algorithms()` 1:1 in ascending order with each
    /// [`TreeHash::algorithm_id()`] equal to its paired [`AlgorithmId`].
    pub fn new(
        profile: ProtoArcProfile,
        roots: Vec<(AlgorithmId, TreeHash)>,
    ) -> Result<Self, ArcError> {
        let expected = profile.algorithms();
        if roots.len() != expected.len() {
            return Err(ArcError::ProfileMismatch(
                "root count does not match profile algorithm count",
            ));
        }
        for (&exp_alg, &(alg, hash)) in expected.iter().zip(&roots) {
            if alg != exp_alg {
                return Err(ArcError::ProfileMismatch(
                    "root algorithms do not match profile algorithm order",
                ));
            }
            if hash.algorithm_id() != alg {
                return Err(ArcError::ProfileMismatch(
                    "root TreeHash algorithm does not match declared AlgorithmId",
                ));
            }
        }
        Ok(Self { profile, roots })
    }

    /// Encode this `(ProtoArcProfile, bare roots)` pair into canonical stored bytes:
    /// `PARC3` profile bytes immediately followed by `profile.algorithms().len()` bare 33-byte
    /// root entries (`u8 alg_id || [u8; 32] digest`) in ascending algorithm order.
    pub fn encode(&self) -> Vec<u8> {
        let profile_bytes = self.profile.encode();
        let mut out = Vec::with_capacity(profile_bytes.len() + self.roots.len() * 33);
        out.extend_from_slice(&profile_bytes);
        for &(alg, hash) in &self.roots {
            out.push(alg.as_u8());
            out.extend_from_slice(hash.as_bytes());
        }
        out
    }

    /// Decode and strictly validate encoded [`ProfiledRoots`] bytes (`PARC3` profile bytes
    /// followed by exact bare 33-byte `u8 alg_id || [u8; 32] digest` entries), refusing
    /// malformed profiles, truncated or trailing bytes, and mismatched algorithm IDs.
    pub fn decode(bytes: &[u8]) -> Result<Self, ArcError> {
        let (profile, rest) = ProtoArcProfile::decode_prefix(bytes)?;
        let expected_algs = profile.algorithms();
        let expected_len = expected_algs.len() * 33;
        if rest.len() < expected_len {
            return Err(ArcError::Rule(RuleError::UnexpectedEof));
        }
        if rest.len() > expected_len {
            return Err(ArcError::Rule(RuleError::TrailingBytes));
        }
        let (chunks, trailing) = rest.as_chunks::<33>();
        debug_assert!(trailing.is_empty());
        let mut roots = Vec::with_capacity(expected_algs.len());
        for (&exp_alg, chunk) in expected_algs.iter().zip(chunks) {
            let alg = AlgorithmId::from_u8(chunk[0])?;
            if alg != exp_alg {
                return Err(ArcError::ProfileMismatch(
                    "root algorithms do not match profile algorithm order",
                ));
            }
            let digest: [u8; 32] = chunk[1..33].try_into().expect("32-byte digest slice");
            roots.push((alg, TreeHash::with_algorithm_id(alg, digest)));
        }
        Self::new(profile, roots)
    }

    /// Migrate a single format v2 tree rooted at `v2_root` in `src` into format v3 in `dst`
    /// across every built-in algorithm declared by `profile`.
    ///
    /// Format v2 has no redaction modes, so only `RedactionMode::None` profiles are accepted;
    /// custom non-built-in `AlgorithmId`s are refused.
    pub fn migrate_v2_to_v3<S, D>(
        src: &S,
        dst: &D,
        v2_root: TreeHash,
        profile: ProtoArcProfile,
    ) -> Result<Self, MigrateError>
    where
        S: BlockStore + ?Sized,
        D: BlockStore + ?Sized,
    {
        let mut map = crate::migrate::migrate_v2_to_v3_profiled(src, dst, &[v2_root], profile)?;
        Ok(map
            .remove(&v2_root)
            .expect("migrated map contains requested root"))
    }

    /// Associated [`ProtoArcProfile`].
    #[inline]
    pub const fn profile(&self) -> ProtoArcProfile {
        self.profile
    }

    /// Bare v3 roots in canonical ascending [`AlgorithmId`] order.
    #[inline]
    pub fn roots(&self) -> &[(AlgorithmId, TreeHash)] {
        &self.roots
    }

    /// Look up the bare v3 root for `alg`, or `None` if `alg` is not in the profile.
    #[inline]
    pub fn root_for(&self, alg: AlgorithmId) -> Option<TreeHash> {
        self.roots
            .iter()
            .find_map(|&(id, hash)| (id == alg).then_some(hash))
    }

    /// Verify `arc` against `profile` (`mode` and `chunk_config`) and compute one bare v3 root
    /// per built-in algorithm declared by `profile`.
    pub fn from_proto_arc(arc: &ProtoArc, profile: ProtoArcProfile) -> Result<Self, ArcError> {
        let mut hashers: Vec<&dyn HasherAlg> = Vec::with_capacity(profile.algorithms().len());
        for &alg in profile.algorithms() {
            hashers.push(builtin_hasher(alg)?);
        }
        Self::from_proto_arc_with_hashers(arc, profile, &hashers)
    }

    /// Verify `arc` against `profile` and compute bare v3 roots using caller-supplied `hashers`
    /// (allowing custom test [`HasherAlg`] implementations alongside built-ins).
    pub fn from_proto_arc_with_hashers(
        arc: &ProtoArc,
        profile: ProtoArcProfile,
        hashers: &[&dyn HasherAlg],
    ) -> Result<Self, ArcError> {
        check_arc_matches_profile(arc, &profile)?;
        let mut roots = Vec::with_capacity(profile.algorithms().len());
        for &alg in profile.algorithms() {
            let hasher = find_hasher(hashers, alg)?;
            roots.push((alg, arc.root_hash(hasher)?));
        }
        Self::new(profile, roots)
    }

    /// Verify `arc` against `profile` and dehydrate its `Hot` nodes into `store` under every
    /// built-in algorithm declared by `profile`, returning the resulting bare roots.
    pub fn dehydrate_into<S: BlockStore + ?Sized>(
        arc: &ProtoArc,
        profile: ProtoArcProfile,
        store: &S,
    ) -> Result<Self, ArcError> {
        let mut hashers: Vec<&dyn HasherAlg> = Vec::with_capacity(profile.algorithms().len());
        for &alg in profile.algorithms() {
            hashers.push(builtin_hasher(alg)?);
        }
        Self::dehydrate_into_with_hashers(arc, profile, &hashers, store)
    }

    /// Verify `arc` against `profile` and dehydrate under caller-supplied `hashers` into `store`.
    pub fn dehydrate_into_with_hashers<S: BlockStore + ?Sized>(
        arc: &ProtoArc,
        profile: ProtoArcProfile,
        hashers: &[&dyn HasherAlg],
        store: &S,
    ) -> Result<Self, ArcError> {
        check_arc_matches_profile(arc, &profile)?;
        let mut roots = Vec::with_capacity(profile.algorithms().len());
        for &alg in profile.algorithms() {
            let hasher = find_hasher(hashers, alg)?;
            let root = dehydrate_node_with(arc.root(), hasher, store)?;
            roots.push((alg, root));
        }
        Self::new(profile, roots)
    }

    /// Open a zero-copy [`ColdView`] against `reader` using the bare root and derived [`TreeDesc`]
    /// for `alg`.
    pub fn open_cold_view<'r, R: ChunkReader + ?Sized>(
        &self,
        reader: &'r R,
        alg: AlgorithmId,
    ) -> Result<ColdView<'r, R>, ViewError> {
        let desc = TreeDesc::from_profile(&self.profile, alg)?;
        let root = self
            .root_for(alg)
            .ok_or(ViewError::BadDesc("missing root for profile algorithm"))?;
        ColdView::open(reader, root, desc)
    }

    /// Open a lazy [`StoreBackedTree`] against `store` using the bare root and profile settings
    /// for `alg`.
    ///
    /// Currently supports only the built-in algorithms (`AlgorithmId::SHA256` and
    /// `AlgorithmId::BLAKE3`); custom extension [`AlgorithmId`]s return
    /// `Err(ArcError::Rule(RuleError::InvalidAlgorithmId(..)))`.
    pub fn open_store_backed<S: BlockStore + ?Sized>(
        &self,
        store: Arc<S>,
        alg: AlgorithmId,
        opts: DecodeOptions,
    ) -> Result<StoreBackedTree<S>, ArcError> {
        let root = self
            .root_for(alg)
            .ok_or(ArcError::MissingAlgorithmHash { algorithm: alg })?;
        // Ensure `alg` is supported by `StoreBackedTree` before returning the handle.
        let _ = builtin_hasher(alg)?;
        Ok(StoreBackedTree::new(
            root,
            store,
            opts,
            self.profile.chunk_config(),
            self.profile.mode(),
        ))
    }
}

fn check_arc_matches_profile(arc: &ProtoArc, profile: &ProtoArcProfile) -> Result<(), ArcError> {
    if arc.mode() != profile.mode() {
        return Err(ArcError::RedactionModeMismatch {
            expected: profile.mode(),
            found: arc.mode(),
        });
    }
    if *arc.root().chunk_config() != profile.chunk_config() {
        return Err(ArcError::ProfileMismatch(
            "ProtoArc chunk_config does not match ProtoArcProfile",
        ));
    }
    Ok(())
}

fn find_hasher<'a>(
    hashers: &[&'a dyn HasherAlg],
    alg: AlgorithmId,
) -> Result<&'a dyn HasherAlg, ArcError> {
    hashers
        .iter()
        .copied()
        .find(|h| h.algorithm_id() == alg)
        .ok_or(ArcError::MissingAlgorithmHash { algorithm: alg })
}

#[cfg(test)]
mod indexing_profile_tests {
    use protoarc_rule::MAP_COLLECTION_THRESHOLD;

    use super::*;
    use crate::functor::DerivationId;

    #[test]
    fn indexing_profiles_expose_expected_runtime_invariants() {
        let stateless = IndexingProfile::stateless_verifier();
        assert_eq!(stateless.name(), "stateless_verifier");
        assert!(stateless.cache_policy().is_disabled());
        assert!(stateless.ordered_bucket_cache().is_none());
        assert!(!stateless.demand_routing());
        assert_eq!(stateless.verify_mode(), VerifyMode::OnRead);

        let beam = IndexingProfile::beam_explorer();
        assert_eq!(beam.name(), "beam_explorer");
        assert!(!beam.cache_policy().track_cuts);
        assert!(beam.cache_policy().has_limits());
        assert!(beam.ordered_bucket_cache().is_some());
        assert!(beam.demand_routing());
        assert_eq!(beam.verify_mode(), VerifyMode::TrustedMetadata);
        assert_eq!(beam.sync_mode(), SyncMode::Buffered);

        let reactive = IndexingProfile::reactive_indexed();
        assert_eq!(reactive.name(), "reactive_indexed");
        assert!(reactive.cache_policy().track_cuts);
        assert_eq!(reactive.ordered_bucket_cache_capacity(), 4_096);
        assert!(reactive.demand_routing());

        let slab = IndexingProfile::protected_slab();
        assert_eq!(slab.name(), "protected_slab");
        assert_eq!(slab.verify_mode(), VerifyMode::OnRead);
        assert_eq!(slab.sync_mode(), SyncMode::Synced);

        // Single-hash SHA-256 commitment profiles remain completely orthogonal to IndexingProfile.
        let p_v1 = provisional_sha256_profile(RedactionMode::None);
        let p_v2 = provisional_radix16_sha256_profile(RedactionMode::None);
        assert_eq!(p_v1.algorithms(), &[AlgorithmId::SHA256]);
        assert_eq!(p_v2.algorithms(), &[AlgorithmId::SHA256]);
        assert_eq!(
            p_v2.map_scheme(),
            MapScheme::Radix16V1 {
                threshold: MAP_COLLECTION_THRESHOLD
            }
        );
    }

    #[test]
    fn lazy_derived_cache_indexes_handle_policy_upgrades_and_cut_pins() {
        // Start with lean unbounded policy (no LRU BTreeMap, no root_index populated).
        let lean = IndexingProfile::beam_explorer()
            .with_cache_policy(DerivedCachePolicy::lean_unbounded());
        let cache: DerivedCache<u64> = lean.derived_cache();
        let d_a = DerivationId::from_name("deriv_a");
        let d_b = DerivationId::from_name("deriv_b");
        let roots: Vec<TreeHash> = (0u8..8).map(|i| TreeHash::sha256([i; 32])).collect();

        for (i, &r) in roots.iter().enumerate() {
            let (v, hit) = cache
                .get_or_compute_by_region_for(r, d_a, || -> Result<u64, ()> { Ok(i as u64) })
                .unwrap();
            assert!(!hit && *v == i as u64);
        }
        // Multi-derivation on root 0 exercises RootDerivations::One -> Many -> One transition.
        let _ = cache
            .get_or_compute_by_region_for(roots[0], d_b, || -> Result<u64, ()> { Ok(100) })
            .unwrap();
        assert_eq!(cache.len(), 9);

        // Pinning root 0 lazily populates root_index and protects both derivations on root 0.
        cache.pin_cut_shared(1, roots[0]);
        assert_eq!(cache.stats().pinned_entries, 2);

        // Dynamically tightening policy to max_entries = 3 lazily builds unpinned_region_lru
        // and evicts oldest unpinned entries down to 3 while preserving the 2 pinned entries!
        cache.set_policy(DerivedCachePolicy::with_max_entries(3));
        assert_eq!(cache.stats().pinned_entries, 2);
        assert_eq!(cache.stats().unpinned_entries, 3);

        // Releasing Cut 1 evicts both derivations on root 0 cleanly.
        assert_eq!(cache.release_cut_shared(1), 2);
        assert_eq!(cache.stats().pinned_entries, 0);
    }
}
