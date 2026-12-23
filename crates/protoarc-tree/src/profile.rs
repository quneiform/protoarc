// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! `(ProtoArcProfile, bare roots)` support.
//!
//! Pairs a schema-free [`ProtoArcProfile`] with one bare v3 [`TreeHash`] per declared
//! [`AlgorithmId`], verifying `mode`, `chunk_config`, and algorithm-set parity across
//! [`ProtoArc`], [`BlockStore`], [`ColdView`], and [`StoreBackedTree`].

use std::sync::Arc;

pub use protoarc_rule::ProtoArcProfile;
use protoarc_rule::{
    AlgorithmId, Blake3Alg, HasherAlg, Keccak256Alg, RuleError, Sha256Alg, TreeHash,
};

use crate::chunk_view::{ChunkReader, ColdView, TreeDesc, ViewError};
use crate::migrate::MigrateError;
use crate::node::{ArcError, ProtoArc};
use crate::remote::StoreBackedTree;
use crate::store::{BlockStore, DecodeOptions, dehydrate_node_with};

static SHA256: Sha256Alg = Sha256Alg::new();
static BLAKE3: Blake3Alg = Blake3Alg::new();
static KECCAK256: Keccak256Alg = Keccak256Alg::new();

pub(crate) fn builtin_hasher(alg: AlgorithmId) -> Result<&'static dyn HasherAlg, ArcError> {
    match alg {
        AlgorithmId::SHA256 => Ok(&SHA256),
        AlgorithmId::BLAKE3 => Ok(&BLAKE3),
        AlgorithmId::KECCAK256 => Ok(&KECCAK256),
        other => Err(ArcError::Rule(RuleError::InvalidAlgorithmId(other.as_u8()))),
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
