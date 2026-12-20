// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Guard-drop mutation canaries for invariant testing and deterministic simulation.
//!
//! Each [`Canary`] disables one load-bearing safety or determinism check when explicitly armed
//! under `#[cfg(any(test, feature = "sim-canaries"))]`. In release builds without `sim-canaries`,
//! [`mutated`] is a `const fn` returning `false` so the compiler eliminates every branch.

/// Named safety or determinism guard that can be temporarily dropped in simulation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum Canary {
    None = 0,
    SkipCanonicalFieldOrder = 1,
    SkipProfileMagicCheck = 2,
    SkipAlgorithmAscCheck = 3,
    SkipRootBlockDigestVerify = 4,
    AllowNonMinimalVarint = 5,
    AllowStubUnderNone = 6,
    SkipStubKindTag = 7,
    SkipCollectionLengthCommit = 8,
    SkipDeterministicCacheSharding = 9,
    SkipNodeCacheVerifiedCheck = 10,
    SkipNodeCacheModeIsolation = 11,
}

impl Canary {
    /// Every non-`None` guard-drop canary.
    pub const ALL: &'static [Self] = &[
        Self::SkipCanonicalFieldOrder,
        Self::SkipProfileMagicCheck,
        Self::SkipAlgorithmAscCheck,
        Self::SkipRootBlockDigestVerify,
        Self::AllowNonMinimalVarint,
        Self::AllowStubUnderNone,
        Self::SkipStubKindTag,
        Self::SkipCollectionLengthCommit,
        Self::SkipDeterministicCacheSharding,
        Self::SkipNodeCacheVerifiedCheck,
        Self::SkipNodeCacheModeIsolation,
    ];

    /// Human-readable identifier for simulator failure reports.
    pub const fn name(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::SkipCanonicalFieldOrder => "skip_canonical_field_order",
            Self::SkipProfileMagicCheck => "skip_profile_magic_check",
            Self::SkipAlgorithmAscCheck => "skip_algorithm_asc_check",
            Self::SkipRootBlockDigestVerify => "skip_root_block_digest_verify",
            Self::AllowNonMinimalVarint => "allow_non_minimal_varint",
            Self::AllowStubUnderNone => "allow_stub_under_none",
            Self::SkipStubKindTag => "skip_stub_kind_tag",
            Self::SkipCollectionLengthCommit => "skip_collection_length_commit",
            Self::SkipDeterministicCacheSharding => "skip_deterministic_cache_sharding",
            Self::SkipNodeCacheVerifiedCheck => "skip_node_cache_verified_check",
            Self::SkipNodeCacheModeIsolation => "skip_node_cache_mode_isolation",
        }
    }
}

#[cfg(any(test, feature = "sim-canaries"))]
mod imp {
    use core::sync::atomic::{AtomicU8, Ordering};

    use super::Canary;

    static ACTIVE: AtomicU8 = AtomicU8::new(Canary::None as u8);

    /// Arm `canary` globally for the current in-process simulator run.
    pub fn set(canary: Canary) {
        ACTIVE.store(canary as u8, Ordering::SeqCst);
    }

    /// Returns `true` when `canary` is currently armed.
    #[inline]
    pub fn mutated(canary: Canary) -> bool {
        ACTIVE.load(Ordering::Relaxed) == canary as u8
    }

    /// RAII guard that arms `canary` and restores [`Canary::None`] on drop.
    pub struct CanaryGuard;

    impl CanaryGuard {
        pub fn arm(canary: Canary) -> Self {
            set(canary);
            Self
        }
    }

    impl Drop for CanaryGuard {
        fn drop(&mut self) {
            set(Canary::None);
        }
    }
}

#[cfg(any(test, feature = "sim-canaries"))]
pub use imp::{CanaryGuard, mutated, set};

#[cfg(not(any(test, feature = "sim-canaries")))]
#[inline(always)]
pub const fn mutated(_canary: Canary) -> bool {
    false
}
