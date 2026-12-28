// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Pluggable TrueTime-style bounded-uncertainty clock for external consistency and commit-wait.

use std::sync::atomic::{AtomicU64, Ordering};

/// Monotonic logical/wall timestamp in nanoseconds.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Timestamp(pub u64);

impl Timestamp {
    pub const ZERO: Self = Self(0);

    pub const fn saturating_add(self, delta_ns: u64) -> Self {
        Self(self.0.saturating_add(delta_ns))
    }

    pub const fn saturating_sub(self, delta_ns: u64) -> Self {
        Self(self.0.saturating_sub(delta_ns))
    }
}

/// TrueTime-style uncertainty interval `[earliest, latest]`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TimestampBounds {
    pub earliest: Timestamp,
    pub latest: Timestamp,
}

/// Pluggable bounded-uncertainty clock abstraction.
pub trait Clock: Send + Sync {
    /// Return current bounded uncertainty interval `[earliest, latest]`.
    fn now(&self) -> TimestampBounds;

    /// Wait (or advance simulated time) until `now().earliest > ts`, guaranteeing external
    /// consistency across subsequent reads even under clock skew epsilon.
    fn wait_until_after(&self, ts: Timestamp);

    /// Configured half-width uncertainty epsilon in nanoseconds.
    fn epsilon_ns(&self) -> u64;
}

/// Deterministic simulated clock with configurable uncertainty half-width `epsilon_ns`.
///
/// Setting `epsilon_ns = 0` gives instant lock-step unit tests; setting e.g. `5_000_000` (5 ms)
/// exercises real commit-wait advancement and tracks total simulated wait time without sleeping
/// wall-clock threads.
pub struct SimClock {
    current_ns: AtomicU64,
    epsilon_ns: u64,
    commit_waits: AtomicU64,
    total_wait_ns: AtomicU64,
}

impl SimClock {
    pub fn new(start_ns: u64, epsilon_ns: u64) -> Self {
        Self {
            current_ns: AtomicU64::new(start_ns.max(epsilon_ns + 1)),
            epsilon_ns,
            commit_waits: AtomicU64::new(0),
            total_wait_ns: AtomicU64::new(0),
        }
    }

    /// Manually advance the simulated physical clock by `delta_ns`.
    pub fn advance(&self, delta_ns: u64) {
        self.current_ns.fetch_add(delta_ns, Ordering::SeqCst);
    }

    /// Number of commit-wait operations that required advancing past uncertainty.
    pub fn commit_waits(&self) -> u64 {
        self.commit_waits.load(Ordering::Relaxed)
    }

    /// Cumulative nanoseconds waited across all commit-wait barriers.
    pub fn total_wait_ns(&self) -> u64 {
        self.total_wait_ns.load(Ordering::Relaxed)
    }
}

impl Clock for SimClock {
    fn now(&self) -> TimestampBounds {
        let mid = self.current_ns.fetch_add(1, Ordering::SeqCst);
        TimestampBounds {
            earliest: Timestamp(mid.saturating_sub(self.epsilon_ns)),
            latest: Timestamp(mid.saturating_add(self.epsilon_ns)),
        }
    }

    fn wait_until_after(&self, ts: Timestamp) {
        // Ensure `earliest = current - epsilon > ts`, i.e., `current >= ts + epsilon + 1`.
        let target = ts.0.saturating_add(self.epsilon_ns).saturating_add(1);
        let mut cur = self.current_ns.load(Ordering::SeqCst);
        while cur < target {
            match self.current_ns.compare_exchange_weak(
                cur,
                target,
                Ordering::SeqCst,
                Ordering::SeqCst,
            ) {
                Ok(_) => {
                    self.commit_waits.fetch_add(1, Ordering::Relaxed);
                    self.total_wait_ns
                        .fetch_add(target - cur, Ordering::Relaxed);
                    return;
                }
                Err(actual) => cur = actual,
            }
        }
    }

    fn epsilon_ns(&self) -> u64 {
        self.epsilon_ns
    }
}
