// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! `CasArena`, `ForkHandle`, `PromotionPin`, and `EpochScope` (`0.5.3`–`0.5.4`).
//!
//! Direct Rust realization of the TLC-verified simplified `ProtoArcCasArena` state machine:
//! - Pluggable [`CasSlabBacking`] with default `#![forbid(unsafe_code)]` [`VecSlabBacking`].
//! - Generation-qualified [`SlotId`] (`{ index, gen }`) preventing stale-handle ABA reuse.
//! - Single unified `ref_count` (`fork holds + promotion holds + live parent-slot holds`) with
//!   iterative cascade release on `ref_count == 0`.
//! - Atomic bottom-up slot installation, fail-closed `try_retain`, and mandatory `Cold`-child
//!   verification during dehydration (`CasError::MissingColdChild`).
//! - Independent [`PromotionPin`] holds enabling concurrent fork discard and zero-allocation
//!   [`BorrowedBlock`] batch promotion into any [`WriteTransaction`].
//! - Strict non-escaping [`EpochScope`] enabling O(slabs) bulk reclamation of speculative rounds.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};

use bytes::Bytes;
use protoarc_rule::{
    COLLECTION_THRESHOLD, ChunkTreeConfig, CollectionLevels, HasherAlg, LeafKind, TreeHash,
    encode_hidden_chunk_block, encode_list_chunk_dyn, encode_list_node_block,
    encode_list_root_block, hidden_chunk_key,
};
use thiserror::Error;

use crate::merkle_collection::{
    MapRoot, MapTree, MerkleMap, encode_internal_block, encode_multi_leaf_block,
    encode_single_leaf_block,
};
use crate::node::{ArcError, NodeRef, ProtoArc, ProtoNode, ProtoRepeatedView, whole_chunk_stub};
use crate::provider::{
    BlockReader, BorrowedBlock, DynBorrowedBlockReader, SnapshotView, WriteTransaction,
};
use crate::store::{
    CHUNK_LEAF_MAGIC, CHUNK_NODE_MAGIC, CHUNK_ROOT_MAGIC, StoreError, encode_node_block_with,
};
use crate::value::FieldValue;

/// Default slab size for [`VecSlabBacking`] (4 MiB).
pub const DEFAULT_CAS_SLAB_BYTES: usize = 4 * 1024 * 1024;

/// Opaque epoch identifier (`EpochId::GENERAL == 0` is the general refcounted arena).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EpochId(pub u64);

impl EpochId {
    /// General (non-epoch) refcounted arena.
    pub const GENERAL: Self = Self(0);
}

/// Generation-qualified handle into a [`CasArena`] slot table (prevents stale-handle ABA).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SlotId {
    pub index: u32,
    pub generation: u32,
}

/// Errors returned by [`CasArena`], [`ForkHandle`], [`PromotionPin`], and [`EpochScope`].
#[non_exhaustive]
#[derive(Debug, Error)]
pub enum CasError {
    #[error("CasArena memory budget exceeded (limit {limit} bytes, needed {needed} bytes)")]
    BudgetExceeded { limit: usize, needed: usize },
    #[error("missing unpinned Cold child block {0} during dehydration")]
    MissingColdChild(TreeHash),
    #[error("CasArena slot ref_count overflow on {0:?}")]
    RefCountOverflow(SlotId),
    #[error("stale or recycled CasArena SlotId {0:?}")]
    StaleSlot(SlotId),
    #[error(
        "EpochScope isolation violation: slot in {slot_epoch:?} referenced from {caller_epoch:?}"
    )]
    EpochViolation {
        slot_epoch: EpochId,
        caller_epoch: EpochId,
    },
    #[error("cannot close {0:?}: active PromotionPin or live fork still holds epoch slots")]
    EpochBusy(EpochId),
    #[error("cannot mutate or retain into closed {0:?}")]
    EpochClosed(EpochId),
    #[error("CasArena lock poisoned")]
    Poisoned,
    #[error("slab allocation failed: {0}")]
    SlabAlloc(String),
    #[error("ProtoArc error during arena dehydration: {0}")]
    Arc(#[from] ArcError),
    #[error("storage error: {0}")]
    Store(StoreError),
}

impl From<StoreError> for CasError {
    fn from(e: StoreError) -> Self {
        Self::Store(e)
    }
}

// ---------------------------------------------------------------------------
// Pluggable Slab Backing (`CasSlabBacking` + safe `VecSlabBacking`)
// ---------------------------------------------------------------------------

/// Pluggable physical slab allocator backing a [`CasArena`].
pub trait CasSlabBacking: Send + Sync {
    type Slab: Send + Sync;

    /// Allocate a fresh slab with at least `capacity` bytes.
    fn alloc_slab(&self, capacity: usize) -> Result<Self::Slab, CasError>;

    /// Current occupied byte offset within `slab`.
    fn len(&self, slab: &Self::Slab) -> usize;

    /// Total byte capacity of `slab`.
    fn capacity(&self, slab: &Self::Slab) -> usize;

    /// Append `bytes` to `slab` if sufficient capacity remains, returning the starting byte offset.
    fn append(&self, slab: &mut Self::Slab, bytes: &[u8]) -> Option<usize>;

    /// Borrow a previously appended byte slice from `slab`.
    fn slice<'a>(&self, slab: &'a Self::Slab, offset: usize, len: usize) -> &'a [u8];

    /// Reset `slab` for O(1) reuse once all slots inside it have been reclaimed.
    fn reset(&self, slab: &mut Self::Slab);
}

/// Safe, portable default [`CasSlabBacking`] built on contiguous `Vec<u8>` slabs.
#[derive(Clone, Copy, Debug)]
pub struct VecSlabBacking {
    pub default_slab_bytes: usize,
}

impl Default for VecSlabBacking {
    fn default() -> Self {
        Self {
            default_slab_bytes: DEFAULT_CAS_SLAB_BYTES,
        }
    }
}

impl CasSlabBacking for VecSlabBacking {
    type Slab = Vec<u8>;

    fn alloc_slab(&self, capacity: usize) -> Result<Self::Slab, CasError> {
        let cap = capacity.max(self.default_slab_bytes.max(64));
        Ok(Vec::with_capacity(cap))
    }

    fn len(&self, slab: &Self::Slab) -> usize {
        slab.len()
    }

    fn capacity(&self, slab: &Self::Slab) -> usize {
        slab.capacity()
    }

    fn append(&self, slab: &mut Self::Slab, bytes: &[u8]) -> Option<usize> {
        if slab.len().saturating_add(bytes.len()) > slab.capacity() {
            return None;
        }
        let offset = slab.len();
        slab.extend_from_slice(bytes);
        Some(offset)
    }

    fn slice<'a>(&self, slab: &'a Self::Slab, offset: usize, len: usize) -> &'a [u8] {
        &slab[offset..offset + len]
    }

    fn reset(&self, slab: &mut Self::Slab) {
        slab.clear();
    }
}

// ---------------------------------------------------------------------------
// Configuration, Stats & Internal Slot Table
// ---------------------------------------------------------------------------

/// Configuration for [`CasArena`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CasArenaConfig {
    /// Maximum live payload bytes permitted in the arena (`usize::MAX` for unbounded).
    pub max_live_bytes: usize,
    /// Target byte capacity of each newly allocated slab.
    pub slab_capacity_bytes: usize,
}

impl Default for CasArenaConfig {
    fn default() -> Self {
        Self {
            max_live_bytes: 512 * 1024 * 1024,
            slab_capacity_bytes: DEFAULT_CAS_SLAB_BYTES,
        }
    }
}

/// Snapshot of live occupancy and deduplication telemetry for a [`CasArena`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CasArenaStats {
    pub live_slots: usize,
    pub live_bytes: usize,
    pub total_slabs: usize,
    pub free_slabs: usize,
    pub dedup_hits: u64,
    pub slots_reclaimed: u64,
}

/// Summary returned by [`PromotionPin::promote_into`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PromoteReport {
    pub blocks_promoted: usize,
    pub bytes_promoted: u64,
}

/// Summary returned by [`EpochScope::finish`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EpochDropReport {
    pub epoch: EpochId,
    pub slots_reclaimed: usize,
    pub slabs_recycled: usize,
}

struct SlabRecord<S> {
    slab: S,
    epoch: EpochId,
    live_bytes: usize,
    live_slots: usize,
}

struct ArenaSlot {
    live: bool,
    generation: u32,
    hash: TreeHash,
    slab_id: usize,
    offset: usize,
    len: usize,
    epoch: EpochId,
    /// Unified Hold count: fork holds + staged holds + promotion holds + live parent-slot holds.
    ref_count: u32,
    /// Direct ephemeral child slots held by this slot (`ref_count += 1` on each).
    children: Vec<SlotId>,
}

struct ArenaInner<B: CasSlabBacking> {
    config: CasArenaConfig,
    slabs: Vec<SlabRecord<B::Slab>>,
    free_slabs: Vec<usize>,
    /// Active write slab per epoch (`EpochId::GENERAL` or open epoch).
    active_slab: HashMap<EpochId, usize>,
    slots: Vec<ArenaSlot>,
    free_slots: Vec<u32>,
    /// Lookup index keyed by `(epoch, hash)` so epoch-e slots never escape to other epochs!
    index: HashMap<(EpochId, TreeHash), SlotId>,
    /// Direct index of all live slots belonging to each non-general epoch for O(slabs) teardown.
    epoch_slots: HashMap<EpochId, Vec<SlotId>>,
    /// External PromotionPins currently holding slots in each non-general epoch.
    epoch_promo_pins: HashMap<EpochId, usize>,
    /// Live `ForkHandle`s currently open against each non-general epoch.
    epoch_live_forks: HashMap<EpochId, usize>,
    /// Currently open non-general `EpochScope`s (prevents orphaned writes after `finish()`).
    open_epochs: HashSet<EpochId>,
    live_slots: usize,
    live_bytes: usize,
    dedup_hits: u64,
    slots_reclaimed: u64,
}

impl<B: CasSlabBacking> ArenaInner<B> {
    fn get_live_slot(&self, id: SlotId) -> Result<&ArenaSlot, CasError> {
        let slot = self
            .slots
            .get(id.index as usize)
            .ok_or(CasError::StaleSlot(id))?;
        if !slot.live || slot.generation != id.generation {
            return Err(CasError::StaleSlot(id));
        }
        Ok(slot)
    }

    fn get_live_slot_mut(&mut self, id: SlotId) -> Result<&mut ArenaSlot, CasError> {
        let slot = self
            .slots
            .get_mut(id.index as usize)
            .ok_or(CasError::StaleSlot(id))?;
        if !slot.live || slot.generation != id.generation {
            return Err(CasError::StaleSlot(id));
        }
        Ok(slot)
    }

    fn lookup_visible(&self, hash: TreeHash, caller_epoch: EpochId) -> Option<SlotId> {
        if let Some(&id) = self.index.get(&(EpochId::GENERAL, hash)) {
            return Some(id);
        }
        if caller_epoch != EpochId::GENERAL
            && let Some(&id) = self.index.get(&(caller_epoch, hash))
        {
            return Some(id);
        }
        None
    }

    fn retain_slot(&mut self, id: SlotId) -> Result<(), CasError> {
        let slot = self.get_live_slot_mut(id)?;
        slot.ref_count = slot
            .ref_count
            .checked_add(1)
            .ok_or(CasError::RefCountOverflow(id))?;
        Ok(())
    }

    fn append_to_slab(
        &mut self,
        backing: &B,
        epoch: EpochId,
        bytes: &[u8],
    ) -> Result<(usize, usize), CasError> {
        if let Some(&slab_id) = self.active_slab.get(&epoch)
            && let Some(offset) = backing.append(&mut self.slabs[slab_id].slab, bytes)
        {
            return Ok((slab_id, offset));
        }

        // Try reusing a recycled slab with sufficient capacity.
        let needed = bytes.len();
        if let Some(pos) = self
            .free_slabs
            .iter()
            .position(|&sid| backing.capacity(&self.slabs[sid].slab) >= needed)
        {
            let slab_id = self.free_slabs.swap_remove(pos);
            self.slabs[slab_id].epoch = epoch;
            let offset = backing
                .append(&mut self.slabs[slab_id].slab, bytes)
                .expect("recycled slab has sufficient capacity");
            self.active_slab.insert(epoch, slab_id);
            return Ok((slab_id, offset));
        }

        // Allocate a fresh slab.
        let cap = self.config.slab_capacity_bytes.max(needed);
        let mut slab = backing.alloc_slab(cap)?;
        let offset = backing
            .append(&mut slab, bytes)
            .ok_or_else(|| CasError::SlabAlloc("fresh slab refused append".into()))?;
        let slab_id = self.slabs.len();
        self.slabs.push(SlabRecord {
            slab,
            epoch,
            live_bytes: 0,
            live_slots: 0,
        });
        self.active_slab.insert(epoch, slab_id);
        Ok((slab_id, offset))
    }

    fn insert_bottom_up(
        &mut self,
        backing: &B,
        hash: TreeHash,
        bytes: &[u8],
        eph_children: &[SlotId],
        epoch: EpochId,
    ) -> Result<SlotId, CasError> {
        if epoch != EpochId::GENERAL && !self.open_epochs.contains(&epoch) {
            return Err(CasError::EpochClosed(epoch));
        }
        // Dedup check under write lock.
        if let Some(existing) = self.lookup_visible(hash, epoch) {
            self.retain_slot(existing)?;
            self.dedup_hits += 1;
            return Ok(existing);
        }

        // Budget check before allocating.
        let next_live = self.live_bytes.saturating_add(bytes.len());
        if next_live > self.config.max_live_bytes {
            return Err(CasError::BudgetExceeded {
                limit: self.config.max_live_bytes,
                needed: next_live,
            });
        }

        // Verify all direct ephemeral children are live, non-stale, and obey EpochScope isolation.
        let mut unique_children = Vec::with_capacity(eph_children.len());
        let mut seen = HashSet::with_capacity(eph_children.len());
        for &cid in eph_children {
            if !seen.insert(cid) {
                continue;
            }
            let cslot = self.get_live_slot(cid)?;
            if cslot.epoch != EpochId::GENERAL && cslot.epoch != epoch {
                return Err(CasError::EpochViolation {
                    slot_epoch: cslot.epoch,
                    caller_epoch: epoch,
                });
            }
            if cslot.ref_count == u32::MAX {
                return Err(CasError::RefCountOverflow(cid));
            }
            unique_children.push(cid);
        }

        // Allocate bytes in slab before mutating refcounts.
        let (slab_id, offset) = self.append_to_slab(backing, epoch, bytes)?;

        // Pin every direct ephemeral child (`ref_count += 1`).
        for &cid in &unique_children {
            self.slots[cid.index as usize].ref_count += 1;
        }

        // Install slot with `ref_count = 1`.
        let slot_id = if let Some(idx) = self.free_slots.pop() {
            let slot = &mut self.slots[idx as usize];
            slot.live = true;
            slot.hash = hash;
            slot.slab_id = slab_id;
            slot.offset = offset;
            slot.len = bytes.len();
            slot.epoch = epoch;
            slot.ref_count = 1;
            slot.children = unique_children;
            SlotId {
                index: idx,
                generation: slot.generation,
            }
        } else {
            let idx = u32::try_from(self.slots.len())
                .map_err(|_| CasError::SlabAlloc("CasArena slot table exceeded u32::MAX".into()))?;
            self.slots.push(ArenaSlot {
                live: true,
                generation: 0,
                hash,
                slab_id,
                offset,
                len: bytes.len(),
                epoch,
                ref_count: 1,
                children: unique_children,
            });
            SlotId {
                index: idx,
                generation: 0,
            }
        };

        self.slabs[slab_id].live_bytes += bytes.len();
        self.slabs[slab_id].live_slots += 1;
        self.live_slots += 1;
        self.live_bytes += bytes.len();

        // Publish into lookup index strictly AFTER all children are pinned!
        self.index.insert((epoch, hash), slot_id);
        if epoch != EpochId::GENERAL {
            self.epoch_slots.entry(epoch).or_default().push(slot_id);
        }
        Ok(slot_id)
    }

    /// Iterative cascade release on unified `ref_count` (exact Rust mirror of `CascadeStep`).
    fn release_slots(&mut self, backing: &B, initial: &[SlotId]) {
        let mut worklist: Vec<SlotId> = initial.to_vec();
        while let Some(id) = worklist.pop() {
            let Some(slot) = self.slots.get_mut(id.index as usize) else {
                continue;
            };
            if !slot.live || slot.generation != id.generation {
                continue;
            }
            debug_assert!(slot.ref_count > 0);
            slot.ref_count -= 1;
            if slot.ref_count > 0 {
                continue;
            }

            // Transition 1 -> 0: reclaim slot and cascade decrement to direct ephemeral children.
            let hash = slot.hash;
            let epoch = slot.epoch;
            let slab_id = slot.slab_id;
            let len = slot.len;
            let children = std::mem::take(&mut slot.children);

            slot.live = false;
            slot.generation = slot.generation.wrapping_add(1);
            self.free_slots.push(id.index);
            self.index.remove(&(epoch, hash));

            self.live_slots -= 1;
            self.live_bytes -= len;
            self.slots_reclaimed += 1;

            let slab_rec = &mut self.slabs[slab_id];
            slab_rec.live_slots -= 1;
            slab_rec.live_bytes -= len;
            if slab_rec.live_slots == 0 {
                let is_active = self.active_slab.get(&slab_rec.epoch) == Some(&slab_id);
                if is_active {
                    backing.reset(&mut slab_rec.slab);
                } else {
                    backing.reset(&mut slab_rec.slab);
                    slab_rec.epoch = EpochId::GENERAL;
                    self.free_slabs.push(slab_id);
                }
            }

            worklist.extend(children);
        }
    }

    /// O(slabs) bulk teardown of an [`EpochScope`]: reclaims all epoch-`e` slots, recycles all
    /// epoch-`e` slabs, and cascades refcount decrements cleanly to any epoch-0 children.
    fn drop_epoch(&mut self, backing: &B, epoch: EpochId) -> Result<EpochDropReport, CasError> {
        if self.epoch_promo_pins.get(&epoch).copied().unwrap_or(0) > 0 {
            return Err(CasError::EpochBusy(epoch));
        }
        self.open_epochs.remove(&epoch);

        let ep_slots = self.epoch_slots.remove(&epoch).unwrap_or_default();
        let mut reclaimed = 0usize;
        let mut general_children_to_release = Vec::new();

        for id in ep_slots {
            let Some(slot) = self.slots.get_mut(id.index as usize) else {
                continue;
            };
            if !slot.live || slot.generation != id.generation || slot.epoch != epoch {
                continue;
            }
            let hash = slot.hash;
            let len = slot.len;
            let slab_id = slot.slab_id;
            let children = std::mem::take(&mut slot.children);

            slot.live = false;
            slot.ref_count = 0;
            slot.generation = slot.generation.wrapping_add(1);
            self.free_slots.push(id.index);
            self.index.remove(&(epoch, hash));

            self.live_slots -= 1;
            self.live_bytes -= len;
            self.slots_reclaimed += 1;
            reclaimed += 1;

            let slab_rec = &mut self.slabs[slab_id];
            slab_rec.live_slots = slab_rec.live_slots.saturating_sub(1);
            slab_rec.live_bytes = slab_rec.live_bytes.saturating_sub(len);

            for child in children {
                if let Ok(cs) = self.get_live_slot(child)
                    && cs.epoch == EpochId::GENERAL
                {
                    general_children_to_release.push(child);
                }
            }
        }

        // Recycle every slab owned by this epoch in O(slabs).
        self.active_slab.remove(&epoch);
        let mut slabs_recycled = 0usize;
        for (slab_id, rec) in self.slabs.iter_mut().enumerate() {
            if rec.epoch == epoch {
                backing.reset(&mut rec.slab);
                rec.live_slots = 0;
                rec.live_bytes = 0;
                rec.epoch = EpochId::GENERAL;
                if !self.free_slabs.contains(&slab_id) {
                    self.free_slabs.push(slab_id);
                }
                slabs_recycled += 1;
            }
        }

        // Release any epoch-0 slots that were held as children by epoch-e slots.
        if !general_children_to_release.is_empty() {
            self.release_slots(backing, &general_children_to_release);
        }

        Ok(EpochDropReport {
            epoch,
            slots_reclaimed: reclaimed,
            slabs_recycled,
        })
    }
}

// ---------------------------------------------------------------------------
// Public CasArena, ForkHandle, PromotionPin, and EpochScope
// ---------------------------------------------------------------------------

/// Shared speculative content-addressed arena supporting high-density branching, generation-safe
/// handles, single-refcount reclamation, zero-allocation promotion, and O(slabs) epochs.
pub struct CasArena<B: CasSlabBacking = VecSlabBacking> {
    backing: B,
    next_epoch: AtomicU64,
    inner: RwLock<ArenaInner<B>>,
}

impl std::fmt::Debug for CasArena<VecSlabBacking> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CasArena")
            .field("stats", &self.stats())
            .finish()
    }
}

impl Default for CasArena<VecSlabBacking> {
    fn default() -> Self {
        Self::new(CasArenaConfig::default())
    }
}

impl CasArena<VecSlabBacking> {
    /// Create a [`CasArena`] using the default safe [`VecSlabBacking`].
    pub fn new(config: CasArenaConfig) -> Self {
        Self::with_backing(
            VecSlabBacking {
                default_slab_bytes: config.slab_capacity_bytes,
            },
            config,
        )
    }
}

impl<B: CasSlabBacking> CasArena<B> {
    /// Create a [`CasArena`] with a custom [`CasSlabBacking`].
    pub fn with_backing(backing: B, config: CasArenaConfig) -> Self {
        Self {
            backing,
            next_epoch: AtomicU64::new(1),
            inner: RwLock::new(ArenaInner {
                config,
                slabs: Vec::new(),
                free_slabs: Vec::new(),
                active_slab: HashMap::new(),
                slots: Vec::new(),
                free_slots: Vec::new(),
                index: HashMap::new(),
                epoch_slots: HashMap::new(),
                epoch_promo_pins: HashMap::new(),
                epoch_live_forks: HashMap::new(),
                open_epochs: HashSet::new(),
                live_slots: 0,
                live_bytes: 0,
                dedup_hits: 0,
                slots_reclaimed: 0,
            }),
        }
    }

    /// Snapshot live arena statistics.
    pub fn stats(&self) -> CasArenaStats {
        let g = self.inner.read().expect("CasArena lock poisoned");
        CasArenaStats {
            live_slots: g.live_slots,
            live_bytes: g.live_bytes,
            total_slabs: g.slabs.len(),
            free_slabs: g.free_slabs.len(),
            dedup_hits: g.dedup_hits,
            slots_reclaimed: g.slots_reclaimed,
        }
    }

    /// Open a speculative [`ForkHandle`] in the general refcounted arena (`EpochId::GENERAL`)
    /// anchored by a downward-closed persistent [`SnapshotView`] Hold `base_hold`.
    pub fn open_fork<S: SnapshotView>(self: &Arc<Self>, base_hold: Arc<S>) -> ForkHandle<S, B> {
        ForkHandle {
            arena: Arc::clone(self),
            base_hold,
            epoch: EpochId::GENERAL,
            owned: HashMap::new(),
            roots: Vec::new(),
        }
    }

    /// Open a strict non-escaping [`EpochScope`] for a speculative round (e.g., a consensus
    /// height or search generation) whose losing forks reclaim in O(slabs).
    pub fn begin_epoch(self: &Arc<Self>) -> EpochScope<B> {
        let id = EpochId(self.next_epoch.fetch_add(1, Ordering::Relaxed));
        if let Ok(mut g) = self.inner.write() {
            g.open_epochs.insert(id);
        }
        EpochScope {
            arena: Arc::clone(self),
            epoch: id,
            closed: false,
        }
    }

    /// Read a slot by its generation-qualified [`SlotId`], rejecting stale handles.
    pub fn read_slot(&self, id: SlotId) -> Result<Bytes, CasError> {
        let g = self.inner.read().map_err(|_| CasError::Poisoned)?;
        let slot = g.get_live_slot(id)?;
        let slice = self
            .backing
            .slice(&g.slabs[slot.slab_id].slab, slot.offset, slot.len);
        Ok(Bytes::copy_from_slice(slice))
    }
}

// ---------------------------------------------------------------------------
// ForkHandle & Atomic-Rollback ForkWriteGuard
// ---------------------------------------------------------------------------

/// Speculative fork handle owning a set of generation-qualified arena slots plus a downward-closed
/// [`SnapshotView`] Hold over the persistent base provider.
///
/// Dropping a `ForkHandle` automatically releases its arena holds (`ref_count -= 1`, cascading to
/// 0) and drops its `Arc<S>` reference to the base snapshot Hold.
pub struct ForkHandle<S: SnapshotView, B: CasSlabBacking = VecSlabBacking> {
    arena: Arc<CasArena<B>>,
    base_hold: Arc<S>,
    epoch: EpochId,
    owned: HashMap<TreeHash, SlotId>,
    roots: Vec<TreeHash>,
}

impl<S: SnapshotView, B: CasSlabBacking> Drop for ForkHandle<S, B> {
    fn drop(&mut self) {
        if self.epoch != EpochId::GENERAL || !self.owned.is_empty() {
            let ids: Vec<SlotId> = self.owned.values().copied().collect();
            if let Ok(mut g) = self.arena.inner.write() {
                if self.epoch != EpochId::GENERAL
                    && let Some(cnt) = g.epoch_live_forks.get_mut(&self.epoch)
                {
                    *cnt = cnt.saturating_sub(1);
                    if *cnt == 0 {
                        g.epoch_live_forks.remove(&self.epoch);
                    }
                }
                if !ids.is_empty() {
                    g.release_slots(&self.arena.backing, &ids);
                }
            }
        }
    }
}

impl<S: SnapshotView, B: CasSlabBacking> ForkHandle<S, B> {
    /// Epoch owning this fork (`EpochId::GENERAL` for general arena forks).
    pub fn epoch(&self) -> EpochId {
        self.epoch
    }

    /// Root hashes committed to this fork via [`Self::dehydrate`] or [`Self::record_root`].
    pub fn roots(&self) -> &[TreeHash] {
        &self.roots
    }

    /// Number of distinct arena slots directly held by this fork.
    pub fn owned_slot_count(&self) -> usize {
        self.owned.len()
    }

    /// Borrow the downward-closed persistent [`SnapshotView`] Hold backing this fork.
    pub fn base_hold(&self) -> &Arc<S> {
        &self.base_hold
    }

    /// Record a root hash whose DAG is already satisfied by this fork.
    pub fn record_root(&mut self, root: TreeHash) {
        if !self.roots.contains(&root) {
            self.roots.push(root);
        }
    }

    /// Fail-closed reachability check & retention (`try_retain`) for a single hash within this
    /// fork: returns `Ok(true)` iff `hash` is held by this fork, in `base_hold`, or already
    /// installed in the arena (within `EpochId::GENERAL` or `self.epoch`, retaining it).
    pub fn try_retain(&mut self, hash: &TreeHash) -> Result<bool, CasError> {
        if self.owned.contains_key(hash) {
            return Ok(true);
        }
        if self.base_hold.contains(hash)? {
            return Ok(true);
        }
        let mut g = self.arena.inner.write().map_err(|_| CasError::Poisoned)?;
        if self.epoch != EpochId::GENERAL && !g.open_epochs.contains(&self.epoch) {
            return Err(CasError::EpochClosed(self.epoch));
        }
        if let Some(slot_id) = g.lookup_visible(*hash, self.epoch) {
            g.retain_slot(slot_id)?;
            g.dedup_hits += 1;
            drop(g);
            self.owned.insert(*hash, slot_id);
            return Ok(true);
        }
        Ok(false)
    }

    /// Low-level atomic bottom-up insertion of `(hash, bytes)` with explicit `children`.
    ///
    /// Fails closed with [`CasError::MissingColdChild`] if any child in `children` is neither in
    /// `base_hold` nor held by this fork / arena.
    pub fn put_block_bottom_up(
        &mut self,
        hash: TreeHash,
        bytes: &[u8],
        children: &[TreeHash],
    ) -> Result<Option<SlotId>, CasError> {
        if let Some(&id) = self.owned.get(&hash) {
            return Ok(Some(id));
        }
        if self.base_hold.contains(&hash)? {
            return Ok(None);
        }

        let mut guard = ForkWriteGuard::new(self);
        let mut eph_child_slots = Vec::new();
        for &c in children {
            if let Some(cid) = guard.ensure_present_or_retain(c)? {
                eph_child_slots.push(cid);
            }
        }
        let id = guard.insert_staged(hash, bytes, &eph_child_slots)?;
        guard.commit();
        Ok(Some(id))
    }

    /// Dehydrate a [`ProtoArc`] bottom-up into this fork under `alg`, verifying every `Cold`
    /// child fails closed ([`CasError::MissingColdChild`]) and rolling back all staged slots on
    /// any error (such as [`CasError::BudgetExceeded`]).
    pub fn dehydrate(&mut self, arc: &ProtoArc, alg: &dyn HasherAlg) -> Result<TreeHash, CasError> {
        let root = self.dehydrate_node_without_root(arc.root(), alg)?;
        self.record_root(root);
        Ok(root)
    }

    pub(crate) fn dehydrate_node_without_root(
        &mut self,
        node: &ProtoNode,
        alg: &dyn HasherAlg,
    ) -> Result<TreeHash, CasError> {
        let mut guard = ForkWriteGuard::new(self);
        let root = guard.dehydrate_node(node, alg)?;
        guard.commit();
        Ok(root)
    }

    /// Acquire an independent [`PromotionPin`] Hold on all arena slots owned by this fork.
    ///
    /// Once acquired, this [`ForkHandle`] may be discarded concurrently while the [`PromotionPin`]
    /// safely streams borrowed slices into a persistent [`WriteTransaction`].
    pub fn begin_promote(&self) -> Result<PromotionPin<S, B>, CasError> {
        let mut g = self.arena.inner.write().map_err(|_| CasError::Poisoned)?;
        let mut held = Vec::with_capacity(self.owned.len());
        let mut held_epoch_slots = false;

        for &id in self.owned.values() {
            if let Err(e) = g.retain_slot(id) {
                g.release_slots(&self.arena.backing, &held);
                return Err(e);
            }
            if g.slots[id.index as usize].epoch != EpochId::GENERAL {
                held_epoch_slots = true;
            }
            held.push(id);
        }

        let pinned_epoch = if held_epoch_slots {
            *g.epoch_promo_pins.entry(self.epoch).or_insert(0) += 1;
            Some(self.epoch)
        } else {
            None
        };

        Ok(PromotionPin {
            arena: Arc::clone(&self.arena),
            base_hold: Arc::clone(&self.base_hold),
            held,
            roots: self.roots.clone(),
            pinned_epoch,
        })
    }
}

impl<S: SnapshotView, B: CasSlabBacking> BlockReader for ForkHandle<S, B> {
    fn get(&self, hash: &TreeHash) -> Result<Option<Bytes>, StoreError> {
        if let Some(&id) = self.owned.get(hash) {
            return Ok(Some(self.arena.read_slot(id)?));
        }
        {
            let g = self.arena.inner.read().map_err(|_| CasError::Poisoned)?;
            if let Some(id) = g.lookup_visible(*hash, self.epoch)
                && let Ok(slot) = g.get_live_slot(id)
            {
                let slice =
                    self.arena
                        .backing
                        .slice(&g.slabs[slot.slab_id].slab, slot.offset, slot.len);
                return Ok(Some(Bytes::copy_from_slice(slice)));
            }
        }
        self.base_hold.get(hash)
    }

    fn contains(&self, hash: &TreeHash) -> Result<bool, StoreError> {
        if self.owned.contains_key(hash) {
            return Ok(true);
        }
        {
            let g = self.arena.inner.read().map_err(|_| CasError::Poisoned)?;
            if g.lookup_visible(*hash, self.epoch).is_some() {
                return Ok(true);
            }
        }
        self.base_hold.contains(hash)
    }
}

impl<S: SnapshotView + DynBorrowedBlockReader, B: CasSlabBacking> DynBorrowedBlockReader
    for ForkHandle<S, B>
{
    fn get_with(&self, hash: &TreeHash, f: &mut dyn FnMut(&[u8])) -> Result<bool, StoreError> {
        {
            let g = self.arena.inner.read().map_err(|_| CasError::Poisoned)?;
            let slot_opt = self
                .owned
                .get(hash)
                .copied()
                .or_else(|| g.lookup_visible(*hash, self.epoch));
            if let Some(id) = slot_opt
                && let Ok(slot) = g.get_live_slot(id)
            {
                let slice =
                    self.arena
                        .backing
                        .slice(&g.slabs[slot.slab_id].slab, slot.offset, slot.len);
                f(slice);
                return Ok(true);
            }
        }
        self.base_hold.get_with(hash, f)
    }
}

/// Staged dehydration guard rolling back every tentatively retained/inserted slot on `Drop` if
/// [`Self::commit`] is not called (e.g. on `BudgetExceeded` or `MissingColdChild`).
pub(crate) struct ForkWriteGuard<'a, S: SnapshotView, B: CasSlabBacking> {
    fork: &'a mut ForkHandle<S, B>,
    staged: HashMap<TreeHash, SlotId>,
    committed: bool,
}

impl<'a, S: SnapshotView, B: CasSlabBacking> ForkWriteGuard<'a, S, B> {
    pub(crate) fn new(fork: &'a mut ForkHandle<S, B>) -> Self {
        Self {
            fork,
            staged: HashMap::new(),
            committed: false,
        }
    }

    pub(crate) fn commit(mut self) {
        self.committed = true;
        for (h, id) in self.staged.drain() {
            self.fork.owned.insert(h, id);
        }
    }

    /// Check whether `hash` is satisfied in this fork/base or retainable from the arena.
    /// Returns `Ok(Some(slot_id))` if ephemeral in arena, `Ok(None)` if satisfied by `base_hold`,
    /// or `Err(CasError::MissingColdChild(hash))` if absent!
    fn ensure_present_or_retain(&mut self, hash: TreeHash) -> Result<Option<SlotId>, CasError> {
        if let Some(&id) = self.fork.owned.get(&hash) {
            return Ok(Some(id));
        }
        if let Some(&id) = self.staged.get(&hash) {
            return Ok(Some(id));
        }
        if self.fork.base_hold.contains(&hash)? {
            return Ok(None);
        }
        let mut g = self
            .fork
            .arena
            .inner
            .write()
            .map_err(|_| CasError::Poisoned)?;
        if let Some(id) = g.lookup_visible(hash, self.fork.epoch) {
            g.retain_slot(id)?;
            g.dedup_hits += 1;
            drop(g);
            self.staged.insert(hash, id);
            return Ok(Some(id));
        }
        Err(CasError::MissingColdChild(hash))
    }

    pub(crate) fn try_existing(
        &mut self,
        hash: TreeHash,
    ) -> Result<Option<Option<SlotId>>, CasError> {
        if let Some(&id) = self.fork.owned.get(&hash) {
            return Ok(Some(Some(id)));
        }
        if let Some(&id) = self.staged.get(&hash) {
            return Ok(Some(Some(id)));
        }
        if self.fork.base_hold.contains(&hash)? {
            return Ok(Some(None));
        }
        let mut g = self
            .fork
            .arena
            .inner
            .write()
            .map_err(|_| CasError::Poisoned)?;
        if let Some(id) = g.lookup_visible(hash, self.fork.epoch) {
            g.retain_slot(id)?;
            g.dedup_hits += 1;
            drop(g);
            self.staged.insert(hash, id);
            return Ok(Some(Some(id)));
        }
        Ok(None)
    }

    pub(crate) fn insert_staged(
        &mut self,
        hash: TreeHash,
        bytes: &[u8],
        eph_children: &[SlotId],
    ) -> Result<SlotId, CasError> {
        let mut g = self
            .fork
            .arena
            .inner
            .write()
            .map_err(|_| CasError::Poisoned)?;
        let id = g.insert_bottom_up(
            &self.fork.arena.backing,
            hash,
            bytes,
            eph_children,
            self.fork.epoch,
        )?;
        drop(g);
        self.staged.insert(hash, id);
        Ok(id)
    }

    pub(crate) fn dehydrate_node(
        &mut self,
        node: &ProtoNode,
        alg: &dyn HasherAlg,
    ) -> Result<TreeHash, CasError> {
        let hash = node.hash_for(alg)?;
        if self.try_existing(hash)?.is_some() {
            return Ok(hash);
        }

        let cfg = node.chunk_config();
        let cached_leaves = node.cached_leaf_digests_for(alg.algorithm_id());
        let mut child_slots = Vec::new();
        for (&field_number, value) in node.fields() {
            if let FieldValue::Repeated(items) = value
                && items.len() > COLLECTION_THRESHOLD
            {
                let levels = node
                    .list_levels(alg, field_number)?
                    .expect("hot list above threshold has levels");
                if let Some(id) = self.dehydrate_list(node, items, &levels, alg)? {
                    child_slots.push(id);
                }
            }
            let is_chunked_leaf = matches!(
                value,
                FieldValue::Bytes(b) if b.len() > cfg.inline_bytes_threshold
            ) || matches!(
                value,
                FieldValue::String(s) if s.len() > cfg.inline_bytes_threshold
            );
            if is_chunked_leaf
                && let Some(&leaf_root) =
                    cached_leaves.as_deref().and_then(|m| m.get(&field_number))
                && let Some(existing_slot) = self.try_existing(leaf_root)?
            {
                if let Some(id) = existing_slot {
                    child_slots.push(id);
                }
                continue;
            }
            self.dehydrate_value(value, cfg, alg, &mut child_slots)?;
        }

        let bytes = encode_node_block_with(alg, node)?;
        self.insert_staged(hash, &bytes, &child_slots)?;
        Ok(hash)
    }

    fn dehydrate_value(
        &mut self,
        value: &FieldValue,
        cfg: &ChunkTreeConfig,
        alg: &dyn HasherAlg,
        parent_children: &mut Vec<SlotId>,
    ) -> Result<(), CasError> {
        let alg_id = alg.algorithm_id();
        match value {
            FieldValue::Message(NodeRef::Hot(child)) => {
                let h = self.dehydrate_node(child, alg)?;
                if let Some(id) = self.ephemeral_slot_of(h) {
                    parent_children.push(id);
                }
            }
            // P0 FIX: verify every Cold child is held in base_hold or arena; fail closed if not!
            FieldValue::Message(NodeRef::Cold(c)) => {
                let h = c
                    .get(alg_id)
                    .ok_or(ArcError::MissingAlgorithmHash { algorithm: alg_id })?;
                if let Some(id) = self.ensure_present_or_retain(h)? {
                    parent_children.push(id);
                }
            }
            FieldValue::ColdBytes(c) | FieldValue::ColdString(c) => {
                let h = c
                    .get(alg_id)
                    .ok_or(ArcError::MissingAlgorithmHash { algorithm: alg_id })?;
                if let Some(id) = self.ensure_present_or_retain(h)? {
                    parent_children.push(id);
                }
            }
            FieldValue::ColdRepeated(c) => {
                let h = c
                    .get(alg_id)
                    .ok_or(ArcError::MissingAlgorithmHash { algorithm: alg_id })?;
                if let Some(id) = self.ensure_present_or_retain(h)? {
                    parent_children.push(id);
                }
            }
            FieldValue::Bytes(b) if b.len() > cfg.inline_bytes_threshold => {
                let h = self.dehydrate_chunk_tree(b, false, cfg, alg)?;
                if let Some(id) = self.ephemeral_slot_of(h) {
                    parent_children.push(id);
                }
            }
            FieldValue::String(s) if s.len() > cfg.inline_bytes_threshold => {
                let h = self.dehydrate_chunk_tree(s.as_bytes(), true, cfg, alg)?;
                if let Some(id) = self.ephemeral_slot_of(h) {
                    parent_children.push(id);
                }
            }
            FieldValue::Repeated(items) => {
                for item in items.iter() {
                    self.dehydrate_value(item, cfg, alg, parent_children)?;
                }
            }
            FieldValue::Map(entries) => {
                for v in entries.values() {
                    self.dehydrate_value(v, cfg, alg, parent_children)?;
                }
            }
            FieldValue::MerkleMap(mm) => {
                if let Some(id) = self.dehydrate_merkle_map(mm, alg)? {
                    parent_children.push(id);
                }
            }
            FieldValue::Scalar(_)
            | FieldValue::Bytes(_)
            | FieldValue::String(_)
            | FieldValue::Stub(_) => {}
        }
        Ok(())
    }

    fn dehydrate_merkle_map(
        &mut self,
        mm: &MerkleMap,
        alg: &dyn HasherAlg,
    ) -> Result<Option<SlotId>, CasError> {
        let alg_id = alg.algorithm_id();
        match mm.root_state() {
            MapRoot::Empty => Ok(None),
            MapRoot::ColdRoot { promoted_hash } => {
                if promoted_hash.algorithm_id() != alg_id {
                    return Err(CasError::Arc(ArcError::MissingAlgorithmHash {
                        algorithm: alg_id,
                    }));
                }
                self.ensure_present_or_retain(*promoted_hash)
            }
            MapRoot::Tree(root_tree) => {
                let promoted_hash = mm.promoted_root_hash(alg)?;
                if let Some(existing) = self.try_existing(promoted_hash)? {
                    return Ok(existing);
                }
                let cfg = mm.chunk_config();
                let (inner_hash, inner_slot) = self.dehydrate_map_tree(root_tree, cfg, alg)?;
                let root_block = protoarc_rule::encode_map_root_block(mm.len(), &inner_hash);
                let root_child_slots: Vec<SlotId> = inner_slot.into_iter().collect();
                let id = self.insert_staged(promoted_hash, &root_block, &root_child_slots)?;
                Ok(Some(id))
            }
        }
    }

    fn dehydrate_map_tree(
        &mut self,
        tree: &MapTree,
        cfg: ChunkTreeConfig,
        alg: &dyn HasherAlg,
    ) -> Result<(TreeHash, Option<SlotId>), CasError> {
        let alg_id = alg.algorithm_id();
        if let MapTree::Cold(h) = tree {
            if h.algorithm_id() != alg_id {
                return Err(CasError::Arc(ArcError::MissingAlgorithmHash {
                    algorithm: alg_id,
                }));
            }
            let slot = self.ensure_present_or_retain(*h)?;
            return Ok((*h, slot));
        }

        let hash = tree.hash_for(alg, cfg)?;
        if let Some(existing) = self.try_existing(hash)? {
            return Ok((hash, existing));
        }

        let mut child_slots = Vec::new();
        let block = match tree {
            MapTree::Cold(_) => unreachable!("handled above"),
            MapTree::SingleLeaf { key, value, .. } => {
                self.dehydrate_value(value, &cfg, alg, &mut child_slots)?;
                encode_single_leaf_block(key, value, alg, cfg)?
            }
            MapTree::MultiLeaf { entries, .. } => {
                for v in entries.values() {
                    self.dehydrate_value(v, &cfg, alg, &mut child_slots)?;
                }
                encode_multi_leaf_block(entries, alg, cfg)?
            }
            MapTree::Internal { children, .. } => {
                let mut hashes = [TreeHash::ZERO; 16];
                let n = children.slots.len();
                for (h_slot, child) in hashes.iter_mut().zip(children.slots.iter()) {
                    let (ch, c_slot) = self.dehydrate_map_tree(child, cfg, alg)?;
                    *h_slot = ch;
                    if let Some(id) = c_slot {
                        child_slots.push(id);
                    }
                }
                encode_internal_block(children.bitmap, &hashes[..n], alg, cfg)?
            }
        };

        let id = self.insert_staged(hash, &block, &child_slots)?;
        Ok((hash, Some(id)))
    }

    fn ephemeral_slot_of(&self, hash: TreeHash) -> Option<SlotId> {
        self.staged
            .get(&hash)
            .or_else(|| self.fork.owned.get(&hash))
            .copied()
    }

    fn dehydrate_list(
        &mut self,
        node: &ProtoNode,
        items: &[FieldValue],
        levels: &CollectionLevels,
        alg: &dyn HasherAlg,
    ) -> Result<Option<SlotId>, CasError> {
        let root_h = levels.root();
        if let Some(existing) = self.try_existing(root_h)? {
            return Ok(existing);
        }
        let shape = levels.shape();
        let cfg = node.chunk_config();

        // Install leaves bottom-up first.
        if shape.kind == LeafKind::Values {
            for (leaf, &leaf_hash) in levels.leaves().iter().enumerate() {
                if self.try_existing(leaf_hash)?.is_some() {
                    continue;
                }
                let (start, count) = shape.leaf_elements(leaf);
                let chunk = &items[start..start + count];
                if whole_chunk_stub(chunk)?.is_some() {
                    let mk = hidden_chunk_key(alg, &leaf_hash);
                    if self.try_existing(mk)?.is_none() {
                        let block = encode_hidden_chunk_block(&leaf_hash);
                        self.insert_staged(mk, &block, &[])?;
                    }
                    continue;
                }
                let mut leaf_children = Vec::new();
                for item in chunk {
                    self.dehydrate_value(item, cfg, alg, &mut leaf_children)?;
                }
                let view = ProtoRepeatedView {
                    items: chunk,
                    alg,
                    child_hashes: None,
                    digest: None,
                };
                let (digest, block) =
                    encode_list_chunk_dyn(alg, cfg, node.mode(), &view).map_err(ArcError::from)?;
                if digest != leaf_hash {
                    return Err(CasError::Arc(ArcError::CorruptBlock {
                        expected: leaf_hash,
                        actual: digest,
                    }));
                }
                self.insert_staged(leaf_hash, &block, &leaf_children)?;
            }
        } else {
            for item in items {
                let mut dummy = Vec::new();
                self.dehydrate_value(item, cfg, alg, &mut dummy)?;
            }
        }

        // Install internal collection nodes bottom-up.
        for (lvl, level) in levels.levels().iter().enumerate().skip(1) {
            let below = &levels.levels()[lvl - 1];
            for (i, &node_hash) in level.iter().enumerate() {
                if self.try_existing(node_hash)?.is_some() {
                    continue;
                }
                let start = i * protoarc_rule::COLLECTION_ARITY;
                let end = (start + protoarc_rule::COLLECTION_ARITY).min(below.len());
                let slice = &below[start..end];
                let mut child_slots = Vec::new();
                for &ch in slice {
                    if let Some(id) = self.ephemeral_slot_of(ch) {
                        child_slots.push(id);
                    } else if let Some(id) = self.ephemeral_slot_of(hidden_chunk_key(alg, &ch)) {
                        child_slots.push(id);
                    }
                }
                let block = encode_list_node_block(shape.mode, slice);
                self.insert_staged(node_hash, &block, &child_slots)?;
            }
        }

        // Install collection root.
        let inner = levels.inner_root();
        let mut root_children = Vec::new();
        if let Some(id) = self.ephemeral_slot_of(inner) {
            root_children.push(id);
        }
        let block = encode_list_root_block(shape.mode, shape.kind, shape.len, &inner);
        Ok(Some(self.insert_staged(root_h, &block, &root_children)?))
    }

    fn dehydrate_chunk_tree(
        &mut self,
        bytes: &[u8],
        is_string: bool,
        cfg: &ChunkTreeConfig,
        alg: &dyn HasherAlg,
    ) -> Result<TreeHash, CasError> {
        cfg.validate().map_err(ArcError::from)?;
        let mut level: Vec<TreeHash> = Vec::new();
        if bytes.is_empty() {
            let leaf_h = alg.hash_chunk_leaf(is_string, &[]);
            if self.try_existing(leaf_h)?.is_none() {
                let block = encode_chunk_leaf_bytes(&[])?;
                self.insert_staged(leaf_h, &block, &[])?;
            }
            level.push(leaf_h);
        } else {
            for chunk in bytes.chunks(cfg.chunk_size) {
                let leaf_h = alg.hash_chunk_leaf(is_string, chunk);
                if self.try_existing(leaf_h)?.is_none() {
                    let block = encode_chunk_leaf_bytes(chunk)?;
                    self.insert_staged(leaf_h, &block, &[])?;
                }
                level.push(leaf_h);
            }
        }

        while level.len() > 1 {
            let mut next = Vec::with_capacity(level.len().div_ceil(cfg.arity));
            for group in level.chunks(cfg.arity) {
                let node_h = alg.hash_chunk_node(is_string, group);
                if self.try_existing(node_h)?.is_none() {
                    let child_slots: Vec<SlotId> = group
                        .iter()
                        .filter_map(|&c| self.ephemeral_slot_of(c))
                        .collect();
                    let block = encode_chunk_node_bytes(group)?;
                    self.insert_staged(node_h, &block, &child_slots)?;
                }
                next.push(node_h);
            }
            level = next;
        }

        let inner_root = level[0];
        let root_h = alg.hash_chunk_root(is_string, bytes.len(), inner_root);
        if self.try_existing(root_h)?.is_none() {
            let child_slots: Vec<SlotId> = self.ephemeral_slot_of(inner_root).into_iter().collect();
            let block = encode_chunk_root_bytes(bytes.len(), inner_root)?;
            self.insert_staged(root_h, &block, &child_slots)?;
        }
        Ok(root_h)
    }
}

impl<S: SnapshotView, B: CasSlabBacking> Drop for ForkWriteGuard<'_, S, B> {
    fn drop(&mut self) {
        if self.committed || self.staged.is_empty() {
            return;
        }
        let ids: Vec<SlotId> = self.staged.values().copied().collect();
        if let Ok(mut g) = self.fork.arena.inner.write() {
            g.release_slots(&self.fork.arena.backing, &ids);
        }
    }
}

fn encode_chunk_leaf_bytes(chunk: &[u8]) -> Result<Vec<u8>, CasError> {
    use protoarc_rule::{ByteSink, VecSink, varint};
    let mut sink = VecSink(Vec::with_capacity(4 + 10 + chunk.len()));
    sink.write(CHUNK_LEAF_MAGIC).map_err(ArcError::from)?;
    varint::write_varint_u64(chunk.len() as u64, &mut sink).map_err(ArcError::from)?;
    sink.write(chunk).map_err(ArcError::from)?;
    Ok(sink.0)
}

fn encode_chunk_node_bytes(children: &[TreeHash]) -> Result<Vec<u8>, CasError> {
    use protoarc_rule::{ByteSink, VecSink, varint};
    let mut sink = VecSink(Vec::with_capacity(4 + 10 + children.len() * 32));
    sink.write(CHUNK_NODE_MAGIC).map_err(ArcError::from)?;
    varint::write_varint_u64(children.len() as u64, &mut sink).map_err(ArcError::from)?;
    for c in children {
        sink.write(c.as_bytes()).map_err(ArcError::from)?;
    }
    Ok(sink.0)
}

fn encode_chunk_root_bytes(total_len: usize, inner_root: TreeHash) -> Result<Vec<u8>, CasError> {
    use protoarc_rule::{ByteSink, VecSink, varint};
    let mut sink = VecSink(Vec::with_capacity(4 + 10 + 32));
    sink.write(CHUNK_ROOT_MAGIC).map_err(ArcError::from)?;
    varint::write_varint_u64(total_len as u64, &mut sink).map_err(ArcError::from)?;
    sink.write(inner_root.as_bytes()).map_err(ArcError::from)?;
    Ok(sink.0)
}

// ---------------------------------------------------------------------------
// PromotionPin: Concurrent Promotion & Zero-Allocation BorrowedBlock Streaming
// ---------------------------------------------------------------------------

/// Independent Hold keeping a fork's arena blocks alive during promotion into a persistent
/// [`WriteTransaction`] (even if the source [`ForkHandle`] is discarded concurrently).
pub struct PromotionPin<S: SnapshotView, B: CasSlabBacking = VecSlabBacking> {
    arena: Arc<CasArena<B>>,
    base_hold: Arc<S>,
    held: Vec<SlotId>,
    roots: Vec<TreeHash>,
    pinned_epoch: Option<EpochId>,
}

impl<S: SnapshotView, B: CasSlabBacking> Drop for PromotionPin<S, B> {
    fn drop(&mut self) {
        if let Ok(mut g) = self.arena.inner.write() {
            if let Some(ep) = self.pinned_epoch
                && let Some(cnt) = g.epoch_promo_pins.get_mut(&ep)
            {
                *cnt = cnt.saturating_sub(1);
                if *cnt == 0 {
                    g.epoch_promo_pins.remove(&ep);
                }
            }
            if !self.held.is_empty() {
                g.release_slots(&self.arena.backing, &self.held);
            }
        }
    }
}

impl<S: SnapshotView, B: CasSlabBacking> PromotionPin<S, B> {
    /// Roots held by this promotion pin.
    pub fn roots(&self) -> &[TreeHash] {
        &self.roots
    }

    /// Borrow the underlying base snapshot Hold.
    pub fn base_hold(&self) -> &Arc<S> {
        &self.base_hold
    }

    /// Stream every held arena block directly into `tx` as zero-allocation [`BorrowedBlock`]
    /// slices borrowed straight from [`CasArena`]'s slabs (zero `Arc<[u8]>` allocation, zero
    /// re-hashing).
    pub fn promote_into<Tx: WriteTransaction + ?Sized>(
        &self,
        tx: &mut Tx,
    ) -> Result<PromoteReport, CasError> {
        let g = self.arena.inner.read().map_err(|_| CasError::Poisoned)?;
        let mut batch: Vec<BorrowedBlock<'_>> = Vec::with_capacity(self.held.len());
        let mut bytes_promoted = 0u64;
        for &id in &self.held {
            let slot = g.get_live_slot(id)?;
            let slice =
                self.arena
                    .backing
                    .slice(&g.slabs[slot.slab_id].slab, slot.offset, slot.len);
            bytes_promoted += slice.len() as u64;
            batch.push(BorrowedBlock::new(slot.hash, slice));
        }
        tx.put_blocks(&batch)?;
        Ok(PromoteReport {
            blocks_promoted: batch.len(),
            bytes_promoted,
        })
    }
}

// ---------------------------------------------------------------------------
// EpochScope: Strict Non-Escaping O(slabs) Speculative Round Reclamation
// ---------------------------------------------------------------------------

/// Strict non-escaping speculative epoch whose losing forks reclaim in O(slabs).
pub struct EpochScope<B: CasSlabBacking = VecSlabBacking> {
    arena: Arc<CasArena<B>>,
    epoch: EpochId,
    closed: bool,
}

impl<B: CasSlabBacking> EpochScope<B> {
    pub fn id(&self) -> EpochId {
        self.epoch
    }

    /// Open a speculative [`ForkHandle`] scoped to this epoch.
    pub fn open_fork<S: SnapshotView>(&self, base_hold: Arc<S>) -> ForkHandle<S, B> {
        if let Ok(mut g) = self.arena.inner.write() {
            *g.epoch_live_forks.entry(self.epoch).or_insert(0) += 1;
        }
        ForkHandle {
            arena: Arc::clone(&self.arena),
            base_hold,
            epoch: self.epoch,
            owned: HashMap::new(),
            roots: Vec::new(),
        }
    }

    /// Number of currently live [`ForkHandle`]s opened in this epoch.
    pub fn live_fork_count(&self) -> usize {
        self.arena
            .inner
            .read()
            .ok()
            .and_then(|g| g.epoch_live_forks.get(&self.epoch).copied())
            .unwrap_or(0)
    }

    /// Promote a winning epoch fork's blocks directly into a persistent [`WriteTransaction`]
    /// without copying into the general arena.
    pub fn promote_winner_to_tx<S: SnapshotView, Tx: WriteTransaction + ?Sized>(
        &self,
        winner: &ForkHandle<S, B>,
        tx: &mut Tx,
    ) -> Result<PromoteReport, CasError> {
        let pin = winner.begin_promote()?;
        pin.promote_into(tx)
    }

    /// Copy a winning epoch fork's epoch-local slots into the general (`EpochId::GENERAL`)
    /// refcounted arena so the returned general [`ForkHandle`] safely outlives this epoch.
    pub fn promote_winner_to_arena<S: SnapshotView>(
        &self,
        winner: &ForkHandle<S, B>,
    ) -> Result<ForkHandle<S, B>, CasError> {
        let mut general_fork = self.arena.open_fork(Arc::clone(&winner.base_hold));
        let mut g = self.arena.inner.write().map_err(|_| CasError::Poisoned)?;

        // Gather epoch-local slots in bottom-up topological order (children before parents).
        let mut ordered = Vec::new();
        let mut visited = HashSet::new();
        for &id in winner.owned.values() {
            collect_topo(&g, id, &mut visited, &mut ordered)?;
        }

        let mut remap: HashMap<SlotId, SlotId> = HashMap::new();
        for old_id in ordered {
            let slot = g.get_live_slot(old_id)?;
            if slot.epoch == EpochId::GENERAL {
                let hash = slot.hash;
                g.retain_slot(old_id)?;
                remap.insert(old_id, old_id);
                general_fork.owned.insert(hash, old_id);
                continue;
            }
            let hash = slot.hash;
            let slab_id = slot.slab_id;
            let offset = slot.offset;
            let len = slot.len;
            let old_children = slot.children.clone();
            let bytes = self
                .arena
                .backing
                .slice(&g.slabs[slab_id].slab, offset, len)
                .to_vec();
            let new_children: Vec<SlotId> = old_children
                .iter()
                .map(|c| remap.get(c).copied().unwrap_or(*c))
                .collect();
            let new_id = g.insert_bottom_up(
                &self.arena.backing,
                hash,
                &bytes,
                &new_children,
                EpochId::GENERAL,
            )?;
            remap.insert(old_id, new_id);
            general_fork.owned.insert(hash, new_id);
        }
        drop(g);

        for &r in winner.roots() {
            general_fork.record_root(r);
        }
        Ok(general_fork)
    }

    /// Explicitly close this epoch and recycle all epoch slabs in O(slabs).
    ///
    /// Returns [`CasError::EpochBusy`] if an active [`PromotionPin`] still holds epoch slots.
    /// Any lingering [`ForkHandle`]s from this epoch have their slots invalidated immediately and
    /// fail closed with [`CasError::EpochClosed`] on subsequent writes.
    pub fn finish(mut self) -> Result<EpochDropReport, CasError> {
        let mut g = self.arena.inner.write().map_err(|_| CasError::Poisoned)?;
        let report = g.drop_epoch(&self.arena.backing, self.epoch)?;
        self.closed = true;
        Ok(report)
    }

    /// Close this epoch strictly, returning [`CasError::EpochBusy`] if either an active
    /// [`PromotionPin`] or any live [`ForkHandle`] still references this epoch.
    pub fn finish_strict(mut self) -> Result<EpochDropReport, CasError> {
        let mut g = self.arena.inner.write().map_err(|_| CasError::Poisoned)?;
        if g.epoch_live_forks.get(&self.epoch).copied().unwrap_or(0) > 0 {
            return Err(CasError::EpochBusy(self.epoch));
        }
        let report = g.drop_epoch(&self.arena.backing, self.epoch)?;
        self.closed = true;
        Ok(report)
    }
}

impl<B: CasSlabBacking> Drop for EpochScope<B> {
    fn drop(&mut self) {
        if self.closed {
            return;
        }
        if let Ok(mut g) = self.arena.inner.write() {
            let _ = g.drop_epoch(&self.arena.backing, self.epoch);
        }
    }
}

fn collect_topo<B: CasSlabBacking>(
    inner: &ArenaInner<B>,
    id: SlotId,
    visited: &mut HashSet<SlotId>,
    out: &mut Vec<SlotId>,
) -> Result<(), CasError> {
    if !visited.insert(id) {
        return Ok(());
    }
    let children = inner.get_live_slot(id)?.children.clone();
    for c in children {
        collect_topo(inner, c, visited, out)?;
    }
    out.push(id);
    Ok(())
}
