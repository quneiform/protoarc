// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Zero-cost observer interfaces and generic wrapper [`ObservedTree`] for [`crate::ProtoArc`],
//! [`crate::StoreBackedTree`], and any [`ObservableTree`].
//!
//! Observers receive read, fork, decode, and cold-block fetch events without influencing `TreeHash`,
//! serialized block bytes, or Merkle proofs. [`NoopObserver`] is a zero-sized type whose methods
//! compile away completely in generic `_observed` entrypoints.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use protoarc_rule::{
    FieldProof, HasherAlg, MapFieldAbsenceProof, MapKey, TreeHash, UpdateWitness, WitnessNode,
};

use crate::diff::{EditOp, FieldDiff};
use crate::path::FieldPath;
use crate::traits::{ProtoTree, ProvableTree, RootedTree, ValueView, WireCodec};

/// Observer notified during `get_observed`, `fork_observed`, wire decoding, and cold hydration.
pub trait ProtoArcObserver {
    /// Called after a `get` lookup completes (`hit` is `true` when the path resolved to a value).
    #[inline]
    fn on_get(&self, _path: &FieldPath, _hit: bool) {}

    /// Called after a `fork` completes with the number of edits applied.
    #[inline]
    fn on_fork(&self, _edit_count: usize) {}

    /// Called after wire decoding completes with input byte length and preserved unknown fields.
    #[inline]
    fn on_decode(&self, _wire_bytes: usize, _unknown_fields: usize) {}

    /// Called after a cold block fetch from a backing [`crate::BlockStore`].
    #[inline]
    fn on_cold_fetch(&self, _bytes_len: usize, _hit: bool) {}

    /// Called when a fetched cold block is a chunk-tree or collection block.
    #[inline]
    fn on_chunk_read(&self, _chunk_bytes: usize) {}
}

impl<O: ProtoArcObserver + ?Sized> ProtoArcObserver for &O {
    #[inline]
    fn on_get(&self, path: &FieldPath, hit: bool) {
        (**self).on_get(path, hit);
    }

    #[inline]
    fn on_fork(&self, edit_count: usize) {
        (**self).on_fork(edit_count);
    }

    #[inline]
    fn on_decode(&self, wire_bytes: usize, unknown_fields: usize) {
        (**self).on_decode(wire_bytes, unknown_fields);
    }

    #[inline]
    fn on_cold_fetch(&self, bytes_len: usize, hit: bool) {
        (**self).on_cold_fetch(bytes_len, hit);
    }

    #[inline]
    fn on_chunk_read(&self, chunk_bytes: usize) {
        (**self).on_chunk_read(chunk_bytes);
    }
}

impl<O: ProtoArcObserver + ?Sized> ProtoArcObserver for Arc<O> {
    #[inline]
    fn on_get(&self, path: &FieldPath, hit: bool) {
        (**self).on_get(path, hit);
    }

    #[inline]
    fn on_fork(&self, edit_count: usize) {
        (**self).on_fork(edit_count);
    }

    #[inline]
    fn on_decode(&self, wire_bytes: usize, unknown_fields: usize) {
        (**self).on_decode(wire_bytes, unknown_fields);
    }

    #[inline]
    fn on_cold_fetch(&self, bytes_len: usize, hit: bool) {
        (**self).on_cold_fetch(bytes_len, hit);
    }

    #[inline]
    fn on_chunk_read(&self, chunk_bytes: usize) {
        (**self).on_chunk_read(chunk_bytes);
    }
}

/// Zero-sized observer whose callbacks inline to no-ops and allocate zero memory.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct NoopObserver;

impl ProtoArcObserver for NoopObserver {
    #[inline(always)]
    fn on_get(&self, _path: &FieldPath, _hit: bool) {}

    #[inline(always)]
    fn on_fork(&self, _edit_count: usize) {}

    #[inline(always)]
    fn on_decode(&self, _wire_bytes: usize, _unknown_fields: usize) {}

    #[inline(always)]
    fn on_cold_fetch(&self, _bytes_len: usize, _hit: bool) {}

    #[inline(always)]
    fn on_chunk_read(&self, _chunk_bytes: usize) {}
}

/// Snapshot of counters recorded by [`RecordingObserver`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ObserverSnapshot {
    pub gets: usize,
    pub get_hits: usize,
    pub forks: usize,
    pub fork_edits: usize,
    pub decodes: usize,
    pub decode_bytes: usize,
    pub decode_unknown_fields: usize,
    pub cold_fetches: usize,
    pub cold_fetch_hits: usize,
    pub cold_fetch_bytes: usize,
    pub chunk_reads: usize,
    pub chunk_read_bytes: usize,
}

/// Lock-free atomic observer recording counts and fetched byte volumes.
#[derive(Debug, Default)]
pub struct RecordingObserver {
    gets: AtomicUsize,
    get_hits: AtomicUsize,
    forks: AtomicUsize,
    fork_edits: AtomicUsize,
    decodes: AtomicUsize,
    decode_bytes: AtomicUsize,
    decode_unknown_fields: AtomicUsize,
    cold_fetches: AtomicUsize,
    cold_fetch_hits: AtomicUsize,
    cold_fetch_bytes: AtomicUsize,
    chunk_reads: AtomicUsize,
    chunk_read_bytes: AtomicUsize,
}

impl RecordingObserver {
    /// Construct a zeroed [`RecordingObserver`].
    pub const fn new() -> Self {
        Self {
            gets: AtomicUsize::new(0),
            get_hits: AtomicUsize::new(0),
            forks: AtomicUsize::new(0),
            fork_edits: AtomicUsize::new(0),
            decodes: AtomicUsize::new(0),
            decode_bytes: AtomicUsize::new(0),
            decode_unknown_fields: AtomicUsize::new(0),
            cold_fetches: AtomicUsize::new(0),
            cold_fetch_hits: AtomicUsize::new(0),
            cold_fetch_bytes: AtomicUsize::new(0),
            chunk_reads: AtomicUsize::new(0),
            chunk_read_bytes: AtomicUsize::new(0),
        }
    }

    /// Read all recorded counters.
    pub fn snapshot(&self) -> ObserverSnapshot {
        ObserverSnapshot {
            gets: self.gets.load(Ordering::Relaxed),
            get_hits: self.get_hits.load(Ordering::Relaxed),
            forks: self.forks.load(Ordering::Relaxed),
            fork_edits: self.fork_edits.load(Ordering::Relaxed),
            decodes: self.decodes.load(Ordering::Relaxed),
            decode_bytes: self.decode_bytes.load(Ordering::Relaxed),
            decode_unknown_fields: self.decode_unknown_fields.load(Ordering::Relaxed),
            cold_fetches: self.cold_fetches.load(Ordering::Relaxed),
            cold_fetch_hits: self.cold_fetch_hits.load(Ordering::Relaxed),
            cold_fetch_bytes: self.cold_fetch_bytes.load(Ordering::Relaxed),
            chunk_reads: self.chunk_reads.load(Ordering::Relaxed),
            chunk_read_bytes: self.chunk_read_bytes.load(Ordering::Relaxed),
        }
    }

    /// Reset all counters to zero.
    pub fn reset(&self) {
        self.gets.store(0, Ordering::Relaxed);
        self.get_hits.store(0, Ordering::Relaxed);
        self.forks.store(0, Ordering::Relaxed);
        self.fork_edits.store(0, Ordering::Relaxed);
        self.decodes.store(0, Ordering::Relaxed);
        self.decode_bytes.store(0, Ordering::Relaxed);
        self.decode_unknown_fields.store(0, Ordering::Relaxed);
        self.cold_fetches.store(0, Ordering::Relaxed);
        self.cold_fetch_hits.store(0, Ordering::Relaxed);
        self.cold_fetch_bytes.store(0, Ordering::Relaxed);
        self.chunk_reads.store(0, Ordering::Relaxed);
        self.chunk_read_bytes.store(0, Ordering::Relaxed);
    }
}

impl ProtoArcObserver for RecordingObserver {
    fn on_get(&self, _path: &FieldPath, hit: bool) {
        self.gets.fetch_add(1, Ordering::Relaxed);
        if hit {
            self.get_hits.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn on_fork(&self, edit_count: usize) {
        self.forks.fetch_add(1, Ordering::Relaxed);
        self.fork_edits.fetch_add(edit_count, Ordering::Relaxed);
    }

    fn on_decode(&self, wire_bytes: usize, unknown_fields: usize) {
        self.decodes.fetch_add(1, Ordering::Relaxed);
        self.decode_bytes.fetch_add(wire_bytes, Ordering::Relaxed);
        self.decode_unknown_fields
            .fetch_add(unknown_fields, Ordering::Relaxed);
    }

    fn on_cold_fetch(&self, bytes_len: usize, hit: bool) {
        self.cold_fetches.fetch_add(1, Ordering::Relaxed);
        if hit {
            self.cold_fetch_hits.fetch_add(1, Ordering::Relaxed);
            self.cold_fetch_bytes
                .fetch_add(bytes_len, Ordering::Relaxed);
        }
    }

    fn on_chunk_read(&self, chunk_bytes: usize) {
        self.chunk_reads.fetch_add(1, Ordering::Relaxed);
        self.chunk_read_bytes
            .fetch_add(chunk_bytes, Ordering::Relaxed);
    }
}

/// Backend capability trait allowing [`ObservedTree`] to instrument any [`ProtoTree`]
/// generically without duplicating adapter boilerplate.
pub trait ObservableTree: ProtoTree {
    fn get_observed(
        &self,
        path: &FieldPath,
        observer: &(impl ProtoArcObserver + ?Sized),
    ) -> Result<Option<ValueView<'_>>, Self::Error>;

    fn get_many_observed(
        &self,
        paths: &[FieldPath],
        observer: &(impl ProtoArcObserver + ?Sized),
    ) -> Result<Vec<Option<ValueView<'_>>>, Self::Error> {
        let mut out = Vec::with_capacity(paths.len());
        for p in paths {
            out.push(self.get_observed(p, observer)?.map(ValueView::into_owned));
        }
        Ok(out)
    }

    fn fork_observed(
        &self,
        diff: &FieldDiff,
        observer: &(impl ProtoArcObserver + ?Sized),
    ) -> Result<Self, Self::Error>;
}

/// Generic wrapper binding any [`ObservableTree`] and [`ProtoArcObserver`] into [`ProtoTree`],
/// [`RootedTree`], [`ProvableTree`], and [`WireCodec`].
#[derive(Debug, Clone)]
pub struct ObservedTree<T, O> {
    inner: T,
    observer: O,
}

impl<T, O> ObservedTree<T, O> {
    /// Pair `inner` with `observer`.
    #[inline]
    pub const fn new(inner: T, observer: O) -> Self {
        Self { inner, observer }
    }

    /// Borrow the underlying tree.
    #[inline]
    pub const fn inner(&self) -> &T {
        &self.inner
    }

    /// Borrow the attached observer.
    #[inline]
    pub const fn observer(&self) -> &O {
        &self.observer
    }

    /// Unwrap the underlying tree.
    #[inline]
    pub fn into_inner(self) -> T {
        self.inner
    }
}

impl<T, O> ProtoTree for ObservedTree<T, O>
where
    T: ObservableTree,
    O: ProtoArcObserver + Clone,
{
    type Error = T::Error;

    #[inline]
    fn get(&self, path: &FieldPath) -> Result<Option<ValueView<'_>>, Self::Error> {
        self.inner.get_observed(path, &self.observer)
    }

    #[inline]
    fn get_many(&self, paths: &[FieldPath]) -> Result<Vec<Option<ValueView<'_>>>, Self::Error> {
        self.inner.get_many_observed(paths, &self.observer)
    }

    #[inline]
    fn fork(&self, diff: &FieldDiff) -> Result<Self, Self::Error> {
        let next = self.inner.fork_observed(diff, &self.observer)?;
        Ok(Self {
            inner: next,
            observer: self.observer.clone(),
        })
    }
}

impl<T: RootedTree, O> RootedTree for ObservedTree<T, O> {
    type Error = T::Error;

    #[inline]
    fn root_hash(&self, alg: &dyn HasherAlg) -> Result<TreeHash, Self::Error> {
        self.inner.root_hash(alg)
    }
}

impl<T: ProvableTree, O: Clone> ProvableTree for ObservedTree<T, O> {
    fn prove_with(
        &self,
        path: &FieldPath,
        alg: &dyn HasherAlg,
    ) -> Result<FieldProof<TreeHash>, Self::Error> {
        self.inner.prove_with(path, alg)
    }

    fn prove_map_absence(
        &self,
        path_to_map: &FieldPath,
        target_key: &MapKey,
        alg: &dyn HasherAlg,
    ) -> Result<MapFieldAbsenceProof<TreeHash>, Self::Error> {
        self.inner.prove_map_absence(path_to_map, target_key, alg)
    }

    fn witness_update(
        &self,
        path: &FieldPath,
        op: &EditOp,
        alg: &dyn HasherAlg,
    ) -> Result<UpdateWitness<TreeHash>, Self::Error> {
        self.inner.witness_update(path, op, alg)
    }

    fn witness_batch(
        &self,
        diff: &FieldDiff,
        alg: &dyn HasherAlg,
    ) -> Result<WitnessNode<TreeHash>, Self::Error> {
        self.inner.witness_batch(diff, alg)
    }
}

impl<T, O, S> WireCodec<S> for ObservedTree<T, O>
where
    T: WireCodec<S>,
    O: ProtoArcObserver + Default,
    S: ?Sized,
{
    type Error = T::Error;

    fn decode_wire(schema: &S, bytes: &[u8]) -> Result<Self, Self::Error> {
        let inner = T::decode_wire(schema, bytes)?;
        let observer = O::default();
        observer.on_decode(bytes.len(), 0);
        Ok(Self { inner, observer })
    }

    fn encode_wire(&self, schema: &S) -> Result<Vec<u8>, Self::Error> {
        self.inner.encode_wire(schema)
    }
}
