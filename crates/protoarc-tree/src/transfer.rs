// Copyright 2026 Brian Retford (Quneiform)
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Bounded-memory streaming cross-provider transfer (`0.5.2`).
//!
//! Physical export moves reachable DAG closures and [`PublishedManifest`]s between two
//! independent [`StorageProvider`]s (for example, `RedbProvider` → `ProtectedSlabProvider` or
//! `ProtectedSlabProvider` → `RedbProvider`) without gathering the full closure payload in memory:
//!
//! - Uses a bounded worklist and chunked transfer batches (`max_batch_blocks`, `max_batch_bytes`).
//! - Batches `dst.contains_many` probes before reading payloads from `src` to skip blocks that
//!   already exist in `dst` (incremental export).
//! - Publishes exported manifests (including both `pinned_roots` and `delivery_roots`) strictly
//!   in the **final atomic commit**, so an interrupted transfer never exposes a partial checkpoint.
//! - Supports both generic [`StorageProvider`] chunked `WriteTransaction` flushing
//!   ([`export_manifests`]) and single-transaction [`BulkIngestWriter`] streaming
//!   ([`export_manifests_into_bulk`]).

use std::collections::{HashSet, VecDeque};
use std::sync::Arc;

use bytes::Bytes;
use protoarc_rule::{
    BlockKind, HasherAlg, RedactionMode, TreeHash, decode_list_node_body, hidden_chunk_key,
};
use thiserror::Error;

use crate::node::{ArcError, ProtoArc};
use crate::profile::builtin_hasher;
use crate::provider::{
    BlockReader, BorrowedBlock, BulkIngestWriter, ProviderError, PublishedManifest,
    ReaderAsBlockStore, SnapshotView, StorageProvider, SyncMode, WriteTransaction,
    dehydrate_into_tx, extract_protoarc_children, verify_block_digest,
};
use crate::select::{FieldKindTable, Mask};
use crate::store::{DecodeOptions, StoreError};

/// Configuration for bounded-memory cross-provider streaming transfer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TransferOptions {
    /// Maximum number of blocks accumulated in RAM before flushing a batch to `dst`.
    pub max_batch_blocks: usize,
    /// Maximum aggregate payload bytes accumulated in RAM before flushing a batch to `dst`.
    pub max_batch_bytes: usize,
    /// Maximum number of candidate hashes probed per `dst.contains_many` call.
    pub probe_chunk_size: usize,
    /// Verify each block's content digest against its `TreeHash` before writing to `dst`.
    pub verify_blocks: bool,
    /// Durability mode for the final atomic manifest publication commit.
    pub sync: SyncMode,
    /// Optional manifest name prefix filter (`""` exports all manifests).
    pub manifest_prefix: String,
    /// Optional extra un-manifested root hashes whose DAG closures should also be transferred.
    pub extra_roots: Vec<TreeHash>,
}

impl Default for TransferOptions {
    fn default() -> Self {
        Self {
            max_batch_blocks: 1024,
            max_batch_bytes: 16 * 1024 * 1024,
            probe_chunk_size: 256,
            verify_blocks: true,
            sync: SyncMode::Synced,
            manifest_prefix: String::new(),
            extra_roots: Vec::new(),
        }
    }
}

/// Summary returned by [`export_manifests`] and [`export_manifests_into_bulk`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TransferReport {
    pub manifests_exported: usize,
    pub blocks_transferred: usize,
    pub blocks_skipped_existing: usize,
    pub bytes_transferred: u64,
    pub batches_flushed: usize,
}

/// Errors returned by cross-provider transfer.
#[non_exhaustive]
#[derive(Debug, Error)]
pub enum TransferError {
    #[error("required block {0} is missing from source snapshot")]
    MissingBlock(TreeHash),
    #[error("transfer aborted by caller hook after batch {batch}")]
    Aborted { batch: usize },
    #[error(transparent)]
    Provider(#[from] ProviderError),
    #[error(transparent)]
    Arc(#[from] ArcError),
    #[error("storage error during transfer: {0}")]
    Store(StoreError),
}

impl From<StoreError> for TransferError {
    fn from(e: StoreError) -> Self {
        Self::Store(e)
    }
}

/// Export manifests (and their complete reachable DAG closures, including `delivery_roots`) from
/// `src` to `dst` using bounded-memory batched [`WriteTransaction`]s.
///
/// Intermediate block batches commit with [`SyncMode::Buffered`] and zero manifest changes; all
/// exported manifests are published atomically strictly in the final commit under `options.sync`.
pub fn export_manifests<S, D>(
    src: &S,
    dst: &D,
    options: &TransferOptions,
) -> Result<TransferReport, TransferError>
where
    S: StorageProvider + ?Sized,
    D: StorageProvider + ?Sized,
{
    export_manifests_with_hook(src, dst, options, |_| Ok(()))
}

/// Variant of [`export_manifests`] invoking `on_batch_flushed(batch_index)` after each
/// intermediate block batch flush (useful for progress reporting or fault-injection tests).
pub fn export_manifests_with_hook<S, D, F>(
    src: &S,
    dst: &D,
    options: &TransferOptions,
    mut on_batch_flushed: F,
) -> Result<TransferReport, TransferError>
where
    S: StorageProvider + ?Sized,
    D: StorageProvider + ?Sized,
    F: FnMut(usize) -> Result<(), TransferError>,
{
    let src_snap = src.snapshot()?;
    let dst_snap = dst.snapshot()?;
    let manifests = src_snap.list_manifests(&options.manifest_prefix)?;

    let mut report = TransferReport {
        manifests_exported: manifests.len(),
        ..Default::default()
    };

    let mut visited = HashSet::new();
    let mut frontier = VecDeque::new();
    seed_frontier(
        &manifests,
        &options.extra_roots,
        &mut visited,
        &mut frontier,
    );

    let max_blocks = options.max_batch_blocks.max(1);
    let max_bytes = options.max_batch_bytes.max(1);
    let probe_size = options.probe_chunk_size.max(1);

    let mut pending: Vec<(TreeHash, Arc<[u8]>)> = Vec::new();
    let mut pending_bytes: usize = 0;

    while !frontier.is_empty() {
        let mut candidates = Vec::with_capacity(probe_size.min(frontier.len()));
        while candidates.len() < probe_size {
            if let Some(h) = frontier.pop_front() {
                candidates.push(h);
            } else {
                break;
            }
        }

        let exists_in_dst = dst_snap.contains_many(&candidates)?;
        for (hash, already_in_dst) in candidates.into_iter().zip(exists_in_dst) {
            // Even when `dst` already holds `hash`, we still inspect children if needed — wait:
            // if `dst` is a closed-index conforming provider, any block in `dst` already has its
            // children if it came from a complete manifest; however, to guarantee completeness even
            // when resuming after an interrupted transfer (where a parent was flushed before a
            // child), we STILL trace children from `src_snap`!
            let bytes = src_snap
                .get(&hash)?
                .ok_or(TransferError::MissingBlock(hash))?;

            if options.verify_blocks {
                verify_block_digest(hash, &bytes)?;
            }

            enqueue_children(&src_snap, hash, &bytes, &mut visited, &mut frontier)?;

            if already_in_dst {
                report.blocks_skipped_existing += 1;
                continue;
            }

            let len = bytes.len();
            pending_bytes += len;
            pending.push((hash, bytes));

            if pending.len() >= max_blocks || pending_bytes >= max_bytes {
                flush_pending_blocks(dst, &mut pending, &mut report)?;
                pending_bytes = 0;
                on_batch_flushed(report.batches_flushed)?;
            }
        }
    }

    // Release destination read snapshot before final write transaction.
    drop(dst_snap);

    // Final atomic commit: writes any remaining blocks + publishes ALL manifests atomically!
    let mut final_tx = dst.begin_write()?;
    for (hash, bytes) in &pending {
        final_tx.put_block(BorrowedBlock::new(*hash, bytes.as_ref()))?;
        report.blocks_transferred += 1;
        report.bytes_transferred += bytes.len() as u64;
    }
    for (name, manifest) in &manifests {
        final_tx.publish_manifest(name, manifest)?;
    }
    final_tx.commit(options.sync)?;
    if !pending.is_empty() || !manifests.is_empty() {
        report.batches_flushed += 1;
    }

    Ok(report)
}

/// Stream manifests and missing reachable blocks from `src` directly into a destination
/// [`BulkIngestWriter`] (such as `RedbProvider::begin_bulk_ingest`), publishing all manifests
/// atomically in `bulk.finish`.
pub fn export_manifests_into_bulk<S, D, B>(
    src: &S,
    dst_reader: &D,
    mut bulk: B,
    options: &TransferOptions,
) -> Result<TransferReport, TransferError>
where
    S: StorageProvider + ?Sized,
    D: BlockReader + ?Sized,
    B: BulkIngestWriter,
{
    let src_snap = src.snapshot()?;
    let manifests = src_snap.list_manifests(&options.manifest_prefix)?;

    let mut report = TransferReport {
        manifests_exported: manifests.len(),
        ..Default::default()
    };

    let mut visited = HashSet::new();
    let mut frontier = VecDeque::new();
    seed_frontier(
        &manifests,
        &options.extra_roots,
        &mut visited,
        &mut frontier,
    );

    let max_blocks = options.max_batch_blocks.max(1);
    let max_bytes = options.max_batch_bytes.max(1);
    let probe_size = options.probe_chunk_size.max(1);

    let mut pending: Vec<(TreeHash, Arc<[u8]>)> = Vec::new();
    let mut pending_bytes: usize = 0;

    while !frontier.is_empty() {
        let mut candidates = Vec::with_capacity(probe_size.min(frontier.len()));
        while candidates.len() < probe_size {
            if let Some(h) = frontier.pop_front() {
                candidates.push(h);
            } else {
                break;
            }
        }

        let exists_in_dst = dst_reader.contains_many(&candidates)?;
        for (hash, already_in_dst) in candidates.into_iter().zip(exists_in_dst) {
            let bytes = src_snap
                .get(&hash)?
                .ok_or(TransferError::MissingBlock(hash))?;

            if options.verify_blocks {
                verify_block_digest(hash, &bytes)?;
            }

            enqueue_children(&src_snap, hash, &bytes, &mut visited, &mut frontier)?;

            if already_in_dst {
                report.blocks_skipped_existing += 1;
                continue;
            }

            pending_bytes += bytes.len();
            pending.push((hash, bytes));

            if pending.len() >= max_blocks || pending_bytes >= max_bytes {
                flush_pending_into_bulk(&mut bulk, &mut pending, &mut report)?;
                pending_bytes = 0;
            }
        }
    }

    if !pending.is_empty() {
        flush_pending_into_bulk(&mut bulk, &mut pending, &mut report)?;
    }

    let manifest_refs: Vec<(&str, PublishedManifest)> = manifests
        .iter()
        .map(|(name, m)| (name.as_str(), m.clone()))
        .collect();
    bulk.finish(&manifest_refs, options.sync)?;

    Ok(report)
}

fn seed_frontier(
    manifests: &[(String, PublishedManifest)],
    extra_roots: &[TreeHash],
    visited: &mut HashSet<TreeHash>,
    frontier: &mut VecDeque<TreeHash>,
) {
    for (_, m) in manifests {
        for r in m.all_held_roots() {
            if visited.insert(r) {
                frontier.push_back(r);
            }
        }
    }
    for &r in extra_roots {
        if visited.insert(r) {
            frontier.push_back(r);
        }
    }
}

fn enqueue_children<R: BlockReader + ?Sized>(
    src: &R,
    hash: TreeHash,
    bytes: &[u8],
    visited: &mut HashSet<TreeHash>,
    frontier: &mut VecDeque<TreeHash>,
) -> Result<(), TransferError> {
    // Handle PlainHashCollectionNode carefully so we enqueue either the concrete leaf OR its
    // `PH3H` hidden-chunk marker without reporting a false MissingBlock on whichever isn't stored.
    if let Ok((BlockKind::PlainHashCollectionNode, body)) = BlockKind::split(bytes)
        && let Ok(children) = decode_list_node_body(body)
    {
        let alg_id = hash.algorithm_id();
        let alg = builtin_hasher(alg_id).ok();
        for c in children {
            let child = TreeHash::with_algorithm_id(alg_id, c);
            if src.contains(&child)? {
                if visited.insert(child) {
                    frontier.push_back(child);
                }
            } else if let Some(a) = alg {
                let marker = hidden_chunk_key(a, &child);
                if src.contains(&marker)? {
                    if visited.insert(marker) {
                        frontier.push_back(marker);
                    }
                } else {
                    return Err(TransferError::MissingBlock(child));
                }
            } else {
                return Err(TransferError::MissingBlock(child));
            }
        }
        return Ok(());
    }

    let mut children = Vec::new();
    extract_protoarc_children(hash, bytes, &mut children);
    for child in children {
        if visited.insert(child) {
            frontier.push_back(child);
        }
    }
    Ok(())
}

fn flush_pending_blocks<D: StorageProvider + ?Sized>(
    dst: &D,
    pending: &mut Vec<(TreeHash, Arc<[u8]>)>,
    report: &mut TransferReport,
) -> Result<(), TransferError> {
    if pending.is_empty() {
        return Ok(());
    }
    let mut tx = dst.begin_write()?;
    for (hash, bytes) in pending.iter() {
        tx.put_block(BorrowedBlock::new(*hash, bytes.as_ref()))?;
        report.blocks_transferred += 1;
        report.bytes_transferred += bytes.len() as u64;
    }
    tx.commit(SyncMode::Buffered)?;
    report.batches_flushed += 1;
    pending.clear();
    Ok(())
}

fn flush_pending_into_bulk<B: BulkIngestWriter>(
    bulk: &mut B,
    pending: &mut Vec<(TreeHash, Arc<[u8]>)>,
    report: &mut TransferReport,
) -> Result<(), TransferError> {
    if pending.is_empty() {
        return Ok(());
    }
    let borrowed: Vec<BorrowedBlock<'_>> = pending
        .iter()
        .map(|(h, b)| BorrowedBlock::new(*h, b.as_ref()))
        .collect();
    bulk.ingest_batch(&borrowed)?;
    for (_, b) in pending.iter() {
        report.blocks_transferred += 1;
        report.bytes_transferred += b.len() as u64;
    }
    report.batches_flushed += 1;
    pending.clear();
    Ok(())
}

/// One root to project through `mask` (e.g. `input_mask ∩ ReadCeiling`) during
/// [`export_projected_manifest`].
pub struct ProjectedRootSpec<'a> {
    pub root: TreeHash,
    pub redaction_mode: RedactionMode,
    pub mask: &'a Mask,
    pub kinds: &'a FieldKindTable,
}

/// Result returned by [`export_projected_manifest`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProjectedExportReport {
    /// Projected root hashes written into `dst` (in the same order as `roots`).
    pub projected_roots: Vec<TreeHash>,
    /// Commit sequence of the atomic manifest publication in `dst`.
    pub commit_seq: u64,
}

/// Materialize a `Hold`-pinned, mask-projected subset of roots from `src` into `dst` (for
/// example, a `ReadCeiling`-projected `ProtectedSlabProvider` slab for read-only co-located sandbox
/// mounting).
///
/// Hidden/dropped subtrees are never hydrated from `src` and their blocks never enter `dst`.
/// The published manifest carries `pinned_roots = projected_roots` and `delivery_roots = []`
/// (zero outbox/effect leakage into read-only consumers).
#[allow(clippy::too_many_arguments)]
pub fn export_projected_manifest<S, D>(
    src: &S,
    dst: &D,
    manifest_name: &str,
    cut_seq: u64,
    format_tag: &str,
    payload: Bytes,
    roots: &[ProjectedRootSpec<'_>],
    alg: &dyn HasherAlg,
    decode_opts: &DecodeOptions,
    sync: SyncMode,
) -> Result<ProjectedExportReport, TransferError>
where
    S: StorageProvider + ?Sized,
    D: StorageProvider + ?Sized,
{
    let src_snap = src.snapshot()?;
    let mut projected_arcs = Vec::with_capacity(roots.len());
    {
        let src_store = ReaderAsBlockStore(&src_snap);
        for spec in roots {
            let cold = ProtoArc::from_cold(spec.root, &src_store, spec.redaction_mode)?;
            let selection = cold.apply_hydrating(spec.mask, spec.kinds, &src_store, decode_opts)?;
            projected_arcs.push(selection.into_arc());
        }
    }
    drop(src_snap);

    let dst_snap = dst.snapshot()?;
    let mut tx = dst.begin_write()?;
    let mut projected_roots = Vec::with_capacity(projected_arcs.len());
    for arc in &projected_arcs {
        let root_hash = dehydrate_into_tx(arc, alg, &dst_snap, &mut tx)?;
        projected_roots.push(root_hash);
    }
    drop(dst_snap);

    let manifest = PublishedManifest::new(cut_seq, format_tag, projected_roots.clone(), payload);
    tx.publish_manifest(manifest_name, &manifest)?;
    let receipt = tx.commit(sync)?;

    Ok(ProjectedExportReport {
        projected_roots,
        commit_seq: receipt.commit_seq,
    })
}
